//! Promises of `immunity history` (`history.rs`), on invented log lines in a temporary folder.

use super::*;
use crate::common::Scratch;
use crate::event_log::types::instance;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::Duration;

fn read_with(
    args: &HistoryArgs,
    now: i64,
    limit: usize,
    bytes_limit: usize,
    within: Option<Duration>,
) -> Result<v1::History, String> {
    let deadline = within.and_then(|d| Instant::now().checked_add(d));
    read_deadlines(args, now, (limit, bytes_limit), (deadline, deadline))
}

const T0: &str = "2026-10-04T00:00:01.000000Z";
const T0_MICROS: i64 = 1_791_072_001_000_000;
const T1: &str = "2026-10-04T00:00:02.000000Z";
const T1_MICROS: i64 = 1_791_072_002_000_000;
const T2: &str = "2026-10-04T00:00:03.000000Z";
const T3: &str = "2026-10-04T00:00:04.000000Z";
const NOW: i64 = 1_791_072_100;

const RUN1: u64 = 20_261_004_000_000;
const F1: &str = "exec-20261004T000000-20261004T000000.jsonl";
/// The file of the same run before `F1` (`Log::proven`).
const F0: &str = "exec-20261004T000000-20261003T230000.jsonl";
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

    fn no_before_version(mut self) -> S {
        self.before_version = None;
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
            r#"["/usr/bin/eslogger","exec","create","rename","deleteextattr","gatekeeper_user_override","btm_launch_item_add","openssh_login"]"#,
        )
        .unwrap();
        Self { _dir: dir, root }
    }

    /// A log whose file before `F1` holds the image that the first start most tests write, pid 300
    /// at 100, replaces: the two prove that a fork drawn later was not an `exec` that was missed.
    fn proven(tag: &str) -> Self {
        let log = Self::new(tag);
        let zsh = exec(0, 300, 99, "/bin/zsh").time(T0).started(T0);
        log.write(F0, &[zsh.line()]);
        log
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
        system_root: root.to_path_buf(),
        form: answer::Form::Json,
    }
}

fn args_instance(root: &Path, run: u64, pid: i64, version: i64) -> HistoryArgs {
    HistoryArgs {
        target: Target::Instance(instance(Some(run), Some(pid), Some(version)).unwrap()),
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
            v1::event::Body::SshSignIn(s) => ("sign-in", s.account_text.clone().unwrap()),
            v1::event::Body::Connection(c) => ("connection", c.remote_address_text.clone()),
        })
        .collect()
}

#[test]
fn three_generation_tree_with_file_events_has_no_gaps_and_excludes_outsiders() {
    let log = Log::proven("plain-three-gen");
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
            // A later process with the pid of the process and another start is another one.
            exec(6, 400, 600, "/usr/bin/false")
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
    assert_eq!(j["gaps"], json!([]));
    assert_eq!(j["empty_reason"], Value::Null);
    assert_eq!(j["cut"], Value::Null);
    assert_eq!(j["ancestors_cause"], "reached_launchd");
    assert_eq!(j["ancestors"][0]["process"]["executable_text"], "/bin/zsh");
    assert_eq!(
        j["ancestors"][0]["process"]["instance"],
        instance(Some(RUN1), Some(300), Some(100)).unwrap()
    );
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
fn pre_exec_file_event_of_forked_child_is_listed_and_outsider_is_not() {
    let log = Log::proven("pre-exec-file");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/bin/sh").by(300, 100).line(),
            // Child 500 was forked with pid_version 299 and creates a file before its first exec.
            file_create(1, 500, Some(299), "/bin/sh", "/Users/example/redir.txt"),
            // An unrelated process's file event is not listed.
            file_create(
                2,
                999,
                Some(50),
                "/usr/bin/touch",
                "/Users/example/outside.txt",
            ),
            // Child 500 then execs /usr/bin/cat (version 300), naming (500, 299) as instigator.
            exec(3, 500, 300, "/usr/bin/cat")
                .before("/bin/sh", 299)
                .by(400, 200)
                .line(),
        ],
    );
    let h = read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap();
    assert_eq!(as_json(&h)["gaps"], json!([]));
    assert_eq!(
        event_tags(&h),
        vec![
            ("file", "/Users/example/redir.txt".into()),
            ("start", "/usr/bin/cat".into()),
        ]
    );
}

#[test]
fn gap_in_program_start_sequence_numbers_marks_program_starts_lost() {
    let log = Log::proven("exec-gap");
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
    assert_eq!(j["gaps"], json!(["program_starts_lost"]));
}

#[test]
fn gap_in_file_event_sequence_numbers_marks_file_events_lost() {
    let log = Log::proven("file-gap");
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
    assert_eq!(j["gaps"], json!(["file_events_lost"]));
}

#[test]
fn filter_marker_in_place_of_start_marks_lines_not_read_only() {
    let log = Log::proven("marker-start");
    log.write_raw(
        F1,
        &format!(
            "{}\n{}\n{{\"unreadable\":true}}\n{}\n",
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
            // seq 3 was the filter marker above; seq 4 must not also mark program_starts_lost.
            exec(4, 500, 300, "/bin/sh").by(400, 200).line(),
        ),
    );
    let h = read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap();
    assert_eq!(as_json(&h)["gaps"], json!(["lines_not_read"]));
    assert_eq!(event_tags(&h), vec![("start", "/bin/sh".into())]);

    // One marker stands for one line: a later jump is a loss.
    let later = Log::proven("marker-then-loss");
    later.write_raw(
        F1,
        &format!(
            "{}\n{}\n{{\"unreadable\":true}}\n{}\n{}\n",
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
            exec(4, 500, 300, "/bin/sh").by(400, 200).line(),
            exec(6, 600, 301, "/bin/sh").by(400, 200).line(),
        ),
    );
    let j = as_json(&read(&args_instance(&later.root, RUN1, 400, 200), NOW).unwrap());
    assert_eq!(j["gaps"], json!(["program_starts_lost", "lines_not_read"]));
}

#[test]
fn unreadable_line_marks_lines_not_read() {
    let log = Log::proven("unreadable-json");
    log.write_raw(
        F1,
        &format!(
            "{}\n{}\nnot-json\n",
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
        ),
    );
    let j = as_json(&read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap());
    assert_eq!(j["gaps"], json!(["lines_not_read"]));
}

#[test]
fn trailing_piece_of_line_in_finished_file_marks_lines_not_read() {
    let log = Log::proven("trailing-piece");
    let partial = exec(3, 500, 300, "/bin/sh").by(400, 200).line();
    log.write_raw(
        F1,
        &format!(
            "{}\n{}\n{}",
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
            &partial[..40],
        ),
    );
    // F2 is empty and finished (F3 follows with a newer mtime), so F1's piece never completes.
    log.write_raw(F2, "");
    log.write(F3, &[]);
    let j = as_json(&read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap());
    assert_eq!(j["gaps"], json!(["lines_not_read"]));
}

#[test]
fn trailing_piece_of_line_before_new_run_marks_lines_not_read() {
    let log = Log::proven("trailing-cut");
    let partial = exec(3, 500, 300, "/bin/sh").by(400, 200).line();
    log.write_raw(
        F1,
        &format!(
            "{}\n{}\n{}",
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
            &partial[..40],
        ),
    );
    log.write(RUN2_F1, &[]);
    let j = as_json(&read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap());
    assert_eq!(j["gaps"], json!(["lines_not_read", "collector_restarted"]));
}

#[test]
fn file_event_without_actor_pid_version_marks_membership_not_known() {
    let log = Log::proven("file-no-ver");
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
    assert_eq!(j["gaps"], json!(["membership_not_known"]));
}

#[test]
fn start_missing_parent_identity_marks_membership_not_known() {
    let log = Log::proven("start-no-parent");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
            exec(3, 500, 300, "/usr/bin/true").no_parent().line(),
        ],
    );
    let j = as_json(&read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap());
    assert_eq!(j["events"], json!([]));
    assert_eq!(j["gaps"], json!(["membership_not_known"]));
}

#[test]
fn descendant_start_missing_pid_version_marks_membership_not_known() {
    let log = Log::proven("descendant-no-ver");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
            exec(3, 600, 400, "/bin/sh")
                .by(400, 200)
                .no_version()
                .line(),
        ],
    );
    let j = as_json(&read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap());
    assert_eq!(j["events"].as_array().unwrap().len(), 1);
    assert_eq!(j["gaps"], json!(["membership_not_known"]));
}

#[test]
fn collector_recording_no_file_events_marks_file_events_not_collected() {
    let log = Log::proven("starts-only");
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
    assert_eq!(j["gaps"], json!(["file_events_not_collected"]));
}

#[test]
fn collector_missing_some_file_event_kinds_marks_file_events_not_collected() {
    let log = Log::proven("some-file-kinds");
    std::fs::write(
        log.root.join(files::COLLECTS),
        r#"["/usr/bin/eslogger","exec","create","rename"]"#,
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
    assert_eq!(j["gaps"], json!(["file_events_not_collected"]));
}

#[test]
fn paused_collector_marks_file_events_not_collected() {
    let log = Log::proven("paused-collector");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
        ],
    );
    std::fs::remove_file(log.root.join(files::PLIST)).unwrap();
    std::fs::remove_file(log.root.join(files::FILTER_PLIST)).unwrap();
    std::fs::write(log.root.join(files::TIDY_PLIST), "<plist/>").unwrap();
    let j = as_json(&read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap());
    assert_eq!(j["gaps"], json!(["file_events_not_collected"]));
}

#[test]
fn log_beginning_after_process_started_marks_log_begins_after_start() {
    let log = Log::new("after-start");
    log.write(
        F1,
        &[
            exec(0, 300, 99, "/bin/zsh").time(T2).started(T2).line(),
            exec(1, 300, 100, "/bin/zsh").time(T2).started(T2).line(),
            exec(2, 400, 200, "/opt/tools/bin/node")
                .by(300, 100)
                .time(T2)
                .started(T0)
                .line(),
        ],
    );
    let j = as_json(&read(&args_pid(&log.root, 400, T0_MICROS), NOW).unwrap());
    assert_eq!(j["gaps"], json!(["log_begins_after_start"]));
}

#[test]
fn new_collector_run_stops_joining_and_marks_collector_restarted() {
    let log = Log::proven("restart-run");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
            exec(3, 500, 300, "/bin/sh").by(400, 200).line(),
        ],
    );
    log.write(
        RUN2_F1,
        &[exec(1, 600, 400, "/usr/bin/curl").by(400, 200).line()],
    );
    let h = read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap();
    assert_eq!(event_tags(&h), vec![("start", "/bin/sh".into())]);
    assert_eq!(as_json(&h)["gaps"], json!(["collector_restarted"]));
}

#[test]
fn program_start_sequence_fall_stops_joining_and_marks_collector_restarted() {
    let log = Log::proven("exec-seq-fall");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
            exec(3, 500, 300, "/bin/sh").by(400, 200).line(),
            exec(1, 600, 400, "/usr/bin/curl").by(400, 200).line(),
        ],
    );
    let h = read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap();
    assert_eq!(event_tags(&h), vec![("start", "/bin/sh".into())]);
    assert_eq!(as_json(&h)["gaps"], json!(["collector_restarted"]));
}

#[test]
fn file_event_sequence_fall_stops_joining_and_marks_collector_restarted() {
    let log = Log::proven("file-seq-fall");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
            file_create(5, 400, Some(200), "/opt/tools/bin/node", "/Users/example/a"),
            file_create(2, 400, Some(200), "/opt/tools/bin/node", "/Users/example/b"),
            exec(3, 500, 300, "/bin/sh").by(400, 200).line(),
        ],
    );
    let h = read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap();
    assert_eq!(event_tags(&h), vec![("file", "/Users/example/a".into())]);
    assert_eq!(as_json(&h)["gaps"], json!(["collector_restarted"]));
}

/// A connection as the filter writes one, of the process `(pid, version)`.
fn connection(seq: u64, pid: i64, version: i64, remote: &str) -> String {
    format!(
        r#"{{"schema_version":1,"seq_num":{seq},"time":"{T2}","event":{{"connection":{{"pid":{pid},"pid_version":{version},"direction":"out","protocol":6,"remote_address":"{remote}","remote_port":443,"remote_name":"www.example.com"}}}}}}"#
    )
}

/// The filter's line that a writer of connections came, or went.
fn attached(there: bool) -> String {
    format!(
        r#"{{"schema_version":1,"event":{{"connections":{{"at":1791072000,"attached":{there}}}}}}}"#
    )
}

fn started(seq: u64) -> String {
    format!(r#"{{"schema_version":1,"seq_num":{seq},"time":"{T2}","event":{{"started":{{}}}}}}"#)
}

fn connections_lost() -> String {
    r#"{"schema_version":1,"event":{"connections_lost":{}}}"#.to_string()
}

/// A shell, and the process 400 at 200 it started, which the tests about connections ask of.
fn shell() -> String {
    exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line()
}

fn node() -> String {
    exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line()
}

#[test]
fn connections_of_a_process_and_its_descendant_are_listed_in_log_order_each_with_its_process() {
    let log = Log::proven("connections");
    log.write(
        F1,
        &[
            attached(true),
            shell(),
            node(),
            connection(1, 400, 200, "198.51.100.1"),
            file_create(1, 400, Some(200), "/opt/tools/bin/node", "/Users/example/a"),
            exec(3, 500, 300, "/usr/bin/curl").by(400, 200).line(),
            connection(2, 500, 300, "2001:db8::2"),
            file_create(2, 500, Some(300), "/usr/bin/curl", "/Users/example/b"),
        ],
    );
    let h = read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap();
    assert_eq!(
        event_tags(&h),
        [
            ("connection", "198.51.100.1".into()),
            ("file", "/Users/example/a".into()),
            ("start", "/usr/bin/curl".into()),
            ("connection", "2001:db8::2".into()),
            ("file", "/Users/example/b".into()),
        ]
    );
    let j = as_json(&h);
    assert_eq!(j["gaps"], json!([]));
    let (first, second) = (&j["events"][0]["connection"], &j["events"][3]["connection"]);
    assert_eq!(first["process"], j["process"][0]["process"]);
    assert_eq!(first["process"]["executable_text"], "/opt/tools/bin/node");
    assert_eq!(
        second["process"],
        j["events"][2]["program_start"]["process"]
    );
    assert_eq!(second["direction"], "out");
    assert_eq!(second["remote_port"], 443);
    assert_eq!(second["remote_name_text"], "www.example.com");
}

#[test]
fn a_connection_of_a_process_outside_the_tree_or_of_a_later_one_with_its_pid_is_not_listed() {
    let log = Log::proven("connections-outside");
    log.write(
        F1,
        &[
            attached(true),
            shell(),
            node(),
            connection(1, 300, 100, "198.51.100.1"),
            connection(2, 999, 50, "198.51.100.2"),
            // The pid of the process again, after it ended.
            exec(3, 400, 600, "/usr/bin/true").started(T3).line(),
            connection(3, 400, 600, "198.51.100.3"),
        ],
    );
    let h = read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap();
    assert_eq!(event_tags(&h), []);
    assert_eq!(as_json(&h)["gaps"], json!([]));
}

#[test]
fn connections_lost_inside_what_was_read_are_a_gap_and_no_restart_of_the_collector() {
    let of = |seq| connection(seq, 400, 200, "198.51.100.7");
    let marker = || r#"{"unreadable":true}"#.to_string();
    let lost = json!(["connections_lost"]);
    let cases: [(&str, Vec<String>, Value); 10] = [
        ("none", vec![started(4), of(5), of(6)], json!([])),
        ("mark", vec![of(5), connections_lost(), of(6)], lost.clone()),
        ("numbers", vec![of(5), of(7)], lost.clone()),
        ("after-start", vec![started(4), of(6)], lost.clone()),
        ("began-again", vec![of(5), started(0), of(1)], lost.clone()),
        ("fell", vec![of(5), of(1)], lost.clone()),
        ("repeated", vec![of(5), of(5)], lost.clone()),
        ("went", vec![of(5), attached(false)], lost.clone()),
        ("another", vec![of(5), attached(true)], lost),
        // The marker stands for a line of the sensor's, never for a connection.
        (
            "marker",
            vec![of(5), marker(), of(7)],
            json!(["lines_not_read", "connections_lost"]),
        ),
    ];
    for (tag, lines, gaps) in cases {
        let log = Log::proven(&format!("connections-{tag}"));
        let made = file_create(1, 400, Some(200), "/opt/tools/bin/node", "/Users/example/a");
        let lines = [vec![attached(true), shell(), node()], lines, vec![made]].concat();
        log.write(F1, &lines);
        let h = read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap();
        assert_eq!(as_json(&h)["gaps"], gaps, "{tag}");
        // What stands after the loss is still listed.
        assert_eq!(event_tags(&h).last().unwrap().0, "file", "{tag}");
    }
}

#[test]
fn connections_lost_before_the_process_or_in_another_run_are_no_gap_of_its_answer() {
    let log = Log::proven("connections-lost-before");
    log.write(F1, &[attached(true), shell(), connections_lost(), node()]);
    let j = as_json(&read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap());
    assert_eq!(j["gaps"], json!([]));
}

#[test]
fn an_answer_names_what_nothing_recorded_and_connections_only_as_the_log_tells() {
    let always = ["file_reads", "file_writes_in_place", "file_deletions"];
    let none = Some("connections");
    let of = || connection(5, 400, 200, "198.51.100.7");
    let plain = || vec![shell(), node()];
    // The lines of the run, whether its first file was removed, and what is said of connections.
    let cases: [(&str, Vec<String>, bool, Option<&str>); 11] = [
        ("no-writer", plain(), false, none),
        ("no-line", plain(), true, none),
        ("before", vec![attached(true), shell(), node()], false, None),
        (
            "before-cut",
            vec![attached(true), shell(), node()],
            true,
            None,
        ),
        (
            "went-before",
            vec![attached(false), shell(), node()],
            true,
            none,
        ),
        (
            "came-later",
            vec![shell(), node(), attached(true), of()],
            false,
            none,
        ),
        // Whether another was there before it, the log does not tell.
        (
            "came-later-cut",
            vec![shell(), node(), attached(true), of()],
            true,
            none,
        ),
        (
            "went",
            vec![attached(true), shell(), node(), of(), attached(false)],
            false,
            none,
        ),
        // The line that a writer came has left the log.
        ("only-connection", vec![shell(), node(), of()], true, None),
        ("only-earlier", vec![of(), shell(), node()], true, None),
        (
            "only-mark",
            vec![shell(), node(), connections_lost()],
            true,
            None,
        ),
    ];
    for (tag, lines, cut, connections) in cases {
        let log = Log::new(&format!("not-recorded-{tag}"));
        log.write(F2, &lines);
        if cut {
            let notes = log.root.join(files::LOG).join(files::REMOVED);
            std::fs::write(notes, format!("1791072000 {F1} 100 age\n")).unwrap();
        }
        let j = as_json(&read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap());
        let said: Vec<_> = always.into_iter().chain(connections).collect();
        assert_eq!(j["not_recorded"], json!(said), "{tag}");
    }
}

#[test]
fn a_writer_of_connections_in_another_run_says_nothing_of_this_one() {
    let log = Log::new("not-recorded-runs");
    log.write(F1, &[attached(true), shell()]);
    log.write(RUN2_F1, &[shell(), node()]);
    let run2 = 20_261_004_040_000;
    let j = as_json(&read(&args_instance(&log.root, run2, 400, 200), NOW).unwrap());
    assert!((j["not_recorded"].as_array().unwrap()).contains(&json!("connections")));
}

#[test]
fn an_answer_about_a_path_names_reads_as_not_recorded_also_when_it_lists_nothing() {
    let log = Log::new("path-not-recorded");
    log.write(F1, &[file_create(1, 500, Some(300), "/bin/sh", "/a/b")]);
    for asked in ["/a/b", "/a/c"] {
        let j = as_json(&read(&args_path(&log.root, asked), NOW).unwrap());
        let said = json!(["file_reads", "file_writes_in_place", "file_deletions"]);
        assert_eq!(j["not_recorded"], said, "{asked}");
    }
}

#[test]
fn the_limits_of_events_and_of_bytes_cut_connections_as_they_cut_file_events() {
    let log = Log::new("connections-limit");
    let of = |seq| connection(seq, 400, 200, "198.51.100.7");
    log.write(F1, &[attached(true), shell(), node(), of(1), of(2), of(3)]);
    let args = args_instance(&log.root, RUN1, 400, 200);
    let line = of(1).len() + 1;
    for (limit, bytes, listed, cut) in [
        (2, matches::BYTES, 2, json!("limit")),
        (100, line + 1, 2, json!("limit")),
        (100, line, 1, json!("limit")),
        (3, matches::BYTES, 3, Value::Null),
    ] {
        let h = read_with(&args, NOW, limit, bytes, None).unwrap();
        assert_eq!(h.events.len(), listed, "{limit} {bytes}");
        assert_eq!(as_json(&h)["cut"], cut, "{limit} {bytes}");
    }
}

#[test]
fn earlier_images_are_not_known_only_where_a_missed_exec_could_hide_them() {
    let log = Log::new("earlier-images");
    log.write(
        F1,
        &[exec(1, 400, 200, "/opt/tools/bin/node")
            .time(T1)
            .started(T1)
            .line()],
    );
    let j = as_json(&read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap());
    assert_eq!(j["gaps"], json!(["earlier_images_not_known"]));

    // A replaced image named above the process's own version is out of order: nothing is known.
    let above = Log::new("earlier-images-above");
    above.write(
        F1,
        &[exec(1, 400, 200, "/opt/tools/bin/node")
            .before("/bin/zsh", 250)
            .line()],
    );
    let j = as_json(&read(&args_instance(&above.root, RUN1, 400, 200), NOW).unwrap());
    assert_eq!(j["gaps"], json!(["earlier_images_not_known"]));

    // After a restart the versions before it prove nothing: a fork above what the new segment
    // proves is known to be one, and before it proves anything none is.
    for (tag, second, gaps) in [
        ("proven", 200, json!([])),
        ("unproven", 210, json!(["earlier_images_not_known"])),
    ] {
        let restarted = Log::new(&format!("earlier-images-restarted-{tag}"));
        restarted.write(
            F1,
            &[
                exec(5, 300, 900, "/bin/zsh").line(),
                exec(1, 300, 200, "/bin/zsh").line(),
                exec(2, 300, 220, "/bin/zsh")
                    .before("/bin/zsh", second)
                    .line(),
                exec(3, 400, 260, "/opt/tools/bin/node")
                    .before("/bin/zsh", 250)
                    .by(300, 220)
                    .line(),
            ],
        );
        let j = as_json(&read(&args_instance(&restarted.root, RUN1, 400, 260), NOW).unwrap());
        assert_eq!(j["gaps"], gaps, "{tag}");
    }
}

#[test]
fn removed_log_file_inside_read_span_marks_log_files_removed() {
    let log = Log::proven("removed-files");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
        ],
    );
    log.write(F3, &[exec(3, 500, 300, "/bin/sh").by(400, 200).line()]);
    log.write_raw(
        files::REMOVED,
        &format!("1791072050 {F2} 4096 cap\n1791072050 {RUN2_F1} 4096 cap\n"),
    );
    let j = as_json(&read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap());
    assert_eq!(j["gaps"], json!(["log_files_removed"]));

    // An empty file removed lost nothing.
    log.write_raw(files::REMOVED, &format!("1791072050 {F2} 0 cap\n"));
    let j = as_json(&read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap());
    assert_eq!(j["gaps"], json!([]));
}

#[test]
fn removed_file_note_when_stopping_in_first_file_does_not_panic() {
    let log = Log::proven("removed-first-file");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
            exec(3, 500, 300, "/bin/sh").by(400, 200).line(),
            exec(4, 600, 400, "/usr/bin/true").by(400, 200).line(),
        ],
    );
    log.write_raw(files::REMOVED, &format!("1791072050 {F2} 4096 cap\n"));
    let h = read_with(
        &args_instance(&log.root, RUN1, 400, 200),
        NOW,
        1,
        matches::BYTES,
        None,
    )
    .unwrap();
    let j = as_json(&h);
    assert_eq!(j["cut"], "limit");
    assert_eq!(j["gaps"], json!([]));
    assert_eq!(event_tags(&h), vec![("start", "/bin/sh".into())]);
}

#[test]
fn multiple_images_and_descendant_exec_in_place_after_parent_exit_stay_in_tree() {
    let log = Log::proven("multi-image");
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
    let h = read(&args_instance(&log.root, RUN1, 400, 210), NOW).unwrap();
    let j = as_json(&h);
    assert_eq!(j["gaps"], json!([]));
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
fn split_line_across_files_is_joined_and_byte_limit_cuts_after_first_event() {
    let log = Log::proven("split-bytes");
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
    let h = read_with(
        &args_instance(&log.root, RUN1, 400, 200),
        NOW,
        100,
        64,
        None,
    )
    .unwrap();
    assert_eq!(event_tags(&h), vec![("start", "/bin/sh".into())]);
    assert_eq!(as_json(&h)["cut"], "limit");
    assert_eq!(as_json(&h)["gaps"], json!([]));
}

#[test]
fn time_limit_reached_in_second_pass_cuts_answer_with_time_limit() {
    let log = Log::proven("pass2-time-limit");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
            exec(3, 500, 300, "/bin/sh").by(400, 200).line(),
        ],
    );
    let args = args_instance(&log.root, RUN1, 400, 200);
    let h = read_deadlines(
        &args,
        NOW,
        (100, matches::BYTES),
        (None, Some(Instant::now())),
    )
    .unwrap();
    let j = as_json(&h);
    assert_eq!(j["empty_reason"], Value::Null);
    assert_eq!(j["cut"], "time_limit");
    assert_eq!(j["events"], json!([]));
    assert_eq!(j["gaps"], json!([]));
    assert_eq!(
        j["process"][0]["process"]["executable_text"],
        "/opt/tools/bin/node"
    );
}

#[test]
fn no_event_log_returns_no_event_log() {
    let empty_dir = Scratch::new("history-no-log");
    let h = read(&args_pid(&empty_dir, 400, T1_MICROS), NOW).unwrap();
    assert_eq!((h.format, h.answered_at), (1, NOW));
    let j = as_json(&h);
    assert_eq!(j["empty_reason"], "no_event_log");
    assert_eq!(j["gaps"], json!([]));

    // Installed, with no log folder.
    let log = Log::new("no-log-folder");
    std::fs::remove_dir(log.root.join(files::LOG)).unwrap();
    let j = as_json(&read(&args_pid(&log.root, 400, T1_MICROS), NOW).unwrap());
    assert_eq!(j["empty_reason"], "no_event_log");

    // A log folder that cannot be listed is a failed reading, never no log.
    std::fs::write(log.root.join(files::LOG), "").unwrap();
    assert!(read(&args_pid(&log.root, 400, T1_MICROS), NOW).is_err());
}

#[test]
fn reading_past_the_time_limit_before_the_process_is_found_returns_not_read_in_time() {
    let log = Log::new("locate-timeout");
    log.write(F1, &[exec(1, 400, 200, "/opt/tools/bin/node").line()]);
    let h = read_with(
        &args_instance(&log.root, RUN1, 400, 200),
        NOW,
        100,
        matches::BYTES,
        Some(Duration::ZERO),
    )
    .unwrap();
    assert_eq!(as_json(&h)["empty_reason"], "not_read_in_time");
}

#[test]
fn log_beginning_after_started_returns_log_begins_after() {
    let log = Log::new("empty-after");
    log.write(
        F1,
        &[exec(1, 300, 100, "/bin/zsh").time(T2).started(T2).line()],
    );
    let j = as_json(&read(&args_pid(&log.root, 400, T0_MICROS), NOW).unwrap());
    assert_eq!(j["empty_reason"], "log_begins_after");
}

#[test]
fn absent_process_returns_process_not_in_log() {
    let log = Log::new("empty-absent");
    log.write(
        F1,
        &[exec(1, 300, 100, "/bin/zsh").time(T2).started(T2).line()],
    );
    let j = as_json(&read(&args_pid(&log.root, 400, T1_MICROS + 5_000_000), NOW).unwrap());
    assert_eq!(j["empty_reason"], "process_not_in_log");
}

#[test]
fn one_process_is_never_joined_across_a_restart_of_the_collector() {
    let log = Log::new("ambiguous-runs");
    log.write(F1, &[exec(1, 400, 200, "/bin/sh").line()]);
    log.write(RUN2_F1, &[exec(1, 400, 200, "/bin/sh").line()]);
    let j = as_json(&read(&args_pid(&log.root, 400, T1_MICROS), NOW).unwrap());
    assert_eq!(j["empty_reason"], "process_ambiguous");

    // A fall of the numbering inside one run is a restart too: the images are not linked.
    let fall = Log::new("ambiguous-seq-fall");
    fall.write(
        F1,
        &[
            exec(1, 400, 200, "/bin/sh").line(),
            exec(1, 400, 210, "/bin/zsh").before("/bin/sh", 200).line(),
        ],
    );
    let j = as_json(&read(&args_pid(&fall.root, 400, T1_MICROS), NOW).unwrap());
    assert_eq!(j["empty_reason"], "process_ambiguous");

    // One instance on both sides of it names two processes.
    let twice = Log::new("instance-twice");
    twice.write(
        F1,
        &[
            exec(1, 400, 200, "/bin/sh").line(),
            exec(1, 400, 200, "/bin/sh").line(),
        ],
    );
    let j = as_json(&read(&args_instance(&twice.root, RUN1, 400, 200), NOW).unwrap());
    assert_eq!(j["empty_reason"], "process_ambiguous");
}

#[test]
fn an_instance_walks_back_only_to_images_of_lower_pid_versions() {
    // The image replaced names version 210, which an earlier start of the pid has: not linked.
    let higher = Log::new("walk-back-higher");
    higher.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 210, "/opt/tools/bin/other")
                .by(300, 100)
                .started(T0)
                .line(),
            exec(3, 400, 200, "/opt/tools/bin/node")
                .before("/opt/tools/bin/other", 210)
                .by(300, 100)
                .line(),
        ],
    );
    let j = as_json(&read(&args_instance(&higher.root, RUN1, 400, 200), NOW).unwrap());
    assert_eq!(
        j["process"][0]["process"]["executable_text"],
        "/opt/tools/bin/node"
    );

    // An image that names itself as the one it replaced ends the walk back.
    let itself = Log::new("walk-back-itself");
    itself.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node")
                .before("/bin/zsh", 200)
                .by(300, 100)
                .line(),
            exec(3, 400, 210, "/opt/tools/bin/worker")
                .before("/opt/tools/bin/node", 200)
                .by(300, 100)
                .line(),
        ],
    );
    let h = read_with(
        &args_instance(&itself.root, RUN1, 400, 210),
        NOW,
        100,
        matches::BYTES,
        Some(Duration::from_secs(2)),
    )
    .unwrap();
    assert_eq!(
        as_json(&h)["process"][0]["process"]["executable_text"],
        "/opt/tools/bin/node"
    );
}

#[test]
fn the_byte_limit_counts_each_listed_line_with_its_newline() {
    let start = exec(3, 500, 300, "/bin/sh").by(400, 200).line();
    let file = file_create(1, 400, Some(200), "/opt/tools/bin/node", "/Users/example/a");
    let image = exec(4, 400, 210, "/opt/tools/bin/worker")
        .before("/opt/tools/bin/node", 200)
        .by(300, 100)
        .line();
    let image_first = exec(3, 400, 210, "/opt/tools/bin/worker")
        .before("/opt/tools/bin/node", 200)
        .by(300, 100)
        .line();
    let start_after = exec(4, 500, 300, "/bin/sh").by(400, 210).line();
    let file_after = file_create(
        1,
        400,
        Some(210),
        "/opt/tools/bin/worker",
        "/Users/example/a",
    );
    // Two lines listed fill the limit exactly; the third is where the answer stops.
    let cases = [
        ("bytes-start", [&start, &file, &image], (2, 1)),
        ("bytes-file", [&file, &start, &image], (2, 1)),
        (
            "bytes-image",
            [&image_first, &start_after, &file_after],
            (1, 2),
        ),
    ];
    for (tag, [one, two, three], listed) in cases {
        let log = Log::new(tag);
        log.write(
            F1,
            &[
                exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
                exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
                one.clone(),
                two.clone(),
                three.clone(),
            ],
        );
        let h = read_with(
            &args_instance(&log.root, RUN1, 400, 200),
            NOW,
            100,
            one.len() + 1 + two.len() + 1,
            None,
        )
        .unwrap();
        assert_eq!((h.events.len(), h.process.len()), listed, "{tag}");
        assert_eq!(as_json(&h)["cut"], "limit", "{tag}");
    }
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
fn instance_of_earlier_image_of_ambiguous_process_is_ambiguous() {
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
        as_json(&read(&args_pid(&log.root, 400, T1_MICROS), NOW).unwrap())["empty_reason"],
        "process_ambiguous"
    );
    assert_eq!(
        as_json(&read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap())["empty_reason"],
        "process_ambiguous"
    );
    assert_eq!(
        as_json(&read(&args_instance(&log.root, RUN1, 400, 210), NOW).unwrap())["empty_reason"],
        "process_ambiguous"
    );
}

#[test]
fn disagreeing_start_time_between_linked_images_is_ambiguous() {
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

#[test]
fn child_forked_before_its_parent_first_exec_is_in_the_tree_whatever_the_order_of_lines() {
    let log = Log::proven("fork-before-exec");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
            // 500 forked 600 before its own first exec, so 600 names (500, 300) as its parent.
            exec(3, 600, 302, "/usr/bin/curl").by(500, 300).line(),
            file_create(1, 600, Some(302), "/usr/bin/curl", "/Users/example/fetched"),
            // Only this line shows that (500, 300) is a child of the process.
            exec(4, 500, 303, "/bin/sh")
                .before("/opt/tools/bin/node", 300)
                .by(400, 200)
                .line(),
            exec(5, 700, 305, "/usr/bin/tar").by(600, 302).line(),
        ],
    );
    let h = read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap();
    assert_eq!(as_json(&h)["gaps"], json!([]));
    assert_eq!(
        event_tags(&h),
        vec![
            ("start", "/usr/bin/curl".into()),
            ("file", "/Users/example/fetched".into()),
            ("start", "/bin/sh".into()),
            ("start", "/usr/bin/tar".into()),
        ]
    );
}

#[test]
fn lines_written_between_the_two_passes_are_left_to_a_later_answer() {
    let log = Log::proven("grows-between-passes");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
        ],
    );
    let path = log.root.join(files::LOG).join(F1);
    let later = [
        exec(3, 500, 300, "/bin/sh").by(400, 200).line(),
        file_create(1, 500, Some(300), "/bin/sh", "/Users/example/late"),
        exec(4, 600, 301, "/usr/bin/true").by(500, 300).line(),
    ]
    .join("\n")
        + "\n";
    BETWEEN_PASSES.with(|b| {
        *b.borrow_mut() = Some(Box::new(move || {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
            f.write_all(later.as_bytes()).unwrap();
        }));
    });
    let j = as_json(&read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap());
    assert_eq!(j["events"], json!([]));
    assert_eq!(j["gaps"], json!([]));
    assert_eq!(j["cut"], Value::Null);
}

#[test]
fn child_naming_no_pid_version_for_the_image_it_replaced_marks_membership_not_known() {
    let log = Log::proven("child-no-before-version");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
            exec(3, 500, 300, "/bin/sh")
                .by(400, 200)
                .no_before_version()
                .line(),
        ],
    );
    let h = read(&args_instance(&log.root, RUN1, 400, 200), NOW).unwrap();
    assert_eq!(event_tags(&h), vec![("start", "/bin/sh".into())]);
    assert_eq!(as_json(&h)["gaps"], json!(["membership_not_known"]));
}

#[test]
fn loss_just_before_the_line_that_reaches_the_limit_is_in_gaps() {
    let lost_file = Log::proven("loss-at-limit-file");
    lost_file.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
            file_create(1, 400, Some(200), "/opt/tools/bin/node", "/Users/example/1"),
            file_create(2, 400, Some(200), "/opt/tools/bin/node", "/Users/example/2"),
            // File event 3 was lost; 4 is the line the limit stops at.
            file_create(4, 400, Some(200), "/opt/tools/bin/node", "/Users/example/4"),
        ],
    );
    let h = read_with(
        &args_instance(&lost_file.root, RUN1, 400, 200),
        NOW,
        2,
        matches::BYTES,
        None,
    )
    .unwrap();
    assert_eq!(as_json(&h)["cut"], "limit");
    assert_eq!(as_json(&h)["gaps"], json!(["file_events_lost"]));
    assert_eq!(h.events.len(), 2);

    let lost_start = Log::proven("loss-at-limit-start");
    lost_start.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/zsh").time(T0).started(T0).line(),
            exec(2, 400, 200, "/opt/tools/bin/node").by(300, 100).line(),
            exec(3, 500, 300, "/bin/sh").by(400, 200).line(),
            exec(4, 600, 301, "/bin/sh").by(400, 200).line(),
            // Program start 5 was lost; 6 is the line the limit stops at.
            exec(6, 700, 302, "/bin/sh").by(400, 200).line(),
        ],
    );
    let h = read_with(
        &args_instance(&lost_start.root, RUN1, 400, 200),
        NOW,
        2,
        matches::BYTES,
        None,
    )
    .unwrap();
    assert_eq!(as_json(&h)["cut"], "limit");
    assert_eq!(as_json(&h)["gaps"], json!(["program_starts_lost"]));
    assert_eq!(h.events.len(), 2);
}

fn args_path(root: &Path, path: &str) -> HistoryArgs {
    HistoryArgs {
        target: Target::Path(path.to_string()),
        system_root: root.to_path_buf(),
        form: answer::Form::Json,
    }
}

fn listed_paths(h: &v1::History) -> Vec<String> {
    event_tags(h).into_iter().map(|(_, path)| path).collect()
}

const HOOK: &str = "/Users/example/dev/tool/.git/hooks/pre-commit";

#[test]
fn who_created_changed_and_renamed_a_file_is_listed_with_its_actor_and_no_other_file_is() {
    let log = Log::new("path-actors");
    let changed = format!(
        r#"{{"schema_version":1,"seq_num":1,"time":"{T3}","process":{{"executable":{{"path":"/usr/bin/xattr"}},"audit_token":{{"pid":502,"pidversion":302,"euid":501}},"start_time":"{T1}"}},"event":{{"deleteextattr":{{"target":"{HOOK}","extattr":"com.apple.quarantine"}}}}}}"#
    );
    log.write(
        F1,
        &[
            exec(1, 500, 300, "/bin/sh").line(),
            file_create(1, 500, Some(300), "/bin/sh", HOOK),
            file_create(2, 500, Some(300), "/bin/sh", "/Users/example/other"),
            file_rename(1, 501, 301, "/bin/mv", "/Users/example/new", HOOK),
            changed,
        ],
    );
    let h = read(&args_path(&log.root, HOOK), NOW).unwrap();
    let j = as_json(&h);
    let who: Vec<_> = (j["events"].as_array().unwrap().iter())
        .map(|e| {
            let e = &e["file_event"];
            assert_eq!(e["path_text"], HOOK);
            (e["action"].clone(), e["instigator"]["instance"].clone())
        })
        .collect();
    let by = |pid, version| json!(instance(Some(RUN1), Some(pid), Some(version)).unwrap());
    assert_eq!(
        who,
        [
            (json!("create"), by(500, 300)),
            (json!("rename"), by(501, 301)),
            (json!("deleteextattr"), by(502, 302)),
        ]
    );
    assert_eq!(j["gaps"], json!([]));
    assert_eq!(j["cut"], Value::Null);
    assert_eq!(j["empty_reason"], Value::Null);
    assert_eq!((&j["process"], &j["ancestors"]), (&json!([]), &json!([])));
}

#[test]
fn a_file_beneath_a_named_folder_is_listed_and_one_that_shares_only_letters_is_not() {
    let log = Log::new("path-beneath");
    log.write(
        F1,
        &[
            file_create(1, 500, Some(300), "/bin/sh", "/a/b/c/d"),
            file_create(2, 500, Some(300), "/bin/sh", "/a/bc"),
            file_create(3, 500, Some(300), "/bin/sh", "/x/a/b"),
        ],
    );
    for asked in ["/a/b", "/a/b/"] {
        let h = read(&args_path(&log.root, asked), NOW).unwrap();
        assert_eq!(listed_paths(&h), ["/a/b/c/d"], "{asked}");
    }
    let all = read(&args_path(&log.root, "/"), NOW).unwrap();
    assert_eq!(all.events.len(), 3);
}

#[test]
fn a_path_through_a_link_every_mac_has_finds_what_the_log_holds_under_private_and_back() {
    let log = Log::new("path-private");
    let create = |seq, path| file_create(seq, 500, Some(300), "/bin/sh", path);
    log.write(
        F1,
        &[
            create(1, "/private/etc/crontab"),
            create(2, "/private/etcetera/crontab"),
            create(3, "/var/at/tabs/example"),
            file_rename(1, 501, 301, "/bin/mv", "/private/tmp/new", "/a/b"),
            create(4, "/private/other/x"),
        ],
    );
    let cases: [(&str, &[&str]); 9] = [
        ("/etc/crontab", &["/private/etc/crontab"]),
        ("/private/etc/crontab", &["/private/etc/crontab"]),
        ("/etc", &["/private/etc/crontab"]),
        ("/private/etc", &["/private/etc/crontab"]),
        ("/private/var/at/tabs", &["/var/at/tabs/example"]),
        ("/tmp/new", &["/a/b"]),
        ("/etcetera", &[]),
        ("/other", &[]),
        (
            "/private",
            &[
                "/private/etc/crontab",
                "/private/etcetera/crontab",
                "/a/b",
                "/private/other/x",
            ],
        ),
    ];
    for (asked, listed) in cases {
        let h = read(&args_path(&log.root, asked), NOW).unwrap();
        assert_eq!(listed_paths(&h), listed, "{asked}");
    }
}

#[test]
fn a_rename_is_listed_by_its_source_and_by_its_destination() {
    let log = Log::new("path-rename");
    log.write(
        F1,
        &[file_rename(1, 501, 301, "/bin/mv", "/a/from", "/b/to")],
    );
    for asked in ["/a/from", "/b/to", "/a"] {
        let h = read(&args_path(&log.root, asked), NOW).unwrap();
        assert_eq!(listed_paths(&h), ["/b/to"], "{asked}");
    }
}

#[test]
fn a_path_the_log_does_not_hold_says_so_beside_what_may_have_been_missed() {
    let log = Log::new("path-absent");
    log.write(F1, &[file_create(1, 500, Some(300), "/bin/sh", "/a/b")]);
    let j = as_json(&read(&args_path(&log.root, "/a/c"), NOW).unwrap());
    assert_eq!(j["empty_reason"], "path_not_in_log");
    assert_eq!((&j["events"], &j["gaps"]), (&json!([]), &json!([])));

    std::fs::write(
        log.root.join(files::COLLECTS),
        r#"["/usr/bin/eslogger","exec"]"#,
    )
    .unwrap();
    let j = as_json(&read(&args_path(&log.root, "/a/c"), NOW).unwrap());
    assert_eq!(j["empty_reason"], "path_not_in_log");
    assert_eq!(j["gaps"], json!(["file_events_not_collected"]));

    // Time running out is no answer that the log holds nothing.
    let args = args_path(&log.root, "/a/c");
    let within = Some(Duration::ZERO);
    let h = read_with(&args, NOW, 100, matches::BYTES, within).unwrap();
    assert_eq!(as_json(&h)["empty_reason"], "not_read_in_time");
}

#[test]
fn an_answer_about_a_path_cut_by_a_limit_keeps_the_latest_events_in_log_order() {
    let log = Log::new("path-latest");
    let create = |seq| {
        let path = format!("/a/{seq}");
        file_create(seq, 500, Some(300), "/bin/sh", &path)
    };
    log.write(F1, &[create(1), create(2)]);
    log.write(F2, &[create(3), create(4), create(5)]);
    log.write(F3, &[create(6)]);
    let (args, line) = (args_path(&log.root, "/a"), create(1).len() + 1);
    let cases = [
        (
            3,
            matches::BYTES,
            vec!["/a/4", "/a/5", "/a/6"],
            json!("limit"),
        ),
        // The line that reaches the limit of bytes is still listed.
        (100, line + 1, vec!["/a/5", "/a/6"], json!("limit")),
        (100, 2 * line, vec!["/a/5", "/a/6"], json!("limit")),
        (
            4,
            matches::BYTES,
            vec!["/a/3", "/a/4", "/a/5", "/a/6"],
            json!("limit"),
        ),
        (
            6,
            matches::BYTES,
            vec!["/a/1", "/a/2", "/a/3", "/a/4", "/a/5", "/a/6"],
            Value::Null,
        ),
    ];
    for (limit, bytes, listed, cut) in cases {
        let h = read_with(&args, NOW, limit, bytes, None).unwrap();
        assert_eq!(listed_paths(&h), listed, "{limit} {bytes}");
        assert_eq!(as_json(&h)["cut"], cut, "{limit} {bytes}");
        assert_eq!(as_json(&h)["gaps"], json!([]));
    }
}

#[test]
fn losses_anywhere_in_the_log_read_are_in_the_gaps_of_an_answer_about_a_path() {
    let create = |seq| file_create(seq, 500, Some(300), "/bin/sh", "/a/b");
    let marker = || r#"{"unreadable":true}"#.to_string();
    let gaps = |tag: &str, written: &[(&str, Vec<String>)]| {
        let log = Log::new(tag);
        for (name, lines) in written {
            log.write(name, lines);
        }
        as_json(&read(&args_path(&log.root, "/a/b"), NOW).unwrap())["gaps"].clone()
    };
    let lost = json!(["file_events_lost"]);
    assert_eq!(gaps("path-lost", &[(F1, vec![create(1), create(3)])]), lost);
    let across = [(F1, vec![create(1)]), (F2, vec![create(3)])];
    assert_eq!(gaps("path-lost-across", &across), lost);
    // The marker stands for the event missing.
    let marked = [(F1, vec![create(1), marker()]), (F2, vec![create(3)])];
    assert_eq!(gaps("path-marked", &marked), json!(["lines_not_read"]));
    let more = [(F1, vec![create(1), marker()]), (F2, vec![create(4)])];
    assert_eq!(
        gaps("path-marked-lost", &more),
        json!(["file_events_lost", "lines_not_read"])
    );
    let restarted = json!(["collector_restarted"]);
    let runs = [(F1, vec![create(7)]), (RUN2_F1, vec![create(9)])];
    assert_eq!(gaps("path-runs", &runs), restarted);
    let fell = [(F1, vec![create(7), create(1), create(2)])];
    assert_eq!(gaps("path-fell", &fell), restarted);
}

#[test]
fn an_answer_about_a_path_names_a_log_file_removed_only_after_the_first_one_read() {
    let log = Log::new("path-removed");
    let note = |name: &str| {
        let notes = log.root.join(files::LOG).join(files::REMOVED);
        std::fs::write(notes, format!("1791072000 {name} 100 cap\n")).unwrap();
        as_json(&read(&args_path(&log.root, "/a/b"), NOW).unwrap())["gaps"].clone()
    };
    log.write(F2, &[file_create(1, 500, Some(300), "/bin/sh", "/a/b")]);
    assert_eq!(note(F1), json!([]));
    assert_eq!(note(F3), json!(["log_files_removed"]));
}

#[test]
fn an_event_split_across_two_log_files_is_listed_once_for_its_path() {
    let log = Log::new("path-split");
    let line = file_create(1, 500, Some(300), "/bin/sh", "/a/b");
    let next = file_create(2, 500, Some(300), "/bin/sh", "/a/c");
    let (head, tail) = line.split_at(line.len() / 2);
    log.write_raw(F1, head);
    log.write_raw(F2, &format!("{tail}\n{next}\n"));
    let h = read(&args_path(&log.root, "/a"), NOW).unwrap();
    assert_eq!(listed_paths(&h), ["/a/b", "/a/c"]);
    assert_eq!(as_json(&h)["gaps"], json!([]));
}

#[test]
fn a_path_as_the_core_prints_it_asks_for_the_same_file() {
    // A backslash, a direction control and a name that holds the printed form of one.
    for raw in ["/a/b\\c", "/a/b\u{202e}c", "/a/b\\u{202e}c", "/a/b"] {
        let printed = crate::escaped::whole(raw);
        let words = ["--path".to_string(), printed].into_iter();
        let asked = parse(words, &mut answer::Options::default()).unwrap();
        assert_eq!(asked.target, Target::Path(raw.to_string()));
    }
}

#[test]
fn a_path_beside_a_process_or_not_absolute_is_a_misuse() {
    let target = |words: &[&str]| {
        let words = words.iter().map(|w| (*w).to_string());
        parse(words, &mut answer::Options::default()).map(|a| a.target)
    };
    assert_eq!(
        target(&["--path", "/a/b"]),
        Ok(Target::Path("/a/b".to_string()))
    );
    assert!(target(&["--path", "/a/b", "--instance", "p0"]).is_err());
    assert!(target(&["--path", "/a/b", "--pid", "4", "--started", "1"]).is_err());
    assert!(target(&["--path", "a/b"]).is_err());
    assert!(target(&["--path", "~/b"]).is_err());
}
