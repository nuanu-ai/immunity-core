//! Promises of the ancestor chain (`ancestors.rs`), on invented lines of the collector's format.

use super::*;
use crate::common::Scratch;
use std::path::PathBuf;

const T0: &str = "2026-10-04T00:00:01.000000Z";
const T0_MICROS: i64 = 1_791_072_001_000_000;
const T0_PLUS_HALF: &str = "2026-10-04T00:00:01.500000Z";
const T0_PLUS_TWO: &str = "2026-10-04T00:00:03.000000Z";

const F1: &str = "exec-20261004T000000-20261004T000000.jsonl";
const F2: &str = "exec-20261004T000000-20261004T010000.jsonl";
const F3: &str = "exec-20261004T000000-20261004T020000.jsonl";
const F4: &str = "exec-20261004T000000-20261004T030000.jsonl";
const RUN2: &str = "exec-20261004T040000-20261004T040000.jsonl";

#[derive(Clone)]
struct S {
    seq: u64,
    pid: i64,
    version: Option<i64>,
    before: &'static str,
    before_version: i64,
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
        before_version: version.saturating_sub(1),
        started: T0,
        image,
        args: vec![image.rsplit('/').next().unwrap().to_string()],
        parent: None,
        ppid: 1,
    }
}

impl S {
    fn by(mut self, pid: i64, version: i64) -> S {
        self.parent = Some((pid, version));
        self.ppid = pid;
        self
    }

    fn args(mut self, args: &[&str]) -> S {
        self.args = args.iter().map(|s| (*s).to_string()).collect();
        self
    }

    fn started(mut self, at: &'static str) -> S {
        self.started = at;
        self
    }

    fn before(mut self, image: &'static str, version: i64) -> S {
        self.before = image;
        self.before_version = version;
        self
    }

    fn line(&self) -> String {
        let args = serde_json::to_string(&self.args).unwrap();
        let target_token = match self.version {
            Some(v) => format!(r#"{{"pid":{},"euid":501,"pidversion":{v}}}"#, self.pid),
            None => format!(r#"{{"pid":{},"euid":501}}"#, self.pid),
        };
        let parent = match self.parent {
            Some((pid, version)) => format!(r#"{{"pid":{pid},"pidversion":{version}}}"#),
            None => "null".to_string(),
        };
        format!(
            r#"{{"schema_version":1,"version":10,"seq_num":{seq},"global_seq_num":{seq},"time":"2026-10-04T00:00:02.000002Z","process":{{"executable":{{"path":"{before}"}},"audit_token":{{"pid":{pid},"pidversion":{bv},"euid":501}},"start_time":"{st}"}},"event":{{"exec":{{"args":{args},"cwd":{{"path":"/Users/example/dev"}},"script":null,"target":{{"executable":{{"path":"{image}"}},"audit_token":{target_token},"start_time":"{st}","parent_audit_token":{parent},"responsible_audit_token":null,"ppid":{ppid},"signing_id":"com.example.tool","team_id":null,"is_platform_binary":false,"codesigning_flags":570522304}}}}}}}}"#,
            seq = self.seq,
            before = self.before,
            pid = self.pid,
            bv = self.before_version,
            st = self.started,
            image = self.image,
            ppid = self.ppid,
        )
    }
}

fn file_event_line(seq: u64) -> String {
    format!(
        r#"{{"schema_version":1,"seq_num":{seq},"time":"2026-10-04T00:00:02.000001Z","process":{{"executable":{{"path":"/usr/bin/touch"}},"audit_token":{{"pid":900,"pidversion":1,"euid":501}},"start_time":"{T0}"}},"event":{{"create":{{"destination":"/Users/example/tmp/a"}}}}}}"#
    )
}

struct Log {
    _dir: Scratch,
    root: PathBuf,
}

impl Log {
    fn new(tag: &str) -> Self {
        let dir = Scratch::new(&format!("ancestors-{tag}"));
        let root = dir.join("root");
        std::fs::create_dir_all(root.join(files::LOG)).unwrap();
        let plist = root.join(files::PLIST);
        std::fs::create_dir_all(plist.parent().unwrap()).unwrap();
        std::fs::write(&plist, "<plist/>").unwrap();
        std::fs::write(
            plist.with_file_name("ai.nuanu.immunity.core.event-filter.plist"),
            "<plist/>",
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

/// The chain the reading gives the process `pid` started at `T0`.
fn chain_of(root: &Path, pid: i32) -> Ancestry {
    read(root, &[(pid, T0_MICROS)], None)
        .remove(&(pid, T0_MICROS))
        .unwrap()
}

fn images(a: &Ancestry) -> Vec<&str> {
    a.chain.iter().map(|s| s.executable.as_str()).collect()
}

#[test]
fn a_chain_walks_nearest_first_across_files_up_to_launchd() {
    let log = Log::new("multi-file");
    log.write(
        F1,
        &[
            file_event_line(1),
            exec(
                1,
                300,
                100,
                "/Applications/Terminal.app/Contents/MacOS/Terminal",
            )
            .by(1, 1)
            .line(),
        ],
    );
    log.write(F2, &[exec(2, 350, 200, "/usr/bin/true").by(1, 1).line()]);
    log.write(
        F3,
        &[exec(3, 400, 300, "/bin/zsh")
            .by(300, 100)
            .args(&["-zsh", "-l"])
            .line()],
    );
    log.write(
        F4,
        &[exec(4, 500, 400, "/opt/tools/bin/node").by(400, 300).line()],
    );
    let a = chain_of(&log.root, 500);
    assert_eq!(
        images(&a),
        [
            "/bin/zsh",
            "/Applications/Terminal.app/Contents/MacOS/Terminal"
        ]
    );
    assert_eq!(a.chain[0].args, ["-zsh", "-l"]);
    assert_eq!(a.cause, Cause::ReachedLaunchd);
}

#[test]
fn a_reused_parent_pid_never_names_the_newcomer() {
    // The parent (400, 80) is older than the log, and pid 400 was used again at 150.
    let log = Log::new("reused-older");
    log.write(
        F1,
        &[
            exec(1, 400, 150, "/usr/bin/newcomer")
                .by(1, 1)
                .started(T0_PLUS_HALF)
                .line(),
            exec(2, 500, 200, "/opt/tools/bin/node").by(400, 80).line(),
        ],
    );
    let a = chain_of(&log.root, 500);
    assert!(a.chain.is_empty());
    assert_eq!(a.cause, Cause::ParentNotFound);

    // The parent (400, 120) started no program, and pid 400 was used again at 150.
    let log = Log::new("reused-within");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/usr/bin/true").by(1, 1).line(),
            exec(2, 400, 150, "/usr/bin/newcomer")
                .by(1, 1)
                .started(T0_PLUS_HALF)
                .line(),
            exec(3, 500, 200, "/opt/tools/bin/node").by(400, 120).line(),
        ],
    );
    let a = chain_of(&log.root, 500);
    assert!(a.chain.is_empty());
    assert_eq!(a.cause, Cause::ParentNotFound);
}

#[test]
fn a_parent_that_ran_another_program_before_the_child_started_its_own_is_shown_with_the_later_one()
{
    // sh forks 500, then runs python3; 500 starts node after that, so its line names python3.
    let log = Log::new("parent-exec-before");
    log.write(
        F1,
        &[
            exec(1, 400, 100, "/bin/sh").by(1, 1).line(),
            exec(2, 400, 105, "/usr/bin/python3")
                .by(1, 1)
                .before("/bin/sh", 100)
                .args(&["python3", "other.py"])
                .line(),
            exec(3, 500, 106, "/opt/tools/bin/node").by(400, 105).line(),
        ],
    );
    let a = chain_of(&log.root, 500);
    assert_eq!(images(&a), ["/usr/bin/python3"]);
    assert_eq!(a.chain[0].args, ["python3", "other.py"]);
    assert_eq!(a.cause, Cause::ReachedLaunchd);
}

#[test]
fn the_walk_goes_on_from_the_first_image_of_an_ancestor_that_replaced_its_program() {
    // zsh starts sh; zsh exits, so sh's later program, python3, names launchd as its parent.
    // python3's line names sh as the image it replaced, and the walk goes on from sh, the first
    // image of that process, whose parent is zsh.
    let log = Log::new("first-image");
    log.write(
        F1,
        &[
            exec(1, 300, 50, "/bin/zsh").by(1, 1).line(),
            exec(2, 400, 100, "/bin/sh").by(300, 50).line(),
            exec(3, 400, 105, "/usr/bin/python3")
                .by(1, 1)
                .before("/bin/sh", 100)
                .line(),
            exec(4, 500, 106, "/opt/tools/bin/node").by(400, 105).line(),
        ],
    );
    let a = chain_of(&log.root, 500);
    assert_eq!(images(&a), ["/usr/bin/python3", "/bin/zsh"]);
    assert_eq!(a.cause, Cause::ReachedLaunchd);
}

#[test]
fn a_line_split_across_rotated_files_is_joined() {
    let log = Log::new("split-line");
    let parent_line = exec(1, 400, 100, "/bin/zsh")
        .by(1, 1)
        .args(&["-zsh", "-c", "bg"])
        .line();
    let split = parent_line.len() / 2;
    let child_line = exec(2, 500, 200, "/opt/tools/bin/node").by(400, 100).line();
    log.write_raw(F1, &parent_line[..split]);
    log.write_raw(F2, &format!("{}\n{child_line}\n", &parent_line[split..]));
    let a = chain_of(&log.root, 500);
    assert_eq!(images(&a), ["/bin/zsh"]);
    assert_eq!(a.chain[0].args, ["-zsh", "-c", "bg"]);
}

#[test]
fn a_start_line_cut_between_two_files_is_read_once_and_the_next_file_goes_on_after_it() {
    let log = Log::new("cut-keyed");
    let parent_line = exec(1, 400, 100, "/bin/zsh").by(1, 1).line();
    // Cut where the piece at the head of the second file begins with the key of a program start
    // (`decode::keyed`) and is no line that can be decoded: read again by itself, it would end
    // the segment before the child.
    let split = parent_line.find(r#""global_seq_num":"#).unwrap();
    let child_line = exec(2, 500, 200, "/opt/tools/bin/node").by(400, 100).line();
    log.write_raw(F1, &parent_line[..split]);
    log.write_raw(F2, &format!("{}\n{child_line}\n", &parent_line[split..]));
    let a = chain_of(&log.root, 500);
    assert_eq!(images(&a), ["/bin/zsh"]);
    assert_eq!(a.cause, Cause::ReachedLaunchd);
}

#[test]
fn two_runs_with_the_same_pid_and_version_are_never_joined() {
    let log = Log::new("two-runs");
    log.write(F1, &[exec(1, 401, 9401, "/bin/zsh").by(1, 1).line()]);
    log.write(
        RUN2,
        &[
            exec(1, 300, 9000, "/usr/bin/true").by(1, 1).line(),
            exec(2, 500, 9500, "/opt/tools/bin/node")
                .by(401, 9401)
                .line(),
        ],
    );
    let a = chain_of(&log.root, 500);
    assert!(a.chain.is_empty());
    assert_eq!(a.cause, Cause::ParentNotFound);
}

#[test]
fn a_fall_of_the_sequence_number_inside_a_run_cuts_the_chain() {
    let log = Log::new("seq-fall");
    log.write(
        F1,
        &[
            exec(10, 401, 9401, "/bin/zsh").by(1, 1).line(),
            exec(1, 300, 9450, "/usr/bin/true").by(1, 1).line(),
            exec(2, 500, 9500, "/opt/tools/bin/node")
                .by(401, 9401)
                .line(),
        ],
    );
    let a = chain_of(&log.root, 500);
    assert!(a.chain.is_empty());
    assert_eq!(a.cause, Cause::ParentNotFound);
}

#[test]
fn a_process_is_named_by_its_first_image_and_one_that_could_be_two_gives_no_chain() {
    // 500 runs nohup, started by zsh, and then node, after zsh had exited: its parent is zsh.
    let log = Log::new("multi-exec");
    log.write(
        F1,
        &[
            exec(1, 400, 100, "/bin/zsh").by(1, 1).line(),
            exec(2, 500, 200, "/usr/bin/nohup").by(400, 100).line(),
            exec(3, 500, 205, "/opt/tools/bin/node")
                .by(1, 1)
                .before("/usr/bin/nohup", 200)
                .line(),
        ],
    );
    let a = chain_of(&log.root, 500);
    assert_eq!(images(&a), ["/bin/zsh"]);
    assert_eq!(a.cause, Cause::ReachedLaunchd);

    // The same pid and start in two runs.
    let log = Log::new("two-runs-target");
    log.write(F1, &[exec(1, 500, 200, "/usr/bin/nohup").by(1, 1).line()]);
    log.write(
        RUN2,
        &[exec(1, 500, 205, "/opt/tools/bin/node").by(1, 1).line()],
    );
    assert_eq!(chain_of(&log.root, 500).cause, Cause::ProcessAmbiguous);

    // A line of its pid that cannot be read.
    let log = Log::new("unreadable-target");
    log.write(
        F1,
        &[
            exec(1, 500, 200, "/opt/tools/bin/node").by(1, 1).line(),
            r#"{"schema_version":1,"version":10,"seq_num":2,"global_seq_num":2,"pid":500"#
                .to_string(),
        ],
    );
    assert_eq!(chain_of(&log.root, 500).cause, Cause::EventLogUnreadable);
}

#[test]
fn a_reused_pid_with_only_the_earlier_process_s_line_gives_no_chain() {
    // The process sampled started at T0; the log holds only the line of the one before it at
    // that pid, started half a second later or two seconds later.
    for at in [T0_PLUS_HALF, T0_PLUS_TWO] {
        let log = Log::new("reused-target");
        log.write(
            F1,
            &[
                exec(1, 400, 100, "/bin/zsh").by(1, 1).line(),
                exec(2, 500, 200, "/opt/tools/bin/node")
                    .by(400, 100)
                    .started(at)
                    .line(),
            ],
        );
        let a = chain_of(&log.root, 500);
        assert!(a.chain.is_empty());
        assert_eq!(a.cause, Cause::ProcessNotInLog);
    }
}

#[test]
fn a_parent_whose_pid_version_is_not_lower_than_its_childs_ends_the_chain() {
    // 500 names (400, 150), which names (401, 180), which names (400, 150) again: by the one
    // counter (401, 180) cannot be the parent of (400, 150), and the chain ends there.
    let log = Log::new("not-lower");
    log.write(
        F1,
        &[
            exec(1, 400, 150, "/bin/zsh").by(401, 180).line(),
            exec(2, 401, 180, "/usr/bin/true").by(400, 150).line(),
            exec(3, 500, 200, "/opt/tools/bin/node").by(400, 150).line(),
        ],
    );
    let a = chain_of(&log.root, 500);
    assert_eq!(images(&a), ["/bin/zsh"]);
    assert_eq!(a.cause, Cause::ParentNotFound);
}

#[test]
fn a_chain_over_the_bound_ends_as_too_long_with_the_nearest_ancestors_kept() {
    // Four ancestors of about 20 KiB each: three fit in the bound, the fourth does not.
    let long = "a".repeat(20 << 10);
    let log = Log::new("too-long");
    log.write(
        F1,
        &[
            exec(1, 300, 100, "/bin/a")
                .by(1, 1)
                .args(&["a", &long])
                .line(),
            exec(2, 301, 110, "/bin/b")
                .by(300, 100)
                .args(&["b", &long])
                .line(),
            exec(3, 302, 120, "/bin/c")
                .by(301, 110)
                .args(&["c", &long])
                .line(),
            exec(4, 303, 130, "/bin/d")
                .by(302, 120)
                .args(&["d", &long])
                .line(),
            exec(5, 500, 200, "/opt/tools/bin/node").by(303, 130).line(),
        ],
    );
    let a = chain_of(&log.root, 500);
    assert_eq!(images(&a), ["/bin/d", "/bin/c", "/bin/b"]);
    assert_eq!(a.cause, Cause::ChainTooLong);
}

#[test]
fn a_log_that_is_not_there_or_cannot_be_read_is_the_cause_and_a_paused_log_is_read() {
    let dir = Scratch::new("ancestors-states");
    let put = |root: &Path, rel: &str| {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "<plist/>").unwrap();
    };

    // Not installed.
    let off = dir.join("off");
    std::fs::create_dir_all(&off).unwrap();
    assert_eq!(chain_of(&off, 500).cause, Cause::NoEventLog);

    // Installed, its log folder not there.
    let no_folder = dir.join("no-folder");
    put(&no_folder, files::PLIST);
    put(&no_folder, files::FILTER_PLIST);
    assert_eq!(chain_of(&no_folder, 500).cause, Cause::NoEventLog);

    // Installed, its log not a folder that can be listed.
    let unreadable = dir.join("unreadable");
    put(&unreadable, files::PLIST);
    put(&unreadable, files::FILTER_PLIST);
    put(&unreadable, files::LOG);
    assert_eq!(chain_of(&unreadable, 500).cause, Cause::EventLogUnreadable);

    // Paused: the log kept is read.
    let paused = Log::new("paused");
    std::fs::remove_file(paused.root.join(files::PLIST)).unwrap();
    let _ = std::fs::remove_file(
        paused
            .root
            .join(files::PLIST)
            .with_file_name("ai.nuanu.immunity.core.event-filter.plist"),
    );
    put(&paused.root, files::TIDY_PLIST);
    paused.write(
        F1,
        &[
            exec(1, 400, 100, "/bin/zsh").by(1, 1).line(),
            exec(2, 500, 200, "/opt/tools/bin/node").by(400, 100).line(),
        ],
    );
    assert_eq!(images(&chain_of(&paused.root, 500)), ["/bin/zsh"]);
}

#[test]
fn two_processes_with_one_pid_and_one_logged_start_are_never_joined() {
    // Two images of pid 400 with the same start: 100 started by x, 200 by y, and 200's line names
    // (400, 199) as the image it replaced, not 100. The child names 200.
    let log = Log::new("one-pid-one-start");
    log.write(
        F1,
        &[
            exec(1, 300, 50, "/bin/x").by(1, 1).line(),
            exec(2, 350, 60, "/bin/y").by(1, 1).line(),
            exec(3, 400, 100, "/bin/sh").by(300, 50).line(),
            exec(4, 400, 200, "/usr/bin/python3").by(350, 60).line(),
            exec(5, 500, 300, "/opt/tools/bin/node").by(400, 200).line(),
        ],
    );
    let a = chain_of(&log.root, 500);
    assert_eq!(images(&a), ["/usr/bin/python3", "/bin/y"]);
    assert_eq!(a.cause, Cause::ReachedLaunchd);
}

#[test]
fn a_log_whose_start_holds_fewer_than_six_digits_gives_no_chain() {
    for at in ["2026-10-04T00:00:01.000Z", "2026-10-04T00:00:01Z"] {
        let log = Log::new("coarse-start");
        log.write(
            F1,
            &[
                exec(1, 400, 100, "/bin/zsh").by(1, 1).line(),
                exec(2, 500, 200, "/opt/tools/bin/node")
                    .by(400, 100)
                    .started(at)
                    .line(),
            ],
        );
        let a = chain_of(&log.root, 500);
        assert!(a.chain.is_empty());
        assert_eq!(a.cause, Cause::ProcessAmbiguous);
    }
}

#[test]
fn a_start_line_that_cannot_be_decoded_cuts_the_segment() {
    let log = Log::new("undecodable-cuts");
    log.write(
        F1,
        &[
            exec(1, 401, 9401, "/bin/zsh").by(1, 1).line(),
            r#"{"schema_version":1,"version":10,"seq_num":2,"global_seq_num":2,"event":"#
                .to_string(),
            exec(3, 500, 9500, "/opt/tools/bin/node")
                .by(401, 9401)
                .line(),
        ],
    );
    let a = chain_of(&log.root, 500);
    assert!(a.chain.is_empty());
    assert_eq!(a.cause, Cause::ParentNotFound);
}

#[test]
fn lines_for_the_target_that_contradict_each_other_are_ambiguous() {
    let cases: [(&str, Vec<String>); 4] = [
        // One image, (500, 200), with two parents.
        (
            "same-image",
            vec![
                exec(1, 500, 200, "/opt/tools/bin/node").by(1, 1).line(),
                exec(2, 500, 200, "/opt/tools/bin/node").by(400, 100).line(),
            ],
        ),
        // Two images of pid 500 with its start that do not link: 205 replaced 204, not 200.
        (
            "unlinked",
            vec![
                exec(1, 500, 200, "/usr/bin/nohup").by(1, 1).line(),
                exec(2, 500, 205, "/opt/tools/bin/node").by(1, 1).line(),
            ],
        ),
        // The image 200 replaced is in the log with another start.
        (
            "earlier-other-start",
            vec![
                exec(1, 500, 150, "/usr/bin/nohup")
                    .by(1, 1)
                    .started(T0_PLUS_HALF)
                    .line(),
                exec(2, 500, 200, "/opt/tools/bin/node")
                    .by(1, 1)
                    .before("/usr/bin/nohup", 150)
                    .line(),
            ],
        ),
        // A start that is there and cannot be read.
        (
            "unreadable-start",
            vec![
                exec(1, 500, 200, "/opt/tools/bin/node").by(1, 1).line(),
                exec(2, 500, 300, "/usr/bin/true")
                    .by(1, 1)
                    .started("yesterday.000000Z")
                    .line(),
            ],
        ),
    ];
    for (tag, lines) in cases {
        let log = Log::new(tag);
        log.write(F1, &lines);
        assert_eq!(
            chain_of(&log.root, 500).cause,
            Cause::ProcessAmbiguous,
            "{tag}"
        );
    }
}

#[test]
fn the_named_parent_is_kept_when_its_earlier_image_cannot_be_read() {
    let log = Log::new("earlier-unreadable");
    log.write(F1, &[exec(1, 400, 100, "/bin/sh").by(1, 1).line()]);
    log.write(
        F2,
        &[exec(2, 400, 105, "/usr/bin/python3")
            .by(1, 1)
            .before("/bin/sh", 100)
            .line()],
    );
    log.write(
        F3,
        &[exec(3, 500, 106, "/opt/tools/bin/node").by(400, 105).line()],
    );
    let (files, _) = files::list(&log.root.join(files::LOG)).unwrap();
    let Found::Process(first, mut records) = find(&files, &[(500, T0_MICROS)], None)
        .ok()
        .unwrap()
        .remove(0)
    else {
        panic!("the process is in the log");
    };
    records.sort_unstable_by_key(|r| r.version);
    // sh's line changes in place before the walk reads it.
    std::fs::write(log.root.join(files::LOG).join(F1), "x\n").unwrap();
    let a = walk(&log.root, &files, &records, first, None);
    assert_eq!(images(&a), ["/usr/bin/python3"]);
    assert_eq!(a.cause, Cause::EventLogUnreadable);
}

#[test]
fn a_reading_past_its_deadline_stops_with_that_cause_and_no_chain() {
    let log = Log::new("deadline");
    log.write(
        F1,
        &[
            exec(1, 400, 100, "/bin/zsh").by(1, 1).line(),
            exec(2, 500, 200, "/opt/tools/bin/node").by(400, 100).line(),
        ],
    );
    let a = read(&log.root, &[(500, T0_MICROS)], Some(Instant::now()))
        .remove(&(500, T0_MICROS))
        .unwrap();
    assert!(a.chain.is_empty());
    assert_eq!(a.cause, Cause::EventLogNotReadInTime);
    // With time to read it, the same log gives the chain.
    assert_eq!(images(&chain_of(&log.root, 500)), ["/bin/zsh"]);
}

#[test]
fn locate_by_instance_walks_back_to_earliest_image_and_its_ancestors() {
    let log = Log::new("locate-instance");
    log.write(
        F1,
        &[
            exec(0, 300, 99, "/bin/zsh").by(1, 1).line(),
            exec(1, 300, 100, "/bin/zsh")
                .before("/bin/zsh", 99)
                .by(1, 1)
                .line(),
            exec(2, 400, 200, "/opt/tools/bin/launcher")
                .by(300, 100)
                .line(),
            exec(3, 400, 210, "/opt/tools/bin/worker")
                .before("/opt/tools/bin/launcher", 200)
                .by(300, 100)
                .line(),
        ],
    );
    let (files, _) = files::list(&log.root.join(files::LOG)).unwrap();
    let run = files[0].key.run;
    let word = instance(Some(run), Some(400), Some(210)).unwrap();
    let Locate::Found(located) = locate(&log.root, &files, Query::Instance(&word), None) else {
        panic!("expected Located");
    };
    assert_eq!(located.first_start.executable, "/opt/tools/bin/launcher");
    assert_eq!(located.first_start.who.pid_version, Some(200));
    assert!(!located.earlier_images_not_known);
    assert_eq!(images(&located.ancestry), ["/bin/zsh"]);
    assert_eq!(located.ancestry.cause, Cause::ReachedLaunchd);
}
