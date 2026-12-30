//! Promises of `immunity matches`, the queue of rule matches the responder reads. The real
//! binary reads a temporary system root laid out as the event level's install lays out the real
//! one, with log lines as the collector's filter writes them and invented content. Nothing here
//! reads the real log or the real store.

mod common;

use immunity_contract::v1;
use prost::Message;
use serde_json::{Value, json};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SCRIPTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/scripts/event-level");
/// The collector's filter as this build made it.
const FILTER: &str = env!("CARGO_BIN_EXE_immunity-filter");
const PLIST: &str = "Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist";
const LOG: &str = "Library/Application Support/ai.nuanu.immunity.core/event-level/log";
const COLLECTS: &str = "Library/Application Support/ai.nuanu.immunity.core/event-level/collects";
const CWD: &str = "/Users/example/dev/site";
const T0: &str = "2026-10-04T00:00:02.000002Z";
const H00: &str = "exec-20261004T00.jsonl";
const H01: &str = "exec-20261004T01.jsonl";

/// "Binary Padding - MacOS", high, and the arguments of the start Atomic Red Team's test makes.
const PADDING: &str = "95361ce5-c891-4b0a-87ca-e24607884a96";
const DD: [&str; 4] = ["dd", "if=/dev/zero", "bs=1", "count=1"];
/// "System Information Discovery Using sw_vers", medium.
const SW_VERS: &str = "5de06a6f-673a-4fc0-8d48-bcfe3837b033";
/// "Axios NPM Compromise File Creation Indicators - MacOS", high.
const AXIOS: &str = "2db0458c-05c9-4069-a26f-77becd9c8c13";
/// "Python Path Configuration File Creation - MacOS", medium.
const PTH: &str = "4f394635-13ef-4599-b677-3353e0f84f55";
/// The rule evaluated in part: one branch reads `OriginalFileName`, which macOS does not give.
const IN_PART: &str = "rules/macos/process_creation/proc_creation_macos_remote_access_tools_renamed_meshagent_execution.yml";

struct Dir(common::Scratch);

impl Dir {
    fn new(tag: &str) -> Dir {
        Dir(common::Scratch::new(&format!("matches-{tag}")))
    }

    fn store(&self) -> PathBuf {
        self.0.join("store/store.db")
    }

    fn root(&self) -> PathBuf {
        self.0.join("root")
    }

    fn log(&self) -> PathBuf {
        self.root().join(LOG)
    }

    /// Lays the system root out as an install does: the launch daemon, the log folder, and the
    /// record of what it collects, extracted by Apple's plutil as the install extracts it.
    fn install(&self) {
        self.install_before_file_events();
        std::fs::write(self.root().join(COLLECTS), common::cached_collects()).unwrap();
    }

    /// As an install from before file events: no record of what the collector records.
    fn install_before_file_events(&self) {
        std::fs::create_dir_all(self.log()).unwrap();
        let plist = self.root().join(PLIST);
        std::fs::create_dir_all(plist.parent().unwrap()).unwrap();
        std::fs::copy(
            Path::new(SCRIPTS).join("ai.nuanu.immunity.core.event-filter.plist"),
            plist.with_file_name("ai.nuanu.immunity.core.event-filter.plist"),
        )
        .unwrap();
        std::fs::copy(
            Path::new(SCRIPTS).join("ai.nuanu.immunity.core.eslogger.plist"),
            plist,
        )
        .unwrap();
    }

    /// As the uninstall leaves it: the launch daemon and the whole log deleted.
    fn uninstall(&self) {
        std::fs::remove_file(self.root().join(PLIST)).unwrap();
        let _ = std::fs::remove_file(
            self.root()
                .join(PLIST)
                .with_file_name("ai.nuanu.immunity.core.event-filter.plist"),
        );
        std::fs::remove_dir_all(self.log().parent().unwrap()).unwrap();
    }

    fn append(&self, name: &str, text: &str) {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.log().join(name))
            .unwrap();
        f.write_all(text.as_bytes()).unwrap();
    }

    /// Sets when a log file was last written to.
    fn touch(&self, name: &str, when: SystemTime) {
        std::fs::File::options()
            .append(true)
            .open(self.log().join(name))
            .unwrap()
            .set_modified(when)
            .unwrap();
    }

    /// Takes out what the latest reading kept of the time the Mac was awake, so the time since
    /// the last line is counted on the calendar. A test cannot make the Mac's own awake time
    /// pass, and a line dated before a reading that did not see it is not a long quiet then.
    fn forget_awake(&self) {
        rusqlite::Connection::open(self.store())
            .unwrap()
            .execute("DELETE FROM meta WHERE key = 'event_level_awake'", [])
            .unwrap();
    }

    /// Deletes a log file as the root side's tidy job does, with its note.
    fn tidy_away(&self, name: &str) {
        let bytes = std::fs::metadata(self.log().join(name)).unwrap().len();
        std::fs::remove_file(self.log().join(name)).unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        self.append(
            "removed",
            &format!("{} {name} {bytes} age\n", now.as_secs()),
        );
    }

    fn inode(&self, name: &str) -> u64 {
        std::fs::metadata(self.log().join(name)).unwrap().ino()
    }

    /// A match's position in a log file, as the answer gives it: in the generation of the file
    /// the store holds now.
    fn position(&self, name: &str, offset: usize) -> String {
        let hour = &name["exec-".len()..name.len() - ".jsonl".len()];
        format!("{hour}-{}-{offset}", self.generation(name))
    }

    /// The generation of the log file `name` the store holds, its row.
    fn generation(&self, name: &str) -> i64 {
        rusqlite::Connection::open(self.store())
            .unwrap()
            .query_row("SELECT id FROM event_file WHERE name = ?1", [name], |r| {
                r.get(0)
            })
            .unwrap()
    }

    /// `immunity <args> <more> --store <this store>`, to be run.
    fn command(&self, args: &[&str], more: &[&std::ffi::OsStr]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_immunity"));
        c.env_clear()
            .env("HOME", self.0.join("home"))
            .env("PATH", "/usr/bin:/bin")
            .current_dir(&*self.0)
            .args(common::rooted(args, &self.root()))
            .args(more)
            .arg("--store")
            .arg(self.store());
        c
    }

    /// A full run that reads nothing real but the event level under the temporary root. The
    /// core's own reading reads the log, and the store is made.
    fn run(&self) {
        std::fs::write(self.0.join("brew.json"), r#"{"formulae": [], "casks": []}"#).unwrap();
        std::fs::create_dir_all(self.0.join("home")).unwrap();
        std::fs::create_dir_all(self.store().parent().unwrap()).unwrap();
        let out = common::check(env!("CARGO_BIN_EXE_immunity"), &self.0)
            .arg("--store")
            .arg(self.store())
            .arg("--system-root")
            .arg(self.root())
            .arg("--checkouts-root")
            .arg(self.0.join("home"))
            .arg("--sessions-root")
            .arg(self.0.join("sessions"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// The result of a report command's `--json` envelope.
    fn report(&self, args: &[&str]) -> Value {
        let mut args = args.to_vec();
        args.push("--json");
        let out = self.command(&args, &[]).output().unwrap();
        assert!(out.status.success());
        serde_json::from_slice::<Value>(&out.stdout)
            .unwrap()
            .clone()
    }

    /// `immunity matches <args>` over this root and store, as it ran, after a reading of the
    /// log by the core, as the watcher's evaluator reads every line within a second: the answer
    /// is the record of what the core read.
    fn matches_output(&self, args: &[&str]) -> Output {
        self.run();
        self.matches_unread(args)
    }

    /// `immunity matches <args>` over this root and store, with no reading of the log before it.
    fn matches_unread(&self, args: &[&str]) -> Output {
        let root = self.root();
        let mut more: Vec<&std::ffi::OsStr> = vec![root.as_os_str()];
        more.extend(args.iter().map(std::ffi::OsStr::new));
        self.command(&["matches", "--system-root"], &more)
            .output()
            .unwrap()
    }

    /// `immunity matches <args> --json` over this root and store: its message.
    fn matches(&self, args: &[&str]) -> Value {
        let mut args = args.to_vec();
        args.push("--json");
        let out = self.matches_output(&args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }

    /// A suspicious verdict about the event of `rule` at `position`: the exit code and the answer.
    fn verdict(
        &self,
        store_id: &Value,
        position: &str,
        rule: &str,
        id: &str,
    ) -> (Option<i32>, Value) {
        let verdict = json!({
            "format": 1, "store_id": store_id, "verdict_id": id,
            "match": {"position": position, "rule": rule},
            "kind": "suspicious", "severity": "low", "confidence": "low",
            "reason_text": "invented: a person ran it", "case_text": "case-1",
        });
        let mut child = self
            .command(
                &["verdict", "--json", "--system-root"],
                &[self.root().as_os_str()],
            )
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let text = verdict.to_string();
        std::io::Write::write_all(&mut child.stdin.take().unwrap(), text.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        (
            out.status.code(),
            serde_json::from_slice(&out.stdout).unwrap(),
        )
    }

    /// `immunity matches <args>` in binary, with no reading of the log before it, so that it
    /// answers from the store a `matches` before it read: its stdout.
    fn matches_binary(&self, args: &[&str]) -> Vec<u8> {
        let mut args = args.to_vec();
        args.push("--proto");
        let out = self.matches_unread(&args);
        assert!(out.status.success());
        out.stdout
    }

    /// The findings of SigmaHQ's rule `id`, in every state.
    fn findings_of(&self, id: &str) -> Vec<String> {
        self.findings_named(&format!("sigma:{id}"))
    }

    /// The findings of the rule named `rule`, as findings name it, in every state.
    fn findings_named(&self, rule: &str) -> Vec<String> {
        let out = self.command(&["findings", "--json"], &[]).output().unwrap();
        assert!(out.status.success());
        let all: Value = serde_json::from_slice(&out.stdout).unwrap();
        all["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["finding"]["rule"] == rule)
            .map(|f| f["finding"]["id"].as_str().unwrap().to_string())
            .collect()
    }
}

/// An `exec` line as the collector's filter writes it, with invented content and its newline.
fn start(seq: u64, time: &str, parent: &str, image: &str, args: &[&str]) -> String {
    let args = serde_json::to_string(args).unwrap();
    format!(
        r#"{{"schema_version":1,"version":10,"seq_num":{seq},"global_seq_num":{seq},"time":"{time}","process":{{"executable":{{"path":"{parent}"}}}},"event":{{"exec":{{"args":{args},"cwd":{{"path":"{CWD}"}},"target":{{"executable":{{"path":"{image}"}},"audit_token":{{"pid":402,"euid":501}},"ppid":401,"signing_id":"com.example.tool","team_id":null,"is_platform_binary":false}}}}}}}}"#
    ) + "\n"
}

/// The lines with their parent token naming launchd. A start without a parent token leaves a
/// shipped sequence keyed by the parent not judged, so the answer is never quiet.
fn to_launchd(lines: &str) -> String {
    lines.replace(
        r#""ppid":401,"#,
        r#""parent_audit_token":{"pid":1,"pidversion":1},"ppid":401,"#,
    )
}

/// A program start that Binary Padding matches.
fn dd(seq: u64) -> String {
    start(seq, T0, "/bin/sh", "/bin/dd", &DD)
}

/// A program start no rule matches.
fn git(seq: u64) -> String {
    start(seq, T0, "/bin/zsh", "/usr/bin/git", &["git", "status"])
}

/// A program start sw_vers matches, medium.
fn sw_vers(seq: u64) -> String {
    start(
        seq,
        T0,
        "/bin/zsh",
        "/usr/bin/sw_vers",
        &["sw_vers", "-productVersion"],
    )
}

/// A file event as the filter writes it, with its newline; a rename comes from an invented
/// source.
fn file_event(seq: u64, kind: &str, program: &str, path: &str) -> String {
    let source = match kind {
        "rename" => r#","source":"/Users/example/dev/site/.tmp-1""#,
        _ => "",
    };
    format!(
        r#"{{"schema_version":1,"seq_num":{seq},"time":"{T0}","process":{{"executable":{{"path":"{program}"}}}},"event":{{"{kind}":{{"destination":"{path}"{source}}}}}}}"#
    ) + "\n"
}

/// Lines as the root side's filter writes them from whole eslogger messages: immunity-filter run
/// as collect.sh runs it, reading every line (`common::filter`).
fn filtered(messages: &[Value]) -> String {
    let mut filter = common::filter(FILTER)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = filter.stdin.take().unwrap();
    for m in messages {
        writeln!(input, "{m}").unwrap();
    }
    drop(input);
    let out = filter.wait_with_output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn a_match_hands_over_who_the_process_was_as_the_collector_keeps_it() {
    // The responder looks into a match by the process behind it, and a pid alone is
    // reused. Each match carries what the collector keeps of who the process was: the program
    // started, with its pid version, start time and code-signing flags; the process before the
    // `exec`; the parent's pid and pid version; the script; and for a file event the program
    // that did it, with its signing id. Here from whole messages through the filter itself.
    let dir = Dir::new("identity");
    dir.install();
    dir.run();
    let token = |pid: u64, version: u64| json!({"pid": pid, "euid": 501, "pidversion": version, "asid": 100001});
    let process = |path: &str, audit_token: Value| {
        json!({
            "executable": {"path": path, "path_truncated": false},
            "audit_token": audit_token, "parent_audit_token": [501, 501, 20, 501, 20, 401, 100001, 9300],
            "ppid": 401, "signing_id": "com.example.tool", "team_id": null,
            "is_platform_binary": false, "codesigning_flags": 570522385,
            "start_time": "2026-10-04T00:00:01.900000Z",
        })
    };
    let exec = json!({
        "schema_version": 1, "version": 10, "seq_num": 1, "global_seq_num": 1, "time": T0,
        "process": process("/bin/sh", token(402, 9401)),
        "event": {"exec": {
            "env": ["INVENTED=1"], "args": DD, "cwd": {"path": CWD},
            "script": {"path": "/Users/example/pad.sh", "path_truncated": false},
            "target": process("/bin/dd", token(402, 9402)),
        }},
    });
    let create = json!({
        "schema_version": 1, "version": 10, "seq_num": 1, "global_seq_num": 2, "time": T0,
        "process": process("/usr/local/bin/node", json!([501, 501, 20, 501, 20, 500, 100001, 9500])),
        "event": {"create": {"destination_type": 0, "destination": {"existing_file": {"path": "/private/tmp/6202033", "path_truncated": false}}}},
    });
    dir.append(H00, &filtered(&[exec, create]));
    let m = dir.matches(&[]);
    assert_eq!(rules_of(&m), [PADDING, AXIOS]);
    // 2026-10-04T00:00:01.900000Z
    let started = (1_791_072_001i64, 900_000_000i64);
    let start = &m["matches"][0]["event"]["program_start"];
    let p = &start["process"];
    assert_eq!(
        (
            &p["pid"],
            &p["pid_version"],
            &p["started_at"],
            &p["started_nanos"],
            &p["codesigning_flags"]
        ),
        (
            &json!(402),
            &json!(9402),
            &json!(started.0),
            &json!(started.1),
            &json!(570522385)
        )
    );
    let i = &start["instigator"];
    assert_eq!(
        (
            &i["executable_text"],
            &i["pid"],
            &i["pid_version"],
            &i["started_at"],
            &i["codesigning_flags"]
        ),
        (
            &json!("/bin/sh"),
            &json!(402),
            &json!(9401),
            &json!(started.0),
            &json!(570522385)
        )
    );
    assert_eq!(
        start["parent"],
        json!({"pid": 401, "pid_version": 9300, "instance": null})
    );
    assert_eq!(start["script_text"], "/Users/example/pad.sh");
    let f = &m["matches"][1]["event"]["file_event"]["instigator"];
    assert_eq!(
        (
            &f["pid"],
            &f["pid_version"],
            &f["started_at"],
            &f["signing_id_text"]
        ),
        (
            &json!(500),
            &json!(9500),
            &json!(started.0),
            &json!("com.example.tool")
        )
    );
    assert_eq!(m["collector"]["not_kept"], json!([]));
}

/// An eslogger process with its audit token as an object with distinct ids, so that no id can
/// stand in for another: the effective user and group, the real user and group.
fn owned(path: &str, pid: u64, version: u64, ids: [u64; 4]) -> Value {
    let [euid, egid, ruid, rgid] = ids;
    json!({
        "executable": {"path": path, "path_truncated": false},
        "audit_token": {"auid": 501, "euid": euid, "egid": egid, "ruid": ruid, "rgid": rgid,
            "pid": pid, "asid": 100001, "pidversion": version},
        "ppid": 401, "original_ppid": 401, "group_id": 400, "session_id": 400,
        "signing_id": "com.example.tool", "team_id": null, "is_platform_binary": false,
        "codesigning_flags": 570522385, "start_time": "2026-10-04T00:00:01.900000Z",
        "parent_audit_token": [501, 501, 20, 501, 20, 401, 100001, 9300],
        "responsible_audit_token": [501, 501, 20, 501, 20, 300, 100001, 9200],
    })
}

/// The one match's event of `immunity matches` over `dir`, in each of its three forms: the JSON
/// message, the binary message, and the row of the text that lists the match one row each. The
/// text names the program that acted; the event's detail is the program's, in the messages.
fn match_forms(dir: &Dir) -> (Value, v1::Event, String) {
    let m = dir.matches(&[]);
    assert_eq!(m["matches"].as_array().unwrap().len(), 1, "{m:#}");
    let binary = v1::Matches::decode(dir.matches_binary(&[]).as_slice()).unwrap();
    let out = dir.matches_output(&["--limit", "10"]);
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    let title = m["matches"][0]["rule"]["title_text"].as_str().unwrap();
    let line = text.lines().find(|l| l.contains(title)).unwrap();
    (
        m["matches"][0]["event"].clone(),
        binary.matches[0].event.clone().unwrap(),
        line.to_string(),
    )
}

#[test]
fn a_match_carries_the_responsible_process_the_process_group_and_the_users_and_groups_as_the_line_gives_them()
 {
    // The responder puts matches together by the process they belong to. A program start
    // carries the process macOS holds responsible for it, its process group, and the real user
    // and the groups of the program started and of the process before the `exec`, as the
    // collector keeps them, in every form of the answer.
    let dir = Dir::new("ids");
    dir.install();
    dir.run();
    let exec = json!({
        "schema_version": 1, "version": 10, "seq_num": 1, "global_seq_num": 1, "time": T0,
        "process": owned("/bin/sh", 402, 9401, [503, 22, 504, 23]),
        "event": {"exec": {
            "env": ["INVENTED=1"], "args": DD, "cwd": {"path": CWD}, "script": null,
            "target": owned("/bin/dd", 402, 9402, [501, 20, 502, 21]),
        }},
    });
    dir.append(H00, &filtered(&[exec]));
    let (json, binary, text) = match_forms(&dir);
    let start = &json["program_start"];
    let ids = |p: &Value| {
        [
            &p["user_id"],
            &p["real_user_id"],
            &p["group_id"],
            &p["real_group_id"],
        ]
        .map(Value::clone)
    };
    assert_eq!(ids(&start["process"]), [501, 502, 20, 21].map(|n| json!(n)));
    assert_eq!(
        ids(&start["instigator"]),
        [503, 504, 22, 23].map(|n| json!(n))
    );
    assert_eq!(
        start["responsible"],
        json!({"pid": 300, "pid_version": 9200, "instance": null})
    );
    assert_eq!(start["process_group_id"], 400);
    let Some(v1::event::Body::ProgramStart(s)) = binary.body else {
        panic!("{binary:?}");
    };
    let of = |p: Option<v1::Process>| {
        let p = p.unwrap();
        [p.user_id, p.real_user_id, p.group_id, p.real_group_id]
    };
    assert_eq!(of(s.process), [501, 502, 20, 21].map(Some));
    assert_eq!(of(s.instigator), [503, 504, 22, 23].map(Some));
    assert_eq!(
        s.responsible,
        Some(v1::Identity {
            pid: Some(300),
            pid_version: Some(9200),
            instance: None,
        })
    );
    assert_eq!(s.process_group_id, Some(400));
    assert!(text.contains("  /bin/dd"), "{text}");
}

#[test]
fn a_file_event_s_acting_process_carries_its_users_and_groups() {
    // The process that created or renamed a file carries the users and groups of its audit
    // token too, in every form of the answer.
    let dir = Dir::new("file-ids");
    dir.install();
    dir.run();
    let create = json!({
        "schema_version": 1, "version": 10, "seq_num": 1, "global_seq_num": 1, "time": T0,
        "process": owned("/usr/local/bin/node", 500, 9500, [501, 20, 502, 21]),
        "event": {"create": {"destination_type": 0, "destination": {"existing_file": {"path": "/private/tmp/6202033", "path_truncated": false}}}},
    });
    dir.append(H00, &filtered(&[create]));
    let (json, binary, text) = match_forms(&dir);
    let p = &json["file_event"]["instigator"];
    assert_eq!(
        [
            &p["user_id"],
            &p["real_user_id"],
            &p["group_id"],
            &p["real_group_id"]
        ],
        [&json!(501), &json!(502), &json!(20), &json!(21)]
    );
    let Some(v1::event::Body::FileEvent(f)) = binary.body else {
        panic!("{binary:?}");
    };
    let p = f.instigator.unwrap();
    assert_eq!(
        [p.user_id, p.real_user_id, p.group_id, p.real_group_id],
        [501, 502, 20, 21].map(Some)
    );
    assert!(text.contains("  /usr/local/bin/node"), "{text}");
}

/// An eslogger process signed as `signer` says: its signing id, team id, platform flag and
/// code-signing flags.
fn signed(mut process: Value, signer: [Value; 4]) -> Value {
    for (key, value) in [
        "signing_id",
        "team_id",
        "is_platform_binary",
        "codesigning_flags",
    ]
    .into_iter()
    .zip(signer)
    {
        process[key] = value;
    }
    process
}

/// The signer of a process as the contract gives it, in JSON; `signer_of_binary` in binary.
fn signer_of(p: &Value) -> [Value; 4] {
    [
        "signing_id_text",
        "team_id_text",
        "platform_binary",
        "codesigning_flags",
    ]
    .map(|k| p[k].clone())
}

fn signer_of_binary(p: &v1::Process) -> (Option<&str>, Option<&str>, Option<bool>, Option<u32>) {
    (
        p.signing_id_text.as_deref(),
        p.team_id_text.as_deref(),
        p.platform_binary,
        p.codesigning_flags,
    )
}

#[test]
fn a_match_hands_over_the_signer_of_the_process_that_acted_as_the_line_gives_it() {
    // The responder judges a match by who signed the process behind it. A program start
    // carries the signer of the process before the `exec` beside that of the program started,
    // each its own, and a file event the signer of the process that did it, in JSON and in
    // binary. Here from whole messages through the filter itself.
    let dir = Dir::new("signer");
    dir.install();
    dir.run();
    let target = json!(["com.example.dd", "TARGET1234", true, 570522304]);
    let before = json!(["com.example.tool", "EXAMPLE123", false, 570522385]);
    let signer = |v: &Value| -> [Value; 4] { v.as_array().unwrap().clone().try_into().unwrap() };
    let exec = json!({
        "schema_version": 1, "version": 10, "seq_num": 1, "global_seq_num": 1, "time": T0,
        "process": signed(owned("/bin/sh", 402, 9401, [501, 20, 501, 20]), signer(&before)),
        "event": {"exec": {
            "env": ["INVENTED=1"], "args": DD, "cwd": {"path": CWD}, "script": null,
            "target": signed(owned("/bin/dd", 402, 9402, [501, 20, 501, 20]), signer(&target)),
        }},
    });
    let create = json!({
        "schema_version": 1, "version": 10, "seq_num": 1, "global_seq_num": 2, "time": T0,
        "process": signed(owned("/usr/local/bin/node", 500, 9500, [501, 20, 501, 20]),
            signer(&before)),
        "event": {"create": {"destination_type": 0, "destination": {"existing_file": {"path": "/private/tmp/6202033", "path_truncated": false}}}},
    });
    dir.append(H00, &filtered(&[exec, create]));
    let m = dir.matches(&[]);
    assert_eq!(rules_of(&m), [PADDING, AXIOS]);
    let start = &m["matches"][0]["event"]["program_start"];
    assert_eq!(signer_of(&start["process"]), signer(&target));
    assert_eq!(signer_of(&start["instigator"]), signer(&before));
    let file = &m["matches"][1]["event"]["file_event"]["instigator"];
    assert_eq!(signer_of(file), signer(&before));
    let binary = v1::Matches::decode(dir.matches_binary(&[]).as_slice()).unwrap();
    let body = |i: usize| binary.matches[i].event.clone().unwrap().body.unwrap();
    let v1::event::Body::ProgramStart(s) = body(0) else {
        panic!("{binary:?}");
    };
    let v1::event::Body::FileEvent(f) = body(1) else {
        panic!("{binary:?}");
    };
    let given = (
        Some("com.example.tool"),
        Some("EXAMPLE123"),
        Some(false),
        Some(570522385),
    );
    assert_eq!(signer_of_binary(s.instigator.as_ref().unwrap()), given);
    assert_eq!(signer_of_binary(f.instigator.as_ref().unwrap()), given);
    assert_eq!(
        signer_of_binary(s.process.as_ref().unwrap()),
        (
            Some("com.example.dd"),
            Some("TARGET1234"),
            Some(true),
            Some(570522304)
        )
    );
}

#[test]
fn each_start_path_names_its_deepest_live_checkout_including_one_outside_home() {
    let dir = Dir::new("start-checkouts");
    dir.install();
    let shop = dir.0.join("home/dev/shop");
    let inner = shop.join(r"sub\one");
    let external = dir.0.join("tools");
    for folder in [&shop, &inner, &external] {
        std::fs::create_dir_all(folder.join(".git")).unwrap();
    }
    // The walk stops at the outer checkout. Sessions also name the inner and external ones.
    let sessions = dir.0.join("sessions/invented");
    std::fs::create_dir_all(&sessions).unwrap();
    std::fs::write(
        sessions.join("example.jsonl"),
        format!("{}\n{}\n", json!({"cwd": inner}), json!({"cwd": external})),
    )
    .unwrap();
    dir.run();
    let mut line: Value = serde_json::from_str(&dd(1)).unwrap();
    let exec = &mut line["event"]["exec"];
    exec["cwd"]["path"] = json!(shop);
    exec["script"] = json!({"path": inner.join("scripts/pad.sh")});
    exec["target"]["executable"]["path"] = json!(external.join("bin/dd"));
    dir.append(H00, &format!("{line}\n"));
    let m = dir.matches(&[]);
    let event = &m["matches"][0]["event"];
    let s = &event["program_start"];
    assert_eq!(
        s["working_directory_checkout_id_text"],
        "checkout:machine:mac/dev/shop"
    );
    assert_eq!(
        s["script_checkout_id_text"],
        r"checkout:machine:mac/dev/shop/sub\u{5c}one"
    );
    assert_eq!(
        s["executable_checkout_id_text"],
        format!("checkout:machine:mac/{}", external.display())
    );
    let id = &dir.findings_of(PADDING)[0];
    let finding = dir.report(&["finding", id]);
    assert_eq!(
        &finding["evidence"]["published_rule_matched"]["events"][0],
        event
    );
}

#[test]
fn a_path_macos_gives_under_the_real_home_folder_names_its_project_when_home_is_a_link() {
    let dir = Dir::new("linked-home");
    dir.install();
    let shop = dir.0.join("volume/dev/shop");
    std::fs::create_dir_all(shop.join(".git")).unwrap();
    std::os::unix::fs::symlink(dir.0.join("volume"), dir.0.join("home")).unwrap();
    let mut line: Value = serde_json::from_str(&dd(1)).unwrap();
    line["event"]["exec"]["cwd"]["path"] = json!(shop.canonicalize().unwrap().join("src"));
    dir.append(H00, &format!("{line}\n"));
    let m = dir.matches(&[]);
    assert_eq!(
        m["matches"][0]["event"]["program_start"]["working_directory_checkout_id_text"],
        "checkout:machine:mac/dev/shop"
    );
}

#[test]
fn a_shared_name_prefix_and_a_path_outside_every_checkout_give_no_project() {
    let dir = Dir::new("no-checkout");
    dir.install();
    let shop = dir.0.join("home/dev/shop");
    std::fs::create_dir_all(shop.join(".git")).unwrap();
    dir.run();
    let mut line: Value = serde_json::from_str(&dd(1)).unwrap();
    line["process"]["executable"]["path"] = json!(shop.join("bin/sh"));
    line["event"]["exec"]["cwd"]["path"] = json!(dir.0.join("home/dev/shop-old/src"));
    line["event"]["exec"]["script"] = json!({"path": dir.0.join("home/dev/Shop/a")});
    dir.append(H00, &format!("{line}\n"));
    let m = dir.matches(&[]);
    let start = &m["matches"][0]["event"]["program_start"];
    assert_eq!(
        start.get("working_directory_checkout_id_text"),
        Some(&Value::Null)
    );
    assert_eq!(start.get("executable_checkout_id_text"), Some(&Value::Null));
    assert_eq!(start.get("script_checkout_id_text"), Some(&Value::Null));
}

#[test]
fn a_rename_names_the_destination_and_source_checkouts_separately() {
    let dir = Dir::new("rename-checkouts");
    dir.install();
    let home = dir.0.join("home");
    for folder in ["shop", "tools"] {
        std::fs::create_dir_all(home.join(folder).join(".git")).unwrap();
    }
    dir.run();
    let target = home.join("shop/lib/python3.12/site-packages/x.pth");
    let mut line: Value = serde_json::from_str(&file_event(
        1,
        "rename",
        "/usr/bin/python3",
        target.to_str().unwrap(),
    ))
    .unwrap();
    line["event"]["rename"]["source"] = json!(home.join("tools/staging/x.pth"));
    dir.append(H00, &format!("{line}\n"));
    let m = dir.matches(&[]);
    let file = &m["matches"][0]["event"]["file_event"];
    assert_eq!(file["path_checkout_id_text"], "checkout:machine:mac/shop");
    assert_eq!(
        file["source_checkout_id_text"],
        "checkout:machine:mac/tools"
    );
}

#[test]
fn a_finding_gives_the_event_its_match_gives_for_the_same_line_whole() {
    // The responder may pause the process behind an event, and a pid alone is reused. The
    // event a finding keeps is the one its match hands over, every field, for a program start and
    // for a file event: who each process is, its users and groups, the script and every signer.
    let dir = Dir::new("finding-event");
    dir.install();
    dir.run();
    let target = json!(["com.example.dd", "TARGET1234", true, 570522304]);
    let before = json!(["com.example.tool", "EXAMPLE123", false, 570522385]);
    let signer = |v: &Value| -> [Value; 4] { v.as_array().unwrap().clone().try_into().unwrap() };
    let exec = json!({
        "schema_version": 1, "version": 10, "seq_num": 1, "global_seq_num": 1, "time": T0,
        "process": signed(owned("/bin/sh", 402, 9401, [503, 22, 504, 23]), signer(&before)),
        "event": {"exec": {
            "env": ["INVENTED=1"], "args": DD, "cwd": {"path": CWD},
            "script": {"path": "/Users/example/pad.sh", "path_truncated": false},
            "target": signed(owned("/bin/dd", 402, 9402, [501, 20, 502, 21]), signer(&target)),
        }},
    });
    let create = json!({
        "schema_version": 1, "version": 10, "seq_num": 1, "global_seq_num": 2, "time": T0,
        "process": signed(owned("/usr/local/bin/node", 500, 9500, [501, 20, 502, 21]),
            signer(&before)),
        "event": {"create": {"destination_type": 0, "destination": {"existing_file": {"path": "/private/tmp/6202033", "path_truncated": false}}}},
    });
    dir.append(H00, &filtered(&[exec, create]));
    dir.run();
    let m = dir.matches(&[]);
    assert_eq!(rules_of(&m), [PADDING, AXIOS]);
    // The parent the rule judged is not on the line: a finding keeps the one its match was judged
    // with, so the two agree on it too.
    let start = &m["matches"][0]["event"]["program_start"];
    assert_eq!(start["parent_seen"]["found"], "not_found");
    for (i, rule) in [PADDING, AXIOS].into_iter().enumerate() {
        let [id] = <[String; 1]>::try_from(dir.findings_of(rule)).unwrap();
        let finding = dir.report(&["finding", &id]);
        let events = &finding["evidence"]["published_rule_matched"]["events"];
        assert_eq!(events, &json!([m["matches"][i]["event"]]), "{rule}");
    }
}

#[test]
fn a_signer_value_of_the_wrong_shape_is_absent_and_the_line_is_still_read_judged_and_handed_over() {
    // No false calm. A line the filter did not shape, or a value it let through that the reader
    // cannot hold, leaves only that value absent: a number where a text belongs, a text where
    // true or false belongs, flags that are negative, fractional, past 32 bits or an object.
    // Every line is still read, every rule still judges it, and every match is handed over.
    let dir = Dir::new("signer-odd");
    dir.install();
    dir.run();
    let odd = |flags: &str| {
        format!(
            r#""signing_id":7,"team_id":{{"id":"EXAMPLE123"}},"is_platform_binary":"false","codesigning_flags":{flags}"#
        )
    };
    let flags = ["-1", "2.5", "4294967296", r#"{"bits":1}"#];
    let mut lines = String::new();
    for (i, f) in flags.iter().enumerate() {
        let seq = i as u64 + 1;
        lines += &dd(seq).replace(
            r#""process":{"executable":{"path":"/bin/sh"}}"#,
            &format!(
                r#""process":{{"executable":{{"path":"/bin/sh"}},{}}}"#,
                odd(f)
            ),
        );
        lines += &file_event(seq, "create", "/usr/local/bin/node", "/private/tmp/6202033").replace(
            r#""process":{"executable":{"path":"/usr/local/bin/node"}}"#,
            &format!(
                r#""process":{{"executable":{{"path":"/usr/local/bin/node"}},"signing_id":"com.example.tool",{}}}"#,
                odd(f).replace(r#""signing_id":7,"#, "")
            ),
        );
    }
    dir.append(H00, &lines);
    let m = dir.matches(&[]);
    assert_eq!(rules_of(&m), [PADDING, AXIOS].repeat(flags.len()), "{m:#}");
    let stretch = &m["evaluated"];
    assert_eq!(
        (
            &stretch["program_starts"],
            &stretch["file_events"],
            &stretch["unreadable_lines"],
            &stretch["unreadable_file_events"]
        ),
        (&json!(4), &json!(4), &json!(0), &json!(0)),
        "{stretch:#}"
    );
    let null = [Value::Null, Value::Null, Value::Null, Value::Null];
    for (i, found) in m["matches"].as_array().unwrap().iter().enumerate() {
        let event = &found["event"];
        let p = match i % 2 {
            0 => &event["program_start"]["instigator"],
            _ => &event["file_event"]["instigator"],
        };
        let want = match i % 2 {
            0 => null.clone(),
            _ => [
                json!("com.example.tool"),
                Value::Null,
                Value::Null,
                Value::Null,
            ],
        };
        assert_eq!(signer_of(p), want, "{event:#}");
    }
    let binary = v1::Matches::decode(dir.matches_binary(&[]).as_slice()).unwrap();
    assert_eq!(binary.matches.len(), 2 * flags.len());
    for found in &binary.matches {
        let p = match found.event.clone().unwrap().body.unwrap() {
            v1::event::Body::ProgramStart(s) => s.instigator.unwrap(),
            v1::event::Body::FileEvent(f) => f.instigator.unwrap(),
            v1::event::Body::SshSignIn(s) => s.instigator.unwrap(),
            v1::event::Body::Connection(c) => c.process.unwrap(),
        };
        let (_, team, platform, flags) = signer_of_binary(&p);
        assert_eq!((team, platform, flags), (None, None, None), "{p:?}");
    }
}

#[test]
fn a_line_of_an_earlier_collector_gives_no_responsible_process_process_group_real_ids_or_signer_of_the_process_that_acted_in_any_form()
 {
    // No guess. A collector installed before these were kept gives none of them: each is
    // absent in JSON and in binary, and the text does not say it. The effective user id, which
    // every collector keeps, is still given, and so is the signer of the program started.
    let dir = Dir::new("ids-earlier");
    dir.install();
    dir.run();
    dir.append(H00, &dd(1));
    let (json, binary, text) = match_forms(&dir);
    let start = &json["program_start"];
    for p in ["process", "instigator"] {
        for id in ["real_user_id", "group_id", "real_group_id"] {
            assert_eq!(start[p][id], Value::Null, "{p} {id}: {start:#}");
        }
    }
    assert_eq!(
        (&start["responsible"], &start["process_group_id"]),
        (&Value::Null, &Value::Null)
    );
    assert_eq!(start["process"]["user_id"], 501);
    let Some(v1::event::Body::ProgramStart(s)) = binary.body else {
        panic!("{binary:?}");
    };
    let (p, i) = (s.process.unwrap(), s.instigator.unwrap());
    assert_eq!(
        [p.real_user_id, p.group_id, p.real_group_id, i.user_id],
        [None; 4]
    );
    assert_eq!([i.real_user_id, i.group_id, i.real_group_id], [None; 3]);
    assert_eq!((s.responsible, s.process_group_id), (None, None));
    assert_eq!(
        signer_of(&start["instigator"]),
        [(); 4].map(|_| Value::Null)
    );
    assert_eq!(signer_of_binary(&i), (None, None, None, None));
    assert_eq!(
        signer_of_binary(&p),
        (Some("com.example.tool"), None, Some(false), None)
    );
    assert!(
        text.contains("  /bin/dd") && !text.contains("count=1"),
        "{text}"
    );
    // A file event of an earlier collector: the rule still matches, and no signer is given.
    let dir = Dir::new("signer-earlier");
    dir.install();
    dir.run();
    dir.append(
        H00,
        &file_event(1, "create", "/usr/local/bin/node", "/private/tmp/6202033"),
    );
    let (json, binary, _) = match_forms(&dir);
    let instigator = &json["file_event"]["instigator"];
    assert_eq!(signer_of(instigator), [(); 4].map(|_| Value::Null));
    let Some(v1::event::Body::FileEvent(f)) = binary.body else {
        panic!("{binary:?}");
    };
    assert_eq!(
        signer_of_binary(f.instigator.as_ref().unwrap()),
        (None, None, None, None)
    );
}

/// The arguments of the parent in `family`: a password, which is cut where it is printed, and an
/// argument no secret pattern cuts, to look for in the store.
const PARENT_ARGS: [&str; 3] = [
    "deploy",
    "--password=invented-secret-1",
    "--marker=parent-only-argument-417",
];

/// The whole message of a program start, numbered `seq`: process `pid` at `version` runs `image`
/// with `args`, forked from zsh, by the parent the token `parent` names.
fn spawned(
    seq: u64,
    image: &str,
    (pid, version): (u64, u64),
    args: &[&str],
    parent: (u64, u64),
) -> Value {
    let token = |pid: u64, version: u64| json!({"pid": pid, "euid": 501, "pidversion": version});
    json!({
        "schema_version": 1, "version": 10, "seq_num": seq, "global_seq_num": seq, "time": T0,
        "process": {
            "executable": {"path": "/bin/zsh", "path_truncated": false},
            "audit_token": token(pid, version - 1),
            "start_time": "2026-10-04T00:00:01.900000Z",
        },
        "event": {"exec": {"args": args, "cwd": {"path": CWD}, "target": {
            "executable": {"path": image, "path_truncated": false},
            "audit_token": token(pid, version),
            "parent_audit_token": token(parent.0, parent.1), "ppid": parent.0,
            "signing_id": "com.example.tool", "team_id": null, "is_platform_binary": false,
            "codesigning_flags": 570522385, "start_time": "2026-10-04T00:00:01.900000Z",
        }}},
    })
}

/// A parent and two children, through the collector's filter: `deploy`, pid 401, run with
/// `PARENT_ARGS`, in `H00`; then in `H01` a `dd` it forked, which Binary Padding matches, and a
/// `dd` given to launchd, which it matches too. No rule matches `deploy`.
fn family(dir: &Dir) {
    let deploy = "/Users/example/bin/deploy";
    let mut parent = spawned(1, deploy, (401, 9401), &PARENT_ARGS, (300, 9000));
    parent["event"]["exec"]["target"]["team_id"] = json!("EXAMPLE123");
    dir.append(H00, &filtered(&[parent]));
    dir.append(
        H01,
        &filtered(&[
            spawned(2, "/bin/dd", (402, 9403), &DD, (401, 9401)),
            spawned(3, "/bin/dd", (403, 9405), &DD, (1, 1)),
        ]),
    );
}

/// The parent a match's event carries.
fn parent_seen(m: &Value, i: usize) -> &Value {
    &m["matches"][i]["event"]["program_start"]["parent_seen"]
}

#[test]
fn a_page_stops_by_its_budget_when_the_parents_lines_fill_it() {
    // An answer is kept small by its budget, which counts every line read into it: a parent with
    // half a megabyte of arguments, given with each of twenty children, stops the page as long
    // lines of the children's own would, and `more` says the rest is left. The parent is given to
    // launchd, so every rule judges it and the page holds matches only.
    let dir = Dir::new("parent-budget");
    dir.install();
    let huge = format!("--note={}", "y".repeat(512 << 10));
    let deploy = ["deploy", huge.as_str()];
    let mut starts = vec![spawned(
        1,
        "/Users/example/bin/deploy",
        (401, 9401),
        &deploy,
        (1, 1),
    )];
    starts.extend(
        (0..20).map(|i| spawned(2 + i, "/bin/dd", (402 + i, 9403 + 2 * i), &DD, (401, 9401))),
    );
    dir.append(H00, &filtered(&starts));
    let m = dir.matches(&[]);
    assert_eq!(
        (
            m["matches"].as_array().unwrap().len(),
            &m["more"],
            &parent_seen(&m, 0)["found"]
        ),
        (8, &json!(true), &json!("own_start"))
    );
}

#[test]
fn a_match_gives_the_parent_its_reader_found_and_its_arguments_only_while_its_line_is_its_start() {
    // The responder reads who started a program from `parent_seen`: the process the parent's
    // audit token names, with its arguments read again from its own line and cut as the start's
    // own are. Once that line has left the log, or another line is at its place, the arguments
    // are not given and the cause says why: another process's arguments are never given.
    let dir = Dir::new("parent-seen");
    dir.install();
    family(&dir);
    let m = dir.matches(&[]);
    assert_eq!(rules_of(&m), [PADDING, PADDING]);
    let own = parent_seen(&m, 0);
    assert_eq!(own["signing_id_text"], "com.example.tool");
    assert_eq!(own["team_id_text"], "EXAMPLE123");
    assert_eq!(own["platform_binary"], false);
    assert_eq!(own["codesigning_flags"], 570522385);
    assert_eq!(
        (&own["found"], &own["executable_text"], &own["cause"]),
        (
            &json!("own_start"),
            &json!("/Users/example/bin/deploy"),
            &Value::Null
        )
    );
    assert_eq!(
        own["args_text"],
        json!([
            "deploy",
            "--password=\\cut{immunity:flag-value 17}",
            "--marker=parent-only-argument-417"
        ])
    );
    assert_eq!(
        own["cuts"],
        json!([{"argument": 1, "kind": "immunity:flag-value", "length": 17}])
    );
    assert_eq!(
        *parent_seen(&m, 1),
        json!({"found": "launchd", "executable_text": "/sbin/launchd", "args_text": [],
               "cuts": [], "cause": "parent_is_launchd",
               "signing_id_text": null, "team_id_text": null, "platform_binary": null, "codesigning_flags": null})
    );
    let answer = |dir: &Dir| -> Value {
        let out = dir.matches_unread(&["--json"]);
        assert!(out.status.success());
        serde_json::from_slice(&out.stdout).unwrap()
    };
    // Another start at the parent's place, in the same file.
    let path = dir.log().join(H00);
    let inode = dir.inode(H00);
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replace("\"pid\":401", "\"pid\":405")).unwrap();
    assert_eq!(dir.inode(H00), inode);
    let m = answer(&dir);
    assert_eq!(
        *parent_seen(&m, 0),
        json!({"found": "own_start", "executable_text": "/Users/example/bin/deploy",
               "args_text": [], "cuts": [], "cause": "not_its_start",
               "signing_id_text": null, "team_id_text": null, "platform_binary": null, "codesigning_flags": null})
    );
    // The parent's file gone from the log.
    dir.tidy_away(H00);
    let m = answer(&dir);
    assert_eq!(
        *parent_seen(&m, 0),
        json!({"found": "own_start", "executable_text": "/Users/example/bin/deploy",
               "args_text": [], "cuts": [], "cause": "line_gone",
               "signing_id_text": null, "team_id_text": null, "platform_binary": null, "codesigning_flags": null})
    );
}

#[test]
fn the_counts_of_how_parents_were_found_add_up_to_the_program_starts_read() {
    // Each program start read is counted once by how its parent was found, so a reader can tell
    // how much of what it was given rests on a parent known.
    let dir = Dir::new("parent-counts");
    dir.install();
    family(&dir);
    let m = dir.matches(&[]);
    let e = &m["evaluated"];
    assert_eq!(
        e["parents_seen"],
        json!({"own_start": 1, "launchd": 1, "image_at_fork": 0, "not_found": 1, "forked": 0})
    );
    let sum: u64 = (e["parents_seen"].as_object().unwrap().values())
        .map(|n| n.as_u64().unwrap())
        .sum();
    assert_eq!(json!(sum), e["program_starts"]);
}

/// Where a later check begins, the memory of processes is built again from the lines before it, so
/// a fork read by the check before is known to the start it explains.
#[test]
fn a_start_whose_parent_only_forked_is_given_the_arguments_of_the_start_forked_from_by_a_later_check()
 {
    let dir = Dir::new("parent-forked");
    dir.install();
    let deploy = "/Users/example/bin/deploy";
    let token = |pid: u64, version: u64| json!({"pid": pid, "pidversion": version});
    let fork = json!({
        "schema_version": 1, "version": 10, "seq_num": 1, "global_seq_num": 2, "time": T0,
        "process": {"executable": {"path": deploy}, "audit_token": token(401, 9401)},
        "event": {"fork": {"child": {
            "executable": {"path": deploy}, "audit_token": token(402, 9402),
            "start_time": "2026-10-04T00:00:01.950000Z",
        }}},
    });
    let parent = spawned(1, deploy, (401, 9401), &["deploy", "--all"], (1, 1));
    dir.append(H00, &filtered(&[parent, fork]));
    dir.run();
    let child = spawned(2, "/bin/dd", (403, 9404), &DD, (402, 9402));
    dir.append(H00, &filtered(&[child]));
    let m = dir.matches(&[]);
    assert_eq!(rules_of(&m), [PADDING]);
    let seen = parent_seen(&m, 0);
    assert_eq!(
        (&seen["found"], &seen["args_text"], &seen["cause"]),
        (&json!("forked"), &json!(["deploy", "--all"]), &Value::Null)
    );
    assert_eq!(m["evaluated"]["parents_seen"]["forked"], 1);
}

#[test]
fn no_argument_of_a_parent_is_written_to_the_store_but_a_findings_evidence_and_there_cut() {
    // The record and the memory of processes keep where a parent's line is and its program, never
    // its command line: the arguments are read again from the log at each answer. Only the
    // evidence of a finding keeps them, as it keeps the start's own, cut by the same code, so a
    // secret on the parent's command line is written nowhere.
    let dir = Dir::new("parent-store");
    dir.install();
    family(&dir);
    let m = dir.matches(&[]);
    assert_eq!(parent_seen(&m, 0)["found"], "own_start");
    let mut bytes = Vec::new();
    for name in ["store.db", "store.db-wal"] {
        if let Ok(b) = std::fs::read(dir.store().with_file_name(name)) {
            bytes.extend(b);
        }
    }
    assert!(!bytes.is_empty());
    let secret = b"invented-secret-1";
    assert!(!bytes.windows(secret.len()).any(|w| w == secret));
    let conn = rusqlite::Connection::open(dir.store()).unwrap();
    let tables: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let mut holding = Vec::new();
    for table in tables {
        let mut select = conn.prepare(&format!("SELECT * FROM \"{table}\"")).unwrap();
        let columns: Vec<String> = select.column_names().map(str::to_string).collect();
        let mut rows = select.query([]).unwrap();
        while let Some(row) = rows.next().unwrap() {
            for (i, column) in columns.iter().enumerate() {
                let text = match row.get_ref(i).unwrap() {
                    rusqlite::types::ValueRef::Text(t) | rusqlite::types::ValueRef::Blob(t) => t,
                    _ => continue,
                };
                if String::from_utf8_lossy(text).contains("parent-only-argument-417") {
                    holding.push(format!("{table}.{column}"));
                }
            }
        }
    }
    assert_eq!(holding, ["rule_evidence.parent_args"]);
    // The finding prints them cut, as `immunity matches` does.
    let [id] = <[String; 1]>::try_from(dir.findings_of(PADDING)).unwrap();
    let finding = dir.report(&["finding", &id]);
    let events = finding["evidence"]["published_rule_matched"]["events"]
        .as_array()
        .unwrap();
    let own = (events.iter())
        .map(|e| &e["program_start"]["parent_seen"])
        .find(|p| p["found"] == "own_start")
        .unwrap();
    assert_eq!(own["args_text"], parent_seen(&m, 0)["args_text"]);
    assert_eq!(
        own["args_text"][1],
        "--password=\\cut{immunity:flag-value 17}"
    );
}

/// The time now as eslogger writes it, a microsecond past the second.
fn now_time() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    format!("{}.000001Z", common::utc_iso(now))
}

/// The rule ids of an answer's matches, in order.
fn rules_of(m: &Value) -> Vec<String> {
    m["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["rule"]["id_text"].as_str().unwrap().to_string())
        .collect()
}

/// What each match of an answer raised, and the finding it went to with its state.
fn raised_of(m: &Value) -> Vec<(String, Option<(String, String)>)> {
    m["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| {
            let f = x["findings"].as_array().unwrap();
            assert!(f.len() <= 1, "{x:#}");
            (
                x["raised"].as_str().unwrap().to_string(),
                f.first().map(|f| {
                    (
                        f["id"].as_str().unwrap().to_string(),
                        f["state"].as_str().unwrap().to_string(),
                    )
                }),
            )
        })
        .collect()
}

fn r(raised: &str) -> (String, Option<(String, String)>) {
    (raised.to_string(), None)
}

fn to(id: &str, state: &str) -> (String, Option<(String, String)>) {
    (
        "finding".to_string(),
        Some((id.to_string(), state.to_string())),
    )
}

/// Reads an answer through every page of `limit` matches, from `after`: the matches, the
/// answers' tallies of program starts, unreadable lines, lost starts and file events, and the
/// place to read on from.
fn pages(dir: &Dir, after: Option<String>, limit: &str) -> (Vec<Value>, [i64; 4], String) {
    let mut after = after;
    let mut all = Vec::new();
    let mut sums = [0i64; 4];
    for turn in 0.. {
        assert!(turn < 20);
        let mut args = vec!["--limit", limit];
        if let Some(a) = &after {
            args.extend(["--after", a]);
        }
        let m = dir.matches(&args);
        assert_eq!(m["after"], json!(after));
        all.extend(m["matches"].as_array().unwrap().iter().cloned());
        for (i, k) in [
            "program_starts",
            "unreadable_lines",
            "program_starts_lost",
            "file_events",
        ]
        .iter()
        .enumerate()
        {
            sums[i] += m["evaluated"][k].as_i64().unwrap();
        }
        after = m["continue_after"].as_str().map(str::to_string);
        if m["more"] == false {
            break;
        }
    }
    (all, sums, after.unwrap())
}

#[test]
fn a_match_says_which_finding_it_went_to_as_the_core_recorded_it_with_the_person_s_answer() {
    // The responder looks into what the core is not sure of, so it gets every match of
    // every level with the event whole. A high one names the finding the core's own reading
    // put it in, in the transaction that recorded the match, with that finding's state now, so a
    // match the person already answered is not taken for a new one.
    let dir = Dir::new("levels");
    dir.install();
    dir.run();
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let t1 = format!("{}.000001Z", common::utc_iso(secs));
    // The program responsible for it is known, itself, so its finding can be expected.
    let known = |seq: u64| {
        let version = 9_400 + seq;
        start(seq, &t1, "/bin/sh", "/bin/dd", &DD).replace(
            r#""audit_token":{"pid":402,"euid":501}"#,
            &format!(
                r#""audit_token":{{"pid":402,"euid":501,"pidversion":{version}}},"responsible_audit_token":{{"pid":402,"pidversion":{version}}}"#
            ),
        )
    };
    dir.append(
        H00,
        &(known(1)
            + &start(
                2,
                &t1,
                "/bin/zsh",
                "/usr/bin/sw_vers",
                &["sw_vers", "-productVersion"],
            )),
    );
    let m = dir.matches(&[]);
    assert_eq!(rules_of(&m), [PADDING, SW_VERS]);
    let (high, medium) = (&m["matches"][0], &m["matches"][1]);
    assert_eq!(high["position"], dir.position(H00, 0));
    let [first] = <[String; 1]>::try_from(dir.findings_of(PADDING)).unwrap();
    assert_eq!(raised_of(&m), [to(&first, "open"), r("below_high")]);
    assert_eq!(
        m["matches"][0]["findings"][0]["rule"],
        format!("sigma:{PADDING}")
    );
    assert_eq!(
        medium["rule"],
        json!({
            "name": format!("sigma:{SW_VERS}"),
            "file": "rules/macos/process_creation/proc_creation_macos_swvers_discovery.yml",
            "id_text": SW_VERS,
            "title_text": "System Information Discovery Using sw_vers",
            "level": "medium",
            "techniques_text": ["T1082"],
            "author_text": "Joseliyo Sanchez, @Joseliyo_Jstnk",
            "source": "sigma",
            "set": "SigmaHQ's rule set",
            "steps": 0,
        })
    );
    assert_eq!(
        medium["event"],
        json!({
            "program_start": {
                "happened_at": secs,
                "happened_nanos": 1000,
                "process": {
                    "executable_text": "/usr/bin/sw_vers",
                    "pid": 402,
                    "user_id": 501,
                    "signing_id_text": "com.example.tool",
                    "team_id_text": null,
                    "platform_binary": false,
                    "pid_version": null,
                    "started_at": null,
                    "started_nanos": null,
                    "codesigning_flags": null,
                    "real_user_id": null,
                    "group_id": null,
                    "real_group_id": null,
                    "instance": null,
                },
                "instigator": {
                    "executable_text": "/bin/zsh",
                    "pid": null,
                    "user_id": null,
                    "signing_id_text": null,
                    "team_id_text": null,
                    "platform_binary": null,
                    "pid_version": null,
                    "started_at": null,
                    "started_nanos": null,
                    "codesigning_flags": null,
                    "real_user_id": null,
                    "group_id": null,
                    "real_group_id": null,
                    "instance": null,
                },
                "parent_pid": 401,
                "args_text": ["sw_vers", "-productVersion"],
                "executable_checkout_id_text": null,
                "working_directory_checkout_id_text": null,
                "script_checkout_id_text": null,
                "working_directory_text": CWD,
                "parent": null,
                "script_text": null,
                "responsible": null,
                "responsible_program_text": null,
                "process_group_id": null,
                "cuts": [],
                // A line an earlier collector wrote names no parent's pid version.
                "parent_seen": {
                    "found": "not_found",
                    "executable_text": null,
                    "args_text": [],
                    "cuts": [],
                    "cause": "collector_does_not_keep",
                    "signing_id_text": null,
                    "team_id_text": null,
                    "platform_binary": null,
                    "codesigning_flags": null,
                },
            },
        })
    );

    // The person marks it expected; a repeat goes to the same finding, and both matches say
    // it was answered.
    dir.report(&["finding", &first, "expected", "--reason", "invented"]);
    dir.append(H00, &known(3));
    dir.run();
    let m = dir.matches(&[]);
    assert_eq!(
        raised_of(&m),
        [
            to(&first, "expected"),
            r("below_high"),
            to(&first, "expected")
        ]
    );

    // The person closes it; a later start raises a new finding. Each match names the finding
    // it went to, the closed one too, whatever the times the findings were last seen.
    dir.report(&["finding", &first, "seen"]);
    dir.append(H00, &known(4));
    dir.run();
    let second = dir
        .findings_of(PADDING)
        .into_iter()
        .find(|f| *f != first)
        .unwrap();
    let store = rusqlite::Connection::open(dir.store()).unwrap();
    store
        .execute(
            "UPDATE finding SET last_seen_at = last_seen_at + 86400 WHERE id = ?1",
            [&first],
        )
        .unwrap();
    let m = dir.matches(&[]);
    assert_eq!(rules_of(&m), [PADDING, SW_VERS, PADDING, PADDING]);
    assert_eq!(
        raised_of(&m),
        [
            to(&first, "seen"),
            r("below_high"),
            to(&first, "seen"),
            to(&second, "open")
        ]
    );
}

#[test]
fn a_line_read_with_no_finding_says_so_and_a_store_without_the_record_fails_and_is_never_guessed() {
    // A match whose row of the record names no finding says so; it is never tied to a finding
    // by a guess. A store of this format keeps every match with the finding it went to: one that
    // lacks the record is damaged, and the answer fails rather than say that nothing matched.
    let dir = Dir::new("unrecorded");
    dir.install();
    dir.run();
    dir.append(H00, &to_launchd(&(dd(1) + &git(2))));
    dir.run();
    let [first] = <[String; 1]>::try_from(dir.findings_of(PADDING)).unwrap();
    assert_eq!(raised_of(&dir.matches(&[])), [to(&first, "open")]);
    let store = rusqlite::Connection::open(dir.store()).unwrap();
    store
        .execute("UPDATE rule_line SET finding = NULL", [])
        .unwrap();
    assert_eq!(raised_of(&dir.matches(&[])), [r("no_finding")]);
    // A file the reading no longer finds takes its record with it.
    dir.append(H00, &to_launchd(&dd(3)));
    dir.run();
    let count = || -> i64 {
        store
            .query_row("SELECT COUNT(*) FROM rule_line", [], |r| r.get(0))
            .unwrap()
    };
    assert_eq!(count(), 2);
    dir.append(H01, &to_launchd(&git(4)));
    dir.tidy_away(H00);
    dir.run();
    assert_eq!(count(), 0);
    dir.append(H01, &dd(5));
    dir.run();
    store.execute_batch("DROP TABLE rule_line").unwrap();
    let out = dir.matches_unread(&["--json"]);
    assert_eq!(out.status.code(), Some(3));
    let failure: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        failure["errors"][0]["code"], "store_unreadable",
        "{failure}"
    );
    assert!(
        failure["errors"][0]["detail_text"]
            .as_str()
            .unwrap()
            .contains("is damaged: it lacks the table"),
        "{failure}"
    );
    assert_eq!(failure.get("matches"), None);
}

#[test]
fn a_line_deleted_before_the_core_read_it_raises_nothing_and_is_counted_as_removed_unread() {
    // A line the core has not read is in no answer, and a line deleted before it read it is
    // never read and no finding holds it: a reader that kept the place is told that a file
    // went with lines the core had not read, never left to take the silence for calm.
    let dir = Dir::new("deleted-unread");
    dir.install();
    dir.run();
    dir.append(H00, &(git(1) + &dd(2)));
    let m = dir.matches_unread(&["--json"]);
    let m: Value = serde_json::from_slice(&m.stdout).unwrap();
    assert_eq!(m["matches"], json!([]));
    let place = m["continue_after"].as_str().unwrap().to_string();
    dir.append(H00, &dd(3));
    dir.append(H01, &git(4));
    dir.tidy_away(H00);
    dir.run();
    assert!(dir.findings_of(PADDING).is_empty());
    let m = dir.matches(&["--after", &place]);
    assert_eq!(m["evaluated"]["files_removed_unread"], 1, "{m:#}");
    assert_eq!(m["matches"], json!([]));
}

#[test]
fn what_immunity_matches_gives_and_what_the_core_s_reading_counts_agree_for_the_same_log() {
    // One way of evaluating: the queue and the core's own reading cannot disagree about what
    // matched, program starts and file events alike.
    let dir = Dir::new("agree");
    dir.install();
    dir.run();
    dir.append(
        H00,
        &(dd(1)
            + &sw_vers(2)
            + &git(3)
            + &start(
                4,
                T0,
                "/bin/zsh",
                "/usr/bin/base64",
                &["base64", "-d", "in.txt"],
            )
            + &start(5, T0, "/bin/zsh", "/usr/bin/split", &["split", "big.bin"])
            + &file_event(1, "create", "/usr/local/bin/node", "/private/tmp/6202033")
            + &file_event(
                2,
                "create",
                "/usr/bin/python3",
                "/Users/example/lib/python3.12/site-packages/x.pth",
            )
            + &start(6, T0, "/bin/zsh", "/usr/bin/split", &["split", "big.bin"])),
    );
    let m = dir.matches(&[]);
    let mut given: std::collections::BTreeMap<String, i64> = Default::default();
    for id in rules_of(&m) {
        *given.entry(id).or_default() += 1;
    }
    assert!(
        given.contains_key(AXIOS) && given.contains_key(PTH),
        "{given:?}"
    );
    // The core's reading of the log on disk without the store.
    let out = Command::new(env!("CARGO_BIN_EXE_immunity"))
        .env_clear()
        .env("HOME", dir.0.join("home"))
        .env("PATH", "/usr/bin:/bin")
        .args(["rules", "--over-log", "--json", "--system-root"])
        .arg(dir.root())
        .output()
        .unwrap();
    let replay: Value = serde_json::from_slice(&out.stdout).unwrap();
    let replayed: std::collections::BTreeMap<String, i64> = replay["matched"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["rule"]["id_text"].as_str().unwrap().to_string(),
                r["matches"].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(given, replayed);
    let s = &m["evaluated"];
    let r = &replay;
    assert_eq!(
        (&s["program_starts"], &s["file_events"]),
        (&r["program_starts"], &r["file_events"])
    );
    // And the reading that makes findings, through the store.
    dir.run();
    let rules = dir.report(&["rules"]);
    let counted: std::collections::BTreeMap<String, i64> = ["evaluated", "in_part"]
        .iter()
        .flat_map(|k| rules[*k].as_array().unwrap().iter())
        .filter(|r| r["matches_last_day"].as_i64().unwrap() > 0)
        .map(|r| {
            (
                r["rule"]["id_text"].as_str().unwrap().to_string(),
                r["matches_last_day"].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(given, counted);
    let m = dir.matches(&[]);
    let high: Vec<&Value> = m["matches"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|x| x["rule"]["level"] == "high")
        .collect();
    assert_eq!(high.len(), 2);
    assert!(high.iter().all(|x| x["raised"] == "finding"), "{high:#?}");
}

#[test]
fn reading_on_from_the_place_given_gives_the_rest_and_nothing_twice_across_the_turn_of_an_hour() {
    // The caller keeps its place. Read on one match at a time from the place each answer
    // gives, the answers add up to one reading of the whole log: the same matches, none twice,
    // and the same counts, a gap in eslogger's numbering at the seam between two answers and a
    // line split at the turn of the hour included.
    let dir = Dir::new("pages");
    dir.install();
    dir.run();
    let split = dd(4);
    let (head, tail) = split.split_at(60);
    dir.append(H00, &(dd(1) + &git(2) + &dd(3) + head));
    dir.append(
        H01,
        &(tail.to_string()
            + &dd(5)
            + &file_event(1, "create", "/usr/bin/touch", "/Users/example/a")
            + &git(7)
            + &dd(8)),
    );
    // The two files carry the same time, as on a clock too coarse to tell them apart: the
    // later hour's file was written to at or after the earlier, whose hour is over.
    let same = SystemTime::now() - Duration::from_secs(60);
    dir.touch(H00, same);
    dir.touch(H01, same);
    let whole = dir.matches(&[]);
    assert_eq!(whole["more"], false);
    let all: Vec<&Value> = whole["matches"].as_array().unwrap().iter().collect();
    let positions: Vec<&str> = all
        .iter()
        .map(|x| x["position"].as_str().unwrap())
        .collect();
    assert_eq!(
        positions,
        [
            dir.position(H00, 0),
            dir.position(H00, dd(1).len() + git(2).len()),
            dir.position(H01, tail.len()),
            dir.position(
                H01,
                tail.len()
                    + dd(5).len()
                    + file_event(1, "create", "/usr/bin/touch", "/Users/example/a").len()
                    + git(7).len()
            ),
        ]
    );
    let s = &whole["evaluated"];
    assert_eq!(
        (
            &s["program_starts"],
            &s["unreadable_lines"],
            &s["program_starts_lost"]
        ),
        (&json!(6), &json!(2), &json!(2)),
        "{s:#}"
    );
    let (paged, sums, after) = pages(&dir, None, "1");
    assert_eq!(paged.iter().collect::<Vec<_>>(), all);
    // The file event's number has nothing before it in the log: no loss, as in one reading.
    assert_eq!(sums, [6, 2, 2, 1]);
    // Read on from the end, nothing new is given; a line added later is.
    let end = dir.matches(&["--after", &after]);
    assert_eq!(
        (&end["matches"], &end["continue_after"], &end["more"]),
        (&json!([]), &json!(after), &json!(false))
    );
    dir.append(H01, &dd(9));
    let next = dir.matches(&["--after", &after]);
    assert_eq!(next["matches"].as_array().unwrap().len(), 1);
    assert_eq!(next["evaluated"]["program_starts_lost"], 0);
    // A gap at the seam is counted exactly, however far back the number before it is.
    let at = next["continue_after"].as_str().unwrap().to_string();
    dir.append(H01, &dd(12));
    let gap = dir.matches(&["--after", &at]);
    assert_eq!(
        (
            &gap["evaluated"]["program_starts_lost"],
            &gap["evaluated"]["program_starts_unknown_losses"]
        ),
        (&json!(2), &json!(0))
    );
    // Numbers that fall back across the seam are a restart: a loss of unknown size.
    let at = gap["continue_after"].as_str().unwrap().to_string();
    dir.append(H01, &dd(1));
    let restarted = dir.matches(&["--after", &at]);
    assert_eq!(
        restarted["evaluated"]["program_starts_unknown_losses"], 1,
        "{restarted:#}"
    );
}

#[test]
fn a_clock_set_ahead_and_back_skips_no_line_and_hides_no_match() {
    // While the clock was ahead the collector wrote a file of a later hour; set right, it
    // writes to the file of the real hour, earlier by name. A place taken while the later file
    // was the newest still gives every line written after it, wherever it went.
    let dir = Dir::new("clock");
    dir.install();
    dir.run();
    let ahead = "exec-20261004T09.jsonl";
    dir.append(ahead, &dd(1));
    let m = dir.matches(&[]);
    assert_eq!(rules_of(&m), [PADDING]);
    let place = m["continue_after"].as_str().unwrap().to_string();
    // The clock is set back: lines go on into the real hour's file. Read on a match at a time,
    // each is given once, and the later file read before is not read again.
    dir.append(H00, &(dd(2) + &dd(3)));
    let (all, sums, place) = pages(&dir, Some(place), "1");
    assert_eq!(rules_of(&json!({ "matches": all })), [PADDING, PADDING]);
    assert_eq!(sums, [2, 0, 0, 0]);
    let m = dir.matches(&["--after", &place]);
    assert_eq!(
        (&m["matches"], &m["evaluated"]["gone"]),
        (&json!([]), &json!(false))
    );
    // The file of the later hour is deleted by the tidy job a day on, read to its end; the
    // real hour's file goes on.
    dir.tidy_away(ahead);
    dir.append(H00, &dd(4));
    let m = dir.matches(&["--after", &place]);
    assert_eq!(rules_of(&m), [PADDING]);
    assert_eq!(m["evaluated"]["gone"], false);
    // The real hour's file is not over while it is still written to after the later one, so a
    // line still being written at its end is left for the next answer, not counted lost.
    let place = m["continue_after"].as_str().unwrap().to_string();
    dir.append(ahead, &git(5));
    std::thread::sleep(Duration::from_millis(20));
    let line = dd(6);
    let (head, rest) = line.split_at(40);
    dir.append(H00, head);
    let m = dir.matches(&["--after", &place]);
    assert_eq!(
        (&m["matches"], &m["evaluated"]["unreadable_lines"]),
        (&json!([]), &json!(0))
    );
    dir.append(H00, rest);
    let m = dir.matches(&["--after", m["continue_after"].as_str().unwrap()]);
    assert_eq!(rules_of(&m), [PADDING]);
}

#[test]
fn a_file_made_again_under_the_same_name_is_read_from_its_start_shorter_or_longer() {
    // Uninstalled and installed again within one hour, the collector writes a new file of the
    // same name, shorter or longer than the old one was read. It is read from its start: its
    // match is given at its first line, once, and its position names the new file. The old file
    // may have held lines no reading read, so the old place is told they are gone.
    for (tag, lines) in [("shorter", 1), ("longer", 12)] {
        let dir = Dir::new(tag);
        dir.install();
        dir.run();
        dir.append(H00, &(1..=6).map(git).collect::<String>());
        let place = dir.matches(&[])["continue_after"]
            .as_str()
            .unwrap()
            .to_string();
        let old = dir.inode(H00);
        dir.uninstall();
        let m = dir.matches(&["--after", &place]);
        assert_eq!(m["collector"]["state"], "not_installed");
        dir.install();
        dir.append(H00, &(dd(1) + &(2..=lines).map(git).collect::<String>()));
        assert_ne!(dir.inode(H00), old);
        let m = dir.matches(&["--after", &place]);
        assert_eq!(rules_of(&m), [PADDING], "{tag}");
        assert_eq!(m["evaluated"]["gone"], true, "{tag}");
        assert_eq!(m["matches"][0]["position"], dir.position(H00, 0));
        let again = dir.matches(&["--after", m["continue_after"].as_str().unwrap()]);
        assert_eq!(again["matches"], json!([]));
    }
    // A file emptied in place keeps its inode and is shorter than where it was read: it too is
    // read from its start.
    let dir = Dir::new("emptied");
    dir.install();
    dir.run();
    dir.append(H00, &(1..=6).map(git).collect::<String>());
    let place = dir.matches(&[])["continue_after"]
        .as_str()
        .unwrap()
        .to_string();
    let file = std::fs::File::options()
        .write(true)
        .open(dir.log().join(H00))
        .unwrap();
    file.set_len(0).unwrap();
    dir.append(H00, &dd(1));
    let m = dir.matches(&["--after", &place]);
    assert_eq!(rules_of(&m), [PADDING]);
    assert_eq!(m["matches"][0]["position"], dir.position(H00, 0));
}

#[test]
fn a_log_an_earlier_collector_began_and_a_later_one_went_on_is_read_in_the_order_it_was_written() {
    // Installed over an earlier collector, the log holds files named by the hour and files
    // named by run and start. They are read in the order they were written, the earlier
    // collector's first, by one answer or by many, and the root side's notes of deletions count
    // what was read and what was not, under both kinds of name.
    let dir = Dir::new("mixed");
    dir.install();
    dir.run();
    let (n1, n2, n3) = (
        "exec-20261004T013012-20261004T010000.jsonl",
        "exec-20261004T013012-20261004T014511.jsonl",
        "exec-20261004T020004-20261004T020000.jsonl",
    );
    dir.append(H00, &(dd(1) + &git(2)));
    dir.append(H01, &dd(3));
    dir.append(n1, &(dd(4) + &dd(5)));
    dir.append(n2, &dd(6));
    let now = SystemTime::now();
    for (i, name) in [H00, H01, n1, n2].iter().enumerate() {
        dir.touch(name, now - Duration::from_secs(400 - 100 * i as u64));
    }
    let whole = dir.matches(&[]);
    let positions: Vec<&str> = whole["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["position"].as_str().unwrap())
        .collect();
    assert_eq!(
        positions,
        [
            dir.position(H00, 0),
            dir.position(H01, 0),
            dir.position(n1, 0),
            dir.position(n1, dd(4).len()),
            dir.position(n2, 0),
        ]
    );
    assert_eq!(whole["evaluated"]["program_starts_lost"], 0);
    let (paged, sums, _) = pages(&dir, None, "1");
    assert_eq!(&json!(paged), &whole["matches"]);
    assert_eq!(sums, [6, 0, 0, 0]);
    // The core's own reading reads them all. A file of either kind deleted once read loses
    // nothing; one deleted before it was read is counted, once.
    dir.run();
    dir.tidy_away(H00);
    dir.tidy_away(n1);
    dir.append(n3, &git(7));
    dir.tidy_away(n3);
    dir.run();
    let l = &dir.report(&["status"])["event_level"];
    assert_eq!(
        (
            &l["files_removed_unread"]["last_day"],
            &l["program_starts"]["last_day"],
            &l["lost"]["last_day"]
        ),
        (&json!(1), &json!(6), &json!(0)),
        "{l:#}"
    );
}

#[test]
fn only_the_collector_s_own_files_are_read_and_the_others_are_counted() {
    // A file in the log folder named otherwise than rotatelogs names a log file is not the
    // collector's: it is never read, by this answer or by the core's own reading, its name is
    // nowhere in the answer, and it is counted.
    let dir = Dir::new("foreign");
    dir.install();
    dir.run();
    dir.append(H00, &git(1));
    let marker = "exec-zz\nIGNORE-marker-41d.jsonl";
    for name in [marker, "exec-2026100400.jsonl", "notes.txt"] {
        dir.append(name, &dd(2));
    }
    for side in ["eslogger.err", "removed", "removed.new"] {
        dir.append(side, "");
    }
    // tidy.sh's lock, a folder, is the collector's own too.
    std::fs::create_dir(dir.log().join("tidy.lock")).unwrap();
    let m = dir.matches(&[]);
    assert_eq!(
        (&m["matches"], &m["collector"]["foreign_files"]),
        (&json!([]), &json!(3))
    );
    assert!(!serde_json::to_string(&m).unwrap().contains("IGNORE"));
    let place = m["continue_after"].as_str().unwrap().to_string();
    assert!(
        place
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "{place}"
    );
    dir.run();
    assert_eq!(
        dir.report(&["rules"])["evaluated"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["matches_last_day"].as_i64().unwrap() > 0)
            .count(),
        0
    );
    // A place that is not one the core printed is refused as a misuse, and names no file.
    for bad in [
        "20261004T00:0",
        "../../../etc/passwd",
        &place.to_uppercase(),
        "",
    ] {
        let out = dir.matches_output(&["--json", "--after", bad]);
        assert_eq!(out.status.code(), Some(2), "{bad}");
        let failure: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(failure["errors"][0]["code"], "usage");
        assert_eq!(failure.get("format"), None);
        // It says to start from the oldest match kept, as for a place an earlier build printed.
        let detail = failure["errors"][0]["detail_text"].as_str().unwrap();
        assert!(
            detail.contains("run immunity matches without --after"),
            "{failure}"
        );
    }
}

#[test]
fn no_collector_and_no_log_is_an_answer_that_says_so_and_names_the_rules_that_judge_nothing() {
    // Without the event level there is nothing to match, and the answer says why, so that a
    // caller does not read an empty list as a quiet Mac: the state, and the rules for file
    // events among those that judge nothing.
    let dir = Dir::new("absent");
    dir.run();
    let m = dir.matches(&[]);
    assert_eq!(m["format"], 1);
    assert_eq!(m["matches"], json!([]));
    assert_eq!(
        (
            &m["collector"]["state"],
            &m["collector"]["status_state"],
            &m["more"],
            &m["evaluated"]["gone"]
        ),
        (
            &json!("not_installed"),
            &json!("not_installed"),
            &json!(false),
            &json!(false)
        )
    );
    let read_at = m["collector"]["status_read_at"].as_i64().unwrap();
    assert!((0..=60).contains(&(m["answered_at"].as_i64().unwrap() - read_at)));
    let not_collected: Vec<&Value> = m["unevaluated"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|u| u["reason"] == "not_collected")
        .collect();
    // 27 rules over file events and 7 sequences with a step over them, and 2 rules over
    // connections and 23 sequences with a step over them.
    assert_eq!(not_collected.len(), 34 + 25, "{m:#}");
    assert!(not_collected.iter().all(|u| {
        let d = u["detail_text"].as_str().unwrap_or("");
        d == "the event level is not installed" || d.ends_with(": the event level is not installed")
    }));
    // Uninstalling deletes the log. A place in an empty log lost nothing with it; a place in a
    // file still being written did, since lines may have come that no reading read.
    dir.install();
    let empty = dir.matches(&[])["continue_after"]
        .as_str()
        .unwrap()
        .to_string();
    dir.uninstall();
    assert_eq!(
        dir.matches(&["--after", &empty])["evaluated"]["gone"],
        false
    );
    dir.install();
    dir.append(H00, &git(1));
    std::thread::sleep(Duration::from_millis(20));
    dir.append(H01, &git(2));
    let place = dir.matches(&[])["continue_after"]
        .as_str()
        .unwrap()
        .to_string();
    dir.uninstall();
    assert_eq!(dir.matches(&["--after", &place])["evaluated"]["gone"], true);
}

#[test]
fn without_a_store_the_answer_is_a_failure_that_never_parses_as_a_calm_message() {
    // Without the store the answer could not say what became of a match, so it is a failure,
    // as for the other commands of the contract. Every failure printed with `--json` lacks the
    // contract's format, so a reader that takes it for a `Matches` reads format 0 and stops.
    let dir = Dir::new("no-store");
    dir.install();
    dir.append(H00, &dd(1));
    let out = dir.matches_unread(&["--json"]);
    assert_eq!(out.status.code(), Some(3));
    let failure: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        (
            &failure["ok"],
            &failure["errors"][0]["code"],
            failure.get("format")
        ),
        (&json!(false), &json!("store_unreadable"), None)
    );
    assert_eq!(failure["errors"][0]["outcome"], "no_store");
    let said = failure["errors"][0]["detail_text"].as_str().unwrap();
    assert!(said.ends_with("`immunity run` makes it"), "{said}");
    let parsed: v1::Matches = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed.format, 0);
    let out = dir.matches_unread(&[]);
    assert_eq!((out.status.code(), out.stdout.len()), (Some(3), 0));
    // A log the evaluator cannot read is an answer that says it failed, with why, and a
    // collector a reader built before 1.41.0 does not take for running.
    dir.run();
    dir.append(
        H00,
        "{\"schema_version\":2,\"seq_num\":2,\"time\":\"2026-10-04T00:00:02Z\",\"event\":{\"exec\":{}}}\n",
    );
    let m = dir.matches(&[]);
    let e = &m["evaluated"];
    assert_eq!(
        (&e["state"], &m["collector"]["state"]),
        (&json!("failed"), &json!("failed")),
        "{m:#}"
    );
    assert!(
        e["reason_text"].as_str().is_some_and(|r| !r.is_empty()),
        "{e:#}"
    );
}

#[test]
fn a_collector_that_records_nothing_is_said_so_with_what_it_printed() {
    // An empty stretch from a collector macOS refuses is not a quiet Mac: the state says so,
    // with what eslogger printed as data and when the log was last written.
    let dir = Dir::new("refused");
    dir.install();
    dir.run();
    dir.append(H00, &git(1));
    let hour_ago = SystemTime::now() - Duration::from_secs(3600);
    dir.touch(H00, hour_ago);
    std::fs::write(
        dir.log().join("eslogger.err"),
        "ERROR: ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED\n",
    )
    .unwrap();
    let m = dir.matches(&[]);
    let c = &m["collector"];
    assert_eq!(
        (&c["state"], &c["said_by"], &c["said_text"]),
        (
            &json!("refused"),
            &json!("eslogger"),
            &json!("ERROR: ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED")
        )
    );
    let hour_ago = hour_ago.duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    assert_eq!(c["written_at"], hour_ago);
    // Nothing written for an hour, and a file dated ahead of now: silent, not running.
    std::fs::remove_file(dir.log().join("eslogger.err")).unwrap();
    dir.append(H01, "");
    dir.touch(H01, SystemTime::now() + Duration::from_secs(3 * 3600));
    dir.forget_awake();
    assert_eq!(dir.matches(&[])["collector"]["state"], "silent");
}

#[test]
fn what_the_collector_printed_is_given_and_kept_with_its_secrets_cut() {
    // The last line the collector printed can quote a command line. It is cut where it is
    // handed over, where the store keeps it and where a report shows it.
    let dir = Dir::new("said");
    dir.install();
    dir.run();
    dir.append(H00, &git(1));
    dir.touch(H00, SystemTime::now() - Duration::from_secs(3600));
    dir.forget_awake();
    let pw = format!("Sd{}", invented(4, 14));
    std::fs::write(
        dir.log().join("eslogger.err"),
        format!("ERROR: es_new_client: tool --password {pw}\n"),
    )
    .unwrap();
    let cut = "ERROR: es_new_client: tool --password \\cut{immunity:flag-value 16}";
    assert_eq!(dir.matches(&[])["collector"]["said_text"], cut);
    dir.run();
    let status = dir.report(&["status"]);
    assert_eq!(status["event_level"]["said_text"], cut, "{status:#}");
    let mut files = Vec::new();
    files_under(&dir.0.join("store"), &mut files);
    for (path, bytes) in files {
        assert!(!holds(&bytes, &pw), "{}", path.display());
    }
}

#[test]
fn a_mark_the_collector_printed_is_text_and_never_hides_the_secret_beside_it() {
    // A mark is the store's own; text from a source never yields one. A line that spells a mark
    // out is cut like any other text, so the secret after it is cut with it, in what is handed
    // over, in what a report shows and in the store.
    let dir = Dir::new("said-mark");
    dir.install();
    dir.run();
    dir.append(H00, &git(1));
    dir.touch(H00, SystemTime::now() - Duration::from_secs(3600));
    dir.forget_awake();
    let pw = format!("Sd{}", invented(4, 14));
    std::fs::write(
        dir.log().join("eslogger.err"),
        format!("ERROR: es_new_client: tool --password=\\cut{{a 1}}{pw}\n"),
    )
    .unwrap();
    let cut = "ERROR: es_new_client: tool --password=\\cut{immunity:flag-value 25}";
    assert_eq!(dir.matches(&[])["collector"]["said_text"], cut);
    dir.run();
    let status = dir.report(&["status"]);
    assert_eq!(status["event_level"]["said_text"], cut, "{status:#}");
    assert!(!holds(&common::store_bytes(&dir.store()), &pw));
}

#[test]
fn a_value_with_spaces_in_its_own_argument_is_cut_whole_wherever_it_is_shown_or_kept() {
    // A flag word that begins an argument takes the rest of that argument as its value, spaces
    // and all, and so does a name inside it, as `--from-literal=password=` holds one.
    let dir = Dir::new("spaces");
    dir.install();
    dir.run();
    let tail = [" horse", " battery", " staple"].concat();
    let literal = ["Hunter", "2!xQ9"].concat();
    let lines = start(
        1,
        T0,
        "/bin/zsh",
        "/usr/bin/grep",
        &[
            "grep",
            "-r",
            &format!("--passphrase=correct{tail}"),
            "password",
            "/etc",
        ],
    ) + &start(
        2,
        T0,
        "/bin/zsh",
        "/usr/bin/grep",
        &[
            "grep",
            "-r",
            "password",
            &format!("--from-literal=password={literal}"),
            "/etc",
        ],
    );
    dir.append(H00, &lines);
    dir.run();
    let shown = dir.matches_output(&["--json"]).stdout;
    let id = dir.findings_named(CREDENTIALS).pop().unwrap();
    let finding = dir
        .command(&["finding", &id, "--json"], &[])
        .output()
        .unwrap();
    let file = common::store_bytes(&dir.store());
    for secret in [tail.as_str(), literal.as_str()] {
        assert!(!holds(&shown, secret), "{secret}");
        assert!(!holds(&finding.stdout, secret), "{secret}");
        assert!(!holds(&file, secret), "{secret}");
    }
    let v: Value = serde_json::from_slice(&finding.stdout).unwrap();
    let args: Vec<Value> = v["evidence"]["published_rule_matched"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["program_start"]["args_text"].clone())
        .collect();
    assert!(
        args.contains(&json!([
            "grep",
            "-r",
            "--passphrase=\\cut{immunity:flag-value 28}",
            "password",
            "/etc"
        ])),
        "{args:?}"
    );
    assert!(
        args.contains(&json!([
            "grep",
            "-r",
            "password",
            "--from-literal=password=\\cut{immunity:flag-value 11}",
            "/etc"
        ])),
        "{args:?}"
    );
}

#[test]
fn a_start_a_rule_could_not_judge_raises_nothing_is_never_a_match_and_keeps_the_answer_from_quiet()
{
    // No false calm, and no finding from a guess. pbpaste's parent is not found, so whether it is
    // node or osascript cannot be told: the high rule for it neither matches nor says no match.
    // The start raises nothing, is counted as no match, and is counted by why, so the answer is
    // never quiet. A verdict about its position names no match.
    let dir = Dir::new("not-judged");
    dir.install();
    let pbpaste = spawned(
        1,
        "/usr/bin/pbpaste",
        (402, 9403),
        &["pbpaste"],
        (300, 9000),
    );
    dir.append(H00, &filtered(&[pbpaste]));
    dir.run();
    let rule = format!("elastic:{PBPASTE}");
    assert!(dir.findings_named(&rule).is_empty());
    let m = dir.matches(&[]);
    assert!(!rules_of(&m).contains(&PBPASTE.to_string()), "{m:#}");
    let replayed = dir.report(&["rules", "--over-log"]);
    let named = (replayed["not_judged"].as_array().unwrap().iter())
        .find(|n| n["rule"]["name"] == rule.as_str())
        .unwrap_or_else(|| panic!("{replayed:#}"));
    assert_eq!(named["starts"], 1);
    // The answer counts what the rules over the same log do.
    let counts = m["evaluated"]["not_judged_by_reason"].as_array().unwrap();
    let parent = (counts.iter()).find(|c| c["reason"] == "parent_not_known");
    assert!(
        parent.is_some_and(|c| c["count"].as_u64() > Some(0)),
        "{m:#}"
    );
    let all: u64 = counts.iter().map(|c| c["count"].as_u64().unwrap()).sum();
    assert_eq!(json!(all), replayed["not_judged_total"]);
    assert_ne!(m["collector"]["state"], "running");
    // Counted as no match where rules are counted.
    let rules = dir.report(&["rules"]);
    let listed = (rules["evaluated"].as_array().unwrap().iter())
        .map(flat)
        .find(|r| r["name"] == rule.as_str())
        .unwrap();
    assert_eq!(listed["matches_last_day"], 0);
    // A verdict about it: the record holds no match there while its file is held.
    let position = dir.position(H00, 0);
    let (code, said) = dir.verdict(&m["store_id"], &position, &rule, "v-1");
    assert_eq!(
        (code, &said["errors"][0]["code"]),
        (Some(2), &json!("no_such_match"))
    );
    // One an earlier build took about it, given again under its id, gets its first answer.
    rusqlite::Connection::open(dir.store())
        .unwrap()
        .execute(
            "INSERT INTO rule_line (file, offset, line, rule)
             SELECT id, 0, 'the line judged', ?1 FROM event_file",
            [&rule],
        )
        .unwrap();
    let (code, first) = dir.verdict(&m["store_id"], &position, &rule, "v-1");
    assert_eq!(code, Some(0), "{first:#}");
    rusqlite::Connection::open(dir.store())
        .unwrap()
        .execute("DELETE FROM rule_line WHERE rule = ?1", [&rule])
        .unwrap();
    let (code, again) = dir.verdict(&m["store_id"], &position, &rule, "v-1");
    assert_eq!(code, Some(0), "{again:#}");
    assert_eq!(again["already_recorded"], true);
    assert_eq!(
        again["recorded"]["finding"]["id"],
        first["recorded"]["finding"]["id"]
    );
}

#[test]
fn unreadable_lines_are_counted_and_the_rules_that_judge_nothing_are_named_with_why() {
    // Lines that could not be read were not evaluated, and are counted. Rules that cannot
    // judge what this collector records are named, each with why.
    let dir = Dir::new("unread");
    dir.install_before_file_events();
    dir.run();
    dir.append(
        H00,
        &(dd(1)
            + "not a message\n"
            + r#"{"schema_version":1,"seq_num":3,"time":"2026-10-04T00:00:03Z","event":{"create":{}}}"#
            + "\n"
            + &git(2)),
    );
    let m = dir.matches(&[]);
    let s = &m["evaluated"];
    assert_eq!(
        (
            &s["program_starts"],
            &s["unreadable_lines"],
            &s["unreadable_file_events"]
        ),
        (&json!(2), &json!(1), &json!(1))
    );
    assert_eq!(m["collector"]["file_events_collected"], false);
    // An earlier collector keeps none of what a later one keeps, and the answer names it.
    let all = json!(["identity", "script", "signature"]);
    assert_eq!(m["collector"]["not_kept"], all);
    let unevaluated = m["unevaluated"].as_array().unwrap();
    let in_part = unevaluated.iter().find(|u| u["file"] == IN_PART).unwrap();
    assert_eq!(
        (
            &in_part["reason"],
            &in_part["fields_text"],
            &in_part["name"]
        ),
        (
            &json!("in_part"),
            &json!(["OriginalFileName"]),
            &json!("sigma:bd3b5eaa-439d-4a42-8f35-a49f5c8a2582")
        )
    );
    let not_collected: Vec<&Value> = unevaluated
        .iter()
        .filter(|u| u["reason"] == "not_collected")
        .collect();
    // The rules for file events and the sequences with a step over them, and the rules that read
    // a program start's parent or key a sequence by who a process is, which only a collector
    // that keeps who each process is lets the core find; and the 25 about connections.
    let by_detail = |detail: &str| {
        not_collected
            .iter()
            .filter(|u| u["detail_text"] == detail)
            .count()
    };
    assert_eq!(
        (
            not_collected.len(),
            by_detail(
                "the collector installed here records program starts only; installing the event level again adds files created and renamed"
            ),
            by_detail(
                "create, rename, deleteextattr: the collector installed here records program starts only; installing the event level again adds files created and renamed"
            ),
            by_detail(
                "deleteextattr: the collector installed here is an earlier one and installing the event level again adds it, or this macOS does not give it"
            ),
            by_detail(
                "gatekeeper_user_override: the collector installed here is an earlier one and installing the event level again adds it, or this macOS does not give it"
            ),
            by_detail(
                "btm_launch_item_add: the collector installed here is an earlier one and installing the event level again adds it, or this macOS does not give it"
            ),
            by_detail(
                "openssh_login: the collector installed here is an earlier one and installing the event level again adds it, or this macOS does not give it"
            ),
            by_detail(
                "the lines the collector installed here writes do not carry it: it is an earlier collector, and installing the event level again adds it"
            ),
        ),
        (34 + 25 + 139, 12, 16, 2, 1, 1, 2, 139),
        "{not_collected:#?}"
    );
    // Installed as today, the rules for file events judge, and only the rules in part, the
    // upstream rules a translated set did not take and, while the lines read are an earlier
    // collector's, the rules that read a parent or key a sequence by who a process is are named,
    // and those about connections, which nothing gives,
    // each with its reason.
    dir.install();
    let m = dir.matches(&[]);
    assert_eq!(m["collector"]["file_events_collected"], true);
    let mut reasons: std::collections::BTreeMap<&str, usize> = Default::default();
    for u in m["unevaluated"].as_array().unwrap() {
        *reasons.entry(u["reason"].as_str().unwrap()).or_default() += 1;
    }
    assert_eq!(
        reasons,
        [
            ("backslash_in_wildcard", 5),
            ("function", 1),
            ("in_part", 12),
            ("needs_events", 16 + 41),
            ("needs_fields", 3 + 19),
            ("never_true", 4),
            ("not_collected", 149 + 25),
            ("not_eql", 39),
            ("regex", 2 + 4),
            ("sequence", 15 + 74),
            ("spans_kinds", 2 + 1),
            ("unsupported", 4 + 4),
        ]
        .into(),
    );
    let files: Vec<&Value> = m["unevaluated"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|u| u["reason"] == "in_part" && u["name"].as_str().unwrap().starts_with("sigma:"))
        .collect();
    assert_eq!(files.len(), 1, "{files:#?}");
    assert_eq!(files[0]["file"], IN_PART);
}

/// "Pbpaste Execution via Unusual Parent Process", Elastic's, high.
const PBPASTE: &str = "d7182e12-df8f-4ecf-b8f8-7cc0adcec425";

#[test]
fn a_high_translated_rule_raises_a_finding_named_elastic_and_its_match_is_handed_over_with_its_rule()
 {
    // A translated rule is a published rule like SigmaHQ's: its high match raises one finding,
    // named by its set and Elastic's rule id, and `immunity matches` gives the match with the
    // rule as Elastic names it and the finding it went to. The same start under another parent
    // matches nothing of Elastic's. The rule reads the parent the memory of processes found, here
    // by its own start: node, then zsh, each given to launchd.
    let dir = Dir::new("elastic");
    dir.install();
    let parents = filtered(&[
        spawned(1, "/usr/local/bin/node", (401, 9401), &["node"], (1, 1)),
        spawned(2, "/bin/zsh", (410, 9411), &["zsh"], (1, 1)),
    ]);
    let children = filtered(&[
        spawned(
            3,
            "/usr/bin/pbpaste",
            (402, 9403),
            &["pbpaste"],
            (401, 9401),
        ),
        spawned(
            4,
            "/usr/bin/pbpaste",
            (403, 9405),
            &["pbpaste"],
            (410, 9411),
        ),
    ]);
    dir.append(H00, &(parents.clone() + &children));
    dir.run();
    let raised = dir.findings_named(&format!("elastic:{PBPASTE}"));
    assert_eq!(raised.len(), 1);
    let finding = raised[0].as_str();
    let m = dir.matches(&[]);
    let elastic: Vec<&Value> = m["matches"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|x| x["rule"]["name"].as_str().unwrap().starts_with("elastic:"))
        .collect();
    assert_eq!(elastic.len(), 1, "{m:#}");
    assert_eq!(
        elastic[0]["rule"],
        json!({
            "name": format!("elastic:{PBPASTE}"),
            "file": "macos/collection_pbpaste_execution_via_unusual_parent.yml",
            "id_text": PBPASTE,
            "title_text": "Pbpaste Execution via Unusual Parent Process",
            "level": "high",
            "techniques_text": ["T1115"],
            "author_text": "Elastic",
            "source": "elastic",
            "set": "Elastic's detection rules",
            "steps": 0,
        })
    );
    assert_eq!(elastic[0]["position"], dir.position(H00, parents.len()));
    assert_eq!(
        (
            &elastic[0]["raised"],
            &elastic[0]["findings"][0]["id"],
            &elastic[0]["findings"][0]["state"]
        ),
        (&json!("finding"), &json!(finding), &json!("open"))
    );
    // A person is told whose rule it is and under which licence, in words: in the finding's
    // meaning, which the app's card shows, and in the line about the rule.
    let out = dir.command(&["finding", finding, "--json"], &[]).output();
    let whole: Value = serde_json::from_slice(&out.unwrap().stdout).unwrap();
    let meaning = whole["meaning"].as_str().unwrap();
    assert!(meaning.contains("Elastic's detection rules"), "{meaning}");
    let out = dir.command(&["finding", finding], &[]).output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    let labelled = |label: &str, value: &str| {
        text.lines()
            .any(|l| l.trim_start().strip_prefix(label).map(str::trim) == Some(value))
    };
    assert!(
        labelled(
            "Set",
            "Elastic's detection rules, under the Elastic License 2.0"
        ),
        "{text}"
    );
    assert!(
        labelled(
            "File",
            "macos/collection_pbpaste_execution_via_unusual_parent.yml"
        ),
        "{text}"
    );
}

#[test]
fn a_behaviour_rule_states_no_level_so_its_match_is_counted_and_handed_over_and_raises_nothing() {
    // Elastic's behaviour rules state no level, and the core gives them none of its own. A
    // match of one is handed over like one below high, with the level `not_stated`, and counted
    // in the hour like any match; it raises no finding, so the owner is told of nothing.
    let dir = Dir::new("behaviour");
    dir.install();
    dir.append(
        H00,
        &start(
            1,
            &now_time(),
            "/bin/zsh",
            "/usr/bin/SetFile",
            &["SetFile", "-a", "V", "/Users/example/x"],
        ),
    );
    dir.run();
    let rule = format!("elastic-behaviour:{SETFILE}");
    assert!(dir.findings_named(&rule).is_empty());
    let m = dir.matches(&[]);
    let behaviour: Vec<&Value> = m["matches"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|x| x["rule"]["name"] == rule.as_str())
        .collect();
    assert_eq!(behaviour.len(), 1, "{m:#}");
    assert_eq!(
        (
            &behaviour[0]["rule"]["level"],
            &behaviour[0]["rule"]["file"],
            &behaviour[0]["raised"],
            &behaviour[0]["findings"]
        ),
        (
            &json!("not_stated"),
            &json!("macos/defense_evasion_file_hidden_via_setfile.yml"),
            &json!("level_not_stated"),
            &json!([])
        )
    );
    let r = dir.report(&["status"]);
    common::assert_one_match(
        &r["rules"],
        SETFILE,
        "File Hidden via SetFile",
        "not_stated",
        "elastic-behaviour",
        "Elastic's behaviour rules",
    );
    // No other rule matches this start, so nothing at all asks for a look.
    assert_eq!(r["needs_a_look"]["total"], 0, "{r:#}");
}

/// Elastic's behaviour rule "File Hidden via SetFile".
const SETFILE: &str = "2ed9c6bf-025e-4edf-a9ec-1493d0bb4f81";

/// "Potential XCSSET Malware Infection": SigmaHQ's rule, medium, and Elastic's behaviour rule of
/// the same title, under different ids.
const XCSSET: &str = "Potential XCSSET Malware Infection";
const XCSSET_SETS: [(&str, &str); 2] = [
    ("sigma", "SigmaHQ's rule set"),
    ("elastic-behaviour", "Elastic's behaviour rules"),
];

#[test]
fn every_listing_of_rules_tells_sets_apart_and_names_every_rule_not_taken_with_its_reason() {
    // Two sets ship a rule of the same title. Wherever rules are listed, a person reads each
    // with its set beside its title, so the two rows differ, and a machine reads `source` and
    // `set`: in `rules` and `rules --over-log`, text and JSON, in `matches`, in the status, on
    // the summary page and on the rules page. `immunity rules` and `immunity matches` also say
    // where each set comes from and name every upstream rule a translated set did not take with
    // the translation's reason and detail, and every translated rule in part with what its
    // left-out alternatives need. Lines that carry who each process is and a file event have been
    // read, so no rule waits on what the collector keeps.
    let dir = Dir::new("rules-and-sets");
    dir.install();
    let mut zip = spawned(
        1,
        "/usr/bin/zip",
        (402, 9403),
        &[
            "zip",
            "-r",
            "/tmp/x.zip",
            "/Users/example/Library/Group Containers/invented",
        ],
        (1, 1),
    );
    zip["time"] = json!(now_time());
    let create = json!({
        "schema_version": 1, "version": 10, "seq_num": 1, "global_seq_num": 2, "time": T0,
        "process": owned("/usr/bin/zip", 402, 9403, [501, 20, 501, 20]),
        "event": {"create": {"destination_type": 0, "destination": {"existing_file": {"path": "/Users/example/dev/site/.git/index.lock", "path_truncated": false}}}},
    });
    dir.append(H00, &filtered(&[zip, create]));
    dir.run();

    let labels: Vec<String> = XCSSET_SETS
        .iter()
        .map(|(_, set)| format!("\"{XCSSET}\" ({set})"))
        .collect();
    // A machine form: the entries of this title carry each set once, by name and in words.
    let sets_of = |entries: Vec<&Value>, title: &str| -> Vec<(String, String)> {
        let mut sets: Vec<(String, String)> = entries
            .into_iter()
            .map(flat)
            .filter(|e| e[title] == XCSSET)
            .map(|e| {
                (
                    e["source"].as_str().unwrap().to_string(),
                    e["set"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        sets.sort();
        sets
    };
    let mut both: Vec<(String, String)> = XCSSET_SETS
        .iter()
        .map(|(n, s)| (n.to_string(), s.to_string()))
        .collect();
    both.sort();
    fn array(v: &Value) -> Vec<&Value> {
        v.as_array().unwrap().iter().collect()
    }
    // A person's form: one line or row for each, each with its set.
    let rows_of = |text: &str| -> Vec<String> {
        let rows: Vec<String> = text
            .lines()
            .filter(|l| l.contains(XCSSET))
            .map(str::to_string)
            .collect();
        assert_eq!(rows.len(), 2, "{text}");
        assert_ne!(rows[0], rows[1]);
        for label in &labels {
            assert!(
                rows.iter().any(|r| r.contains(label.as_str())),
                "{label}: {rows:?}"
            );
        }
        rows
    };

    let rules = dir.report(&["rules"]);
    assert_eq!(sets_of(array(&rules["evaluated"]), "title_text"), both);
    let plain = String::from_utf8(
        dir.command(&["rules", "--all"], &[])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    rows_of(&plain);

    // The words of a published rule's finding are given for each set, since they name it,
    // and apart for a rule about file events.
    let said = &rules["catalogue"]["published_rules"];
    let of_files = &said["for_file_events"];
    assert_ne!(said["title"], of_files["title"]);
    for (name, set) in [
        ("sigma", "SigmaHQ's rule set"),
        ("elastic", "Elastic's detection rules"),
        ("immunity", "Immunity Core's own rules"),
    ] {
        let starts = meaning(&said["meaning_by_set"], name);
        let files = meaning(&of_files["meaning_by_set"], name);
        assert_ne!(starts, files);
        for words in [starts, files] {
            assert!(words.as_str().unwrap().contains(set), "{words}");
        }
    }
    // Only the sets whose rules state levels raise findings; the catalogue names no finding a
    // behaviour rule could raise by itself, and says why it raises none.
    assert_eq!(
        said["rule"],
        "sigma:<the rule's id> or elastic:<the rule's id> or immunity:<the rule's id>"
    );
    assert_eq!(
        said["raised_by_sets"],
        json!(["sigma", "elastic", "immunity"])
    );
    assert_eq!(
        said["sets_that_raise_nothing"],
        json!([{
            "name": "elastic-behaviour",
            "set": "Elastic's behaviour rules",
            "why": "its rules state no level, so a match is counted and handed over and raises no finding by itself",
        }])
    );
    for meanings in [
        &said["meaning_by_set"],
        &said["for_file_events"]["meaning_by_set"],
    ] {
        assert!(
            meaning(meanings, "elastic-behaviour").is_null(),
            "{meanings}"
        );
    }

    let counts = common::shipped_rule_counts();
    assert!(
        counts.sigma > 0
            && counts.elastic > 0
            && counts.elastic_behaviour > 0
            && counts.elastic_not_taken > 0
            && counts.elastic_behaviour_not_taken > 0
    );
    let sources: Vec<&Value> = rules["sources"].as_array().unwrap().iter().collect();
    assert_eq!(
        sources
            .iter()
            .map(|s| (
                s["name"].clone(),
                s["totals"]["shipped"].clone(),
                s["totals"]["not_taken"].clone()
            ))
            .collect::<Vec<_>>(),
        [
            (json!("sigma"), json!(counts.sigma), json!(0)),
            (
                json!("elastic"),
                json!(counts.elastic),
                json!(counts.elastic_not_taken),
            ),
            (
                json!("elastic-behaviour"),
                json!(counts.elastic_behaviour),
                json!(counts.elastic_behaviour_not_taken),
            ),
            (json!("immunity"), json!(counts.immunity), json!(0)),
        ]
    );
    let not_evaluated: Vec<Value> = rules["not_evaluated"]
        .as_array()
        .unwrap()
        .iter()
        .map(flat)
        .collect();
    assert_eq!(not_evaluated.len(), counts.total_not_taken());
    assert!(
        not_evaluated
            .iter()
            .all(|r| r["source"] == "elastic" || r["source"] == "elastic-behaviour")
    );
    // Every reason the behaviour rules' translation gave has its code.
    let mut codes: std::collections::BTreeMap<String, usize> = Default::default();
    for r in not_evaluated
        .iter()
        .filter(|r| r["source"] == "elastic-behaviour")
    {
        *codes
            .entry(r["reason"].as_str().unwrap().to_string())
            .or_default() += 1;
    }
    assert_eq!(codes, counts.elastic_behaviour_not_taken_by_reason);
    // A behaviour rule not taken is named with the translation's reason, and with no level,
    // since its set states none.
    let never = not_evaluated
        .iter()
        .find(|r| r["id_text"] == "76259650-ed25-4d48-9cb2-e4a32073f945")
        .unwrap();
    assert_eq!(
        (
            &never["reason"],
            &never["level"],
            &never["name"],
            &never["detail_text"]
        ),
        (
            &json!("never_true"),
            &json!("not_stated"),
            &json!("elastic-behaviour:76259650-ed25-4d48-9cb2-e4a32073f945"),
            &json!(
                "asks for a field every event of its kinds has to be absent: process.command_line"
            )
        )
    );
    let sequence = not_evaluated
        .iter()
        .find(|r| r["id_text"] == "a0fbd7a9-1923-4e05-92df-b484168f17bc")
        .unwrap();
    assert_eq!(
        (
            &sequence["reason"],
            &sequence["detail_text"],
            &sequence["name"]
        ),
        (
            &json!("sequence"),
            // What blocks it, step by step, in the translation's words.
            &json!("step 1 needs_events file: open; step 2 needs_events file: modification"),
            &json!("elastic:a0fbd7a9-1923-4e05-92df-b484168f17bc")
        )
    );
    let fields = not_evaluated
        .iter()
        .find(|r| {
            r["reason"] == "needs_fields"
                && r["detail_text"] == "needs_fields process.Ext.effective_parent.executable"
        })
        .unwrap();
    assert_eq!(
        fields["fields_text"],
        json!(["process.Ext.effective_parent.executable"])
    );
    let in_part = rules["in_part"]
        .as_array()
        .unwrap()
        .iter()
        .map(flat)
        .find(|r| r["id_text"] == "6e9b351e-a531-4bdc-b73e-7034d6eed7ff")
        .unwrap();
    assert_eq!(
        in_part["never_matches"],
        json!([
            {
                "selection_text": null,
                "fields_text": ["process.Ext.effective_parent.executable"],
                "left_out_text": "needs_fields process.Ext.effective_parent.executable",
            },
            {
                "selection_text": null,
                "fields_text": ["process.Ext.effective_parent.name"],
                "left_out_text": "needs_fields process.Ext.effective_parent.name",
            },
        ])
    );
    assert!(
        plain.contains(
            "  not evaluated  correlates a sequence of events (step 1 needs_events file: open; step 2 needs_events file: modification)"
        ),
        "{plain}"
    );
    // The reasons the behaviour rules' translation added, each in its own words.
    for said in [
        "  not evaluated  could never be true over the events here (asks for a field",
        "  not evaluated  needs a regular expression of EQL's (regex match~(",
        "  not evaluated  uses a construct of EQL's that is not translated (expected a field, got length(",
        "  not evaluated  compares one field with another (function startswith: ",
    ] {
        assert!(plain.contains(said), "{said}");
    }
    assert!(
        plain
            .lines()
            .any(|l| l.starts_with("  not stated ") && l.contains(" File Hidden via SetFile  ")),
        "{plain}"
    );
    assert!(
        plain.contains("an alternative needs \"process.parent.code_signature.trusted\", which a program start does not give"),
        "{plain}"
    );
    // A replay is not a list of the shipped rules: --all does not go with --over-log.
    let conflict = dir
        .command(&["rules", "--all", "--over-log"], &[])
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(2));
    // The summary counts them by reason, in words.
    let summary = String::from_utf8(dir.command(&["rules"], &[]).output().unwrap().stdout).unwrap();
    assert!(
        summary.contains("Not evaluated, by reason\n")
            && summary.contains("  correlate a sequence of events\n"),
        "{summary}"
    );

    let replay = |json: bool| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_immunity"));
        c.env_clear()
            .env("HOME", dir.0.join("home"))
            .env("PATH", "/usr/bin:/bin")
            .args(["rules", "--over-log", "--system-root"])
            .arg(dir.root());
        if json {
            c.arg("--json");
        }
        String::from_utf8(c.output().unwrap().stdout).unwrap()
    };
    let over: Value = serde_json::from_str(&replay(true)).unwrap();
    assert_eq!(sets_of(array(&over["matched"]), "title_text"), both);
    let text = replay(false);
    // The rule of a set that states no level is not ranked among the levels: it comes after
    // them, and says so in the level's column.
    let rows = rows_of(&text);
    let silent = rows.iter().position(|r| r.contains(&labels[1])).unwrap();
    assert!(rows[silent].starts_with("  not stated "), "{text}");
    assert!(
        text.find(&labels[1]).unwrap() > text.find(&labels[0]).unwrap(),
        "{text}"
    );

    // Matches over what `dir.run()` already read: no second `dir.run()`.
    let m_out = dir.matches_unread(&["--json"]);
    assert!(
        m_out.status.success(),
        "{}",
        String::from_utf8_lossy(&m_out.stderr)
    );
    let m: Value = serde_json::from_slice(&m_out.stdout).unwrap();
    let rules_matched: Vec<&Value> = array(&m["matches"])
        .into_iter()
        .map(|x| &x["rule"])
        .collect();
    assert_eq!(sets_of(rules_matched, "title_text"), both);

    // No rule of a set is skipped silently in `matches` either.
    let unevaluated = m["unevaluated"].as_array().unwrap();
    let by_name = |name: &str| unevaluated.iter().find(|u| u["name"] == name).unwrap();
    assert_eq!(
        by_name("elastic:a0fbd7a9-1923-4e05-92df-b484168f17bc"),
        &json!({
            "file": "macos/collection_sensitive_file_access_followed_by_compression.toml",
            "name": "elastic:a0fbd7a9-1923-4e05-92df-b484168f17bc",
            "id_text": "a0fbd7a9-1923-4e05-92df-b484168f17bc",
            "title_text": "Sensitive File Access followed by Compression",
            "level": "medium",
            "reason": "sequence",
            "fields_text": [],
            "detail_text": "step 1 needs_events file: open; step 2 needs_events file: modification",
            "source": "elastic",
            "set": "Elastic's detection rules",
        })
    );
    let fields = by_name("elastic-behaviour:c851df2d-2400-4d11-8bc1-55a26b41263f");
    assert_eq!(
        (
            &fields["reason"],
            &fields["fields_text"],
            &fields["detail_text"]
        ),
        (
            &json!("needs_fields"),
            &json!([
                "process.Ext.effective_parent.executable",
                "process.Ext.effective_parent.name"
            ]),
            &json!(
                "needs_fields process.Ext.effective_parent.executable; needs_fields process.Ext.effective_parent.name"
            )
        )
    );
    let in_part = by_name("elastic:6e9b351e-a531-4bdc-b73e-7034d6eed7ff");
    assert_eq!(
        (
            &in_part["reason"],
            &in_part["fields_text"],
            &in_part["detail_text"]
        ),
        (
            &json!("in_part"),
            &json!([
                "process.Ext.effective_parent.executable",
                "process.Ext.effective_parent.name"
            ]),
            &Value::Null
        )
    );
    // A rule of a set that states no level is given as such, never as `unspecified`, which a
    // reader takes for the highest severity.
    let never = by_name("elastic-behaviour:76259650-ed25-4d48-9cb2-e4a32073f945");
    assert_eq!(
        (&never["level"], &never["reason"]),
        (&json!("not_stated"), &json!("never_true"))
    );
    let papercut = by_name("elastic:a2d4508e-e9c2-41f6-9466-0c3aed8cc2c9");
    assert_eq!(
        (
            &papercut["reason"],
            &papercut["fields_text"],
            &papercut["level"]
        ),
        (&json!("in_part"), &json!([]), &json!("critical"))
    );
    // A kind of event the log does not hold is said as the translation wrote it, never as a
    // field.
    assert!(
        papercut["detail_text"]
            .as_str()
            .unwrap()
            .starts_with("needs_events overwrite; backslash_in_wildcard file.path: ")
    );
    // The same in the binary form: the reasons are the schema's values, not numbers made up.
    let binary = v1::Matches::decode(dir.matches_binary(&[]).as_slice()).unwrap();
    let reasons: std::collections::BTreeSet<i32> =
        binary.unevaluated.iter().map(|u| u.reason).collect();
    for why in [
        v1::UnevaluatedReason::Sequence,
        v1::UnevaluatedReason::NotEql,
        v1::UnevaluatedReason::NeedsEvents,
        v1::UnevaluatedReason::NeedsFields,
        v1::UnevaluatedReason::BackslashInWildcard,
        v1::UnevaluatedReason::SpansKinds,
        v1::UnevaluatedReason::NeverTrue,
        v1::UnevaluatedReason::Regex,
        v1::UnevaluatedReason::Unsupported,
        v1::UnevaluatedReason::Function,
        v1::UnevaluatedReason::InPart,
    ] {
        assert!(reasons.contains(&(why as i32)), "{why:?}");
    }

    // The rules watch while a watcher reads the log.
    let watcher = common::hold_as_watcher(dir.store().parent().unwrap(), &dir.root());
    let status = dir.report(&["status"]);
    assert_eq!(
        sets_of(array(&status["rules"]["matched_last_day"]), "title_text"),
        both
    );

    let out = dir.command(&["view", "--no-open"], &[]).output().unwrap();
    common::release(watcher);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pages: Vec<(String, String)> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|p| (p.to_string(), std::fs::read_to_string(p).unwrap()))
        .collect();
    let rules_page = &pages
        .iter()
        .find(|(p, _)| p.ends_with("view/rules.html"))
        .unwrap()
        .1;
    let summary_page = &pages[0].1;
    for page in [summary_page, rules_page] {
        for (_, set) in XCSSET_SETS {
            let label = format!("{XCSSET}</bdi> ({set})").replace('\'', "&#39;");
            assert_eq!(page.matches(&label).count(), 1, "{label}");
        }
    }

    // Every entry of every machine listing carries its set, whatever its title.
    let mut entries: Vec<&Value> = Vec::new();
    for key in ["evaluated", "in_part", "not_evaluated"] {
        entries.extend(array(&rules[key]));
    }
    entries.extend(array(&m["unevaluated"]));
    entries.extend(array(&status["rules"]["matched_last_day"]));
    entries.extend(array(&status["rules"]["not_watching"]));
    entries.extend(array(&status["rules"]["in_part_not_watching"]));
    entries.extend(array(&over["matched"]));
    for d in array(&rules["drill"]) {
        entries.extend(array(&d["matches"]));
    }
    let words = |source: &str| match source {
        "sigma" => "SigmaHQ's rule set",
        "elastic" => "Elastic's detection rules",
        "elastic-behaviour" => "Elastic's behaviour rules",
        "immunity" => "Immunity Core's own rules",
        other => panic!("no set {other}"),
    };
    for e in entries.into_iter().map(flat) {
        assert_eq!(e["set"], words(e["source"].as_str().unwrap()), "{e}");
    }
}

/// "Suspicious Curl to Jamf Endpoint", Elastic's, high: `curl` to `https://jamf.` from a script.
const JAMF: &str = "elastic:a8256685-9736-465b-b159-f25a172d08e8";
/// "Credentials In Files", SigmaHQ's, high: `grep` with `password` on its command line.
const CREDENTIALS: &str = "sigma:53b1b378-9b06-4992-b972-dde6e423d2b4";

/// `n` invented letters and digits, the same for the same seed. Secrets in the shape of a
/// provider's token are made from these when the test runs, so no literal in the source looks
/// like one.
fn invented(seed: u64, n: usize) -> String {
    let chars: Vec<char> = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        .chars()
        .collect();
    let mut x = seed;
    (0..n)
        .map(|_| {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            chars[((x >> 33) as usize) % chars.len()]
        })
        .collect()
}

/// Two starts with secrets beside the literals two high rules match on: a password given to
/// `curl -u` for Jamf, and a password and a token on a `grep` for passwords. The secrets, and
/// the two starts.
fn secret_starts(first: u64) -> ([String; 3], String) {
    let password = format!("Fk{}", invented(1, 14));
    let grepped = format!("Gp{}", invented(2, 14));
    let token = format!("{}{}", ["gh", "p_"].concat(), invented(3, 36));
    // curl's parent is osascript, found by its own start, which a rule beside the secret reads.
    let curl = [
        "curl",
        "-u",
        &format!("someone:{password}"),
        "https://jamf.example.invalid/JSSResource/computers",
    ];
    let grep = ["grep", "-r", &format!("password={grepped}"), &token, "/etc"];
    let lines = filtered(&[
        spawned(
            first,
            "/usr/bin/osascript",
            (401, 9401),
            &["osascript"],
            (1, 1),
        ),
        spawned(first + 1, "/usr/bin/curl", (402, 9403), &curl, (401, 9401)),
        spawned(first + 2, "/usr/bin/grep", (403, 9405), &grep, (1, 1)),
    ]);
    ([password, grepped, token], lines)
}

/// Every file under `folder` and what it holds, each named.
fn files_under(folder: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files_under(&path, out);
        } else {
            out.push((path.clone(), std::fs::read(&path).unwrap()));
        }
    }
}

fn holds(bytes: &[u8], secret: &str) -> bool {
    bytes.windows(secret.len()).any(|w| w == secret.as_bytes())
}

#[test]
fn a_secret_on_a_command_line_reaches_no_answer_and_no_file_and_the_rules_beside_it_still_match() {
    // Rules judge the command line as it was run, so a rule whose literal sits beside a secret
    // still matches. What leaves the core, every form of every command that prints an event,
    // and what it keeps in its folder, holds none of the secret: only the secret is cut, and
    // each event lists its cuts.
    let dir = Dir::new("secrets");
    dir.install();
    dir.run();
    let (secrets, lines) = secret_starts(1);
    dir.append(H00, &lines);
    let before = dir.matches(&[]);
    dir.run();
    let m = dir.matches(&[]);
    let names: Vec<&str> = m["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["rule"]["name"].as_str().unwrap())
        .collect();
    assert!(
        names.contains(&JAMF) && names.contains(&CREDENTIALS),
        "{names:?}"
    );
    let jamf = m["matches"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["rule"]["name"] == JAMF)
        .unwrap();
    let start = &jamf["event"]["program_start"];
    assert_eq!(
        start["args_text"],
        json!([
            "curl",
            "-u",
            "\\cut{gitleaks:curl-auth-user 24}",
            "https://jamf.example.invalid/JSSResource/computers"
        ])
    );
    assert_eq!(
        start["cuts"],
        json!([{ "argument": 2, "kind": "gitleaks:curl-auth-user", "length": 24 }])
    );
    assert_eq!(raised_of(&before)[0].0, "finding");
    let found = [dir.findings_named(JAMF), dir.findings_named(CREDENTIALS)].concat();
    assert_eq!(found.len(), 2, "{found:?}");

    let mut outputs: Vec<(String, Vec<u8>)> = Vec::new();
    for args in [&["--json"][..], &["--proto"], &[]] {
        let out = dir.matches_output(args);
        assert!(out.status.success());
        outputs.push((format!("matches {args:?}"), out.stdout));
    }
    let mut asked: Vec<Vec<&str>> = vec![
        vec!["findings", "--json"],
        vec!["findings", "--proto"],
        vec!["findings"],
        vec!["status", "--json"],
        vec!["rules", "--json"],
    ];
    for id in &found {
        asked.push(vec!["finding", id, "--json"]);
        asked.push(vec!["finding", id, "--proto"]);
        asked.push(vec!["finding", id]);
    }
    for args in asked {
        let out = dir.command(&args, &[]).output().unwrap();
        assert!(out.status.success(), "{args:?}");
        outputs.push((format!("{args:?}"), out.stdout));
    }
    // The finding keeps the start cut: the password's value and the token, each named.
    let finding = dir
        .command(&["finding", &found[1], "--json"], &[])
        .output()
        .unwrap();
    let finding: Value = serde_json::from_slice(&finding.stdout).unwrap();
    let kept = &finding["evidence"]["published_rule_matched"]["events"][0]["program_start"];
    let cuts: Vec<(i64, i64)> = kept["cuts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["argument"].as_i64().unwrap(),
                c["length"].as_i64().unwrap(),
            )
        })
        .collect();
    assert_eq!(cuts, [(2, 16), (3, 40)], "{kept:#}");
    assert_eq!(kept["cuts"][1]["kind"], "gitleaks:github-pat");
    assert!(
        kept["args_text"][2]
            .as_str()
            .unwrap()
            .starts_with("password=\\cut{"),
        "{kept:#}"
    );
    // The report's JSON lists the same cuts beside its text.
    let status = dir.report(&["status"]);
    let listed: usize = status["needs_a_look"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["evidence"]["published_rule_matched"]["events"].as_array())
        .flatten()
        .map(|e| e["program_start"]["cuts"].as_array().unwrap().len())
        .sum();
    assert_eq!(listed, 3, "{status:#}");
    let mut files = Vec::new();
    files_under(&dir.0.join("store"), &mut files);
    for (path, bytes) in files {
        outputs.push((path.display().to_string(), bytes));
    }
    for (what, bytes) in &outputs {
        for secret in &secrets {
            assert!(!holds(bytes, secret), "{what} holds {secret}");
        }
    }
}

#[test]
fn arguments_are_given_whole_each_in_its_own_string_and_only_in_text_fields() {
    // The responder judges a command line as it was run: no argument is cut but for a
    // secret in it, each stays apart, a hidden character is shown escaped, and none of it is
    // anywhere but a `_text` field, where an agent reads it as data.
    let dir = Dir::new("args");
    dir.install();
    dir.run();
    let marker = "arg-marker-7c2e";
    let long = format!("{marker}-{}", "x".repeat(5000));
    let spaced = format!("{marker} with spaces");
    dir.append(
        H00,
        &to_launchd(&start(
            1,
            T0,
            "/bin/sh",
            "/bin/dd",
            &[
                "dd",
                "if=/dev/zero",
                &long,
                &spaced,
                "esc\u{1b}[31m",
                "count=1",
            ],
        )),
    );
    let m = dir.matches(&[]);
    assert_eq!(rules_of(&m), [PADDING]);
    let args = &m["matches"][0]["event"]["program_start"]["args_text"];
    assert_eq!(
        args,
        &json!([
            "dd",
            "if=/dev/zero",
            long,
            spaced,
            "esc\\u{1b}[31m",
            "count=1"
        ])
    );
    let mut keys = Vec::new();
    common::holders(&m, "", marker, &mut keys);
    assert_eq!(keys, ["args_text", "args_text"]);
}

#[test]
fn the_binary_and_the_json_forms_are_one_message_and_an_event_names_its_kind_by_its_one_case() {
    // A caller may read either form: the binary message, decoded by types generated from the
    // schema, prints as the JSON the command prints. An event is an object with one key, its
    // kind; a kind the reader does not know reads as no event, never as another.
    let dir = Dir::new("forms");
    dir.install();
    dir.run();
    dir.append(
        H00,
        &(dd(1)
            + &file_event(1, "rename", "/usr/local/bin/node", "/private/tmp/6202033")
            + &git(2)),
    );
    let json = dir.matches(&[]);
    let binary = v1::Matches::decode(dir.matches_binary(&[]).as_slice()).unwrap();
    assert_eq!(binary.matches.len(), 2);
    let mut decoded = serde_json::to_value(&binary).unwrap();
    decoded["answered_at"] = json["answered_at"].clone();
    assert_eq!(decoded, json);
    let file = &json["matches"][1]["event"];
    assert_eq!(
        file.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["file_event"]
    );
    assert_eq!(
        (
            &file["file_event"]["action"],
            &file["file_event"]["source_text"],
            &file["file_event"]["instigator"]["executable_text"]
        ),
        (
            &json!("rename"),
            &json!("/Users/example/dev/site/.tmp-1"),
            &json!("/usr/local/bin/node")
        )
    );
    let unknown: v1::Event = serde_json::from_str(r#"{"network_flow":{"bytes":1}}"#).unwrap();
    assert_eq!(unknown.body, None);
}

#[test]
fn the_limit_holds_and_more_says_when_it_cut() {
    // The limit keeps an answer small, and `more` with the place given says there is more
    // to read rather than leaving the caller to take the rest for silence.
    let dir = Dir::new("limit");
    dir.install();
    dir.run();
    let mut text = String::new();
    for seq in 1..=5 {
        text.push_str(&dd(seq));
    }
    dir.append(H00, &to_launchd(&text));
    let m = dir.matches(&["--limit", "2"]);
    assert_eq!(
        (m["matches"].as_array().unwrap().len(), &m["more"]),
        (2, &json!(true))
    );
    let rest = dir.matches(&["--after", m["continue_after"].as_str().unwrap()]);
    assert_eq!(
        (rest["matches"].as_array().unwrap().len(), &rest["more"]),
        (3, &json!(false))
    );
    // The counts of answers read on one from another add up: every line once.
    let starts = |a: &Value| a["evaluated"]["program_starts"].as_i64().unwrap();
    assert_eq!(starts(&m) + starts(&rest), 5);
    // A limit that falls on the last line leaves nothing more; one that falls on the last line
    // of an hour leaves the next hour's; a line still being written is not more.
    assert_eq!(dir.matches(&["--limit", "5"])["more"], false);
    std::thread::sleep(Duration::from_millis(20));
    dir.append(H01, &to_launchd(&dd(6)));
    assert_eq!(dir.matches(&["--limit", "5"])["more"], true);
    dir.append(H01, r#"{"schema_version":1,"seq_num":7"#);
    let m = dir.matches(&["--limit", "6"]);
    assert_eq!(
        (m["matches"].as_array().unwrap().len(), &m["more"]),
        (6, &json!(false))
    );
    // A place taken where the limit stopped, in an earlier file, keeps what an earlier place
    // held of the files after it: they are read on, not again from their start.
    let (all, _, _) = pages(&dir, None, "1");
    assert_eq!(all.len(), 6);
}

#[test]
fn a_busy_hour_is_given_in_answers_of_about_a_megabyte_and_long_command_lines_do_not_swell_one() {
    // Sizes on invented logs. A busy hour: a program start every few milliseconds, one in five
    // matched by a rule. The default limit keeps an answer near a megabyte. A command line can
    // be a megabyte, so the bytes of matched lines stop an answer too; one over 64 KiB is
    // withheld when it is printed, and still counts by the bytes it took in the log.
    let dir = Dir::new("busy");
    dir.install();
    dir.run();
    let mut text = String::new();
    for seq in 1..=10_000u64 {
        let line = match seq % 10 {
            0 => dd(seq),
            5 => sw_vers(seq),
            _ => start(
                seq,
                T0,
                "/opt/example/bin/node",
                "/usr/bin/git",
                &[
                    "git",
                    "-C",
                    "/Users/example/dev/site",
                    "log",
                    "--oneline",
                    "-n",
                    "20",
                ],
            ),
        };
        text.push_str(&line);
    }
    dir.append(H00, &to_launchd(&text));
    let json = serde_json::to_vec(&dir.matches(&[])).unwrap();
    let binary = dir.matches_binary(&[]);
    let m: Value = serde_json::from_slice(&json).unwrap();
    assert_eq!(
        (m["matches"].as_array().unwrap().len(), &m["more"]),
        (1000, &json!(true))
    );
    println!(
        "a busy hour, the default limit: {} matches, JSON {} bytes, binary {} bytes, {} log bytes",
        1000,
        json.len(),
        binary.len(),
        text.len()
    );
    assert!(json.len() < 2 << 20 && binary.len() < 1 << 20);

    let long = Dir::new("long");
    long.install();
    long.run();
    let huge = "y".repeat(512 << 10);
    let mut text = String::new();
    for seq in 1..=20 {
        text.push_str(&start(
            seq,
            T0,
            "/bin/sh",
            "/bin/dd",
            &["dd", "if=/dev/zero", &huge, "count=1"],
        ));
    }
    long.append(H00, &to_launchd(&text));
    let json = serde_json::to_vec(&long.matches(&[])).unwrap();
    let m: Value = serde_json::from_slice(&json).unwrap();
    println!(
        "command lines of half a megabyte: {} matches, JSON {} bytes",
        m["matches"].as_array().unwrap().len(),
        json.len()
    );
    assert_eq!(
        (m["matches"].as_array().unwrap().len(), &m["more"]),
        (8, &json!(true))
    );
    assert!(json.len() < 5 << 20);
}

#[test]
fn the_text_of_matches_is_its_message_and_an_argument_cannot_pose_as_the_program_s_words() {
    // A person is given what a program is given, by rule and in words; an argument written to
    // read as the next line of the answer never reaches the text, and the core's own references
    // are left to the JSON.
    let dir = Dir::new("text");
    dir.install();
    dir.run();
    let forged = "count=1\nNo rule matches kept";
    dir.append(
        H00,
        &start(1, T0, "/bin/sh", "/bin/dd", &["dd", "if=/dev/zero", forged]),
    );
    let m = dir.matches(&[]);
    let out = dir.matches_output(&[]);
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.starts_with("1 rule match kept"), "{text}");
    assert!(
        !text.lines().any(|l| l.starts_with("No rule matches")) && !text.contains("count=1"),
        "{text}"
    );
    let first = &m["matches"][0];
    let row = text
        .lines()
        .find(|l| l.contains(first["rule"]["title_text"].as_str().unwrap()))
        .unwrap_or_else(|| panic!("no row for the rule: {text}"));
    let level = match first["rule"]["level"].as_str().unwrap() {
        "not_stated" => "not stated",
        level => level,
    };
    assert!(row.starts_with(&format!("  {level} ")), "{row}");
    // No watcher runs here: the text says the evaluator is behind and the collector is not
    // judged running, as the message does.
    assert_eq!(m["evaluated"]["behind"], "no_watcher");
    assert!(
        text.contains("  Evaluator    behind: no watcher runs"),
        "{text}"
    );
    assert!(
        text.contains("  Collector    not judged running here"),
        "{text}"
    );
    // How the parents of the starts read were found, as `evaluated.parents_seen` counts them:
    // this line names no parent's pid version.
    assert!(
        text.contains(
            "  Parents      0 by their own start, 0 by the start they were forked from, 0 launchd, 0 by the image at fork; 1 not found"
        ),
        "{text}"
    );
    for reference in [
        first["position"].as_str().unwrap(),
        first["rule"]["name"].as_str().unwrap(),
        m["continue_after"].as_str().unwrap(),
    ] {
        assert!(!text.contains(reference), "{reference}: {text}");
    }
    // With --limit each match is a row of its own, with the program that acted.
    let out = dir.matches_output(&["--limit", "5"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.lines()
            .any(|l| l.contains("/bin/dd") && l.contains(level)),
        "{text}"
    );
}

/// A listed rule with the fields of its `rule` beside its own, as one object.
fn flat(v: &Value) -> Value {
    let mut out = v["rule"].as_object().cloned().unwrap_or_default();
    for (k, x) in v.as_object().into_iter().flatten() {
        if k != "rule" {
            out.insert(k.clone(), x.clone());
        }
    }
    out.into()
}

/// The words a list of `{name, meaning}` gives for `name`, or null when it names none.
fn meaning(list: &Value, name: &str) -> Value {
    list.as_array()
        .unwrap()
        .iter()
        .find(|m| m["name"] == name)
        .map_or(Value::Null, |m| m["meaning"].clone())
}

const R1_H0: &str = "exec-20261004T000013-20261004T000000.jsonl";
const R1_H1: &str = "exec-20261004T000013-20261004T010000.jsonl";
const R2_H1: &str = "exec-20261004T010000-20261004T010000.jsonl";

/// An eslogger `exec` event with explicit target and parent tokens, passed through the filter.
fn exec_with_parent(
    seq: u64,
    executable: &str,
    args: &[&str],
    (pid, version): (u64, u64),
    (ppid, pver): (u64, u64),
) -> Value {
    let mut target = owned(executable, pid, version, [501, 20, 501, 20]);
    target["ppid"] = json!(ppid);
    target["parent_audit_token"] = json!([501, 501, 20, 501, 20, ppid, 100001, pver]);
    json!({
        "schema_version": 1, "version": 10, "seq_num": seq, "global_seq_num": seq, "time": T0,
        "process": owned("/bin/sh", pid, version - 1, [501, 20, 501, 20]),
        "event": {"exec": {
            "env": ["INVENTED=1"], "args": args, "cwd": {"path": CWD}, "script": null,
            "target": target,
        }},
    })
}

#[test]
fn two_children_of_one_parent_in_one_run_share_parent_instance_with_the_parent_s_own_start() {
    let dir = Dir::new("instance-parent");
    dir.install();
    dir.run();
    let parent_start = exec_with_parent(
        1,
        "/usr/bin/sw_vers",
        &["sw_vers", "-productVersion"],
        (401, 9401),
        (1, 1),
    );
    let child1 = exec_with_parent(2, "/bin/dd", &DD, (402, 9402), (401, 9401));
    let child2 = exec_with_parent(3, "/bin/dd", &DD, (403, 9403), (401, 9401));
    // Child 2 is in a rotated file of the same collector run: the word stays the same.
    dir.append(R1_H0, &filtered(&[parent_start, child1]));
    dir.append(R1_H1, &filtered(&[child2]));
    let m = dir.matches(&[]);
    let rows = m["matches"].as_array().unwrap();
    let sw = rows
        .iter()
        .find(|r| r["rule"]["name"] == format!("sigma:{SW_VERS}"))
        .unwrap_or_else(|| panic!("{m:#}"));
    let dds: Vec<&Value> = rows
        .iter()
        .filter(|r| r["rule"]["name"] == format!("sigma:{PADDING}"))
        .collect();
    assert_eq!(dds.len(), 2, "{m:#}");
    let parent_inst = sw["event"]["program_start"]["process"]["instance"]
        .as_str()
        .expect("parent start carries instance");
    let c1_parent = dds[0]["event"]["program_start"]["parent"]["instance"]
        .as_str()
        .expect("first child carries parent.instance");
    let c2_parent = dds[1]["event"]["program_start"]["parent"]["instance"]
        .as_str()
        .expect("second child carries parent.instance");
    assert_eq!(c1_parent, parent_inst);
    assert_eq!(c2_parent, parent_inst);
    let c1_proc = dds[0]["event"]["program_start"]["process"]["instance"]
        .as_str()
        .unwrap();
    let c2_proc = dds[1]["event"]["program_start"]["process"]["instance"]
        .as_str()
        .unwrap();
    assert_ne!(c1_proc, c2_proc);
    assert_ne!(c1_proc, parent_inst);
    // Stored finding evidence keeps no line place, so `instance` is absent there.
    let finding_id = dds[0]["findings"][0]["id"].as_str().unwrap();
    let finding = dir.report(&["finding", finding_id]);
    let ev = &finding["evidence"]["published_rule_matched"]["events"][0]["program_start"];
    assert_eq!(ev["process"]["instance"], Value::Null);
    assert_eq!(ev["parent"]["instance"], Value::Null);
}

#[test]
fn the_same_pid_and_version_in_two_collector_runs_get_two_different_instance_words() {
    let dir = Dir::new("instance-two-runs");
    dir.install();
    dir.run();
    let line = exec_with_parent(1, "/bin/dd", &DD, (402, 9402), (401, 9300));
    dir.append(R1_H0, &filtered(std::slice::from_ref(&line)));
    dir.append(R2_H1, &filtered(&[line]));
    let m = dir.matches(&[]);
    let dds: Vec<&Value> = m["matches"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["rule"]["name"] == format!("sigma:{PADDING}"))
        .collect();
    assert_eq!(dds.len(), 2, "{m:#}");
    let p1 = dds[0]["event"]["program_start"]["process"]["instance"]
        .as_str()
        .unwrap();
    let p2 = dds[1]["event"]["program_start"]["process"]["instance"]
        .as_str()
        .unwrap();
    assert_ne!(p1, p2);
    let par1 = dds[0]["event"]["program_start"]["parent"]["instance"]
        .as_str()
        .unwrap();
    let par2 = dds[1]["event"]["program_start"]["parent"]["instance"]
        .as_str()
        .unwrap();
    assert_ne!(par1, par2);
}

#[test]
fn an_earlier_collector_log_with_a_restart_gives_no_instance_word() {
    // An earlier collector file (`exec-YYYYMMDDTHH.jsonl`) carries no run in its name: multiple
    // runs and boots share it, with numbering restarting (`seq <= last_seq`), so no word is
    // given and two processes across a restart can never be joined.
    let dir = Dir::new("instance-old-restart");
    dir.install();
    dir.run();
    let before = exec_with_parent(5, "/bin/dd", &DD, (402, 9402), (401, 9300));
    let after = exec_with_parent(1, "/bin/dd", &DD, (402, 9402), (401, 9300));
    dir.append(H00, &filtered(&[before, after]));
    let m = dir.matches(&[]);
    let dds: Vec<&Value> = m["matches"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["rule"]["name"] == format!("sigma:{PADDING}"))
        .collect();
    assert_eq!(dds.len(), 2, "{m:#}");
    for row in dds {
        let s = &row["event"]["program_start"];
        assert_eq!(s["process"]["instance"], Value::Null);
        assert_eq!(s["instigator"]["instance"], Value::Null);
        assert_eq!(s["parent"]["instance"], Value::Null);
        assert_eq!(s["responsible"]["instance"], Value::Null);
    }
}

#[test]
fn a_line_without_pid_version_or_without_a_parent_carries_no_instance_word() {
    let dir = Dir::new("instance-missing");
    dir.install();
    dir.run();
    // Line 1: pid only (no pidversion), and no parent_audit_token.
    let pid_only = json!({
        "schema_version": 1, "version": 10, "seq_num": 1, "global_seq_num": 1, "time": T0,
        "process": {"executable": {"path": "/bin/sh"}, "audit_token": {"pid": 401}},
        "event": {"exec": {
            "args": DD, "cwd": {"path": CWD},
            "target": {"executable": {"path": "/bin/dd"}, "audit_token": {"pid": 402, "euid": 501},
                "ppid": 401, "signing_id": "com.apple.dd", "team_id": null,
                "is_platform_binary": true},
        }},
    });
    // Line 2: target has pid and pidversion, parent_audit_token has pid only (no pidversion).
    let parent_pid_only = json!({
        "schema_version": 1, "version": 10, "seq_num": 2, "global_seq_num": 2, "time": T0,
        "process": {"executable": {"path": "/bin/sh"}},
        "event": {"exec": {
            "args": DD, "cwd": {"path": CWD},
            "target": {"executable": {"path": "/bin/dd"},
                "audit_token": {"pid": 403, "euid": 501, "pidversion": 9403},
                "parent_audit_token": {"pid": 401},
                "ppid": 401, "signing_id": "com.apple.dd", "team_id": null,
                "is_platform_binary": true},
        }},
    });
    dir.append(R1_H0, &format!("{pid_only}\n{parent_pid_only}\n"));
    let m = dir.matches(&[]);
    let dds: Vec<&Value> = m["matches"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["rule"]["name"] == format!("sigma:{PADDING}"))
        .collect();
    assert_eq!(dds.len(), 2, "{m:#}");
    let first = &dds[0]["event"]["program_start"];
    assert_eq!(first["process"]["pid"], 402);
    assert_eq!(first["process"]["instance"], Value::Null);
    assert_eq!(first["instigator"]["instance"], Value::Null);
    assert_eq!(first["parent"], Value::Null);
    let second = &dds[1]["event"]["program_start"];
    assert!(second["process"]["instance"].is_string());
    assert_eq!(second["parent"]["pid"], 401);
    assert_eq!(second["parent"]["pid_version"], Value::Null);
    assert_eq!(second["parent"]["instance"], Value::Null);
}

#[test]
fn a_file_event_s_instigator_shares_instance_with_that_process_s_start_line_in_the_same_run() {
    let dir = Dir::new("instance-file");
    dir.install();
    dir.run();
    let start = exec_with_parent(1, "/bin/dd", &DD, (500, 9500), (401, 9300));
    let create = json!({
        "schema_version": 1, "version": 10, "seq_num": 1, "global_seq_num": 2, "time": T0,
        "process": owned("/bin/dd", 500, 9500, [501, 20, 501, 20]),
        "event": {"create": {"destination_type": 0, "destination": {"existing_file": {"path": "/Users/example/lib/python3.12/site-packages/x.pth", "path_truncated": false}}}},
    });
    dir.append(R1_H0, &filtered(&[start, create]));
    let m = dir.matches(&[]);
    let rows = m["matches"].as_array().unwrap();
    let proc_row = rows
        .iter()
        .find(|r| r["rule"]["name"] == format!("sigma:{PADDING}"))
        .unwrap_or_else(|| panic!("{m:#}"));
    let file_row = rows
        .iter()
        .find(|r| r["rule"]["name"] == format!("sigma:{PTH}"))
        .unwrap_or_else(|| panic!("{m:#}"));
    let start_inst = proc_row["event"]["program_start"]["process"]["instance"]
        .as_str()
        .expect("start process carries instance");
    let file_inst = file_row["event"]["file_event"]["instigator"]["instance"]
        .as_str()
        .expect("file event instigator carries instance");
    assert_eq!(file_inst, start_inst);
}

#[test]
fn process_instance_appears_in_proto_and_json_and_never_in_text() {
    let dir = Dir::new("instance-forms");
    dir.install();
    dir.run();
    let exec = json!({
        "schema_version": 1, "version": 10, "seq_num": 1, "global_seq_num": 1, "time": T0,
        "process": owned("/bin/sh", 402, 9401, [503, 22, 504, 23]),
        "event": {"exec": {
            "env": ["INVENTED=1"], "args": DD, "cwd": {"path": CWD}, "script": null,
            "target": owned("/bin/dd", 402, 9402, [501, 20, 502, 21]),
        }},
    });
    let create = json!({
        "schema_version": 1, "version": 10, "seq_num": 1, "global_seq_num": 2, "time": T0,
        "process": owned("/usr/local/bin/node", 500, 9500, [501, 20, 502, 21]),
        "event": {"create": {"destination_type": 0, "destination": {"existing_file": {"path": "/private/tmp/6202033", "path_truncated": false}}}},
    });
    dir.append(R1_H0, &filtered(&[exec, create]));
    let json_msg = dir.matches(&[]);
    let proto_msg = v1::Matches::decode(dir.matches_binary(&[]).as_slice()).unwrap();
    let grouped_text = String::from_utf8(dir.matches_unread(&[]).stdout).unwrap();
    let single_text = String::from_utf8(dir.matches_unread(&["--limit", "10"]).stdout).unwrap();

    let j_rows = json_msg["matches"].as_array().unwrap();
    let j_start = j_rows
        .iter()
        .find(|r| r["rule"]["name"] == format!("sigma:{PADDING}"))
        .unwrap()["event"]["program_start"]
        .clone();
    let j_file = j_rows
        .iter()
        .find(|r| r["rule"]["name"] == format!("sigma:{AXIOS}"))
        .unwrap()["event"]["file_event"]
        .clone();
    let p_start = proto_msg
        .matches
        .iter()
        .find(|r| r.rule.as_ref().unwrap().name == format!("sigma:{PADDING}"))
        .and_then(|r| r.event.as_ref())
        .and_then(|e| match &e.body {
            Some(v1::event::Body::ProgramStart(s)) => Some(s),
            _ => None,
        })
        .unwrap();
    let p_file = proto_msg
        .matches
        .iter()
        .find(|r| r.rule.as_ref().unwrap().name == format!("sigma:{AXIOS}"))
        .and_then(|r| r.event.as_ref())
        .and_then(|e| match &e.body {
            Some(v1::event::Body::FileEvent(f)) => Some(f),
            _ => None,
        })
        .unwrap();

    let pairs = [
        (
            j_start["process"]["instance"].as_str(),
            p_start.process.as_ref().unwrap().instance.as_deref(),
        ),
        (
            j_start["instigator"]["instance"].as_str(),
            p_start.instigator.as_ref().unwrap().instance.as_deref(),
        ),
        (
            j_start["parent"]["instance"].as_str(),
            p_start.parent.as_ref().unwrap().instance.as_deref(),
        ),
        (
            j_start["responsible"]["instance"].as_str(),
            p_start.responsible.as_ref().unwrap().instance.as_deref(),
        ),
        (
            j_file["instigator"]["instance"].as_str(),
            p_file.instigator.as_ref().unwrap().instance.as_deref(),
        ),
    ];
    for (j, p) in pairs {
        let word = j.expect("JSON carries instance");
        assert_eq!(p, Some(word), "proto and JSON agree");
        assert!(
            !grouped_text.contains(word),
            "{word} in grouped text: {grouped_text}"
        );
        assert!(
            !single_text.contains(word),
            "{word} in single text: {single_text}"
        );
    }
}
