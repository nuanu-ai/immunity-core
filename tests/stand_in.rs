//! End-to-end promises for keeping and telling the responsible process stand-in, splitting
//! `effective_parent_not_known` from `parent_not_known`, reporting not-judged starts in
//! `immunity rules --over-log`, and migrating a format 11 store to format 19 through commands.

mod common;

use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const SCRIPTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/scripts/event-level");
/// The collector's filter as this build made it.
const FILTER: &str = env!("CARGO_BIN_EXE_immunity-filter");
const PLIST: &str = "Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist";
const LOG: &str = "Library/Application Support/ai.nuanu.immunity.core/event-level/log";
const COLLECTS: &str = "Library/Application Support/ai.nuanu.immunity.core/event-level/collects";
const CWD: &str = "/Users/example/dev/site";
const T0: &str = "2026-10-04T00:00:02.000002Z";
const H00: &str = "exec-20261004T00.jsonl";

/// High rule reading `process.Ext.effective_parent.executable` only (to exclude).
const SYSTEMKEY: &str = "elastic:d75991f2-b989-419d-b797-ac1e54ec2d61";
const SYSTEMKEY_EXCLUDED: &str =
    "/Library/Elastic/Endpoint/elastic-endpoint.app/Contents/MacOS/elastic-endpoint";
/// Medium rule reading `process.parent.args` and not the stand-in.
const TOUCH: &str = "elastic:b0046934-486e-462f-9487-0d4cf9e429c6";
/// High rule reading both `process.parent.command_line` and `process.Ext.effective_parent.executable`.
const OSASCRIPT: &str = "elastic:38948d29-3d5d-42e3-8aec-be832aaaf8eb";
/// Medium rule reading `process.Ext.effective_parent.executable` and `process.parent.name`.
const OFFICE_CHILD: &str = "elastic:66da12b1-ac83-40eb-814c-07ed1d82b7b9";
/// High SigmaHQ rule reading neither the parent's arguments nor the stand-in.
const PADDING: &str = "sigma:95361ce5-c891-4b0a-87ca-e24607884a96";

struct Env(common::Scratch);

impl Env {
    fn new(tag: &str) -> Env {
        let dir = common::Scratch::new(tag);
        for sub in ["home", "root", "empty"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        std::fs::write(dir.join("brew.json"), r#"{"formulae":[],"casks":[]}"#).unwrap();
        std::fs::write(dir.join("indicators.json"), "[]").unwrap();
        Env(dir)
    }

    fn store(&self) -> PathBuf {
        self.0.join("store/store.db")
    }

    fn root(&self) -> PathBuf {
        self.0.join("root")
    }

    fn install(&self) {
        let log = self.root().join(LOG);
        std::fs::create_dir_all(&log).unwrap();
        let plist = self.root().join(PLIST);
        std::fs::create_dir_all(plist.parent().unwrap()).unwrap();
        std::fs::copy(
            Path::new(SCRIPTS).join("ai.nuanu.immunity.core.event-filter.plist"),
            plist.with_file_name("ai.nuanu.immunity.core.event-filter.plist"),
        )
        .unwrap();
        std::fs::copy(
            Path::new(SCRIPTS).join("ai.nuanu.immunity.core.eslogger.plist"),
            &plist,
        )
        .unwrap();
        let out = Command::new("/usr/bin/plutil")
            .args(["-extract", "ProgramArguments", "json", "-o"])
            .arg(self.root().join(COLLECTS))
            .arg(&plist)
            .output()
            .unwrap();
        assert!(out.status.success());
    }

    fn append(&self, lines: &str) {
        let path = self.root().join(LOG).join(H00);
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        f.write_all(lines.as_bytes()).unwrap();
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_immunity"));
        c.env_clear()
            .env("HOME", self.0.join("home"))
            .env("PATH", "/usr/bin:/bin")
            .args(common::rooted(args, &self.root()))
            .arg("--store")
            .arg(self.store());
        if common::reads_one_finding(args) {
            c.arg("--system-root").arg(self.0.join("system"));
        }
        c
    }

    fn run(&self) {
        let out = common::check(env!("CARGO_BIN_EXE_immunity"), &self.0)
            .args(["--machine-name", "example-mac", "--store"])
            .arg(self.store())
            .arg("--system-root")
            .arg(self.root())
            .arg("--checkouts-root")
            .arg(self.0.join("empty"))
            .arg("--indicators")
            .arg(self.0.join("indicators.json"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "run failed: {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
    }

    fn matches_json(&self, after: Option<&str>) -> Value {
        let after = after.map(|place| ["--after", place]);
        let out = self
            .cmd(&["matches", "--json"])
            .args(after.iter().flatten())
            .arg("--system-root")
            .arg(self.root())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }

    /// How many starts `rule` could not judge, and all rules together, as `immunity rules
    /// --over-log` counts them.
    fn not_judged(&self, rule: &str) -> (u64, u64) {
        let out = self
            .cmd(&["rules", "--over-log", "--json"])
            .arg("--system-root")
            .arg(self.root())
            .output()
            .unwrap();
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        let of_rule = (v["not_judged"].as_array().unwrap().iter())
            .find(|n| n["rule"]["name"] == rule)
            .map_or(0, |n| n["starts"].as_u64().unwrap());
        (of_rule, v["not_judged_total"].as_u64().unwrap())
    }

    /// What `immunity verdict` answers of `verdict`, taken.
    fn verdict(&self, verdict: &Value) -> Value {
        let mut child = self
            .cmd(&["verdict", "--json"])
            .arg("--system-root")
            .arg(self.root())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let text = verdict.to_string();
        (child.stdin.take().unwrap().write_all(text.as_bytes())).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }

    fn finding_id(&self, rule: &str) -> String {
        let out = self.cmd(&["findings", "--json"]).output().unwrap();
        assert!(out.status.success());
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["finding"]["rule"] == rule)
            .unwrap_or_else(|| panic!("no finding for {rule}: {v:#}"))["finding"]["id"]
            .as_str()
            .unwrap()
            .to_string()
    }

    fn finding_json(&self, id: &str) -> Value {
        let out = self.cmd(&["finding", id, "--json"]).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }

    fn finding_text(&self, id: &str) -> String {
        let out = self.cmd(&["finding", id]).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }
}

fn spawned(
    seq: u64,
    image: &str,
    (pid, version): (u64, u64),
    args: &[&str],
    parent: (u64, u64),
    responsible: Option<(u64, u64)>,
) -> Value {
    let token = |pid: u64, version: u64| json!({"pid": pid, "euid": 501, "pidversion": version});
    let mut target = json!({
        "executable": {"path": image, "path_truncated": false},
        "audit_token": token(pid, version),
        "parent_audit_token": token(parent.0, parent.1),
        "ppid": parent.0,
        "signing_id": "com.example.tool",
        "team_id": null,
        "is_platform_binary": false,
        "codesigning_flags": 570522385,
        "start_time": "2026-10-04T00:00:01.900000Z",
    });
    if let Some((rpid, rver)) = responsible {
        target["responsible_audit_token"] = token(rpid, rver);
    }
    json!({
        "schema_version": 1,
        "version": 10,
        "seq_num": seq,
        "global_seq_num": seq,
        "time": T0,
        "process": {
            "executable": {"path": "/bin/zsh", "path_truncated": false},
            "audit_token": token(pid, version - 1),
            "start_time": "2026-10-04T00:00:01.900000Z",
        },
        "event": {"exec": {"args": args, "cwd": {"path": CWD}, "target": target}},
    })
}

/// Lines as the filter writes them from whole eslogger messages, run as collect.sh runs it and
/// reading every line (`common::filter`).
fn filtered(events: &[Value]) -> String {
    let mut child = common::filter(FILTER)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        for e in events {
            writeln!(stdin, "{e}").unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap()
}

/// The responsible program the record keeps with the match of `rule`; `None` without a match.
fn matched_row(store: &Path, rule: &str) -> Option<Option<String>> {
    let conn = common::open_store(store);
    let mut q = conn
        .prepare("SELECT responsible_program FROM rule_line WHERE rule = ?1")
        .unwrap();
    let mut rows = q.query_map([rule], |r| r.get(0)).unwrap();
    rows.next().map(Result::unwrap)
}

/// The reasons events were not judged for, each with its count, as `immunity matches` gives them.
fn reasons(m: &Value) -> Vec<(&str, u64)> {
    (m["evaluated"]["not_judged_by_reason"].as_array().unwrap())
        .iter()
        .map(|n| (n["reason"].as_str().unwrap(), n["count"].as_u64().unwrap()))
        .collect()
}

#[test]
fn a_start_excluded_by_its_responsible_program_is_not_judged_with_effective_parent_not_known_and_not_for_its_parent()
 {
    let env = Env::new("eff-excluded");
    env.install();
    // Responsible process starts first (and is also the known parent via own_start).
    let lines = filtered(&[
        spawned(
            1,
            SYSTEMKEY_EXCLUDED,
            (401, 9401),
            &["elastic-endpoint"],
            (1, 1),
            Some((401, 9401)),
        ),
        spawned(
            2,
            "/Users/example/bin/reader",
            (402, 9403),
            &["reader", "/var/db/SystemKey"],
            (401, 9401),
            Some((401, 9401)),
        ),
    ]);
    env.append(&lines);
    env.run();

    assert_eq!(matched_row(&env.store(), SYSTEMKEY), None);
    let (of_rule, all) = env.not_judged(SYSTEMKEY);
    assert_eq!(of_rule, 1);
    let m = env.matches_json(None);
    assert!(m["matches"].as_array().unwrap().is_empty(), "{m:#}");
    assert_eq!(reasons(&m), [("effective_parent_not_known", all)], "{m:#}");
}

#[test]
fn a_start_with_responsible_process_not_found_gets_effective_parent_not_known() {
    let env = Env::new("eff-missing");
    env.install();
    let lines = filtered(&[
        spawned(
            1,
            "/Users/example/bin/launcher",
            (401, 9401),
            &["launcher"],
            (1, 1),
            None,
        ),
        spawned(
            2,
            "/Users/example/bin/reader",
            (402, 9403),
            &["reader", "/var/db/SystemKey"],
            (401, 9401),
            Some((999_999, 9000)), // not in log -> responsible not found
        ),
    ]);
    env.append(&lines);
    env.run();

    assert_eq!(matched_row(&env.store(), SYSTEMKEY), None);
    let (of_rule, all) = env.not_judged(SYSTEMKEY);
    assert_eq!(of_rule, 1);
    let m = env.matches_json(None);
    assert_eq!(reasons(&m), [("effective_parent_not_known", all)], "{m:#}");
}

/// This test's own pid and pid version, as the kernel gives them in its audit token
/// (`TASK_AUDIT_TOKEN`, `mach/task_info.h`).
fn this_process() -> (u64, u64) {
    let mut token = [0u32; 8];
    let mut count = token.len() as u32;
    // SAFETY: the token is eight words, as `count` says.
    #[allow(deprecated)]
    let said = unsafe {
        libc::task_info(
            libc::mach_task_self(),
            15,
            token.as_mut_ptr().cast(),
            &mut count,
        )
    };
    assert_eq!((said, count), (0, 8));
    assert_eq!(token[5], std::process::id());
    (token[5].into(), token[7].into())
}

#[test]
fn an_app_open_since_before_the_recording_is_named_and_judged_by_unless_its_pid_is_another_s_now() {
    let (pid, version) = this_process();
    let read = |tag: &str, responsible| {
        let env = Env::new(tag);
        env.install();
        // The only line: the start of the responsible process is not in the log.
        env.append(&filtered(&[spawned(
            1,
            "/Users/example/bin/reader",
            (402, 9403),
            &["reader", "/var/db/SystemKey"],
            (401, 9401),
            Some(responsible),
        )]));
        env.run();
        env
    };

    let env = read("eff-running", (pid, version));
    let own = std::env::current_exe().unwrap().canonicalize().unwrap();
    let own = own.to_str().unwrap();
    assert_eq!(matched_row(&env.store(), SYSTEMKEY), Some(Some(own.into())));
    let m = env.matches_json(None);
    let matched = m["matches"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["rule"]["name"] == SYSTEMKEY)
        .unwrap_or_else(|| panic!("{m:#}"));
    assert_eq!(
        matched["event"]["program_start"]["responsible_program_text"],
        own
    );

    let env = read("eff-reused", (pid, version + 1));
    assert_eq!(matched_row(&env.store(), SYSTEMKEY), None);
    assert_eq!(env.not_judged(SYSTEMKEY).0, 1);
}

#[test]
fn a_rule_reading_parent_args_only_gets_parent_not_known() {
    let env = Env::new("parent-only");
    env.install();
    let lines = filtered(&[spawned(
        1,
        "/usr/bin/touch",
        (402, 9403),
        &["touch", "-t", "202610040000", "/Users/example/note"],
        (300, 9000), // parent start not in log
        None,
    )]);
    env.append(&lines);
    env.run();

    assert_eq!(matched_row(&env.store(), TOUCH), None);
    let (of_rule, all) = env.not_judged(TOUCH);
    assert_eq!(of_rule, 1);
    let m = env.matches_json(None);
    assert_eq!(reasons(&m), [("parent_not_known", all)], "{m:#}");
}

#[test]
fn a_rule_reading_both_gets_parent_not_known_when_neither_is_known_and_is_counted_for_both_reasons()
{
    let env = Env::new("both-causes");
    env.install();
    let args = ["osascript", "-e", "display dialog \"example\" password"];
    // Start 1: the parent is not in the log and the responsible process not found.
    env.append(&filtered(&[spawned(
        1,
        "/usr/bin/osascript",
        (402, 9403),
        &args,
        (300, 9000),
        None,
    )]));
    env.run();
    let (of_rule, for_parent) = env.not_judged(OSASCRIPT);
    assert_eq!(of_rule, 1);
    let first = env.matches_json(None);
    assert_eq!(reasons(&first), [("parent_not_known", for_parent)]);
    // Start 2: the parent is known, by its own start with its arguments, and the responsible
    // process not found.
    env.append(&filtered(&[
        spawned(
            2,
            "/Users/example/bin/launcher",
            (405, 9405),
            &["launcher", "run"],
            (1, 1),
            None,
        ),
        spawned(
            3,
            "/usr/bin/osascript",
            (406, 9407),
            &args,
            (405, 9405),
            Some((999_999, 9000)),
        ),
    ]));
    env.run();
    let (of_rule, all) = env.not_judged(OSASCRIPT);
    assert_eq!(of_rule, 2);
    let next = env.matches_json(first["continue_after"].as_str());
    assert_eq!(
        reasons(&next),
        [("effective_parent_not_known", all - for_parent)]
    );
    assert_eq!(matched_row(&env.store(), OSASCRIPT), None);
}

#[test]
fn a_match_keeps_the_responsible_program_in_the_record_and_finding_evidence_and_gives_none_when_not_found()
 {
    let env = Env::new("match-kept");
    env.install();
    let app = "/Applications/Example.app/Contents/MacOS/Example";
    let lines = filtered(&[
        spawned(1, app, (401, 9401), &["Example"], (1, 1), Some((401, 9401))),
        // Match 1: SystemKey rule with responsible program found (not excluded).
        spawned(
            2,
            "/Users/example/bin/reader",
            (402, 9403),
            &["reader", "/var/db/SystemKey"],
            (401, 9401),
            Some((401, 9401)),
        ),
        // Match 2: Binary Padding with responsible process not found.
        spawned(
            3,
            "/bin/dd",
            (403, 9405),
            &["dd", "if=/dev/zero", "bs=1", "count=1"],
            (401, 9401),
            Some((999_999, 9000)),
        ),
    ]);
    env.append(&lines);
    env.run();

    // Check `rule_line` and `rule_evidence` in the store directly.
    assert_eq!(matched_row(&env.store(), SYSTEMKEY), Some(Some(app.into())));
    assert_eq!(matched_row(&env.store(), PADDING), Some(None));
    let syskey_id = env.finding_id(SYSTEMKEY);
    let padding_id = env.finding_id(PADDING);
    {
        let conn = common::open_store(&env.store());
        let ev = |id: &str| -> Option<String> {
            conn.query_row(
                "SELECT responsible_program FROM rule_evidence WHERE finding = ?1",
                [id],
                |r| r.get(0),
            )
            .unwrap()
        };
        assert_eq!(ev(&syskey_id).as_deref(), Some(app));
        assert_eq!(ev(&padding_id), None);
    }

    // Check `immunity matches --json`.
    let m = env.matches_json(None);
    let find_match = |rule: &str| -> &Value {
        m["matches"]
            .as_array()
            .unwrap()
            .iter()
            .find(|x| x["rule"]["name"] == rule)
            .unwrap_or_else(|| panic!("no match for {rule}: {m:#}"))
    };
    let syskey_match = find_match(SYSTEMKEY);
    assert_eq!(
        syskey_match["event"]["program_start"]["responsible_program_text"],
        app
    );
    assert_eq!(
        find_match(PADDING)["event"]["program_start"]["responsible_program_text"],
        Value::Null
    );

    // Check `immunity finding <id> --json` and text for both findings.
    let f_sys = env.finding_json(&syskey_id);
    assert_eq!(
        f_sys["evidence"]["published_rule_matched"]["events"][0]["program_start"]["responsible_program_text"],
        app
    );
    let t_sys = env.finding_text(&syskey_id);
    assert!(
        t_sys.contains(&format!("      Responsible   {app}\n")),
        "{t_sys}"
    );

    let f_pad = env.finding_json(&padding_id);
    assert_eq!(
        f_pad["evidence"]["published_rule_matched"]["events"][0]["program_start"]["responsible_program_text"],
        Value::Null
    );
    let t_pad = env.finding_text(&padding_id);
    assert!(!t_pad.contains("Responsible"), "{t_pad}");

    // A suspicious verdict about the match carries `responsible_program_text` into its finding too.
    let verdict = json!({
        "format": 1,
        "store_id": m["store_id"],
        "match": {"position": syskey_match["position"], "rule": SYSTEMKEY},
        "kind": "suspicious",
        "severity": "high",
        "confidence": "medium",
        "reason_text": "invented: unexpected reader",
        "case_text": "case-stand-in",
    });
    let recorded = env.verdict(&verdict);
    let verdict_finding_id = recorded["recorded"]["finding"]["id"].as_str().unwrap();
    let vf = env.finding_json(verdict_finding_id);
    assert_eq!(
        vf["evidence"]["verdict_given"]["events"][0]["program_start"]["responsible_program_text"],
        app
    );
}

#[test]
fn replay_over_log_reports_not_judged_starts_and_names_their_rules_when_nothing_matched() {
    let env = Env::new("replay-nj");
    env.install();
    // One child start where `Suspicious macOS MS Office Child Process` is not judged (responsible
    // process not found) and no rule matches either start.
    let lines = filtered(&[
        spawned(
            1,
            "/Applications/Example.app/Contents/MacOS/Microsoft Word",
            (401, 9401),
            &["Microsoft Word"],
            (1, 1),
            None,
        ),
        spawned(
            2,
            "/usr/bin/mktemp",
            (402, 9403),
            &["mktemp", "/tmp/example"],
            (401, 9401),
            Some((999_999, 9000)),
        ),
    ]);
    env.append(&lines);

    let json_out = env
        .cmd(&["rules", "--over-log", "--json"])
        .arg("--system-root")
        .arg(env.root())
        .output()
        .unwrap();
    assert!(
        json_out.status.success(),
        "{}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let v: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(v["outcome"], "read");
    assert_eq!(v["matches_total"], 0, "{v:#}");
    assert_eq!(v["not_judged_total"], 1, "{v:#}");
    let nj = v["not_judged"].as_array().unwrap();
    assert_eq!(nj.len(), 1, "{v:#}");
    assert_eq!(nj[0]["rule"]["name"], OFFICE_CHILD);
    assert_eq!(nj[0]["starts"], 1);

    let text_out = env
        .cmd(&["rules", "--over-log"])
        .arg("--system-root")
        .arg(env.root())
        .output()
        .unwrap();
    assert!(text_out.status.success());
    let text = String::from_utf8(text_out.stdout).unwrap();
    assert!(
        text.contains("Suspicious macOS MS Office Child Process"),
        "{text}"
    );
}

/// A store made at `path` from the dump of an older format's sample.
fn loaded(path: &Path, dump: &str) -> rusqlite::Connection {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let conn = rusqlite::Connection::open(path).unwrap();
    conn.execute_batch(dump).unwrap();
    let mode: String = conn
        .pragma_update_and_check(None, "journal_mode", "wal", |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
    conn
}

#[test]
fn a_suspicious_verdict_given_about_a_start_not_judged_keeps_its_finding_when_the_start_s_row_goes()
{
    // The rows a build of format 17 wrote for such a verdict, about row 17 of its sample.
    const RULE: &str = "elastic:0871a5d8-6b5f-4a12-a568-fd7bc05bd8db";
    const POSITION: &str = "20261004T075000-20261004T085000-3-2547";
    let env = Env::new("verdict-not-judged");
    let conn = loaded(&env.store(), include_str!("stores/format-17.sql"));
    conn.execute_batch(&format!(
        "INSERT INTO journal (at, run_id, entry, kind, subject, new_value, text)
             VALUES (1791105400, 'verdict-1791105400-000000000', 'verdict', '{RULE}',
                     '{POSITION}', 'suspicious', '{{}}');
         INSERT INTO finding SELECT 'f0123456789', 'verdict.suspicious:{RULE}', about, occurrence,
                 state, change, first_seen_at, first_seen_run, last_seen_at, last_seen_run, NULL, 0, NULL,
                 NULL, NULL
             FROM finding WHERE id = 'f9e64f966a2';
         INSERT INTO finding_basis
             SELECT 'f0123456789', MAX(seq) FROM journal;
         INSERT INTO rule_evidence SELECT 'f0123456789', read_at, timestamp, executable, args,
                 parent_executable, working_directory, pid, parent_pid, user_id, signing_id,
                 team_id, platform_binary, who, parent_found, parent_program, parent_cause,
                 parent_args, NULL, NULL, responsible_program
             FROM rule_evidence WHERE finding = 'f9e64f966a2' AND executable = '/usr/bin/sh';
         INSERT INTO verdict (at, journal, kind, position, rule, finding, raised, severity,
                              confidence, reason, case_ref, verdict_id, event_gone)
             SELECT 1791105400, MAX(seq), 'suspicious', '{POSITION}', '{RULE}', 'f0123456789', 1,
                    'low', 'low', 'invented: nobody ran it', 'case-7', 'invented-verdict-7', 0
             FROM journal;"
    ))
    .unwrap();
    let id: String = conn
        .query_row("SELECT value FROM meta WHERE key = 'store_id'", [], |r| {
            r.get(0)
        })
        .unwrap();
    drop(conn);
    // The first command migrates the store.
    let found = env.finding_json("f0123456789");
    assert_eq!(found["finding"]["state"], "open", "{found:#}");
    let given = &found["evidence"]["verdict_given"];
    assert_eq!(given["rule"], RULE, "{found:#}");
    assert_eq!(given["events"].as_array().unwrap().len(), 1, "{found:#}");
    let conn = common::open_store(&env.store());
    let left: (i64, i64) = conn
        .query_row(
            "SELECT (SELECT COUNT(*) FROM rule_line WHERE rule = ?1),
                    (SELECT COUNT(*) FROM finding_basis b JOIN journal j ON j.seq = b.journal
                     WHERE b.finding = 'f0123456789' AND j.entry = 'verdict')",
            [RULE],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(left, (0, 1));
    let again = env.verdict(&json!({
        "format": 1, "store_id": id, "verdict_id": "invented-verdict-7",
        "match": {"position": POSITION, "rule": RULE},
        "kind": "suspicious", "severity": "low", "confidence": "low",
        "reason_text": "invented: nobody ran it", "case_text": "case-7",
    }));
    assert_eq!(again["already_recorded"], true, "{again:#}");
    assert_eq!(again["recorded"]["finding"]["id"], "f0123456789");
}

#[test]
fn a_format_11_store_migrates_to_format_18_on_immunity_status_and_immunity_run_keeping_what_it_held()
 {
    let load_11 = |path: &Path| drop(loaded(path, include_str!("stores/format-11.sql")));
    let format_of = |path: &Path| -> String {
        common::open_store(path)
            .query_row(
                "SELECT value FROM meta WHERE key = 'format_version'",
                [],
                |r| r.get(0),
            )
            .unwrap()
    };

    // 1. Read-only command (`immunity status`) migrates format 11 -> 18 in place, keeps everything,
    //    sets the new columns to NULL on carried rows, and a second open changes nothing.
    let status_env = Env::new("migrate-status");
    load_11(&status_env.store());
    let out = status_env.cmd(&["status", "--json"]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(format_of(&status_env.store()), "19");
    {
        let conn = common::open_store(&status_env.store());
        let counts: (i64, i64, i64, i64) = conn
            .query_row(
                "SELECT (SELECT COUNT(*) FROM finding),
                        (SELECT COUNT(*) FROM owner_statement),
                        (SELECT COUNT(*) FROM verdict),
                        (SELECT COUNT(*) FROM rule_line WHERE responsible_program IS NOT NULL)
                        + (SELECT COUNT(*) FROM rule_evidence WHERE responsible_program IS NOT NULL)",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(counts, (9, 2, 2, 0));
    }
    let second = status_env.cmd(&["status", "--json"]).output().unwrap();
    assert!(second.status.success());
    let migrations: i64 = common::open_store(&status_env.store())
        .query_row(
            "SELECT COUNT(*) FROM journal WHERE entry = 'migrated'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(migrations, 1);

    // 2. Write command (`immunity run`) migrates format 11 -> 18 and keeps what the store held.
    let run_env = Env::new("migrate-run");
    load_11(&run_env.store());
    run_env.run();
    assert_eq!(format_of(&run_env.store()), "19");
    let conn = common::open_store(&run_env.store());
    let kept: (i64, i64, i64, i64) = conn
        .query_row(
            "SELECT (SELECT COUNT(*) FROM owner_statement),
                    (SELECT COUNT(*) FROM verdict),
                    (SELECT COUNT(*) FROM journal WHERE entry = 'migrated'),
                    (SELECT COUNT(*) FROM finding WHERE state = 'seen')",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(kept, (2, 2, 1, 1));
}
