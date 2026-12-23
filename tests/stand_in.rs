//! End-to-end promises for keeping and telling the responsible process stand-in, splitting
//! `effective_parent_not_known` from `parent_not_known`, reporting not-judged starts in
//! `immunity rules --over-log`, and migrating a format 11 store to format 15 through commands.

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
        let out = self
            .cmd(&[
                "run",
                "--dscl",
                common::DSCL,
                "--crontab",
                common::CRONTAB,
                "--security",
                common::SECURITY,
                "--machine-name",
                "example-mac",
            ])
            .arg("--system-root")
            .arg(self.root())
            .arg("--brew-input")
            .arg(self.0.join("brew.json"))
            .args([
                "--tailscale",
                "none",
                "--threats-input",
                "none",
                "--osv-crates-input",
                "none",
                "--osv-npm-input",
                "none",
                "--osv-pypi-input",
                "none",
                "--osv-go-input",
                "none",
            ])
            .arg("--checkouts-root")
            .arg(self.0.join("empty"))
            .arg("--sessions-root")
            .arg(self.0.join("empty"))
            .arg("--servers-input")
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

    fn matches_json(&self) -> Value {
        let out = self
            .cmd(&["matches", "--json"])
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

    fn matches_text(&self) -> String {
        let out = self
            .cmd(&["matches"])
            .arg("--system-root")
            .arg(self.root())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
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

fn rule_line_row(store: &Path, rule: &str) -> (Option<String>, Option<String>) {
    let conn = common::open_store(store);
    conn.query_row(
        "SELECT not_judged, responsible_program FROM rule_line WHERE rule = ?1",
        [rule],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .unwrap()
}

#[test]
fn a_start_excluded_by_its_responsible_program_is_not_judged_with_effective_parent_not_known_and_no_parent_cause()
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

    // Record holds `effective_parent_not_known` and the responsible program.
    assert_eq!(
        rule_line_row(&env.store(), SYSTEMKEY),
        (
            Some("effective_parent_not_known".into()),
            Some(SYSTEMKEY_EXCLUDED.into()),
        )
    );

    // `immunity matches --json` gives reason `effective_parent_not_known`, no parent `cause`,
    // and the responsible program on the event.
    let m = env.matches_json();
    assert!(m["matches"].as_array().unwrap().is_empty(), "{m:#}");
    let nj = m["not_judged"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["rule"]["name"] == SYSTEMKEY)
        .unwrap_or_else(|| panic!("{m:#}"));
    assert_eq!(nj["reason"], "effective_parent_not_known");
    assert_eq!(nj["cause"], Value::Null);
    assert_eq!(
        nj["event"]["program_start"]["responsible_program_text"],
        SYSTEMKEY_EXCLUDED
    );
    let u = m["unevaluated"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["name"] == SYSTEMKEY && u["reason"] == "effective_parent_not_known")
        .unwrap_or_else(|| panic!("{m:#}"));
    assert_eq!(u["starts"], 1);

    // `immunity matches` text names the effective parent cause and never uses parent-not-known words.
    let text = env.matches_text();
    assert!(
        text.contains(
            "the responsible process standing in for the effective parent did not settle it"
        ),
        "{text}"
    );
    assert!(
        !text.contains("a field of the parent they read is not known"),
        "{text}"
    );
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

    assert_eq!(
        rule_line_row(&env.store(), SYSTEMKEY),
        (Some("effective_parent_not_known".into()), None)
    );
    let m = env.matches_json();
    let nj = m["not_judged"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["rule"]["name"] == SYSTEMKEY)
        .unwrap_or_else(|| panic!("{m:#}"));
    assert_eq!(nj["reason"], "effective_parent_not_known");
    assert_eq!(nj["cause"], Value::Null);
    assert_eq!(
        nj["event"]["program_start"]["responsible_program_text"],
        Value::Null
    );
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
    assert_eq!(
        rule_line_row(&env.store(), SYSTEMKEY),
        (None, Some(own.into()))
    );
    let m = env.matches_json();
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
    assert_eq!(
        rule_line_row(&env.store(), SYSTEMKEY),
        (Some("effective_parent_not_known".into()), None)
    );
}

#[test]
fn a_rule_reading_parent_args_only_gets_parent_not_known_with_the_parent_s_cause() {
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

    assert_eq!(
        rule_line_row(&env.store(), TOUCH),
        (Some("parent_not_known".into()), None)
    );
    let m = env.matches_json();
    let nj = m["not_judged"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["rule"]["name"] == TOUCH)
        .unwrap_or_else(|| panic!("{m:#}"));
    assert_eq!(nj["reason"], "parent_not_known");
    assert_eq!(nj["cause"], "parent_start_not_in_log");
    let text = env.matches_text();
    assert!(
        text.contains("a field of the parent they read is not known"),
        "{text}"
    );
    assert!(!text.contains("effective parent"), "{text}");
}

#[test]
fn a_rule_reading_both_gets_parent_not_known_when_neither_is_known_and_appears_for_both_reasons_in_unevaluated()
 {
    let env = Env::new("both-causes");
    env.install();
    let args = ["osascript", "-e", "display dialog \"example\" password"];
    let lines = filtered(&[
        // Start 1: parent not in log and responsible not found -> `parent_not_known` with parent cause.
        spawned(
            1,
            "/usr/bin/osascript",
            (402, 9403),
            &args,
            (300, 9000),
            None,
        ),
        // Parent's own start enters the log.
        spawned(
            2,
            "/Users/example/bin/launcher",
            (405, 9405),
            &["launcher", "run"],
            (1, 1),
            None,
        ),
        // Start 2: parent is known (own_start with args), responsible not found -> `effective_parent_not_known`.
        spawned(
            3,
            "/usr/bin/osascript",
            (406, 9407),
            &args,
            (405, 9405),
            Some((999_999, 9000)),
        ),
    ]);
    env.append(&lines);
    env.run();

    let m = env.matches_json();
    let rows: Vec<&Value> = m["not_judged"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["rule"]["name"] == OSASCRIPT)
        .collect();
    assert_eq!(rows.len(), 2, "{m:#}");
    assert_eq!(rows[0]["reason"], "parent_not_known");
    assert_eq!(rows[0]["cause"], "parent_start_not_in_log");
    assert_eq!(rows[1]["reason"], "effective_parent_not_known");
    assert_eq!(rows[1]["cause"], Value::Null);

    // `unevaluated` names the rule twice for not-judged reasons, once for each with its own count.
    let named: Vec<(&str, u64)> = m["unevaluated"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|u| {
            u["name"] == OSASCRIPT
                && matches!(
                    u["reason"].as_str(),
                    Some("parent_not_known" | "effective_parent_not_known")
                )
        })
        .map(|u| (u["reason"].as_str().unwrap(), u["starts"].as_u64().unwrap()))
        .collect();
    assert_eq!(
        named,
        [("parent_not_known", 1), ("effective_parent_not_known", 1)]
    );

    // Text names both causes apart.
    let text = env.matches_text();
    assert!(
        text.contains("a field of the parent they read is not known")
            && text.contains(
                "the responsible process standing in for the effective parent did not settle it"
            ),
        "{text}"
    );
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
    assert_eq!(
        rule_line_row(&env.store(), SYSTEMKEY),
        (None, Some(app.into()))
    );
    assert_eq!(rule_line_row(&env.store(), PADDING), (None, None));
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
    let m = env.matches_json();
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
    let mut child = env
        .cmd(&["verdict", "--json"])
        .arg("--system-root")
        .arg(env.root())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(verdict.to_string().as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let recorded: Value = serde_json::from_slice(&out.stdout).unwrap();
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

#[test]
fn a_format_11_store_migrates_to_format_15_on_immunity_status_and_immunity_run_keeping_what_it_held()
 {
    const FORMAT_11: &str = include_str!("stores/format-11.sql");
    let load_11 = |path: &Path| {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.execute_batch(FORMAT_11).unwrap();
        let mode: String = conn
            .pragma_update_and_check(None, "journal_mode", "wal", |r| r.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
    };
    let format_of = |path: &Path| -> String {
        common::open_store(path)
            .query_row(
                "SELECT value FROM meta WHERE key = 'format_version'",
                [],
                |r| r.get(0),
            )
            .unwrap()
    };

    // 1. Read-only command (`immunity status`) migrates format 11 -> 15 in place, keeps everything,
    //    sets the new columns to NULL on carried rows, and a second open changes nothing.
    let status_env = Env::new("migrate-status");
    load_11(&status_env.store());
    let out = status_env.cmd(&["status", "--json"]).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(format_of(&status_env.store()), "15");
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

    // 2. Write command (`immunity run`) migrates format 11 -> 15 and keeps what the store held.
    let run_env = Env::new("migrate-run");
    load_11(&run_env.store());
    run_env.run();
    assert_eq!(format_of(&run_env.store()), "15");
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
