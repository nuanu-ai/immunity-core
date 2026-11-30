//! Promises of what a finding of code changed in place says of who wrote the files: the event
//! log's creates and renames, read once at the comparison, as evidence that never changes which
//! findings are raised. The real binary runs on an invented estate under a temporary folder: a
//! Homebrew keg under a temporary system root, laid out with the event level as its install lays
//! it out, and log lines as the root side's filter writes them, with invented content.

mod common;

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const SCRIPTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/scripts/event-level");
const PLIST: &str = "Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist";
const TIDY: &str = "Library/LaunchDaemons/ai.nuanu.immunity.core.event-tidy.plist";
const LOG: &str = "Library/Application Support/ai.nuanu.immunity.core/event-level/log";
const COLLECTS: &str = "Library/Application Support/ai.nuanu.immunity.core/event-level/collects";
const FILE: &str = "exec-20261004T000013-20261004T000000.jsonl";
const KEG: &str = "/opt/homebrew/Cellar/tool/1.0";
/// The keg's id, as a finding names what it is about.
const ABOUT: &str = "file:machine:mac//opt/homebrew/Cellar/tool/1.0";

/// How the event level is laid out under the estate's system root.
#[derive(Clone, Copy, Debug)]
enum Level {
    /// Not installed.
    None,
    /// Installed by a collector that records program starts only: no record of what it collects.
    StartsOnly,
    /// Installed, recording file events.
    Files,
    /// Recording file events, with a log file this account cannot read.
    Unreadable,
}

struct Estate(common::Scratch);

impl Estate {
    fn new(tag: &str, level: Level) -> Estate {
        let e = Estate(common::Scratch::new(tag));
        for dir in ["home", "system", "empty"] {
            std::fs::create_dir_all(e.0.join(dir)).unwrap();
        }
        std::fs::write(e.0.join("brew.json"), r#"{"formulae": [], "casks": []}"#).unwrap();
        put(&e.keg().join("bin/tool"), "a\n");
        if matches!(level, Level::None) {
            return e;
        }
        let root = e.system();
        std::fs::create_dir_all(root.join(LOG)).unwrap();
        std::fs::create_dir_all(root.join(PLIST).parent().unwrap()).unwrap();
        for (from, to) in [
            ("ai.nuanu.immunity.core.eslogger.plist", PLIST),
            ("ai.nuanu.immunity.core.event-tidy.plist", TIDY),
        ] {
            std::fs::copy(Path::new(SCRIPTS).join(from), root.join(to)).unwrap();
        }
        if !matches!(level, Level::StartsOnly) {
            // What the collector records, extracted from its launch daemon as the install does.
            let out = Command::new("/usr/bin/plutil")
                .args(["-extract", "ProgramArguments", "json", "-o"])
                .arg(root.join(COLLECTS))
                .arg(root.join(PLIST))
                .output()
                .unwrap();
            assert!(out.status.success());
        }
        e
    }

    fn system(&self) -> PathBuf {
        self.0.join("system")
    }

    fn keg(&self) -> PathBuf {
        self.system().join(&KEG[1..])
    }

    fn store(&self) -> PathBuf {
        self.0.join("store.db")
    }

    /// A path inside the keg as the log gives it, resolved.
    fn at(&self, rel: &str) -> String {
        format!("{}/{rel}", self.keg().display())
    }

    /// Appends lines to the log.
    fn log(&self, lines: &[String]) {
        use std::io::Write;
        let mut f = std::fs::File::options()
            .create(true)
            .append(true)
            .open(self.system().join(LOG).join(FILE))
            .unwrap();
        f.write_all(lines.concat().as_bytes()).unwrap();
    }

    /// `immunity run` on this estate alone.
    fn run(&self) {
        let empty = self.0.join("empty");
        let out = Command::new(env!("CARGO_BIN_EXE_immunity"))
            .env_clear()
            .env("HOME", self.0.join("home"))
            .env("PATH", "/usr/bin:/bin")
            .current_dir(&self.0.0)
            .args(["run", "--machine-name", "mac", "--store"])
            .arg(self.store())
            .arg("--system-root")
            .arg(self.system())
            .arg("--brew-input")
            .arg(self.0.join("brew.json"))
            .args(["--tailscale", "none", "--threats-input", "none"])
            .args(["--osv-crates-input", "none", "--osv-npm-input", "none"])
            .args(["--osv-pypi-input", "none"])
            .arg("--checkouts-root")
            .arg(&empty)
            .arg("--sessions-root")
            .arg(&empty)
            .arg("--servers-input")
            .arg(&empty)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// When the latest check began.
    fn started(&self) -> i64 {
        let sql = "SELECT at FROM journal WHERE entry = 'run_started' ORDER BY seq DESC LIMIT 1";
        rusqlite::Connection::open(self.store())
            .unwrap()
            .query_row(sql, [], |r| r.get(0))
            .unwrap()
    }

    /// `immunity <args> --json`.
    fn json(&self, args: &[&str]) -> Value {
        let out = Command::new(env!("CARGO_BIN_EXE_immunity"))
            .args(args)
            .args(["--json", "--store"])
            .arg(self.store())
            .output()
            .unwrap();
        assert!(out.status.success());
        serde_json::from_slice(&out.stdout).unwrap()
    }

    /// The integrity findings, as rule, about, severity, confidence, urgent and state.
    fn findings(&self) -> Vec<Value> {
        let list = self.json(&["findings"]);
        let mut out: Vec<Value> = (list["findings"].as_array().unwrap().iter())
            .map(|f| &f["finding"])
            .filter(|f| {
                f["rule"]
                    .as_str()
                    .unwrap_or_default()
                    .starts_with("integrity.")
            })
            .map(|f| {
                let keys = [
                    "rule",
                    "about_text",
                    "severity",
                    "confidence",
                    "urgent",
                    "state",
                ];
                Value::Object(
                    keys.iter()
                        .map(|k| (k.to_string(), f[*k].clone()))
                        .collect(),
                )
            })
            .collect();
        out.sort_by_key(|f| f.to_string());
        out
    }

    /// The finding about the keg: its `changed_in_place` evidence, and its text for a person.
    fn changed(&self) -> (Value, String) {
        let list = self.json(&["findings"]);
        let id = (list["findings"].as_array().unwrap().iter())
            .find(|f| f["finding"]["about_text"] == ABOUT && f["finding"]["state"] == "open")
            .unwrap_or_else(|| panic!("no finding about the keg: {list}"))["finding"]["id"]
            .as_str()
            .unwrap()
            .to_string();
        let out = Command::new(env!("CARGO_BIN_EXE_immunity"))
            .args(["finding", &id, "--store"])
            .arg(self.store())
            .output()
            .unwrap();
        assert!(out.status.success());
        let evidence = self.json(&["finding", &id])["evidence"]["changed_in_place"].clone();
        (evidence, String::from_utf8(out.stdout).unwrap())
    }
}

fn put(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn append(path: &Path, text: &str) {
    use std::io::Write;
    let mut f = std::fs::File::options().append(true).open(path).unwrap();
    f.write_all(text.as_bytes()).unwrap();
}

/// A time as eslogger writes it, in UTC.
fn iso(secs: i64) -> String {
    let out = Command::new("/bin/date")
        .args(["-u", "-r", &secs.to_string(), "+%Y-%m-%dT%H:%M:%S.000001Z"])
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

/// A file event as the root side's filter writes it: the program that did it with its signer,
/// the destination, and a rename's source.
fn line(seq: u64, kind: &str, program: &str, path: &str, from: Option<&str>, at: i64) -> String {
    let source = from
        .map(|s| format!(r#","source":"{s}""#))
        .unwrap_or_default();
    format!(
        r#"{{"schema_version":1,"seq_num":{seq},"time":"{}","process":{{"executable":{{"path":"{program}"}},"audit_token":{{"pid":402,"pidversion":9402,"euid":501}},"start_time":"{}","signing_id":"org.example.{}","team_id":null,"is_platform_binary":false,"codesigning_flags":570522385}},"event":{{"{kind}":{{"destination":"{path}"{source}}}}}}}"#,
        iso(at),
        iso(at - 1),
        program.rsplit('/').next().unwrap()
    ) + "\n"
}

/// The writers of the evidence, as executable, created and moved into place.
fn writers(written: &Value) -> Vec<(String, u64, u64)> {
    (written["writers"].as_array().unwrap().iter())
        .map(|w| {
            (
                w["program"]["executable_text"]
                    .as_str()
                    .unwrap()
                    .to_string(),
                w["created"].as_u64().unwrap_or(0),
                w["moved_into_place"].as_u64().unwrap_or(0),
            )
        })
        .collect()
}

#[test]
fn the_same_findings_are_raised_with_the_same_levels_with_a_log_without_one_and_with_one_that_cannot_be_read()
 {
    let mut seen = Vec::new();
    for level in [
        Level::None,
        Level::StartsOnly,
        Level::Files,
        Level::Unreadable,
    ] {
        let e = Estate::new("who-same", level);
        e.run();
        let since = e.started();
        put(&e.keg().join("lib/new.js"), "steal();\n");
        append(&e.keg().join("bin/tool"), "b\n");
        if !matches!(level, Level::None) {
            e.log(&[line(
                1,
                "create",
                "/usr/bin/tool",
                &e.at("lib/new.js"),
                None,
                since + 1,
            )]);
        }
        if matches!(level, Level::Unreadable) {
            use std::os::unix::fs::PermissionsExt;
            let file = e.system().join(LOG).join(FILE);
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        e.run();
        let (evidence, text) = e.changed();
        assert_eq!(evidence["files"]["added"], 1, "{level:?}");
        match level {
            Level::Files => {
                let written = &evidence["written"];
                assert_eq!(writers(written), [("/usr/bin/tool".to_string(), 1, 0)]);
                assert!(
                    text.contains("    By           1 created or renamed: \"/usr/bin/tool\""),
                    "{text}"
                );
            }
            // Absent when it cannot say, and never said as nobody.
            _ => {
                assert!(evidence["written"].is_null(), "{level:?}: {evidence}");
                assert!(
                    text.contains("who created or renamed them is not known"),
                    "{text}"
                );
                assert!(!text.contains("No writer"), "{text}");
            }
        }
        seen.push((level, e.findings()));
    }
    for (level, findings) in &seen {
        assert!(!findings.is_empty());
        assert_eq!(findings, &seen[0].1, "{level:?}");
    }
}

#[test]
fn each_file_names_who_made_it_where_it_is_or_moved_it_in_and_only_for_the_change_it_was_read_for()
{
    let e = Estate::new("who-each", Level::Files);
    put(&e.keg().join("lib/kept.js"), "a\n");
    e.run();
    let since = e.started();
    for rel in [
        "lib/a.js",
        "pkg/b.js",
        "vendor/c.js",
        "lib/d.js",
        "lib/early.js",
        "lib/sibling.js",
    ] {
        put(&e.keg().join(rel), "x\n");
    }
    let sibling = format!("{}2/lib/sibling.js", e.keg().display());
    let elsewhere = e.0.join("elsewhere/vendor").display().to_string();
    e.log(&[
        // On its own path.
        line(
            1,
            "create",
            "/opt/homebrew/bin/brew",
            &e.at("lib/a.js"),
            None,
            since + 1,
        ),
        // Under a folder renamed inside the keg: who made it there, and who moved the folder.
        line(
            2,
            "create",
            "/usr/bin/tar",
            &e.at("tmp/b.js"),
            None,
            since + 2,
        ),
        line(
            1,
            "rename",
            "/bin/mv",
            &e.at("pkg"),
            Some(&e.at("tmp")),
            since + 3,
        ),
        // Under a folder renamed in from outside.
        line(
            2,
            "rename",
            "/bin/mv",
            &e.at("vendor"),
            Some(&elsewhere),
            since + 4,
        ),
        // Before the time asked, and in a sibling folder whose name begins the same.
        line(
            3,
            "create",
            "/usr/bin/early",
            &e.at("lib/early.js"),
            None,
            since - 60,
        ),
        line(4, "create", "/usr/bin/sibling", &sibling, None, since + 5),
    ]);
    e.run();
    let (evidence, text) = e.changed();
    let written = &evidence["written"];
    assert_eq!(
        writers(written),
        [
            ("/bin/mv".to_string(), 0, 2),
            ("/opt/homebrew/bin/brew".to_string(), 1, 0),
            ("/usr/bin/tar".to_string(), 1, 0),
        ],
        "{written}"
    );
    assert_eq!(
        (&written["from_outside"], &written["no_record"]),
        (&1.into(), &3.into()),
        "{written}"
    );
    assert_eq!(written["since_at"], since);
    assert_eq!(written["log_from_at"], since - 60);
    assert_eq!(
        written["writers"][0]["program"]["signing_id_text"],
        "org.example.mv"
    );
    assert!(written["writers"][0]["program"]["pid"].is_null());
    let block = [
        "    By           0 created or renamed, 2 came with a folder it renamed into place: \"/bin/mv\" (\"org.example.mv\")",
        "                 1 created or renamed: \"/opt/homebrew/bin/brew\" (\"org.example.brew\")",
        "                 1 created or renamed: \"/usr/bin/tar\" (\"org.example.tar\")",
        "    No writer    1 came with a folder renamed in from outside, 3 no record names",
    ];
    assert!(text.contains(&block.join("\n")), "{text}");
    // A further change with no log to ask: the finding says nothing of writers, and what was
    // read of the change before is not told of this one.
    std::fs::remove_file(e.system().join(PLIST)).unwrap();
    append(&e.keg().join("lib/a.js"), "y\n");
    e.run();
    let (evidence, text) = e.changed();
    assert_eq!(evidence["files"]["changed"], 1, "{evidence}");
    assert!(evidence["written"].is_null(), "{evidence}");
    assert!(!text.contains("/opt/homebrew/bin/brew"), "{text}");
}

#[test]
fn the_file_events_lost_since_the_reading_before_are_counted_and_not_known_once_the_numbering_starts_again()
 {
    let e = Estate::new("who-lost", Level::Files);
    e.run();
    // Three file events missing from the numbering, read by a check that finds no change.
    let at = e.started() + 1;
    e.log(&[
        line(1, "create", "/usr/bin/tool", &e.at("tmp/one"), None, at),
        line(5, "create", "/usr/bin/tool", &e.at("tmp/two"), None, at),
    ]);
    e.run();
    let before = e.started();
    put(&e.keg().join("lib/a.js"), "x\n");
    e.run();
    let written = e.changed().0["written"].clone();
    assert_eq!(written["since_at"], before, "{written}");
    assert_eq!(written["lost"], 3, "{written}");
    // The numbering started again: a loss of unknown size.
    e.log(&[line(
        2,
        "create",
        "/usr/bin/tool",
        &e.at("tmp/three"),
        None,
        at,
    )]);
    e.run();
    put(&e.keg().join("lib/b.js"), "x\n");
    e.run();
    let written = e.changed().0["written"].clone();
    assert!(written["lost"].is_null(), "{written}");
    assert_eq!(written["no_record"], 1, "{written}");
}
