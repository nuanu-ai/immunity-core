//! What a person reads when Immunity Core refuses or fails, and its help: one error on standard error
//! (`error:`, the cause, what to do, nothing else), the right form of a misuse with the person's
//! own values, one wording for a store that is not there or is of another format, and the help
//! on standard output. With `--json` or `--proto` a failure is the same message `Failure`.
//! Each test runs the real binary over an invented home folder and store, in a
//! pipe, so nothing of the Mac it runs on is read.

mod common;

use immunity_contract::v1;
use prost::Message;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// An invented home folder and the paths of two stores beside it: one that is not there, and
/// one a build of another format made.
struct Estate(common::Scratch);

impl Estate {
    fn new(tag: &str) -> Estate {
        let scratch = common::Scratch::new(&format!("errors-{tag}"));
        std::fs::create_dir_all(scratch.join("home")).unwrap();
        let older = rusqlite::Connection::open(scratch.join("older.db")).unwrap();
        older
            .execute_batch(
                "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
                 INSERT INTO meta VALUES ('format_version', '5');
                 CREATE TABLE journal (seq INTEGER PRIMARY KEY, entry TEXT);
                 INSERT INTO journal (entry) VALUES ('run_finished');",
            )
            .unwrap();
        Estate(scratch)
    }

    fn dir(&self) -> &Path {
        &self.0
    }

    fn none(&self) -> PathBuf {
        self.dir().join("none.db")
    }

    fn older(&self) -> PathBuf {
        self.dir().join("older.db")
    }

    /// `immunity <args>` over the invented home, with nothing on standard input.
    fn immunity(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_immunity"))
            .env_clear()
            .env("HOME", self.dir().join("home"))
            .env("PATH", "/usr/bin:/bin")
            .current_dir(self.dir())
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    /// `immunity <args> --store <store>`.
    /// The same on `store`, over a system root of its own for a command that looks at one. A
    /// misuse, which `immunity` runs as typed, is refused before anything is looked at.
    fn on(&self, store: &Path, args: &[&str]) -> Output {
        let root = self.dir().join("no-system");
        let mut all = args.to_vec();
        if common::wants_a_root(args) {
            all.splice(1..1, ["--system-root", root.to_str().unwrap()]);
        }
        all.extend(["--store", store.to_str().unwrap()]);
        self.immunity(&all)
    }
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

/// The promise of every refusal for a person: nothing on stdout, and on stderr one error, its
/// first line `error: ` and the cause, every other line indented, no usage, no escape sequence.
fn one_error(out: &Output, what: &str) -> String {
    assert!(out.stdout.is_empty(), "{what}: {:?}", out.stdout);
    let said = stderr(out);
    let lines: Vec<&str> = said.lines().collect();
    assert!(lines[0].starts_with("error: "), "{what}: {said}");
    assert!(
        lines[1..].iter().all(|l| l.starts_with("  ")),
        "{what}: {said}"
    );
    assert!(!said.contains("usage"), "{what}: {said}");
    assert!(!said.contains('\u{1b}'), "{what}: {said:?}");
    said
}

fn assert_mentions(said: &str, parts: &[&str]) {
    let words = said
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    for part in parts {
        assert!(
            words.contains(&part.to_ascii_lowercase()),
            "missing {part:?} in {said:?}"
        );
    }
}

fn older_recovery(said: &str) {
    assert_mentions(
        said,
        &[
            "immunity reset --refused older_format",
            "aside",
            "start a new",
            "deletes nothing",
            "--store",
        ],
    );
}

#[test]
fn a_refusal_for_a_person_is_one_error_on_stderr_and_never_the_usage() {
    let e = Estate::new("one");
    let none = e.none();
    let older = e.older();
    let cases: Vec<(Vec<&str>, &Path, i32)> = vec![
        (vec!["findings", "--frob"], &none, 2),
        (vec!["finding", "f0123456789", "expected"], &none, 2),
        (vec!["finding", "f0123456789", "dismiss"], &none, 2),
        (vec!["owner", "box", "retired"], &none, 2),
        (vec!["matches", "--limit", "0"], &none, 2),
        (vec!["vulnerability"], &none, 2),
        (vec!["project", "dev/shop", "dev/cli"], &none, 2),
        (vec!["project", ""], &none, 2),
        (vec!["verdict"], &none, 2),
        (vec!["servers", "--frob"], &none, 2),
        (vec!["view", "--frob"], &none, 2),
        (vec!["findings"], &none, 3),
        (vec!["finding", "f0123456789"], &none, 3),
        (vec!["finding", "f0123456789", "seen"], &none, 3),
        (vec!["owner"], &none, 3),
        (vec!["status"], &older, 3),
        (vec!["view", "--no-open"], &older, 3),
    ];
    for (args, store, exit) in cases {
        let out = e.on(store, &args);
        assert_eq!(out.status.code(), Some(exit), "{args:?}: {}", stderr(&out));
        let said = one_error(&out, &format!("{args:?}"));
        assert!(said.lines().count() <= 4, "{args:?}: {said}");
    }
}

#[test]
fn no_command_or_an_unknown_one_lists_the_commands_one_line_each_and_points_to_the_help() {
    let e = Estate::new("unknown");
    for args in [vec![], vec!["frobnicate"], vec!["help", "frobnicate"]] {
        let out = e.immunity(&args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let said = one_error(&out, &format!("{args:?}"));
        for command in ["status", "findings", "finding", "on", "verdict", "view"] {
            assert_eq!(
                said.lines()
                    .filter(|line| line.split_whitespace().take(2).eq(["immunity", command]))
                    .count(),
                1,
                "{command}: {said}"
            );
        }
        assert!(said.contains("immunity --help"), "{said}");
        // The word that is not a command is the one named, never `help`.
        if let Some(word) = args.last() {
            assert!(
                said.lines()
                    .next()
                    .unwrap()
                    .contains(&format!("\"{word}\"")),
                "{said}"
            );
        }
    }
}

#[test]
fn a_misuse_shows_the_command_typed_in_its_right_form_and_that_form_is_no_misuse() {
    let e = Estate::new("form");
    let cases: [(&[&str], &str); 4] = [
        (
            &["finding", "f0123456789", "expected"],
            "immunity finding f0123456789 expected --reason <text>",
        ),
        (
            &["owner", "retired-box", "retired", "--reason", ""],
            "immunity owner retired-box retired --reason <text>",
        ),
        (&["matches", "--limit", "0"], "immunity matches --limit <n>"),
        (&["status", "--frob"], "immunity status"),
    ];
    for (args, form) in cases {
        let out = e.immunity(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let said = one_error(&out, &format!("{args:?}"));
        let (cause, example) = said.split_once('\n').unwrap();
        assert!(
            !cause.strip_prefix("error: ").unwrap().trim().is_empty(),
            "{said}"
        );
        if args[0] == "status" {
            assert!(cause.contains(args[1]), "{said}");
        }
        assert!(
            example.split_whitespace().eq(form.split_whitespace()),
            "{said}"
        );
        // The form, its placeholders filled in, is not refused as a misuse.
        let filled = example.replace("<text>", "invented").replace("<n>", "1");
        let words: Vec<&str> = filled.split_whitespace().skip(1).collect();
        let again = e.on(&e.none(), &words);
        assert_ne!(
            again.status.code().unwrap(),
            2,
            "{filled}: {}",
            stderr(&again)
        );
    }
}

/// Runs both machine forms of one failure and returns its single error as JSON.
fn failure_in_both_forms(e: &Estate, store: &Path, args: &[&str], exit: i32) -> Value {
    let run = |form| {
        let mut words = args.to_vec();
        words.push(form);
        let out = e.on(store, &words);
        let said = stderr(&out);
        assert_eq!(out.status.code(), Some(exit), "{words:?}: {said}");
        if exit == 2 {
            let help = format!("immunity {}", args[0]);
            assert!(
                said.starts_with("error: ") && said.contains(&help),
                "{words:?}: {said}"
            );
        } else {
            assert!(said.is_empty(), "{words:?}: {said}");
        }
        out.stdout
    };
    let printed: Value = serde_json::from_slice(&run("--json")).unwrap();
    let wire = run("--proto");
    let decoded = v1::Failure::decode(wire.as_slice()).unwrap();
    // The decoder skips unknown tags, including fields from a stray answer on stdout.
    assert_eq!(wire, decoded.encode_to_vec(), "{args:?}");
    assert_eq!(printed, serde_json::to_value(decoded).unwrap(), "{args:?}");
    assert_eq!(printed["operation"], args[0], "{printed}");
    assert_eq!(printed["ok"], false, "{printed}");
    assert!(printed.get("format").is_none(), "{printed}");
    let [error] = printed["errors"].as_array().unwrap().as_slice() else {
        panic!("expected one error: {printed}");
    };
    for key in [
        "code",
        "message",
        "example",
        "detail_text",
        "ids_text",
        "outcome",
        "cause",
        "recovery",
    ] {
        assert!(error.get(key).is_some(), "missing {key}: {printed}");
    }
    assert!(
        !error["message"].as_str().unwrap().trim().is_empty(),
        "{printed}"
    );
    assert_eq!(error["ids_text"], json!([]), "{printed}");
    error.clone()
}

fn assert_failure_class(error: &Value, code: &str, outcome: Option<&str>, recovery: Option<&str>) {
    assert_eq!(error["code"], code, "{error}");
    assert_eq!(error["outcome"], json!(outcome), "{error}");
    assert_eq!(error["cause"], Value::Null, "{error}");
    assert_eq!(error["recovery"], json!(recovery), "{error}");
}

#[test]
fn a_failure_has_the_documented_json_and_protobuf_fields() {
    let e = Estate::new("forms");
    let none = e.none();

    let findings = failure_in_both_forms(&e, &none, &["findings"], 3);
    assert_failure_class(&findings, "store_unreadable", Some("no_store"), None);
    assert_eq!(findings["example"], "immunity status --json --store <file>");
    assert_mentions(
        findings["detail_text"].as_str().unwrap(),
        &["none.db", "immunity run"],
    );

    let status = failure_in_both_forms(&e, &e.older(), &["status"], 3);
    assert_failure_class(
        &status,
        "store_unreadable",
        Some("older_format"),
        Some("review_replacement"),
    );
    assert_eq!(status["example"], "immunity status --json --store <file>");
    let detail = status["detail_text"].as_str().unwrap();
    assert_mentions(detail, &["older format", "older.db"]);
    older_recovery(detail);

    let owner = failure_in_both_forms(&e, &none, &["owner"], 3);
    assert_failure_class(&owner, "no_store", Some("no_store"), None);
    assert_eq!(owner["example"], "immunity run --json");
    assert_eq!(owner["detail_text"], none.to_str().unwrap());
    assert_mentions(
        owner["message"].as_str().unwrap(),
        &["no store", "immunity run"],
    );

    let misuses: [(&[&str], &str, &[&str]); 5] = [
        (
            &["findings", "--frob"],
            "immunity findings --json",
            &["--frob"],
        ),
        (
            &["project", "dev/shop", "dev/cli"],
            "immunity project ~/<folder> --json",
            &["absolute", "relative", "~/", "checkout:", "file:"],
        ),
        (
            &["vulnerability"],
            "immunity vulnerability CVE-2023-4863 --json",
            &["record id", "CVE-2023-4863"],
        ),
        (
            &["matches", "--limit", "0"],
            "immunity matches --json",
            &["--limit", "whole number", "at least 1"],
        ),
        (
            &["finding", "f0123456789", "expected"],
            "immunity finding f0123456789 seen --json",
            &["expected", "--reason <text>"],
        ),
    ];
    for (args, example, detail) in misuses {
        let error = failure_in_both_forms(&e, &none, args, 2);
        assert_failure_class(&error, "usage", None, None);
        assert_eq!(error["example"], example, "{args:?}");
        assert_mentions(error["message"].as_str().unwrap(), &["stderr"]);
        assert_mentions(error["detail_text"].as_str().unwrap(), detail);
    }
}

#[test]
fn a_store_another_process_holds_is_one_to_ask_again_in_every_form_and_never_unreadable() {
    let e = Estate::new("held");
    let store = e.dir().join("held.db");
    // A sample of a reading that is not one makes the store and records nothing.
    std::fs::write(e.dir().join("bad.json"), "not a reading").unwrap();
    e.on(&store, &["sample", "--sample-input", "bad.json"]);
    // Opened without making it: the store held is the one the sample made. In write-ahead mode
    // only a connection that holds the file itself, in SQLite's exclusive locking mode, keeps a
    // reader out.
    let db =
        rusqlite::Connection::open_with_flags(&store, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
            .unwrap();
    db.execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE")
        .unwrap();
    // Each command waits out SQLite's busy timeout of five seconds, so they wait side by side.
    let asked: [&[&str]; 12] = [
        &["status", "--json"],
        &["findings", "--proto"],
        &["vulnerabilities"],
        &["vulnerability", "CVE-2023-4863", "--json"],
        &["owner", "--json"],
        &["owner", "box", "retired", "--reason", "invented", "--json"],
        &["finding", "f0123456789", "seen", "--json"],
        &["rules", "--json"],
        &["matches", "--json", "--system-root", "."],
        &["sample", "--json", "--sample-input", "bad.json"],
        &["view", "--no-open"],
        &["servers"],
    ];
    let outs: Vec<Output> = std::thread::scope(|s| {
        let waits: Vec<_> = asked.iter().map(|a| s.spawn(|| e.on(&store, a))).collect();
        waits.into_iter().map(|w| w.join().unwrap()).collect()
    });
    db.execute_batch("ROLLBACK").unwrap();
    for (args, out) in asked.iter().zip(&outs) {
        assert_eq!(out.status.code(), Some(4), "{args:?}: {}", stderr(out));
        let form = ["--proto", "--json"].into_iter().find(|f| args.contains(f));
        let (code, outcome) = match form {
            Some("--proto") => {
                let e = v1::Failure::decode(&out.stdout[..]).unwrap().errors[0].clone();
                (e.code, e.outcome.unwrap_or_default())
            }
            Some(_) => {
                let said: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
                let e = &said["errors"][0];
                (
                    e["code"].as_str().unwrap().to_string(),
                    e["outcome"].as_str().unwrap().to_string(),
                )
            }
            None => {
                let said = one_error(out, &format!("{args:?}"));
                assert!(said.contains("another process held the store"), "{said}");
                ("run_in_progress".to_string(), "store_busy".to_string())
            }
        };
        assert_eq!(
            (&*code, &*outcome),
            ("run_in_progress", "store_busy"),
            "{args:?}"
        );
    }
}

#[test]
fn every_command_explains_how_to_proceed_with_a_missing_or_older_store() {
    let e = Estate::new("wording");
    // What answers without a store says so, exit 0; what needs one fails, exit 3, `view` among
    // them, which is no command of the contract.
    let no_store: [(&[&str], i32); 13] = [
        (&["status"], 0),
        (&["vulnerabilities"], 0),
        (&["vulnerability", "CVE-2023-4863"], 0),
        (&["findings"], 3),
        (&["finding", "f0123456789"], 3),
        (&["finding", "f0123456789", "seen"], 3),
        (&["matches"], 3),
        (&["project", "~/dev/shop"], 3),
        (&["program", "jq"], 3),
        (&["machine"], 3),
        (&["owner"], 3),
        (&["owner", "box", "retired", "--reason", "invented"], 3),
        (&["view", "--no-open"], 3),
    ];
    for (args, exit) in no_store {
        let out = e.on(&e.none(), args);
        assert_eq!(out.status.code(), Some(exit), "{args:?}: {}", stderr(&out));
        let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), stderr(&out));
        assert_mentions(
            &said,
            &["no store", "immunity run", "immunity on", "checked"],
        );
    }
    assert!(!e.none().exists());
    let old_store = e.older();
    let before = std::fs::read(&old_store).unwrap();
    let entries = || {
        std::fs::read_dir(e.dir())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let files = entries();
    let older: [(&[&str], i32); 16] = [
        (&["status"], 3),
        (&["findings"], 3),
        (&["finding", "f0123456789"], 3),
        (&["finding", "f0123456789", "seen"], 3),
        (&["matches"], 3),
        (&["project", "~/dev/shop"], 3),
        (&["program", "jq"], 3),
        (&["machine"], 3),
        (&["owner"], 3),
        (&["owner", "box", "retired", "--reason", "invented"], 3),
        (&["vulnerabilities"], 3),
        (&["rules"], 3),
        (&["sample", "--sample-input", "/nonexistent/sample.json"], 3),
        (
            &[
                "run",
                "--dscl",
                common::DSCL,
                "--crontab",
                common::CRONTAB,
                "--security",
                common::SECURITY,
                "--machine-name",
                "mac",
                "--brew-input",
                "no-brew",
                "--servers-input",
                "no-servers",
                "--checkouts-root",
                "no-checkouts",
                "--sessions-root",
                "no-sessions",
                "--tailscale",
                "none",
                "--system-root",
                "no-system",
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
            ],
            3,
        ),
        (&["servers"], 3),
        (&["view", "--no-open"], 3),
    ];
    for (args, exit) in older {
        let out = e.on(&old_store, args);
        assert_eq!(out.status.code(), Some(exit), "{args:?}: {}", stderr(&out));
        let said = one_error(&out, &format!("{args:?}"));
        assert_mentions(said.lines().next().unwrap(), &["another build"]);
        older_recovery(&said);
        assert!(
            std::fs::read(&old_store).unwrap() == before,
            "{args:?} changed the store"
        );
        assert_eq!(entries(), files, "{args:?} changed the store directory");
    }
}

#[test]
fn a_command_that_writes_refuses_a_store_of_another_format_at_once_while_another_holds_the_run_lock()
 {
    let e = Estate::new("refused-first");
    let folder = std::fs::File::open(e.dir()).unwrap();
    folder.lock().unwrap();
    let writes: [&[&str]; 3] = [
        &["finding", "f0123456789", "seen"],
        &["owner", "box", "retired", "--reason", "invented"],
        &["sample", "--sample-input", "/nonexistent/sample.json"],
    ];
    for args in writes {
        let out = e.on(&e.older(), args);
        assert_eq!(out.status.code(), Some(3), "{args:?}: {}", stderr(&out));
        let said = one_error(&out, &format!("{args:?}"));
        assert_mentions(said.lines().next().unwrap(), &["another build"]);
    }
    common::release(folder);
}

#[test]
fn help_is_on_stdout_with_exit_0_within_eighty_columns_and_finding_lists_journal_seq() {
    let e = Estate::new("help");
    for args in [["--help"], ["-h"], ["help"]] {
        let out = e.immunity(&args);
        assert_eq!(out.status.code(), Some(0));
        assert!(out.stderr.is_empty());
        let help = String::from_utf8(out.stdout).unwrap();
        assert!(help.starts_with("Immunity Core "), "{help}");
        assert!(help.contains("immunity on"), "{help}");
        assert!(!help.contains('\u{1b}'));
        for line in help.lines() {
            assert!(line.chars().count() <= 80, "{line}");
        }
    }
    for args in [["help", "finding"], ["finding", "--help"]] {
        let out = e.immunity(&args);
        assert_eq!(out.status.code(), Some(0), "{args:?}");
        assert!(out.stderr.is_empty(), "{args:?}");
        let help = String::from_utf8(out.stdout).unwrap();
        assert!(help.contains("[--journal-seq <n>]"), "{help}");
        assert!(help.starts_with("immunity finding <id>"), "{help}");
        for line in help.lines() {
            assert!(line.chars().count() <= 80, "{line}");
        }
    }
}

#[test]
fn an_argument_made_to_look_like_immunity_s_own_words_cannot_forge_a_line() {
    let e = Estate::new("hostile");
    let hostile = "\u{1b}[31mx\u{9b}\u{202e}\u{200b}\nerror: forged\n→ immunity on";
    for args in [
        vec!["findings", hostile],
        vec!["finding", hostile, "seen", "--days", "3"],
        vec![hostile],
    ] {
        let out = e.immunity(&args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let said = one_error(&out, &format!("{args:?}"));
        assert_eq!(
            said.matches("error:").count(),
            1 + said.matches("\\u{a}error: forged").count()
        );
        assert!(!said.lines().any(|l| l.starts_with('→')), "{said}");
        assert!(
            !said
                .chars()
                .any(|c| c != '\n' && (c.is_control() || c == '\u{202e}' || c == '\u{200b}')),
            "{said:?}"
        );
    }
}

#[test]
fn a_newer_store_is_left_unchanged_and_names_a_compatible_build_and_reset() {
    let e = Estate::new("newer");
    let newer = e.dir().join("newer.db");
    rusqlite::Connection::open(&newer)
        .unwrap()
        .execute_batch(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
             INSERT INTO meta VALUES ('format_version', '999');",
        )
        .unwrap();
    let before = std::fs::read(&newer).unwrap();
    for args in [
        &["status"][..],
        &["findings"][..],
        &["view", "--no-open"][..],
    ] {
        let out = e.on(&newer, args);
        assert_eq!(out.status.code(), Some(3), "{args:?}");
        let said = one_error(&out, &format!("{args:?}"));
        let (reason, rest) = said.split_once('\n').unwrap();
        let (advice, detail) = rest
            .split_once("\n  Store ")
            .expect("separate store detail");
        assert_mentions(reason, &["newer build"]);
        assert_mentions(advice, &["newer build", "--store"]);
        assert_mentions(detail, &["newer.db", "newer format"]);
        assert_mentions(advice, &["immunity reset --refused newer_format"]);
    }
    let status = failure_in_both_forms(&e, &newer, &["status"], 3);
    assert_failure_class(
        &status,
        "store_unreadable",
        Some("newer_format"),
        Some("use_compatible_build"),
    );
    let detail = status["detail_text"].as_str().unwrap();
    assert_mentions(
        detail,
        &[
            "newer format",
            "newer.db",
            "version",
            "that made it",
            "--store",
        ],
    );
    assert_mentions(detail, &["immunity reset --refused newer_format"]);
    assert!(
        std::fs::read(&newer).unwrap() == before,
        "the newer store changed"
    );
}

#[test]
fn a_store_path_that_cannot_be_looked_at_fails_status_as_io_and_not_as_no_store() {
    use std::os::unix::fs::PermissionsExt;
    struct Restore(PathBuf);
    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o755));
        }
    }
    let e = Estate::new("unreadable-look");
    let locked = e.dir().join("locked");
    std::fs::create_dir(&locked).unwrap();
    let store = locked.join("store.db");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    let _restore = Restore(locked);

    for args in [
        &["status", "--json"][..],
        &["rules", "--json"][..],
        &["vulnerabilities", "--json"][..],
        &["owner", "--json"][..],
        &["findings", "--json"][..],
    ] {
        let out = e.on(&store, args);
        assert_eq!(out.status.code(), Some(3), "{args:?}: {}", stderr(&out));
        let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        let err = &parsed["errors"][0];
        assert_eq!(err["code"], "store_unreadable", "{args:?}: {parsed}");
        assert_eq!(err["outcome"], "io", "{args:?}: {parsed}");
        assert_eq!(err["cause"], "access_denied", "{args:?}: {parsed}");
        assert_eq!(err["recovery"], "retry", "{args:?}: {parsed}");
    }
    let proto = e.on(&store, &["status", "--proto"]);
    assert_eq!(proto.status.code(), Some(3));
    let decoded = v1::Failure::decode(proto.stdout.as_slice()).unwrap();
    let err = &decoded.errors[0];
    assert_eq!(err.outcome.as_deref(), Some("io"));
    assert_eq!(err.cause.as_deref(), Some("access_denied"));
    assert_eq!(err.recovery.as_deref(), Some("retry"));
}
