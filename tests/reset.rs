//! End-to-end promises of `immunity reset`, `Status.history`, and a watcher leaving when
//! the store at its path is replaced by one with another `store_id`.

mod common;

use immunity_contract::{prost::Message, v1};
use rusqlite::{Connection, OpenFlags, config::DbConfig, types::ValueRef};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

const FORMAT_11: &str = include_str!("stores/format-11.sql");

struct Scene {
    dir: common::Scratch,
}

impl Scene {
    fn new(tag: &str) -> Self {
        let dir = common::Scratch::new(tag);
        for sub in ["home", "sys/etc", "store"] {
            std::fs::create_dir_all(dir.join(sub)).unwrap();
        }
        std::fs::write(
            dir.join("sample.json"),
            r#"{"at":1795000000,"processes":[],"connections":[]}"#,
        )
        .unwrap();
        Scene { dir }
    }

    fn home(&self) -> PathBuf {
        self.dir.join("home")
    }

    fn sys(&self) -> PathBuf {
        self.dir.join("sys")
    }

    fn store(&self) -> PathBuf {
        self.dir.join("store/store.db")
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_immunity"));
        c.env_clear()
            .env("HOME", self.home())
            .env("PATH", "/usr/bin:/bin")
            .current_dir(self.home())
            .args(common::rooted(args, &self.sys()))
            .arg("--store")
            .arg(self.store());
        c
    }

    fn run_cmd(&self, args: &[&str]) -> Output {
        self.cmd(args).output().unwrap()
    }

    /// Creates a fresh current-format store at `self.store()` via `immunity sample`.
    fn make_store(&self) {
        let out = self
            .cmd(&["sample", "--json"])
            .arg("--sample-input")
            .arg(self.dir.join("sample.json"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "sample failed: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    /// Makes a store as `make_store` does, then marks it as of a format newer than any build's.
    fn make_newer_store(&self) {
        self.make_store();
        Connection::open(self.store())
            .unwrap()
            .execute(
                "UPDATE meta SET value = '99' WHERE key = 'format_version'",
                [],
            )
            .unwrap();
    }
}

fn sidecar(path: &Path, end: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(end);
    PathBuf::from(s)
}

fn aside_files(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(folder)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".aside-"))
        .collect();
    names.sort();
    names
}

/// Every row of every table in the store at `path`, opened read-only so nothing is changed.
fn dump_tables(path: &Path) -> BTreeMap<String, Vec<String>> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let tables: Vec<String> = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    tables
        .into_iter()
        .map(|t| {
            let mut stmt = conn.prepare(&format!("SELECT * FROM \"{t}\"")).unwrap();
            let n = stmt.column_count();
            let mut rows: Vec<String> = stmt
                .query_map([], |r| {
                    Ok((0..n)
                        .map(|i| match r.get_ref(i).unwrap() {
                            ValueRef::Text(s) => String::from_utf8_lossy(s).into_owned(),
                            other => format!("{other:?}"),
                        })
                        .collect::<Vec<_>>()
                        .join("|"))
                })
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            rows.sort();
            (t, rows)
        })
        .collect()
}

#[test]
fn a_readable_store_and_a_published_older_format_store_are_never_set_aside() {
    // Current-format store: store_readable in JSON, proto and text; exit 2; nothing moved.
    let s = Scene::new("reset-readable");
    s.make_store();
    let before = common::store_bytes(&s.store());
    for form in ["--json", "--proto", ""] {
        let mut args = vec!["reset", "--refused", "older_format"];
        if !form.is_empty() {
            args.push(form);
        }
        let out = s.run_cmd(&args);
        assert_eq!(out.status.code(), Some(2), "{form}");
        match form {
            "--json" => {
                let f: v1::Failure = serde_json::from_slice(&out.stdout).unwrap();
                assert_eq!(f.operation, "reset");
                assert_eq!(f.errors[0].code, "store_readable");
            }
            "--proto" => {
                let f = v1::Failure::decode(out.stdout.as_slice()).unwrap();
                assert_eq!(f.errors[0].code, "store_readable");
            }
            _ => {
                let err = String::from_utf8_lossy(&out.stderr);
                assert!(err.contains("readable"), "{err}");
            }
        }
        assert_eq!(common::store_bytes(&s.store()), before, "{form}");
        assert!(
            aside_files(s.store().parent().unwrap()).is_empty(),
            "{form}"
        );
    }

    // Published older format (format 11): migrates in place and returns store_readable; nothing moved.
    let s11 = Scene::new("reset-format-11");
    let conn = Connection::open(s11.store()).unwrap();
    conn.execute_batch(FORMAT_11).unwrap();
    let mode: String = conn
        .pragma_update_and_check(None, "journal_mode", "wal", |r| r.get(0))
        .unwrap();
    assert_eq!(mode, "wal");
    drop(conn);
    let out = s11.run_cmd(&["reset", "--refused", "older_format", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    let f: v1::Failure = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(f.errors[0].code, "store_readable");
    assert!(aside_files(s11.store().parent().unwrap()).is_empty());
    // Read `meta` directly with SQLite before any command opens the store again, so this proves
    // `reset` itself migrated format 11 to the current format.
    let [current, migrated] = [s.store(), s11.store()].map(|path| {
        Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap()
            .query_row(
                "SELECT value FROM meta WHERE key = 'format_version'",
                [],
                |r| r.get::<_, String>(0),
            )
            .unwrap()
    });
    assert_ne!(current, "11");
    assert_eq!(migrated, current);
}

#[test]
fn mismatched_refused_and_non_replaceable_outcomes_change_nothing() {
    // Mismatched --refused: store is older_format, caller says damaged.
    let s = Scene::new("reset-mismatch");
    s.make_store();
    Connection::open(s.store())
        .unwrap()
        .execute(
            "UPDATE meta SET value = '5' WHERE key = 'format_version'",
            [],
        )
        .unwrap();
    let before = common::store_bytes(&s.store());
    let out = s.run_cmd(&["reset", "--refused", "damaged", "--json"]);
    assert_eq!(out.status.code(), Some(3));
    let f: v1::Failure = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(f.errors[0].outcome.as_deref(), Some("older_format"));
    assert_eq!(
        f.errors[0].example.as_deref(),
        Some("immunity reset --refused <outcome> --json")
    );
    assert_eq!(common::store_bytes(&s.store()), before);
    assert!(aside_files(s.store().parent().unwrap()).is_empty());

    // Mismatched --refused over a store of a newer format: it still names a build that reads it
    // as the way that loses nothing, and its own reset as the other.
    let newer = Scene::new("reset-newer-mismatch");
    newer.make_newer_store();
    let before = common::store_bytes(&newer.store());
    let out = newer.run_cmd(&["reset", "--refused", "older_format", "--json"]);
    assert_eq!(out.status.code(), Some(3));
    let f: v1::Failure = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(f.errors[0].outcome.as_deref(), Some("newer_format"));
    assert_eq!(
        f.errors[0].recovery.as_deref(),
        Some("use_compatible_build")
    );
    assert_eq!(
        f.errors[0].example.as_deref(),
        Some("immunity reset --refused <outcome> --json")
    );
    assert_eq!(common::store_bytes(&newer.store()), before);
    assert!(aside_files(newer.store().parent().unwrap()).is_empty());

    // Non-review_replacement outcome: not_writable (published format 11 in read-only folder).
    let ro = Scene::new("reset-not-writable");
    let conn = Connection::open(ro.store()).unwrap();
    conn.execute_batch(FORMAT_11).unwrap();
    conn.pragma_update(None, "journal_mode", "wal").unwrap();
    drop(conn);
    let folder = ro.store().parent().unwrap().to_path_buf();
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o555)).unwrap();
    let out = ro.run_cmd(&["reset", "--refused", "not_writable", "--json"]);
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(out.status.code(), Some(3));
    let f: v1::Failure = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(f.errors[0].outcome.as_deref(), Some("not_writable"));
    assert_eq!(
        f.errors[0].recovery.as_deref(),
        Some("restore_storage_access")
    );
    assert_eq!(
        f.errors[0].example.as_deref(),
        Some("immunity status --json")
    );
    assert!(aside_files(&folder).is_empty());

    // Non-review_replacement outcome: no_store (absent store path).
    let empty = Scene::new("reset-no-store");
    let out = empty.run_cmd(&["reset", "--refused", "older_format", "--json"]);
    assert_eq!(out.status.code(), Some(3));
    let f: v1::Failure = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(f.errors[0].outcome.as_deref(), Some("no_store"));
    assert_eq!(
        f.errors[0].example.as_deref(),
        Some("immunity status --json")
    );

    // Usage errors: missing --refused, and --via agent without non-blank --reason.
    let miss = s.run_cmd(&["reset", "--json"]);
    assert_eq!(miss.status.code(), Some(2));
    let miss_f: v1::Failure = serde_json::from_slice(&miss.stdout).unwrap();
    assert_eq!(
        miss_f.errors[0].example.as_deref(),
        Some("immunity reset --refused <outcome> --json")
    );
    let agent_no_reason = s.run_cmd(&[
        "reset",
        "--refused",
        "older_format",
        "--via",
        "agent",
        "--reason",
        "   ",
        "--json",
    ]);
    assert_eq!(agent_no_reason.status.code(), Some(2));
    assert!(aside_files(s.store().parent().unwrap()).is_empty());
}

#[test]
fn a_store_refused_as_newer_format_is_set_aside_whole_and_a_new_store_starts() {
    let s = Scene::new("reset-newer");
    s.make_newer_store();
    let before = common::store_bytes(&s.store());
    let refused = s.run_cmd(&["status", "--json"]);
    assert_eq!(refused.status.code(), Some(3));
    let f: v1::Failure = serde_json::from_slice(&refused.stdout).unwrap();
    assert_eq!(f.errors[0].outcome.as_deref(), Some("newer_format"));

    let out = s.run_cmd(&["reset", "--refused", "newer_format", "--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let done: v1::Reset = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(done.outcome, "newer_format");
    let aside = s.store().parent().unwrap().join(&done.set_aside_text);
    assert_eq!(std::fs::read(&aside).unwrap(), before);
    let kept: String = Connection::open_with_flags(&aside, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap()
        .query_row(
            "SELECT value FROM meta WHERE key = 'format_version'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(kept, "99");

    let st = s.run_cmd(&["status", "--json"]);
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stdout)
    );
    let st: v1::Status = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(st.store_id, done.store_id);
    let reset = st.history.unwrap().reset.unwrap();
    assert_eq!(reset.set_aside_text, done.set_aside_text);
}

#[test]
fn reset_named_for_newer_format_changes_nothing_over_a_readable_store_or_another_refusal() {
    // A readable store: refused as readable, nothing moved.
    let s = Scene::new("reset-newer-readable");
    s.make_store();
    let before = common::store_bytes(&s.store());
    let out = s.run_cmd(&["reset", "--refused", "newer_format", "--json"]);
    assert_eq!(out.status.code(), Some(2));
    let f: v1::Failure = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(f.errors[0].code, "store_readable");
    assert_eq!(common::store_bytes(&s.store()), before);
    assert!(aside_files(s.store().parent().unwrap()).is_empty());

    // A store refused for another reason: answered with its own outcome, nothing moved.
    for (tag, damage, outcome) in [
        (
            "reset-newer-older",
            "UPDATE meta SET value = '5' WHERE key = 'format_version'",
            "older_format",
        ),
        ("reset-newer-damaged", "DROP TABLE coverage_lack", "damaged"),
    ] {
        let s = Scene::new(tag);
        s.make_store();
        Connection::open(s.store())
            .unwrap()
            .execute_batch(damage)
            .unwrap();
        let before = common::store_bytes(&s.store());
        let out = s.run_cmd(&["reset", "--refused", "newer_format", "--json"]);
        assert_eq!(out.status.code(), Some(3), "{tag}");
        let f: v1::Failure = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(f.errors[0].outcome.as_deref(), Some(outcome), "{tag}");
        assert_eq!(common::store_bytes(&s.store()), before, "{tag}");
        assert!(aside_files(s.store().parent().unwrap()).is_empty(), "{tag}");
    }
}

#[test]
fn a_store_snapshot_refuses_a_wal_commit_held_back_by_a_reader() {
    let scratch = common::Scratch::new("snapshot-wal-busy");
    let store = scratch.join("store.db");
    let writer = Connection::open(&store).unwrap();
    writer
        .execute_batch("CREATE TABLE example (value TEXT); PRAGMA journal_mode = WAL;")
        .unwrap();

    let reader = Connection::open(&store).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    let before: i64 = reader
        .query_row("SELECT COUNT(*) FROM example", [], |r| r.get(0))
        .unwrap();
    assert_eq!(before, 0);
    writer
        .execute("INSERT INTO example VALUES ('invented marker in WAL')", [])
        .unwrap();
    let marker = b"invented marker in WAL";
    assert!(
        !std::fs::read(&store)
            .unwrap()
            .windows(marker.len())
            .any(|w| w == marker)
    );
    assert!(std::panic::catch_unwind(|| common::store_bytes(&store)).is_err());
    drop(reader);
    let snapshot = common::store_bytes(&store);
    assert!(snapshot.windows(marker.len()).any(|w| w == marker));
}

#[test]
fn set_aside_files_are_byte_for_byte_equal_and_wal_only_data_remains_readable() {
    let s = Scene::new("reset-wal-bytes");
    s.make_store();
    // Write a committed row AND format_version='5' ONLY into -wal without checkpointing on close.
    {
        let conn = Connection::open(s.store()).unwrap();
        conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
            .unwrap();
        conn.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('invented_wal_only', 'wal-marker-999')",
            [],
        )
        .unwrap();
        conn.execute(
            "UPDATE meta SET value = '5' WHERE key = 'format_version'",
            [],
        )
        .unwrap();
    }
    let main_bytes = std::fs::read(s.store()).unwrap();
    let wal_bytes = std::fs::read(sidecar(&s.store(), "-wal")).unwrap();
    assert!(
        !wal_bytes.is_empty(),
        "-wal must hold uncheckpointed frames"
    );
    assert!(sidecar(&s.store(), "-shm").exists());
    assert!(
        !main_bytes
            .windows(b"wal-marker-999".len())
            .any(|w| w == b"wal-marker-999"),
        "marker must live only in -wal before reset"
    );

    let out = s.run_cmd(&[
        "reset",
        "--refused",
        "older_format",
        "--via",
        "command",
        "--json",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let done: v1::Reset = serde_json::from_slice(&out.stdout).unwrap();
    let store = s.store();
    let folder = store.parent().unwrap();
    let aside_main = folder.join(&done.set_aside_text);
    assert_eq!(std::fs::read(&aside_main).unwrap(), main_bytes);
    assert_eq!(
        std::fs::read(sidecar(&aside_main, "-wal")).unwrap(),
        wal_bytes
    );
    assert!(sidecar(&aside_main, "-shm").exists());
    // Open the set-aside store directly with SQLite and read the row committed only in -wal.
    let reopened =
        Connection::open_with_flags(&aside_main, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let marker: String = reopened
        .query_row(
            "SELECT value FROM meta WHERE key = 'invented_wal_only'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(marker, "wal-marker-999");

    // Also verify rollback -journal is moved byte-for-byte intact.
    let rj = Scene::new("reset-journal-bytes");
    std::fs::write(rj.store(), b"invented main bytes").unwrap();
    std::fs::write(sidecar(&rj.store(), "-journal"), b"invented journal bytes").unwrap();
    let out = rj.run_cmd(&["reset", "--refused", "unknown_format", "--json"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let done: v1::Reset = serde_json::from_slice(&out.stdout).unwrap();
    let aside = rj.store().parent().unwrap().join(&done.set_aside_text);
    assert_eq!(std::fs::read(&aside).unwrap(), b"invented main bytes");
    assert_eq!(
        std::fs::read(sidecar(&aside, "-journal")).unwrap(),
        b"invented journal bytes"
    );
}

#[test]
fn reset_and_status_history_match_in_all_three_forms_and_cut_secrets() {
    let reason = "invented: owner agreed after tool --password=secretvalue12345678";

    // JSON form with --via agent + secret-bearing --reason.
    let j = Scene::new("reset-json");
    j.make_store();
    Connection::open(j.store())
        .unwrap()
        .execute_batch("DROP TABLE coverage_lack")
        .unwrap();
    let out = j.run_cmd(&[
        "reset",
        "--refused",
        "damaged",
        "--via",
        "agent",
        "--reason",
        reason,
        "--json",
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let done: v1::Reset = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(done.format, 1);
    assert_eq!(done.outcome, "damaged");
    assert_eq!(done.cause.as_deref(), Some("missing_schema_object"));
    assert!(done.set_aside_text.starts_with("store.db.aside-"));

    // Status in JSON and proto both carry history.since and history.reset with cut reason.
    let st_json: v1::Status =
        serde_json::from_slice(&j.run_cmd(&["status", "--json"]).stdout).unwrap();
    let st_proto = v1::Status::decode(j.run_cmd(&["status", "--proto"]).stdout.as_slice()).unwrap();
    for st in [&st_json, &st_proto] {
        assert_eq!(st.store_id, done.store_id);
        let h = st.history.as_ref().expect("history present");
        assert_eq!(h.since, Some(done.at));
        let so = h.reset.as_ref().expect("reset present");
        assert_eq!(so.at, done.at);
        assert_eq!(so.via, v1::Via::Agent as i32);
        assert_eq!(so.set_aside_text, done.set_aside_text);
        let kept = so.reason_text.as_deref().unwrap();
        assert!(!kept.contains("secretvalue12345678"), "{kept}");
        assert!(!so.reason_cuts.is_empty());
    }
    // Short status omits History; status --coverage prints one History line.
    let short = String::from_utf8(j.run_cmd(&["status"]).stdout).unwrap();
    assert!(!short.contains("History"), "{short}");
    let cov = String::from_utf8(j.run_cmd(&["status", "--coverage"]).stdout).unwrap();
    assert!(cov.contains("History"), "{cov}");
    assert!(cov.contains(&done.set_aside_text), "{cov}");
    assert!(cov.contains("through an agent"), "{cov}");

    // Proto form of reset with --via app.
    let p = Scene::new("reset-proto");
    std::fs::write(p.store(), b"not sqlite").unwrap();
    let out = p.run_cmd(&[
        "reset",
        "--refused",
        "not_a_store",
        "--via",
        "app",
        "--reason",
        "invented: clicked start over",
        "--proto",
    ]);
    assert!(out.status.success());
    let done = v1::Reset::decode(out.stdout.as_slice()).unwrap();
    assert_eq!(done.format, 1);
    assert_eq!(done.outcome, "not_a_store");
    let st: v1::Status = serde_json::from_slice(&p.run_cmd(&["status", "--json"]).stdout).unwrap();
    let so = st.history.unwrap().reset.unwrap();
    assert_eq!(so.via, v1::Via::App as i32);

    // Text form of reset with default --via command and no --reason.
    let t = Scene::new("reset-text");
    std::fs::write(t.store(), b"not sqlite").unwrap();
    let out = t.run_cmd(&["reset", "--refused", "not_a_store"]);
    assert!(out.status.success());
    let said = String::from_utf8(out.stdout).unwrap();
    assert!(said.contains("Started a new store"), "{said}");
    assert!(said.contains("store.db.aside-"), "{said}");
    let st: v1::Status = serde_json::from_slice(&t.run_cmd(&["status", "--json"]).stdout).unwrap();
    let so = st.history.unwrap().reset.unwrap();
    assert_eq!(so.via, v1::Via::Command as i32);
    assert!(so.reason_text.is_none());

    // Store without made_at omits history.since in JSON and proto.
    Connection::open(t.store())
        .unwrap()
        .execute("DELETE FROM meta WHERE key = 'made_at'", [])
        .unwrap();
    let raw: serde_json::Value =
        serde_json::from_slice(&t.run_cmd(&["status", "--json"]).stdout).unwrap();
    assert!(raw["history"]["since"].is_null());
    let st_p = v1::Status::decode(t.run_cmd(&["status", "--proto"]).stdout.as_slice()).unwrap();
    assert_eq!(st_p.history.unwrap().since, None);
}

#[test]
fn two_processes_resetting_at_once_yield_one_success_and_one_failure() {
    let s = Scene::new("reset-race");
    s.make_store();
    Connection::open(s.store())
        .unwrap()
        .execute(
            "UPDATE meta SET value = '5' WHERE key = 'format_version'",
            [],
        )
        .unwrap();
    let home = s.home();
    let store = s.store();
    let barrier = Arc::new(Barrier::new(2));
    let mut results = Vec::new();
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let b = Arc::clone(&barrier);
                let h = home.clone();
                let st = store.clone();
                scope.spawn(move || {
                    b.wait();
                    Command::new(env!("CARGO_BIN_EXE_immunity"))
                        .env_clear()
                        .env("HOME", &h)
                        .env("PATH", "/usr/bin:/bin")
                        .current_dir(&h)
                        .args(["reset", "--refused", "older_format", "--json", "--store"])
                        .arg(&st)
                        .output()
                        .unwrap()
                })
            })
            .collect();
        for h in handles {
            results.push(h.join().unwrap());
        }
    });
    let succeeded: Vec<_> = results.iter().filter(|o| o.status.success()).collect();
    let failed: Vec<_> = results.iter().filter(|o| !o.status.success()).collect();
    assert_eq!(succeeded.len(), 1, "expected 1 success: {results:?}");
    assert_eq!(failed.len(), 1, "expected 1 failure: {results:?}");
    let done: v1::Reset = serde_json::from_slice(&succeeded[0].stdout).unwrap();
    let fail: v1::Failure = serde_json::from_slice(&failed[0].stdout).unwrap();
    assert!(!fail.ok);
    // The new store is whole and matches the winner's store_id.
    let st: v1::Status = serde_json::from_slice(&s.run_cmd(&["status", "--json"]).stdout).unwrap();
    assert_eq!(st.store_id, done.store_id);
    let main_asides: Vec<_> = aside_files(s.store().parent().unwrap())
        .into_iter()
        .filter(|n| !n.ends_with("-wal") && !n.ends_with("-shm") && !n.ends_with("-journal"))
        .collect();
    assert_eq!(main_asides, vec![done.set_aside_text]);
}

#[test]
fn a_watcher_leaves_cleanly_when_the_store_id_changes_and_writes_nothing_to_the_new_store() {
    let s = Scene::new("reset-watcher-leaves");
    s.make_store();
    let mut child = s
        .cmd(&[
            "watch",
            "--alive-every",
            "1",
            "--sample-every",
            "3600",
            "--events-every",
            "3600",
        ])
        .arg("--sample-input")
        .arg(s.dir.join("sample.json"))
        .arg("--system-root")
        .arg(s.sys())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Wait for the watcher to emit its initial `watching` line.
    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut watching = false;
    let mut alive = false;
    while Instant::now() < deadline {
        if let Ok(line) = rx.recv_timeout(Duration::from_millis(100)) {
            if line.contains("\"watching\"") {
                watching = true;
            } else if watching && line.contains("\"alive\"") {
                alive = true;
                break;
            }
        }
    }
    assert!(watching, "watcher never reported watching");
    assert!(alive, "watcher did not stay alive on unchanged store");

    // Make a replacement store with a different store_id in another folder, then move it into place.
    let other_dir = s.dir.join("other");
    std::fs::create_dir_all(&other_dir).unwrap();
    let other_store = other_dir.join("store.db");
    let make_other = Command::new(env!("CARGO_BIN_EXE_immunity"))
        .env_clear()
        .env("HOME", s.home())
        .env("PATH", "/usr/bin:/bin")
        .current_dir(s.home())
        .args(["sample", "--json", "--sample-input"])
        .arg(s.dir.join("sample.json"))
        .arg("--store")
        .arg(&other_store)
        .output()
        .unwrap();
    assert!(make_other.status.success());
    let new_id: String = Connection::open(&other_store)
        .unwrap()
        .query_row("SELECT value FROM meta WHERE key = 'store_id'", [], |r| {
            r.get(0)
        })
        .unwrap();
    let new_before = dump_tables(&other_store);
    // Swap the new store files into the watcher's path.
    for end in ["", "-wal", "-shm"] {
        let src = sidecar(&other_store, end);
        let dst = sidecar(&s.store(), end);
        if src.exists() {
            std::fs::rename(&src, &dst).unwrap();
        } else {
            let _ = std::fs::remove_file(&dst);
        }
    }

    // The watcher notices the changed store_id on its next alive tick and exits 0 cleanly.
    let wait_until = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        assert!(
            Instant::now() < wait_until,
            "watcher did not leave after store_id changed"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut stderr).unwrap();
    assert!(status.success(), "exit={status:?}, stderr={stderr}");
    assert!(
        stderr.contains("was replaced by another store"),
        "stderr={stderr}"
    );
    // The new store holds the exact same rows across every table as before the swap.
    assert_eq!(dump_tables(&s.store()), new_before);
    let got_id: String = Connection::open_with_flags(s.store(), OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap()
        .query_row("SELECT value FROM meta WHERE key = 'store_id'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(got_id, new_id);
}

#[test]
fn a_watcher_leaves_when_its_evaluator_sees_a_new_store_id_without_waiting_for_alive() {
    let s = Scene::new("reset-watcher-evaluator");
    s.make_store();
    let mut child = s
        .cmd(&[
            "watch",
            "--alive-every",
            "3600",
            "--sample-every",
            "3600",
            "--events-every",
            "1",
        ])
        .arg("--sample-input")
        .arg(s.dir.join("sample.json"))
        .arg("--system-root")
        .arg(s.sys())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut watching = false;
    while Instant::now() < deadline {
        if let Ok(line) = rx.recv_timeout(Duration::from_millis(100))
            && line.contains("\"watching\"")
        {
            watching = true;
            break;
        }
    }
    assert!(watching, "watcher never reported watching");

    let other_dir = s.dir.join("other");
    std::fs::create_dir_all(&other_dir).unwrap();
    let other_store = other_dir.join("store.db");
    let make_other = Command::new(env!("CARGO_BIN_EXE_immunity"))
        .env_clear()
        .env("HOME", s.home())
        .env("PATH", "/usr/bin:/bin")
        .current_dir(s.home())
        .args(["sample", "--json", "--sample-input"])
        .arg(s.dir.join("sample.json"))
        .arg("--store")
        .arg(&other_store)
        .output()
        .unwrap();
    assert!(make_other.status.success());
    for end in ["", "-wal", "-shm"] {
        let src = sidecar(&other_store, end);
        let dst = sidecar(&s.store(), end);
        if src.exists() {
            std::fs::rename(&src, &dst).unwrap();
        } else {
            let _ = std::fs::remove_file(&dst);
        }
    }

    // With --alive-every 3600, only the evaluator noticing the new store_id causes the watcher
    // to leave within seconds.
    let wait_until = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(st) = child.try_wait().unwrap() {
            break st;
        }
        assert!(
            Instant::now() < wait_until,
            "watcher did not leave after evaluator saw new store_id"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut stderr = String::new();
    std::io::Read::read_to_string(&mut child.stderr.take().unwrap(), &mut stderr).unwrap();
    assert!(status.success(), "exit={status:?}, stderr={stderr}");
    assert!(
        stderr.contains("was replaced by another store"),
        "stderr={stderr}"
    );
}

#[test]
fn a_failure_moving_a_sidecar_after_the_store_file_moved_names_both_and_says_to_run_again() {
    // A regular non-SQLite store file with a directory at `-journal`: `inspect` sees
    // `unknown_format` (`rollback_journal_present`), `store.db` moves aside, then `hard_link`
    // refuses the `-journal` directory. The failure must not claim "nothing was changed", must
    // keep the set-aside name in `detail_text` (not in prose `message`), must name the unmoved
    // `-journal` file, and must say running the same command again finishes.
    let s = Scene::new("reset-sidecar-moved-json");
    std::fs::write(s.store(), b"not sqlite").unwrap();
    let journal_dir = sidecar(&s.store(), "-journal");
    std::fs::create_dir(&journal_dir).unwrap();

    let out = s.run_cmd(&["reset", "--refused", "unknown_format", "--json"]);
    assert_eq!(out.status.code(), Some(3));
    let f: v1::Failure = serde_json::from_slice(&out.stdout).unwrap();
    let err = &f.errors[0];
    assert_eq!(err.outcome.as_deref(), Some("io"));
    assert_eq!(err.recovery.as_deref(), Some("retry"));
    assert!(
        !err.message.contains("nothing was changed"),
        "{}",
        err.message
    );
    assert!(!err.message.contains("aside-"), "{}", err.message);
    assert!(
        err.message.contains("run the same command again to finish"),
        "{}",
        err.message
    );
    assert_eq!(
        err.example.as_deref(),
        Some("immunity reset --refused <outcome> --json")
    );
    let asides = aside_files(s.store().parent().unwrap());
    assert_eq!(asides.len(), 1, "{asides:?}");
    let detail = err.detail_text.as_deref().unwrap();
    assert!(detail.contains(&asides[0]), "{detail}");
    assert!(detail.contains("store.db-journal"), "{detail}");
    assert!(!s.store().exists());
    assert!(journal_dir.is_dir());

    // Text form on stderr does not say "nothing was changed" either and prints the detail.
    let t = Scene::new("reset-sidecar-moved-text");
    std::fs::write(t.store(), b"not sqlite").unwrap();
    std::fs::create_dir(sidecar(&t.store(), "-journal")).unwrap();
    let out = t.run_cmd(&["reset", "--refused", "unknown_format"]);
    assert_eq!(out.status.code(), Some(3));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(!stderr.contains("nothing was changed"), "{stderr}");
    assert!(
        stderr.contains("run the same command again to finish"),
        "{stderr}"
    );
    assert!(stderr.contains("store.db.aside-"), "{stderr}");
    assert!(stderr.contains("store.db-journal"), "{stderr}");
}

#[test]
fn a_folder_at_the_store_path_with_a_journal_beside_it_is_refused_and_never_moved() {
    let s = Scene::new("reset-folder-cli");
    std::fs::create_dir(s.store()).unwrap();
    std::fs::write(s.store().join("keep.txt"), b"stay").unwrap();
    let journal = sidecar(&s.store(), "-journal");
    std::fs::write(&journal, b"rollback").unwrap();

    let out = s.run_cmd(&["reset", "--refused", "unknown_format", "--json"]);
    assert_eq!(out.status.code(), Some(3));
    let f: v1::Failure = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(f.errors[0].outcome.as_deref(), Some("io"));
    assert_eq!(
        f.errors[0].example.as_deref(),
        Some("immunity status --json")
    );
    assert!(s.store().is_dir());
    assert_eq!(std::fs::read(s.store().join("keep.txt")).unwrap(), b"stay");
    assert_eq!(std::fs::read(&journal).unwrap(), b"rollback");
    assert!(aside_files(s.store().parent().unwrap()).is_empty());
}

#[test]
fn a_check_whose_store_is_replaced_after_start_ends_as_moved_and_writes_nothing_to_the_new_store() {
    let s = Scene::new("reset-run-replaced");
    let absent = s.dir.join("absent");
    let gate = s.dir.join("gate");
    std::fs::create_dir_all(&gate).unwrap();
    let served = s.dir.join("served.json");
    std::fs::write(
        &served,
        r#"{"vulnerabilities":[{"cveID":"CVE-2026-0001","vendorProject":"Example","product":"Widget","vulnerabilityName":"Invented","dateAdded":"2026-01-01"}]}"#,
    )
    .unwrap();
    let curl = s.dir.join("fake-curl");
    std::fs::write(
        &curl,
        format!(
            "#!/bin/sh\n\
             if [ -f '{g}/pause' ]; then\n\
               touch '{g}/waiting'\n\
               i=0\n\
               while [ ! -f '{g}/go' ] && [ $i -lt 1500 ]; do /bin/sleep 0.02; i=$((i+1)); done\n\
             fi\n\
             for a in \"$@\"; do\n\
               if [ \"$a\" = 'If-None-Match: \"v1\"' ]; then touch '{g}/got-304'; printf '\\n304 \"v1\"\\n' >&2; exit 0; fi\n\
             done\n\
             /bin/cat '{served}'\n\
             printf '\\n200 \"v1\"\\n' >&2\n",
            g = gate.display(),
            served = served.display(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&curl, std::fs::Permissions::from_mode(0o700)).unwrap();

    let run_command = |extra: &[&str]| {
        let mut c = s.cmd(&[
            "run",
            "--dscl",
            common::DSCL,
            "--crontab",
            common::CRONTAB,
            "--security",
            common::SECURITY,
            "--machine-name",
            "mac",
        ]);
        c.args(extra)
            .arg("--curl")
            .arg(&curl)
            .arg("--system-root")
            .arg(s.sys())
            .arg("--checkouts-root")
            .arg(s.home());
        for flag in [
            "--brew-input",
            "--osv-crates-input",
            "--osv-npm-input",
            "--osv-pypi-input",
            "--osv-go-input",
            "--tailscale",
            "--sessions-root",
            "--servers-input",
        ] {
            c.arg(flag).arg(&absent);
        }
        c
    };

    // First check seeds the store with a threat catalogue reading and its ETag.
    let first = run_command(&["--json"]).output().unwrap();
    assert!(
        first.status.success(),
        "first run failed: {}",
        String::from_utf8_lossy(&first.stdout)
    );
    let seeded: i64 = Connection::open_with_flags(s.store(), OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM feed_reading WHERE source = 'cisa-kev' AND etag = '\"v1\"'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(seeded, 1);

    // Pause the second check during the catalogue fetch, replace the store with a fresh store,
    // then let the fetch answer 304 Not Modified.
    std::fs::write(gate.join("pause"), b"").unwrap();
    let child = run_command(&["--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut waited = 0;
    while !gate.join("waiting").exists() {
        assert!(
            waited < 1500,
            "second check never reached the catalogue fetch"
        );
        std::thread::sleep(Duration::from_millis(20));
        waited += 1;
    }

    // Build a fresh replacement store with a different store_id and move it into s.store().
    let other_dir = s.dir.join("other");
    std::fs::create_dir_all(&other_dir).unwrap();
    let other_store = other_dir.join("store.db");
    let make_other = Command::new(env!("CARGO_BIN_EXE_immunity"))
        .env_clear()
        .env("HOME", s.home())
        .env("PATH", "/usr/bin:/bin")
        .current_dir(s.home())
        .args(["sample", "--json", "--sample-input"])
        .arg(s.dir.join("sample.json"))
        .arg("--store")
        .arg(&other_store)
        .output()
        .unwrap();
    assert!(make_other.status.success());
    for end in ["", "-wal", "-shm"] {
        let src = sidecar(&other_store, end);
        let dst = sidecar(&s.store(), end);
        if src.exists() {
            std::fs::rename(&src, &dst).unwrap();
        } else {
            let _ = std::fs::remove_file(&dst);
        }
    }

    std::fs::write(gate.join("go"), b"").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        gate.join("got-304").exists(),
        "second check should have queried the catalogue with the old store's ETag"
    );
    assert_eq!(
        out.status.code(),
        Some(3),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let f: v1::Failure = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(f.errors[0].outcome.as_deref(), Some("moved"));
    assert_eq!(f.errors[0].recovery.as_deref(), Some("retry"));

    // The replacement store holds no reading of the threat catalogue and no run_finished.
    let conn = Connection::open_with_flags(s.store(), OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let readings: i64 = conn
        .query_row("SELECT COUNT(*) FROM feed_reading", [], |r| r.get(0))
        .unwrap();
    assert_eq!(readings, 0);
    let finished: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM journal WHERE entry = 'run_finished'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(finished, 0);

    // `immunity status` on the replacement store does not say a check finished.
    let st_out = s.run_cmd(&["status", "--json"]);
    assert!(st_out.status.success());
    let st: v1::Status = serde_json::from_slice(&st_out.stdout).unwrap();
    assert!(st.last_run.is_none(), "{:?}", st.last_run);
}
