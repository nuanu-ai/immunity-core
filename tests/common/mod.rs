//! A test's own folder under the temporary folder, removed with all it holds when the test
//! ends, whether it passed or failed. Shared by the unit tests (`src/main.rs` takes it by path)
//! and by every integration test; each uses only part of it.
//!
//! A folder a test shut (mode 000, or a store folder made read-only) is opened again before it
//! is removed: `remove_dir_all` cannot list or empty a folder its owner may not read or write,
//! and would leave it, and the folders above it, behind.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The absolute path of a captured answer, so a stand-in can run in any folder.
pub fn answer(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/answers")
        .join(name)
}

/// The network settings as macOS wrote them (`tests/answers/proxies/NOTICE`), from 0 as the image
/// comes to 5, with one kind of proxy on after another, each with those before it off.
pub fn network_settings(state: usize) -> String {
    let read = |name: String| std::fs::read_to_string(answer(&name)).unwrap();
    let whole = read("proxies/state0.plist".to_string());
    if state == 0 {
        return whole;
    }
    let (head, rest) = whole.split_once("<key>Proxies</key>").unwrap();
    let (_, tail) = rest.split_once("</dict>").unwrap();
    let proxies = read(format!("proxies/state{state}.xml"));
    format!("{head}<key>Proxies</key>{proxies}{tail}")
}

/// The section of a server file in which every command of the probe succeeded and no package owns
/// the kernel, for an invented file whose test is not about it.
pub const RESULTS: &str = "##results\nos_release\t0\nuname_r\t0\nkernel_package\t1\nuname_n\t0\nhostname_f\t0\naddresses\t0\ndpkg\t0\nsnap\t0\ndocker_ps\t0\ndocker_inspect\t0\n";

/// The stand-in for `dscl` every test's check is given (`--dscl`).
pub const DSCL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/dscl");
pub const CRONTAB: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/crontab");
pub const SECURITY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/security");

/// `immunity run` for the machine `mac` on the invented Mac in `dir`, reading nothing outside it:
/// what `check_asking` closes, Homebrew's answer from `brew.json`, and a threat catalogue and
/// vulnerability data that are not there. A flag given again takes the place of the one here, so
/// a test adds only what it sets. `program` is `immunity` as this build made it, which cargo names
/// to the tests of tests/ alone.
pub fn check(program: &str, dir: &Path) -> std::process::Command {
    let mut check = check_asking(program, dir);
    check.arg("--brew-input").arg(dir.join("brew.json"));
    for feed in [
        "--threats-input",
        "--osv-crates-input",
        "--osv-npm-input",
        "--osv-pypi-input",
        "--osv-go-input",
    ] {
        check.arg(feed).arg(dir.join("absent"));
    }
    check
}

/// The same check with no saved answer of Homebrew and no saved feed, for a test that gives a
/// `--brew` or a `--curl` of its own: until it does, there is no Homebrew and every download
/// fails. The environment holds only `PATH` and a `HOME` of `home`; the store is `store.db` and
/// the system root `system`. The checkouts and the agents' sessions are looked for under that
/// home, and the servers' files and the indicators beside that store, so they need no flag.
pub fn check_asking(program: &str, dir: &Path) -> std::process::Command {
    let mut check = std::process::Command::new(program);
    check
        .env_clear()
        .env("HOME", dir.join("home"))
        .env("PATH", "/usr/bin:/bin")
        .current_dir(dir)
        .args(["run", "--machine-name", "mac", "--dscl", DSCL])
        .args(["--crontab", CRONTAB, "--security", SECURITY])
        .args(["--curl", "/usr/bin/false"]);
    for (flag, name) in [
        ("--store", "store.db"),
        ("--system-root", "system"),
        ("--brew", "absent"),
        ("--tailscale", "absent"),
    ] {
        check.arg(flag).arg(dir.join(name));
    }
    check
}

/// A private stand-in for a unit test that cannot set the process-wide environment.
pub fn crontab_with_table(dir: &Path, bytes: &[u8]) -> PathBuf {
    std::fs::write(dir.join("table"), bytes).unwrap();
    script(&dir.join("stand-in"), "exec /bin/cat \"${0%/*}/table\"")
}

/// When a test gives up on something that has to happen. It is no measure of speed: it only ends
/// a test that would never pass. On a busy Mac FSEvents has delivered a change over a minute
/// late, and the watcher then finds it at its look, once a minute.
pub const GIVE_UP: Duration = Duration::from_secs(300);

/// An executable shell script at `path` with this body, for a stand-in for a tool.
///
/// macOS checks a new executable file at its first run: 0.6 s on a Mac at rest, 6 s with a hundred
/// of them at once, and a test with a limit on the tool takes that for the tool's own time. So
/// the first run is here, under no limit, and does nothing.
pub fn script(path: &Path, body: &str) -> PathBuf {
    let text = format!("#!/bin/sh\n[ \"$1\" = --first-run ] && exit\n{body}\n");
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let first = std::process::Command::new(path).arg("--first-run").status();
    assert!(first.unwrap().success());
    path.to_path_buf()
}

/// A new folder named by `unique` under the temporary folder, removed when dropped.
pub struct Scratch(pub PathBuf);

/// The temporary folder made real: macOS reaches it through the link `/var`, and the core opens
/// a place on the Mac only by a path with no link in it (`open::Reach::Place`).
pub fn temp() -> PathBuf {
    std::fs::canonicalize(std::env::temp_dir()).unwrap()
}

impl Scratch {
    pub fn new(tag: &str) -> Scratch {
        let path = temp().join(unique(tag));
        std::fs::create_dir_all(&path).unwrap();
        Scratch(path)
    }

    /// A path the caller named, removed when dropped. What a run before left there is
    /// removed first; the folder itself is not made.
    pub fn at(path: PathBuf) -> Scratch {
        remove(&path);
        Scratch(path)
    }
}

impl std::ops::Deref for Scratch {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<std::ffi::OsStr> for Scratch {
    fn as_ref(&self) -> &std::ffi::OsStr {
        self.0.as_os_str()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        remove(&self.0);
    }
}

/// `immunity-<tag>-<pid>-<nanos>-<count>`: no two tests, runs or test binaries share it. The
/// count is of the names this process made: the clock of macOS steps by a microsecond, and two
/// tests of one binary that ask under one tag in the same step would get one folder.
pub fn unique(tag: &str) -> String {
    static MADE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let count = MADE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("immunity-{tag}-{}-{nanos}-{count}", std::process::id())
}

/// Removes `path` and everything under it, opening again first any folder under it that its
/// owner may not list, enter or write. A path that is not there is left as it is.
pub fn remove(path: &Path) {
    open(path);
    let _ = std::fs::remove_dir_all(path);
}

fn open(path: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if !meta.is_dir() {
        return;
    }
    let mode = meta.permissions().mode();
    if mode & 0o700 != 0o700 {
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode | 0o700));
    }
    if let Ok(entries) = std::fs::read_dir(path) {
        for entry in entries.flatten() {
            open(&entry.path());
        }
    }
}

/// The finding `id` as `immunity finding` gives it. `program` is `immunity`, as for `check`.
pub fn finding(program: &str, home: &Path, store: &Path, id: &str) -> serde_json::Value {
    let args = ["finding", id, "--json", "--system-root", NO_SYSTEM_ROOT];
    answered(program, home, store, &args, "")
}

/// Sends a harmless verdict about the finding `id` as it is now: whether it counts, and why not.
pub fn judge_harmless(program: &str, home: &Path, store: &Path, id: &str) -> String {
    let read = finding(program, home, store, id);
    let verdict = serde_json::json!({
        "format": 1, "store_id": read["store_id"], "finding": { "id": id }, "kind": "harmless",
        "reason_text": "invented: a tool of the person's did it", "case_text": "case-1",
        "shown_tag": read["shown_tag"],
    });
    let args = ["verdict", "--json", "--system-root", NO_SYSTEM_ROOT];
    let sent = answered(program, home, store, &args, &verdict.to_string());
    sent["counted"].as_str().unwrap().to_string()
}

fn answered(
    program: &str,
    home: &Path,
    store: &Path,
    args: &[&str],
    input: &str,
) -> serde_json::Value {
    use std::io::Write;
    let mut child = std::process::Command::new(program)
        .env("HOME", home)
        .args(args)
        .arg("--store")
        .arg(store)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    // A command that reads nothing may be gone already.
    let _ = stdin.write_all(input.as_bytes());
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

/// Whether `args` read one finding whole (`immunity finding <id>`, in any form): such a command
/// reads the event log for a detached process's ancestors, and a test gives it a system root of
/// its own so that it never reads this Mac's.
pub fn reads_one_finding(args: &[&str]) -> bool {
    matches!(args, ["finding", _, rest @ ..]
        if rest.iter().all(|a| ["--json", "--proto"].contains(a)))
}

/// Releases the flock this test holds on `lock`, at once. Dropping the file alone may leave it
/// held for a moment: a child that another thread is starting, by `fork` or by `posix_spawn`,
/// holds a copy of every descriptor of this process until it execs, and a flock belongs to the
/// open file, so it lasts until the last copy closes. An unlock releases it on every copy.
pub fn release(lock: std::fs::File) {
    lock.unlock().unwrap();
}

/// A watcher that holds the store in `folder` and is ready, as its lock file says it, over the
/// system root `root`: while the file returned stands, `immunity status` and `immunity rules` take
/// the event log as read by its evaluator, 7. Let go with `release`.
pub fn hold_as_watcher(folder: &Path, root: &Path) -> std::fs::File {
    let path = folder.join("watch.lock");
    let lock = std::fs::File::create(&path).unwrap();
    lock.lock().unwrap();
    let text = format!("1791000000\nheartbeat 7 {}\nready", root.display());
    std::fs::write(&path, text).unwrap();
    lock
}

/// Waits until the clock is in a later second than when this was called. The store keeps
/// times in whole seconds, so what a test does after it falls in a later second than all it
/// did before: the guarantee a fixed sleep of 1.1 s gives, at half its cost on average.
pub fn next_second() {
    let second = || {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let at = second();
    while second() == at {
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// The store opened as the core opens it to write, so that closing it keeps the `-wal` and
/// `-shm` beside it: a connection with SQLite's defaults that closes last copies the log into
/// the file and removes both, and a reader that cannot write the folder can then not read.
pub fn open_store(store: &Path) -> rusqlite::Connection {
    let conn = rusqlite::Connection::open(store).unwrap();
    conn.set_db_config(
        rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
        true,
    )
    .unwrap();
    conn
}

/// What the latest check counted since the one before it, read from `immunity status --json`: how
/// many things were added, changed and removed, and how many reasons the answer gives that not all
/// of it is known. The check that finished must be the latest that started: an older one must not
/// stand in for one that failed.
pub fn changes(status: &serde_json::Value) -> ([u64; 3], usize) {
    let run = &status["last_finished_run"];
    assert_eq!(run["check"]["id"], status["last_run"]["id"], "{run}");
    let since = &run["since_previous_run"];
    (
        numbers(since, ["added", "changed", "removed"]),
        run["unknown"].as_array().unwrap().len(),
    )
}

/// Nothing changed, and nothing about that is unknown: the one answer that says so.
pub const NO_CHANGES: ([u64; 3], usize) = ([0; 3], 0);

/// The servers the status counts: known, offered for the server check, and read.
pub fn servers(status: &serde_json::Value) -> [u64; 3] {
    let of = ["servers", "servers_offered", "servers_read"];
    numbers(&status["estate"], of)
}

/// The files watched now, and how many the latest check found new, changed and gone; `None` at the
/// first reading, which has nothing to compare with.
pub fn places(status: &serde_json::Value) -> (u64, Option<[u64; 3]>) {
    let w = &status["watched"];
    let since = &w["since_last_reading"];
    assert_eq!(w["first_reading"], since.is_null(), "{w}");
    let since = (!since.is_null()).then(|| numbers(since, ["new", "changed", "gone"]));
    (w["files"].as_u64().unwrap(), since)
}

fn numbers(of: &serde_json::Value, names: [&str; 3]) -> [u64; 3] {
    names.map(|n| of[n].as_u64().unwrap_or_else(|| panic!("no {n}: {of}")))
}

/// The bytes of a store once its writer has finished, including commits still in its `-wal`.
/// Refuse a snapshot if the log cannot be checkpointed. Closing the checkpoint connection
/// lets SQLite remove the sidecars when no other connection holds them. With no WAL file,
/// read the file as it is, including files that SQLite cannot open.
pub fn store_bytes(store: &Path) -> Vec<u8> {
    let mut wal = store.as_os_str().to_os_string();
    wal.push("-wal");
    if Path::new(&wal)
        .try_exists()
        .unwrap_or_else(|e| panic!("could not inspect {wal:?}: {e}"))
    {
        let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE;
        let conn = rusqlite::Connection::open_with_flags(store, flags).unwrap();
        conn.busy_timeout(std::time::Duration::ZERO).unwrap();
        let checkpoint: (i64, i64, i64) = conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap_or_else(|e| panic!("WAL checkpoint failed for {}: {e}", store.display()));
        assert_eq!(
            checkpoint,
            (0, 0, 0),
            "WAL checkpoint did not complete for {}",
            store.display()
        );
    }
    std::fs::read(store).unwrap()
}

/// Changes the journal, which only grows, as time or a crash would: its two triggers are taken
/// out for the change and put back exactly as they were, so the store keeps the schema of its
/// format.
pub fn rewrite_journal(store: &Path, sql: &str) {
    let conn = rusqlite::Connection::open(store).unwrap();
    let triggers: Vec<(String, String)> = conn
        .prepare(
            "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'journal'",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(triggers.len(), 2, "{triggers:?}");
    for (name, _) in &triggers {
        conn.execute_batch(&format!("DROP TRIGGER {name}")).unwrap();
    }
    conn.execute_batch(sql).unwrap();
    for (_, made) in &triggers {
        conn.execute_batch(made).unwrap();
    }
}

/// Moves every stored timestamp in `store` back by `secs` seconds so a following run falls in a
/// strictly later second without waiting on the wall clock.
pub fn step_back(store: &Path, secs: i64) {
    rewrite_journal(
        store,
        &format!(
            "UPDATE journal SET at = at - {secs};
             UPDATE coverage SET observed_at = observed_at - {secs};
             UPDATE assertion SET observed_at = observed_at - {secs},
                                  retracted_at = CASE WHEN retracted_at IS NOT NULL THEN retracted_at - {secs} END;
             UPDATE finding SET first_seen_at = first_seen_at - {secs},
                                last_seen_at = last_seen_at - {secs},
                                answered_at = CASE WHEN answered_at IS NOT NULL THEN answered_at - {secs} END,
                                until_at = CASE WHEN until_at IS NOT NULL THEN until_at - {secs} END;"
        ),
    );
}

/// What `needs_a_look` lists, each `LookFinding` read as one object: the finding's reference,
/// the finding as listed and its words side by side, so a test names a field once.
pub fn looks(status: &serde_json::Value) -> serde_json::Value {
    let items = status["needs_a_look"]["items"]
        .as_array()
        .expect("expected a status from a store checked for findings");
    items
        .iter()
        .map(|look| {
            let mut flat = serde_json::Map::new();
            for part in [&look["finding"]["finding"], &look["finding"], look] {
                for (k, v) in part.as_object().expect("expected a listed finding") {
                    if k != "finding" {
                        flat.entry(k.clone()).or_insert_with(|| v.clone());
                    }
                }
            }
            serde_json::Value::Object(flat)
        })
        .collect()
}

/// The only match in the last day is for this published rule. The row keeps the
/// original id even when the nested rule is no longer available in the build.
pub fn assert_one_match(
    rules: &serde_json::Value,
    id: &str,
    title: &str,
    level: &str,
    source: &str,
    set: &str,
) {
    assert_eq!(rules["matches_last_day"], 1);
    assert_eq!(rules["matched_last_day_total"], 1);
    let rows = rules["matched_last_day"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    let row = &rows[0];
    assert_eq!(row["matches"], 1);
    assert_eq!(row["id_text"], id);
    let rule = &row["rule"];
    assert_eq!(rule["id_text"], id);
    assert_eq!(rule["name"], format!("{source}:{id}"));
    assert_eq!(rule["title_text"], title);
    assert_eq!(rule["level"], level);
    assert_eq!(rule["source"], source);
    assert_eq!(rule["set"], set);
}

/// The bound on what the sensor holds a test gives the collector's filter when it is to read
/// every line whole: 1 TiB, in MiB, which no process on a Mac holds.
pub const UNBOUNDED: &str = "1048576";

/// The collector's filter at `program`, `immunity-filter` as this build made it (cargo names it
/// to the tests of tests/ alone, as `CARGO_BIN_EXE_immunity-filter`), run as collect.sh runs it
/// but with the test's own process as its sensor and the bound `UNBOUNDED`, so it reads every
/// line and writes each whole.
pub fn filter(program: &str) -> std::process::Command {
    let mut filter = std::process::Command::new(program);
    filter.env_clear().args([
        "--sensor",
        &std::process::id().to_string(),
        "--bound",
        UNBOUNDED,
    ]);
    filter
}

/// Formats UTC seconds since the Unix epoch as `YYYY-MM-DDTHH:MM:SS` via `libc::gmtime_r`.
pub fn utc_iso(secs: i64) -> String {
    let t = secs as libc::time_t;
    let mut tm = std::mem::MaybeUninit::<libc::tm>::zeroed();
    // SAFETY: `t` and `tm` are valid pointers; `gmtime_r` initializes `tm` on non-null return.
    let ptr = unsafe { libc::gmtime_r(&t, tm.as_mut_ptr()) };
    assert!(!ptr.is_null(), "gmtime_r failed for {secs}");
    // SAFETY: `gmtime_r` returned non-null, so `tm` is initialized.
    let tm = unsafe { tm.assume_init() };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
    )
}

/// `ProgramArguments` JSON extracted once from the shipped eslogger launch daemon property list
/// by Apple's `plutil`, matching what the installer writes to `event-level/collects`.
pub fn cached_collects() -> &'static [u8] {
    static COLLECTS: OnceLock<Vec<u8>> = OnceLock::new();
    COLLECTS.get_or_init(|| {
        let plist = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("scripts/event-level/ai.nuanu.immunity.core.eslogger.plist");
        let out = std::process::Command::new("/usr/bin/plutil")
            .args(["-extract", "ProgramArguments", "json", "-o", "-"])
            .arg(&plist)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "plutil failed on {}: {}",
            plist.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        // And the kinds only Immunity Events asks for, so every kind is recorded.
        let mut kinds: Vec<String> = serde_json::from_slice(&out.stdout).unwrap();
        kinds.extend(["btm_launch_item_add", "openssh_login", "fork"].map(String::from));
        serde_json::to_vec(&kinds).unwrap()
    })
}

/// Changes a path's POSIX mode and restores `self.1` when dropped, even if a test panics.
pub struct Mode(pub PathBuf, pub u32);

impl Mode {
    /// Sets `path` to `mode` and restores its previous mode when dropped.
    pub fn set(path: impl Into<PathBuf>, mode: u32) -> Mode {
        let path = path.into();
        let prev = std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        Mode(path, prev)
    }

    /// Sets `path` to `mode` and restores `restore` when dropped.
    pub fn with_restore(path: impl Into<PathBuf>, mode: u32, restore: u32) -> Mode {
        let path = path.into();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        Mode(path, restore)
    }
}

impl Drop for Mode {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(self.1));
    }
}

/// Counts of the rule sets shipped on disk under `rules/`, computed once from the repository's
/// YAML files and `not-taken.tsv` manifests so upstream refreshes do not break hardcoded literals.
pub struct ShippedRuleCounts {
    pub sigma: usize,
    pub elastic: usize,
    pub elastic_not_taken: usize,
    pub elastic_behaviour: usize,
    pub elastic_behaviour_not_taken: usize,
    pub elastic_behaviour_not_taken_by_reason: BTreeMap<String, usize>,
    pub immunity: usize,
}

impl ShippedRuleCounts {
    pub fn total_shipped(&self) -> usize {
        self.sigma + self.elastic + self.elastic_behaviour + self.immunity
    }

    pub fn total_not_taken(&self) -> usize {
        self.elastic_not_taken + self.elastic_behaviour_not_taken
    }
}

/// Counts the shipped rule files and `not-taken.tsv` entries under `rules/` once per test binary.
pub fn shipped_rule_counts() -> &'static ShippedRuleCounts {
    static COUNTS: OnceLock<ShippedRuleCounts> = OnceLock::new();
    COUNTS.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("rules");
        let (elastic_not_taken, _) = count_not_taken(&root.join("elastic/not-taken.tsv"));
        let (elastic_behaviour_not_taken, elastic_behaviour_not_taken_by_reason) =
            count_not_taken(&root.join("elastic-behaviour/not-taken.tsv"));
        ShippedRuleCounts {
            sigma: count_yaml_files(&root.join("sigma")),
            elastic: count_yaml_files(&root.join("elastic")),
            elastic_not_taken,
            elastic_behaviour: count_yaml_files(&root.join("elastic-behaviour")),
            elastic_behaviour_not_taken,
            elastic_behaviour_not_taken_by_reason,
            immunity: count_yaml_files(&root.join("immunity")),
        }
    })
}

fn count_yaml_files(dir: &Path) -> usize {
    let mut count = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e == "yml" || e == "yaml")
            {
                count += 1;
            }
        }
    }
    count
}

fn count_not_taken(path: &Path) -> (usize, BTreeMap<String, usize>) {
    let text = std::fs::read_to_string(path).unwrap();
    let mut total = 0;
    let mut by_reason = BTreeMap::new();
    for line in text.lines().skip(1) {
        if line.is_empty() {
            continue;
        }
        total += 1;
        if let Some(reason) = line.split('\t').nth(4) {
            *by_reason.entry(reason.to_string()).or_insert(0) += 1;
        }
    }
    (total, by_reason)
}

/// The commands that look at a system root when they answer: `/` unless one is given.
const LOOK_AT_A_ROOT: [&str; 5] = ["status", "view", "rules", "matches", "history"];

/// `args`, with `--system-root <root>` right after the command when it looks at a system root
/// and was given none, so that no test reads the Mac's own `/Library`. Right after the command,
/// so that an option a test leaves without its value at the end stays without it.
pub fn rooted(args: &[&str], root: &Path) -> Vec<std::ffi::OsString> {
    let mut out: Vec<std::ffi::OsString> = args.iter().map(Into::into).collect();
    if wants_a_root(args) {
        out.splice(
            1..1,
            ["--system-root".into(), root.as_os_str().to_os_string()],
        );
    }
    out
}

/// Whether `args` run a command that looks at a system root without giving it one.
pub fn wants_a_root(args: &[&str]) -> bool {
    args.first().is_some_and(|a| LOOK_AT_A_ROOT.contains(a)) && !args.contains(&"--system-root")
}

/// A system root that is nowhere, for a test whose own runs read no event level: what it looks
/// at there is what it would find on a Mac with no collector, and it never reads this one's.
pub const NO_SYSTEM_ROOT: &str = "/nonexistent/immunity-test-system-root";

/// Every string in `v` that holds `marker`, with the name of the field it is under.
pub fn holders<'a>(v: &'a serde_json::Value, key: &'a str, marker: &str, out: &mut Vec<&'a str>) {
    match v {
        serde_json::Value::String(s) if s.contains(marker) => out.push(key),
        serde_json::Value::Array(items) => items.iter().for_each(|i| holders(i, key, marker, out)),
        serde_json::Value::Object(m) => m.iter().for_each(|(k, i)| holders(i, k, marker, out)),
        _ => {}
    }
}
