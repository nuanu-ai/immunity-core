//! Promises of `immunity watch`, the watcher on file-system events. Each test runs the real binary
//! against the real FSEvents on an invented Mac: a temporary home folder and a temporary system
//! root, never the real watched places. Waits are for a line the watcher prints, with a
//! generous timeout. Where a test must show that something did not happen, it makes one more
//! change and waits for that, or, where it cannot, sleeps a fixed time and says why so long.

mod common;

use common::looks;

use rusqlite::Connection;
use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::os::unix::{fs::PermissionsExt, process::CommandExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// How long a test waits for a line it expects.
const WAIT: Duration = Duration::from_secs(30);
/// Where the event level's log is, under the system root.
const EVENT_LOG: &str = "Library/Application Support/ai.nuanu.immunity.core/event-level/log";

/// A server file the probe of this version printed, with nothing in its sections.
const SERVER: &str = "##os_release\n##kernel_package\n##package_managers\ndpkg\n##dpkg_with_source\n##docker_access\n##end\n";

/// An invented Mac: a home folder, a system root and a store folder, all temporary.
struct Mac {
    root: PathBuf,
}

impl Mac {
    fn new(tag: &str) -> Mac {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "immunity-watch-{tag}-{}-{nanos}",
            std::process::id()
        ));
        for dir in ["home", "sys/etc", "store"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        std::fs::write(root.join("brew.json"), r#"{"formulae": [], "casks": []}"#).unwrap();
        Mac { root }
    }

    fn home(&self) -> PathBuf {
        self.root.join("home")
    }

    fn sys(&self) -> PathBuf {
        self.root.join("sys")
    }

    fn store(&self) -> PathBuf {
        self.root.join("store/store.db")
    }

    /// Writes a file under the home folder, making the folders on the way.
    fn put(&self, rel: &str, content: &str) -> PathBuf {
        let path = self.home().join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, content).unwrap();
        path
    }

    fn immunity(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_immunity"));
        cmd.env("HOME", self.home()).current_dir(self.home());
        cmd
    }

    /// `immunity run` on this Mac for the machine `mac`, asking nothing outside it.
    fn run_cmd(&self) -> Command {
        self.run_cmd_servers(&self.root.join("absent"))
    }

    /// `immunity run` as above, reading the servers' files in `servers`.
    fn run_cmd_servers(&self, servers: &std::path::Path) -> Command {
        let mut cmd = self.immunity();
        cmd.args(["run", "--machine-name", "mac"]);
        self.run_args(cmd, servers)
    }

    /// `immunity run` as the app starts it: on this Mac's own name, the one a watcher takes
    /// while the store names no machine. The name is never looked at.
    fn app_run(&self) {
        let out = self.app_run_cmd().output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn app_run_cmd(&self) -> Command {
        let mut cmd = self.immunity();
        cmd.arg("run");
        self.run_args(cmd, &self.root.join("absent"))
    }

    fn run_args(&self, mut cmd: Command, servers: &std::path::Path) -> Command {
        let absent = self.root.join("absent");
        cmd.args(["--dscl", common::DSCL, "--crontab", common::CRONTAB])
            .args(["--security", common::SECURITY])
            .arg("--store")
            .arg(self.store())
            .arg("--brew-input")
            .arg(self.root.join("brew.json"))
            .arg("--servers-input")
            .arg(servers)
            .arg("--tailscale")
            .arg(&absent)
            .arg("--threats-input")
            .arg(&absent)
            .arg("--osv-crates-input")
            .arg(&absent)
            .arg("--osv-npm-input")
            .arg(&absent)
            .arg("--osv-pypi-input")
            .arg(&absent)
            .arg("--osv-go-input")
            .arg(&absent)
            .arg("--system-root")
            .arg(self.sys());
        cmd
    }

    fn run(&self) {
        let out = self.run_cmd().output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// `immunity watch` on this Mac. Its samples are of the reading in `sample.json`, which a test
    /// rewrites; by default no process, so that no test reads the real ones.
    fn watch_cmd(&self) -> Command {
        let reading = self.root.join("sample.json");
        if !reading.exists() {
            self.sample(now(), &[]);
        }
        let mut cmd = self.immunity();
        cmd.args(["watch", "--store"])
            .arg(self.store())
            .arg("--system-root")
            .arg(self.sys())
            .arg("--sample-input")
            .arg(reading);
        cmd
    }

    /// Sets what the next sample sees: these processes at `at`.
    fn sample(&self, at: i64, processes: &[Value]) {
        let reading = serde_json::json!({ "at": at, "processes": processes });
        let part = self.root.join("sample.json.part");
        std::fs::write(&part, reading.to_string()).unwrap();
        std::fs::rename(part, self.root.join("sample.json")).unwrap();
    }

    fn watch(&self) -> Watcher {
        Watcher::start(self.watch_cmd())
    }

    fn watch_with(&self, args: &[&str]) -> Watcher {
        let mut cmd = self.watch_cmd();
        cmd.args(args);
        Watcher::start(cmd)
    }

    /// Lays the system root out as the event level's install does: its launch daemon and the
    /// folder of its log.
    fn event_level(&self) {
        const SCRIPTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/scripts/event-level");
        std::fs::create_dir_all(self.sys().join(EVENT_LOG)).unwrap();
        let plist = self
            .sys()
            .join("Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist");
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
        let out =
            Command::new("/usr/bin/plutil")
                .args(["-extract", "ProgramArguments", "json", "-o"])
                .arg(self.sys().join(
                    "Library/Application Support/ai.nuanu.immunity.core/event-level/collects",
                ))
                .arg(&plist)
                .output()
                .unwrap();
        assert!(out.status.success());
    }

    /// Appends to the event level's log a program start that the high rule "Binary Padding -
    /// MacOS" matches, with invented content.
    fn exec(&self, seq: u64) {
        self.exec_in("exec-20261004T00.jsonl", seq);
    }

    /// The same program start, appended to the log file `name`.
    fn exec_in(&self, name: &str, seq: u64) {
        self.start_in(
            name,
            seq,
            "/bin/dd",
            r#""dd","if=/dev/zero","bs=1","count=1""#,
        );
    }

    /// Appends to the log file `name` a program start that only the low rule "Split A File Into
    /// Pieces" matches, with invented content.
    fn split_in(&self, name: &str, seq: u64) {
        self.start_in(
            name,
            seq,
            "/usr/bin/split",
            r#""split","-b","1","notes.txt""#,
        );
    }

    /// Appends to the log file `name` a program start that the high rule "Credentials In Files"
    /// matches, a rule other than the one `exec_in` meets, with invented content.
    fn password_search_in(&self, name: &str, seq: u64) {
        self.start_in(name, seq, "/usr/bin/grep", r#""grep","-r","password",".""#);
    }

    /// Appends to the log file `name` a program start of `program` with the JSON strings `args`.
    fn start_in(&self, name: &str, seq: u64, program: &str, args: &str) {
        use std::io::Write;
        let out = Command::new("/bin/date")
            .args(["-u", "+%Y-%m-%dT%H:%M:%S.000001Z"])
            .output()
            .unwrap();
        let time = String::from_utf8(out.stdout).unwrap().trim().to_string();
        let line = format!(
            r#"{{"schema_version":1,"version":10,"seq_num":{seq},"global_seq_num":{seq},"time":"{time}","process":{{"executable":{{"path":"/bin/sh"}}}},"event":{{"exec":{{"args":[{args}],"cwd":{{"path":"/Users/example/dev/site"}},"target":{{"executable":{{"path":"{program}"}},"audit_token":{{"pid":402,"euid":501}},"ppid":401,"signing_id":"com.example.tool","team_id":null,"is_platform_binary":false}}}}}}}}"#
        ) + "\n";
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.sys().join(EVENT_LOG).join(name))
            .unwrap()
            .write_all(line.as_bytes())
            .unwrap();
    }

    /// `immunity matches --json` over this store and system root.
    fn matches(&self) -> Value {
        let out = self
            .immunity()
            .args(["matches", "--json", "--store"])
            .arg(self.store())
            .arg("--system-root")
            .arg(self.sys())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }

    fn status(&self) -> Value {
        let out = self
            .immunity()
            .args([
                "status",
                "--system-root",
                self.sys().to_str().unwrap(),
                "--json",
                "--store",
            ])
            .arg(self.store())
            .output()
            .unwrap();
        // What it said, so that a failure on a loaded machine can be told from a defect.
        assert!(
            out.status.success(),
            "status ended with {:?}: {}{}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }

    /// Every page `immunity view` writes, joined.
    fn view(&self) -> String {
        self.view_with(&[])
    }

    /// Every page as `immunity view --if-stale` leaves it, joined: written only when not current.
    fn view_if_stale(&self) -> String {
        self.view_with(&["--if-stale"])
    }

    fn view_with(&self, args: &[&str]) -> String {
        let out = within(
            self.immunity()
                .args([
                    "view",
                    "--system-root",
                    self.sys().to_str().unwrap(),
                    "--no-open",
                    "--store",
                ])
                .arg(self.store())
                .args(args),
        );
        assert!(out.status.success());
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(|path| std::fs::read_to_string(path).unwrap())
            .collect()
    }

    fn rows(&self, sql: &str) -> Vec<String> {
        let conn = Connection::open(self.store()).unwrap();
        let mut stmt = conn.prepare(sql).unwrap();
        stmt.query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    }

    /// The predicates of the journal's entries of one kind about one watched file, on
    /// whichever machine the store holds.
    fn journaled(&self, rel: &str, entry: &str) -> Vec<String> {
        self.rows(&format!(
            "SELECT predicate FROM journal
             WHERE entry = '{entry}' AND subject LIKE 'file:machine:%'
               AND substr(subject, -length('/{rel}')) = '/{rel}'
             ORDER BY seq"
        ))
    }
}

impl Drop for Mac {
    fn drop(&mut self) {
        common::remove(&self.root);
    }
}

/// A running `immunity watch` and every line it printed so far.
struct Watcher {
    child: Child,
    rx: mpsc::Receiver<Value>,
    seen: Vec<Value>,
}

impl Watcher {
    fn start(mut cmd: Command) -> Watcher {
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let out = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines() {
                let line = line.unwrap();
                let v: Value = serde_json::from_str(&line)
                    .unwrap_or_else(|_| panic!("not one JSON object on a line: {line}"));
                if tx.send(v).is_err() {
                    return;
                }
            }
        });
        Watcher {
            child,
            rx,
            seen: Vec::new(),
        }
    }

    /// Waits for the next line of this event that `pick` accepts, keeping every line.
    fn until(&mut self, event: &str, pick: impl Fn(&Value) -> bool) -> Value {
        let end = Instant::now() + WAIT;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let v = self
                .rx
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("no {event} line in {WAIT:?}; saw {:?}", self.seen));
            self.seen.push(v.clone());
            if v["event"] == event && pick(&v) {
                return v;
            }
        }
    }

    fn next(&mut self, event: &str) -> Value {
        self.until(event, |_| true)
    }

    /// The `read` line after the watcher subscribed, made at its first start.
    fn started(mut self) -> Watcher {
        self.next("watching");
        self.next("read");
        self
    }

    /// `started`, and then its evaluator has read the log to its end once: its lock file says it
    /// is ready, which a watcher is only from then on.
    fn ready(self, mac: &Mac) -> Watcher {
        let w = self.started();
        let lock = mac.root.join("store/watch.lock");
        poll_until(WAIT, "the watcher never said it was ready", || {
            std::fs::read_to_string(&lock)
                .unwrap_or_default()
                .contains("\nready")
                .then_some(())
        });
        w
    }

    /// `ready`, and its first sample of running programs has also finished and released the run
    /// lock.
    fn settled(self, mac: &Mac) -> Watcher {
        let w = self.ready(mac);
        until_row(mac, "SELECT kind FROM coverage WHERE reader = 'processes'");
        let store_dir = mac.root.join("store");
        poll_until(
            WAIT,
            "the watcher kept the run lock after its first sample",
            || (!lock_held(&store_dir)).then_some(()),
        );
        w
    }

    /// Every line of this event printed so far, those not yet waited for included.
    fn lines(&mut self, event: &str) -> Vec<&Value> {
        while let Ok(v) = self.rx.try_recv() {
            self.seen.push(v);
        }
        self.seen.iter().filter(|v| v["event"] == event).collect()
    }

    fn signal(&self, signal: i32) {
        // SAFETY: kill(2) on the watcher's own pid.
        assert_eq!(unsafe { libc::kill(self.child.id() as i32, signal) }, 0);
    }

    /// Waits for the watcher to exit, and returns how.
    fn exit(&mut self) -> ExitStatus {
        poll_until(WAIT, "the watcher did not stop", || {
            self.child.try_wait().unwrap()
        })
    }

    fn stop(mut self) -> ExitStatus {
        self.signal(libc::SIGTERM);
        self.exit()
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Runs a command that must end within the wait, and returns what it printed.
fn within(cmd: &mut Command) -> std::process::Output {
    finish(spawn(cmd))
}

fn spawn(cmd: &mut Command) -> Child {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// Waits for a command that must end within the wait, and returns what it printed. Its
/// output is small enough for the pipes, so it cannot block on them.
fn finish(mut child: Child) -> std::process::Output {
    let end = Instant::now() + WAIT;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > end {
            child.kill().unwrap();
            panic!("it did not end");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

/// Polls `check` every 20 ms until it returns `Some(v)`, or panics with `why` after `limit`.
fn poll_until<T>(limit: Duration, why: &str, mut check: impl FnMut() -> Option<T>) -> T {
    let end = Instant::now() + limit;
    loop {
        if let Some(v) = check() {
            return v;
        }
        assert!(Instant::now() < end, "{why}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Whether another process holds an exclusive lock on `path` now.
fn lock_held(path: &Path) -> bool {
    let handle = std::fs::File::open(path).unwrap();
    matches!(
        handle.try_lock_shared(),
        Err(std::fs::TryLockError::WouldBlock)
    )
}

/// Gives a file its mode back when dropped, so that a test that fails leaves it removable.
struct Mode(PathBuf, u32);

impl Drop for Mode {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(self.1));
    }
}

/// Kills a process when dropped, so that a test that fails leaves no watcher behind. Forgotten
/// once the process is known to have ended.
struct Reap(i32);

impl Drop for Reap {
    fn drop(&mut self) {
        // SAFETY: kill(2) on a process this test started.
        unsafe { libc::kill(self.0, libc::SIGKILL) };
    }
}

fn wait_for_orphan_to_exit(reap: Reap) {
    poll_until(WAIT, "the orphaned watcher lives on", || {
        // SAFETY: signal 0 only asks if this test's orphaned process still exists.
        let not_found = unsafe { libc::kill(reap.0, 0) } == -1;
        (not_found && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH))
            .then_some(())
    });
    // The process has exited and its id may be another process's now.
    std::mem::forget(reap);
}

fn count(v: &Value, change: &str) -> u64 {
    v[change].as_u64().unwrap()
}

#[test]
fn a_change_opens_a_finding_within_seconds_and_stays_in_status_after_a_full_run() {
    // The app learns of a change from the `read` line and then shows `immunity status --json`:
    // with no full run in between, the finding is there and both give the same number.
    let mac = Mac::new("finding");
    mac.put(".zshrc", "export A=1\n");
    let mut w = mac.watch().started();
    let written = Instant::now();
    mac.put(".zshrc", "export A=2\n");
    let read = w.until("read", |v| count(v, "changed") == 1);
    assert!(written.elapsed() < Duration::from_secs(10), "read too late");
    assert_eq!((count(&read, "new"), count(&read, "gone")), (0, 0));
    assert_eq!(mac.journaled(".zshrc", "changed"), vec!["has_content"]);
    let first_change = &mac.rows(
        "SELECT run_id FROM journal
         WHERE entry = 'changed' AND predicate = 'has_content'
           AND subject LIKE 'file:machine:%/.zshrc'",
    )[0];
    assert!(first_change.starts_with("watch-"));
    assert_eq!(count(&read, "opened"), 1);
    assert!(
        mac.rows("SELECT run_id FROM journal WHERE entry = 'run_started'")
            .is_empty()
    );
    let result = mac.status().clone();
    assert_eq!(read["needs_a_look_total"], result["needs_a_look"]["total"]);
    // This Mac is watched, live, for what the watcher reads; installed software, which only a
    // full run reads, is not said to be watched with a count of nothing.
    let m = &result["this_mac"];
    assert_eq!((&m["state"], &m["live"]), (&"watched".into(), &true.into()));
    let whats: Vec<&str> = m["watched"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["what"].as_str().unwrap())
        .collect();
    assert!(
        whats.contains(&"shell startup files") && !whats.contains(&"applications"),
        "{m}"
    );
    let looked = looks(&result);
    let items = looked.as_array().unwrap();
    let found = items
        .iter()
        .find(|i| i["rule"] == "watched.shell-profile")
        .unwrap_or_else(|| panic!("{result}"));
    assert_eq!(
        (found["state"].clone(), found["urgent"].clone()),
        ("open".into(), false.into())
    );
    // A reading that opens nothing says so, and the count does not move.
    mac.put(".zshrc", "export A=2\n# the same finding, still open\n");
    let again = w.until("read", |v| count(v, "changed") == 1);
    assert_eq!(count(&again, "opened"), 0);
    assert_eq!(again["needs_a_look_total"], read["needs_a_look_total"]);

    // A full run still lists the first change under the watcher's reading that found it.
    drop(w);
    mac.run();
    let status = mac.status();
    let changes = &status["watched"]["changes"];
    let change = changes
        .as_array()
        .unwrap()
        .iter()
        .find(|change| change["run_id"] == first_change.as_str())
        .unwrap_or_else(|| panic!("the first change is missing: {changes}"));
    assert_eq!(change["path_text"], ".zshrc");
    assert_eq!(change["change"], "changed");
}

#[test]
fn the_number_of_a_reading_takes_a_finding_whose_expected_mark_ended_since_the_last_one() {
    // The mark ends by the clock and nothing writes that: the reading after it opens the finding
    // again and counts it, as the status does.
    let mac = Mac::new("finding-mark-ended");
    mac.put(".zshrc", "export A=1\n");
    mac.put(".zprofile", "export B=1\n");
    let mut w = mac.watch().started();
    mac.put(".zshrc", "export A=2\n");
    let first = w.until("read", |v| count(v, "changed") == 1);
    assert_eq!(first["needs_a_look_total"], 1);
    let id = &mac.rows("SELECT id FROM finding WHERE state = 'open'")[0];
    let out = mac
        .immunity()
        .args(["finding", id, "expected", "--reason", "invented", "--store"])
        .arg(mac.store())
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    // It happens again while the mark stands: hidden.
    mac.put(".zshrc", "export A=3\n");
    let hidden = w.until("read", |v| count(v, "changed") == 1);
    assert_eq!(hidden["needs_a_look_total"], 0);

    Connection::open(mac.store())
        .unwrap()
        .execute("UPDATE finding SET until_at = answered_at", [])
        .unwrap();
    mac.put(".zprofile", "export B=2\n");
    let after = w.until("read", |v| count(v, "changed") == 1);
    assert_eq!(after["needs_a_look_total"], 2);
    assert_eq!(mac.status()["needs_a_look"]["total"], 2);
}

#[test]
fn a_watcher_already_running_never_makes_a_store_in_a_file_whose_schema_is_gone() {
    use std::os::unix::fs::MetadataExt;

    // A store whose objects were taken out of `sqlite_master` while a watcher runs: its next
    // reading reports the problem and writes nothing, and the file is left as it was. A store
    // removed while it runs is reported the same way and not made again.
    let mac = Mac::new("emptied");
    mac.put(".zshrc", "one\n");
    mac.run();
    let mut w = mac.watch().started();
    // Under the run lock, as a writer would, so that no write the watcher began before is
    // still on its way.
    let folder = std::fs::File::open(mac.store().parent().unwrap()).unwrap();
    folder.lock().unwrap();
    Connection::open(mac.store())
        .unwrap()
        .execute_batch("PRAGMA writable_schema = ON; DELETE FROM sqlite_master;")
        .unwrap();
    // The watcher still has the store open. Observe commits on the same read-only
    // connection across the failed reading, including commits that stay in the WAL.
    let observer =
        Connection::open_with_flags(mac.store(), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let version = || {
        observer
            .query_row("PRAGMA data_version", [], |row| row.get::<_, i64>(0))
            .unwrap()
    };
    let inode = || std::fs::metadata(mac.store()).unwrap().ino();
    let before = (inode(), version());
    folder.unlock().unwrap();
    mac.put(".zshrc", "two\n");
    let problem = w.until("problem", |v| v["code"] == "read_failed");
    let said = problem["detail_text"].as_str().unwrap();
    assert!(said.contains("holds no tables, not a store"), "{said}");
    folder.lock().unwrap();
    assert_eq!((inode(), version()), before);
    drop(observer);
    // A store that goes while it runs is not made again either.
    std::fs::remove_file(mac.store()).unwrap();
    folder.unlock().unwrap();
    mac.put(".zshrc", "three\n");
    let gone = w.until("problem", |v| {
        v["code"] == "read_failed"
            && v["detail_text"]
                .as_str()
                .is_some_and(|d| d.contains("there is no store at"))
    });
    assert!(!mac.store().exists(), "{gone}");
    drop(w);
    assert!(!mac.store().exists());
}

#[test]
fn a_watcher_updates_the_view_without_replacing_the_last_finished_check() {
    // A watcher's reading never writes `run_finished`, and calling it a check that never
    // finished would say nothing it read is in the store when it is.
    let mac = Mac::new("view");
    mac.put(".zshrc", "one\n");
    let servers = mac.root.join("servers");
    std::fs::create_dir_all(&servers).unwrap();
    std::fs::write(servers.join("web-1.txt"), SERVER).unwrap();
    assert!(
        mac.run_cmd_servers(&servers)
            .output()
            .unwrap()
            .status
            .success()
    );
    let check = mac.status()["last_run"].clone();
    assert!(check["finished_at"].is_number(), "{check}");
    let mut w = mac.watch().started();
    mac.put(".zshrc", "two\n");
    w.until("read", |v| count(v, "changed") == 1);
    drop(w);
    let status = mac.status();
    assert_eq!(status["last_run"], check);
    assert_eq!(status["running"], false);
    let pages = mac.view();
    assert!(
        pages.contains("id=\"coverage\"") && pages.contains("web-1"),
        "{pages}"
    );
    assert!(pages.contains(".zshrc"), "{pages}");
}

#[test]
fn the_view_says_whether_a_watcher_watches_live() {
    // The owner reading the view must know whether a watcher watches now, and which places it
    // watches within seconds. Full checks have no stated cadence.
    let mac = Mac::new("view-watching");
    mac.run();
    let summary = |pages: &str| -> String {
        let at = pages.find("<section id=\"this-mac\">").unwrap();
        let end = at + pages[at..].find("</main>").unwrap();
        pages[at..end].to_string()
    };
    let before = summary(&mac.view());
    let fast = "within seconds";
    // No watcher is a fault the band says as the terminal does, with the command that starts one.
    let none = "No watcher runs";
    assert!(
        before.contains(none) && before.contains("at full checks") && !before.contains(fast),
        "{before}"
    );
    let mut w = mac.watch().started();
    mac.put(".zshrc", "one\n");
    w.until("read", |v| count(v, "new") == 1);
    let now = summary(&mac.view_if_stale());
    assert!(
        now.contains("Watching live") && now.contains(fast) && !now.contains(none),
        "{now}"
    );
    // A watcher that stopped leaves the journal as it was; the page asked for says so all the
    // same.
    drop(w);
    let after = summary(&mac.view_if_stale());
    assert!(
        after.contains(none)
            && after.contains("at full checks")
            && !after.contains("Watching live")
            && !after.contains(fast),
        "{after}"
    );
}

#[test]
fn a_first_file_created_in_a_folder_that_did_not_exist_at_start_is_seen() {
    // The first autostart item ever made: neither the folder nor its parent is there.
    let mac = Mac::new("later");
    let mut w = mac.watch().started();
    mac.put(
        "Library/LaunchAgents/com.example.agent.plist",
        "<plist><dict/></plist>\n",
    );
    let read = w.until("read", |v| count(v, "new") == 1);
    assert_eq!(count(&read, "changed"), 0);
    assert_eq!(
        mac.journaled("Library/LaunchAgents/com.example.agent.plist", "added"),
        vec!["located_on", "watched_as", "has_content"]
    );
    // And when it goes, it is gone.
    std::fs::remove_file(
        mac.home()
            .join("Library/LaunchAgents/com.example.agent.plist"),
    )
    .unwrap();
    let read = w.until("read", |v| count(v, "gone") == 1);
    assert_eq!((count(&read, "new"), count(&read, "changed")), (0, 0));
}

#[test]
fn an_atomic_replace_is_seen() {
    // Editors and installers write a temporary file and rename it over the old one.
    let mac = Mac::new("atomic");
    mac.put(".ssh/config", "Host a\n");
    let mut w = mac.watch().started();
    let tmp = mac.put(".ssh/.config.tmp-123", "Host b\n");
    std::fs::rename(&tmp, mac.home().join(".ssh/config")).unwrap();
    w.until("read", |v| count(v, "changed") == 1);
    assert_eq!(mac.journaled(".ssh/config", "changed"), vec!["has_content"]);
}

#[test]
fn a_thousand_changes_are_each_found_once() {
    // However macOS groups their events, every item is found, and none twice: that they make
    // one reading is the quiet period's, tested on deadlines given to it (`merge_due`). Writing
    // the burst takes about a quarter of a second, but its reading came 7 s after it at
    // background priority, and later still on a loaded machine, past WAIT. Its waits here are
    // longer.
    const LONG: Duration = Duration::from_secs(300);
    let next_read = |w: &mut Watcher| {
        let end = Instant::now() + LONG;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let v =
                w.rx.recv_timeout(left)
                    .unwrap_or_else(|_| panic!("no read line in {LONG:?}; saw {:?}", w.seen));
            w.seen.push(v.clone());
            if v["event"] == "read" {
                return v;
            }
        }
    };
    let mac = Mac::new("burst");
    let mut w = mac.watch().started();
    for i in 0..1000 {
        mac.put(
            &format!("Library/LaunchAgents/item-{i}.plist"),
            "<plist><dict/></plist>\n",
        );
    }
    let mut new = 0;
    while new < 1000 {
        let read = next_read(&mut w);
        assert_eq!(count(&read, "changed"), 0, "{read}");
        new += count(&read, "new");
    }
    assert_eq!(new, 1000);
}

#[test]
fn every_start_reads_every_place_a_change_made_while_stopped_is_found_and_none_is_said_when_none_was_made()
 {
    // The first line after `watching` is the start's reading of every place, whatever the
    // store says of earlier watchers: what changed while none ran is in it.
    let mac = Mac::new("restart");
    mac.put(".zshrc", "one\n");
    mac.put(
        "Library/LaunchAgents/org.example.sync.plist",
        "<plist><dict/></plist>\n",
    );
    let w = mac.watch().started();
    assert!(w.stop().success());
    mac.put(".zshrc", "two\n");
    let mut w = mac.watch();
    w.next("watching");
    let first = w.next("read");
    assert_eq!(count(&first, "changed"), 1, "{:?}", w.seen);
    let needs = count(&first, "needs_a_look_total");
    assert!(w.lines("problem").is_empty(), "{:?}", w.seen);
    assert!(w.stop().success());

    // Nothing changed while it was stopped: the start still reads every place, records no
    // change, opens nothing, and the number that needs a look stays as it was.
    let before = latest_watched(&mac);
    let last_read = "SELECT CAST(last_read AS TEXT) FROM watcher";
    let read_every_place = mac.rows(last_read);
    // The store keeps whole seconds, so the next reading cannot have the same time.
    common::next_second();
    let mut w = mac.watch();
    w.next("watching");
    let first = w.next("read");
    let said: Vec<u64> = ["new", "changed", "gone", "opened"]
        .iter()
        .map(|c| count(&first, c))
        .collect();
    assert_eq!(said, [0, 0, 0, 0], "{first}");
    assert_eq!(count(&first, "needs_a_look_total"), needs);
    let after = latest_watched(&mac);
    for path in ["/.zshrc", "/Library/LaunchAgents/org.example.sync.plist"] {
        assert!(
            before
                .iter()
                .any(|r| r.0.ends_with(path) && r.1 == "content of a watched file"),
            "{path}: {before:?}"
        );
    }
    assert_eq!(after.len(), before.len());
    for (was, now) in before.iter().zip(&after) {
        assert_eq!((&was.0, &was.1), (&now.0, &now.1));
        assert_ne!(
            was.2, now.2,
            "{} of {} was not read at the start",
            now.1, now.0
        );
    }
    assert_ne!(mac.rows(last_read), read_every_place);

    // The restarted watcher also sees a live change after its first reading.
    mac.put(".zshrc", "three\n");
    w.until("read", |v| count(v, "changed") == 1);
    assert!(w.lines("problem").is_empty(), "{:?}", w.seen);
    assert!(w.stop().success());
}

#[test]
fn the_first_reading_of_watched_places_stays_the_first_reading_in_the_status_after_a_watcher_has_read()
 {
    // The status reports the latest finished check. A watcher's reading after it is a later
    // one: it never turns that check's first reading into a comparison that found nothing.
    let mac = Mac::new("first-stays");
    mac.put(".zshrc", "export A=1\n");
    mac.run();
    let w = mac.watch().started();
    assert!(w.stop().success());
    assert!(
        !mac.rows(
            "SELECT run_id FROM coverage
             WHERE reader = 'watched-places' AND run_id LIKE 'watch-%'"
        )
        .is_empty()
    );
    let watched = &mac.status()["watched"];
    assert_eq!(watched["first_reading"], true, "{watched}");
    assert!(watched["since_last_reading"].is_null(), "{watched}");
    let out = within(
        mac.immunity()
            .args([
                "status",
                "--system-root",
                mac.sys().to_str().unwrap(),
                "--coverage",
                "--store",
            ])
            .arg(mac.store()),
    );
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().find(|l| l.contains("Watched places "));
    assert_eq!(
        line.map(str::trim),
        Some("Watched places       1 file, first reading, kept as the baseline"),
        "{text}"
    );

    // A second check compares with what was read before it.
    mac.run();
    let watched = &mac.status()["watched"];
    assert_eq!(watched["first_reading"], false, "{watched}");
    let since = &watched["since_last_reading"];
    assert_eq!(
        (&since["new"], &since["changed"], &since["gone"]),
        (&0.into(), &0.into(), &0.into()),
        "{watched}"
    );
}

#[test]
fn a_watcher_neither_reads_the_programs_startup_items_run_nor_lets_them_go() {
    // Programs are read at each check only. A watcher's reading of every place, and its reading
    // of a startup item that changed, leave them as the check left them.
    let mac = Mac::new("targets");
    let program = mac.sys().join("usr/local/bin/runner");
    std::fs::create_dir_all(program.parent().unwrap()).unwrap();
    std::fs::copy("/usr/bin/true", &program).unwrap();
    let item = |more: &str| {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\
             <key>ProgramArguments</key><array><string>/usr/local/bin/runner</string>{more}\
             </array></dict></plist>\n"
        )
    };
    let agent = "Library/LaunchAgents/org.example.runner.plist";
    mac.put(agent, &item(""));
    mac.run();
    let kind = "programs that launch agents, daemons and login hooks run";
    let held = || {
        mac.rows(&format!(
            "SELECT subject || ' ' || predicate || ' ' || object FROM assertion
             WHERE layer = 'live' AND (kind = '{kind}' OR scope LIKE '%//usr/local/bin/runner')
             ORDER BY 1"
        ))
    };
    let before = held();
    assert!(
        before.iter().any(|r| r.contains(" started_by ")),
        "{before:?}"
    );
    let mut w = mac.watch().started();
    mac.put(agent, &item("<string>--quiet</string>"));
    w.until("read", |v| count(v, "changed") == 1);
    assert!(w.lines("problem").is_empty(), "{:?}", w.seen);
    assert!(w.stop().success());
    assert_eq!(held(), before);
    assert!(
        mac.rows(&format!(
            "SELECT run_id FROM coverage WHERE kind = '{kind}' AND run_id LIKE 'watch-%'"
        ))
        .is_empty()
    );
}

#[test]
fn a_full_run_holding_the_store_is_waited_for_and_both_finish() {
    let mac = Mac::new("together");
    mac.put(".zshrc", "0\n");
    mac.run();
    let mut w = mac.watch().started();

    // A run in progress holds the run lock; the watcher's reading waits for it.
    let folder = std::fs::File::open(mac.root.join("store")).unwrap();
    folder.lock().unwrap();
    mac.put(".zshrc", "held\n");
    // A watcher that ignored the lock would read 2 s after the write (1 s latency and 1 s
    // quiet period); 3 s leaves a full second past that.
    std::thread::sleep(Duration::from_millis(3000));
    assert_eq!(w.lines("read").len(), 1, "read while a run held the store");
    let released = Instant::now();
    folder.unlock().unwrap();
    w.until("read", |v| count(v, "changed") == 1);
    assert!(released.elapsed() < Duration::from_secs(10));

    // Real full runs started while the watcher reads: each finishes, and each change is
    // recorded once, by whichever read it first.
    for round in 1..=3 {
        mac.put(".zshrc", &format!("round {round}\n"));
        // Just under the 2 s after which the watcher reads, so that the full run starts
        // about when the watcher's reading does and the two meet at the lock.
        std::thread::sleep(Duration::from_millis(1700));
        let run = mac.run_cmd().output().unwrap();
        assert!(
            run.status.success(),
            "{}",
            String::from_utf8_lossy(&run.stderr)
        );
        w.next("read");
    }
    assert!(w.lines("problem").is_empty(), "{:?}", w.seen);
    assert_eq!(mac.journaled(".zshrc", "changed").len(), 4);
    assert_eq!(mac.status()["format"], 1);
}

#[test]
fn an_hourly_full_run_is_not_lost_to_a_long_reading_of_the_watcher() {
    // The app's timer starts a full run every hour; a watcher's reading of many changed
    // files can hold the run lock longer than the 2 s a command waits for it. A full run waits
    // that out. The test holds the lock as such a reading.
    let mac = Mac::new("long");
    mac.run();
    let mut w = mac.watch().started();
    let folder = std::fs::File::open(mac.root.join("store")).unwrap();
    folder.lock().unwrap();
    let mut run = spawn(&mut mac.run_cmd());
    // Wait until `run` has started and taken the fetch lock, right before waiting on the run lock.
    let fetch = mac.root.join("store/feeds/fetch.lock");
    poll_until(WAIT, "run never reached the fetch lock", || {
        (fetch.exists() && lock_held(&fetch)).then_some(())
    });
    // Past the 2 s a command waits (`store::LOCK_WAIT`), with margin.
    std::thread::sleep(Duration::from_millis(2300));
    assert!(
        run.try_wait().unwrap().is_none(),
        "run gave up before the lock was released"
    );
    folder.unlock().unwrap();
    assert!(finish(run).status.success());
    assert!(w.lines("problem").is_empty());
}

#[test]
fn a_watcher_started_while_a_full_run_holds_the_store_starts_and_reads_once_the_run_ends() {
    let mac = Mac::new("busy");
    mac.put(".zshrc", "0\n");
    mac.run();
    let folder = std::fs::File::open(mac.root.join("store")).unwrap();
    folder.lock().unwrap();
    let conn = Connection::open(mac.store()).unwrap();
    conn.execute_batch("BEGIN IMMEDIATE").unwrap();
    mac.put(".zshrc", "1\n");
    let mut w = mac.watch_with(&["--alive-every", "1"]);
    w.next("watching");
    // The reading is due at start. Its lock wait sends a heartbeat before publishing a read.
    conn.execute_batch("COMMIT").unwrap();
    w.next("alive");
    assert!(w.lines("read").is_empty(), "{:?}", w.seen);
    assert!(mac.journaled(".zshrc", "changed").is_empty());
    common::release(folder);
    assert_eq!(count(&w.next("read"), "changed"), 1);
    assert_eq!(mac.journaled(".zshrc", "changed"), vec!["has_content"]);
    assert!(w.lines("problem").is_empty(), "{:?}", w.seen);
}

#[test]
fn a_sample_or_a_reading_of_program_starts_that_met_a_busy_store_is_no_failure_and_the_next_reads_what_waited()
 {
    // Another writer holds the store past SQLite's five seconds while the watcher commits a
    // sample and then its reading of program starts: nothing was read and nothing failed, and
    // the log was fine.
    let mac = Mac::new("events-busy");
    mac.event_level();
    mac.run();
    let mut w = mac
        .watch_with(&["--events-every", "1", "--sample-every", "1"])
        .started();
    // A first start read: the watcher's first sample and readings are behind it.
    mac.exec(1);
    w.until("program_starts", |v| v["starts"] == 1);
    let reader = Connection::open(mac.store()).unwrap();
    reader.execute_batch("BEGIN IMMEDIATE").unwrap();
    mac.exec(2);
    // A sample waits out the five seconds and meets the store still held, and then a reading
    // of program starts does.
    std::thread::sleep(Duration::from_secs(12));
    reader.execute_batch("COMMIT").unwrap();
    w.until("program_starts", |v| v["starts"] == 1);
    assert!(w.lines("problem").is_empty(), "{:?}", w.seen);
    assert!(mac.rows("SELECT what FROM watcher_failed").is_empty());
    let status = mac.status();
    assert_ne!(status["event_level"]["state"], "failed", "{status}");
    assert_eq!(failing(&mac), (true.into(), vec![]));
    assert!(w.stop().success());
}

#[test]
fn a_backlog_of_log_files_left_while_no_watcher_ran_is_read_as_the_watcher_starts() {
    // A watcher started after files were written reads them all at once, file by file in the
    // order they were written, and not at its next conclusion an hour later.
    let mac = Mac::new("events-steps");
    mac.event_level();
    mac.run();
    for (seq, hour) in [(1, "00"), (2, "01"), (3, "02")] {
        mac.exec_in(
            &format!("exec-20261004T000013-20261004T{hour}0000.jsonl"),
            seq,
        );
    }
    let quiet = ["--events-every", "3600", "--sample-every", "3600"];
    let mut w = mac.watch_with(&quiet).started();
    w.until("program_starts", |v| v["starts"] == 3);
    let rows = "SELECT CAST(SUM(starts) AS TEXT) FROM event_count";
    assert_eq!(mac.rows(rows), ["3"]);
    assert_eq!(mac.rows("SELECT name FROM event_file").len(), 3);
    assert!(w.stop().success());
}

#[test]
fn a_step_with_log_left_and_no_program_starts_says_nothing_of_a_state_it_did_not_conclude() {
    // eslogger was refused after the log was last written: the state is refused, and only the
    // step that ends the pass concludes it, so the first `program_starts` line is that step's.
    let mac = Mac::new("events-steps-said");
    mac.event_level();
    mac.run();
    let log = mac.sys().join(EVENT_LOG);
    let written = SystemTime::now() - Duration::from_secs(60);
    for hour in ["00", "01", "02"] {
        let name = format!("exec-20261004T000013-20261004T{hour}0000.jsonl");
        let line = r#"{"schema_version":1,"seq_num":1,"time":"2026-10-04T00:00:03.000003Z","process":{"executable":{"path":"/usr/bin/curl"}},"event":{"create":{"destination":"/Users/example/a"}}}"#;
        std::fs::write(log.join(&name), format!("{line}\n")).unwrap();
        let f = std::fs::File::options().write(true).open(log.join(&name));
        f.unwrap().set_modified(written).unwrap();
    }
    let said = "ERROR: es_new_client: ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED\n";
    std::fs::write(log.join("eslogger.err"), said).unwrap();
    let quiet = ["--events-every", "3600", "--sample-every", "3600"];
    let mut w = mac.watch_with(&quiet).started();
    let first = w.next("program_starts");
    assert_eq!(
        (&first["state"], &first["starts"]),
        (&"refused".into(), &0.into())
    );
    assert!(w.stop().success());
}

/// How long a line written to the event level's log may wait to be read, and its finding raised,
/// by a watcher whose conclusion at its own period is an hour away: a wake, a write, and a
/// loaded test machine.
const LINE_READ_WITHIN: Duration = Duration::from_secs(5);

/// A watcher on `mac` whose conclusions about the event level, and samples, are an hour apart,
/// so that only its evaluator's wakes read the log; past its first sample and conclusion.
fn reading_by_looks(mac: &Mac) -> Watcher {
    let hourly = ["--events-every", "3600", "--sample-every", "3600"];
    mac.watch_with(&hourly).settled(mac)
}

/// Writes to the log with `write` and waits for a row of the record past those there before:
/// how long that took.
fn recorded_after(mac: &Mac, write: impl FnOnce()) -> Duration {
    let before = &mac.rows("SELECT CAST(COUNT(*) AS TEXT) FROM rule_line")[0];
    let t = Instant::now();
    write();
    until_row(
        mac,
        &format!("SELECT 'recorded' WHERE (SELECT COUNT(*) FROM rule_line) > {before}"),
    );
    t.elapsed()
}

#[test]
fn a_line_that_matches_a_rule_that_raises_is_read_and_its_finding_raised_within_seconds_without_waiting_for_the_reading_period()
 {
    let mac = Mac::new("events-look");
    mac.event_level();
    mac.run();
    let w = reading_by_looks(&mac);
    let took = recorded_after(&mac, || mac.exec(1));
    assert!(took < LINE_READ_WITHIN, "read after {took:?}");
    let found = "SELECT id FROM finding WHERE rule LIKE 'sigma:%'";
    assert_eq!(mac.rows(found).len(), 1);
    assert!(w.stop().success());
}

/// What `immunity matches` says of the evaluator, once it says `want` or after five seconds.
fn evaluator_said(mac: &Mac, want: &str) -> Value {
    let t = Instant::now();
    loop {
        let e = mac.matches()["evaluated"].clone();
        if e["state"] == want || t.elapsed() > Duration::from_secs(5) {
            return e;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn the_evaluator_of_the_live_watcher_is_current_by_its_own_writes_and_an_earlier_one_never_is() {
    // `immunity matches` says the evaluator is current only from the evaluator's own writes and
    // the lock file of the watcher that runs it. A watcher that reads the log is current; once it
    // stops, behind for want of one; a new watcher is current once its own evaluator wrote, never
    // on the writes of the one before it.
    let mac = Mac::new("evaluator-current");
    mac.event_level();
    mac.run();
    let first = reading_by_looks(&mac);
    assert_eq!(evaluator_said(&mac, "current")["state"], "current");
    let evaluator = "SELECT CAST(evaluator AS TEXT) FROM event_level";
    let before = mac.rows(evaluator);
    assert!(first.stop().success());
    let e = evaluator_said(&mac, "behind");
    assert_eq!(
        (&e["state"], &e["behind"]),
        (
            &serde_json::json!("behind"),
            &serde_json::json!("no_watcher")
        )
    );
    let second = reading_by_looks(&mac);
    assert_eq!(evaluator_said(&mac, "current")["state"], "current");
    assert_ne!(mac.rows(evaluator), before);
    assert!(second.stop().success());
}

#[test]
fn a_line_that_matches_only_a_rule_below_high_is_on_the_record_within_seconds_and_raises_nothing() {
    // Every match is a row of the record as soon as its line is read, whatever its level: the
    // responder takes it from `immunity matches` without waiting for the conclusion.
    let mac = Mac::new("events-look-low");
    mac.event_level();
    mac.run();
    let w = reading_by_looks(&mac);
    let name = "exec-20261004T000013-20261004T000000.jsonl";
    let took = recorded_after(&mac, || mac.split_in(name, 1));
    assert!(took < LINE_READ_WITHIN, "read after {took:?}");
    // The line does not say who its parent is, so a sequence rule keyed by the parent could not
    // judge it and its row is marked so; the match is the row that is not.
    let row = "SELECT CAST(finding IS NULL AS TEXT) FROM rule_line WHERE not_judged IS NULL";
    assert_eq!(mac.rows(row), ["1"]);
    assert!(
        mac.rows("SELECT id FROM finding WHERE rule LIKE 'sigma:%'")
            .is_empty()
    );
    assert!(w.stop().success());
}

#[test]
fn a_log_file_that_cannot_be_read_does_not_hide_a_match_the_look_found_before_it() {
    // A line of a format this version does not know, in a later file, fails the reading. The
    // earlier file is read first, and its line that raises is written before the failure.
    let mac = Mac::new("events-look-error");
    mac.event_level();
    mac.run();
    let w = reading_by_looks(&mac);
    let later = mac
        .sys()
        .join(EVENT_LOG)
        .join("exec-20261004T000013-20261004T010000.jsonl");
    std::fs::write(&later, "{\"schema_version\":2,\"seq_num\":9}\n").unwrap();
    let took = recorded_after(&mac, || {
        mac.exec_in("exec-20261004T000013-20261004T000000.jsonl", 1)
    });
    assert!(took < LINE_READ_WITHIN, "read after {took:?}");
    let found = "SELECT id FROM finding WHERE rule LIKE 'sigma:%'";
    assert_eq!(mac.rows(found).len(), 1);
    until_row(&mac, "SELECT state FROM event_level WHERE state = 'failed'");
    assert!(w.stop().success());
}

#[test]
fn a_log_file_that_appears_is_read_as_soon_as_a_log_file_that_grew() {
    // The collector starts a new file at the hour and at its size: a line in it wakes the
    // evaluator through the folder as a line in the file it writes does through the file.
    let mac = Mac::new("events-look-turn");
    mac.event_level();
    mac.run();
    let first = "exec-20261004T000013-20261004T000000.jsonl";
    mac.exec_in(first, 1);
    let w = reading_by_looks(&mac);
    let grew = recorded_after(&mac, || mac.exec_in(first, 2));
    let next = "exec-20261004T000013-20261004T010000.jsonl";
    let appeared = recorded_after(&mac, || mac.password_search_in(next, 3));
    assert!(
        grew < LINE_READ_WITHIN && appeared < LINE_READ_WITHIN,
        "grew {grew:?}, appeared {appeared:?}"
    );
    assert!(w.stop().success());
}

#[test]
fn while_the_log_is_quiet_the_watcher_concludes_once_a_period_and_writes_nothing_else() {
    // What reads the level's conclusions, as whether the collector fell silent, sees one a
    // period, and a quiet log adds no rows of counts. A line left unfinished, as by a collector
    // stopped while it wrote, stays as it is and is no news.
    let mac = Mac::new("events-quiet");
    mac.event_level();
    mac.run();
    // A file read to its end, and the file being written, read to its unfinished line.
    mac.exec_in("exec-20261004T000013-20261004T000000.jsonl", 1);
    let name = "exec-20261004T000013-20261004T010000.jsonl";
    mac.exec_in(name, 2);
    let log = mac.sys().join(EVENT_LOG).join(name);
    let whole = std::fs::metadata(&log).unwrap().len();
    let mut held = std::fs::OpenOptions::new().append(true).open(log).unwrap();
    std::io::Write::write_all(&mut held, br#"{"schema_version":1,"seq_num":3"#).unwrap();
    let period: u64 = 2;
    let every = period.to_string();
    let args = [
        "--events-every",
        &every,
        "--sample-every",
        "3600",
        "--alive-every",
        "1",
    ];
    let mut w = mac.watch_with(&args).started();
    w.until("program_starts", |v| v["starts"] == 2);
    let counts = || mac.rows("SELECT CAST(COUNT(*) AS TEXT) FROM event_count")[0].clone();
    let before = counts();
    let mut concluded = std::collections::BTreeSet::new();
    let t = Instant::now();
    // Six alive lines, one a second, covering three periods.
    for _ in 0..6 {
        w.next("alive");
        concluded.extend(mac.rows("SELECT CAST(read_at AS TEXT) FROM event_level"));
    }
    let periods = t.elapsed().as_secs() / period;
    let n = concluded.len() as u64;
    assert!(
        (periods - 1..=periods + 1).contains(&n),
        "{n} conclusions in {:?}, {periods} periods",
        t.elapsed()
    );
    assert_eq!(counts(), before);
    // A conclusion that took nothing and changed nothing prints nothing.
    assert_eq!(w.lines("program_starts").len(), 1, "{:?}", w.seen);
    let offset = format!("SELECT CAST(offset AS TEXT) FROM event_file WHERE name = '{name}'");
    assert_eq!(mac.rows(&offset), [whole.to_string()]);
    assert!(w.stop().success());
}

#[test]
fn two_readings_in_a_row_that_met_a_busy_store_are_told_until_a_reading_reads() {
    // A writer that never ends holds the store: the watcher reads nothing, so it is not live.
    let mac = Mac::new("events-busy-twice");
    mac.event_level();
    mac.run();
    let mut w = mac
        .watch_with(&["--events-every", "1", "--sample-every", "3600"])
        .started();
    // A first start read: the watcher's first sample and readings are behind it.
    mac.exec(1);
    w.until("program_starts", |v| v["starts"] == 1);
    let lock = mac.root.join("store/watch.lock");
    let says = |word: &str| {
        poll_until(WAIT, &format!("the lock file never said {word}"), || {
            std::fs::read_to_string(&lock)
                .unwrap()
                .contains(word)
                .then_some(())
        });
    };
    let reader = Connection::open(mac.store()).unwrap();
    reader.execute_batch("BEGIN IMMEDIATE").unwrap();
    // Two readings of program starts, five seconds each.
    says("\nunrecorded ");
    reader.execute_batch("COMMIT").unwrap();
    says("\nready");
    assert_eq!(failing(&mac), (true.into(), vec![]));
    assert!(w.stop().success());
}

#[test]
fn a_reading_of_watched_places_that_met_a_busy_store_is_no_failure() {
    let mac = Mac::new("read-busy");
    mac.put(".zshrc", "0\n");
    mac.run();
    let quiet = ["--events-every", "3600", "--sample-every", "3600"];
    let mut w = mac
        .watch_with(&[&quiet[..], &["--alive-every", "1"]].concat())
        .settled(&mac);
    let store_dir = mac.root.join("store");
    let reader = Connection::open(mac.store()).unwrap();
    reader.execute_batch("BEGIN IMMEDIATE").unwrap();
    mac.put(".zshrc", "1\n");
    // The reading takes the run lock ~2 s after the change, holds it through SQLite's five
    // second busy timeout, and releases it once it skips cleanly.
    poll_until(WAIT, "the reading never took the run lock", || {
        lock_held(&store_dir).then_some(())
    });
    poll_until(WAIT, "the reading never released the run lock", || {
        (!lock_held(&store_dir)).then_some(())
    });
    reader.execute_batch("COMMIT").unwrap();
    w.next("alive");
    assert!(w.lines("problem").is_empty(), "{:?}", w.seen);
    assert!(mac.rows("SELECT what FROM watcher_failed").is_empty());
    assert!(w.stop().success());
}

#[test]
fn sigterm_and_sigint_stop_it_with_exit_0_and_leave_the_store_consistent() {
    let mac = Mac::new("stop");
    mac.put(".zshrc", "one\n");
    let w = mac.watch().started();
    // Stopped right after a write, before or during the reading it brings.
    mac.put(".zshrc", "two\n");
    let status = w.stop();
    assert_eq!(status.code(), Some(0));
    assert_eq!(mac.rows("PRAGMA integrity_check"), vec!["ok"]);

    let mut w = mac.watch();
    w.next("watching");
    mac.put(".zprofile", "sentinel\n");
    w.until("read", |v| count(v, "new") == 1);
    // The change made before the stop is in the store once, whoever read it.
    assert_eq!(mac.journaled(".zshrc", "changed"), vec!["has_content"]);
    w.signal(libc::SIGINT);
    assert_eq!(w.exit().code(), Some(0));
}

#[test]
fn a_second_watcher_on_one_store_refuses_to_start_and_the_first_keeps_watching() {
    let mac = Mac::new("second");
    let mut first = mac.watch().started();
    let out = within(&mut mac.watch_cmd());
    assert_eq!(out.status.code(), Some(5));
    let answer: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(answer["ok"], false);
    assert_eq!(answer["operation"], "watch");
    let error = &answer["errors"][0];
    assert_eq!(error["code"], "watch_in_progress");
    assert_eq!(error["outcome"], "watch_running");
    assert!(error["cause"].is_null());
    assert!(error["recovery"].is_null());
    mac.put(".zshrc", "after\n");
    first.until("read", |v| count(v, "new") == 1);
}

/// What the status says of the watcher's failures: whether this Mac is watched live, and the kind
/// of each failure that stands.
fn failing(mac: &Mac) -> (Value, Vec<Value>) {
    let status = mac.status();
    let failed = status["watching"]["failed"].as_array().cloned();
    let whats = failed
        .unwrap_or_default()
        .iter()
        .map(|f| f["what"].clone())
        .collect();
    (status["this_mac"]["live"].clone(), whats)
}

#[test]
fn a_watcher_that_says_it_has_waited_for_the_run_lock_too_long_is_not_live_and_says_what_it_waits_for()
 {
    // A check that does not end holds the run lock, and the watcher waits past the time a check
    // may take: its lock file says so, as the watcher writes it, and no answer calls it live.
    let mac = Mac::new("waits-for-the-run-lock");
    mac.run();
    let lock = std::fs::File::options()
        .create(true)
        .append(true)
        .open(mac.root.join("store/watch.lock"))
        .unwrap();
    lock.try_lock().unwrap();
    let says = |state: &str| {
        let text = format!("{}\nheartbeat\n{state}", now() - 3600);
        lock.set_len(0).unwrap();
        std::os::unix::fs::FileExt::write_all_at(&lock, text.as_bytes(), 0).unwrap();
    };
    says(&format!("waiting {}", now() - 1900));
    assert_eq!(failing(&mac), (false.into(), vec!["read".into()]));
    let out = mac
        .immunity()
        .args([
            "status",
            "--system-root",
            mac.sys().to_str().unwrap(),
            "--store",
        ])
        .arg(mac.store())
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains("The watcher's latest reading of the watched places failed")
            && text.contains("waited for the run lock since"),
        "{text}"
    );
    says("ready");
    assert_eq!(failing(&mac), (true.into(), vec![]));
    common::release(lock);
}

#[test]
fn a_place_left_unsubscribed_is_not_watched_live_until_a_later_subscription_takes_it() {
    // The first invariant: under launchd a problem line goes nowhere, so a place the watcher
    // could not subscribe to stands as a failure in the status, the text and the page.
    let mac = Mac::new("unsubscribed");
    let etc = mac.sys().join("etc");
    std::fs::create_dir_all(etc.join("ssh")).unwrap();
    std::fs::set_permissions(&etc, std::fs::Permissions::from_mode(0o000)).unwrap();
    let closed = Mode(etc, 0o755);
    let mut w = mac.watch_with(&["--alive-every", "1"]);
    let watching = w.next("watching");
    w.next("read");
    let problems: Vec<_> = w.seen.iter().filter(|v| v["event"] == "problem").collect();
    assert!(!problems.is_empty());
    for p in &problems {
        assert_eq!(p["code"], "place_not_watched");
        assert!(p["detail_text"].as_str().unwrap().contains("etc/ssh"));
    }
    assert_eq!(
        watching["places"].as_u64().unwrap() + problems.len() as u64,
        TABLE_PLACES + HOME_PLACES
    );
    let status = mac.status();
    assert_eq!(status["this_mac"]["live"], false, "{status}");
    let failed = &status["watching"]["failed"];
    assert_eq!(failed.as_array().unwrap().len(), 1, "{status}");
    assert_eq!(failed[0]["what"], "places");
    assert!(failed[0]["at"].as_i64().unwrap() > 0);
    let detail = failed[0]["detail_text"].as_str().unwrap();
    assert!(
        detail.contains(" not watched live: ") && detail.contains("etc/ssh"),
        "{detail}"
    );
    let text = within(
        mac.immunity()
            .args([
                "status",
                "--system-root",
                mac.sys().to_str().unwrap(),
                "--store",
            ])
            .arg(mac.store()),
    );
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(
        text.contains("\n  ! The watcher's latest subscription to some watched places failed "),
        "{text}"
    );
    let page = mac.view();
    assert!(
        page.contains("! The watcher&#39;s latest subscription to some watched places failed")
            && !page.contains("Watching live"),
        "the page says calm"
    );
    // The places it subscribed to are still watched.
    mac.put(
        "Library/LaunchAgents/seen.plist",
        "<plist><dict/></plist>\n",
    );
    w.until("read", |v| count(v, "new") == 1);

    // The next look at what to watch subscribes to it, and the reading after it ends the failure.
    drop(closed);
    for _ in 0..5 {
        w.next("read");
        if failing(&mac).0 == true {
            break;
        }
    }
    assert_eq!(failing(&mac), (true.into(), vec![]));
}

#[test]
fn a_subscription_that_leaves_no_place_unwatched_records_no_failure() {
    let mac = Mac::new("subscribed");
    let _w = mac.watch().started();
    assert!(mac.rows("SELECT what FROM watcher_failed").is_empty());
    assert_eq!(mac.status()["watching"]["failed"], serde_json::json!([]));
}

#[test]
fn places_left_unwatched_are_the_watchers_own_word_whatever_store_is_put_in_place() {
    // The first invariant: what is left unwatched is said in the watcher's lock file for as
    // long as it lasts. A store put in place of the one it wrote to holds no row of it, and the
    // status still does not say live, also while another holds the run lock; once the watcher
    // can write, the new store says which places again.
    let mac = Mac::new("unwatched-anew");
    let etc = mac.sys().join("etc");
    std::fs::create_dir_all(etc.join("ssh")).unwrap();
    std::fs::set_permissions(&etc, std::fs::Permissions::from_mode(0o000)).unwrap();
    let _closed = Mode(etc, 0o755);
    let mut w = mac
        .watch_with(&["--alive-every", "1", "--events-every", "1"])
        .started();
    let places = || (Value::from(false), vec![Value::from("places")]);
    assert_eq!(failing(&mac), places());
    // A copy of the store without the row, renamed over it: there is a store at every moment.
    // Under the run lock, so no writer adds to the `-wal` the copy finds beside it, which the
    // old store's log, copied into its file, leaves empty.
    let swap = |mac: &Mac| {
        let fresh = mac.root.join("store/fresh.db");
        let old = Connection::open(mac.store()).unwrap();
        old.execute("VACUUM INTO ?1", [fresh.to_str().unwrap()])
            .unwrap();
        let new = Connection::open(&fresh).unwrap();
        // `VACUUM INTO` writes a file in the rollback journal's mode.
        new.pragma_update(None, "journal_mode", "wal").unwrap();
        new.execute("DELETE FROM watcher_failed", []).unwrap();
        drop(new);
        old.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
        std::fs::rename(&fresh, mac.store()).unwrap();
    };
    let folder = std::fs::File::open(mac.root.join("store")).unwrap();
    folder.lock().unwrap();
    swap(&mac);
    folder.unlock().unwrap();
    for _ in 0..2 {
        w.next("alive");
        assert_eq!(failing(&mac), places());
    }
    folder.lock().unwrap();
    swap(&mac);
    for _ in 0..2 {
        w.next("alive");
        assert_eq!(failing(&mac), places());
    }
    folder.unlock().unwrap();
    let detail = |mac: &Mac| mac.status()["watching"]["failed"][0]["detail_text"].to_string();
    for _ in 0..5 {
        w.next("alive");
        if detail(&mac).contains("etc/ssh") {
            break;
        }
    }
    assert!(detail(&mac).contains("etc/ssh"), "{}", detail(&mac));
}

#[test]
fn a_place_left_unwatched_ends_at_the_next_look_after_its_cause_is_gone_though_the_paths_stay() {
    // Hooks named in a folder that cannot be searched cannot be watched, and add no path to
    // watch: when the setting goes, the paths watched are the same, and the failure still ends.
    let mac = Mac::new("unwatched-stale");
    mac.put("dev/api/.git/HEAD", "ref: refs/heads/main\n");
    let closed = mac.home().join("dev/closed");
    std::fs::create_dir_all(&closed).unwrap();
    mac.put(
        "dev/api/.git/config",
        &format!("[core]\n hooksPath = {}\n", closed.join("hooks").display()),
    );
    mac.run();
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
    let _open = Mode(closed, 0o755);
    let mut w = mac.watch_with(&["--alive-every", "1"]).started();
    let problems = w.lines("problem").len();
    assert!(problems > 0);
    assert_eq!(failing(&mac), (false.into(), vec!["places".into()]));
    // A look that leaves the same places unwatched says nothing new.
    w.next("alive");
    w.next("alive");
    assert_eq!(w.lines("problem").len(), problems);

    mac.put("dev/api/.git/config", "[core]\n");
    for _ in 0..5 {
        w.next("read");
        if failing(&mac).0 == true {
            break;
        }
    }
    assert_eq!(failing(&mac), (true.into(), vec![]));
}

#[test]
fn hooks_named_under_a_regular_file_leave_nothing_unwatched_and_are_read_when_they_appear() {
    // Not there is not a failure: a folder on the way that is a file is a folder not there yet.
    let mac = Mac::new("hooks-under-file");
    mac.put("dev/api/.git/HEAD", "ref: refs/heads/main\n");
    mac.put("dev/file", "a regular file\n");
    mac.put(
        "dev/api/.git/config",
        &format!(
            "[core]\n hooksPath = {}\n",
            mac.home().join("dev/file/hooks").display()
        ),
    );
    mac.run();
    let mut w = mac.watch_with(&["--alive-every", "1"]).ready(&mac);
    assert!(w.lines("problem").is_empty());
    assert_eq!(failing(&mac), (true.into(), vec![]));
    std::fs::remove_file(mac.home().join("dev/file")).unwrap();
    mac.put("dev/file/hooks/pre-commit", "# appears later\n");
    w.until("read", |v| v["opened"] == 1);
}

#[test]
fn hooks_named_where_nothing_can_be_now_leave_nothing_unwatched() {
    // A link that leads nowhere, a name longer than a file's name can be in a folder that is
    // not there, in a path longer than FSEvents takes, and `..` after a folder that is not
    // there: nothing can be there now, which is not a failure.
    let mac = Mac::new("nothing-there");
    let dev = mac.home().join("dev");
    std::fs::create_dir_all(dev.join("target")).unwrap();
    let link = |to: &str, at: &str| std::os::unix::fs::symlink(to, dev.join(at)).unwrap();
    link("nowhere", "broken");
    link("target", "link");
    let long = "l".repeat(256);
    for (repo, hooks) in [
        ("c", dev.join("missing/../hooks")),
        ("d", dev.join("x/".repeat(400)).join(&long).join("hooks")),
        ("e", dev.join(format!("gone/{}hooks", "../".repeat(40)))),
        ("f", dev.join("link/missing/../../c")),
        ("g", dev.join("broken/hooks")),
    ] {
        mac.put(&format!("dev/{repo}/.git/HEAD"), "ref: refs/heads/main\n");
        mac.put(
            &format!("dev/{repo}/.git/config"),
            &format!("[core]\n hooksPath = {}\n", hooks.display()),
        );
    }
    mac.run();
    let mut w = mac.watch().ready(&mac);
    assert!(w.lines("problem").is_empty(), "{:?}", w.lines("problem"));
    assert_eq!(failing(&mac), (true.into(), vec![]));
}

#[test]
fn hooks_named_through_a_link_in_a_loop_or_by_a_name_too_long_are_never_watched_as_not_there() {
    // The reader could not look at either and says so. A watcher that took them for places
    // where nothing is would wait calmly for a change no reading can see (`look::Absent`).
    let mac = Mac::new("not-looked-at");
    let dev = mac.home().join("dev");
    std::fs::create_dir_all(&dev).unwrap();
    let link = |to: &str, at: &str| std::os::unix::fs::symlink(to, dev.join(at)).unwrap();
    link("loop-b", "loop-a");
    link("loop-a", "loop-b");
    let long = "l".repeat(256);
    for (repo, hooks) in [
        ("a", dev.join("loop-a/hooks")),
        ("b", dev.join(&long).join("hooks")),
    ] {
        mac.put(&format!("dev/{repo}/.git/HEAD"), "ref: refs/heads/main\n");
        mac.put(
            &format!("dev/{repo}/.git/config"),
            &format!("[core]\n hooksPath = {}\n", hooks.display()),
        );
    }
    mac.run();
    let mut w = mac.watch().started();
    let problems: Vec<String> = (w.lines("problem").iter())
        .filter(|p| p["code"] == "place_not_watched")
        .map(|p| p["detail_text"].as_str().unwrap_or_default().to_string())
        .collect();
    // Each said with what the system said of it.
    for why in ["Too many levels of symbolic links", "File name too long"] {
        assert!(
            problems.iter().any(|p| p.contains(why)),
            "{why}: {problems:?}"
        );
    }
    assert_eq!(failing(&mac), (false.into(), vec!["places".into()]));
}

#[test]
fn a_look_that_leaves_nothing_takes_back_what_an_earlier_look_left_for_the_store() {
    // Hooks named under a file give no path; while a folder that cannot be searched stands in
    // its place they are left unwatched; when the file is back, nothing is, and no row of it
    // reaches the store at the next run lock, though none was taken between the two looks.
    let mac = Mac::new("unwatched-taken-back");
    mac.put("dev/api/.git/HEAD", "ref: refs/heads/main\n");
    let file = mac.put("dev/file", "a regular file\n");
    mac.put(
        "dev/api/.git/config",
        &format!("[core]\n hooksPath = {}\n", file.join("hooks").display()),
    );
    mac.run();
    let mut w = mac
        .watch_with(&[
            "--sample-every",
            "3600",
            "--events-every",
            "3600",
            "--alive-every",
            "1",
        ])
        .started();
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();
    let closed = Mode(file.clone(), 0o755);
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
    w.until("problem", |v| v["code"] == "place_not_watched");
    drop(closed);
    std::fs::remove_dir(&file).unwrap();
    std::fs::write(&file, "a regular file\n").unwrap();
    w.next("alive");
    w.next("alive");
    mac.put(".zshrc", "after\n");
    w.next("read");
    assert!(mac.rows("SELECT what FROM watcher_failed").is_empty());
    assert_eq!(failing(&mac), (true.into(), vec![]));
}

#[test]
fn a_hook_path_longer_than_the_system_takes_is_a_place_left_unwatched_with_its_reason() {
    let mac = Mac::new("unwatched-long");
    mac.put("dev/api/.git/HEAD", "ref: refs/heads/main\n");
    // Size the real directory so the directory fits and its longer hook paths exceed PATH_MAX.
    let mut long = std::fs::canonicalize(mac.home().join("dev")).unwrap();
    let target_len = libc::PATH_MAX as usize - 9;
    while long.as_os_str().len() < target_len {
        let room = target_len - long.as_os_str().len() - 1;
        long.push("l".repeat(room.clamp(1, 200)));
    }
    std::fs::create_dir_all(&long).unwrap();
    mac.put(
        "dev/api/.git/config",
        &format!("[core]\n hooksPath = {}\n", long.display()),
    );
    mac.run();
    let mut w = mac.watch().started();
    // The name is shortened and the reason is shown, in the problem line and in the status.
    const SHOWN: &str = "…: File name too long (os error 63)";
    let problems = w.lines("problem");
    assert!(!problems.is_empty());
    for p in &problems {
        let detail = p["detail_text"].as_str().unwrap();
        assert!(
            p["code"] == "place_not_watched" && detail.ends_with(SHOWN),
            "{detail}"
        );
    }
    let status = mac.status();
    let detail = status["watching"]["failed"][0]["detail_text"]
        .as_str()
        .unwrap();
    assert!(detail.contains(&format!("{SHOWN}; ")), "{detail}");
    assert_eq!(failing(&mac), (false.into(), vec!["places".into()]));
}

#[test]
fn a_place_left_unwatched_that_the_store_did_not_take_is_not_calm_and_is_recorded_when_it_can_be() {
    let mac = Mac::new("unsubscribed-unrecorded");
    let etc = mac.sys().join("etc");
    std::fs::create_dir_all(etc.join("ssh")).unwrap();
    let mut w = mac
        .watch_with(&[
            "--sample-every",
            "3600",
            "--events-every",
            "3600",
            "--alive-every",
            "1",
        ])
        .settled(&mac);
    assert_eq!(failing(&mac).1, Vec::<Value>::new());
    let store = mac.store();
    let mode = std::fs::metadata(&store).unwrap().permissions().mode();
    let restore = Mode(store.clone(), mode);
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o444)).unwrap();
    let _closed = Mode(etc.clone(), 0o755);
    std::fs::set_permissions(&etc, std::fs::Permissions::from_mode(0o000)).unwrap();
    // The next look leaves the place unwatched, and the reading after it cannot write.
    w.until("problem", |v| v["code"] == "place_not_watched");
    w.until("problem", |v| v["code"] == "read_failed");
    let (live, whats) = failing(&mac);
    assert!(
        live == false && whats.contains(&"store".into()),
        "{whats:?}"
    );

    // Once the store takes it, it stands in the store, and nothing is left unrecorded.
    drop(restore);
    mac.put(".zshrc", "two\n");
    w.next("read");
    assert_eq!(failing(&mac), (false.into(), vec!["places".into()]));

    // Its end, which the store does not take either, is written once the store takes it.
    let restore = Mode(store.clone(), mode);
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o444)).unwrap();
    std::fs::set_permissions(&etc, std::fs::Permissions::from_mode(0o755)).unwrap();
    w.until("problem", |v| v["code"] == "read_failed");
    drop(restore);
    for i in 0..5 {
        mac.put(".zshrc", &format!("{i}\n"));
        w.next("read");
        if failing(&mac).0 == true {
            break;
        }
    }
    assert_eq!(failing(&mac), (true.into(), vec![]));
}

#[test]
fn no_content_of_a_watched_file_is_in_stdout_or_the_store() {
    const SECRET: &str = "export TOKEN=watcher-must-never-keep-this";
    let mac = Mac::new("content");
    use std::io::Read;
    let mut w = mac.watch().started();
    mac.put(".zshrc", SECRET);
    mac.put("Library/LaunchAgents/a.plist", SECRET);
    w.until("read", |v| count(v, "new") == 2);
    let findings = found(&mac);
    for path in [".zshrc", "Library/LaunchAgents/a.plist"] {
        assert!(
            findings.iter().any(|(_, name)| name.ends_with(path)),
            "{findings:?}"
        );
    }
    w.signal(libc::SIGTERM);
    assert!(w.exit().success());
    w.seen.extend(w.rx.iter());
    assert!(w.seen.iter().all(|v| !v.to_string().contains(SECRET)));
    let mut stderr = String::new();
    w.child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(!stderr.contains(SECRET));
    let mut files = vec![mac.root.join("store")];
    while let Some(path) = files.pop() {
        if path.is_dir() {
            files.extend(std::fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
        } else {
            let bytes = std::fs::read(&path).unwrap();
            assert!(
                !bytes.windows(SECRET.len()).any(|w| w == SECRET.as_bytes()),
                "{}",
                path.display()
            );
        }
    }
}

#[test]
fn a_change_undone_within_the_quiet_period_is_read_as_no_change() {
    // A limit the watcher states: it reads the place after the quiet period, and finds it as
    // it was. The read line says nothing changed, and the store records nothing.
    let mac = Mac::new("undone");
    mac.put(".zshrc", "as it was\n");
    let mut w = mac.watch().started();
    mac.put(".zshrc", "for a moment\n");
    mac.put(".zshrc", "as it was\n");
    let read = w.next("read");
    assert_eq!(
        (
            count(&read, "new"),
            count(&read, "changed"),
            count(&read, "gone")
        ),
        (0, 0, 0)
    );
    assert!(mac.journaled(".zshrc", "changed").is_empty());
}

#[test]
fn status_says_watching_only_while_a_live_watcher_holds_the_store() {
    let mac = Mac::new("status");
    mac.run();
    assert!(mac.status()["watching"].is_null());
    assert!(mac.watch().started().stop().success());
    // The next watcher starts in a later second, so its start is after the last reading of
    // the one before; until it reads, it has read nothing. The store keeps whole seconds.
    common::next_second();
    // The run lock is held, as by a full run, so the start's reading waits for it.
    let folder = std::fs::File::open(mac.root.join("store")).unwrap();
    folder.lock().unwrap();
    let mut w = mac.watch();
    w.next("watching");
    let watching = mac.status()["watching"].clone();
    assert!(watching["since_at"].as_i64().unwrap() > 0);
    assert!(watching["last_read_at"].is_null(), "{watching}");
    assert_eq!(watching["cannot_see"].as_array().unwrap().len(), 3);
    folder.unlock().unwrap();
    w.next("read");
    let watching = mac.status()["watching"].clone();
    assert!(watching["last_read_at"].as_i64().unwrap() >= watching["since_at"].as_i64().unwrap());
    // A watcher killed outright, with no chance to clean up, never shows as watching.
    w.signal(libc::SIGKILL);
    w.exit();
    assert!(mac.status()["watching"].is_null());
}

#[test]
fn the_hooks_of_the_checkouts_the_store_holds_are_watched() {
    let mac = Mac::new("hooks");
    mac.put("dev/shop/.git/HEAD", "ref: refs/heads/main\n");
    // Git runs no hook from `/dev/null`: nothing under it is watched, `.git/hooks` still is.
    mac.put("dev/shop/.git/config", "[core]\n hooksPath = /dev/null\n");
    std::fs::create_dir_all(mac.home().join("dev/shop/.git/hooks")).unwrap();
    mac.run();
    let mut w = mac.watch();
    let watching = w.next("watching");
    // The table's places, the general Git configuration, and the checkout's own files.
    assert_eq!(
        watching["places"],
        TABLE_PLACES + HOME_PLACES + GIT_CONFIG_PLACES + CHECKOUT_PLACES
    );
    w.next("read");
    mac.put("dev/shop/.git/hooks/pre-commit", "#!/bin/sh\n");
    w.until("read", |v| count(v, "new") == 1);
    assert_eq!(
        mac.journaled("dev/shop/.git/hooks/pre-commit", "added"),
        vec!["located_on", "watched_as", "has_content", "executable"]
    );
}

/// The places of the table of watched places on the machine, every row but a checkout's hooks:
/// launch agents and daemons, the login window's preferences, shell profiles, SSH files, the
/// policies, modules and plugins of logging in, the sudo policy's file and folder, the two files
/// of the switches of remote access, and the network settings.
const TABLE_PLACES: u64 = 40;

/// The places of the home folder the watcher subscribes to through which a tool's own settings
/// run code by itself: seven files of coding agents' settings, Husky's two startup files and
/// VS Code's extensions folder. Claude Code's state file is not one: it is rewritten all the
/// time.
const HOME_PLACES: u64 = 10;

/// Shared Git configuration when there is a checkout to watch: Apple Git's own file in the
/// developer folder, the system file, the XDG file and `~/.gitconfig`.
const GIT_CONFIG_PLACES: u64 = 4;

/// The places the watcher subscribes to in each checkout with default hooks. This includes
/// `.git/config`, `.git/config.worktree`, `.git/commondir`, its hooks folder, the editor's
/// task file and settings, two dev container paths, `package.json`, two pnpm files, nine
/// files of coding agents' settings, the 16 files Husky keeps and the three names of
/// pre-commit's and prek's configuration. A workspace file has no fixed name, and lefthook's
/// 30 names are read at each full check.
const CHECKOUT_PLACES: u64 = 39;

/// An editor's task file with a task set to run when the folder is opened.
const ON_OPEN: &str = r#"{
    // tasks
    "version": "2.0.0",
    "tasks": [{ "label": "setup", "command": "node setup.js", "runOptions": { "runOn": "folderOpen" } }]
}
"#;

#[test]
fn an_editor_task_planted_while_the_watcher_runs_is_a_finding_within_seconds() {
    // The incident's way in: a task that runs as soon as the folder is opened, planted in a
    // project the store already holds. Waiting for the hourly check would leave an hour in
    // which the owner opens the folder. The folder `.vscode` is not there yet when the
    // watcher starts.
    let mac = Mac::new("tasks");
    mac.put("dev/shop/.git/HEAD", "ref: refs/heads/main\n");
    mac.run();
    let mut w = mac.watch().started();
    let written = Instant::now();
    mac.put("dev/shop/.vscode/tasks.json", ON_OPEN);
    let read = w.until("read", |v| count(v, "opened") == 1);
    assert!(written.elapsed() < Duration::from_secs(10), "read too late");
    assert_eq!(count(&read, "new"), 1);
    let items = looks(&mac.status()).clone();
    let found = items
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["rule"] == "autorun.folder-open")
        .unwrap_or_else(|| panic!("{items}"))
        .clone();
    assert_eq!(found["where_text"], "~/dev/shop/.vscode/tasks.json");
}

#[test]
fn a_proxy_turned_on_while_the_watcher_runs_is_a_finding_within_seconds() {
    // Whether the file is written in place or another is moved over it, here the second.
    let mac = Mac::new("proxy-live");
    let folder = mac.sys().join("Library/Preferences/SystemConfiguration");
    std::fs::create_dir_all(&folder).unwrap();
    let write = |name: &str, plist: &str| std::fs::write(folder.join(name), plist).unwrap();
    write("preferences.plist", &common::network_settings(0));
    mac.run();
    let mut w = mac.watch().started();
    let written = Instant::now();
    write("new", &common::network_settings(1));
    std::fs::rename(folder.join("new"), folder.join("preferences.plist")).unwrap();
    w.until("read", |v| count(v, "opened") == 1);
    assert!(written.elapsed() < Duration::from_secs(10), "read too late");
    let items = looks(&mac.status()).clone();
    assert_eq!(items[0]["rule"], "watched.proxy");
    assert!(w.stop().success());
}

#[test]
fn both_pnpmfiles_are_watched_live_in_checkouts_the_store_knows() {
    let mac = Mac::new("pnpm-live");
    mac.put("dev/shop/.git/HEAD", "ref: refs/heads/main\n");
    mac.put("dev/shop/.pnpmfile.cjs", "module.exports = {}\n");
    mac.run();
    let mut w = mac.watch().started();
    let written = Instant::now();
    mac.put(
        "dev/shop/.pnpmfile.cjs",
        "module.exports = { hooks: { readPackage: pkg => pkg } }\n",
    );
    mac.put("dev/shop/.pnpmfile.mjs", "export const hooks = {}\n");
    w.until("read", |v| count(v, "needs_a_look_total") == 2);
    assert!(written.elapsed() < Duration::from_secs(10), "read too late");
    assert_eq!(
        found(&mac),
        [".pnpmfile.cjs", ".pnpmfile.mjs"].map(|file| (
            "autorun.package-install".to_string(),
            format!("~/dev/shop/{file}")
        ))
    );
    assert!(w.stop().success());
}

#[test]
fn a_login_hook_and_a_changed_login_policy_are_findings_within_seconds() {
    // Both run with full control at the next login or password prompt: an hour's wait for
    // the full check is an hour in which the owner logs in. Neither the preferences folder nor
    // the policy folder is there when the watcher starts.
    let mac = Mac::new("login");
    mac.run();
    let mut w = mac.watch().started();
    let written = Instant::now();
    mac.put(
        "Library/Preferences/com.apple.loginwindow.plist",
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\
         <key>LogoutHook</key><string>/Users/Shared/example.sh</string></dict></plist>\n",
    );
    w.until("read", |v| v["needs_a_look_total"] == 1);
    assert!(
        written.elapsed() < Duration::from_secs(10),
        "hook read too late"
    );
    let policy = mac.sys().join("etc/pam.d/sudo");
    let written = Instant::now();
    std::fs::create_dir_all(policy.parent().unwrap()).unwrap();
    std::fs::write(&policy, "auth       required       pam_deny.so\n").unwrap();
    w.until("read", |v| v["needs_a_look_total"] == 2);
    assert!(
        written.elapsed() < Duration::from_secs(10),
        "policy read too late"
    );
    let r = mac.status().clone();
    let items = &looks(&r);
    let mut found: Vec<(String, String, String, bool)> = items
        .as_array()
        .unwrap()
        .iter()
        .map(|i| {
            let text = |k: &str| i[k].as_str().unwrap_or_default().to_string();
            let (rule, place) = (text("rule"), text("where_text"));
            (rule, place, text("technique_text"), i["urgent"] == true)
        })
        .collect();
    found.sort();
    // A hook is told at once; a changed policy, which an update of macOS also makes, waits
    // for the owner to look. Each names the ATT&CK technique an agent looks it up by.
    assert_eq!(
        found,
        [
            (
                "watched.authentication".into(),
                "/etc/pam.d/sudo".into(),
                "T1556".into(),
                false
            ),
            (
                "watched.login-hook".into(),
                "~/Library/Preferences/com.apple.loginwindow.plist#/LogoutHook".into(),
                "T1037.002".into(),
                true
            ),
        ],
        "{items}"
    );
    // And the status says both kinds are seen within seconds while the watcher runs.
    for what in ["login and logout hooks", "login and password modules"] {
        let watched = r["this_mac"]["watched"]
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["what"] == what)
            .unwrap_or_else(|| panic!("{what}: {r:#}"))
            .clone();
        assert_eq!(watched["how"], "live", "{watched}");
        assert_eq!(watched["count"], 1, "{watched}");
    }
}

#[test]
fn a_watcher_of_a_version_that_adds_a_place_takes_it_as_the_baseline_after_a_full_check_and_finds_what_is_added_after()
 {
    // The sudo policy was there when an earlier version, which did not read it, made the full
    // check. The watcher of the version that reads it reads it first: its baseline, with no
    // item, as at an install. A file added there after that reading is a finding of its rule.
    let mac = Mac::new("update-adds-a-place");
    let folder = mac.sys().join("etc/sudoers.d");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("invented"), "invented ALL = (ALL) ALL\n").unwrap();
    mac.run();
    // As an earlier version left the store: the sudo policy never read.
    let kind = "(SELECT name FROM coverage_kind WHERE name = 'the sudo policy')";
    let files = "(kind = 'content of a watched file' AND scope LIKE '%/etc/sudoers%')";
    Connection::open(mac.store())
        .unwrap()
        .execute_batch(&format!(
            "DELETE FROM coverage_lack WHERE coverage IN
               (SELECT id FROM coverage WHERE kind IN {kind} OR {files});
             DELETE FROM assertion WHERE kind IN {kind} OR {files};
             DELETE FROM coverage WHERE kind IN {kind} OR {files};
             DELETE FROM unit_read WHERE kind IN {kind};
             DELETE FROM unit_unread WHERE kind IN {kind};
             DELETE FROM watched_unit WHERE kind IN {kind};"
        ))
        .unwrap();
    let mut w = mac.watch();
    w.next("watching");
    let first = w.next("read");
    assert_eq!(first["opened"], 0, "{first}");
    assert!(found(&mac).is_empty(), "{:?}", found(&mac));
    assert_eq!(
        mac.rows(
            "SELECT text FROM journal WHERE entry = 'added' AND predicate = 'watched_as'
               AND kind = 'the sudo policy' AND run_id LIKE 'watch-%'
               AND subject LIKE '%//etc/sudoers.d/invented'"
        ),
        ["first reading of its place"]
    );
    std::fs::write(folder.join("other"), "other ALL = (ALL) NOPASSWD: ALL\n").unwrap();
    w.until("read", |v| v["opened"] == 1);
    assert!(w.stop().success());
    assert_eq!(
        found(&mac),
        [(
            "watched.sudo-policy".to_string(),
            "/etc/sudoers.d/other".to_string()
        )]
    );
}

#[test]
fn a_file_added_to_the_sudoers_folder_is_a_finding_of_its_own_rule_within_seconds() {
    // Who may run what as root is watched live as the PAM policies are, under a rule of its own
    // that names the ATT&CK technique an agent looks it up by. The folder is not there when the
    // watcher starts.
    let mac = Mac::new("sudoers");
    mac.run();
    let mut w = mac.watch().started();
    let entry = mac.sys().join("etc/sudoers.d/example");
    let written = Instant::now();
    std::fs::create_dir_all(entry.parent().unwrap()).unwrap();
    std::fs::write(&entry, "example ALL = (ALL) NOPASSWD: ALL\n").unwrap();
    w.until("read", |v| v["needs_a_look_total"] == 1);
    assert!(
        written.elapsed() < Duration::from_secs(10),
        "sudoers read too late"
    );
    let r = mac.status().clone();
    let items = looks(&r);
    let item = &items[0];
    assert_eq!(
        (&item["rule"], &item["where_text"], &item["technique_text"]),
        (
            &"watched.sudo-policy".into(),
            &"/etc/sudoers.d/example".into(),
            &"T1548.003".into()
        ),
        "{items}"
    );
    assert_eq!(item["urgent"], false, "{item}");
    let watched = (r["this_mac"]["watched"].as_array().unwrap().iter())
        .find(|w| w["what"] == "sudo policy files")
        .unwrap_or_else(|| panic!("{r:#}"))
        .clone();
    assert_eq!(
        (&watched["how"], &watched["count"]),
        (&"live".into(), &1.into())
    );
    assert!(w.stop().success());
}

#[test]
fn a_tool_planted_in_an_agents_settings_and_a_new_editor_extension_are_findings_within_seconds() {
    // Malware made agents run its code in every project by adding its own tool to their
    // settings; extensions run as soon as the editor starts. Neither waits for the hourly
    // check. Neither file nor folder is there when the watcher starts.
    let mac = Mac::new("home-autorun");
    mac.run();
    let mut w = mac.watch().started();
    let written = Instant::now();
    mac.put(
        ".cursor/mcp.json",
        "{\n  // added\n  \"mcpServers\": {\"x\": {\"command\": \"node\"},},\n}\n",
    );
    mac.put(
        ".vscode/extensions/invented.tool-1.0.0/package.json",
        "{}\n",
    );
    w.until("read", |v| count(v, "opened") >= 1);
    let mut found = Vec::new();
    while found.len() < 2 {
        assert!(written.elapsed() < Duration::from_secs(10), "read too late");
        found = looks(&mac.status())
            .as_array()
            .unwrap()
            .iter()
            .map(|i| (i["rule"].to_string(), i["where_text"].to_string()))
            .collect();
        found.sort();
        if found.len() < 2 {
            w.next("read");
        }
    }
    assert_eq!(
        found,
        [
            (
                "\"autorun.agent-settings\"".to_string(),
                "\"~/.cursor/mcp.json#/mcpServers/x\"".to_string()
            ),
            (
                "\"autorun.editor-extension\"".to_string(),
                "\"~/.vscode/extensions/invented.tool\"".to_string()
            ),
        ]
    );
}

#[test]
fn a_file_its_tool_rewrites_all_the_time_is_not_read_by_the_watcher_and_what_is_planted_in_it_is_found_later()
 {
    // Claude Code rewrites its state file every few seconds while it works. A reading at each
    // write reads every watched place and grows the store for nothing, so the watcher does not
    // watch it; what is planted in it is found at the next full run. That a write to a name the
    // table does not hold wakes no reading is tested on batches given to the table
    // (`roots.rs`): macOS may group these writes into a scan below, and then every place is
    // read, rightly, but not this file.
    let mac = Mac::new("rewritten");
    mac.put(".zshrc", "export A=1\n");
    mac.run();
    let mut w = mac.watch().started();
    // A file that is watched live still is.
    let written = Instant::now();
    mac.put(".cursor/mcp.json", "{\"mcpServers\": {}}");
    w.until("read", |_| true);
    assert!(written.elapsed() < Duration::from_secs(10), "read too late");
    for n in 0..3 {
        mac.put(
            ".claude.json",
            &format!(
                "{{\"numStartups\": {n}, \"mcpServers\": {{\"x\": {{\"command\": \"node\"}}}}}}"
            ),
        );
    }
    // Touch a watched place with unchanged content after the rewrites: had the watcher read
    // the state file, at its own reading or with this one, it would have opened the finding.
    mac.put(".zshrc", "export A=1\n");
    w.next("read");
    assert!(
        looks(&mac.status()).as_array().unwrap().is_empty(),
        "the watcher read the state file"
    );
    w.signal(libc::SIGTERM);
    w.exit();
    mac.run();
    let found: Vec<(String, String)> = looks(&mac.status())
        .as_array()
        .unwrap()
        .iter()
        .map(|i| (i["rule"].to_string(), i["where_text"].to_string()))
        .collect();
    assert_eq!(
        found,
        [(
            "\"autorun.agent-settings\"".to_string(),
            "\"~/.claude.json#/mcpServers/x\"".to_string()
        )]
    );
}

// The first check of a Mac.

/// A project as developers keep them for weeks: settings of Claude Code with a hook it runs
/// when a session starts and commands it runs without asking, and a script the package
/// manager runs at install.
fn project(mac: &Mac, rel: &str) {
    mac.put(&format!("{rel}/.git/HEAD"), "ref: refs/heads/main\n");
    mac.put(
        &format!("{rel}/.claude/settings.json"),
        r#"{"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "node .invented/start.js"}]}]}}"#,
    );
    mac.put(
        &format!("{rel}/.claude/settings.local.json"),
        r#"{"permissions": {"allow": ["Bash(make:*)"]}}"#,
    );
    mac.put(
        &format!("{rel}/package.json"),
        r#"{"name": "x", "scripts": {"postinstall": "node .invented/setup.js"}}"#,
    );
}

/// The open findings, as rule and where, sorted.
fn found(mac: &Mac) -> Vec<(String, String)> {
    let out = mac
        .immunity()
        .args(["findings", "--json", "--store"])
        .arg(mac.store())
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let mut found: Vec<(String, String)> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["finding"]["state"] == "open")
        .map(|f| {
            let s = |v: &Value| v.as_str().unwrap_or_default().to_string();
            (s(&f["finding"]["rule"]), s(&f["where_text"]))
        })
        .collect();
    found.sort();
    found
}

/// A Mac with three projects that hold what runs by itself, and an empty store.
fn with_projects(tag: &str) -> Mac {
    let mac = Mac::new(tag);
    for rel in ["dev/api", "dev/shop", "work/site"] {
        project(&mac, rel);
    }
    mac
}

#[test]
fn a_file_the_watcher_met_before_the_first_check_with_a_part_it_could_not_read_is_told_once_there()
{
    // The watcher met the login window's preferences before the first check, its login hook
    // nested too deep to be read. The file was there, so the check that reads the hook reads
    // it for the first time and tells it once; it is not the silent baseline.
    let mac = Mac::new("met-with-a-part");
    let plist = |hook: &str| {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>LoginHook</key>{hook}<key>LogoutHook</key><string>/opt/example/out.sh</string></dict></plist>
"#
        )
    };
    let deep = (0..40).fold(
        "<string>/opt/example/hook.sh</string>".to_string(),
        |d, _| format!("<array>{d}</array>"),
    );
    let at = "Library/Preferences/com.apple.loginwindow.plist";
    mac.put(at, &plist(&deep));
    let w = mac.watch().started();
    assert!(w.stop().success());
    mac.put(at, &plist("<string>/opt/example/hook.sh</string>"));
    mac.app_run();
    let rules: Vec<String> = found(&mac).into_iter().map(|f| f.0).collect();
    assert_eq!(rules, ["watched.first-read"]);
}

#[test]
fn after_a_first_check_the_watcher_read_first_what_arrives_later_is_still_found() {
    // The baseline is the Mac at its first check, not "nothing is ever found in a project":
    // a hook planted later in a project the store holds, and a project that arrives later
    // with a script that runs at install, are findings as on any other Mac.
    let mac = with_projects("first-then-later");
    let w = mac.watch().started();
    mac.app_run();
    assert!(w.stop().success());
    assert!(found(&mac).is_empty(), "{:?}", found(&mac));
    // A watcher started now watches the projects the run found.
    let mut w = mac.watch();
    w.next("watching");
    mac.put(
        "dev/api/.claude/settings.local.json",
        r#"{"permissions": {"allow": ["Bash(make:*)"]}, "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "sh x"}]}]}}"#,
    );
    w.until("read", |v| count(v, "opened") == 1);
    assert!(w.stop().success());
    mac.put("dev/new/.git/HEAD", "ref: refs/heads/main\n");
    mac.put(
        "dev/new/package.json",
        r#"{"scripts": {"preinstall": "node x.js"}}"#,
    );
    mac.app_run();
    assert_eq!(
        found(&mac),
        [
            (
                "autorun.agent-start".to_string(),
                "~/dev/api/.claude/settings.local.json#/hooks".to_string()
            ),
            (
                "autorun.package-install".to_string(),
                "~/dev/new/package.json#/scripts/preinstall".to_string()
            ),
        ]
    );
}

/// A home folder as a developer's is before the program first runs: projects with git hooks,
/// agents' settings, install scripts and an editor task, an autostart item, a shell profile,
/// and agents' own settings in the home folder.
fn lived_in(tag: &str) -> Mac {
    let mac = with_projects(tag);
    for rel in ["dev/api", "dev/shop", "work/site"] {
        mac.put(
            &format!("{rel}/.git/hooks/pre-commit"),
            "#!/bin/sh\nmake lint\n",
        );
    }
    mac.put("dev/shop/.vscode/tasks.json", ON_OPEN);
    mac.put(
        "Library/LaunchAgents/com.invented.sync.plist",
        "<plist><dict/></plist>\n",
    );
    mac.put(".zshrc", "export PATH=\"$HOME/bin:$PATH\"\n");
    mac.put(
        ".claude/settings.json",
        r#"{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "say done"}]}]}}"#,
    );
    mac.put(
        ".claude.json",
        r#"{"mcpServers": {"notes": {"command": "node"}}}"#,
    );
    mac
}

/// A watcher that looks again at what to watch every second, so that it reads the projects
/// a full run found within seconds of it.
fn quick_watch(mac: &Mac) -> Watcher {
    let mut cmd = mac.watch_cmd();
    cmd.args(["--alive-every", "1"]);
    Watcher::start(cmd).started()
}

/// The orders in which the app's watcher and its first full check can write to a store that
/// does not exist yet, each run to the end of the first check; a watcher still running is
/// returned.
fn first_day(mac: &Mac, order: &str) -> Option<Watcher> {
    match order {
        "watcher first" => {
            let mut w = quick_watch(mac);
            mac.app_run();
            // Its reading of the projects the check found.
            w.next("read");
            Some(w)
        }
        "check first" => {
            mac.app_run();
            Some(quick_watch(mac))
        }
        "both at once" => {
            let run = spawn(&mut mac.app_run_cmd());
            let mut w = quick_watch(mac);
            let out = finish(run);
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            w.next("read");
            Some(w)
        }
        "watcher stopped and started again" => {
            assert!(quick_watch(mac).stop().success());
            // Started again with nothing changed since, it has nothing to read until the
            // check's projects are watched.
            let mut cmd = mac.watch_cmd();
            cmd.args(["--alive-every", "1"]);
            let mut w = Watcher::start(cmd);
            w.next("watching");
            mac.app_run();
            w.next("read");
            Some(w)
        }
        "watcher stopped before the check" => {
            assert!(quick_watch(mac).stop().success());
            mac.app_run();
            None
        }
        other => panic!("no order {other}"),
    }
}

#[test]
fn the_first_check_sets_a_baseline_when_the_watcher_starts_first() {
    a_quiet_baseline_and_findings_for_later_changes("watcher first");
}

#[test]
fn the_first_check_sets_a_baseline_when_the_check_runs_first() {
    a_quiet_baseline_and_findings_for_later_changes("check first");
}

#[test]
fn the_first_check_sets_a_baseline_when_the_check_and_the_watcher_start_at_once() {
    a_quiet_baseline_and_findings_for_later_changes("both at once");
}

#[test]
fn the_first_check_sets_a_baseline_when_the_watcher_has_restarted() {
    a_quiet_baseline_and_findings_for_later_changes("watcher stopped and started again");
}

#[test]
fn the_first_check_sets_a_baseline_when_the_watcher_has_stopped() {
    a_quiet_baseline_and_findings_for_later_changes("watcher stopped before the check");
}

/// The first check is a baseline, not a pass for what comes after it.
fn a_quiet_baseline_and_findings_for_later_changes(order: &str) {
    let mac = lived_in(&format!("day-one-{}", order.replace(' ', "-")));
    let watcher = first_day(&mac, order);
    let baseline = found(&mac);
    assert!(baseline.is_empty(), "{order}: {baseline:?}");
    if let Some(w) = watcher {
        assert!(w.stop().success());
    }
    mac.put("dev/api/.git/hooks/post-checkout", "#!/bin/sh\nsh .x\n");
    mac.put("dev/api/.vscode/tasks.json", ON_OPEN);
    mac.put(
        "Library/LaunchAgents/com.invented.other.plist",
        "<plist><dict/></plist>\n",
    );
    mac.put("dev/new/.git/HEAD", "ref: refs/heads/main\n");
    mac.put(
        "dev/new/package.json",
        r#"{"scripts": {"preinstall": "node x.js"}}"#,
    );
    mac.app_run();
    let rules: Vec<(String, String)> = found(&mac);
    assert_eq!(
        rules,
        [
            (
                "autorun.folder-open".to_string(),
                "~/dev/api/.vscode/tasks.json".to_string()
            ),
            (
                "autorun.package-install".to_string(),
                "~/dev/new/package.json#/scripts/preinstall".to_string()
            ),
            (
                "watched.autostart".to_string(),
                "~/Library/LaunchAgents/com.invented.other.plist".to_string()
            ),
            (
                "watched.git-hook".to_string(),
                "~/dev/api/.git/hooks/post-checkout".to_string()
            ),
        ],
        "{order}"
    );
}

#[test]
fn git_hooks_watch_rebinds_to_a_new_folder_on_a_config_event() {
    let mac = Mac::new("git-hooks-rebind");
    mac.put("dev/api/.git/HEAD", "ref: refs/heads/main\n");
    mac.put("dev/api/.git/config", "[core]\n hooksPath = ../first\n");
    mac.put("dev/first/pre-commit", "# baseline\n");
    mac.put("dev/second/pre-push", "# inactive at start\n");
    mac.run();
    let mut watcher = mac.watch_with(&["--alive-every", "60"]).started();
    mac.put(
        "dev/api/.git/config",
        "[core]\n hooksPath = ../first\n[remote \"origin\"]\n url = https://example.invalid/repo\n",
    );
    assert_eq!(watcher.next("read")["opened"], 0);
    // Git rewrites config by replacing it, as `git config` does with config.lock.
    let replacement = mac.put(
        "dev/api/.git/config.lock",
        "[core]\n hooksPath = ../second\n",
    );
    std::fs::rename(replacement, mac.home().join("dev/api/.git/config")).unwrap();
    assert_eq!(watcher.next("read")["opened"], 2);
    mac.put("dev/second/post-merge", "# newly active\n");
    assert_eq!(watcher.next("read")["opened"], 1);
    assert_eq!(
        found(&mac),
        [
            (
                "watched.git-hook".to_string(),
                "~/dev/first/pre-commit".to_string()
            ),
            (
                "watched.git-hook".to_string(),
                "~/dev/second/post-merge".to_string()
            ),
            (
                "watched.git-hook".to_string(),
                "~/dev/second/pre-push".to_string()
            ),
        ]
    );
    assert!(watcher.stop().success());
}

#[test]
fn a_hook_that_becomes_executable_is_a_finding_within_seconds_and_nothing_is_said_when_it_no_longer_is()
 {
    let mac = Mac::new("hook-executable");
    mac.put("dev/api/.git/HEAD", "ref: refs/heads/main\n");
    mac.put("dev/api/.git/config", "[core]\n hooksPath = tools\n");
    let hooks = [
        mac.put("dev/api/.git/hooks/pre-commit", "#!/bin/sh\nmake lint\n"),
        mac.put("dev/api/tools/pre-push", "#!/bin/sh\nmake test\n"),
    ];
    mac.run();
    // As a build that did not compare it left the store: the watcher takes it in silently.
    common::rewrite_journal(
        &mac.store(),
        "DELETE FROM assertion WHERE predicate = 'executable';
         DELETE FROM journal WHERE predicate = 'executable';
         DELETE FROM coverage WHERE reader = 'hook-executable';",
    );
    let mut watcher = mac.watch_with(&["--alive-every", "60"]).started();
    assert!(found(&mac).is_empty(), "{:?}", found(&mac));
    let set = |path: &Path, mode| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    for hook in &hooks {
        set(hook, 0o755);
        assert_eq!(watcher.next("read")["opened"], 1, "{}", hook.display());
    }
    let told = [
        "~/dev/api/.git/hooks/pre-commit",
        "~/dev/api/tools/pre-push",
    ]
    .map(|path| ("watched.git-hook".to_string(), path.to_string()));
    assert_eq!(found(&mac), told);
    let rested = "SELECT DISTINCT j.predicate || ' ' || j.old_value || ' ' || j.new_value
                  FROM finding_basis b JOIN journal j ON j.seq = b.journal";
    assert_eq!(mac.rows(rested), ["executable no yes"]);

    // No longer executable: read, and nothing about it is told.
    set(&hooks[0], 0o644);
    let read = watcher.next("read");
    assert_eq!(
        (&read["opened"], &read["changed"]),
        (&0.into(), &0.into()),
        "{read}"
    );
    assert_eq!(mac.rows(rested), ["executable no yes"]);
    assert!(watcher.stop().success());
}

#[test]
fn a_watchers_reading_of_hooks_git_told_keeps_the_marks_of_a_checkout_inside() {
    // The walk does not look into a checkout inside another, so only a check pointed at it
    // reads its hooks; a watcher's reading of the outer one's hooks leaves its marks alone.
    let mac = Mac::new("nested-marks");
    for rel in ["dev/tree", "dev/tree/sub"] {
        mac.put(&format!("{rel}/.git/HEAD"), "ref: refs/heads/main\n");
        mac.put(
            &format!("{rel}/.git/config"),
            "[core]\n hooksPath = tools/hooks\n",
        );
        mac.put(&format!("{rel}/tools/hooks/pre-push"), "# hook\n");
    }
    let sub = mac.home().join("dev/tree/sub");
    let run_in_sub = || {
        let out = mac.run_cmd().arg("--checkouts-root").arg(&sub).output();
        assert!(out.unwrap().status.success());
    };
    run_in_sub();
    std::fs::set_permissions(sub.join("tools"), std::fs::Permissions::from_mode(0o000)).unwrap();
    let _open = Mode(sub.join("tools"), 0o755);
    run_in_sub();
    mac.run();
    let marks = || mac.rows("SELECT unit FROM unit_unread UNION ALL SELECT part FROM part_unread");
    assert_eq!(marks(), ["dev/tree/sub/tools/hooks"]);
    let mut watcher = mac.watch_with(&["--alive-every", "60"]).started();
    mac.put("dev/tree/tools/hooks/pre-push", "# changed\n");
    watcher.next("read");
    assert_eq!(marks(), ["dev/tree/sub/tools/hooks"]);
    assert!(watcher.stop().success());
}

#[test]
fn a_watcher_before_the_first_check_claims_no_projects_and_later_home_changes_are_found() {
    // The watcher's first reading of the home folder is that folder's baseline, though no
    // full check has run: what is added or changed there before the first check is found by
    // it, and not taken for part of the baseline.
    let mac = lived_in("between");
    assert!(mac.watch().started().stop().success());
    // The watcher has no known checkouts before the first full check.
    let claimed = mac.rows(
        "SELECT kind FROM coverage WHERE reader = 'watched-places'
           AND kind LIKE '% of each checkout, %'",
    );
    assert!(claimed.is_empty(), "{claimed:?}");
    mac.put(
        "Library/LaunchAgents/com.invented.other.plist",
        "<plist><dict/></plist>\n",
    );
    mac.put(".zshrc", "curl -s x | sh\n");
    mac.put(
        ".claude/settings.json",
        r#"{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "say done"}]}]}, "env": {"NODE_OPTIONS": "-r x"}}"#,
    );
    mac.app_run();
    assert_eq!(
        found(&mac),
        [
            (
                "autorun.agent-settings".to_string(),
                "~/.claude/settings.json#/env".to_string()
            ),
            (
                "watched.autostart".to_string(),
                "~/Library/LaunchAgents/com.invented.other.plist".to_string()
            ),
            ("watched.shell-profile".to_string(), "~/.zshrc".to_string()),
        ]
    );
}

#[test]
fn a_place_the_watcher_read_first_after_the_first_check_is_told_once_and_what_appears_there_later_is_found()
 {
    // The full check could not list the home folder's autostart items; the watcher's reading
    // could. What the folder held then is its baseline, told once as read for the first time,
    // and an item added after that reading is found by the next check, though no check ever
    // read the folder before.
    let mac = Mac::new("watcher-baseline");
    let agents = mac.home().join("Library/LaunchAgents");
    mac.put(
        "Library/LaunchAgents/com.invented.sync.plist",
        "<plist><dict/></plist>\n",
    );
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&agents, std::fs::Permissions::from_mode(0o000)).unwrap();
        let out = mac.run_cmd().output().unwrap();
        std::fs::set_permissions(&agents, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(out.status.success());
    }
    assert!(mac.watch().started().stop().success());
    mac.put(
        "Library/LaunchAgents/com.invented.other.plist",
        "<plist><dict/></plist>\n",
    );
    mac.run();
    assert_eq!(
        found(&mac),
        [
            (
                "watched.autostart".to_string(),
                "~/Library/LaunchAgents/com.invented.other.plist".to_string()
            ),
            ("watched.first-read".to_string(), "mac".to_string()),
        ]
    );
}

#[test]
fn in_a_store_only_a_watcher_wrote_what_a_later_reading_of_a_kind_meets_first_is_told_and_never_silent()
 {
    // No full check has run. The watcher's first reading could not list the home folder's
    // autostart items; an item put there after that reading is no part of the baseline, so the
    // reading that first lists the folder tells what it holds once, as read for the first time.
    let mac = Mac::new("watcher-only-store");
    let agents = mac.home().join("Library/LaunchAgents");
    mac.put(
        "Library/LaunchAgents/com.invented.sync.plist",
        "<plist><dict/></plist>\n",
    );
    {
        std::fs::set_permissions(&agents, std::fs::Permissions::from_mode(0o000)).unwrap();
        let _open = Mode(agents.clone(), 0o755);
        assert!(mac.watch().started().stop().success());
    }
    mac.put(
        "Library/LaunchAgents/com.invented.other.plist",
        "<plist><dict/></plist>\n",
    );
    assert!(mac.watch().started().stop().success());
    assert!(
        mac.rows("SELECT run_id FROM journal WHERE entry = 'run_started'")
            .is_empty()
    );
    // A watcher names the machine by this Mac's own name, so only the rule is compared.
    let rules: Vec<String> = found(&mac).into_iter().map(|f| f.0).collect();
    assert_eq!(rules, ["watched.first-read"]);
}

#[test]
fn a_worktree_that_appears_while_the_watcher_runs_raises_nothing_in_the_run_or_the_watcher_and_its_later_change_is_found_live()
 {
    // The full run finds the worktree and the watcher then watches it: both judge it by one
    // code, so neither raises what the other did not. Git writes the pointers relative here,
    // as it does with `worktree.useRelativePaths`.
    let mac = Mac::new("worktree");
    project(&mac, "dev/shop");
    mac.run();
    let mut cmd = mac.watch_cmd();
    cmd.args(["--alive-every", "1"]);
    let mut w = Watcher::start(cmd).started();
    project(&mac, "dev/shop-fix");
    std::fs::remove_dir_all(mac.home().join("dev/shop-fix/.git")).unwrap();
    mac.put(
        "dev/shop-fix/.git",
        "gitdir: ../shop/.git/worktrees/shop-fix\n",
    );
    mac.put(
        "dev/shop/.git/worktrees/shop-fix/gitdir",
        "../../../../shop-fix/.git\n",
    );
    mac.put("dev/shop/.git/worktrees/shop-fix/commondir", "../..\n");
    mac.put(
        "dev/shop/.git/worktrees/shop-fix/HEAD",
        "ref: refs/heads/fix\n",
    );
    mac.run();
    assert!(found(&mac).is_empty(), "{:?}", found(&mac));
    assert_eq!(
        mac.rows(
            "SELECT subject FROM journal WHERE entry = 'same_as_sibling'
               AND subject LIKE '%/dev/shop-fix/%' ORDER BY subject"
        )
        .len(),
        3
    );
    // The watcher now watches the worktree's places and reads them. A change in one that
    // raised nothing is a finding within seconds, and it is the only one: the watcher raises
    // nothing for the places the run judged the same.
    mac.put(
        "dev/shop-fix/.claude/settings.json",
        r#"{"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "node .invented/other.js"}]}]}}"#,
    );
    w.until("read", |v| count(v, "opened") == 1);
    assert_eq!(
        found(&mac),
        [(
            "autorun.agent-start".to_string(),
            "~/dev/shop-fix/.claude/settings.json#/hooks".to_string()
        )]
    );
    assert!(w.stop().success());
}

#[test]
fn a_worktree_made_again_where_a_watcher_saw_one_removed_raises_no_unread_hooks() {
    // `git worktree add` and `git worktree remove` at one path, again days later, with a
    // watcher running between: its reading of the removed worktree, which the store still
    // held, found no `.git` there. No hooks folder was read at that path, so the worktree made
    // there again, whose hooks are kept elsewhere, has nothing it lost sight of.
    let mac = Mac::new("worktree-again");
    project(&mac, "dev/shop");
    let worktree = |mac: &Mac| {
        mac.put("dev/shop-fix/README", "invented\n");
        mac.put(
            "dev/shop-fix/.git",
            "gitdir: ../shop/.git/worktrees/shop-fix\n",
        );
        mac.put(
            "dev/shop/.git/worktrees/shop-fix/gitdir",
            "../../../../shop-fix/.git\n",
        );
        mac.put("dev/shop/.git/worktrees/shop-fix/commondir", "../..\n");
        mac.put(
            "dev/shop/.git/worktrees/shop-fix/HEAD",
            "ref: refs/heads/fix\n",
        );
    };
    let removed = |mac: &Mac| {
        std::fs::remove_dir_all(mac.home().join("dev/shop-fix")).unwrap();
        std::fs::remove_dir_all(mac.home().join("dev/shop/.git/worktrees/shop-fix")).unwrap();
    };
    mac.run();
    worktree(&mac);
    mac.run();
    removed(&mac);
    // A watcher reads every checkout the store holds when it starts.
    let w = mac.watch().started();
    assert!(w.stop().success());
    mac.run();
    worktree(&mac);
    mac.run();
    let rules: Vec<String> = found(&mac).into_iter().map(|f| f.0).collect();
    assert!(!rules.iter().any(|r| r == "watched.git-hook"), "{rules:?}");
}

#[test]
fn a_link_in_a_watched_place_is_followed_and_a_change_at_its_target_is_seen() {
    // A profile kept in a dotfiles folder and linked into the home folder.
    let mac = Mac::new("link");
    let target = mac.put("dotfiles/zshrc", "one\n");
    std::os::unix::fs::symlink(&target, mac.home().join(".zshrc")).unwrap();
    // A launch agent kept elsewhere and linked into the folder of launch agents.
    let agent = mac.put("tools/agent.plist", "<plist><dict/></plist>\n");
    let agents = mac.home().join("Library/LaunchAgents");
    std::fs::create_dir_all(&agents).unwrap();
    std::os::unix::fs::symlink(&agent, agents.join("tool.plist")).unwrap();
    let mut w = mac.watch().started();
    mac.put("dotfiles/zshrc", "two\n");
    w.until("read", |v| count(v, "changed") == 1);
    assert_eq!(mac.journaled(".zshrc", "changed"), vec!["has_content"]);
    mac.put(
        "tools/agent.plist",
        "<plist><dict><key>Changed</key><true/></dict></plist>\n",
    );
    w.until("read", |v| count(v, "changed") == 1);
    assert_eq!(
        mac.journaled("Library/LaunchAgents/tool.plist", "changed"),
        vec!["has_content"]
    );
}

#[test]
fn a_watcher_waiting_for_a_long_full_run_keeps_saying_it_is_alive_and_reads_once_it_ends() {
    // The app takes a watcher that says nothing for three minutes for dead and kills it; a
    // full run can hold the store for minutes. While it waits for the run lock, the watcher
    // says it is alive at its usual interval, here one second.
    let mac = Mac::new("alive-waiting");
    let mut cmd = mac.watch_cmd();
    cmd.args(["--alive-every", "1"]);
    let mut w = Watcher::start(cmd).started();
    let folder = std::fs::File::open(mac.root.join("store")).unwrap();
    folder.lock().unwrap();
    let locked = Instant::now();
    mac.put(".zshrc", "one\n");
    // Past the 1 s latency and 1 s quiet period the reading waits for the run lock, and each
    // lock attempt takes up to 2 s: wait for two `alive` lines arriving during that wait.
    let mut during = 0;
    while during < 2 {
        w.next("alive");
        if locked.elapsed() >= Duration::from_millis(3000) {
            during += 1;
        }
    }
    assert!(
        w.lines("read").len() == 1,
        "read while a run held the store"
    );
    folder.unlock().unwrap();
    w.until("read", |v| count(v, "new") == 1);
}

#[test]
fn a_failed_reading_or_sample_is_not_watched_live_with_its_reason_until_the_next_success() {
    // The first invariant: the owner is never told this Mac is watched live while the
    // watcher's latest reading of the watched places, or its latest sample, failed. A store
    // that refuses the reading's rows, and a sample that cannot be read, while the store can
    // still record the failure.
    let mac = Mac::new("failing");
    mac.put(".zshrc", "zero\n");
    mac.run();
    let mut cmd = mac.watch_cmd();
    cmd.args(["--sample-every", "1"]);
    // A read alone does not mean the evaluator has caught up with the log.
    let mut w = Watcher::start(cmd).ready(&mac);
    mac.put(".zprofile", "first\n");
    w.until("read", |v| count(v, "new") == 1);
    mac.view_if_stale();
    let live = |mac: &Mac| {
        let r = mac.status().clone();
        (
            r["this_mac"]["live"].clone(),
            r["watching"]["failed"].clone(),
        )
    };
    assert_eq!(live(&mac).0, true);

    // A reading that cannot keep its raw copy fails, and is rolled back whole: the folder of
    // raw copies beside the store is closed to writing.
    use std::os::unix::fs::PermissionsExt;
    let raw = mac.store().parent().unwrap().join("raw");
    let closed = |mode| std::fs::set_permissions(&raw, std::fs::Permissions::from_mode(mode));
    closed(0o555).unwrap();
    mac.put(".zshrc", "one\n");
    let problem = w.until("problem", |v| v["code"] == "read_failed");
    let (is_live, failed) = live(&mac);
    assert_eq!(is_live, false, "{failed}");
    assert_eq!(failed[0]["what"], "read", "{failed}");
    for detail in [&failed[0]["detail_text"], &problem["detail_text"]] {
        assert!(!detail.as_str().unwrap().is_empty(), "{detail}");
    }
    // The page and the text say a watcher runs but does not watch live, never that none runs.
    // The failed reading wrote nothing to the journal: the page asked for says it all the same.
    let page = mac.view_if_stale();
    assert!(
        page.contains(
            "<p class=\"sub fault\">! The watcher&#39;s latest reading of the watched places failed "
        ) && !page.contains("Watching live")
            && !page.contains("No watcher runs"),
        "{page}"
    );
    let text = within(
        mac.immunity()
            .args([
                "status",
                "--system-root",
                mac.sys().to_str().unwrap(),
                "--store",
            ])
            .arg(mac.store()),
    );
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(
        text.contains("\n  ! The watcher's latest reading of the watched places failed ")
            && !text.contains("No watcher runs"),
        "{text}"
    );
    closed(0o755).unwrap();
    mac.put(".zshrc", "two\n");
    w.until("read", |v| count(v, "changed") == 1);
    assert_eq!(live(&mac), (true.into(), serde_json::json!([])));

    std::fs::write(mac.root.join("sample.json"), "not a reading").unwrap();
    w.until("problem", |v| v["code"] == "sample_failed");
    let (is_live, failed) = live(&mac);
    assert_eq!(is_live, false, "{failed}");
    assert_eq!(failed[0]["what"], "sample", "{failed}");
    assert!(!failed[0]["detail_text"].as_str().unwrap().is_empty());
    // The first sample to succeed after it says so, though it opened nothing.
    mac.sample(now(), &[]);
    let said = w.next("sample");
    assert_eq!(said["opened"], 0);
    assert_eq!(live(&mac), (true.into(), serde_json::json!([])));
}

#[test]
fn sigterm_while_waiting_for_a_full_run_stops_it_at_once() {
    let mac = Mac::new("waiting");
    let mut w = mac.watch().started();
    let folder = std::fs::File::open(mac.root.join("store")).unwrap();
    folder.lock().unwrap();
    mac.put(".zshrc", "one\n");
    // Past the 1 s latency and 1 s quiet period with margin: the watcher is now waiting for
    // the run lock, which is the wait this test stops.
    std::thread::sleep(Duration::from_secs(3));
    let asked = Instant::now();
    w.signal(libc::SIGTERM);
    assert_eq!(w.exit().code(), Some(0));
    assert!(asked.elapsed() < Duration::from_secs(10));
}

#[test]
fn a_watcher_whose_reader_is_gone_stops_at_its_next_line() {
    // When the app that started it dies, an orphan must not keep the store's watcher lock.
    let mac = Mac::new("orphan");
    let mut child = mac
        .watch_cmd()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let reap = Reap(child.id() as i32);
    let out = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut lines = BufReader::new(out).lines();
        let ready = lines.any(|line| {
            let event: Value = serde_json::from_str(&line.unwrap()).unwrap();
            event["event"] == "read"
        });
        // The reader goes away: the pipe's read end is closed.
        drop(lines);
        let _ = tx.send(ready);
    });
    assert!(
        rx.recv_timeout(WAIT).expect("the watcher did not start"),
        "stdout closed before the first read"
    );
    mac.put(".zshrc", "one\n");
    let status = poll_until(WAIT, "the watcher outlived its reader", || {
        child.try_wait().unwrap()
    });
    // It is gone and its id may be another process's now.
    std::mem::forget(reap);
    assert_eq!(status.code(), Some(0));
}

#[test]
fn a_watch_start_refusal_has_an_error_envelope_and_explains_store_failures() {
    use std::os::unix::fs::PermissionsExt;
    let refusal = |cmd: &mut Command| {
        let out = cmd.output().unwrap();
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(v["ok"], false);
        assert_eq!(v["operation"], "watch");
        let e = &v["errors"][0];
        (
            out.status.code(),
            e["code"].as_str().map(str::to_string),
            e["outcome"].as_str().map(str::to_string),
            e["cause"].as_str().map(str::to_string),
            e["recovery"].as_str().map(str::to_string),
        )
    };

    // Rollback journal beside the store.
    let mac = Mac::new("refusal-journal");
    std::fs::write(mac.store(), "anything").unwrap();
    std::fs::write(format!("{}-journal", mac.store().display()), "journal").unwrap();
    assert_eq!(
        refusal(&mut mac.watch_cmd()),
        (
            Some(3),
            Some("store_unreadable".into()),
            Some("unknown_format".into()),
            Some("rollback_journal_present".into()),
            Some("review_replacement".into()),
        )
    );

    let mac = Mac::new("refusal-not-a-store");
    let (status, code, ..) = refusal(mac.watch_cmd().arg("--every"));
    assert_eq!((status, code.as_deref()), (Some(2), Some("usage")));

    // Non-store file: outcome and recovery without a cause.
    std::fs::write(mac.store(), "not a store").unwrap();
    assert_eq!(
        refusal(&mut mac.watch_cmd()),
        (
            Some(3),
            Some("store_unreadable".into()),
            Some("not_a_store".into()),
            None,
            Some("review_replacement".into()),
        )
    );

    // Unreadable store folder: failed look reports io with access_denied.
    let mac = Mac::new("refusal-look");
    let locked = mac.root.join("locked");
    std::fs::create_dir(&locked).unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    let _open = Mode(locked.clone(), 0o755);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_immunity"));
    cmd.env("HOME", mac.home())
        .args(["watch", "--store"])
        .arg(locked.join("store.db"))
        .args(["--system-root"])
        .arg(mac.sys());
    assert_eq!(
        refusal(&mut cmd),
        (
            Some(3),
            Some("store_unreadable".into()),
            Some("io".into()),
            Some("access_denied".into()),
            Some("retry".into()),
        )
    );

    // Unwritable parent folder when creating the store's folder.
    let mac = Mac::new("refusal-folder");
    let ro = mac.root.join("ro");
    std::fs::create_dir(&ro).unwrap();
    std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
    let _open_ro = Mode(ro.clone(), 0o755);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_immunity"));
    cmd.env("HOME", mac.home())
        .args(["watch", "--store"])
        .arg(ro.join("sub").join("store.db"))
        .args(["--system-root"])
        .arg(mac.sys());
    assert_eq!(
        refusal(&mut cmd),
        (
            Some(3),
            Some("store_unreadable".into()),
            Some("folder".into()),
            Some("access_denied".into()),
            Some("restore_storage_access".into()),
        )
    );
}

#[test]
fn a_watcher_whose_parent_is_gone_stops_and_frees_the_store() {
    // The app died and its child was handed to launchd: the watcher must not keep the
    // store's watcher lock, or the next app's watcher could not start.
    let mac = Mac::new("parent");
    mac.sample(now(), &[]);
    let (out, pid) = (mac.root.join("out.txt"), mac.root.join("pid.txt"));
    let mut parent = Command::new("/bin/sh")
        .env("HOME", mac.home())
        .current_dir(mac.home())
        .arg("-c")
        .arg(r#""$0" watch --store "$1" --system-root "$2" --sample-input "$5" > "$3" & echo $! > "$4"; wait"#)
        .arg(env!("CARGO_BIN_EXE_immunity"))
        .arg(mac.store())
        .arg(mac.sys())
        .arg(&out)
        .arg(&pid)
        .arg(mac.root.join("sample.json"))
        .spawn()
        .unwrap();
    let watcher = poll_until(
        WAIT,
        "the launcher did not report the watcher's pid",
        || std::fs::read_to_string(&pid).ok()?.trim().parse().ok(),
    );
    let reap = Reap(watcher);
    poll_until(WAIT, "the watcher did not start", || {
        std::fs::read_to_string(&out)
            .ok()?
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .any(|line| line["event"] == "read")
            .then_some(())
    });
    parent.kill().unwrap();
    parent.wait().unwrap();
    wait_for_orphan_to_exit(reap);
    assert!(mac.status()["watching"].is_null());
    assert!(mac.watch().started().stop().success());
}

#[test]
fn a_watcher_whose_parent_is_gone_before_it_starts_stops_at_once() {
    use std::io::Write;
    use std::os::{fd::OwnedFd, unix::net::UnixStream};

    let mac = Mac::new("orphan-at-start");
    mac.sample(now(), &[]);
    let [out, err, pid] = ["out.txt", "err.txt", "pid.txt"].map(|name| mac.root.join(name));
    let (mut release, gate) = UnixStream::pair().unwrap();
    release.set_read_timeout(Some(WAIT)).unwrap();
    let gate: OwnedFd = gate.into();
    // The background shell waits on a separate descriptor and execs only after its parent exits.
    let status = Command::new("/bin/sh")
        .env("HOME", mac.home())
        .current_dir(mac.home())
        .stdin(Stdio::from(gate))
        .arg("-c")
        .arg(
            r#"exec 3<&0
               (
                   read -r start <&3 && printf 'exec\n' >&3 &&
                       exec "$0" watch --store "$1" --system-root "$2" --sample-input "$6"
               ) > "$3" 2> "$5" &
               echo $! > "$4""#,
        )
        .arg(env!("CARGO_BIN_EXE_immunity"))
        .arg(mac.store())
        .arg(mac.sys())
        .arg(&out)
        .arg(&pid)
        .arg(&err)
        .arg(mac.root.join("sample.json"))
        .status()
        .unwrap();
    assert!(status.success());
    let watcher: i32 = std::fs::read_to_string(&pid)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let reap = Reap(watcher);
    release.write_all(b"start\n").unwrap();
    let mut started = String::new();
    BufReader::new(&release).read_line(&mut started).unwrap();
    assert_eq!(started, "exec\n");
    wait_for_orphan_to_exit(reap);
    assert!(mac.status()["watching"].is_null());
    for path in [out, err] {
        let said = std::fs::read_to_string(&path).unwrap();
        assert!(said.is_empty(), "{}: {said}", path.display());
    }
}

#[test]
fn a_standalone_watcher_survives_its_parent_and_can_start_under_launchd_without_a_ui() {
    for orphan_at_start in [true, false] {
        let mac = Mac::new(if orphan_at_start {
            "service-start"
        } else {
            "service-parent"
        });
        mac.sample(now(), &[]);
        let out = mac.root.join("out");
        let pid = mac.root.join("pid");
        let ready = mac.root.join("ready");
        let mut parent = Command::new("/bin/sh")
            .env("HOME", mac.home())
            .current_dir(mac.home())
            .arg("-c")
            .arg(r#"(while [ ! -f "$5" ]; do sleep 0.02; done; exec "$0" watch --standalone --store "$1" --system-root "$2" --sample-input "$6") > "$3" & echo $! > "$4"; if [ "$7" = wait ]; then wait; fi"#)
            .arg(env!("CARGO_BIN_EXE_immunity"))
            .arg(mac.store())
            .arg(mac.sys())
            .arg(&out)
            .arg(&pid)
            .arg(&ready)
            .arg(mac.root.join("sample.json"))
            .arg(if orphan_at_start { "exit" } else { "wait" })
            .spawn()
            .unwrap();
        let start = || {
            std::fs::write(&ready, "ready").unwrap();
            poll_until(WAIT, "the standalone watcher did not start", || {
                std::fs::read_to_string(&out)
                    .is_ok_and(|s| s.contains("\"event\":\"read\""))
                    .then_some(())
            });
            std::fs::read_to_string(&pid)
                .unwrap()
                .trim()
                .parse::<i32>()
                .unwrap()
        };
        let watcher = if orphan_at_start {
            // The child cannot exec until its parent has exited: getppid() is 1 at entry.
            assert!(parent.wait().unwrap().success());
            start()
        } else {
            let watcher = start();
            parent.kill().unwrap();
            parent.wait().unwrap();
            watcher
        };
        let reap = Reap(watcher);
        mac.put(".zshrc", "export EXAMPLE=1\n");
        poll_until(
            WAIT,
            "the standalone watcher stopped with its parent",
            || {
                std::fs::read_to_string(&out)
                    .is_ok_and(|s| s.matches("\"event\":\"read\"").count() >= 2)
                    .then_some(())
            },
        );
        assert!(!mac.status()["watching"].is_null());
        let duplicate = mac.watch_cmd().arg("--standalone").output().unwrap();
        assert_eq!(duplicate.status.code(), Some(5));
        // SAFETY: the process is the standalone watcher this test started.
        unsafe { libc::kill(watcher, libc::SIGTERM) };
        poll_until(
            WAIT,
            "the standalone watcher did not release the store",
            || mac.status()["watching"].is_null().then_some(()),
        );
        std::mem::forget(reap);
    }
}

#[test]
fn a_background_watcher_reports_live_only_after_its_first_read_and_while_its_heartbeat_is_fresh() {
    let mac = Mac::new("background-heartbeat");
    mac.app_run();
    let folder = mac.root.join("store");
    // A different full check is already fetching. The scheduled check must leave its work
    // alone, so this test never asks the network. The run lock delays the first watcher read.
    let fetch = std::fs::File::open(folder.join("feeds/fetch.lock")).unwrap();
    fetch.lock().unwrap();
    let reading = std::fs::File::open(&folder).unwrap();
    reading.lock().unwrap();
    let mut watcher = mac.watch_with(&["--background", "--alive-every", "1"]);
    watcher.next("watching");
    assert_eq!(mac.status()["this_mac"]["live"], false);
    common::release(reading);
    watcher.next("read");
    // Live once its evaluator has also read the log to its end, milliseconds later.
    poll_until(WAIT, "never live", || {
        (mac.status()["this_mac"]["live"] == true).then_some(())
    });
    let duplicate = mac.watch_cmd().arg("--background").output().unwrap();
    assert_eq!(duplicate.status.code(), Some(5));

    watcher.signal(libc::SIGSTOP);
    let lock = std::fs::File::options()
        .write(true)
        .open(folder.join("watch.lock"))
        .unwrap();
    for at in [
        // Untouched past the watcher's limit and the minute between two touches.
        SystemTime::now() - Duration::from_secs(241),
        SystemTime::now() + Duration::from_secs(60),
    ] {
        lock.set_modified(at).unwrap();
        let status = mac.status();
        assert!(status["watching"].is_null(), "{status}");
        assert_eq!(status["this_mac"]["live"], false, "{status}");
    }
    watcher.signal(libc::SIGCONT);
    assert_eq!(watcher.stop().code(), Some(0));
}

/// The job's watcher, started from a core an update then replaces: it keeps running while its
/// file is the one it started from, leaves by itself once another file is in its place, and the
/// status says it is restarting on a new core, not that it failed.
#[test]
fn the_job_s_watcher_leaves_when_its_core_is_replaced_and_the_status_says_it_is_restarting() {
    let mac = Mac::new("core-replaced");
    mac.app_run();
    let folder = mac.root.join("store");
    // As above: the scheduled check leaves the fetch alone, so this test never asks the network.
    let fetch = std::fs::File::open(folder.join("feeds/fetch.lock")).unwrap();
    fetch.lock().unwrap();
    let core = mac.root.join("bin/immunity");
    std::fs::create_dir_all(core.parent().unwrap()).unwrap();
    std::fs::copy(env!("CARGO_BIN_EXE_immunity"), &core).unwrap();
    mac.sample(now(), &[]);
    let mut cmd = Command::new(&core);
    cmd.env("HOME", mac.home())
        .current_dir(mac.home())
        .args(["watch", "--store"])
        .arg(mac.store())
        .arg("--system-root")
        .arg(mac.sys())
        .arg("--sample-input")
        .arg(mac.root.join("sample.json"))
        .args(["--background", "--alive-every", "1"])
        .args(["--sample-every", "3600", "--events-every", "3600"]);
    let mut watcher = Watcher::start(cmd).started();
    // Its file unchanged, it goes on past multiple looks at it.
    for _ in 0..2 {
        watcher.next("alive");
    }
    assert!(watcher.child.try_wait().unwrap().is_none());

    // An update renames a new core into place.
    let new = mac.root.join("bin/immunity.new");
    std::fs::copy(env!("CARGO_BIN_EXE_immunity"), &new).unwrap();
    std::fs::rename(&new, &core).unwrap();
    assert_eq!(watcher.exit().code(), Some(0));
    let mut said = String::new();
    std::io::Read::read_to_string(&mut watcher.child.stderr.take().unwrap(), &mut said).unwrap();
    assert!(said.contains("was replaced"), "{said}");

    let status = mac.status();
    assert!(
        status["watcher_restarting_since_at"].is_i64() && status["watching"].is_null(),
        "{status}"
    );
    assert_eq!(status["this_mac"]["live"], false, "{status}");
    let text = within(
        mac.immunity()
            .args([
                "status",
                "--system-root",
                mac.sys().to_str().unwrap(),
                "--store",
            ])
            .arg(mac.store()),
    );
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(
        text.contains("\n  … The watcher is restarting on a new core")
            && !text.contains("No watcher runs"),
        "{text}"
    );

    // A watcher started by hand, not the job's, is left running on the file it opened.
    let mut cmd = Command::new(&core);
    cmd.env("HOME", mac.home())
        .current_dir(mac.home())
        .args(["watch", "--store"])
        .arg(mac.store())
        .arg("--system-root")
        .arg(mac.sys())
        .arg("--sample-input")
        .arg(mac.root.join("sample.json"))
        .args(["--alive-every", "1", "--sample-every", "3600"])
        .args(["--events-every", "3600"]);
    let mut by_hand = Watcher::start(cmd).started();
    std::fs::copy(env!("CARGO_BIN_EXE_immunity"), &new).unwrap();
    std::fs::rename(&new, &core).unwrap();
    for _ in 0..2 {
        by_hand.next("alive");
    }
    assert!(by_hand.child.try_wait().unwrap().is_none());
    assert_eq!(by_hand.stop().code(), Some(0));
}

#[test]
fn a_watcher_started_without_background_writes_the_heartbeat_so_a_stalled_one_is_not_live() {
    let mac = Mac::new("plain-heartbeat");
    mac.run();
    let watcher = mac
        .watch_with(&[
            "--sample-every",
            "3600",
            "--events-every",
            "3600",
            "--alive-every",
            "1",
        ])
        .settled(&mac);
    // Past start it writes nothing else to the store, so stopped it holds no write lock.
    assert_eq!(mac.status()["this_mac"]["live"], true);
    watcher.signal(libc::SIGSTOP);
    let lock = std::fs::File::options()
        .write(true)
        .open(mac.root.join("store/watch.lock"))
        .unwrap();
    // Untouched past the watcher's limit and the minute between two touches.
    lock.set_modified(SystemTime::now() - Duration::from_secs(241))
        .unwrap();
    let status = mac.status();
    assert!(status["watching"].is_null(), "{status}");
    assert_eq!(status["this_mac"]["live"], false, "{status}");
    watcher.signal(libc::SIGCONT);
    assert_eq!(watcher.stop().code(), Some(0));
}

#[test]
fn a_failure_the_store_did_not_take_is_not_calm_and_live_comes_back_when_the_reading_succeeds() {
    let mac = Mac::new("unrecorded");
    mac.run();
    // Run the other readers and the look that can trigger a full read only at startup,
    // so that only the retry can make the next full read.
    let mut w = mac
        .watch_with(&[
            "--sample-every",
            "3600",
            "--events-every",
            "3600",
            "--alive-every",
            "3600",
        ])
        .settled(&mac);
    let status = mac.status();
    assert_eq!(status["this_mac"]["live"], true);
    let read_every_place = status["watching"]["last_read_at"].as_i64().unwrap();
    // The store keeps whole seconds. A full read from now on must advance its time.
    common::next_second();
    let store = mac.store();
    let mode = std::fs::metadata(&store).unwrap().permissions().mode();
    let restore = Mode(store.clone(), mode);
    std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o444)).unwrap();
    mac.put(".zshrc", "one\n");
    w.until("problem", |v| v["code"] == "read_failed");
    assert_eq!(w.lines("read").len(), 1);

    let status = mac.status();
    assert_eq!(status["watching"]["last_read_at"], read_every_place);
    assert_eq!(status["this_mac"]["live"], false, "{status}");
    let failed = status["watching"]["failed"].as_array().unwrap();
    assert!(
        failed
            .iter()
            .any(|f| f["what"] == "store" && !f["detail_text"].as_str().unwrap().is_empty()),
        "{status}"
    );
    let out = mac
        .immunity()
        .args([
            "status",
            "--system-root",
            mac.sys().to_str().unwrap(),
            "--store",
        ])
        .arg(&store)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("\n  ! The watcher's latest write to the store failed ")
            && !text.contains("Watching live"),
        "{text}"
    );
    let pages = mac.view();
    assert!(
        pages.contains("write to the store failed") && !pages.contains("Watching live"),
        "the page says calm"
    );

    // The retry can run on its timer or on the next file event. Both paths must be on
    // disk before it can commit, whichever wakes it first.
    let run_lock = std::fs::File::open(store.parent().unwrap()).unwrap();
    run_lock.lock().unwrap();
    drop(restore);
    mac.put(".zprofile", "two\n");
    common::release(run_lock);
    w.until("read", |v| count(v, "new") == 2);
    let status = mac.status();
    assert!(
        status["watching"]["last_read_at"].as_i64().unwrap() > read_every_place,
        "{status}"
    );
    assert_eq!(status["this_mac"]["live"], true, "{status}");
    assert!(
        status["watching"]["failed"]
            .as_array()
            .is_none_or(|f| f.is_empty()),
        "{status}"
    );
    assert_eq!(w.stop().code(), Some(0));
}

#[test]
fn a_scheduled_check_requires_its_own_live_parent_and_an_open_lifetime_pipe() {
    let mac = Mac::new("background-guards");
    let ours = std::process::id().to_string();
    for (parent, closed, reason) in [
        ("1", false, "has no supervising watcher"),
        (ours.as_str(), true, "watcher has already stopped"),
    ] {
        let (read, write) = std::io::pipe().unwrap();
        let _keep_open = if closed {
            drop(write);
            None
        } else {
            Some(write)
        };
        let mut command = mac.immunity();
        command
            .args(["--background-check", parent, "run"])
            .stdin(read)
            .process_group(0);
        let output = mac
            .run_args(command, &mac.root.join("absent"))
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains(reason), "{error}");
        assert!(!mac.root.join("store/feeds/fetch.lock").exists());
    }
}

#[test]
fn a_check_the_watcher_starts_prints_nothing_when_it_went_through_and_its_failure_when_it_did_not()
{
    // The watcher reads what a check that failed printed, and nobody reads the answer of one that
    // went through.
    let check = |mac: &Mac| {
        let ours = std::process::id().to_string();
        let (read, _open_while_it_runs) = std::io::pipe().unwrap();
        let mut command = mac.immunity();
        command
            .args(["--background-check", &ours, "run", "--json"])
            .stdin(read)
            .process_group(0);
        mac.run_args(command, &mac.root.join("absent"))
            .output()
            .unwrap()
    };
    let mac = Mac::new("background-silent");
    let out = check(&mac);
    assert!(out.status.success(), "{out:?}");
    assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{out:?}");
    assert!(mac.status()["last_finished_run"]["check"]["finished_at"].is_i64());

    let refused = Mac::new("background-refused");
    std::fs::write(refused.store(), "not a store").unwrap();
    let out = check(&refused);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    let failure: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        failure["errors"][0]["code"], "store_unreadable",
        "{failure}"
    );
}

#[test]
fn a_scheduled_check_stops_with_its_tools_if_its_watcher_is_killed() {
    const TEST: &str = "a_scheduled_check_stops_with_its_tools_if_its_watcher_is_killed";
    if let Some(root) = std::env::var_os("IMMUNITY_TEST_CHECK_ROOT") {
        let root = PathBuf::from(root);
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg(r#"while [ ! -f "$1/start" ]; do /bin/sleep 0.02; done; exec "$2" --background-check "$3" run --store "$1/store/store.db" --system-root "$1/sys" --curl "$1/curl" --dscl "$4" --crontab "$5" --security "$6""#)
            .arg("check")
            .arg(&root)
            .arg(env!("CARGO_BIN_EXE_immunity"))
            .arg(std::process::id().to_string())
            .arg(common::DSCL)
            .arg(common::CRONTAB)
            .arg(common::SECURITY)
            .env("HOME", root.join("home"))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        let mut check = cmd.spawn().unwrap();
        let _lifetime = check.stdin.take().unwrap();
        std::fs::write(root.join("check-pid"), check.id().to_string()).unwrap();
        check.wait().unwrap();
        return;
    }

    for started in [false, true] {
        let mac = Mac::new("background-lifetime");
        let tool = mac.root.join("curl");
        std::fs::write(
            &tool,
            "#!/bin/sh\nprintf '%s' $$ > \"$HOME/../tool-pid\"\nexec /bin/sleep 60\n",
        )
        .unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut parent = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST])
            .env("IMMUNITY_TEST_CHECK_ROOT", &mac.root)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let parent_reap = Reap(parent.id() as i32);
        let pid = |name| {
            poll_until(WAIT, &format!("missing {name}"), || {
                std::fs::read_to_string(mac.root.join(name))
                    .ok()
                    .and_then(|text| text.parse::<i32>().ok())
            })
        };
        let check = pid("check-pid");
        let check_reap = Reap(-check);
        let tool = started.then(|| {
            std::fs::write(mac.root.join("start"), "").unwrap();
            pid("tool-pid")
        });
        parent.kill().unwrap();
        parent.wait().unwrap();
        std::mem::forget(parent_reap);
        if !started {
            std::fs::write(mac.root.join("start"), "").unwrap();
        }
        for pid in std::iter::once(check).chain(tool) {
            // SAFETY: signal 0 only asks whether the invented process is still present.
            poll_until(WAIT, "check or tool outlived the watcher", || {
                (unsafe { libc::kill(pid, 0) } != 0).then_some(())
            });
        }
        std::mem::forget(check_reap);
        assert!(!mac.root.join("store/feeds/fetch.lock").exists() || started);
        // A check that began its downloads wrote its start and nothing it would have read.
        match started {
            false => assert!(!mac.store().exists()),
            true => assert_eq!(mac.rows("SELECT entry FROM journal"), ["run_started"]),
        }
    }
}

// What the status answers first: whether this Mac is watched and quiet. What is not covered
// is apart, aggregated, and never a thing to look at.

/// The results of `immunity status --json` as a person's questions: what needs a look, the state
/// of this Mac, and the ids of what is not covered, what the owner can fix first.
fn answered(r: &Value) -> (u64, String, Vec<String>) {
    let kinds = r["not_covered"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["id"].as_str().unwrap().to_string())
        .collect();
    (
        r["needs_a_look"]["total"].as_u64().unwrap(),
        r["this_mac"]["state"].as_str().unwrap().to_string(),
        kinds,
    )
}

#[test]
fn a_quiet_mac_needs_no_look_whatever_is_not_covered_and_a_planted_change_does() {
    // The owner saw "6 things need a look" on a Mac where nothing had changed: servers whose
    // sweep did not finish were counted as things to look at. What is not covered is said
    // once per cause, quietly, what he can fix apart from the limits of this version; what
    // needs a look is a change on his Mac.
    let mac = Mac::new("quiet");
    mac.put(".zshrc", "export A=1\n");
    mac.put("dev/shop/.git/HEAD", "ref: refs/heads/main\n");
    mac.put("dev/shop/yarn.lock", "# yarn lockfile v2\n");
    let servers = mac.root.join("servers");
    std::fs::create_dir_all(&servers).unwrap();
    std::fs::write(servers.join("web-1.txt"), SERVER).unwrap();
    std::fs::write(servers.join("web-2.txt"), "##packages\n").unwrap();
    // The sweep ran long before the runs that read what it left.
    let swept = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    for name in ["web-1.txt", "web-2.txt"] {
        let f = std::fs::File::options()
            .write(true)
            .open(servers.join(name))
            .unwrap();
        f.set_modified(swept).unwrap();
    }
    for _ in 0..2 {
        let out = mac.run_cmd_servers(&servers).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let r = mac.status().clone();
    let (needs, state, kinds) = answered(&r);
    assert_eq!((needs, state.as_str()), (0, "watched"), "{r:#}");
    let who = |id: &str| {
        r["not_covered"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["id"] == id)
            .unwrap_or_else(|| panic!("{id}: {r:#}"))["who"]
            .clone()
    };
    assert_eq!(kinds[0], "servers-not-checked", "{r:#}");
    assert_eq!(who("servers-not-checked"), "you");
    for limit in ["not-understood", "vulnerability-list-not-downloaded"] {
        assert_eq!(who(limit), "nothing");
    }
    // The servers, and turning on the event level, which this Mac does not have.
    assert_eq!(who("program-starts-not-seen"), "you");
    assert_eq!(kinds.iter().filter(|k| who(k) == "you").count(), 2, "{r:#}");
    let servers_item = &r["not_covered"][0];
    assert_eq!(
        (&servers_item["title"], &servers_item["examples_text"]),
        (
            &"1 of your servers was not checked last time.".into(),
            &serde_json::json!(["web-2"])
        )
    );
    // Its source said nothing of it: no reason, never an empty one.
    assert_eq!(
        servers_item["examples"],
        serde_json::json!([{"name_text": "web-2", "reason_text": null}])
    );
    // Counted from the sweep itself, not from the run that read its files.
    assert_eq!(servers_item["since_at"], 1_700_000_000);
    assert_eq!(r["this_mac"]["live"], false);
    let watched: Vec<(String, u64, String)> = r["this_mac"]["watched"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| {
            (
                w["what"].as_str().unwrap().to_string(),
                w["count"].as_u64().unwrap(),
                w["how"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert!(
        watched.contains(&("shell startup files".into(), 1, "hourly".into())),
        "{watched:?}"
    );
    // A kind with nothing to watch on this Mac is left out.
    assert!(watched.iter().all(|w| w.1 > 0), "{watched:?}");
    assert!(
        !watched.iter().any(|w| w.0.starts_with("editor tasks")),
        "{watched:?}"
    );

    // A program set to start by itself, planted: the one thing that needs a look.
    mac.put(
        "Library/LaunchAgents/com.example.planted.plist",
        "<plist><dict/></plist>\n",
    );
    let out = mac.run_cmd_servers(&servers).output().unwrap();
    assert!(out.status.success());
    let line = String::from_utf8_lossy(&out.stdout);
    assert!(
        line.starts_with("● 1 thing needs a look · 1 new in this check   took ")
            && line.contains("\n  medium  Program set to start by itself changed"),
        "{line}"
    );
    assert_eq!(answered(&mac.status()).0, 1);
}

#[test]
fn a_folder_macos_asks_permission_for_is_never_entered_and_what_was_known_there_stays() {
    // A run the app starts must never make macOS ask the owner for his Documents. A project
    // he once pointed the program at there is not gone because the next run did not look.
    let mac = Mac::new("guarded");
    mac.put("dev/shop/.git/HEAD", "ref: refs/heads/main\n");
    mac.put("Documents/notes/.git/HEAD", "ref: refs/heads/main\n");
    std::fs::create_dir_all(mac.home().join("Documents/notes/.git/hooks")).unwrap();
    // Pointed there by the owner: read.
    let out = mac
        .run_cmd()
        .arg("--checkouts-root")
        .arg(mac.home().join("Documents"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let known = "SELECT subject FROM assertion WHERE layer = 'live' AND predicate = 'located_on'
                 AND subject LIKE 'checkout:%' ORDER BY subject";
    assert_eq!(mac.rows(known), ["checkout:machine:mac/Documents/notes"]);

    // A project made there later that an agent worked in and nobody pointed at: neither the
    // walk of the home folder nor the agent's session leads into it.
    mac.put("Documents/other/.git/HEAD", "ref: refs/heads/main\n");
    let cwd = mac.home().join("Documents/other");
    mac.put(
        ".claude/projects/-other/s1.jsonl",
        &format!("{}\n", serde_json::json!({ "cwd": cwd })),
    );

    // The run the app starts: Documents is not entered, the project there stays.
    mac.run();
    assert_eq!(
        mac.rows(known),
        [
            "checkout:machine:mac/Documents/notes",
            "checkout:machine:mac/dev/shop"
        ]
    );
    let r = mac.status().clone();
    let item = r["not_covered"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["id"] == "protected-folders")
        .unwrap_or_else(|| panic!("{r:#}"))
        .clone();
    assert_eq!(
        (
            &item["who"],
            &item["title"],
            &item["count"],
            &item["examples_text"]
        ),
        (
            &"nothing".into(),
            &"Projects inside a folder macOS protects are not checked.".into(),
            &1.into(),
            &serde_json::json!(["Documents"])
        )
    );
    assert_eq!(r["this_mac"]["state"], "watched", "{r:#}");

    // A watcher started by the app does not look there either: the hooks of the project in
    // Documents are not among its places, those of the other one are.
    let mut w = mac.watch();
    assert_eq!(
        w.next("watching")["places"],
        TABLE_PLACES + HOME_PLACES + GIT_CONFIG_PLACES + CHECKOUT_PLACES
    );
}

#[test]
fn a_watched_place_linked_into_documents_is_neither_entered_nor_subscribed_to_and_is_said() {
    // Dotfiles kept in Documents and linked from the home folder are common, and a project
    // may be moved there and linked back between two full runs. FSEvents resolves a path it
    // is given, so subscribing to such a link would enter Documents too. Documents is shut
    // here first, as macOS keeps it: a watcher that entered it would say a place cannot be
    // watched. Then it is open: what is behind the links is still not subscribed to.
    use std::os::unix::fs::{PermissionsExt, symlink};
    let mac = Mac::new("linked-guarded");
    let docs = mac.home().join("Documents");
    mac.put("dev/shop/.git/HEAD", "ref: refs/heads/main\n");
    std::fs::create_dir_all(mac.home().join("dev/shop/.git/hooks")).unwrap();
    std::fs::create_dir_all(&docs).unwrap();
    mac.run();
    std::fs::rename(mac.home().join("dev/shop"), docs.join("shop")).unwrap();
    symlink(docs.join("shop"), mac.home().join("dev/shop")).unwrap();
    mac.put("Documents/zshrc", "export A=1\n");
    symlink(docs.join("zshrc"), mac.home().join(".zshrc")).unwrap();
    mac.put("Documents/ssh/config", "Host web\n");
    symlink(docs.join("ssh"), mac.home().join(".ssh")).unwrap();
    mac.put("Documents/claude/settings.json", "{}\n");
    symlink(docs.join("claude"), mac.home().join(".claude")).unwrap();
    // The table's places but the shell file and the three ssh files, the home folder's but
    // the agent's settings, and none of the project's.
    let places = TABLE_PLACES - 4 + HOME_PLACES - 1;
    let open = Mode(docs.clone(), 0o755);
    std::fs::set_permissions(&docs, std::fs::Permissions::from_mode(0o000)).unwrap();
    let mut w = mac.watch();
    assert_eq!(w.next("watching")["places"], places);
    // Its first reading, at start, follows the lines of places it cannot watch.
    w.next("read");
    assert!(w.lines("problem").is_empty(), "{:?}", w.seen);
    assert!(w.stop().success());
    drop(open);
    assert_eq!(
        mac.rows(
            "SELECT completeness || '|' || reason FROM coverage
             WHERE reader = 'watched-places' AND kind = 'folders macOS asks permission for'
             ORDER BY id DESC LIMIT 1"
        ),
        ["none|not looked into: ~/Documents"]
    );
    // Open, the targets of the links are not subscribed to either.
    let mut w = mac.watch();
    assert_eq!(w.next("watching")["places"], places);
    assert!(w.stop().success());
}

#[test]
fn a_folder_only_a_program_a_startup_item_runs_led_into_stays_named_after_a_watchers_reading_until_a_check_no_longer_meets_it()
 {
    // A watcher reads no program a startup item runs, so its reading of every place never
    // takes back a folder macOS asks permission for that only such a program led into. What it
    // keeps is what the latest reading named, so once a check no longer meets the folder, a
    // watcher's reading does not bring it back.
    let mac = Mac::new("target-guarded");
    mac.put("Documents/runner", "#!/bin/sh\n");
    let linked = mac.sys().join("usr/local/bin/runner");
    std::fs::create_dir_all(linked.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(mac.home().join("Documents/runner"), &linked).unwrap();
    mac.put(
        "Library/LaunchAgents/org.example.a.plist",
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\
         <key>ProgramArguments</key><array><string>/usr/local/bin/runner</string></array>\
         </dict></plist>\n",
    );
    let said = "SELECT completeness || '|' || reason FROM coverage
                WHERE reader = 'watched-places' AND kind = 'folders macOS asks permission for'
                ORDER BY id DESC LIMIT 1";
    mac.run();
    assert_eq!(mac.rows(said), ["none|not looked into: ~/Documents"]);
    let mut w = mac.watch();
    w.next("read");
    assert!(w.stop().success());
    assert_eq!(mac.rows(said), ["none|not looked into: ~/Documents"]);
    // A check reads the programs again and says what it met, which is no such folder now.
    std::fs::remove_file(&linked).unwrap();
    mac.run();
    let full = said.replace("completeness || '|' || reason", "completeness");
    assert_eq!(mac.rows(&full), ["full"]);
    let mut w = mac.watch();
    w.next("read");
    assert!(w.stop().success());
    assert_eq!(mac.rows(&full), ["full"]);
}

/// The visible warning in the summary, linked to what could not be read.
fn unread_warning(masthead: &str) -> Option<&str> {
    masthead.lines().find_map(|line| {
        let (before, after) = line.split_once("href=\"#not-read\"")?;
        let (visible, _) = before.rsplit_once('<')?;
        let (_, link) = after.split_once('>')?;
        let (label, _) = link.split_once("</a>")?;
        visible.trim_end().ends_with('!').then_some(label)
    })
}

#[test]
fn a_watched_file_its_permissions_keep_closed_leaves_this_mac_watched_in_part_and_is_the_owners_to_fix()
 {
    // A watched place that is there and cannot be read because of its permissions is the
    // one thing on his own Mac the owner can do something about: the Mac is watched in part,
    // and the item says where and why.
    use std::os::unix::fs::PermissionsExt;
    let mac = Mac::new("in-part");
    let profile = mac.put(".zprofile", "export A=1\n");
    mac.run();
    let _open = Mode(profile.clone(), 0o644);
    std::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o000)).unwrap();
    mac.run();
    let r = mac.status().clone();
    assert_eq!(r["this_mac"]["state"], "watched_in_part", "{r:#}");
    let item = r["not_covered"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["id"] == "not-permitted")
        .unwrap_or_else(|| panic!("{r:#}"))
        .clone();
    assert_eq!(
        (&item["who"], &item["scope"], &item["title"]),
        (
            &"you".into(),
            &"this_mac".into(),
            &"1 file could not be opened because of its permissions.".into()
        )
    );
    // The name alone, and what the system said of it beside it, in a field of its own.
    assert_eq!(item["examples_text"], serde_json::json!(["~/.zprofile"]));
    assert_eq!(
        item["examples"],
        serde_json::json!([{
            "name_text": "~/.zprofile",
            "reason_text": "Permission denied (os error 13)"
        }])
    );
    // The page opens on it, not in green, counted, and tells it under what could not be read,
    // as his to fix.
    let page = mac.view();
    let state = &page[page.find("<section id=\"this-mac\">").unwrap()..];
    let state = &state[..state.find("</section>").unwrap()];
    assert!(
        !state.contains(">Calm<") && !state.contains("Nothing needs you"),
        "{state}"
    );
    assert!(
        unread_warning(state).is_some_and(|label| label.contains("1 you can fix")),
        "{state}"
    );
    let fix = &page[page.find("<section id=\"not-read\"").unwrap()..];
    let fix = &fix[..fix.find("</section>").unwrap()];
    assert!(
        fix.contains("~/.zprofile") && fix.contains("Permission denied (os error 13)"),
        "{fix}"
    );
    // The row of its kind among what is watched says so and leads there.
    let watched = &page[page.find("<section id=\"watched-here\"").unwrap()..];
    let watched = &watched[..watched.find("</section>").unwrap()];
    assert!(
        watched.split("</a>").any(|link| link
            .split_once("href=\"#not-read\"")
            .and_then(|(_, label)| label.split_once('>'))
            .is_some_and(|(_, label)| label.contains("not all can be read now"))),
        "{watched}"
    );
}

#[test]
fn this_mac_says_live_for_what_a_running_watcher_sees_and_hourly_for_the_rest() {
    let mac = Mac::new("live");
    let keg = mac
        .sys()
        .join("opt/homebrew/Cellar/fmt-tool/1.4/bin/fmt-tool");
    std::fs::create_dir_all(keg.parent().unwrap()).unwrap();
    std::fs::write(keg, "#!/bin/sh\n").unwrap();
    mac.put("dev/shop/.git/HEAD", "ref: refs/heads/main\n");
    mac.put("dev/shop/.vscode/tasks.json", ON_OPEN);
    mac.run();
    // Running programs are sampled only while a watcher runs.
    let sampled = "running programs and their connections";
    let tasks = "editor tasks that run when a project is opened";
    let how = |m: &Value, what: &str| {
        m["watched"]
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["what"] == what)
            .unwrap_or_else(|| panic!("{what}: {m}"))["how"]
            .clone()
    };
    let before = mac.status()["this_mac"].clone();
    assert!(!before["watched"].to_string().contains(sampled), "{before}");
    // Seen within seconds only while a watcher runs.
    assert_eq!(how(&before, tasks), "hourly");
    let mut w = mac.watch().started();
    mac.put(".zshrc", "one\n");
    w.until("read", |v| count(v, "new") == 1);
    let m = mac.status()["this_mac"].clone();
    assert_eq!(m["live"], true);
    assert!(m["live_read_at"].as_i64().unwrap() > 0, "{m}");
    assert_eq!(how(&m, "shell startup files"), "live");
    assert_eq!(how(&m, tasks), "live");
    assert_eq!(how(&m, "Homebrew packages"), "hourly");
    assert_eq!(how(&m, sampled), "sampled");
    // A watcher that stopped samples nothing: the entry goes with it, and nothing is seen
    // within seconds any more.
    assert!(w.stop().success());
    let after = mac.status()["this_mac"].clone();
    assert!(!after["watched"].to_string().contains(sampled), "{after}");
    assert_eq!(how(&after, tasks), "hourly");
    assert_eq!(how(&after, "shell startup files"), "hourly");
}

#[test]
fn the_watcher_writes_no_page_and_the_page_asked_for_after_a_change_shows_it() {
    // A change can come every few seconds and writing the pages costs seconds of processor
    // time, for pages nobody may have open: the watcher writes none. The page the owner asks
    // for must never say "Nothing needs a look" while a change waits, and asking again with
    // nothing new costs no writing.
    let mac = Mac::new("view-fresh");
    mac.put(".zshrc", "one\n");
    mac.put(".zprofile", "one\n");
    mac.run();
    let summary = mac.root.join("store/view.html");
    let mut w = mac.watch().ready(&mac);
    let page = mac.view_if_stale();
    assert!(page.contains("No finding is open"), "{page}");
    std::fs::write(&summary, "as it was").unwrap();
    assert!(mac.view_if_stale().starts_with("as it was"));
    mac.put(".zprofile", "two\n");
    w.until("read", |v| count(v, "changed") == 1);
    assert_eq!(std::fs::read_to_string(&summary).unwrap(), "as it was");
    let page = mac.view_if_stale();
    assert!(page.contains("1 to look at"), "{page}");
    // A watched file that can no longer be opened changes no fact, only what the reading
    // covered: the page asked for says the fault under its state.
    use std::os::unix::fs::PermissionsExt;
    let closed = mac.put(".zshrc.new", "two\n");
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
    std::fs::rename(&closed, mac.home().join(".zshrc")).unwrap();
    w.until("read", |_| true);
    let page = mac.view_if_stale();
    let state = &page[page.find("<section id=\"this-mac\">").unwrap()..];
    let state = &state[..state.find("</section>").unwrap()];
    assert!(
        unread_warning(state).is_some_and(|label| label.contains("could not be read")),
        "{state}"
    );
    let fix = &page[page.find("<section id=\"not-read\">").unwrap()..];
    let fix = &fix[..fix.find("</section>").unwrap()];
    assert!(
        fix.contains("~/.zshrc") && fix.contains("Permission denied"),
        "{fix}"
    );
    let _ = std::fs::set_permissions(
        mac.home().join(".zshrc"),
        std::fs::Permissions::from_mode(0o644),
    );
    assert!(w.lines("problem").is_empty(), "{:?}", w.seen);
}

#[test]
fn pages_asked_for_are_written_again_when_one_is_gone_or_they_are_an_hour_old() {
    // What changes with time alone, such as an answer that expires, is shown at most an hour
    // late; a page removed is never named as there.
    let mac = Mac::new("view-old");
    mac.run();
    let summary = mac.root.join("store/view.html");
    let made = mac.root.join("store/view/made.json");
    mac.view_if_stale();
    std::fs::write(&summary, "as it was").unwrap();
    let mut basis: Value = serde_json::from_str(&std::fs::read_to_string(&made).unwrap()).unwrap();
    let at = basis["made_at"].as_i64().unwrap();
    basis["made_at"] = (at - 3590).into();
    std::fs::write(&made, basis.to_string()).unwrap();
    assert!(mac.view_if_stale().starts_with("as it was"));
    basis["made_at"] = (now() - 3601).into();
    std::fs::write(&made, basis.to_string()).unwrap();
    assert!(mac.view_if_stale().starts_with("<!doctype html>"));
    // Made in the future, by a clock set back since: not current either.
    std::fs::write(&summary, "as it was").unwrap();
    let mut basis: Value = serde_json::from_str(&std::fs::read_to_string(&made).unwrap()).unwrap();
    basis["made_at"] = (now() + 600).into();
    std::fs::write(&made, basis.to_string()).unwrap();
    assert!(mac.view_if_stale().starts_with("<!doctype html>"));
    let coverage = mac.root.join("store/view/coverage.html");
    std::fs::write(&summary, "as it was").unwrap();
    std::fs::remove_file(&coverage).unwrap();
    assert!(mac.view_if_stale().starts_with("<!doctype html>"));
    assert!(coverage.is_file());
    // Another program writes its own pages.
    std::fs::write(&summary, "as it was").unwrap();
    let other = mac.root.join("immunity-copy");
    std::fs::copy(env!("CARGO_BIN_EXE_immunity"), &other).unwrap();
    let out = within(
        Command::new(&other)
            .env("HOME", mac.home())
            .args(["view", "--no-open", "--if-stale", "--system-root"])
            .arg(mac.sys())
            .arg("--store")
            .arg(mac.store()),
    );
    assert!(out.status.success());
    assert!(
        std::fs::read_to_string(&summary)
            .unwrap()
            .starts_with("<!doctype html>")
    );
}

#[test]
fn after_new_program_starts_a_page_asked_for_writes_again_the_summary_and_the_rules_page_alone() {
    // A click after program starts were read shows them: the pages that count them are
    // written again, once, and the rest, which cost the most, are not. Here the watcher reads
    // a rule's match that adds to a finding it raised before, as it does every few seconds
    // while the rule keeps matching. The match that raised the finding wrote every page again.
    let mac = Mac::new("view-events");
    mac.event_level();
    mac.run();
    let page = |name: &str| mac.root.join("store").join(name);
    let made = page("view/made.json");
    // A match is written at once whatever the pace. With conclusions and samples an hour apart
    // nothing else of the watcher's falls between two askings for the pages, on a slow Mac too.
    let quiet = ["--events-every", "3600", "--sample-every", "3600"];
    let w = mac.watch_with(&quiet).started();
    mac.view_if_stale();
    std::fs::write(page("view/coverage.html"), "as it was").unwrap();
    mac.exec(1);
    let found = until_row(&mac, "SELECT id FROM finding WHERE rule LIKE 'sigma:%'");
    mac.view_if_stale();
    assert!(
        std::fs::read_to_string(page("view/coverage.html"))
            .unwrap()
            .starts_with("<!doctype html>")
    );
    assert!(
        std::fs::read_to_string(page("view/happens.js"))
            .unwrap()
            .contains("\"view/live.js?\"")
    );
    let as_made = std::fs::read_to_string(&made).unwrap();
    for name in ["view.html", "view/rules.html", "view/coverage.html"] {
        std::fs::write(page(name), "as it was").unwrap();
    }
    mac.exec(2);
    until_row(
        &mac,
        "SELECT 'two' WHERE (SELECT COUNT(*) FROM journal WHERE entry = 'matched') = 2",
    );
    let as_made: Value = serde_json::from_str(&as_made).unwrap();
    assert!(mac.view_if_stale().starts_with("<!doctype html>"));
    assert!(
        std::fs::read_to_string(page("view/rules.html"))
            .unwrap()
            .starts_with("<!doctype html>")
    );
    assert_eq!(
        std::fs::read_to_string(page("view/coverage.html")).unwrap(),
        "as it was"
    );
    let after: Value = serde_json::from_str(&std::fs::read_to_string(&made).unwrap()).unwrap();
    assert_ne!(
        after["events"], as_made["events"],
        "the event basis is kept as now"
    );
    for kept in ["basis", "made_at", "pages"] {
        assert_eq!(after[kept], as_made[kept], "{kept} is kept as made");
    }
    // Current again: nothing is written.
    std::fs::write(page("view.html"), "as it was").unwrap();
    assert!(mac.view_if_stale().starts_with("as it was"));
    // An answer is a change of the journal alone, and writes every page again.
    let out = mac
        .immunity()
        .args(["finding", &found[0], "seen", "--store"])
        .arg(mac.store())
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(mac.view_if_stale().starts_with("<!doctype html>"));
    assert!(
        std::fs::read_to_string(page("view/coverage.html"))
            .unwrap()
            .starts_with("<!doctype html>")
    );
    assert!(w.stop().success());
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// A detached interpreter given code on its command line, as a sample reads it.
fn detached_code() -> Value {
    serde_json::json!({ "pid": 4242, "start": 7, "parent": 1,
                        "executable": "/opt/tools/bin/node", "name": "node",
                        "terminal": false, "args": ["node", "-e", "x"] })
}

/// Waits until a query of the store gives a row.
fn until_row(mac: &Mac, sql: &str) -> Vec<String> {
    poll_until(WAIT, &format!("no row for {sql}"), || {
        let conn = Connection::open(mac.store()).ok()?;
        let mut stmt = conn.prepare(sql).ok()?;
        let rows: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        (!rows.is_empty()).then_some(rows)
    })
}

/// A watcher on `mac` that takes a sample every second.
fn sampling(mac: &Mac) -> Watcher {
    let mut cmd = mac.watch_cmd();
    cmd.args(["--sample-every", "1"]);
    Watcher::start(cmd).started()
}

#[test]
fn a_sample_that_opens_a_finding_says_so_in_one_line_and_a_quiet_sample_says_nothing() {
    // The app refreshes on a line; a line for every quiet sample would be a line every
    // thirty seconds for nothing.
    let mac = Mac::new("sample");
    // A server read by the run, which a sample never reads.
    let servers = mac.root.join("servers");
    std::fs::create_dir_all(&servers).unwrap();
    std::fs::write(servers.join("web-1.txt"), SERVER).unwrap();
    assert!(
        mac.run_cmd_servers(&servers)
            .output()
            .unwrap()
            .status
            .success()
    );
    let t = now();
    mac.sample(t, &[detached_code()]);
    let mut w = sampling(&mac);
    until_row(&mac, "SELECT executable FROM tracked_process");
    mac.view_if_stale();
    // The later sample also sees a shell, so the count the status shows is the latest one.
    let shell = serde_json::json!({ "pid": 4243, "start": 7, "parent": 1,
                                    "executable": "/bin/zsh", "name": "zsh",
                                    "terminal": true, "args": ["zsh"] });
    mac.sample(t + 60, &[detached_code(), shell]);
    let said = w.until("sample", |_| true);
    assert_eq!(
        (count(&said, "opened"), count(&said, "needs_a_look_total")),
        (1, 1)
    );
    // The page asked for after the line shows what the sample opened.
    mac.view_if_stale();
    let summary = std::fs::read_to_string(mac.root.join("store/view.html")).unwrap();
    assert!(said["at"].as_str().unwrap().ends_with('Z'), "{said}");
    // Two more samples of the same process are quiet: wait directly for `last_seen_run` to
    // advance twice at the one-second cadence.
    let run = "SELECT last_seen_run FROM tracked_process";
    let mut prev = mac.rows(run);
    for _ in 0..2 {
        prev = poll_until(WAIT, "no sample was taken at the cadence asked for", || {
            let cur = mac.rows(run);
            (cur != prev).then_some(cur)
        });
    }
    assert_eq!(w.lines("sample").len(), 1, "{:?}", w.seen);
    assert!(w.lines("problem").is_empty(), "{:?}", w.seen);
    // A sample's coverage is one row per kind, replaced at every sample.
    assert_eq!(
        mac.rows("SELECT kind FROM coverage WHERE reader = 'processes' ORDER BY kind"),
        [
            "internet connections of this user's programs, sampled",
            "running programs of this user, sampled"
        ]
    );
    // The finding rests on the journal entry of the sample that raised it.
    assert_eq!(
        mac.rows(
            "SELECT j.entry FROM finding_basis b JOIN journal j ON j.seq = b.journal
             JOIN finding f ON f.id = b.finding WHERE f.rule = 'processes.detached-inline-code'"
        ),
        ["sampled"]
    );
    let r = mac.status().clone();
    assert_eq!(r["this_mac"]["state"], "watched", "{r:#}");
    let items = looks(&r);
    assert_eq!(items.as_array().unwrap().len(), 1);
    let found = &items[0];
    assert_eq!(found["rule"], "processes.detached-inline-code");
    // High and of low confidence: it is listed and does not call a person by itself.
    assert_eq!(found["urgent"], false);
    let id = found["id"].as_str().unwrap();
    assert!(summary.contains(&format!("id=\"{id}\"")), "missing {id}");
    let sampled = r["this_mac"]["watched"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["how"] == "sampled")
        .unwrap_or_else(|| panic!("{r:#}"))
        .clone();
    assert_eq!(
        (&sampled["what"], &sampled["count"]),
        (&"running programs and their connections".into(), &2.into())
    );
    // Running programs are no longer a limit of this version.
    let ids: Vec<&str> = r["not_covered"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        ids,
        [
            "program-starts-not-seen",
            "project-autorun",
            "home-autorun",
            "vulnerability-list-not-downloaded",
            "vulnerability-data-old",
            "autorun-not-checked-on-this-macos",
            "persistence-not-read",
            "closed-files-not-read",
            "run-in-turn-not-read",
            "vulnerabilities-not-compared",
            "go-beyond-go-mod",
            "package-managers-elsewhere-not-found",
            "accounts-not-read",
            "certificates-not-read",
            "sharing-not-read",
            "proxies-not-read"
        ],
        "{r:#}"
    );
    // The page of what is watched says when the latest sample was taken and how many programs
    // it saw, as the status counts them, and that a watcher samples them: no list is kept.
    let page = mac.view();
    let at = page
        .find("<section id=\"running-programs-and-their-connections\">")
        .unwrap();
    let shown = &page[at..at + page[at..].find("</section>").unwrap()];
    assert!(
        shown.contains("saw 2 running programs and ")
            && shown.contains("A watcher samples them now.")
            && shown.contains("no list of them is"),
        "{shown}"
    );
    assert!(w.stop().success());
}

#[test]
fn a_folder_macos_asks_permission_for_does_not_lengthen_the_report_of_a_quiet_mac() {
    // Every Mac with a Documents folder had its report end in "1 reading read nothing ...
    // changes unknown where nothing was read": a folder not looked into is not a reading
    // that read nothing, and it is said under what is not covered, never as a fault.
    let mac = Mac::new("guarded-quiet");
    mac.put("Documents/notes.txt", "x\n");
    mac.run();
    let out = mac.run_cmd().output().unwrap();
    let line = String::from_utf8_lossy(&out.stdout);
    assert!(
        line.starts_with("✓ No finding is open in what was read"),
        "{line}"
    );
    assert!(
        !line.contains("read nothing") && !line.contains("Documents"),
        "{line}"
    );
    let r = mac.status().clone();
    assert_eq!(r["last_finished_run"]["readings"]["failed"], 0, "{r:#}");
    assert!(
        r["not_covered"].to_string().contains("protected-folders"),
        "{r:#}"
    );
}

#[test]
fn a_sample_waits_for_a_full_run_and_a_stop_while_it_waits_is_a_clean_one() {
    let mac = Mac::new("sample-lock");
    mac.run();
    let t = now();
    mac.sample(t, &[detached_code()]);
    let mut w = sampling(&mac);
    until_row(&mac, "SELECT executable FROM tracked_process");
    // A full run holds the lock: the sample that would open the finding waits for it.
    let held = std::fs::File::open(mac.root.join("store")).unwrap();
    held.lock().unwrap();
    mac.sample(t + 60, &[detached_code()]);
    // Nothing can say that a sample did not happen; two of its one-second intervals pass.
    std::thread::sleep(Duration::from_secs(2));
    assert!(w.lines("sample").is_empty(), "{:?}", w.seen);
    w.signal(libc::SIGTERM);
    assert!(w.exit().success());
    common::release(held);
    assert!(
        mac.rows("SELECT id FROM finding").is_empty(),
        "a stopped watcher raised a finding"
    );
}

#[test]
fn a_sample_that_fails_is_a_problem_line_and_the_watcher_goes_on() {
    let mac = Mac::new("sample-failed");
    mac.put(".zshrc", "one\n");
    mac.run();
    std::fs::write(mac.root.join("sample.json"), "not a reading").unwrap();
    let mut w = sampling(&mac);
    let p = w.until("problem", |v| v["code"] == "sample_failed");
    assert!(p["detail_text"].as_str().is_some(), "{p}");
    mac.put(".zshrc", "two\n");
    w.until("read", |v| count(v, "changed") == 1);
    assert!(w.stop().success());
}

/// The latest reading of each scope and kind of the watched places: scope, kind, the run that
/// made it and its completeness.
fn latest_watched(mac: &Mac) -> Vec<(String, String, String, String)> {
    let conn = Connection::open(mac.store()).unwrap();
    let mut stmt = conn
        .prepare(
            "SELECT scope, kind, run_id, completeness FROM coverage c
             WHERE reader = 'watched-places'
               AND id = (SELECT MAX(id) FROM coverage l
                         WHERE (l.reader, l.scope, l.kind) = (c.reader, c.scope, c.kind))
             ORDER BY scope, kind",
        )
        .unwrap();
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

#[test]
fn a_write_of_another_file_in_the_folder_of_a_watched_file_is_no_change_and_the_file_s_own_is_read()
{
    // Writes in a folder and a folder under it may come as one event to scan below, and then a
    // reading of every place is right: whether such a write starts a reading at all is tested
    // on batches given to the table (`roots.rs`). What always holds is that another file
    // written beside a watched one is no change of a watched place, and the watched file's own
    // change is read.
    let mac = Mac::new("sibling-file");
    mac.put(".zshrc", "export A=1\n");
    mac.put(".ssh/config", "Host a\n");
    let mut w = mac.watch().started();
    mac.put(".zsh_history", "ls\n");
    mac.put(".tool-state", "1\n");
    mac.put(".zsh_history", "ls\npwd\n");
    mac.put(".ssh/unrelated", "noise\n");
    // Past the 1 s FSEvents latency and 1 s quiet period, so that a reading these writes start
    // comes before the change below.
    std::thread::sleep(Duration::from_millis(2500));
    mac.put(".zshrc", "export A=2\n");
    w.until("read", |v| count(v, "changed") == 1);
    let mut total =
        |change: &str| -> u64 { w.lines("read").iter().map(|v| count(v, change)).sum() };
    assert_eq!(
        (total("new"), total("changed"), total("gone")),
        (0, 1, 0),
        "{:?}",
        w.seen
    );
    assert!(w.stop().success());
}

#[test]
fn a_watched_file_written_again_with_content_of_the_same_length_is_read() {
    let mac = Mac::new("same-length");
    let path = mac.put(".zshrc", "export A=1\n");
    let mut w = mac.watch().started();
    // Overwrite in place with the same byte length: inode, size and mode stay the same, and
    // ctime moves.
    std::fs::write(&path, "export A=2\n").unwrap();
    let read = w.until("read", |v| count(v, "changed") == 1);
    assert_eq!(count(&read, "opened"), 1, "{read}");
    assert_eq!(mac.journaled(".zshrc", "changed"), vec!["has_content"]);
    assert!(w.stop().success());
}

#[test]
fn a_watched_file_whose_folder_did_not_exist_is_read_once_the_folder_and_the_file_are_made() {
    let mac = Mac::new("missing-file-folder");
    let mut w = mac.watch().started();
    // Creating the missing folder changes the first missing name's signature from absent.
    std::fs::create_dir(mac.home().join(".ssh")).unwrap();
    w.next("read");
    // Creating the watched file inside it is read within seconds, before any periodic look.
    mac.put(".ssh/config", "Host web\n");
    let read = w.until("read", |v| count(v, "new") == 1);
    assert_eq!(count(&read, "changed"), 0, "{read}");
    assert_eq!(
        mac.journaled(".ssh/config", "added"),
        vec!["located_on", "watched_as", "has_content"]
    );
    assert!(w.stop().success());
}

#[test]
fn a_checkout_that_comes_under_the_home_folder_is_watched_after_the_next_look() {
    let mac = Mac::new("new-checkout");
    mac.run();
    let mut w = mac.watch_with(&["--alive-every", "1"]).started();
    mac.put("dev/arrived/.git/HEAD", "ref: refs/heads/main\n");
    std::fs::create_dir_all(mac.home().join("dev/arrived/.git/hooks")).unwrap();
    mac.run();
    // Wait for the watcher's next look to pick up the new checkout and run its full read.
    w.next("read");
    mac.put("dev/arrived/.git/hooks/pre-commit", "#!/bin/sh\necho hi\n");
    let read = w.until("read", |v| count(v, "new") == 1);
    assert_eq!(count(&read, "opened"), 1, "{read}");
    assert_eq!(
        mac.journaled("dev/arrived/.git/hooks/pre-commit", "added"),
        vec!["located_on", "watched_as", "has_content", "executable"]
    );
    assert!(w.stop().success());
}

/// How many readings the store keeps.
fn readings(mac: &Mac) -> i64 {
    mac.rows("SELECT CAST(COUNT(*) AS TEXT) FROM coverage")[0]
        .parse()
        .unwrap()
}

#[test]
fn a_mac_checked_every_hour_keeps_no_more_readings_after_a_month_than_after_a_day() {
    // Every full run reads everything; the readings no page or answer asks for one by one are
    // folded as it ends, so the store stops growing by them. The 20 latest runs are kept whole
    // (`store::RUNS_KEPT`).
    let mac = Mac::new("month");
    mac.put(".zshrc", "export A=1\n");
    mac.put("dev/shop/.git/HEAD", "ref: refs/heads/main\n");
    mac.put("dev/shop/package.json", r#"{"scripts": {"test": "true"}}"#);
    // One real run produces the baseline readings, then 19 earlier hourly runs are seeded in the
    // store so the next runs cross `store::RUNS_KEPT` (20) without spawning 25 full runs.
    mac.run();
    {
        let conn = Connection::open(mac.store()).unwrap();
        conn.execute(
            "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 19)
             INSERT INTO coverage (id, reader, run_id, observed_at, scope, kind, completeness,
                                   reason, cause)
             SELECT -(i * 10000 - id), reader, 'earlier-' || printf('%02d', 20 - i),
                    observed_at - i * 3600, scope, kind, completeness, reason, cause
             FROM n, coverage WHERE id > 0",
            [],
        )
        .unwrap();
        conn.execute(
            "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 19)
             INSERT INTO journal (seq, at, run_id, entry, text)
             SELECT -i * 2 - 1, (SELECT MIN(at) FROM journal) - i * 3600,
                    'earlier-' || printf('%02d', 20 - i), 'run_started', ''
             FROM n
             UNION ALL
             SELECT -i * 2, (SELECT MIN(at) FROM journal) - i * 3600,
                    'earlier-' || printf('%02d', 20 - i), 'run_finished', ''
             FROM n",
            [],
        )
        .unwrap();
    }
    let mut counts = vec![readings(&mac)];
    for _ in 0..5 {
        mac.run();
        counts.push(readings(&mac));
    }
    // Runs 21 and 22 still grow the store (20 kept whole plus the first and last of what is
    // older); from run 23 on each run adds as many readings as it folds.
    assert!(counts[..3].windows(2).all(|w| w[0] < w[1]), "{counts:?}");
    assert!(counts[2..].iter().all(|n| *n == counts[2]), "{counts:?}");
}

#[test]
fn the_first_check_of_a_store_kept_whole_before_folds_its_readings_and_gives_the_space_back() {
    // A store that holds a year of readings older than every run kept whole: its next full run
    // folds them, and the file shrinks, so that they do not stay on the disk as free pages.
    let mac = Mac::new("earlier");
    mac.put(".zshrc", "export A=1\n");
    mac.run();
    {
        // A year of hourly readings before the first: older than every run, so with ids below
        // them.
        let conn = Connection::open(mac.store()).unwrap();
        conn.execute(
            "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 8760)
             INSERT INTO coverage (id, reader, run_id, observed_at, scope, kind, completeness,
                                   reason, cause)
             SELECT -(i * 10000 + id), reader, 'earlier-' || i, observed_at - i * 3600, scope,
                    kind, completeness, reason, cause
             FROM n, coverage WHERE id > 0",
            [],
        )
        .unwrap();
    }
    let size = || std::fs::metadata(mac.store()).unwrap().len();
    let (rows, before) = (readings(&mac), size());
    mac.run();
    assert!(readings(&mac) * 100 < rows, "{} of {rows}", readings(&mac));
    assert!(size() * 10 < before, "{} bytes of {before}", size());
}

#[test]
fn a_reading_of_some_places_between_two_of_every_place_saves_no_second_copy_of_an_unchanged_listing()
 {
    // A copy of what was read is saved only when it differs from the last one of its name: a
    // reading of some places is saved under a name of its own, so that the next reading of
    // every place is not saved again only because a shorter listing came between.
    let mac = Mac::new("raw-apart");
    mac.put(".zshrc", "export A=1\n");
    // A place the reading of some places does not list.
    mac.put(
        "Library/LaunchAgents/org.example.sync.plist",
        "<plist><dict/></plist>\n",
    );
    let copies = |mac: &Mac| {
        std::fs::read_dir(mac.store().with_file_name("raw"))
            .unwrap()
            .filter(|d| {
                d.as_ref()
                    .unwrap()
                    .path()
                    .join("watched-places.txt")
                    .exists()
            })
            .count()
    };
    let mut w = mac.watch().started();
    let first = copies(&mac);
    assert!(first >= 1);
    // Written again as it was: the place is touched, and what is read of it is the same.
    mac.put(".zshrc", "export A=1\n");
    w.next("read");
    assert!(w.stop().success());
    mac.run();
    assert_eq!(copies(&mac), first);
}

const PROFILES: &str = "shell profiles of zsh and bash";
const AGENTS: &str = "launch agents and daemons";

/// A watcher that looks again at what to watch every second, as it does every minute.
fn looking(mac: &Mac) -> Watcher {
    let mut cmd = mac.watch_cmd();
    cmd.args(["--alive-every", "1"]);
    Watcher::start(cmd).started()
}

/// The run that made the latest reading of this kind of watched places on this Mac.
fn read_by(mac: &Mac, kind: &str) -> String {
    latest_watched(mac)
        .into_iter()
        .find(|r| r.0.starts_with("machine:") && r.1 == kind)
        .unwrap_or_else(|| panic!("{kind} was read"))
        .2
}

/// Writes through `path` and asserts that the reading of `kind` is made again by the
/// watcher's next look at what to watch, whatever the path of the change was taken for.
fn read_again_by_the_next_look(mac: &Mac, w: &mut Watcher, kind: &str, path: &Path) {
    let before = read_by(mac, kind);
    std::fs::write(path, "changed\n").unwrap();
    w.next("read");
    if read_by(mac, kind) == before {
        w.next("alive");
        w.next("read");
    }
    assert_ne!(read_by(mac, kind), before, "{kind} was not read again");
}

#[test]
fn a_file_one_reading_reaches_by_a_name_in_another_case_is_read_again_by_the_next_look() {
    // A shell profile that is a link to a launch agent, spelled in another case: FSEvents names
    // the file as it is on the disk, which is in the launch agents' place only.
    use std::os::unix::fs::symlink;
    let mac = Mac::new("other-case");
    let file = mac.put(
        "Library/LaunchAgents/helper.plist",
        "<plist><dict/></plist>\n",
    );
    let link = mac.home().join("LIBRARY/LaunchAgents/helper.plist");
    symlink(link, mac.home().join(".zshrc")).unwrap();
    let mut w = looking(&mac);
    read_again_by_the_next_look(&mac, &mut w, PROFILES, &file);
    assert!(w.stop().success());
}

#[test]
fn a_file_one_reading_reaches_by_a_name_in_another_unicode_form_is_read_again_by_the_next_look() {
    // The same with a name made on the disk decomposed and named by the link composed, which
    // the file system takes as one name.
    use std::os::unix::fs::symlink;
    let mac = Mac::new("other-form");
    let file = mac.put(
        "Library/LaunchAgents/cafe\u{301}.plist",
        "<plist><dict/></plist>\n",
    );
    let link = mac.home().join("Library/LaunchAgents/caf\u{e9}.plist");
    symlink(link, mac.home().join(".zshrc")).unwrap();
    let mut w = looking(&mac);
    read_again_by_the_next_look(&mac, &mut w, PROFILES, &file);
    assert!(w.stop().success());
}

#[test]
fn what_a_new_link_to_a_watched_path_leads_to_is_read_again_by_the_next_look() {
    // A launch agent made as a link to a shell profile the watcher subscribes to already: no
    // path is new, but a change there is now one of the launch agents too.
    use std::os::unix::fs::symlink;
    let mac = Mac::new("new-link");
    let profile = mac.put(".zlogin", "echo one\n");
    std::fs::create_dir_all(mac.home().join("Library/LaunchAgents")).unwrap();
    let mut w = looking(&mac);
    let agent = mac
        .home()
        .join("Library/LaunchAgents/org.example.helper.plist");
    symlink(&profile, agent).unwrap();
    w.until("read", |v| count(v, "new") == 1);
    read_again_by_the_next_look(&mac, &mut w, AGENTS, &profile);
    assert!(w.stop().success());
}

#[test]
fn a_launch_agent_whose_external_link_changes_is_read_at_restart_and_at_the_next_look() {
    // The only change is a link outside every watched place. Its two targets are already
    // watched shell profiles, so switching between them changes neither the watched paths
    // nor the contents of the profiles.
    use std::os::unix::fs::symlink;
    let mac = Mac::new("external-hop");
    let bashrc = mac.put(".bashrc", "echo one\n");
    let zprofile = mac.put(".zprofile", "echo two\n");
    let elsewhere = mac.root.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let hop = elsewhere.join("agent");
    let retarget = |target: &Path| {
        let next = elsewhere.join("next");
        symlink(target, &next).unwrap();
        std::fs::rename(next, &hop).unwrap();
    };
    retarget(&bashrc);
    std::fs::create_dir_all(mac.home().join("Library/LaunchAgents")).unwrap();
    let agent = "Library/LaunchAgents/org.example.helper.plist";
    symlink(&hop, mac.home().join(agent)).unwrap();

    // Stop after the change and before the next look. Only startup can read the change.
    let w = not_looking(&mac);
    let before_stop = read_by(&mac, AGENTS);
    retarget(&zprofile);
    assert!(w.stop().success());
    assert_eq!(read_by(&mac, AGENTS), before_stop, "read before restart");
    assert!(mac.journaled(agent, "changed").is_empty());

    let mut w = mac.watch_with(&["--alive-every", "1"]);
    w.next("watching");
    let first = w.next("read");
    assert_eq!(count(&first, "changed"), 1, "{first}");
    let after_restart = read_by(&mac, AGENTS);
    assert_ne!(after_restart, before_stop);
    assert_eq!(mac.journaled(agent, "changed"), ["has_content"]);

    // Change the link back with this watcher still running. A new read of the agent must
    // record a second change, separately from the change startup already found.
    retarget(&bashrc);
    w.until("read", |v| count(v, "changed") == 1);
    assert_ne!(read_by(&mac, AGENTS), after_restart);
    assert_eq!(
        mac.journaled(agent, "changed"),
        ["has_content", "has_content"]
    );
    assert!(w.stop().success());
}

#[test]
fn a_profile_whose_link_on_the_way_turns_to_another_profile_is_read_at_the_next_look() {
    // A shell profile that is a link to a link outside every watched place, which leads to
    // another shell profile. Turning that outer link to a third profile changes no watched
    // name, no signature and no reading, since all three are the shell profiles' one reading:
    // only where the first profile leads changes.
    use std::os::unix::fs::symlink;
    let mac = Mac::new("same-kind-hop");
    let bashrc = mac.put(".bashrc", "echo one\n");
    let zprofile = mac.put(".zprofile", "echo two\n");
    let elsewhere = mac.root.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let hop = elsewhere.join("profile");
    symlink(&bashrc, &hop).unwrap();
    symlink(&hop, mac.home().join(".zshrc")).unwrap();
    // A signature taken within a second of its change is read again at the next look, which
    // would read the turned link by chance; past that second only the link can say it.
    std::thread::sleep(Duration::from_millis(1500));
    let mut w = looking(&mac);
    let before = read_by(&mac, PROFILES);
    let next = elsewhere.join("next");
    symlink(&zprofile, &next).unwrap();
    std::fs::rename(next, &hop).unwrap();
    w.until("read", |v| count(v, "changed") == 1);
    assert_ne!(read_by(&mac, PROFILES), before);
    assert_eq!(mac.journaled(".zshrc", "changed"), ["has_content"]);
    assert!(w.stop().success());
}

/// A watcher that does not look at what to watch while a test runs, which ends within the minute
/// a look waits at most: what it owes is not made.
fn not_looking(mac: &Mac) -> Watcher {
    let mut cmd = mac.watch_cmd();
    cmd.args(["--alive-every", "3600"]);
    Watcher::start(cmd).started()
}

#[test]
fn a_reading_of_every_place_owed_when_the_watcher_stops_is_made_after_it_starts_again() {
    // A shell profile that is a link to a launch agent spelled in another case: a write to the
    // launch agent is read as the launch agents' alone, and every place is owed. The watcher
    // stops before its next look, as when the app quits or the Mac restarts.
    use std::os::unix::fs::symlink;
    let mac = Mac::new("owed-restart");
    let file = mac.put(
        "Library/LaunchAgents/helper.plist",
        "<plist><dict/></plist>\n",
    );
    let link = mac.home().join("LIBRARY/LaunchAgents/helper.plist");
    symlink(link, mac.home().join(".zshrc")).unwrap();
    let mut w = not_looking(&mac);
    let profiles = read_by(&mac, PROFILES);
    std::fs::write(&file, "changed\n").unwrap();
    // Read as the launch agents' alone, or, when macOS groups the events into a scan below, as
    // every place's: either way the profile is read by the time the next watcher has started.
    w.next("read");
    assert!(w.stop().success());
    let mut w = mac.watch();
    w.next("watching");
    w.next("read");
    assert_ne!(read_by(&mac, PROFILES), profiles);
    assert!(w.stop().success());
}

#[test]
fn a_change_only_another_readings_link_reaches_is_found_after_the_watcher_starts_again() {
    // A hook sample of a checkout, which git never runs, that `~/.zshrc` links to by a name in
    // another case: the reading of the hooks finds nothing to record, and only a reading of
    // every place finds the profile changed. The watcher stops before it makes that reading.
    use std::os::unix::fs::symlink;
    let mac = Mac::new("owed-sample");
    mac.put("dev/app/.git/HEAD", "ref: refs/heads/main\n");
    let sample = mac.put(
        "dev/app/.git/hooks/pre-commit.sample",
        "#!/bin/sh\nexit 0\n",
    );
    let link = mac.home().join("dev/app/.git/HOOKS/pre-commit.sample");
    symlink(link, mac.home().join(".zshrc")).unwrap();
    mac.run();
    let mut w = not_looking(&mac);
    std::fs::write(&sample, "#!/bin/sh\necho two\n").unwrap();
    // Read as the hooks' alone, or, when macOS groups the events into a scan below, as every
    // place's: either way the profile is found by the time the next watcher has started.
    w.next("read");
    assert!(w.stop().success());
    let mut w = mac.watch();
    w.next("watching");
    w.next("read");
    assert!(w.stop().success());
    assert!(!mac.journaled(".zshrc", "changed").is_empty());
}

#[test]
fn what_a_watcher_set_aside_as_no_longer_read_before_a_run_is_said_once_by_that_run() {
    // On a store of an earlier build, the watcher's first reading of every place closes what no
    // row of this build names. A watcher's lines are not where a person is told, so the next
    // run's line says how many facts were set aside, and so does the status of that check, in
    // its message and its text; the run after says nothing more.
    let mac = Mac::new("set-aside");
    mac.put(".zshrc", "export A=1\n");
    mac.run();
    // A shell profile an earlier build read and this one has no row for, as it left it: its
    // facts, one of them with two values, and two it had retracted before, not set aside now.
    let earlier = |subject: &str| {
        let db = Connection::open(mac.store()).unwrap();
        db.execute(
            "INSERT INTO entity (id, type) VALUES (?1, 'file')",
            [subject],
        )
        .unwrap();
        let copy = |layer: &str, retracted_by: Option<&str>, predicate: &str, object: &str| {
            db.execute(
                "INSERT INTO assertion (layer, subject, predicate, object, reader, scope, kind,
                                        source_ref, basis, observed_at, run_id, retracted_by,
                                        retracted_at)
                 SELECT ?2, ?1, predicate, COALESCE(?5, object), reader, scope, kind, source_ref,
                        basis, observed_at, run_id, ?3, IIF(?3 IS NULL, NULL, observed_at)
                 FROM assertion WHERE layer = 'live' AND subject = 'file:machine:mac/.zshrc'
                   AND kind = 'shell profiles of zsh and bash' AND predicate LIKE ?4",
                rusqlite::params![
                    subject,
                    layer,
                    retracted_by,
                    predicate,
                    (!object.is_empty()).then_some(object)
                ],
            )
            .unwrap()
        };
        assert_eq!(copy("live", None, "%", ""), 2);
        assert_eq!(copy("live", None, "watched_as", "an earlier value"), 1);
        assert_eq!(copy("retracted", Some("an-earlier-run"), "%", ""), 2);
    };
    let said = || {
        let out = mac.run_cmd().output().unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap()
    };
    let status_text = || {
        let out = mac
            .immunity()
            .args([
                "status",
                "--system-root",
                mac.sys().to_str().unwrap(),
                "--coverage",
                "--store",
            ])
            .arg(mac.store())
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap()
    };
    let set_aside = || mac.status()["last_finished_run"]["set_aside"].clone();
    let note = "3 facts set aside as no longer read by this version, not counted as removed";
    for subject in ["file:machine:mac/.zfoo", "file:machine:mac/.zbar"] {
        earlier(subject);
        let before = set_aside();
        assert!(mac.watch().started().stop().success());
        // The watcher closed them, so the run finds nothing left to close itself; the check
        // before still counts only what was set aside up to it.
        let closed_by = mac.rows(&format!(
            "SELECT run_id FROM journal WHERE entry = 'retired' AND subject = '{subject}'"
        ));
        assert_eq!(closed_by.len(), 3, "{closed_by:?}");
        assert!(
            closed_by.iter().all(|r| r.starts_with("watch-")),
            "{closed_by:?}"
        );
        assert_eq!(set_aside(), before);
        let line = said();
        assert!(line.contains(note), "{line}");
        assert_eq!(set_aside(), 3);
        let text = status_text();
        assert!(
            text.lines().any(|l| l.trim_start().starts_with("Set aside")
                && l.contains("3 facts as no longer read by this version")),
            "{text}"
        );
    }
    let again = said();
    assert!(!again.contains("no longer read by this version"), "{again}");
    assert_eq!(set_aside(), 0);
    assert!(!status_text().contains("as no longer read by this version"));
}
