//! The collector under a temporary root, with the event-level stand's sensor
//! messages and the hard stand's line generator and run counter.
#[path = "event_level/collector.rs"]
mod collector;
mod common;
#[path = "hard/measure.rs"]
mod measure;
#[path = "hard/sensor.rs"]
mod sensor;

use common::Scratch;
use serde_json::{Value, json};
use std::fs::{self, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

// Adapt the event-level stand's file emitter to a child with stdout already
// connected. Record each start after setting the signal disposition. In EOF
// mode close the pipe but stay alive, so a missing stop cannot pass by luck.
const SENSOR: &str = r#"#!/usr/bin/perl
use strict;
use warnings;
$SIG{TERM} = 'IGNORE';
if ($ARGV[0] eq '--list-events') {
    open my $list, '<', 'list' or die $!;
    while (<$list>) {
        next if -e 'subset' && /^gatekeeper_user_override$/;
        print;
    }
    exit 0;
}
open my $starts, '>>', 'sensors-started' or die $!;
print $starts "$$ ", getpgrp(0), " @ARGV\n";
close $starts;
exit 1 if -e 'fail';
while (-e 'wait') { select undef, undef, undef, 0.01 }
if (-e 'emit') {
    open my $emit, '<', 'emit' or die $!;
    local $/;
    my $data = <$emit>;
    syswrite(STDOUT, $data);
}
close STDOUT if -e 'eof';
sleep 60;
"#;

fn until(mut ready: impl FnMut() -> bool) {
    let start = Instant::now();
    while !ready() {
        assert!(start.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn gone(pid: &str) -> bool {
    !Command::new("/bin/kill")
        .args(["-0", pid])
        .output()
        .unwrap()
        .status
        .success()
}

struct Stand {
    dir: Scratch,
    child: Option<Child>,
}

impl Stand {
    fn new() -> Self {
        // Keep the socket name below sockaddr_un's limit even with a long TMPDIR. Tests run side
        // by side in one process, where the clock alone can give two of them one name.
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let tag = format!("cd{}", NEXT.fetch_add(1, Ordering::Relaxed));
        let dir = Scratch::at(Path::new("/private/tmp").join(common::unique(&tag)));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o700)).unwrap();
        fs::write(dir.join("sensor"), SENSOR).unwrap();
        fs::set_permissions(dir.join("sensor"), Permissions::from_mode(0o700)).unwrap();
        fs::copy(common::answer("eslogger/es-root.out"), dir.join("list")).unwrap();
        Self { dir, child: None }
    }

    fn spawn(&self, extra: &[&str]) -> Child {
        Command::new(env!("CARGO_BIN_EXE_immunity-collector"))
            .process_group(0)
            .env_clear()
            .current_dir(&self.dir)
            .arg("--dir")
            .arg(&self.dir)
            .arg("--eslogger")
            .arg(self.dir.join("sensor"))
            .args(extra)
            .spawn()
            .unwrap()
    }

    fn start(&mut self, extra: &[&str]) {
        let mut child = self.spawn(extra);
        until(|| {
            assert!(child.try_wait().unwrap().is_none());
            self.dir.join("switch/sock").exists()
        });
        self.child = Some(child);
    }

    fn end(&mut self, signal: &str) {
        let child = self.child.as_mut().unwrap();
        assert!(
            Command::new("/bin/kill")
                .args([signal, &child.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        until(|| child.try_wait().unwrap().is_some());
        assert!(child.wait().unwrap().success());
        self.child = None;
    }

    fn switch(&self, request: &[u8]) -> String {
        let mut stream = UnixStream::connect(self.dir.join("switch/sock")).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream.write_all(request).unwrap();
        let mut word = String::new();
        stream.read_to_string(&mut word).unwrap();
        word.trim_end().to_string()
    }

    fn starts(&self) -> String {
        fs::read_to_string(self.dir.join(collector::SENSORS_STARTED)).unwrap_or_default()
    }

    fn pid(&self, index: usize) -> String {
        until(|| self.starts().lines().count() > index);
        let starts = self.starts();
        let mut fields = starts.lines().nth(index).unwrap().split_whitespace();
        let pid = fields.next().unwrap();
        // The recorder leads a group of its own, so it leaves out none of the daemon's events.
        assert_eq!(fields.next(), Some(pid));
        pid.to_owned()
    }

    fn logs(&self) -> Vec<PathBuf> {
        let mut files: Vec<_> = fs::read_dir(self.dir.join("log"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|ext| ext == "jsonl"))
            .collect();
        files.sort();
        files
    }
}

impl Drop for Stand {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut()
            && child.try_wait().unwrap().is_none()
        {
            self.end("-TERM");
        }
    }
}

#[test]
fn off_waits_for_the_child_survives_restart_and_on_respects_a_persons_pause() {
    let mut stand = Stand::new();
    stand.start(&[]);
    let first = stand.pid(0);
    assert_eq!(stand.switch(b"x"), "refused");
    assert_eq!(stand.switch(b"1"), "already_recording");
    assert_eq!(stand.switch(b"0"), "stopped");
    assert!(gone(&first));
    stand.end("-TERM");
    stand.start(&[]);
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(stand.starts().lines().count(), 1);
    assert_eq!(stand.switch(b"1"), "started");
    stand.pid(1);
    stand.end("-TERM");
    fs::write(stand.dir.join("recording"), "paused\n").unwrap();
    stand.start(&[]);
    assert_eq!(stand.switch(b"1"), "left_paused");
    assert_eq!(stand.switch(b"0"), "not_recording");
    assert_eq!(stand.switch(b"1"), "left_paused");
    assert_eq!(stand.starts().lines().count(), 2);
    assert_eq!(
        fs::read_to_string(stand.dir.join("recording"))
            .unwrap()
            .trim(),
        "paused"
    );
}

#[test]
fn termination_reaps_the_sensor_even_with_a_silent_pipe() {
    for signal in ["-TERM", "-INT"] {
        let mut stand = Stand::new();
        stand.start(&[]);
        let pid = stand.pid(0);
        assert!(!gone(&pid));
        stand.end(signal);
        assert!(gone(&pid));
    }
}

#[test]
fn repeated_failed_starts_never_make_a_log() {
    let mut stand = Stand::new();
    fs::write(stand.dir.join("fail"), []).unwrap();
    stand.start(&["--restart-ms", "50"]);
    stand.pid(2);
    assert!(stand.logs().is_empty());
}

#[test]
fn eof_bound_log_failure_and_the_switch_stop_the_child_before_the_restart_delay() {
    for cause in ["eof", "bound", "log", "switch"] {
        let mut stand = Stand::new();
        fs::write(stand.dir.join("wait"), []).unwrap();
        fs::write(
            stand.dir.join("emit"),
            format!("{}\n", collector::full(7, &["git"], collector::token(222))),
        )
        .unwrap();
        if cause == "eof" {
            fs::write(stand.dir.join("eof"), []).unwrap();
        }
        let bound = if cause == "bound" {
            "0"
        } else {
            common::UNBOUNDED
        };
        stand.start(&["--restart-ms", "400", "--bound", bound]);
        let pid = stand.pid(0);
        assert!(!gone(&pid));
        let log = stand.dir.join("log");
        if cause == "log" {
            fs::set_permissions(&log, Permissions::from_mode(0o500)).unwrap();
        }
        let release = Instant::now();
        if cause == "switch" {
            assert_eq!(stand.switch(b"0"), "stopped");
            assert_eq!(stand.switch(b"1"), "started");
            assert!(gone(&pid));
        } else {
            fs::remove_file(stand.dir.join("wait")).unwrap();
            until(|| gone(&pid));
            if cause == "log" {
                fs::set_permissions(&log, Permissions::from_mode(0o700)).unwrap();
                assert!(stand.logs().is_empty());
            } else {
                assert_eq!(sensor::runs_in_log(&log)[0].last, 7);
            }
        }
        stand.pid(1);
        assert!(release.elapsed() >= Duration::from_millis(400), "{cause}");
    }
}

#[test]
fn each_run_keeps_sequence_gaps_and_discovers_the_kinds_again() {
    let mut stand = Stand::new();
    let maker = sensor::LineMaker::new();
    let mut input = Vec::new();
    for n in [4, 8] {
        maker.line(&mut input, n, "2026-10-04T00:00:02.000000002Z");
    }
    fs::write(stand.dir.join("emit"), input).unwrap();
    stand.start(&["--restart-ms", "50"]);
    stand.pid(0);
    let log = stand.dir.join("log");
    until(|| {
        sensor::runs_in_log(&log)
            .first()
            .is_some_and(|r| r.last == 8)
    });
    assert_eq!(stand.switch(b"0"), "stopped");
    fs::write(stand.dir.join("subset"), []).unwrap();
    assert_eq!(stand.switch(b"1"), "started");
    stand.pid(1);
    until(|| {
        sensor::runs_in_log(&log)
            .get(1)
            .is_some_and(|r| r.last == 8)
    });
    for file in stand.logs() {
        let lines = fs::read_to_string(file).unwrap();
        let seq: Vec<_> = lines
            .lines()
            .map(|l| {
                let event: Value = serde_json::from_str(l).unwrap();
                assert_eq!(event["global_seq_num"], event["seq_num"]);
                event["seq_num"].as_u64().unwrap()
            })
            .collect();
        assert_eq!(seq, [4, 8]);
    }
    let args: Value =
        serde_json::from_slice(&fs::read(stand.dir.join("collects")).unwrap()).unwrap();
    assert_eq!(
        args,
        json!([
            stand.dir.join("sensor"),
            "exec",
            "create",
            "rename",
            "deleteextattr"
        ])
    );
    let starts = stand.starts();
    let kinds: Vec<_> = starts
        .lines()
        .map(|l| l.split_whitespace().skip(2).collect::<Vec<_>>())
        .collect();
    assert_eq!(
        kinds[0],
        [
            "exec",
            "create",
            "rename",
            "deleteextattr",
            "gatekeeper_user_override"
        ]
    );
    assert_eq!(kinds[1], &kinds[0][..4]);
}

#[test]
fn the_four_real_events_match_immunity_filter_in_files_only_the_owner_can_read() {
    let mut stand = Stand::new();
    let input = concat!(
        include_str!("answers/eslogger/exec.jsonl"),
        include_str!("answers/eslogger/create.jsonl"),
        include_str!("answers/eslogger/rename.jsonl"),
        include_str!("answers/eslogger/deleteextattr.jsonl"),
    );
    fs::write(stand.dir.join("emit"), input).unwrap();
    fs::write(stand.dir.join("wait"), []).unwrap();
    stand.start(&[]);
    stand.pid(0);
    assert!(stand.logs().is_empty());
    fs::remove_file(stand.dir.join("wait")).unwrap();
    until(|| {
        stand
            .logs()
            .first()
            .is_some_and(|path| fs::read_to_string(path).unwrap().lines().count() == 4)
    });
    let file = &stand.logs()[0];
    assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    let lines = fs::read_to_string(file).unwrap();
    let mut filter = common::filter(collector::FILTER)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    filter
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let expected = filter.wait_with_output().unwrap();
    assert!(expected.status.success());
    assert_eq!(lines.as_bytes(), expected.stdout);
    let first: Value = serde_json::from_str(lines.lines().next().unwrap()).unwrap();
    assert_eq!(
        first["event"]["exec"]["target"]["executable"]["path"],
        "/usr/bin/true"
    );
}

#[test]
fn off_stops_and_reports_a_failure_to_read_or_save_the_recording_state() {
    for blocked in ["recording", "recording.new"] {
        let mut stand = Stand::new();
        stand.start(&[]);
        let pid = stand.pid(0);
        fs::create_dir(stand.dir.join(blocked)).unwrap();
        assert_eq!(stand.switch(b"0"), "stopped");
        assert!(gone(&pid));
        assert!(stand.dir.join("log/scripts.err").metadata().unwrap().len() > 0);
    }
}

const OLD: [&str; 4] = ["event-filter", "eslogger", "event-tidy", "event-switch"];
const JOB: &str = "daemons/ai.nuanu.immunity.core.collector.plist";
const LIB: &str = "top/event-level";

fn fixture(root: &Path, earlier: &str) -> collector::Scripts {
    use std::os::unix::fs::MetadataExt;
    let scripts = collector::Scripts::new(root, &root.join("top"), &root.join("daemons"));
    fs::create_dir(root.join("daemons")).unwrap();
    let uid = root.metadata().unwrap().uid().to_string();
    let answers = common::answer("launchctl");
    let tools = format!(
        r#"
stand='{}'
answers='{}'
launchctl_() {{
    job=${{2##*.}}
    case $1 in
        print)
            [ ! -e "$stand/unknown-$job" ] || return 1
            if [ -f "$stand/loaded-$job" ]; then
                /bin/cat "$answers/keeper.out"
            else
                /bin/cat "$answers/removed.err" >&2
                return 113
            fi ;;
        bootout)
            echo "$job" >>"$stand/stops"
            /bin/rm "$stand/loaded-$job"
            if [ -e "$stand/fail-$job" ]; then : >"$stand/unknown-$job"; fi ;;
        bootstrap)
            [ "$2" = system ] && [ "$3" = "$PLIST" ] && [ -f "$3" ] || return 1
            : >"$stand/loaded-collector" ;;
        *) exit 64 ;;
    esac
}}
verify_() {{
    [ "$1" = --verify ] && [ ! -e "$stand/bad-signature" ]
}}
backup_() {{
    echo "$*" >>"$stand/backup"
    return 1
}}
"#,
        root.display(),
        answers.display()
    );
    for name in ["jobs.sh", "install", "uninstall", "bundle"] {
        let text = fs::read_to_string(Path::new("scripts/collector").join(name)).unwrap();
        let text = text
            .replace(" -o root -g wheel", "")
            .replace("/usr/sbin/chown root:wheel", "/usr/bin/true")
            .replace("/usr/bin/codesign", "verify_")
            .replace("/usr/bin/tmutil", "backup_")
            .replace(
                "for d in / /Library '/Library/Application Support'",
                "for d in",
            )
            .replace(")\" = 0 ]", &format!(")\" = {uid} ]"));
        let text = if name == "jobs.sh" {
            format!("{tools}\n{text}")
        } else {
            text
        };
        scripts.write(&root.join(name), &text, &[]);
    }
    let output = Command::new("/bin/sh")
        .arg(scripts.ready(&root.join("bundle")))
        .arg(root.join("sensor"))
        .arg(root)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let contents = root.join("Immunity Events.app/Contents");
    assert_eq!(
        fs::read(contents.join("MacOS/immunity-collector")).unwrap(),
        SENSOR.as_bytes()
    );
    assert_eq!(fs::read_dir(&contents).unwrap().count(), 2);
    fs::create_dir(contents.join("_CodeSignature")).unwrap();
    fs::write(contents.join("_CodeSignature/CodeResources"), []).unwrap();
    if earlier == "none" {
        return scripts;
    }
    let lib = scripts.lib();
    for d in ["run", "switch", "log", "off"] {
        fs::create_dir_all(lib.join(d)).unwrap();
    }
    for f in [
        "run/switch.lock",
        "collects",
        "log/eslogger.err",
        "log/scripts.err",
        "log/removed",
        "log/exec-20261212T18.jsonl",
        "uninstall",
        "immunity-filter",
    ] {
        fs::write(lib.join(f), "old").unwrap();
    }
    for (f, _) in collector::INSTALLED {
        fs::write(lib.join(f), []).unwrap();
    }
    for job in OLD {
        let plist = format!("ai.nuanu.immunity.core.{job}.plist");
        let shipped = Path::new(collector::SCRIPTS).join(&plist);
        if OLD[..2].contains(&job) && earlier != "on" {
            if earlier == "off" {
                fs::copy(shipped, lib.join("off").join(plist)).unwrap();
            }
            continue;
        }
        let path = root.join("daemons").join(plist);
        fs::copy(shipped, &path).unwrap();
        if job == "event-tidy" {
            collector::with_cap(&path, "5368709120");
        }
        fs::write(root.join(format!("loaded-{job}")), []).unwrap();
    }
    scripts
}

fn install(root: &Path, extra: &[&str]) -> std::process::Output {
    use std::os::unix::fs::MetadataExt;
    Command::new("/bin/sh")
        .arg(root.join("install"))
        .arg(root.join("Immunity Events.app"))
        .arg("--reader")
        .arg(root.metadata().unwrap().uid().to_string())
        .args(extra)
        .env_clear()
        .output()
        .unwrap()
}

fn ready(root: &Path) -> bool {
    Command::new("/bin/sh")
        .args(["-c", r#". "$1" && handover ready"#, "test"])
        .arg(root.join("top/jobs.sh"))
        .env_clear()
        .output()
        .unwrap()
        .status
        .success()
}

#[test]
fn install_loads_one_job_with_the_requested_association_and_private_log_and_switch() {
    let stand = Stand::new();
    let root = &stand.dir;
    fixture(root, "none");
    let out = install(root, &["--app-bundle-id", "org.example.Reader"]);
    assert!(out.status.success(), "{out:?}");
    let exe = root.join("top/Immunity Events.app/Contents/MacOS/immunity-collector");
    assert_eq!(
        collector::tidy_args(&root.join(JOB)),
        [exe.to_str().unwrap(), "--log-gib", "2"]
    );
    assert!(root.join("loaded-collector").exists());
    for (path, mode) in [
        (exe, 0o755),
        (root.join(JOB), 0o644),
        (root.join(LIB).join("log"), 0o700),
        (root.join(LIB).join("switch"), 0o700),
    ] {
        assert_eq!(
            path.metadata().unwrap().permissions().mode() & 0o777,
            mode,
            "{path:?}"
        );
    }
    let output = Command::new("/usr/bin/plutil")
        .args(["-convert", "json", "-o", "-"])
        .arg(root.join(JOB))
        .output()
        .unwrap();
    let job: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(job["Label"], "ai.nuanu.immunity.core.collector");
    assert_eq!(job["KeepAlive"], true);
    assert_eq!(
        job["AssociatedBundleIdentifiers"],
        json!(["org.example.Reader"])
    );
    assert_eq!(
        fs::read_to_string(root.join("backup")).unwrap(),
        format!("addexclusion {}/log\n", root.join(LIB).display())
    );
}

#[test]
fn invalid_arguments_or_signature_leave_the_earlier_recording_running() {
    let stand = Stand::new();
    let root = &stand.dir;
    fixture(root, "on");
    for args in [
        ["--reader", "0"],
        ["--log-gib", "0"],
        ["--log-gib", "1048577"],
        ["--app-bundle-id", "bad id"],
    ] {
        assert_eq!(install(root, &args).status.code(), Some(64));
    }
    fs::write(root.join("bad-signature"), []).unwrap();
    assert!(!install(root, &[]).status.success());
    fs::remove_file(root.join("bad-signature")).unwrap();
    assert!(
        Command::new("/usr/bin/plutil")
            .args([
                "-replace",
                "CFBundleIdentifier",
                "-string",
                "org.example.Another"
            ])
            .arg(root.join("Immunity Events.app/Contents/Info.plist"))
            .status()
            .unwrap()
            .success()
    );
    assert!(!install(root, &[]).status.success());
    assert!(!root.join(JOB).exists());
    for job in OLD {
        assert!(root.join(format!("loaded-{job}")).exists());
    }
}

#[test]
fn off_and_paused_at_install_retire_immediately_and_keep_the_log() {
    for state in ["off", "paused"] {
        let stand = Stand::new();
        let root = &stand.dir;
        fixture(root, state);
        let out = install(root, &["--log-gib", "3"]);
        assert!(out.status.success(), "{out:?}");
        assert_eq!(collector::tidy_args(&root.join(JOB))[2], "3");
        assert_eq!(
            fs::read_to_string(root.join("stops")).unwrap(),
            "event-tidy\nevent-switch\n"
        );
        assert!(!root.join(LIB).join("run").exists());
        assert_eq!(
            fs::read(root.join(LIB).join("log/removed")).unwrap(),
            b"old"
        );
    }
}

#[test]
fn a_failed_confirmation_at_each_stop_retries_from_the_first_job_without_losing_the_log() {
    for job in OLD {
        let stand = Stand::new();
        let root = &stand.dir;
        let scripts = fixture(root, "on");
        let out = install(root, &[]);
        assert!(out.status.success(), "{out:?}");
        scripts.ready(&root.join("top/jobs.sh"));
        assert_eq!(collector::tidy_args(&root.join(JOB))[2], "5");
        assert!(!root.join("stops").exists());
        fs::write(root.join(format!("fail-{job}")), []).unwrap();
        assert!(!ready(root));
        assert_eq!(
            fs::read_to_string(root.join("stops"))
                .unwrap()
                .lines()
                .last(),
            Some(job)
        );
        assert_eq!(fs::read_dir(root.join("daemons")).unwrap().count(), 5);
        fs::remove_file(root.join(format!("unknown-{job}"))).unwrap();
        assert!(ready(root));
        assert_eq!(
            fs::read_to_string(root.join("stops"))
                .unwrap()
                .lines()
                .collect::<Vec<_>>(),
            OLD
        );
        assert_eq!(fs::read_dir(root.join("daemons")).unwrap().count(), 1);
        let lib = scripts.lib();
        for name in [
            "eslogger.err",
            "scripts.err",
            "removed",
            "exec-20261212T18.jsonl",
        ] {
            assert_eq!(fs::read(lib.join("log").join(name)).unwrap(), b"old");
        }
        assert_eq!(fs::read_dir(lib).unwrap().count(), 3);
    }
}

#[test]
fn removal_during_the_wait_requires_confirmed_stops_and_preserves_the_outer_lock() {
    use std::os::unix::fs::MetadataExt;
    let stand = Stand::new();
    let root = &stand.dir;
    let scripts = fixture(root, "on");
    assert!(install(root, &[]).status.success());
    let lock = root.join("top.collector.lock");
    let inode = lock.metadata().unwrap().ino();
    let remove = |path: &str| {
        Command::new("/bin/sh")
            .arg(scripts.ready(&root.join(path)))
            .output()
            .unwrap()
            .status
            .success()
    };
    fs::write(root.join("unknown-collector"), []).unwrap();
    assert!(!remove("top/uninstall"));
    assert_eq!(fs::read(scripts.lib().join("log/removed")).unwrap(), b"old");
    fs::remove_file(root.join("unknown-collector")).unwrap();
    assert!(remove("top/uninstall"));
    assert!(!root.join("top").exists());
    assert_eq!(fs::read_dir(root.join("daemons")).unwrap().count(), 0);
    assert!(remove("uninstall"));
    assert_eq!(lock.metadata().unwrap().ino(), inode);
}

#[test]
fn each_partial_removal_resumes_without_becoming_a_pause() {
    let stand = Stand::new();
    let root = &stand.dir;
    let scripts = fixture(root, "on");
    assert!(install(root, &[]).status.success());
    let lib = scripts.lib();
    for name in ["event-tidy", "event-switch", "event-filter", "eslogger"] {
        let path = root.join(format!("daemons/ai.nuanu.immunity.core.{name}.plist"));
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(!ready(root));
        assert!(lib.join("run/switch.lock").exists());
        fs::remove_dir(&path).unwrap();
    }
    for name in [
        "collect.sh",
        "recording.sh",
        "switch.zsh",
        "tidy.sh",
        "tidy-job.sh",
        "rotated.sh",
        "immunity-event-filter",
        "immunity-event-switch",
        "immunity-log-cleanup",
        "immunity-filter",
        "uninstall",
    ] {
        let path = lib.join(name);
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(!ready(root));
        assert!(lib.join("run/switch.lock").exists());
        fs::remove_dir(&path).unwrap();
    }
    fs::remove_dir(lib.join("off")).unwrap();
    fs::remove_file(lib.join("run/switch.lock")).unwrap();
    assert!(ready(root));
    assert!(!lib.join("run").exists());
    assert_eq!(fs::read(lib.join("log/removed")).unwrap(), b"old");
}

#[test]
fn either_lock_a_failed_write_and_an_earlier_off_or_pause_each_block_takeover() {
    let stand = Stand::new();
    let root = &stand.dir;
    let scripts = fixture(root, "on");
    assert!(install(root, &[]).status.success());
    let lib = scripts.lib();
    for path in [root.join("top.collector.lock"), lib.join("run/switch.lock")] {
        let held = fs::File::open(path).unwrap();
        held.lock().unwrap();
        assert!(!ready(root));
        common::release(held);
    }
    fs::create_dir(root.join("top/collector.probe")).unwrap();
    assert!(!ready(root));
    fs::remove_dir(root.join("top/collector.probe")).unwrap();
    for job in &OLD[..2] {
        let plist = format!("ai.nuanu.immunity.core.{job}.plist");
        fs::rename(
            root.join("daemons").join(&plist),
            lib.join("off").join(plist),
        )
        .unwrap();
        assert!(!ready(root));
    }
    fs::remove_dir_all(lib.join("off")).unwrap();
    assert!(!ready(root));
    assert!(!root.join("stops").exists());
}

#[test]
fn refusals_retry_and_only_both_kinds_from_one_sensor_can_begin_the_stops() {
    let mut stand = Stand::new();
    let scripts = fixture(&stand.dir, "on");
    assert!(install(&stand.dir, &[]).status.success());
    let lib = scripts.lib();
    let root = stand.dir.to_path_buf();
    for name in ["fail", "unknown-eslogger", "eof"] {
        fs::write(root.join(name), []).unwrap();
    }
    let args = ["--dir", lib.to_str().unwrap(), "--restart-ms", "50"];
    stand.child = Some(stand.spawn(&args));
    stand.pid(1);
    let exec = include_str!("answers/eslogger/exec.jsonl");
    let file = include_str!("answers/eslogger/create.jsonl");
    fs::write(root.join("emit"), exec).unwrap();
    fs::remove_file(root.join("fail")).unwrap();
    stand.pid(3);
    fs::write(root.join("emit"), file).unwrap();
    stand.pid(5);
    assert!(!root.join("stops").exists());
    fs::write(root.join("emit"), format!("{exec}{file}")).unwrap();
    fs::remove_file(root.join("eof")).unwrap();
    until(|| root.join("stops").exists());
    stand.end("-TERM");
    assert_eq!(
        fs::read_to_string(root.join("stops")).unwrap(),
        "event-filter\n"
    );
    assert_eq!(fs::read(lib.join("collects")).unwrap(), b"old");
    assert_eq!(fs::read_dir(lib.join("switch")).unwrap().count(), 0);
    assert_eq!(fs::read_dir(lib.join("log")).unwrap().count(), 4);
    for entry in fs::read_dir(lib.join("log")).unwrap() {
        assert_eq!(fs::read(entry.unwrap().path()).unwrap(), b"old");
    }
    assert!(root.join("top/collector.err").metadata().unwrap().len() > 0);
}

#[test]
fn the_proven_sensor_keeps_its_buffer_for_the_first_new_run() {
    let mut stand = Stand::new();
    let scripts = fixture(&stand.dir, "on");
    assert!(install(&stand.dir, &[]).status.success());
    let lib = scripts.lib();
    let events = concat!(
        include_str!("answers/eslogger/exec.jsonl"),
        include_str!("answers/eslogger/create.jsonl"),
        include_str!("answers/eslogger/rename.jsonl")
    );
    fs::write(stand.dir.join("emit"), events).unwrap();
    stand.child = Some(stand.spawn(&["--dir", lib.to_str().unwrap(), "--log-gib", "5"]));
    until(|| {
        assert!(stand.child.as_mut().unwrap().try_wait().unwrap().is_none());
        fs::read_dir(lib.join("log")).unwrap().flatten().any(|e| {
            e.path().extension().is_some_and(|ext| ext == "jsonl")
                && fs::read(e.path()).is_ok_and(|line| {
                    serde_json::from_slice::<Value>(&line)
                        .is_ok_and(|m| m["event"]["rename"]["destination"].is_string())
                })
        })
    });
    assert_eq!(stand.starts().lines().count(), 1);
    assert!(lib.join("switch/sock").exists());
    assert!(
        serde_json::from_slice::<Vec<String>>(&fs::read(lib.join("collects")).unwrap())
            .unwrap()
            .contains(&"exec".to_string())
    );
}

#[test]
fn an_off_during_a_silent_probe_stops_it_and_on_allows_another_try() {
    let mut stand = Stand::new();
    let scripts = fixture(&stand.dir, "on");
    assert!(install(&stand.dir, &[]).status.success());
    let lib = scripts.lib();
    let lock = fs::File::open(lib.join("run/switch.lock")).unwrap();
    stand.child = Some(stand.spawn(&["--dir", lib.to_str().unwrap(), "--restart-ms", "50"]));
    let first = stand.pid(0);
    lock.lock().unwrap();
    let switch = |on| {
        for job in &OLD[..2] {
            let plist = format!("ai.nuanu.immunity.core.{job}.plist");
            let active = stand.dir.join("daemons").join(&plist);
            let off = lib.join("off").join(&plist);
            if on {
                fs::rename(off, active)
            } else {
                fs::rename(active, off)
            }
            .unwrap();
        }
    };
    switch(false);
    lock.unlock().unwrap();
    until(|| gone(&first));
    assert!(!ready(&stand.dir));
    assert_eq!(stand.starts().lines().count(), 1);
    lock.lock().unwrap();
    switch(true);
    lock.unlock().unwrap();
    stand.pid(1);
    stand.end("-TERM");
    assert!(!stand.dir.join("stops").exists());
    assert_eq!(fs::read(lib.join("collects")).unwrap(), b"old");
}

#[test]
fn a_saved_new_job_cap_wins_over_the_earlier_one_and_association_is_optional() {
    let stand = Stand::new();
    let root = &stand.dir;
    fixture(root, "on");
    let job = root.join(JOB);
    fs::copy(
        root.join("daemons/ai.nuanu.immunity.core.event-tidy.plist"),
        &job,
    )
    .unwrap();
    collector::with_args(&job, &["collector".into(), "--log-gib".into(), "7".into()]);
    let out = install(root, &[]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(collector::tidy_args(&job)[2], "7");
    let output = Command::new("/usr/bin/plutil")
        .args(["-convert", "json", "-o", "-"])
        .arg(job)
        .output()
        .unwrap();
    let plist: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(plist.get("AssociatedBundleIdentifiers").is_none());
}
