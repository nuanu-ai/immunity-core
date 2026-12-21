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

    fn start(&mut self, extra: &[&str]) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_immunity-collector"))
            .process_group(0)
            .env_clear()
            .current_dir(&self.dir)
            .arg("--dir")
            .arg(&self.dir)
            .arg("--eslogger")
            .arg(self.dir.join("sensor"))
            .args(extra)
            .spawn()
            .unwrap();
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
