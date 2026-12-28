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
use std::time::{Duration, Instant, SystemTime};

// Adapt the event-level stand's file emitter to a child with stdout already
// connected. Record each start after setting the signal disposition. In EOF
// mode close the pipe but stay alive, so a missing stop cannot pass by luck.
const SENSOR: &str = r#"#!/usr/bin/perl
use strict;
use warnings;
$SIG{TERM} = 'IGNORE';
if ($ARGV[0] eq '--list-events') {
    open my $listings, '>>', 'listings' or die $!;
    print $listings "$$\n";
    close $listings;
    while (-e 'wait-list') { select undef, undef, undef, 0.01 }
    open my $list, '<', 'list' or die $!;
    while (<$list>) {
        next if -e 'no-exec' && /^exec$/;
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
# A sensor that keeps speaking, for what is written only with a line of its own.
while (-e 'again') {
    open my $again, '<', 'again' or die $!;
    local $/;
    my $data = <$again>;
    syswrite(STDOUT, $data);
    select undef, undef, undef, 0.01;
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
            // The file is there a moment before the daemon listens on it.
            UnixStream::connect(self.dir.join("switch/sock")).is_ok()
        });
        self.child = Some(child);
    }

    fn start_installed(&mut self) {
        let lib = self.dir.join(LIB);
        std::os::unix::fs::symlink(lib.join("switch"), self.dir.join("switch")).unwrap();
        // No test can wait this delay out, so a sensor that comes back came at once.
        self.start(&["--dir", lib.to_str().unwrap(), "--restart-ms", "60000"]);
    }

    fn pause(&self, args: &[&str]) {
        let out = Command::new("/bin/sh")
            .arg(self.dir.join("top/pause"))
            .args(args)
            .env_clear()
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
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
    let state_file = stand.dir.join("recording");
    assert_eq!(
        state_file.metadata().unwrap().permissions().mode() & 0o777,
        0o644
    );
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
fn file_events_without_exec_are_reported_before_any_sensor_starts() {
    let mut stand = Stand::new();
    fs::write(stand.dir.join("no-exec"), []).unwrap();
    stand.start(&[]);
    until(|| {
        stand
            .dir
            .join("log/scripts.err")
            .metadata()
            .is_ok_and(|m| m.len() > 0)
    });
    assert!(stand.starts().is_empty());
}

#[test]
fn connections_come_by_a_pipe_of_the_daemons_own_and_each_run_begins_with_their_writer() {
    let mut stand = Stand::new();
    let first = format!("{}\n", collector::full(7, &["git"], collector::token(222)));
    fs::write(stand.dir.join("again"), first).unwrap();
    stand.start(&["--restart-ms", "0", "--bound", common::UNBOUNDED]);
    let pipe = stand.dir.join("run/connections.fifo");
    let mut writer = collector::connections_writer(&pipe);
    for (path, mode) in [(pipe.parent().unwrap(), 0o700), (&pipe, 0o600)] {
        let made = path.symlink_metadata().unwrap().permissions().mode();
        assert_eq!(made & 0o777, mode);
    }
    let said = |run: usize| -> Vec<Value> {
        let logs = stand.logs();
        let text = logs.get(run).map(|p| fs::read_to_string(p).unwrap());
        (text.unwrap_or_default().lines())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    };
    let came = |l: &Value| l["event"]["connections"]["attached"] == true;
    let one = |l: &Value| l["event"]["connection"]["remote_port"] == 443;
    // Between two runs nothing is taken, and the first may not have begun.
    until(|| said(0).iter().any(came));
    writeln!(writer, "{}", collector::connection(1)).unwrap();
    until(|| said(0).iter().any(one));
    assert_eq!(said(0).iter().filter(|l| came(l)).count(), 1);
    assert_eq!(stand.switch(b"0"), "stopped");
    // Nothing is written of what comes while nothing is recorded.
    writeln!(writer, "{}", collector::connection(2)).unwrap();
    let before = said(0);
    assert_eq!(stand.switch(b"1"), "started");
    until(|| said(1).len() >= 2);
    assert_eq!(said(0), before);
    let second = said(1);
    assert!(came(&second[0]), "{second:?}");
    assert!(!said(1).iter().any(one), "{:?}", said(1));
}

#[test]
fn repeated_failed_starts_never_make_a_log() {
    let mut stand = Stand::new();
    fs::write(stand.dir.join("fail"), []).unwrap();
    let start = Instant::now();
    stand.start(&["--restart-ms", "400"]);
    stand.pid(2);
    assert!(start.elapsed() >= Duration::from_millis(800));
    assert!(stand.logs().is_empty());
}

#[test]
fn the_log_is_kept_under_the_cap_given_and_under_two_gib_without_one() {
    let two_gib: &[&str] = &["--log-gib", "2"];
    for extra in [two_gib, &[]] {
        let mut stand = Stand::new();
        let log = stand.dir.join("log");
        fs::create_dir(&log).unwrap();
        fs::set_permissions(&log, Permissions::from_mode(0o700)).unwrap();
        // Three closed files of an earlier run, oldest first: 2.5 GiB together, none of it on
        // disk. The oldest alone has to go.
        let names =
            ["00", "01", "02"].map(|h| format!("exec-20260101T000000-20260101T{h}0000.jsonl"));
        for (i, mib) in [1024u64, 1024, 512].into_iter().enumerate() {
            let file = fs::File::create(log.join(&names[i])).unwrap();
            file.set_len(mib << 20).unwrap();
            let written = SystemTime::now() - Duration::from_secs(30 - 10 * i as u64);
            file.set_modified(written).unwrap();
        }
        stand.start(extra);
        until(|| log.join("removed").exists());
        // A pass that took more would have taken it by now.
        std::thread::sleep(Duration::from_millis(200));
        let left = names.each_ref().map(|name| log.join(name).exists());
        assert_eq!(left, [false, true, true], "{extra:?}");
    }
}

#[test]
fn each_end_stops_the_child_and_only_the_bound_or_a_persons_on_restarts_it_at_once() {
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
        let (bound, restart) = match cause {
            "bound" => ("0", "60000"),
            "switch" => (common::UNBOUNDED, "60000"),
            _ => (common::UNBOUNDED, "400"),
        };
        stand.start(&["--restart-ms", restart, "--bound", bound]);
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
        // With the long delay the pid itself says the start came at once.
        if restart == "400" {
            assert!(release.elapsed() >= Duration::from_millis(400), "{cause}");
        }
    }
}

#[test]
fn an_on_cancels_one_wait_and_an_off_after_it_still_stops() {
    let listings = |stand: &Stand| {
        let marks = fs::read_to_string(stand.dir.join("listings")).unwrap_or_default();
        marks.lines().map(str::to_owned).collect::<Vec<_>>()
    };
    // The off and the on both come while the kinds are listed. Then the sensor ends by itself,
    // the listing fails, or a second off comes before the listing is over.
    let stands = ["eof", "no-exec", "off"].map(|then| {
        let mut stand = Stand::new();
        let hold = stand.dir.join("wait-list");
        fs::write(&hold, []).unwrap();
        fs::write(stand.dir.join(then), []).unwrap();
        stand.start(&["--restart-ms", "60000"]);
        until(|| listings(&stand).len() == 1);
        assert_eq!(stand.switch(b"0"), "stopped");
        assert_eq!(stand.switch(b"1"), "started");
        if then == "off" {
            assert_eq!(stand.switch(b"0"), "stopped");
        }
        fs::remove_file(hold).unwrap();
        match then {
            "eof" => {
                let pid = stand.pid(0);
                until(|| gone(&pid));
            }
            // The failed listing did not answer the on, so one more comes at once.
            "no-exec" => until(|| listings(&stand).len() > 1),
            _ => until(|| gone(&listings(&stand)[0])),
        }
        if then != "off" {
            // This on turns nothing on, so it leaves the wait as it is.
            assert_eq!(stand.switch(b"1"), "already_recording");
        }
        stand
    });
    // The one bound: a wrong start comes at once and leaves its mark, which this gives it time
    // for. A right collector waits for a minute, so a slow machine cannot fail here.
    std::thread::sleep(Duration::from_secs(1));
    let seen = stands.each_ref().map(|stand| {
        let starts = stand.starts().lines().count();
        (listings(stand).len(), starts)
    });
    assert_eq!(seen, [(1, 1), (2, 0), (1, 0)]);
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
            "deleteextattr",
            "btm_launch_item_add",
            "openssh_login",
            "fork"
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
            "gatekeeper_user_override",
            "btm_launch_item_add",
            "openssh_login",
            "fork"
        ]
    );
    let without: Vec<_> = (kinds[0].iter())
        .filter(|k| **k != "gatekeeper_user_override")
        .copied()
        .collect();
    assert_eq!(kinds[1], without);
}

#[test]
fn the_real_events_match_immunity_filter_in_files_only_the_owner_can_read() {
    let mut stand = Stand::new();
    let input = concat!(
        include_str!("answers/eslogger/exec.jsonl"),
        include_str!("answers/eslogger/create.jsonl"),
        include_str!("answers/eslogger/rename.jsonl"),
        include_str!("answers/eslogger/deleteextattr.jsonl"),
        include_str!("answers/eslogger/btm_launch_item_add.jsonl"),
        include_str!("answers/eslogger/openssh_login.jsonl"),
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
            .is_some_and(|path| fs::read_to_string(path).unwrap().lines().count() == 14)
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
        assert_eq!(stand.switch(b"0"), "failed");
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
codesign='{}'
launchctl_() (
    job=${{2##*.}}
    case $1 in
        print)
            if [ -e "$stand/unknown-$job" ]; then
                /bin/rm "$stand/unknown-$job"
                return 1
            fi
            if [ -f "$stand/loaded-$job" ]; then
                /bin/cat "$answers/keeper.out"
            else
                /bin/cat "$answers/removed.err" >&2
                return 113
            fi ;;
        bootout)
            [ "$job" = collector ] || [ ! -e "$PLIST" ] || return 1
            echo "$job" >>"$stand/stops"
            /bin/rm "$stand/loaded-$job"
            if [ -e "$stand/fail-$job" ]; then /bin/mv "$stand/fail-$job" "$stand/unknown-$job"; fi ;;
        bootstrap)
            [ "$2" = system ] && [ -f "$3" ] || return 1
            label=${{3%.plist}}
            job=${{label##*.}}
            if [ "$job" = collector ]; then [ ! -d "$LIB/run" ] || return 1; fi
            echo "$job" >>"$stand/loads"
            : >"$stand/loaded-$job"
            # The daemon's sensor writes its first line at once, or macOS refuses it a moment
            # after the load.
            if [ "$job" = collector ]; then
                if [ -e "$stand/late-refusal" ]; then
                    (/bin/sleep 2; echo refused >>"$LIB/log/eslogger.err") >/dev/null 2>&1 &
                else
                    echo first >>"$LIB/log/exec-20261221T10.jsonl"
                fi
            fi ;;
        *) exit 64 ;;
    esac
)
verify_() {{
    case $1 in
        --verify) [ ! -e "$stand/bad-signature" ] ;;
        -dv)
            # The installed app is of the sample's team. The one coming in answers as the
            # test chose: a sample by its name, or the team's sample under another team.
            answer=team.out
            case $2 in
                */.collector-stage/*)
                    if [ -e "$stand/incoming" ]; then answer=$(/bin/cat "$stand/incoming"); fi ;;
            esac
            if [ "$answer" = another-team ]; then
                /usr/bin/sed s/EXAMPLE123/EXAMPLE456/ "$codesign/team.out" >&2
            else
                /bin/cat "$codesign/$answer" >&2
            fi
            [ "$answer" != unsigned.out ] ;;
        *) return 64 ;;
    esac
}}
backup_() {{
    echo "$*" >>"$stand/backup"
    return 1
}}
"#,
        root.display(),
        answers.display(),
        common::answer("codesign").display()
    );
    let template = "ai.nuanu.immunity.core.collector.plist";
    let plist = fs::read_to_string(Path::new("scripts/collector").join(template)).unwrap();
    scripts.write(
        &root.join(template),
        &plist,
        &[(
            "/Library/Application Support/ai.nuanu.immunity.core",
            root.join("top").to_str().unwrap(),
        )],
    );
    for name in ["jobs.sh", "install", "pause", "uninstall", "bundle"] {
        let text = fs::read_to_string(Path::new("scripts/collector").join(name)).unwrap();
        let owner = format!(")\" = {uid} ]");
        let changes: &[(&str, &str)] = match name {
            "install" => &[
                ("lock 65", "lock 0"),
                (" -o root -g wheel", ""),
                ("/usr/sbin/chown root:wheel", "/usr/bin/true"),
                ("/usr/bin/codesign", "verify_"),
                ("/usr/bin/tmutil", "backup_"),
            ],
            "jobs.sh" => &[
                (
                    "for d in / /Library '/Library/Application Support'",
                    "for d in",
                ),
                (")\" = 0 ]", &owner),
            ],
            _ => &[],
        };
        let text = if name == "jobs.sh" {
            format!("{tools}\n{text}")
        } else {
            text
        };
        scripts.write(&root.join(name), &text, changes);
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
    assert!(contents.join("Info.plist").is_file());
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

#[test]
fn a_persons_pause_stops_the_sensor_and_survives_on_restart_and_reinstall() {
    let mut stand = Stand::new();
    let lib = fixture(&stand.dir, "none").lib();
    assert!(install(&stand.dir, &[]).status.success());
    stand.start_installed();
    let pid = stand.pid(0);
    stand.pause(&[]);
    assert!(gone(&pid));
    let file = lib.join("recording");
    assert_eq!(fs::read(&file).unwrap(), b"paused\n");
    assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o644);
    assert_eq!(stand.switch(b"1"), "left_paused");
    stand.end("-TERM");
    stand.start(&["--dir", lib.to_str().unwrap()]);
    assert_eq!(stand.switch(b"1"), "left_paused");
    stand.end("-TERM");
    assert!(install(&stand.dir, &[]).status.success());
    assert_eq!(fs::read(file).unwrap(), b"paused\n");
}

#[test]
fn lifting_a_new_or_carried_pause_starts_the_sensor() {
    for earlier in ["none", "paused"] {
        let mut stand = Stand::new();
        fixture(&stand.dir, earlier);
        assert!(install(&stand.dir, &[]).status.success());
        stand.start_installed();
        if earlier == "none" {
            stand.pid(0);
            assert_eq!(stand.switch(b"0"), "stopped");
            stand.pause(&[]);
        }
        assert_eq!(stand.switch(b"1"), "left_paused");
        let starts = stand.starts().lines().count();
        stand.pause(&["--lift"]);
        stand.pid(starts);
        assert_eq!(stand.switch(b"1"), "already_recording");
    }
}

#[test]
fn a_pause_and_a_lift_without_a_listener_are_what_the_collector_starts_with() {
    let mut stand = Stand::new();
    let lib = fixture(&stand.dir, "none").lib();
    assert!(install(&stand.dir, &[]).status.success());
    stand.pause(&[]);
    assert_eq!(fs::read(lib.join("recording")).unwrap(), b"paused\n");
    stand.start_installed();
    assert_eq!(stand.switch(b"1"), "left_paused");
    std::thread::sleep(Duration::from_millis(400));
    assert!(stand.starts().is_empty());
    stand.end("-TERM");
    stand.pause(&["--lift"]);
    assert!(!lib.join("recording").exists());
    stand.start(&["--dir", lib.to_str().unwrap()]);
    stand.pid(0);
}

#[test]
fn install_ends_once_the_collector_has_said_whether_macos_lets_it_record() {
    let stand = Stand::new();
    let root = &stand.dir;
    let lib = fixture(root, "none").lib();
    fs::write(root.join("late-refusal"), []).unwrap();
    let out = install(root, &[]);
    assert!(out.status.success(), "{out:?}");
    assert!(fs::metadata(lib.join("log/eslogger.err")).unwrap().len() > 0);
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
fn an_installed_app_is_replaced_only_by_one_of_its_own_team() {
    let stand = Stand::new();
    let root = &stand.dir;
    fixture(root, "none");
    assert!(install(root, &[]).status.success());
    let exe = root.join("top/Immunity Events.app/Contents/MacOS/immunity-collector");
    fs::write(&exe, "installed").unwrap();
    for answer in ["another-team", "apple.out", "adhoc.out", "unsigned.out"] {
        fs::write(root.join("incoming"), answer).unwrap();
        assert!(!install(root, &[]).status.success(), "{answer}");
        assert_eq!(fs::read(&exe).unwrap(), b"installed", "{answer}");
        assert!(root.join("loaded-collector").exists(), "{answer}");
    }
    fs::write(root.join("incoming"), "team.out").unwrap();
    assert!(install(root, &[]).status.success());
    assert_ne!(fs::read(&exe).unwrap(), b"installed");
    assert!(root.join("loaded-collector").exists());
}

#[test]
fn wrong_identifier_or_signature_leave_the_earlier_recording_running() {
    let stand = Stand::new();
    let root = &stand.dir;
    fixture(root, "on");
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
    assert!(!root.join("stops").exists());
    assert_old_log(&root.join(LIB));
    for job in OLD {
        assert!(root.join(format!("loaded-{job}")).exists());
    }
}

#[test]
fn off_and_paused_at_install_retire_immediately_and_keep_the_log() {
    for state in ["off", "paused"] {
        let mut stand = Stand::new();
        let root = &stand.dir;
        let lib = fixture(root, state).lib();
        let out = install(root, &["--log-gib", "3"]);
        assert!(out.status.success(), "{out:?}");
        assert_eq!(collector::tidy_args(&root.join(JOB))[2], "3");
        assert_eq!(
            fs::read_to_string(root.join("stops")).unwrap(),
            "event-switch\nevent-tidy\n"
        );
        assert!(!lib.join("run").exists());
        assert!(!lib.join("off").exists());
        assert!(root.join("loaded-collector").is_file());
        assert_old_log(&lib);
        assert_eq!(
            fs::read_to_string(lib.join("recording")).unwrap().trim(),
            state
        );
        let state_file = lib.join("recording");
        assert_eq!(
            state_file.metadata().unwrap().permissions().mode() & 0o777,
            0o644
        );
        stand.start_installed();
        assert!(stand.starts().is_empty());
        assert_eq!(
            stand.switch(b"1"),
            if state == "paused" {
                "left_paused"
            } else {
                "started"
            }
        );
        stand.end("-TERM");
    }
}

#[test]
fn install_removes_the_four_jobs_before_loading_the_new_one_and_keeps_the_log_and_cap() {
    let stand = Stand::new();
    let root = &stand.dir;
    let lib = fixture(root, "on").lib();
    // What an install that failed while the earlier collector was off can leave behind.
    fs::write(lib.join("recording"), "off\n").unwrap();
    let out = install(root, &[]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        fs::read_to_string(root.join("stops")).unwrap(),
        "event-switch\nevent-tidy\nevent-filter\neslogger\n"
    );
    assert_eq!(
        fs::read_to_string(root.join("loads")).unwrap(),
        "collector\n"
    );
    assert_eq!(fs::read_dir(root.join("daemons")).unwrap().count(), 1);
    assert_eq!(collector::tidy_args(&root.join(JOB))[2], "5");
    for job in OLD {
        assert!(!root.join(format!("loaded-{job}")).exists());
    }
    for (name, _) in collector::INSTALLED {
        assert!(!lib.join(name).exists());
    }
    assert!(!lib.join("immunity-filter").exists());
    assert!(!lib.join("uninstall").exists());
    assert!(!lib.join("recording").exists());
    assert_old_log(&lib);
    assert_eq!(fs::read(lib.join("collects")).unwrap(), b"old");
    assert!(lib.join("switch").is_dir());
}

#[test]
fn a_failed_stop_restores_the_earlier_jobs_and_leaves_only_their_property_lists() {
    for job in OLD {
        let stand = Stand::new();
        let root = &stand.dir;
        let lib = fixture(root, "on").lib();
        fs::write(root.join(format!("fail-{job}")), []).unwrap();
        assert!(!install(root, &[]).status.success());
        assert_eq!(
            fs::read_to_string(root.join("stops"))
                .unwrap()
                .lines()
                .last(),
            Some(job)
        );
        assert!(!root.join(JOB).exists());
        assert_old_log(&lib);
        for old in OLD {
            assert!(
                root.join(format!("daemons/ai.nuanu.immunity.core.{old}.plist"))
                    .is_file()
            );
            assert!(root.join(format!("loaded-{old}")).is_file());
        }
        if job == "eslogger" {
            assert_eq!(
                fs::read_to_string(root.join("loads")).unwrap(),
                "eslogger\nevent-filter\nevent-tidy\nevent-switch\n"
            );
        }
    }
}

fn assert_old_log(lib: &Path) {
    for name in [
        "eslogger.err",
        "scripts.err",
        "removed",
        "exec-20261212T18.jsonl",
    ] {
        assert_eq!(fs::read(lib.join("log").join(name)).unwrap(), b"old");
    }
}

#[test]
fn removal_requires_confirmed_stops_and_preserves_the_outer_lock() {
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
    let lib = fixture(root, "on").lib();
    for path in [
        root.join("daemons/ai.nuanu.immunity.core.event-switch.plist"),
        lib.join("collect.sh"),
    ] {
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(!install(root, &[]).status.success());
        assert!(!root.join(JOB).exists());
        assert!(lib.join("run/switch.lock").exists());
        fs::remove_dir(&path).unwrap();
    }
    fs::remove_dir(lib.join("off")).unwrap();
    fs::remove_file(lib.join("run/switch.lock")).unwrap();
    assert!(install(root, &[]).status.success());
    assert!(!lib.join("recording").exists());
    assert!(!lib.join("run").exists());
    assert_eq!(fs::read(lib.join("log/removed")).unwrap(), b"old");
}

#[test]
fn either_lock_or_an_incomplete_switch_blocks_install_before_any_stop() {
    let stand = Stand::new();
    let root = &stand.dir;
    let lib = fixture(root, "on").lib();
    fs::File::create(root.join("top.collector.lock")).unwrap();
    for path in [root.join("top.collector.lock"), lib.join("run/switch.lock")] {
        let held = fs::File::open(path).unwrap();
        held.lock().unwrap();
        assert!(!install(root, &[]).status.success());
        common::release(held);
    }
    let plist = "ai.nuanu.immunity.core.event-filter.plist";
    fs::rename(
        root.join("daemons").join(plist),
        lib.join("off").join(plist),
    )
    .unwrap();
    assert!(!install(root, &[]).status.success());
    assert!(!root.join("stops").exists());
}

#[test]
fn install_and_uninstall_take_an_earlier_collector_that_has_no_switch_and_made_no_lock() {
    for removal in [false, true] {
        let stand = Stand::new();
        let root = &stand.dir;
        let scripts = fixture(root, "on");
        fs::remove_file(scripts.lib().join("run/switch.lock")).unwrap();
        // A collector with a switch always has the lock.
        assert!(!install(root, &[]).status.success());
        assert!(!root.join("stops").exists());
        // The collector of 0.4.7 and earlier: three jobs, no switch.
        fs::remove_file(root.join("daemons/ai.nuanu.immunity.core.event-switch.plist")).unwrap();
        fs::remove_file(root.join("loaded-event-switch")).unwrap();
        let done = if removal {
            Command::new("/bin/sh")
                .arg(scripts.ready(&root.join("uninstall")))
                .output()
                .unwrap()
        } else {
            install(root, &[])
        };
        assert!(done.status.success(), "{done:?}");
        for job in OLD {
            assert!(!root.join(format!("loaded-{job}")).exists());
        }
        let left = fs::read_dir(root.join("daemons")).unwrap().count();
        assert_eq!(left, usize::from(!removal));
    }
}

#[test]
fn an_update_keeps_the_cap_and_the_off_it_had_and_association_is_optional() {
    let stand = Stand::new();
    let root = &stand.dir;
    let lib = fixture(root, "none").lib();
    let job = root.join(JOB);
    assert!(install(root, &["--log-gib", "7"]).status.success());
    fs::write(lib.join("recording"), "off\n").unwrap();
    let out = install(root, &[]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(collector::tidy_args(&job)[2], "7");
    assert_eq!(fs::read(lib.join("recording")).unwrap(), b"off\n");
    let output = Command::new("/usr/bin/plutil")
        .args(["-convert", "json", "-o", "-"])
        .arg(job)
        .output()
        .unwrap();
    let plist: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(plist.get("AssociatedBundleIdentifiers").is_none());
}
