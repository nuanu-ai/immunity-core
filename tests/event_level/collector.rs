//! The collector's side as the tests run it: its scripts laid out under a temporary system root
//! as the install lays them out, collect.sh with stand-ins for launchctl, mkfifo and sleep, and
//! eslogger's whole `exec` message with invented content. Shared by `tests/event_level.rs` and
//! the hard-conditions stand (`tests/hard.rs`), which each use part of it.

#![allow(dead_code)]

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

pub const SCRIPTS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/scripts/event-level");
/// The collector's filter as this build made it.
pub const FILTER: &str = env!("CARGO_BIN_EXE_immunity-filter");
/// Where the install puts everything the daemons run or read: a folder only root can write.
pub const LIB: &str = "/Library/Application Support/ai.nuanu.immunity.core/event-level";
/// The most bytes of log the tidy job keeps, as its plist gives it by default: 2 GiB.
pub const CAP: &str = "2147483648";
/// The tidy job's launch daemon, under a system root.
pub const TIDY: &str = "Library/LaunchDaemons/ai.nuanu.immunity.core.event-tidy.plist";
pub const CWD: &str = "/Users/example/dev/site";
/// The bound on what the sensor holds the stand-ins give collect.sh, unless a test keeps the
/// shipped one or asks for 0, as the filter has it when a test runs it alone
/// (`common::UNBOUNDED`).
pub const UNBOUNDED: &str = crate::common::UNBOUNDED;

/// The file in the installed scripts' folder where the stand-in for launchctl adds the pid of
/// each stand-in sensor it starts (`stand_in`).
pub const SENSORS_STARTED: &str = "sensors-started";

pub fn stat(ino: u64, size: u64) -> Value {
    let at = "2026-09-20T07:12:01.000000000Z";
    json!({
        "st_dev": 16777234, "st_ino": ino, "st_mode": 33261, "st_nlink": 1, "st_uid": 0,
        "st_gid": 0, "st_rdev": 0, "st_size": size, "st_blocks": 2680, "st_blksize": 4096,
        "st_flags": 524320, "st_gen": 0, "st_atimespec": at, "st_mtimespec": at,
        "st_ctimespec": at, "st_birthtimespec": at
    })
}

pub fn token(pid: u64) -> Value {
    json!({
        "pid": pid, "euid": 501, "ruid": 501, "egid": 20, "rgid": 20, "auid": 501,
        "asid": 100001, "pidversion": 9000 + pid
    })
}

/// A process as eslogger describes one in message version 10.
pub fn process(path: &str, ppid: u64, audit_token: Value, signing_id: &str) -> Value {
    json!({
        "executable": {"path": path, "path_truncated": false, "stat": stat(1152921500312420530, 1361200)},
        "ppid": ppid, "original_ppid": ppid, "group_id": ppid, "session_id": 300,
        "audit_token": audit_token, "responsible_audit_token": token(300),
        "parent_audit_token": token(ppid), "signing_id": signing_id, "team_id": null,
        "codesigning_flags": 570522385, "is_platform_binary": true, "is_es_client": false,
        "cdhash": "00112233445566778899AABBCCDDEEFF00112233",
        "start_time": "2026-10-04T00:00:01.900000Z",
        "tty": {"path": "/dev/ttys003", "path_truncated": false, "stat": stat(1253, 0)}
    })
}

/// A whole `exec` message as eslogger writes it, message version 10, with invented content:
/// forty variables in the environment, three descriptors, and every process field, as the
/// lines measured on a developer's Mac carry them.
pub fn full(seq: u64, args: &[&str], target_token: Value) -> Value {
    let env: Vec<String> = (0..40)
        .map(|n| format!("INVENTED_VARIABLE_{n:02}=/opt/example/value/number/{n:02}/of/forty"))
        .collect();
    let target = process("/usr/bin/git", 401, target_token, "com.apple.git");
    json!({
        "schema_version": 1, "mach_time": 7000000001u64, "event_type": 9,
        "thread": {"thread_id": 8801}, "version": 10, "seq_num": seq, "global_seq_num": seq,
        "action_type": 1, "time": "2026-10-04T00:00:02.000002Z",
        "action": {"result": {"result": {"auth": 0}, "result_type": 0}},
        "process": process("/bin/zsh", 300, token(401), "com.apple.zsh"),
        "event": {"exec": {
            "env": env,
            "fds": [{"fd": 0, "fdtype": 1}, {"fd": 1, "fdtype": 1}, {"fd": 2, "fdtype": 1}],
            "script": null,
            "cwd": {"path": CWD, "path_truncated": false, "stat": stat(4211, 640)},
            "args": args,
            "target": target,
            "last_fd": 2, "image_cputype": 16777228, "image_cpusubtype": 2,
            "dyld_exec_path": "/usr/bin/git"
        }}
    })
}

/// The scripts the install copies into the folder the daemons run them from, each with the mode
/// it gives it. The filter, a program this build makes, is put beside them (`put_filter`).
pub const INSTALLED: [(&str, u32); 9] = [
    ("collect.sh", 0o644),
    ("recording.sh", 0o644),
    ("switch.zsh", 0o644),
    ("tidy.sh", 0o644),
    ("tidy-job.sh", 0o644),
    ("rotated.sh", 0o755),
    ("immunity-event-filter", 0o755),
    ("immunity-log-cleanup", 0o755),
    ("immunity-event-switch", 0o755),
];

/// Lays out a system root under `top` as the install lays out the collector's side: its scripts
/// in their folder, the tidy job's launch daemon with `cap`, and the log folder. Returns the
/// scripts' folder and the log folder.
pub fn collector_at(top: &Path, cap: &str) -> (PathBuf, PathBuf) {
    let scripts = Scripts::under(top, top);
    let lib = scripts.lib();
    let log = lib.join("log");
    std::fs::create_dir_all(&log).unwrap();
    for (name, mode) in INSTALLED {
        scripts.copy(name, &lib, mode, &[]);
    }
    put_filter(&lib);
    let tidy = top.join(TIDY);
    std::fs::create_dir_all(tidy.parent().unwrap()).unwrap();
    std::fs::copy(
        Path::new(SCRIPTS).join("ai.nuanu.immunity.core.event-tidy.plist"),
        &tidy,
    )
    .unwrap();
    with_cap(&tidy, cap);
    // These scripts run as part of the stand without a launchctl stand-in of their own.
    for name in ["rotated.sh", "tidy.sh"] {
        let script = std::fs::read_to_string(lib.join(name)).unwrap();
        assert!(
            !script
                .lines()
                .any(|line| !line.trim_start().starts_with('#')
                    && (line.contains("launchctl") || line.contains("tidy-job.sh"))),
            "{name} must not invoke launchctl or the sensor check"
        );
    }
    stand_in(&lib);
    stand_in_tidy(&lib);
    (scripts.ready(&lib), log)
}

/// Copies the filter this build made into the folder of scripts `lib`, with the mode the install
/// gives it. A copy and not a link, so that a test that replaces it never touches the build's.
pub fn put_filter(lib: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let at = lib.join("immunity-filter");
    std::fs::copy(FILTER, &at).unwrap();
    std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// The script at `path`, which `Scripts` prepared, so that launchctl is already the stand-in's
/// `launchctl_`. A direct signal would bypass the stand and could reach a real process, and so
/// would launchctl named any other way, so such a fixture is refused.
fn intercepted(path: &Path) -> String {
    let script = std::fs::read_to_string(path).unwrap();
    for line in script
        .lines()
        .map(str::trim_start)
        .filter(|l| !l.starts_with('#'))
    {
        assert!(
            !line
                .replace("launchctl_ kill", "")
                .replace("launchctl kill", "")
                .contains("kill"),
            "{path:?}: {line}"
        );
        if !line.starts_with("echo ") {
            assert!(
                !line.replace("launchctl_", "").contains("launchctl"),
                "{path:?}: {line}"
            );
        }
    }
    script
}

/// Makes collect.sh in `lib` call stand-ins in place of /bin/launchctl, /usr/bin/mkfifo and
/// /bin/sleep, so that no test runs launchctl, a test can make mkfifo fail, and the order of
/// starts and waits is recorded.
///
/// The stand-in for launchctl plays launchd and the sensor's job, as a launch daemon whose
/// `StandardOutPath` is a pipe was seen to behave in one trial. In the captured print answers
/// only the label and the running job's pid change. The pid is the stand-in sensor's or
/// `SENSOR_PID` when set. `NO_PID` deliberately omits that line.
/// `kickstart` adds its arguments as a line to `lib/launchctl` and returns 0, and changes nothing
/// while the job runs. Otherwise it starts the
/// job only when a reader is on the pipe, which it finds by opening the pipe for writing without
/// waiting; with none the start is lost without a word, as launchd's is. A started job is marked
/// running before kickstart returns, or, with `LATE`, at the next wait, as a job that comes up
/// while the script waits. The job is one process, holding none of the script's descriptors,
/// that opens the pipe once and keeps it: when `EMIT` names a file it writes that file, and when
/// `HOLD` names a file it keeps the pipe open until that file is there. Without `EMIT` the test
/// writes into the pipe itself. `LOSE` is how many kickstarts are lost first, as a start that
/// failed; with `NEVER` none starts anything, and each prints two lines and returns what
/// `RETURNS` gives. With `REFUSED` each start is an eslogger without Full Disk Access: it adds
/// its refusal as a line to `eslogger.err` in the log folder, as launchd appends its stderr
/// there, and ends at once, so the job never reads as running; kickstart returns 0. With `LIVE`
/// the job runs already at the first `print`; with `GONE` it reads as running on the first
/// `print`, with the pid of a process that has ended, and nothing writes the pipe, as an eslogger
/// that ended after the look. `print` of any other job, or any job with `UNREADABLE`, says on
/// stderr that it cannot
/// and fails, as launchctl does for a job it does not have; when `RECORD_PRINTS` is set it also
/// adds its arguments as a line to `lib/launchctl`. `kill` adds its arguments as a line to
/// `lib/launchctl`; when the job does not run or the target is another job it prints an error on
/// stderr and fails; when `KILL_REFUSED` is set while the job runs it leaves the sensor running,
/// prints two lines on stderr naming the requested signal and returns `KILL_REFUSED` (or
/// `KILL_REFUSED_KILL` for `SIGKILL`, when set); when `TERM_IGNORED` is set and the signal is
/// `SIGTERM` it sends `SIGTERM` to the stand-in sensor (which ignores it), leaves the job running
/// and returns 0; otherwise it stops the stand-in sensor process. When `EMIT_ON_TERM` is set
/// (without `TERM_IGNORED`), the stand-in sensor writes that file on SIGTERM before exiting; when
/// `EMIT_AFTER` and `EMIT_MORE` are set, it writes `EMIT_MORE` once `EMIT_AFTER` appears while
/// staying open until `HOLD`. The stand-in for mkfifo fails when `MKFIFO_FAILS` is set, and
/// otherwise runs mkfifo. The stand-in for sleep adds `sleep` and its arguments as a line to
/// `lib/launchctl`, brings up a job started with `LATE`, stops the stand-in sensor when
/// `STOP_ON_SLEEP` is set, waits for `SLEEP_HOLD` to appear (bounded) when set, and otherwise
/// yields briefly (50 ms) when `HOLD` is set instead of sleeping real seconds.
///
/// Every stand-in sensor started has its pid added as a line to `lib/` `SENSORS_STARTED`, which
/// nothing removes, so a test can wait for each to be gone whenever its run ended.
///
/// The bound on what the sensor holds, `HELD_MIB`, becomes `UNBOUNDED`, a bound no process
/// reaches, unless `OVER_BOUND` is set, when it is 0, which every living process is over, or
/// `KEEP_HELD` is set, when it stays the shipped one.
pub fn stand_in(lib: &Path) {
    let path = lib.join("collect.sh");
    let mut script = intercepted(&path)
        .replace("/usr/bin/mkfifo ", "mkfifo_ ")
        .replace("/bin/sleep ", "sleep_ ");
    for real in ["/usr/bin/mkfifo", "/bin/sleep"] {
        assert!(!script.contains(real), "{real} was not intercepted");
    }
    let set = script.find("\nHELD_MIB=").unwrap() + 1;
    let after = set + script[set..].find('\n').unwrap() + 1;
    script.insert_str(
        after,
        &format!(
            "if [ -n \"${{OVER_BOUND:-}}\" ]; then HELD_MIB=0; \
             elif [ -z \"${{KEEP_HELD:-}}\" ]; then HELD_MIB={UNBOUNDED}; fi\n"
        ),
    );
    let stand_ins = format!(
        r#"umask 077
launchctl_() {{
    case $1 in
    print)
        if [ -n "${{RECORD_PRINTS:-}}" ]; then echo "$*" >>'{calls}'; fi
        if [ -n "${{UNREADABLE:-}}" ] || [ "$2" != system/ai.nuanu.immunity.core.eslogger ]; then
            /usr/bin/sed "s/invented\.stand\.keeper/${{2#system/}}/g" '{answers}/removed.err' >&2
            return 113
        fi
        if [ -n "${{LIVE:-}}" ] && [ ! -e '{live_done}' ]; then
            : >'{live_done}'
            writer_ '{state}'
        fi
        if [ -n "${{GONE:-}}" ] && [ ! -e '{gone_seen}' ]; then
            : >'{gone_seen}'
            /usr/bin/true &
            gone_=$!
            wait "$gone_"
            running_ "$gone_"
        elif [ -e '{state}' ]; then
            running_ "${{SENSOR_PID:-$(/bin/cat '{state}')}}"
        elif [ -n "${{REFUSED:-}}" ]; then
            /usr/bin/sed "s/invented\.stand\.failing/$SENSOR/g" '{answers}/failing.out'
        else
            /usr/bin/sed "s/invented\.stand\.interval/$SENSOR/g" '{answers}/interval.out'
        fi
        ;;
    kickstart)
        echo "$*" >>'{calls}'
        if [ -n "${{NEVER:-}}" ]; then
            printf 'an invented note\non two lines\n' >&2
            return "${{RETURNS:-0}}"
        fi
        if [ -n "${{REFUSED:-}}" ]; then
            echo 'ERROR: es_new_client: ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED' >>'{refused}'
            return 0
        fi
        [ "$(/usr/bin/grep -c kickstart '{calls}')" -gt "${{LOSE:-0}}" ] || return 0
        [ ! -e '{state}' ] || return 0
        if [ -n "${{LATE:-}}" ]; then writer_ '{late}'; else writer_ '{state}'; fi || return 0
        ;;
    kill)
        echo "$*" >>'{calls}'
        if [ "$3" != system/ai.nuanu.immunity.core.eslogger ]; then
            echo "Could not find service \"$3\" in domain for system" >&2
            return 113
        fi
        pid=$(/bin/cat '{state}' 2>/dev/null)
        if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
            /bin/rm -f '{state}'
            echo "No such process" >&2
            return 3
        fi
        if [ -n "${{KILL_REFUSED:-}}" ]; then
            printf 'an invented refusal for %s\non two lines\n' "$2" >&2
            if [ "$2" = SIGKILL ] && [ -n "${{KILL_REFUSED_KILL:-}}" ]; then
                return "${{KILL_REFUSED_KILL}}"
            fi
            return "${{KILL_REFUSED}}"
        fi
        if [ "$2" = SIGTERM ] && [ -n "${{TERM_IGNORED:-}}" ]; then
            kill -TERM "$pid" 2>/dev/null || true
            return 0
        fi
        /bin/rm -f '{state}'
        kill -"${{2#SIG}}" "$pid" 2>/dev/null || true
        ;;
    *)
        echo "$*" >>'{calls}'
        return 99
        ;;
    esac
}}
running_() {{
    pid_edit="s/pid = 757$/pid = $1/"
    [ -z "${{NO_PID:-}}" ] || pid_edit='/pid = 757$/d'
    /usr/bin/sed -e "s/invented\.stand\.keeper/$SENSOR/g" -e "$pid_edit" '{answers}/keeper.out'
}}
writer_() {{
    /usr/bin/perl -MFcntl -e '
        sysopen(my $f, $ARGV[0], O_WRONLY|O_NONBLOCK) or exit 1;
        fcntl($f, F_SETFL, 0) or exit 2;
        my $pid = fork;
        exit 2 unless defined $pid;
        if ($pid) {{
            open(my $m, ">", $ARGV[1]) or exit 2;
            print $m "$pid\n";
            close $m;
            exit 0;
        }}
        my $emit_file = sub {{
            my ($p) = @_;
            open(my $e, "<", $p) or exit 2;
            local $/;
            my $data = <$e>;
            syswrite($f, $data) if defined $data;
        }};
        if (length($ENV{{TERM_IGNORED}} // "")) {{
            $SIG{{TERM}} = "IGNORE";
        }} elsif (length($ENV{{EMIT_ON_TERM}} // "")) {{
            $SIG{{TERM}} = sub {{
                select(undef, undef, undef, 0.05);
                $emit_file->($ENV{{EMIT_ON_TERM}});
                close($f);
                exit 0;
            }};
        }}
        $emit_file->($ENV{{EMIT}}) if length($ENV{{EMIT}} // "");
        # Past GIVE_UP: a wait for this sensor to go never passes by its own end.
        my $end = time + 600;
        my $more_sent = 0;
        until (time >= $end || !length($ENV{{HOLD}} // "") || -e $ENV{{HOLD}}) {{
            if (!$more_sent && length($ENV{{EMIT_AFTER}} // "") && -e $ENV{{EMIT_AFTER}}) {{
                $emit_file->($ENV{{EMIT_MORE}});
                $more_sent = 1;
            }}
            select(undef, undef, undef, 0.01);
        }}
    ' -- "$fifo" "$1" </dev/null >/dev/null 2>&1 3>&- 4<&-
    code_=$?
    [ ! -s "$1" ] || /bin/cat "$1" >>'{started}'
    return "$code_"
}}
sleep_() {{
    echo "sleep $*" >>'{calls}'
    [ ! -e '{late}' ] || /bin/mv '{late}' '{state}'
    if [ -n "${{STOP_ON_SLEEP:-}}" ] && [ -e '{state}' ]; then
        pid_=$(/bin/cat '{state}' 2>/dev/null)
        /bin/rm -f '{state}'
        [ -z "$pid_" ] || kill -TERM "$pid_" 2>/dev/null || true
    fi
    if [ -n "${{SLEEP_HOLD:-}}" ]; then
        waited_=0
        while [ ! -e "$SLEEP_HOLD" ] && [ "$waited_" -lt 6000 ]; do
            /bin/sleep 0.05
            waited_=$((waited_ + 1))
        done
    elif [ -n "${{HOLD:-}}" ]; then
        /bin/sleep 0.05
    fi
}}
mkfifo_() {{
    [ -z "${{MKFIFO_FAILS:-}}" ] || {{ echo 'mkfifo: an invented failure' >&2; return 1; }}
    /usr/bin/mkfifo "$@"
}}
"#,
        answers = crate::common::answer("launchctl").display(),
        calls = lib.join("launchctl").display(),
        state = lib.join("running").display(),
        late = lib.join("running-late").display(),
        live_done = lib.join("live-done").display(),
        gone_seen = lib.join("gone-seen").display(),
        started = lib.join(SENSORS_STARTED).display(),
        refused = lib.join("log/eslogger.err").display(),
    );
    std::fs::write(&path, script.replacen("umask 077\n", &stand_ins, 1)).unwrap();
}

/// Makes tidy-job.sh in `lib` call a stand-in in place of /bin/launchctl, so no test ever runs
/// launchctl and each test controls what `launchctl print` and `launchctl kill` answer.
/// Only the job label changes in the captures. Malformed answers exercise the unknown state.
pub fn stand_in_tidy(lib: &Path) {
    let path = lib.join("tidy-job.sh");
    let script = intercepted(&path);
    let stand_ins = format!(
        r#"umask 077
launchctl_() {{
    case $1 in
    print)
        echo "$*" >>'{calls}'
        case $2 in
        system/ai.nuanu.immunity.core.eslogger) state="${{SENSOR_STATE:-not_running}}" ;;
        system/ai.nuanu.immunity.core.event-filter) state="${{FILTER_STATE:-not_running}}" ;;
        *) state=not_loaded ;;
        esac
        label=${{2#system/}}
        case $state in
        running|unreadable)
            /usr/bin/sed "s/invented\.stand\.keeper/$label/g" '{answers}/keeper.out'
            if [ "$state" = unreadable ]; then
                echo "launchctl: an invented failure" >&2
                return 1
            fi
            ;;
        not_running)
            /usr/bin/sed "s/invented\.stand\.interval/$label/g" '{answers}/interval.out'
            ;;
        spawn_scheduled)
            /usr/bin/sed "s/invented\.stand\.failing/$label/g" '{answers}/failing.out'
            ;;
        not_loaded)
            /usr/bin/sed "s/invented\.stand\.keeper/$label/g" '{answers}/removed.err' >&2
            return 113
            ;;
        garbled)
            printf '%s\n' "$2 = {{" '	state = running (unexpected)' '	other state = running' '}}'
            ;;
        no_state)
            printf '%s\n' "$2 = {{" '	active count = 1' '}}'
            ;;
        empty)
            ;;
        duplicate)
            printf '%s\n' "$2 = {{" '	state = running' '	state = not running' '}}'
            ;;
        punct)
            printf '%s\n' "$2 = {{" '	state = bad_state' '}}'
            ;;
        esac
        ;;
    kill)
        echo "$*" >>'{calls}'
        if [ -n "${{KILL_FAILS:-}}" ]; then
            printf 'an invented failure\non two lines\n' >&2
            return "${{KILL_FAILS}}"
        fi
        ;;
    *)
        echo "$*" >>'{calls}'
        return 99
        ;;
    esac
}}
"#,
        answers = crate::common::answer("launchctl").display(),
        calls = lib.join("launchctl-tidy").display(),
    );
    assert!(script.contains("umask 077\n"), "{script}");
    std::fs::write(&path, script.replacen("umask 077\n", &stand_ins, 1)).unwrap();
}

/// Makes the tidy job's launch daemon at `path` give tidy.sh `cap`: its arguments become the
/// three it ships with and `cap`, written as one list. plutil's `-replace` on one index of a
/// list inserts on macOS 26 and keeps the old value, which is how an install once gave tidy.sh
/// five arguments.
pub fn with_cap(path: &Path, cap: &str) {
    let mut args = tidy_args(path);
    args.truncate(3);
    args.push(cap.to_string());
    with_args(path, &args);
}

/// Makes the launch daemon at `path` give exactly `args`, written as one list.
pub fn with_args(path: &Path, args: &[String]) {
    let out = Command::new("/usr/bin/plutil")
        .args(["-replace", "ProgramArguments", "-json"])
        .arg(serde_json::to_string(args).unwrap())
        .arg(path)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(tidy_args(path), args);
}

/// Waits for collect.sh, started by `alone`, and returns what it printed and its exit code. The
/// group is killed and the test fails if the script has not ended within the bound, so a script
/// that waits for good fails, and the test fails if the filter, rotatelogs or a shell
/// of its own is still there at the bound after the script ended.
pub fn ended(mut child: std::process::Child) -> std::process::Output {
    let group = child.id() as libc::pid_t;
    let end = std::time::Instant::now() + crate::common::GIVE_UP;
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() > end {
            // SAFETY: killpg takes a process group id and a signal; the group is the script's own.
            unsafe { libc::killpg(group, libc::SIGKILL) };
            let out = child.wait_with_output().unwrap();
            panic!(
                "collect.sh did not end: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    // The shell has waited for the filter and rotatelogs. What rotatelogs starts at a new file it does
    // not wait for, on main as here: a fork of rotatelogs that carries its command line until it
    // runs rotated.sh, and rotated.sh with what it runs. They may outlive the script by a moment,
    // longer on a slower Mac, so the group is looked at until it is clear or the bound passes.
    let end = std::time::Instant::now() + crate::common::GIVE_UP;
    let left = loop {
        let ps = Command::new("/bin/ps")
            .args(["-o", "command=", "-g", &group.to_string()])
            .output()
            .unwrap();
        let left: Vec<String> = String::from_utf8_lossy(&ps.stdout)
            .lines()
            .filter(|l| {
                l.contains("collect.sh")
                    || l.contains("/immunity-filter ")
                    || l.starts_with("/usr/sbin/rotatelogs")
            })
            .map(str::to_string)
            .collect();
        if left.is_empty() || std::time::Instant::now() > end {
            break left;
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    // What printed on its stderr may still hold it; the wait for it is bounded too.
    let (sent, got) = std::sync::mpsc::channel();
    std::thread::spawn(move || sent.send(child.wait_with_output().unwrap()));
    let Ok(out) = got.recv_timeout(crate::common::GIVE_UP) else {
        // SAFETY: killpg takes a process group id and a signal; the group is the script's own.
        unsafe { libc::killpg(group, libc::SIGKILL) };
        panic!("something collect.sh started held its stderr open: {left:?}");
    };
    assert!(
        left.is_empty(),
        "{left:?} was still there long after collect.sh ended: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// The arguments a launch daemon gives, the tidy job's among them, as Apple's plutil reads them.
pub fn tidy_args(path: &Path) -> Vec<String> {
    let out = Command::new("/usr/bin/plutil")
        .args(["-extract", "ProgramArguments", "json", "-o", "-"])
        .arg(path)
        .output()
        .unwrap();
    assert!(out.status.success());
    serde_json::from_slice(&out.stdout).unwrap()
}

/// The real places a shipped script names: launchctl, the collector's top folder (its scripts,
/// log and the recording switch's socket are under it) and the launch daemons' folder.
const REAL_LAUNCHCTL: &str = "/bin/launchctl";
const REAL_TOP: &str = "/Library/Application Support/ai.nuanu.immunity.core";
const REAL_DAEMONS: &str = "/Library/LaunchDaemons";

/// Prepares every script a test runs or sources, so that none can reach the real launchd or the
/// real collector. A script is copied or written into the fixture's tree with `/bin/launchctl`
/// turned into a call of `launchctl_`, which the test defines, and the collector's top folder and
/// the launch daemons' folder turned into the fixture's. A path or a script's text is handed out
/// only when no script in the tree names the real launchctl or one of those folders, and none
/// sources a file outside the tree. Copies kept to compare against are never put here and never
/// run.
pub struct Scripts {
    tree: PathBuf,
    top: PathBuf,
    daemons: PathBuf,
}

impl Scripts {
    /// The places as they lie under a system root `root` inside `tree`.
    pub fn under(tree: &Path, root: &Path) -> Self {
        Self::new(
            tree,
            &root.join(REAL_TOP.trim_start_matches('/')),
            &root.join(REAL_DAEMONS.trim_start_matches('/')),
        )
    }

    /// The collector's top folder at `top` and the launch daemons' folder at `daemons`, both
    /// inside `tree`.
    pub fn new(tree: &Path, top: &Path, daemons: &Path) -> Self {
        for place in [top, daemons] {
            assert!(place.starts_with(tree), "{place:?} is outside {tree:?}");
        }
        Self {
            tree: tree.to_path_buf(),
            top: top.to_path_buf(),
            daemons: daemons.to_path_buf(),
        }
    }

    /// The collector's folder of scripts, as the fixture has it.
    pub fn lib(&self) -> PathBuf {
        self.top.join("event-level")
    }

    /// `text` with each of `also` replaced (each must be there), then launchctl and the system's
    /// places replaced by the fixture's.
    pub fn text(&self, text: &str, also: &[(&str, &str)]) -> String {
        let mut text = text.to_string();
        for (from, to) in also {
            assert!(text.contains(from), "{from}");
            text = text.replace(from, to);
        }
        let text = text.replace(REAL_LAUNCHCTL, "launchctl_");
        let text = relocated(&text, REAL_TOP, &self.top.display().to_string());
        relocated(&text, REAL_DAEMONS, &self.daemons.display().to_string())
    }

    /// Writes `text`, prepared as `text` does, at `at` inside the tree.
    pub fn write(&self, at: &Path, text: &str, also: &[(&str, &str)]) {
        assert!(
            at.starts_with(&self.tree),
            "{at:?} is outside {:?}",
            self.tree
        );
        std::fs::write(at, self.text(text, also)).unwrap();
    }

    /// Copies the shipped script `name` into `dir`, prepared as `text` does, with `mode`.
    pub fn copy(&self, name: &str, dir: &Path, mode: u32, also: &[(&str, &str)]) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let at = dir.join(name);
        let shipped = std::fs::read_to_string(Path::new(SCRIPTS).join(name)).unwrap();
        self.write(&at, &shipped, also);
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(mode)).unwrap();
        at
    }

    /// `path`, once every script in the tree is checked: refused if any names the real
    /// launchctl or folders, or sources a file outside the tree.
    pub fn ready(&self, path: &Path) -> PathBuf {
        assert!(
            path.starts_with(&self.tree),
            "{path:?} is outside {:?}",
            self.tree
        );
        self.check_tree();
        path.to_path_buf()
    }

    /// `text`, a script a test hands to a shell, once it and every script in the tree are
    /// checked as `ready` checks them. A file it sources is named by a literal path in the tree.
    pub fn ready_text(&self, text: &str) -> String {
        self.check(text, None, "a script's text");
        self.check_tree();
        text.to_string()
    }

    fn check_tree(&self) {
        fn walk(scripts: &Scripts, dir: &Path) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&path) else {
                    continue;
                };
                if meta.is_dir() {
                    walk(scripts, &path);
                } else if meta.is_file()
                    && let Some(text) = script_text(&path, &meta)
                {
                    scripts.check(&text, path.parent(), &path.display().to_string());
                }
            }
        }
        walk(self, &self.tree);
    }

    fn check(&self, text: &str, own: Option<&Path>, what: &str) {
        for line in text.lines().map(str::trim_start) {
            if line.starts_with('#') {
                continue;
            }
            assert!(
                !line.contains(REAL_LAUNCHCTL),
                "{what} runs the real launchctl: {line}"
            );
            for real in [REAL_TOP, REAL_DAEMONS] {
                assert!(
                    real_places(line, real).next().is_none(),
                    "{what} names the real {real}: {line}"
                );
            }
            let sourced = line
                .strip_prefix(". ")
                .or_else(|| line.strip_prefix("source "));
            if let Some(arg) = sourced {
                let arg = arg
                    .split([';', ' '])
                    .next()
                    .unwrap_or("")
                    .trim_matches(['"', '\'']);
                let file = match (arg.strip_prefix("$here/"), own) {
                    (Some(rest), Some(own)) => own.join(rest),
                    _ => PathBuf::from(arg),
                };
                assert!(
                    file.is_absolute() && file.starts_with(&self.tree),
                    "{what} sources a file outside the tree: {line}"
                );
            }
        }
    }
}

/// The text of a file a shell may run or source: executable, named as a shell script or the
/// install's, or starting with `#!`. Anything else (logs, plists, records) is not read.
fn script_text(path: &Path, meta: &std::fs::Metadata) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let name = path.file_name()?.to_str()?;
    let named =
        name.ends_with(".sh") || name.ends_with(".zsh") || ["install", "uninstall"].contains(&name);
    let bytes = std::fs::read(path).ok()?;
    if named || meta.permissions().mode() & 0o111 != 0 || bytes.starts_with(b"#!") {
        String::from_utf8(bytes).ok()
    } else {
        None
    }
}

/// Where `real` stands in `text` as a path of its own: at the start of a word, after `=` or
/// `(`, or right after a quote that is not a pattern's `*'`. rotated.sh matches its own folder
/// against the real one by its end (`*'/Library/...'`, `${lib%/Library/...}`), which names no
/// real place.
fn real_places<'a>(text: &'a str, real: &'a str) -> impl Iterator<Item = usize> + 'a {
    text.match_indices(real).map(|(i, _)| i).filter(move |&i| {
        let before = &text.as_bytes()[..i];
        match before.last() {
            None => true,
            Some(b' ' | b'\t' | b'\n' | b'=' | b'(') => true,
            Some(b'\'' | b'"') => before.len() < 2 || before[before.len() - 2] != b'*',
            Some(_) => false,
        }
    })
}

/// `text` with every place `real_places` finds replaced by `to`.
fn relocated(text: &str, real: &str, to: &str) -> String {
    let at: Vec<usize> = real_places(text, real).collect();
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    for i in at {
        out.push_str(&text[from..i]);
        out.push_str(to);
        from = i + real.len();
    }
    out.push_str(&text[from..]);
    out
}

/// The script `name` in the folder of scripts `lib` that `collector_at` laid out, handed out as
/// `Scripts::ready` hands out a path: the system root it lies under is the tree checked.
pub fn installed(lib: &Path, name: &str) -> PathBuf {
    let root = lib
        .to_str()
        .and_then(|l| l.strip_suffix(LIB))
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("{lib:?} is not a folder of scripts under a system root"));
    Scripts::under(&root, &root).ready(&lib.join(name))
}

/// The shipped script `name` copied through `Scripts` into `dir`, inside `tree`, and handed out
/// ready to run, for a test that runs it outside the layout the install gives it.
pub fn shipped(tree: &Path, dir: &Path, name: &str) -> PathBuf {
    std::fs::create_dir_all(dir).unwrap();
    let scripts = Scripts::under(tree, tree);
    let at = scripts.copy(name, dir, 0o755, &[]);
    scripts.ready(&at)
}

/// `text`, a script a test hands to a shell with no tree of scripts around it, once it is checked
/// as `Scripts::ready_text` checks one: it names neither the real launchctl nor the real folders
/// and sources nothing.
pub fn checked_text(text: &str) -> String {
    let nowhere = Path::new("/nonexistent/tree");
    Scripts::new(nowhere, nowhere, nowhere).check(text, None, "a script's text");
    text.to_string()
}

/// `/bin/sh` on the script `text`, which `checked_text` or `Scripts::ready_text` gave, written at
/// `at` in the test's own folder; the script reads `at` as `$0`. It is never an argument: the whole
/// text would be a command line, which published rules match on a Mac that is watched.
pub fn shell(at: &Path, text: &str) -> Command {
    std::fs::write(at, text).unwrap();
    let mut command = Command::new("/bin/sh");
    command.arg(at);
    command
}

/// A connection as its writer gives it into the pipe, numbered `seq`, before the starts of `full`.
pub fn connection(seq: u64) -> String {
    format!(
        r#"{{"schema_version":1,"seq_num":{seq},"time":"2026-10-04T00:00:01.5Z","event":{{"connection":{{"pid":402,"pid_version":9402,"direction":"out","protocol":6,"remote_address":"203.0.113.5","remote_port":443}}}}}}"#
    )
}

/// Opens the pipe at `fifo` as a writer has to, without waiting, once the filter reads it.
pub fn connections_writer(fifo: &Path) -> std::fs::File {
    use std::os::unix::fs::OpenOptionsExt;
    let begun = std::time::Instant::now();
    loop {
        let mut open = std::fs::OpenOptions::new();
        match open.write(true).custom_flags(libc::O_NONBLOCK).open(fifo) {
            Ok(file) => return file,
            Err(e) => assert!(begun.elapsed() < crate::common::GIVE_UP, "{e}"),
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
