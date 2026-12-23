//! Promises of the recording switch (`recording.sh`, `switch.zsh`, `immunity-event-switch`,
//! `ai.nuanu.immunity.core.event-switch.plist`) and its shared lock with `install`, `uninstall`
//! and `tidy-job.sh`. Every test runs in a temporary system root with a stand-in `launchctl` and
//! never touches `/Library`, `/var/run` or the real launchd.

use super::{
    CAP, Dir, INSTALLED, LABELS, SCRIPTS, Scripts, checked_text, collector_at, run_tidy_job,
    uninstall_script,
};
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, symlink};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const FILTER: &str = "ai.nuanu.immunity.core.event-filter";
const SENSOR: &str = "ai.nuanu.immunity.core.eslogger";
const TIDY_LABEL: &str = "ai.nuanu.immunity.core.event-tidy";
const SWITCH_LABEL: &str = "ai.nuanu.immunity.core.event-switch";

/// A temporary system root laid out with the collector's folders, scripts (with stand-in
/// `launchctl`), plists, and loaded-state directory.
struct SwitchRoot {
    dir: Dir,
    scripts: Scripts,
    top: PathBuf,
    lib: PathBuf,
    run: PathBuf,
    log: PathBuf,
    off: PathBuf,
    daemons: PathBuf,
    loaded: PathBuf,
    calls: PathBuf,
}

impl SwitchRoot {
    fn new(tag: &str, read_timeout: u32, lock_wait: u32) -> Self {
        let dir = Dir::new(tag);
        let root = dir.root();
        let top = root.join("Library/Application Support/ai.nuanu.immunity.core");
        let lib = top.join("event-level");
        let run = lib.join("run");
        let log = lib.join("log");
        let off = lib.join("off");
        let switch_dir = lib.join("switch");
        let daemons = root.join("Library/LaunchDaemons");
        let loaded = dir.0.join("loaded");
        let calls = dir.0.join("launchctl-calls");
        for d in [&run, &log, &off, &switch_dir, &daemons, &loaded] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(run.join("switch.lock"), "").unwrap();

        let scripts = Scripts::under(&dir.0, &root);
        for (name, mode) in INSTALLED {
            scripts.copy(name, &lib, mode, &[]);
        }
        // `recording.sh` with a stand-in `launchctl` and short bounds.
        let rec = std::fs::read_to_string(Path::new(SCRIPTS).join("recording.sh")).unwrap();
        let stand_in = format!(
            r#"STOP_WITHIN=1
STEPS_WITHIN=0
launchctl_() {{
    echo "$*" >>'{calls}'
    case $1 in
    print)
        if [ -e '{dir}/unknown-print' ]; then return 5; fi
        [ -e '{loaded}/'"${{2#system/}}" ] || return 113
        ;;
    bootout)
        if [ -e '{dir}/delay-bootout' ]; then /bin/sleep 0.15; fi
        if [ -e '{dir}/fail-bootout-'"${{2#system/}}" ]; then
            echo "noisy stdout from launchctl"
            echo "noisy stderr from launchctl" >&2
            return 1
        fi
        /bin/rm -f '{loaded}/'"${{2#system/}}"
        ;;
    bootstrap)
        plist_name=$(/usr/bin/basename "$3" .plist)
        if [ -e '{dir}/fail-bootstrap-'"$plist_name" ]; then
            echo "bootstrap stdout noise"
            echo "bootstrap stderr noise" >&2
            return 1
        fi
        : >'{loaded}/'"$plist_name"
        ;;
    *)
        return 99
        ;;
    esac
}}
"#,
            calls = calls.display(),
            loaded = loaded.display(),
            dir = dir.0.display(),
        );
        scripts.write(
            &lib.join("recording.sh"),
            &format!("{stand_in}{rec}"),
            &[("/bin/sleep 0.5", "/bin/sleep 0.02")],
        );

        // `switch.zsh` with short test timeouts.
        let sw = std::fs::read_to_string(Path::new(SCRIPTS).join("switch.zsh")).unwrap();
        scripts.write(
            &lib.join("switch.zsh"),
            &sw,
            &[
                ("READ_TIMEOUT=5", &format!("READ_TIMEOUT={read_timeout}")),
                ("LOCK_WAIT=10", &format!("LOCK_WAIT={lock_wait}")),
            ],
        );

        // Install all four plists and mark all four loaded (recording state).
        for label in LABELS {
            std::fs::copy(
                Path::new(SCRIPTS).join(format!("{label}.plist")),
                daemons.join(format!("{label}.plist")),
            )
            .unwrap();
            std::fs::write(loaded.join(label), "").unwrap();
        }
        std::fs::write(lib.join("collects"), super::common::cached_collects()).unwrap();

        Self {
            dir,
            scripts,
            top,
            lib,
            run,
            log,
            off,
            daemons,
            loaded,
            calls,
        }
    }

    fn clear_calls(&self) {
        let _ = std::fs::remove_file(&self.calls);
    }

    fn calls(&self) -> String {
        std::fs::read_to_string(&self.calls).unwrap_or_default()
    }

    fn scripts_err(&self) -> String {
        std::fs::read_to_string(self.log.join("scripts.err")).unwrap_or_default()
    }

    /// Runs `immunity-event-switch switch.zsh` over a real Unix socket pair, sending `input`
    /// (when `Some`) and shutting down the write half, returning `(exit_code, reply)`.
    fn send(&self, input: Option<&[u8]>) -> (Option<i32>, String) {
        let (mut client, server) = UnixStream::pair().unwrap();
        let server_out = server.try_clone().unwrap();
        let child = self.handler(server, server_out);
        if let Some(bytes) = input {
            let _ = client.write_all(bytes);
        }
        let _ = client.shutdown(std::net::Shutdown::Write);
        let mut reply = String::new();
        let _ = client.read_to_string(&mut reply);
        let out = child.wait_with_output().unwrap();
        (out.status.code(), reply)
    }

    /// Holds `switch.lock` exclusively until the returned child is killed.
    fn hold_lock(&self) -> std::process::Child {
        hold(
            &self.run.join("switch.lock"),
            &self.dir.0.join("lock-ready"),
        )
    }

    /// Runs `immunity-event-switch switch.zsh` as launchd does, with `input` and `output` as the
    /// accepted connection.
    fn handler(&self, input: UnixStream, output: UnixStream) -> std::process::Child {
        Command::new(self.scripts.ready(&self.lib.join("immunity-event-switch")))
            .arg(self.scripts.ready(&self.lib.join("switch.zsh")))
            .env_clear()
            .env("PATH", "/nonexistent")
            .env("UNTRUSTED_VAR", "must_not_leak")
            .stdin(Stdio::from(OwnedFd::from(input)))
            .stdout(Stdio::from(OwnedFd::from(output)))
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    fn set_mtime(path: &Path, secs: u64) {
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(secs))
            .unwrap();
    }
}

/// Holds `lock` exclusively with `/usr/bin/lockf`, as the switch, install or uninstall holds
/// it, until the returned child is killed; `ready` is made once it is held.
fn hold(lock: &Path, ready: &Path) -> std::process::Child {
    let _ = std::fs::remove_file(ready);
    let child = Command::new("/usr/bin/lockf")
        .args(["-k"])
        .arg(lock)
        .args([
            "/bin/sh",
            "-c",
            &checked_text(&format!(": >'{}'; /bin/sleep 30", ready.display())),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !ready.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(ready.exists(), "the lock was not taken in time");
    child
}

#[test]
fn switch_off_and_on_move_plists_preserving_mtime_stop_filter_before_sensor_and_never_kickstart_eslogger()
 {
    let sw = SwitchRoot::new("switch-roundtrip", 2, 2);
    let filter_d = sw.daemons.join(format!("{FILTER}.plist"));
    let sensor_d = sw.daemons.join(format!("{SENSOR}.plist"));
    let filter_o = sw.off.join(format!("{FILTER}.plist"));
    let sensor_o = sw.off.join(format!("{SENSOR}.plist"));
    let collects_path = sw.lib.join("collects");

    // Set a known past mtime on both plists (older than collects).
    let plist_mtime = 1_780_000_000u64;
    SwitchRoot::set_mtime(&filter_d, plist_mtime);
    SwitchRoot::set_mtime(&sensor_d, plist_mtime);
    SwitchRoot::set_mtime(&collects_path, plist_mtime + 10);

    // `off`: stops filter before sensor, moves both plists to `off` preserving mtime, keeps tidy.
    let (code, reply) = sw.send(Some(b"0"));
    assert_eq!((code, reply.as_str()), (Some(0), "stopped\n"));
    assert!(!filter_d.exists() && !sensor_d.exists());
    assert!(filter_o.is_file() && sensor_o.is_file());
    assert!(sw.daemons.join(format!("{TIDY_LABEL}.plist")).is_file());
    assert!(sw.daemons.join(format!("{SWITCH_LABEL}.plist")).is_file());
    assert!(!sw.loaded.join(FILTER).exists() && !sw.loaded.join(SENSOR).exists());
    assert!(sw.loaded.join(TIDY_LABEL).exists() && sw.loaded.join(SWITCH_LABEL).exists());
    assert_eq!(
        std::fs::metadata(&filter_o).unwrap().mtime(),
        plist_mtime as i64
    );
    assert_eq!(
        std::fs::metadata(&sensor_o).unwrap().mtime(),
        plist_mtime as i64
    );
    let calls = sw.calls();
    let boot_filter = calls.find(&format!("bootout system/{FILTER}")).unwrap();
    let boot_sensor = calls.find(&format!("bootout system/{SENSOR}")).unwrap();
    assert!(boot_filter < boot_sensor, "{calls}");
    assert!(sw.scripts_err().is_empty(), "{}", sw.scripts_err());

    // Second `off`: already off -> `not_recording`, no bootout.
    sw.clear_calls();
    let (code, reply) = sw.send(Some(b"0"));
    assert_eq!((code, reply.as_str()), (Some(0), "not_recording\n"));
    assert!(!sw.calls().contains("bootout"), "{}", sw.calls());
    assert!(filter_o.is_file() && sensor_o.is_file());

    // `on`: moves sensor back and bootstraps it, then filter, preserving exact mtime, never kickstarts.
    sw.clear_calls();
    let (code, reply) = sw.send(Some(b"1"));
    assert_eq!((code, reply.as_str()), (Some(0), "started\n"));
    assert!(filter_d.is_file() && sensor_d.is_file());
    assert!(!filter_o.exists() && !sensor_o.exists());
    assert!(sw.loaded.join(FILTER).exists() && sw.loaded.join(SENSOR).exists());
    assert_eq!(
        std::fs::metadata(&filter_d).unwrap().mtime(),
        plist_mtime as i64
    );
    assert_eq!(
        std::fs::metadata(&sensor_d).unwrap().mtime(),
        plist_mtime as i64
    );
    let calls = sw.calls();
    let load_sensor = calls
        .find(&format!("bootstrap system {}", sensor_d.display()))
        .unwrap();
    let load_filter = calls
        .find(&format!("bootstrap system {}", filter_d.display()))
        .unwrap();
    assert!(load_sensor < load_filter, "{calls}");
    assert!(!calls.contains("kickstart"), "{calls}");
    assert!(sw.scripts_err().is_empty(), "{}", sw.scripts_err());

    // Second `on`: already recording -> `already_recording`, no bootstrap.
    sw.clear_calls();
    let (code, reply) = sw.send(Some(b"1"));
    assert_eq!((code, reply.as_str()), (Some(0), "already_recording\n"));
    assert!(!sw.calls().contains("bootstrap"), "{}", sw.calls());
}

#[test]
fn on_never_starts_and_off_preserves_a_recording_paused_by_the_person() {
    let sw = SwitchRoot::new("switch-person-pause", 2, 2);
    let checkout = sw.dir.0.join("checkout");
    std::fs::create_dir_all(&checkout).unwrap();
    let uninstall = checkout.join("uninstall");
    let uninstall = uninstall_script(
        &sw.dir.0,
        &sw.top,
        &sw.daemons,
        &sw.calls,
        &sw.loaded,
        &uninstall,
    );

    // 1. Pause by the person while recording.
    let out = Command::new("/bin/sh")
        .arg(&uninstall)
        .arg("--keep-log")
        .env_clear()
        .env("PATH", "/nonexistent")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!sw.daemons.join(format!("{FILTER}.plist")).exists());
    assert!(!sw.daemons.join(format!("{SENSOR}.plist")).exists());
    assert!(!sw.off.join(format!("{FILTER}.plist")).exists());
    assert!(!sw.off.join(format!("{SENSOR}.plist")).exists());
    assert!(sw.daemons.join(format!("{TIDY_LABEL}.plist")).is_file());
    assert!(sw.daemons.join(format!("{SWITCH_LABEL}.plist")).is_file());

    // `on` over a person's pause MUST leave it paused.
    sw.clear_calls();
    let (code, reply) = sw.send(Some(b"1"));
    assert_eq!((code, reply.as_str()), (Some(0), "left_paused\n"));
    assert!(!sw.calls().contains("bootstrap"), "{}", sw.calls());
    assert!(!sw.loaded.join(FILTER).exists() && !sw.loaded.join(SENSOR).exists());

    // `off` over a person's pause leaves it the person's pause.
    sw.clear_calls();
    let (code, reply) = sw.send(Some(b"0"));
    assert_eq!((code, reply.as_str()), (Some(0), "not_recording\n"));
    assert!(!sw.off.join(format!("{FILTER}.plist")).exists());
    assert!(!sw.off.join(format!("{SENSOR}.plist")).exists());

    // 2. When stopped by `immunity off`, `uninstall --keep-log` empties the `off` folder so the
    // person's pause wins and a later `on` leaves it paused.
    let sw2 = SwitchRoot::new("switch-person-pause-wins", 2, 2);
    assert_eq!(sw2.send(Some(b"0")), (Some(0), "stopped\n".to_string()));
    assert!(sw2.off.join(format!("{FILTER}.plist")).is_file());
    assert!(sw2.off.join(format!("{SENSOR}.plist")).is_file());

    let checkout2 = sw2.dir.0.join("checkout");
    std::fs::create_dir_all(&checkout2).unwrap();
    let uninstall2 = checkout2.join("uninstall");
    let uninstall2 = uninstall_script(
        &sw2.dir.0,
        &sw2.top,
        &sw2.daemons,
        &sw2.calls,
        &sw2.loaded,
        &uninstall2,
    );
    let out = Command::new("/bin/sh")
        .arg(&uninstall2)
        .arg("--keep-log")
        .env_clear()
        .env("PATH", "/nonexistent")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!sw2.off.join(format!("{FILTER}.plist")).exists());
    assert!(!sw2.off.join(format!("{SENSOR}.plist")).exists());
    assert_eq!(sw2.send(Some(b"1")), (Some(0), "left_paused\n".to_string()));
}

#[test]
fn a_state_left_between_switch_steps_reads_as_partway_or_by_the_silence_bound_and_repeating_the_request_finishes_it()
 {
    let recent_exec = || {
        r#"{"schema_version":1,"version":10,"seq_num":1,"time":"2026-10-04T00:00:02.000002Z","process":{"executable":{"path":"/bin/zsh"}},"event":{"exec":{"args":["/usr/bin/true"],"cwd":{"path":"/Users/example"},"target":{"executable":{"path":"/usr/bin/true"},"audit_token":{"pid":402,"euid":501,"pidversion":9402},"ppid":401,"signing_id":"com.apple.true","team_id":null,"is_platform_binary":true}}}}
"#
    };

    // One case for each state a step of `off` (O1..O3) or `on` (N1..N4) can leave, whether the
    // switch crashed there or the Mac restarted and launchd loaded what was listed; the sensor's
    // list is never in the off folder between steps. (name, filter_in_off, filter_loaded,
    // sensor_loaded, request, reply, the event level's state before the request)
    let cases = [
        // Filter's list moved to off, both still loaded.
        ("O1", true, true, true, b"0", "stopped\n", "failed"),
        // Filter's list moved to off and unloaded, sensor loaded.
        ("O2", true, false, true, b"0", "stopped\n", "failed"),
        // Filter's list moved to off, neither loaded.
        ("O3", true, false, false, b"0", "stopped\n", "failed"),
        // The same on disk, during `on`.
        ("N1", true, false, false, b"1", "started\n", "failed"),
        ("N2", true, false, true, b"1", "started\n", "failed"),
        // Both lists in place, the sensor loaded and the filter not: the files read as an
        // installed collector, so the state is the one the log's freshness gives under the
        // collector's existing silence bound, here running.
        ("N3", false, false, true, b"1", "started\n", "running"),
        // Both lists in place and both loaded.
        (
            "N3-both",
            false,
            true,
            true,
            b"1",
            "already_recording\n",
            "running",
        ),
        // Both lists in place, neither loaded: the same bound, the same reading.
        ("N4", false, false, false, b"1", "started\n", "running"),
    ];

    for (name, filter_in_off, filter_loaded, sensor_loaded, req, want_reply, want_state) in cases {
        let sw = SwitchRoot::new(&format!("switch-state-{name}"), 2, 2);
        // Write a fresh log file so the core sees an active collector when eslogger.plist is in LaunchDaemons.
        let log_file = sw.log.join("exec-20261004T000000-20261004T000000.jsonl");
        std::fs::write(&log_file, recent_exec()).unwrap();
        let now = SystemTime::now();
        std::fs::File::options()
            .write(true)
            .open(&log_file)
            .unwrap()
            .set_modified(now)
            .unwrap();

        if filter_in_off {
            std::fs::rename(
                sw.daemons.join(format!("{FILTER}.plist")),
                sw.off.join(format!("{FILTER}.plist")),
            )
            .unwrap();
        }
        if !filter_loaded {
            std::fs::remove_file(sw.loaded.join(FILTER)).unwrap();
        }
        if !sensor_loaded {
            std::fs::remove_file(sw.loaded.join(SENSOR)).unwrap();
        }

        // With one recording list in each folder, a failed reading that says the recording is
        // partway (never running, paused or not installed); with both lists in place, as above.
        sw.dir.run();
        let before = sw.dir.status();
        assert_eq!(
            before["event_level"]["state"].as_str(),
            Some(want_state),
            "{name}: {before:#}"
        );

        // Sending the request finishes the transition cleanly.
        let (code, reply) = sw.send(Some(req));
        assert_eq!((code, reply.as_str()), (Some(0), want_reply), "{name}");
        if req == b"0" {
            assert!(
                !sw.daemons.join(format!("{FILTER}.plist")).exists(),
                "{name}"
            );
            assert!(
                !sw.daemons.join(format!("{SENSOR}.plist")).exists(),
                "{name}"
            );
            assert!(sw.off.join(format!("{FILTER}.plist")).is_file(), "{name}");
            assert!(sw.off.join(format!("{SENSOR}.plist")).is_file(), "{name}");
            assert!(
                !sw.loaded.join(FILTER).exists() && !sw.loaded.join(SENSOR).exists(),
                "{name}"
            );
            // Once off completes, core reads `paused` (never `not_installed`).
            sw.dir.run();
            assert_eq!(
                sw.dir.status()["event_level"]["state"].as_str(),
                Some("paused"),
                "{name}"
            );
        } else {
            assert!(
                sw.daemons.join(format!("{FILTER}.plist")).is_file(),
                "{name}"
            );
            assert!(
                sw.daemons.join(format!("{SENSOR}.plist")).is_file(),
                "{name}"
            );
            assert!(!sw.off.join(format!("{FILTER}.plist")).exists(), "{name}");
            assert!(!sw.off.join(format!("{SENSOR}.plist")).exists(), "{name}");
            assert!(
                sw.loaded.join(FILTER).exists() && sw.loaded.join(SENSOR).exists(),
                "{name}"
            );
        }
    }

    // Damaged state: missing tidy plist while recording plists exist -> `failed`, does not move
    // eslogger.plist out of LaunchDaemons.
    let broken = SwitchRoot::new("switch-broken-no-tidy", 2, 2);
    std::fs::remove_file(broken.daemons.join(format!("{TIDY_LABEL}.plist"))).unwrap();
    assert_eq!(broken.send(Some(b"0")), (Some(0), "failed\n".to_string()));
    assert!(broken.daemons.join(format!("{SENSOR}.plist")).is_file());
    assert!(
        broken.scripts_err().contains("not whole"),
        "{}",
        broken.scripts_err()
    );

    // Damaged state: symlink at a plist -> `failed`, untouched.
    let linked = SwitchRoot::new("switch-broken-link", 2, 2);
    let fp = linked.daemons.join(format!("{FILTER}.plist"));
    std::fs::remove_file(&fp).unwrap();
    symlink(linked.lib.join("collect.sh"), &fp).unwrap();
    assert_eq!(linked.send(Some(b"0")), (Some(0), "failed\n".to_string()));
    assert!(
        linked.scripts_err().contains("not a regular file"),
        "{}",
        linked.scripts_err()
    );

    // Removed state: no plists, no jobs -> `no_collector` for both `off` and `on`.
    let removed = SwitchRoot::new("switch-removed", 2, 2);
    for label in LABELS {
        let _ = std::fs::remove_file(removed.daemons.join(format!("{label}.plist")));
        let _ = std::fs::remove_file(removed.loaded.join(label));
    }
    assert_eq!(
        removed.send(Some(b"0")),
        (Some(0), "no_collector\n".to_string())
    );
    assert_eq!(
        removed.send(Some(b"1")),
        (Some(0), "no_collector\n".to_string())
    );
}

#[test]
fn switch_handler_refuses_bad_input_timeout_and_eof_before_taking_lock_and_cuts_off_command_output()
{
    let sw = SwitchRoot::new("switch-handler-security", 1, 1);

    // Hold the lock while sending bad inputs, EOF and timeout: every one MUST answer `refused`
    // (exit 64) before ever asking for the lock (never `busy`), and invoke zero launchctl calls.
    let mut holder = sw.hold_lock();
    let (code, reply) = sw.send(Some(b"x"));
    assert_eq!((code, reply.as_str()), (Some(64), "refused\n"));
    // Immediate EOF (0 bytes).
    let (code, reply) = sw.send(None);
    assert_eq!((code, reply.as_str()), (Some(64), "refused\n"));

    // Timeout (sender stays open and silent past READ_TIMEOUT=1).
    {
        let (mut client, server) = UnixStream::pair().unwrap();
        let server_out = server.try_clone().unwrap();
        let child = sw.handler(server, server_out);
        let mut reply = String::new();
        let _ = client.read_to_string(&mut reply);
        let out = child.wait_with_output().unwrap();
        assert_eq!((out.status.code(), reply.as_str()), (Some(64), "refused\n"));
    }
    assert!(
        sw.calls().is_empty(),
        "refused input ran launchctl: {}",
        sw.calls()
    );

    // Valid request while lock is held -> `busy` (after LOCK_WAIT=1), nothing changed.
    assert_eq!(sw.send(Some(b"0")), (Some(0), "busy\n".to_string()));
    assert_eq!(sw.send(Some(b"1")), (Some(0), "busy\n".to_string()));
    assert!(sw.daemons.join(format!("{FILTER}.plist")).is_file());
    assert!(sw.calls().is_empty(), "{}", sw.calls());

    let _ = holder.kill();
    let _ = holder.wait();

    // Noisy command failure: stdout/stderr from launchctl MUST go to scripts.err, NEVER to socket.
    std::fs::write(sw.dir.0.join(format!("fail-bootout-{FILTER}")), "").unwrap();
    let (code, reply) = sw.send(Some(b"0"));
    assert_eq!((code, reply.as_str()), (Some(0), "failed\n"));
    assert!(
        !reply.contains("noisy") && !reply.contains("launchctl"),
        "command output leaked to socket: {reply}"
    );
    let err = sw.scripts_err();
    assert!(
        err.contains("noisy"),
        "expected diagnostic in scripts.err: {err}"
    );
    std::fs::remove_file(sw.dir.0.join(format!("fail-bootout-{FILTER}"))).unwrap();

    // Sender disconnects immediately after sending `0` while bootout takes 150ms: request STILL
    // finishes stopping both jobs and moving both plists.
    std::fs::write(sw.dir.0.join("delay-bootout"), "").unwrap();
    let (mut client, server) = UnixStream::pair().unwrap();
    let server_out = server.try_clone().unwrap();
    let child = sw.handler(server, server_out);
    client.write_all(b"0").unwrap();
    drop(client); // Go away immediately!
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(!sw.daemons.join(format!("{FILTER}.plist")).exists());
    assert!(!sw.daemons.join(format!("{SENSOR}.plist")).exists());
    assert!(sw.off.join(format!("{FILTER}.plist")).is_file());
    assert!(sw.off.join(format!("{SENSOR}.plist")).is_file());
    assert!(!sw.loaded.join(FILTER).exists() && !sw.loaded.join(SENSOR).exists());
}

#[test]
fn install_stops_the_filter_before_the_sensor_and_empties_the_off_folder() {
    let dir = Dir::new("switch-install-order");
    let pre_off = format!(
        r#"{}
/bin/mkdir -p "$OFF"
: >"$OFF/{FILTER}.plist"
: >"$OFF/{SENSOR}.plist"
"#,
        super::SOMEONE
    );
    // The install's steps, then whether the off folder still holds a recording list.
    let steps = format!(
        "{}\nfor f in \"$OFF/{FILTER}.plist\" \"$OFF/{SENSOR}.plist\"; do [ ! -e \"$f\" ] || echo \"kept $f\" >>\"$T/log\"; done\n",
        super::install_part("\nfor d in \"$TOP:", "\n# The verdict")
    );
    let (code, err, log) = super::run_steps(&dir, "nothing fails", true, &pre_off, &steps);
    assert_eq!((code, err.as_str()), (0, ""), "{log}");
    let boot_filter = log
        .find(&format!("launchctl_ bootout system/{FILTER}"))
        .unwrap();
    let boot_sensor = log
        .find(&format!("launchctl_ bootout system/{SENSOR}"))
        .unwrap();
    assert!(boot_filter < boot_sensor, "{log}");
    assert!(!log.contains("kept "), "{log}");
}

#[test]
fn install_uninstall_and_tidy_job_share_the_lock_and_tidy_skips_orphan_check_when_held() {
    // 1. `install` waits for the lock the recording switch holds, and when the wait ends it
    // stops and loads nothing.
    let dir = Dir::new("switch-install-lock");
    let lock = dir.0.join("steps/switch.lock");
    std::fs::create_dir_all(lock.parent().unwrap()).unwrap();
    std::fs::write(&lock, "").unwrap();
    let mut holder = hold(&lock, &dir.0.join("install-lock-ready"));
    let (code, err, log) = super::install_steps(&dir, "nothing fails", true, super::SOMEONE);
    let _ = holder.kill();
    let _ = holder.wait();
    assert_eq!(code, 1, "{err}\n{log}");
    assert!(
        !log.contains("launchctl_ bootout") && !log.contains("launchctl_ bootstrap"),
        "{log}"
    );

    // 2. `tidy-job.sh` skips the orphan check when `switch.lock` is held, while `tidy.sh` still
    // deletes old log files; once released, the orphan check runs normally.
    let dir2 = Dir::new("switch-tidy-lock");
    let (lib, log_dir) = collector_at(&dir2.root(), CAP);
    let run_dir = lib.join("run");
    std::fs::create_dir_all(&run_dir).unwrap();
    let lock_file = run_dir.join("switch.lock");
    std::fs::write(&lock_file, "").unwrap();
    let old = log_dir.join("exec-20200101T000000-20200101T000000.jsonl");
    let recent = log_dir.join("exec-20261004T000000-20261004T000000.jsonl");
    std::fs::write(&old, "{}\n").unwrap();
    std::fs::write(&recent, "{}\n").unwrap();
    SwitchRoot::set_mtime(&old, 1_577_836_800);

    let mut holder = hold(&lock_file, &dir2.0.join("tidy-lock-ready"));

    let (code, _, stderr, calls) = run_tidy_job(
        &lib,
        &log_dir,
        CAP,
        &[("SENSOR_STATE", "running"), ("FILTER_STATE", "not_running")],
    );
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        calls.is_empty(),
        "orphan check must be skipped while switch.lock is held: {calls}"
    );
    assert!(
        !old.exists(),
        "tidy.sh must still delete old files while lock is held"
    );
    assert!(recent.exists());

    let _ = holder.kill();
    let _ = holder.wait();

    let (code, _, stderr, calls) = run_tidy_job(
        &lib,
        &log_dir,
        CAP,
        &[("SENSOR_STATE", "running"), ("FILTER_STATE", "not_running")],
    );
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        calls.contains(&format!("kill SIGTERM system/{SENSOR}")),
        "orphan check must run once lock is free: {calls}"
    );
    // The check's own line reaches stderr while it holds the lock.
    assert_eq!(stderr.lines().count(), 1, "{stderr}");

    // 3. `uninstall` cannot run while the switch holds the lock (bounded wait fails cleanly
    // without touching any plist).
    let sw = SwitchRoot::new("switch-uninstall-lock", 1, 1);
    let checkout = sw.dir.0.join("checkout");
    std::fs::create_dir_all(&checkout).unwrap();
    let uninstall = checkout.join("uninstall");
    let uninstall = uninstall_script(
        &sw.dir.0,
        &sw.top,
        &sw.daemons,
        &sw.calls,
        &sw.loaded,
        &uninstall,
    );

    let mut holder2 = sw.hold_lock();
    let out = Command::new("/bin/sh")
        .arg(&uninstall)
        .arg("--keep-log")
        .env_clear()
        .env("PATH", "/nonexistent")
        .output()
        .unwrap();
    let _ = holder2.kill();
    let _ = holder2.wait();
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!sw.calls().contains("bootout"), "{}", sw.calls());
    assert!(sw.daemons.join(format!("{FILTER}.plist")).is_file());
    assert!(sw.daemons.join(format!("{SENSOR}.plist")).is_file());
    assert!(sw.loaded.join(FILTER).exists() && sw.loaded.join(SENSOR).exists());
}
