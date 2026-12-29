//! The core's hourly full checks, alongside its watcher. launchd only supervises the process.
//! Each check is the same binary's `run` command: the store remains the only seam.

use crate::progress;
use std::io::{self, Read};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

/// How soon a full check that could not get the store, another run or process holding it, is
/// tried again: within minutes, not at the next hour.
const RETRY: i64 = 5 * 60;
/// How long after a loss of events brought a check forward a new loss may bring another, in
/// awake time: a collector that starts again and again gets one such check in 15 minutes.
const SOON: Duration = Duration::from_secs(15 * 60);
pub const CHECK_ARG: &str = "--background-check";
/// The most of a check's output the watcher keeps, to read the `Failure` it prints: the longest
/// text the cut of secrets reads (`secrets::LINE_CAP`), as a detail longer is withheld whole.
const SAID_CAP: u64 = crate::secrets::LINE_CAP as u64;

/// The full check as the watcher starts it. It prints nothing when it went through, as nobody
/// reads its answer, and the `Failure` as JSON when it did not (`main::run_cmd`).
pub fn command(binary: &std::path::Path) -> Command {
    let mut command = Command::new(binary);
    command
        .arg(CHECK_ARG)
        .arg(std::process::id().to_string())
        .arg("run")
        .arg("--json");
    command
}

/// Arm the check before it can read anything. The write end of stdin belongs only to the
/// watcher. launchd stops the watcher's group, so this separate group watches the pipe too.
pub fn supervise(parent: &str) -> io::Result<()> {
    supervise_for(parent, crate::watcher::CHECK_LIMIT)
}

fn supervise_for(parent: &str, limit: Duration) -> io::Result<()> {
    // SAFETY: these queries take no pointers and return the calling process's identity.
    let (pid, group, actual_parent) = unsafe { (libc::getpid(), libc::getpgrp(), libc::getppid()) };
    if group != pid || actual_parent == 1 || parent.parse() != Ok(actual_parent) {
        return Err(io::Error::other(
            "the full check has no supervising watcher",
        ));
    }
    // SAFETY: fstat writes only into this initialized structure for the given fd.
    let mut input: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(libc::STDIN_FILENO, &mut input) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if input.st_mode & libc::S_IFMT != libc::S_IFIFO {
        return Err(io::Error::other("the full check has no lifetime pipe"));
    }
    let mut stdin = libc::pollfd {
        fd: libc::STDIN_FILENO,
        events: libc::POLLIN,
        revents: 0,
    };
    if poll(&mut stdin, 0)? {
        return Err(io::Error::other(
            "the full check's watcher has already stopped",
        ));
    }
    // Only the check sees its own progress. Its parent keeps the pipe open while it runs.
    let marks = progress::Handle::new();
    progress::set(&marks);
    std::thread::Builder::new().spawn(move || {
        loop {
            let now = progress::now();
            let Some(left) = progress::until_stall(marks.last(), now, limit) else {
                break;
            };
            // A timeout is only a moment to look at the awake time again: poll(2) does not say
            // whether its timeout counts the time the Mac slept.
            match poll(&mut stdin, left.as_millis() as i32) {
                Ok(false) => continue,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                _ => break,
            }
        }
        // SAFETY: this process leads the group for this check and its tools.
        unsafe { libc::kill(-pid, libc::SIGKILL) };
    })?;
    Ok(())
}

fn poll(fd: &mut libc::pollfd, timeout_ms: i32) -> io::Result<bool> {
    // SAFETY: a single initialized pollfd is alive for the duration of this call.
    let ready = unsafe { libc::poll(fd, 1, timeout_ms) };
    if ready < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ready != 0)
}

pub struct Checks {
    command: Command,
    running: Option<Running>,
    next: i64,
    last: i64,
    /// Whether the loss of events that stands has brought a check forward already (`soon`).
    brought: bool,
    /// When a loss of events last brought a check forward, in awake time.
    asked: Option<Instant>,
    /// What the latest check printed, up to `SAID_CAP`, sent once its output closes (`kept`).
    said: Option<Receiver<Vec<u8>>>,
    /// How the latest check failed and when it ended, while its reason may still come: a
    /// tool that left its group can hold its output open after it ended.
    late: Option<(ExitStatus, Instant)>,
}

struct Running {
    child: Child,
}

impl Checks {
    pub fn new(mut command: Command) -> Self {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0);
        Self {
            command,
            running: None,
            next: 0,
            last: 0,
            brought: false,
            asked: None,
            said: None,
            late: None,
        }
    }

    #[cfg(test)]
    pub fn awaiting_output(&self) -> bool {
        self.late.is_some()
    }

    /// Record an unsuccessful exit immediately, even if another process keeps stdout open.
    /// Only publish a problem once the answer can no longer tell us the check committed.
    pub fn update<'a>(
        &mut self,
        now: i64,
        awake: Instant,
        pending: &'a mut Option<Result<(), String>>,
    ) -> Option<&'a str> {
        let exit = self.tick(now, awake);
        let result = self.late_reason(Some(awake)).or(exit)?;
        *pending = Some(result);
        if self.late.is_some() {
            return None;
        }
        pending.as_ref()?.as_ref().err().map(String::as_str)
    }

    /// Called by the watcher, also while it waits for the run lock. Wall time notices a
    /// missed hour after sleep; scheduling from now coalesces all missed hours into one.
    /// `awake` starts the wait for output that outlives its check.
    pub fn tick(&mut self, now: i64, awake: Instant) -> Option<Result<(), String>> {
        if now < self.last {
            self.next = now;
        }
        self.last = now;
        if let Some(running) = &mut self.running {
            match running.finished() {
                Ok(Some(status)) => {
                    self.running = None;
                    if status.code() == Some(crate::outcome::EXIT_RUN_IN_PROGRESS.into()) {
                        self.next = self.next.min(now.saturating_add(RETRY));
                        return None;
                    }
                    if status.success() {
                        return Some(Ok(()));
                    }
                    // Said at once; its reason follows when what it printed comes (`late_reason`).
                    self.late = Some((status, awake));
                    return Some(Err(format!("the full check ended with {status}")));
                }
                Err(e) => {
                    self.running = None;
                    return Some(Err(format!("the full check could not be waited for: {e}")));
                }
                Ok(None) => {}
            }
        } else if now >= self.next {
            // Resolve the previous exit before replacing its output channel. The next
            // check stays due for the following turn, even after a clock change.
            if self.late.is_some() {
                return self.late_reason(None);
            }
            self.next = now.saturating_add(crate::store::CHECK_EVERY);
            match self.command.spawn() {
                Ok(mut child) => {
                    let (sent, said) = mpsc::channel();
                    let out = child.stdout.take();
                    // A reader that cannot start closes the check's output: the check cannot
                    // print, and is said by how it ended.
                    let _ = std::thread::Builder::new()
                        .spawn(move || sent.send(out.map(kept).unwrap_or_default()));
                    (self.said, self.late) = (Some(said), None);
                    self.running = Some(Running { child });
                }
                Err(e) => return Some(Err(format!("the full check could not start: {e}"))),
            }
        }
        None
    }

    /// Told at every conclusion of the evaluator whether the running event level has a loss
    /// since the latest full check, or `None` when the level is not running, which says nothing
    /// and changes nothing here. The status says this Mac is watched in part until a check that
    /// began after the loss finishes, so a loss brings the next full check forward to now,
    /// whenever the latest one ran. It does so once: a check that ends without clearing it, as one
    /// stopped after a stall, is followed by the hourly one and not by another at once, and a new
    /// loss brings a check again only after the level was seen running without one. Nothing is
    /// brought while a check runs, which may be the one that clears it, nor within `SOON` of the
    /// last time.
    pub fn soon(&mut self, lost: Option<bool>, now: i64, awake: Instant) {
        let Some(lost) = lost else { return };
        if !lost {
            self.brought = false;
            return;
        }
        let lately = (self.asked).is_some_and(|at| awake.saturating_duration_since(at) < SOON);
        if self.brought || lately || self.running.is_some() {
            return;
        }
        (self.brought, self.asked) = (true, Some(awake));
        self.next = self.next.min(now);
    }

    /// The failure the latest check's tick said, in the check's own words once what it printed
    /// has come: the same failure, its text now with the reason, or none when the check said it
    /// committed (`reason`). Asked after every tick, it never waits, and stops expecting a
    /// reason after one check stall interval from the exit or when another check is due
    /// (`None`).
    fn late_reason(&mut self, awake: Option<Instant>) -> Option<Result<(), String>> {
        let (status, since) = self.late?;
        let said = match self.said.as_ref()?.try_recv() {
            Err(TryRecvError::Empty) if awake.is_some_and(|now| !expired(since, now)) => {
                return None;
            }
            said => said.ok().and_then(|said| reason(&said)),
        };
        (self.said, self.late) = (None, None);
        Some(match said {
            Some(answer) => {
                answer.map_err(|why| format!("the full check failed ({status}): {why}"))
            }
            None => Err(format!("the full check ended with {status}")),
        })
    }
}

/// Whether what began at `since` has gone on past `watcher::CHECK_LIMIT` at `awake`, both
/// `Instant`s, which count awake time. Bounds a wait for a lock or a pipe.
pub fn expired(since: Instant, awake: Instant) -> bool {
    awake.saturating_duration_since(since) >= crate::watcher::CHECK_LIMIT
}

/// The first `SAID_CAP` bytes a check printed, the rest read and dropped to the end, so the check
/// never waits on a full pipe however much it prints. It runs on a thread of its own.
fn kept(mut out: impl Read) -> Vec<u8> {
    let mut said = Vec::new();
    let _ = (&mut out).take(SAID_CAP).read_to_end(&mut said);
    let _ = io::copy(&mut out, &mut io::sink());
    said
}

/// Why a check failed in its own words: the code of the `Failure` it printed and what that
/// quoted, cut for secrets and then at most `TEXT_CAP` characters of it, so a cap never leaves
/// part of a secret the cut would not know. It is data: only the code is read.
fn reason(said: &[u8]) -> Option<Result<(), String>> {
    let failure: crate::contract::v1::Failure = serde_json::from_slice(said).ok()?;
    let error = failure.errors.first()?;
    Some(Err(match error.detail_text.as_deref() {
        Some(detail) => {
            let cut = crate::secrets::said_within(
                &crate::contract::unescape(detail),
                crate::status::TEXT_CAP,
            );
            format!("{}: {}", error.code, crate::contract::unescape(&cut))
        }
        None => error.code.clone(),
    }))
}

impl Running {
    fn finished(&mut self) -> io::Result<Option<ExitStatus>> {
        // SAFETY: initialized signal info is written by waitid. WNOWAIT keeps the child's
        // pid reserved until Drop so it can still stop any tools after an unexpected exit.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                self.child.id(),
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if result == -1 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                return Ok(None);
            }
            return Err(error);
        }
        if unsafe { info.si_pid() } == 0 {
            return Ok(None);
        }
        self.stop_group();
        self.child.wait().map(Some)
    }

    fn stop_group(&self) {
        // SAFETY: this unreaped child heads the private group made by process_group(0).
        unsafe { libc::kill(-(self.child.id() as libc::pid_t), libc::SIGKILL) };
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if self.finished().is_ok_and(|status| status.is_none()) {
            self.stop_group();
            let _ = self.child.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn command(script: &str) -> Command {
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", script]);
        cmd
    }

    /// How a check ended, as the watcher records it in the end: a reason that comes after the
    /// tick that said the failure replaces its text.
    fn finished(checks: &mut Checks, now: i64) -> Result<(), String> {
        let end = Instant::now() + crate::common::GIVE_UP;
        let result = loop {
            if let Some(result) = checks.tick(now, Instant::now()) {
                break result;
            }
            assert!(Instant::now() < end, "the invented check did not finish");
            std::thread::sleep(Duration::from_millis(10));
        };
        while checks.late.is_some() {
            if let Some(late) = checks.late_reason(Some(Instant::now())) {
                return late;
            }
            assert!(
                Instant::now() < end,
                "the invented check's output did not close"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        result
    }

    #[test]
    fn full_checks_start_at_once_then_hourly_and_sleep_creates_one_check_without_a_burst() {
        let mut checks = Checks::new(command("exit 0"));
        assert!(checks.tick(10, Instant::now()).is_none());
        assert!(checks.running.is_some());
        finished(&mut checks, 10).unwrap();
        assert!(checks.tick(3609, Instant::now()).is_none());
        assert!(checks.running.is_none());
        assert!(checks.tick(3610, Instant::now()).is_none());
        assert!(checks.running.is_some());
        finished(&mut checks, 3610).unwrap();
        assert!(checks.tick(20000, Instant::now()).is_none());
        assert!(checks.running.is_some());
        finished(&mut checks, 20000).unwrap();
        assert!(checks.tick(20000, Instant::now()).is_none());
        assert!(checks.running.is_none());
        assert!(checks.tick(23599, Instant::now()).is_none());
        assert!(checks.running.is_none());
        assert!(checks.tick(23600, Instant::now()).is_none());
        assert!(checks.running.is_some());
        finished(&mut checks, 23600).unwrap();
    }

    #[test]
    fn a_failed_check_is_reported_and_start_failure_waits_until_the_next_hour() {
        let mut checks = Checks::new(command("exit 7"));
        assert!(finished(&mut checks, 10).unwrap_err().contains('7'));
        assert!(checks.tick(11, Instant::now()).is_none());
        assert!(checks.running.is_none());
        let mut checks = Checks::new(Command::new("/no/such/immunity-test-tool"));
        assert!(
            checks
                .tick(10, Instant::now())
                .unwrap()
                .unwrap_err()
                .contains("could not start")
        );
        assert!(checks.tick(3609, Instant::now()).is_none());
        assert!(checks.tick(3610, Instant::now()).unwrap().is_err());
    }

    /// A `Failure` as `immunity run --json` prints it, with `detail` as the check said it, and
    /// none when it is empty.
    fn failure_json(detail: &str) -> String {
        let mut error = crate::outcome::error("run_failed", "the run failed", "", "");
        error.detail_text = (!detail.is_empty()).then(|| crate::secrets::said(detail));
        serde_json::to_string(&crate::contract::v1::Failure {
            operation: "run".into(),
            ok: false,
            errors: vec![error],
        })
        .unwrap()
    }

    #[test]
    fn a_full_check_that_fails_and_says_why_leaves_its_code_and_reason_beside_how_it_ended() {
        let dir = crate::common::Scratch::new("check-says-why");
        // An invented core: it prints its failure only when asked for the machine form.
        let core = dir.join("immunity");
        let script = "#!/bin/sh\ncase \" $* \" in *\" --json \"*) printf '%s\\n' \"$FAILURE\";; esac\nexit 1\n";
        std::fs::write(&core, script).unwrap();
        std::fs::set_permissions(&core, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        // The backslash is the check's own, kept once: the status writes it `\u{5c}` once.
        for (detail, why) in [
            (r"held at C:\store", r"run_failed: held at C:\store"),
            ("", "run_failed"),
        ] {
            let mut cmd = super::command(&core);
            cmd.env("FAILURE", failure_json(detail));
            let said = finished(&mut Checks::new(cmd), 10).unwrap_err();
            let (ending, reported) = said.split_once("): ").unwrap();
            assert!(ending.ends_with("exit status: 1"), "{said}");
            assert_eq!(reported, why);
        }
    }

    #[test]
    fn a_check_that_prints_past_the_cap_is_not_held_up_and_nothing_past_the_cap_is_kept() {
        let printing = |json: String| {
            let mut cmd = command("printf '%s\\n' \"$1\"; exit 1");
            cmd.arg("check").arg(json);
            Checks::new(cmd)
        };
        // A reason longer than status keeps is kept to `TEXT_CAP` characters.
        let long = "x".repeat(4 * crate::status::TEXT_CAP);
        let why = finished(&mut printing(failure_json(&long)), 10).unwrap_err();
        let (ending, detail) = why.split_once("): run_failed: ").unwrap();
        assert!(ending.ends_with("exit status: 1"), "{why}");
        assert_eq!(detail.chars().count(), crate::status::TEXT_CAP);
        assert!(long.starts_with(detail.strip_suffix('…').unwrap()));
        // More than a pipe holds and than the watcher reads, a failure after blanks: the check is
        // not held up, and what went past the cap is not kept.
        let past = " ".repeat(4 * SAID_CAP as usize) + &failure_json("held");
        let why = finished(&mut printing(past), 10).unwrap_err();
        let no_output = finished(&mut Checks::new(command("exit 1")), 10).unwrap_err();
        assert!(no_output.ends_with("exit status: 1"), "{no_output}");
        assert_eq!(why, no_output);
    }

    #[test]
    fn a_secret_the_cap_of_a_reason_would_end_inside_is_cut_whole_before_the_cap() {
        // A check's detail with a token across the cap, as no check of the core prints it.
        let token = ["gh", "p_", "Q7mZ2xK9pL4vR8nT3wY6bH1cJ5dF0gS2aE7u"].concat();
        let mut failure: serde_json::Value = serde_json::from_str(&failure_json("x")).unwrap();
        failure["errors"][0]["detail_text"] = format!("{} ?t={token}", "y".repeat(240)).into();
        let why = reason(failure.to_string().as_bytes()).unwrap().unwrap_err();
        assert_eq!(why, format!("run_failed: {} ?t=…", "y".repeat(240)));
    }

    #[test]
    fn a_failed_check_whose_tool_keeps_its_output_open_is_recorded_on_the_tick_it_ended() {
        let dir = crate::common::Scratch::new("check-output-held");
        let pid_file = dir.join("tool");
        // Job control puts the tool in a group of its own, which stopping the check's misses, so
        // the check's output stays open after it ends: here until the tool prints the check's
        // failure late, or without end.
        let late = "(/bin/sleep 0.5; printf '%s\\n' \"$2\")";
        let mut checks = [late, "/usr/bin/yes"].map(|tool| {
            let mut cmd = command(&format!("set -m; {tool} & echo $! > \"$1\"; exit 1"));
            cmd.arg("check").arg(&pid_file).arg(failure_json("held"));
            Checks::new(cmd)
        });
        let (said, why) = mpsc::channel();
        let turns = std::thread::spawn(move || {
            let ended = |checks: &mut Checks| {
                let start = Instant::now();
                checks.tick(10, start);
                while checks.running.is_some() {
                    if let Some(result) = checks.tick(10, Instant::now()) {
                        return (start, result);
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                panic!("the check ended on no tick")
            };
            let [late, endless] = &mut checks;
            let (_, result) = ended(late);
            let mut reason = None;
            while reason.is_none() {
                reason = late.late_reason(Some(Instant::now()));
                std::thread::sleep(Duration::from_millis(10));
            }
            let (_, endless_result) = ended(endless);
            let early = endless.late_reason(Some(Instant::now()));
            let given_up = endless.late_reason(Some(Instant::now() + crate::watcher::CHECK_LIMIT));
            let _ = said.send((
                result,
                reason,
                endless_result,
                early,
                given_up,
                endless.late,
            ));
        });
        // A turn that waits on the check's output fails here instead of hanging.
        let why = why.recv_timeout(crate::common::GIVE_UP);
        if let Some(tool) = std::fs::read_to_string(&pid_file)
            .ok()
            .and_then(|p| p.trim().parse().ok())
        {
            // SAFETY: the invented tool this test started.
            unsafe { libc::kill(tool, libc::SIGKILL) };
        }
        let (result, reason, endless_result, early, given_up, late) = match why {
            Ok(why) => why,
            Err(mpsc::RecvTimeoutError::Timeout) => panic!("a turn waited on the check's output"),
            Err(_) => std::panic::resume_unwind(turns.join().unwrap_err()),
        };
        let ended = Err("the full check ended with exit status: 1".to_string());
        assert_eq!(result, ended);
        let failed = "the full check failed (exit status: 1): run_failed: held";
        assert_eq!(reason, Some(Err(failed.to_string())));
        assert_eq!(endless_result, ended);
        assert_eq!((early, given_up, late), (None, Some(ended), None));
    }

    #[test]
    fn a_reason_still_expected_is_never_taken_from_the_next_check() {
        let dir = crate::common::Scratch::new("check-next-said");
        // The first check fails with its output held open; the next, started at once by a clock
        // moved back, prints a failure and succeeds.
        let script = "if [ -f \"$1\" ]; then printf '%s\\n' \"$2\"; exit 0; fi; : > \"$1\"; \
                      set -m; /bin/sleep 2 & exit 1";
        let mut cmd = command(script);
        cmd.arg("check")
            .arg(dir.join("ran"))
            .arg(failure_json("held"));
        let mut checks = Checks::new(cmd);
        let end = Instant::now() + crate::common::GIVE_UP;
        while checks.tick(10_000, Instant::now()).is_none() {
            assert!(Instant::now() < end, "the invented check did not finish");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(checks.late.is_some());
        let mut pending = None;
        assert!(checks.update(10, Instant::now(), &mut pending).is_some());
        assert!(pending.unwrap().is_err());
        assert_eq!(finished(&mut checks, 10), Ok(()));
    }

    #[test]
    fn a_full_check_that_fails_and_prints_nothing_readable_is_said_by_how_it_ended() {
        let no_output = finished(&mut Checks::new(command("exit 3")), 10).unwrap_err();
        assert!(no_output.ends_with("exit status: 3"), "{no_output}");
        for script in ["echo '{\"not\": \"a failure'; exit 3", "echo '{}'; exit 3"] {
            let why = finished(&mut Checks::new(command(script)), 10).unwrap_err();
            assert_eq!(why, no_output);
        }
    }

    #[test]
    fn a_full_check_that_could_not_get_the_store_is_no_failure_and_is_tried_again_within_minutes() {
        let reaped = |checks: &mut Checks, now: i64| {
            let end = Instant::now() + crate::common::GIVE_UP;
            while checks.running.is_some() {
                assert!(checks.tick(now, Instant::now()).is_none());
                assert!(Instant::now() < end, "the skipped check was not reaped");
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        let mut checks = Checks::new(command("exit 4"));
        checks.tick(10, Instant::now());
        reaped(&mut checks, 100);
        // Five minutes after the watcher saw it end, as the documents say, not after its start.
        assert!(checks.tick(399, Instant::now()).is_none());
        assert!(checks.running.is_none());
        assert!(checks.tick(400, Instant::now()).is_none());
        assert!(checks.running.is_some());
        reaped(&mut checks, 400);
        // A check already due sooner, here by a clock moved back, is not put off by the retry.
        let mut checks = Checks::new(command("exit 4"));
        checks.tick(10_000, Instant::now());
        reaped(&mut checks, 5_000);
        assert!(checks.tick(5_000, Instant::now()).is_none());
        assert!(checks.running.is_some());
        reaped(&mut checks, 5_000);
    }

    #[test]
    fn the_check_survives_while_it_advances_and_stops_when_it_stalls() {
        use std::os::unix::process::ExitStatusExt;
        const PARENT: &str = "IMMUNITY_TEST_SUPERVISOR";
        // Far longer than a slow Mac keeps the walks below apart.
        let limit = Duration::from_secs(5);
        if let Ok(parent) = std::env::var(PARENT) {
            supervise_for(&parent, limit).unwrap();
            let dir = std::env::current_dir().unwrap();
            let start = Instant::now();
            while start.elapsed() < limit * 3 / 2 {
                crate::checkouts::walk(&dir, &dir);
                std::thread::sleep(Duration::from_millis(20));
            }
            std::fs::write("advanced", []).unwrap();
            std::thread::sleep(limit * 10);
            return;
        }

        let dir = crate::common::Scratch::new("check-stall");
        std::fs::write(dir.join("entry"), []).unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("background::tests::the_check_survives_while_it_advances_and_stops_when_it_stalls")
            .env(PARENT, std::process::id().to_string())
            .current_dir(&*dir)
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        // wait() closes stdin unless it is taken, which would tell the check its parent died.
        let _lifetime = child.stdin.take().unwrap();
        let status = child.wait().unwrap();
        assert!(dir.join("advanced").exists(), "{status}");
        assert_eq!(status.signal(), Some(libc::SIGKILL));
    }

    #[test]
    fn a_check_still_making_progress_can_finish_after_thirty_minutes_awake() {
        use std::io::Write;
        let mut checks = Checks::new(command("read first && read second"));
        let start = Instant::now();
        checks.tick(10, start);
        let mut input = checks.running.as_mut().unwrap().child.stdin.take().unwrap();
        writeln!(input, "first").unwrap();
        assert!(
            checks
                .tick(1810, start + crate::watcher::CHECK_LIMIT)
                .is_none()
        );
        writeln!(input, "second").unwrap();
        finished(&mut checks, 1810).unwrap();
        assert!(checks.tick(3609, Instant::now()).is_none());
        assert!(checks.running.is_none());
        assert!(checks.tick(3610, Instant::now()).is_none());
        assert!(checks.running.is_some());
    }

    #[test]
    fn a_sleep_while_a_check_runs_does_not_stop_it_however_far_the_calendar_moved() {
        let mut checks = Checks::new(command("exec /bin/sleep 60"));
        let start = Instant::now();
        checks.tick(10, start);
        let pid = checks.running.as_ref().unwrap().child.id();
        let awake = start + Duration::from_secs(1799);
        assert!(checks.tick(10 + 86_400, awake).is_none());
        assert_eq!(checks.running.as_ref().unwrap().child.id(), pid);
    }

    #[test]
    fn stopping_the_background_core_stops_its_full_check_and_the_checks_tools() {
        check_tools_stop(false);
    }

    #[test]
    fn an_unexpected_check_exit_leaves_no_tools_running() {
        check_tools_stop(true);
    }

    fn check_tools_stop(kill_child: bool) {
        let dir = std::env::temp_dir().join(format!(
            "immunity-check-stop-{}-{kill_child}",
            std::process::id()
        ));
        let _removed = crate::common::Scratch::at(dir.clone());
        std::fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("child");
        let mut cmd = command("/bin/sleep 600 & echo $! > \"$1\"; wait");
        cmd.arg("check").arg(&pid_file);
        let mut checks = Checks::new(cmd);
        checks.tick(10, Instant::now());
        let pid = checks.running.as_ref().unwrap().child.id() as libc::pid_t;
        let end = Instant::now() + crate::common::GIVE_UP;
        let tool: libc::pid_t = loop {
            if let Ok(contents) = std::fs::read_to_string(&pid_file)
                && let Ok(pid) = contents.trim().parse()
            {
                break pid;
            }
            assert!(Instant::now() < end, "the invented tool did not start");
            std::thread::sleep(Duration::from_millis(10));
        };
        if kill_child {
            checks.running.as_mut().unwrap().child.kill().unwrap();
            assert!(finished(&mut checks, 10).is_err());
        } else {
            drop(checks);
        }
        // SAFETY: signal 0 only asks whether these invented processes still exist.
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        while unsafe { libc::kill(tool, 0) } == 0 {
            assert!(Instant::now() < end, "the check left its tool running");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn moving_the_clock_back_does_not_put_off_full_checks_until_the_old_time() {
        let mut checks = Checks::new(command("exit 0"));
        finished(&mut checks, 10000).unwrap();
        assert!(checks.tick(10, Instant::now()).is_none());
        assert!(checks.running.is_some());
        finished(&mut checks, 10).unwrap();
        assert!(checks.tick(11, Instant::now()).is_none());
        assert!(checks.running.is_none());
    }

    #[test]
    fn a_loss_brings_a_check_at_the_next_tick_however_lately_one_ran_and_the_hour_runs_from_it() {
        let mut checks = Checks::new(command("exit 0"));
        finished(&mut checks, 10_000).unwrap();
        // Two minutes after the check at the start, as when recording is paused and resumed.
        checks.soon(Some(true), 10_120, Instant::now());
        assert_eq!(checks.next, 10_120);
        assert!(checks.tick(10_120, Instant::now()).is_none());
        assert!(checks.running.is_some());
        finished(&mut checks, 10_120).unwrap();
        assert!(checks.tick(13_719, Instant::now()).is_none());
        assert!(checks.running.is_none());
        assert!(checks.tick(13_720, Instant::now()).is_none());
        assert!(checks.running.is_some());
        finished(&mut checks, 13_720).unwrap();
    }

    #[test]
    fn a_loss_a_check_did_not_clear_brings_no_second_check_and_waits_for_the_hourly_one() {
        let mut checks = Checks::new(command("exit 0"));
        let start = Instant::now();
        finished(&mut checks, 10_000).unwrap();
        checks.soon(Some(true), 10_120, start);
        finished(&mut checks, 10_120).unwrap();
        // The same loss still stands, long past the fifteen minutes.
        for (now, mins) in [(10_130, 0), (11_100, 16), (12_000, 31)] {
            // The level not running in between, as when the collector is stopped, resets nothing.
            checks.soon(None, now, start + Duration::from_secs(mins * 60));
            checks.soon(Some(true), now, start + Duration::from_secs(mins * 60));
            assert_eq!(checks.next, 13_720, "a check brought again at {now}");
        }
    }

    #[test]
    fn a_new_loss_after_the_level_was_whole_brings_a_check_again_once_fifteen_awake_minutes_passed()
    {
        let mut checks = Checks::new(command("exit 0"));
        let start = Instant::now();
        let awake = |mins: u64| start + Duration::from_secs(mins * 60);
        finished(&mut checks, 10_000).unwrap();
        checks.soon(Some(true), 10_120, start);
        finished(&mut checks, 10_120).unwrap();
        checks.soon(Some(false), 10_130, awake(0));
        // A collector that starts again at once: no check one after another, whatever the wall
        // clock says, which here is moved half an hour on.
        checks.soon(Some(true), 10_400, awake(5));
        checks.soon(Some(true), 12_000, awake(14));
        assert_eq!(checks.next, 13_720);
        // Fifteen minutes awake, with the wall clock moved back.
        checks.soon(Some(true), 11_020, awake(15));
        assert_eq!(checks.next, 11_020);
        assert!(checks.tick(11_020, awake(15)).is_none());
        assert!(checks.running.is_some());
        finished(&mut checks, 11_020).unwrap();
    }

    #[test]
    fn a_loss_seen_while_a_check_runs_brings_nothing_until_that_check_has_ended() {
        let dir = crate::common::Scratch::new("check-soon-running");
        let gate = dir.join("gate");
        let mut cmd = command("while [ ! -f \"$1\" ]; do /bin/sleep 0.01; done; exit 0");
        cmd.arg("check").arg(&gate);
        let mut checks = Checks::new(cmd);
        assert!(checks.tick(10_000, Instant::now()).is_none());
        assert!(checks.running.is_some());
        checks.soon(Some(true), 10_100, Instant::now());
        assert_eq!(checks.next, 13_600);
        std::fs::write(&gate, "").unwrap();
        finished(&mut checks, 10_200).unwrap();
        // That check began before the loss and left it standing: asked again, the next comes.
        checks.soon(Some(true), 10_210, Instant::now());
        assert_eq!(checks.next, 10_210);
    }

    #[test]
    fn a_check_a_loss_brought_that_could_not_get_the_store_is_tried_again_within_minutes() {
        let reaped = |checks: &mut Checks, now: i64| {
            let end = Instant::now() + crate::common::GIVE_UP;
            while checks.running.is_some() {
                assert!(checks.tick(now, Instant::now()).is_none());
                assert!(Instant::now() < end, "the skipped check was not reaped");
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        let mut checks = Checks::new(command("exit 4"));
        checks.tick(10_000, Instant::now());
        reaped(&mut checks, 10_000);
        assert!(checks.tick(10_300, Instant::now()).is_none());
        reaped(&mut checks, 10_300);
        assert_eq!(checks.next, 10_600);
        checks.soon(Some(true), 10_310, Instant::now());
        assert_eq!(checks.next, 10_310);
        assert!(checks.tick(10_310, Instant::now()).is_none());
        reaped(&mut checks, 10_310);
        assert_eq!(checks.next, 10_610);
    }
}
