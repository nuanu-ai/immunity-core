//! `immunity on` and `immunity off`: the core as a login job of this user.
//!
//! `on` registers the core with launchd as the job `ai.nuanu.immunity.core.watch`, which runs
//! `watch --background`. Which file the job runs depends on who can replace the core `on` was
//! run from (`root_only`):
//! - only root, as for a core a signed package put in a folder owned by root: the job runs it
//!   where it is and nothing is copied. A copy in the home folder would undo that protection, since
//!   any program of the account could replace it, and an update of the package would never reach
//!   the job. A copy an earlier `on` left is removed once the old job is stopped;
//! - anyone else as well, as for a build in a checkout: `on` copies the core to `bin/immunity` in
//!   the store's folder and the job runs the copy, so a rebuild, another branch or a removed
//!   checkout does not touch the running core, and no other account chooses what the job runs.
//!
//! The watcher the job runs leaves by itself when the file it was started from is replaced, and
//! launchd starts it again from the new one (`watch.rs`). `off` stops the job, removes its
//! property list and the copy, never a core run where it is, asks the event collector's recording
//! switch to stop recording without a password, and keeps the store and the event log. It takes no
//! path from the property list, which any program of the account can write, and tells nobody to
//! remove a file. Before it loads the job, `on` asks the recording switch to resume recording (if
//! `off` stopped it, leaving a person's pause untouched), so the watcher's first reading finds the
//! collector's launch daemons back in their folder and never takes them for removed. It then waits a few seconds for a watcher to
//! watch the store live, and says whether one did.
//!
//! The home folder is the account's own, from the user database, and never `$HOME`: the job
//! belongs to `gui/<uid>`, and launchd loads that user's `LaunchAgents` at login, so files found
//! through another home would not be the job's.
//!
//! The journal of the job's store says when Immunity Core was turned on and off, with the time alone.
//! `turned_on` is written by the job's own watcher, which is what knows Immunity Core is on (`note_on`,
//! from `watch.rs`): `on` writes nothing, so a first run with no store, an `on` killed during its
//! wait and a load that failed leave the words true. `off` writes `turned_off` once the job is
//! stopped and its property list gone, only into a store of this build's format that is there,
//! under the run lock, and never fails for it: the answer says why it was not recorded
//! (`not_recorded`). What turned Immunity Core off otherwise, a program of the account that ran
//! `launchctl` or removed the property list, leaves no entry, and `immunity status` says so.
//!
//! These commands act, so their order is the point. `on`:
//! - every refusal comes first, with nothing changed; one of the two commands runs at a time;
//! - then the property list and the copy are staged under temporary names: the copy beside its
//!   place in `bin`, the property list in the store's folder, so that nothing is ever staged in
//!   `LaunchAgents`, which the watcher reads for startup items. Both are under the home folder, so
//!   the rename into `LaunchAgents` is one step; a rename that fails, across volumes or
//!   otherwise, fails the command with the error;
//! - then the copy and then the property list are renamed into place, under the running job: the
//!   process keeps the old binary's inode and launchd the configuration it loaded, so the job is
//!   not stopped, and a file that cannot be replaced fails the command before anything is. The
//!   full checks the watcher starts, and a restart of the job, run the new copy from then on.
//!   The copy goes first, so a property list never names a core that is not there;
//! - then a loaded job is stopped and waited for until launchd no longer has it;
//! - then the job is registered again and confirmed.
//!
//! The installed file is never written in place, since a running job has it open: a new copy
//! replaces it by rename. What was staged under a temporary name is removed on every way out
//! but a kill, which leaves it.
//! A failure says what the command did and did not touch and what launchd answered, never what
//! the job does next: the command does not know what launchd will do. The answer says the job
//! is loaded only when `launchctl print` said so after it was registered.
//!
//! The property list is written by the system's `plutil`, never by hand, since a path can hold
//! `&` or `<`. `launchctl` and `plutil` are run by absolute path. For tests, `--launchctl` gives
//! a stand-in and `--home` another home folder; they go only together, so that a test that forgets
//! one of the two is refused before anything runs. No switch changes whether the core is run where
//! it is: the unit tests give `on` and `off` that judgement directly.

use crate::answer::{self, Form, Options};
use crate::command_output;
use crate::contract::v1;
use crate::escaped::whole;
use crate::status::{JOURNAL_RUN, LABEL};
use crate::tools::{Answered, Failed as ToolFailed, Run};
use std::ffi::OsStr;
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// launchd's tool, where every Mac has it.
const LAUNCHCTL: &str = "/bin/launchctl";
/// The system's own tool for property lists, which writes the job's.
const PLUTIL: &str = "/usr/bin/plutil";
/// The folder of the installed core inside the store's folder.
const BIN: &str = "bin";
/// The installed core's name in `BIN`.
const PROGRAM: &str = "immunity";
/// Every failure of these commands exits with this code; the failure's `code` says which.
const EXIT_FAILED: u8 = 1;
/// What a failure after the stop adds, so a person and an agent know how to recover.
const RECOVER: &str = "; the core job may be stopped. The store was kept. The core and its property list are in place. Recording was not changed. Run immunity on again to recover";
/// At most this many characters of another job's label are quoted in a failure.
const LABEL_QUOTED: usize = 200;
/// The core's identifier for `AssociatedBundleIdentifiers` when the executable is standalone
/// or its enclosing app supplies no usable bundle identifier.
const FALLBACK_BUNDLE_ID: &str = "ai.nuanu.immunity.core";
/// How long install waits after launchd loaded the job for a watcher to watch the store live, and
/// how often it looks meanwhile. launchd starts a loaded job at once, and a watcher's first reading
/// of the watched places takes a second or two on a Mac of ordinary size; past that the answer
/// says what the status says of the watcher, rather than keep the person waiting.
const WATCHER_WITHIN: Duration = Duration::from_secs(5);
const WATCHER_ASKED_EVERY: Duration = Duration::from_millis(200);

/// Our bound for a stopping job to exit, since `write_plist` sets no `ExitTimeOut`, whose
/// default launchd.plist(5) calls system-defined: 20 seconds after SIGTERM, then a margin
/// (`BOOTOUT_MARGIN_SECS`) for a slow Mac and launchctl's own teardown.
const EXIT_TIMEOUT_SECS: u64 = 20;
const BOOTOUT_MARGIN_SECS: u64 = 10;
/// Time limit for `launchctl bootout`, and for a job to leave launchd: our bound of 30 s.
const BOOTOUT_LIMIT: Duration = Duration::from_secs(EXIT_TIMEOUT_SECS + BOOTOUT_MARGIN_SECS);
/// Time limit for short `launchctl` IPC calls (`print`, `enable`, `bootstrap`).
const LAUNCHCTL_LIMIT: Duration = Duration::from_secs(15);

/// How long a request to the recording switch may take, from before the connection until its
/// reply, from the numbers the switch's scripts hold: the switch waits up to `LOCK_WAIT` for the
/// shared lock (`switch.zsh`), and then holds it at most `HOLDS_WITHIN` (`recording.sh`): our
/// bound of `STOP_WITHIN` for each of the two recording jobs to leave launchd and `STEPS_WITHIN`
/// for the rest. A margin covers starting the handler and writing the reply.
const SWITCH_LOCK_WAIT_SECS: u64 = 10;
const SWITCH_STOP_WITHIN_SECS: u64 = 30;
const SWITCH_STEPS_WITHIN_SECS: u64 = 5;
const SWITCH_MARGIN_SECS: u64 = 5;
const SWITCH_TIMEOUT: Duration = Duration::from_secs(
    SWITCH_LOCK_WAIT_SECS
        + 2 * SWITCH_STOP_WITHIN_SECS
        + SWITCH_STEPS_WITHIN_SECS
        + SWITCH_MARGIN_SECS,
);
/// The one-byte requests `switch.zsh` accepts: `0` stops recording, `1` starts it.
const REQUEST_OFF: u8 = b'0';
const REQUEST_ON: u8 = b'1';
/// The most bytes read from the switch's short reply.
const REPLY_CAP: usize = 64;

/// How long a job that was told to stop is given to leave launchd (our bound, `BOOTOUT_LIMIT`),
/// and how long one whose stop launchd refused; how often launchd is asked meanwhile.
const LEAVES_WITHIN: Duration = BOOTOUT_LIMIT;
const REFUSED_LEAVES_WITHIN: Duration = Duration::from_secs(2);
const ASKED_EVERY: Duration = Duration::from_millis(100);

/// Which of the two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verb {
    On,
    Off,
}

impl Verb {
    fn op(self) -> &'static str {
        match self {
            Verb::On => "on",
            Verb::Off => "off",
        }
    }
}

/// `immunity on` or `immunity off`.
pub struct ServiceArgs {
    pub verb: Verb,
    /// The launchctl to run instead of the system's.
    pub launchctl: PathBuf,
    /// The home folder to act in instead of the account's; only with a stand-in launchctl.
    pub home: Option<PathBuf>,
    pub form: Form,
}

pub fn parse(
    verb: Verb,
    it: impl Iterator<Item = String>,
    options: &mut Options,
) -> Result<ServiceArgs, String> {
    let (mut launchctl, mut home) = (None, None);
    options.read(it, |arg, it| {
        match arg.as_str() {
            "--launchctl" => launchctl = Some(PathBuf::from(answer::value(it, &arg)?)),
            "--home" => home = Some(PathBuf::from(answer::value(it, &arg)?)),
            _ => return Err(format!("unexpected argument: {arg}")),
        }
        Ok(())
    })?;
    if options.store_named() {
        return Err(format!(
            "immunity {} takes no --store: the job runs with the store in its usual place",
            verb.op()
        ));
    }
    // A home of one's choosing with the real launchd, or a stand-in with the real home, would act
    // on the real Mac: the two are for tests and go only together.
    let launchctl = match (launchctl, &home) {
        (None, None) => PathBuf::from(LAUNCHCTL),
        (Some(launchctl), Some(_)) => launchctl,
        _ => return Err("--home and --launchctl are for tests and go only together".to_string()),
    };
    Ok(ServiceArgs {
        verb,
        launchctl,
        home,
        form: options.form(),
    })
}

/// Why a command stopped: the contract's `Error` parts.
struct Failed {
    code: &'static str,
    message: String,
    detail: String,
}

fn failed(code: &'static str, message: impl Into<String>, detail: impl Into<String>) -> Failed {
    Failed {
        code,
        message: message.into(),
        detail: detail.into(),
    }
}

/// The places these commands act on, for one home folder and one user.
struct Places {
    /// The lock on the home folder that lets one of the two commands run at a time, held while
    /// this lives.
    _lock: File,
    /// `gui/<uid>`, and the job in it.
    domain: String,
    job: String,
    home: PathBuf,
    agents: PathBuf,
    plist: PathBuf,
    /// The store's folder, where the property list is staged.
    folder: PathBuf,
    bin: PathBuf,
    program: PathBuf,
    /// The store the job's watcher keeps, the default one under `home`.
    store: PathBuf,
}

/// Answers `immunity on` or `immunity off` with `Service`, or fails with `Failure`.
pub fn service_cmd(args: &ServiceArgs) -> ExitCode {
    let op = args.verb.op();
    let home = args.home.as_deref();
    let done = match args.verb {
        Verb::On => on(&args.launchctl, home, root_only),
        Verb::Off => off(&args.launchctl, home, root_only),
    };
    match done {
        Ok(m) => command_output::print(op, args.form, &m, |m| {
            crate::after_run::service(m, &crate::screen::Screen::of_stdout())
        }),
        Err(f) => {
            let example = format!("immunity {op} --json");
            command_output::fail(
                op,
                args.form,
                crate::outcome::error(f.code, &f.message, &example, &f.detail),
                EXIT_FAILED,
            )
        }
    }
}

/// The home folder of the account `uid` from the user database, `pw_dir` of getpwuid_r(3). The
/// job belongs to `gui/<uid>` and launchd loads the `LaunchAgents` of that account's home at
/// login, so `$HOME`, which any caller sets, is not where its files are. None when the account
/// has no entry or no home.
fn account_home(uid: libc::uid_t) -> Option<PathBuf> {
    let dir = crate::account::user_database(uid, |e| e.pw_dir)?;
    Some(PathBuf::from(OsStr::from_bytes(&dir)))
}

/// The refusals both commands share, in order, before anything is changed: root, the home
/// folder, another of the two commands running, the login session, and what stands at the
/// property list's place and at `bin` and `bin/immunity`. Returns the places, with the lock that
/// lets one command run at a time, and whether the property list is there.
fn refusals(launchctl: Launchctl<'_>, home: Option<&Path>) -> Result<(Places, bool), Failed> {
    // SAFETY: geteuid has no preconditions and cannot fail.
    let uid = unsafe { libc::geteuid() };
    if uid == 0 {
        return Err(failed(
            "run_as_root",
            "run this as the user being watched, without sudo; nothing was changed",
            "",
        ));
    }
    let home = home.map(Path::to_path_buf).or_else(|| account_home(uid));
    let Some(home) = home.filter(|h| h.is_absolute()) else {
        return Err(failed(
            "home_not_absolute",
            "this account has no home folder with an absolute path; nothing was changed",
            "",
        ));
    };
    // One of the two at a time: flock(2) on the home folder, which needs no file of its own and
    // goes when the process ends, however it ends.
    let lock = File::open(&home).map_err(|e| unreadable(&home, &e.to_string()))?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            return Err(failed(
                "busy",
                "another immunity on or off is running; nothing was changed",
                "",
            ));
        }
        Err(TryLockError::Error(e)) => return Err(unreadable(&home, &e.to_string())),
    }
    let domain = format!("gui/{uid}");
    let store_folder = home.join(crate::store::STORE_FOLDER);
    let places = Places {
        _lock: lock,
        job: format!("{domain}/{LABEL}"),
        domain,
        agents: home.join("Library/LaunchAgents"),
        plist: home
            .join("Library/LaunchAgents")
            .join(format!("{LABEL}.plist")),
        bin: store_folder.join(BIN),
        program: store_folder.join(BIN).join(PROGRAM),
        store: store_folder.join(crate::store::STORE_FILE),
        folder: store_folder,
        home,
    };
    match launchctl.call(&["print", &places.domain]) {
        LaunchctlOutcome::Succeeded => {}
        LaunchctlOutcome::Refused(said) => {
            return Err(failed(
                "no_login_session",
                "this user's login session is not available to launchd; nothing was changed",
                said,
            ));
        }
        LaunchctlOutcome::NoAnswer(said) => {
            return Err(failed(
                "launchd_no_answer",
                "launchd did not answer; nothing was changed",
                said,
            ));
        }
    }
    let plist_there = match fs::symlink_metadata(&places.plist) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(unreadable(&places.plist, &e.to_string())),
        Ok(m) if m.file_type().is_symlink() => return Err(link(&places.plist)),
        Ok(m) if !m.is_file() => return Err(not_a_file(&places.plist)),
        Ok(_) => {
            let label = plist_string(&places.plist, "Label")?;
            if label != LABEL {
                // The label is another program's text: it goes in the detail, never in the
                // core's words.
                let quoted: String = label.chars().take(LABEL_QUOTED).collect();
                return Err(failed(
                    "another_job",
                    "another job's property list stands where the core job's goes; nothing was changed",
                    format!("{}: Label {quoted}", places.plist.display()),
                ));
            }
            true
        }
    };
    match fs::symlink_metadata(&places.bin) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(unreadable(&places.bin, &e.to_string())),
        Ok(m) if m.file_type().is_symlink() => return Err(link(&places.bin)),
        Ok(m) if !m.is_dir() => {
            return Err(failed(
                "not_a_folder",
                "something other than a folder stands where the installed core's folder goes; nothing was changed",
                places.bin.display().to_string(),
            ));
        }
        Ok(_) => match fs::symlink_metadata(&places.program) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(unreadable(&places.program, &e.to_string())),
            Ok(m) if m.file_type().is_symlink() => return Err(link(&places.program)),
            Ok(m) if !m.is_file() => return Err(not_a_file(&places.program)),
            Ok(_) => {}
        },
    }
    Ok((places, plist_there))
}

fn link(path: &Path) -> Failed {
    failed(
        "symbolic_link",
        "refusing a symbolic link where the core job's files go; nothing was changed",
        path.display().to_string(),
    )
}

fn not_a_file(path: &Path) -> Failed {
    failed(
        "not_a_file",
        "something other than a file stands where the core job's files go; nothing was changed",
        path.display().to_string(),
    )
}

fn unreadable(path: &Path, said: &str) -> Failed {
    failed(
        "unreadable",
        "a place the core job's files go cannot be read; nothing was changed",
        format!("{}: {said}", path.display()),
    )
}

/// The string at the top-level `key` of the property list at `path`, read as `plist::texts_at`
/// reads a file. Nothing there, no value, or a value that is not a string is unreadable.
fn plist_string(path: &Path, key: &str) -> Result<String, Failed> {
    let texts = match crate::plist::texts_at(path, &[key]) {
        Ok(Some(texts)) => texts,
        Ok(None) => return Err(unreadable(path, "nothing is there")),
        Err(why) => return Err(unreadable(path, &why.to_string())),
    };
    match texts.into_iter().next() {
        Some((_, crate::plist::Text::One(s))) => Ok(s),
        Some(_) => Err(unreadable(path, &format!("its {key} is not a string"))),
        None => Err(unreadable(path, &format!("it holds no {key}"))),
    }
}

/// What a tool said when it failed, stderr first.
fn said(out: &Answered) -> String {
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if !err.is_empty() {
        return err;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if text.is_empty() {
        format!("exited with {}", out.status)
    } else {
        text
    }
}

/// What one invocation of `launchctl` produced.
enum LaunchctlOutcome {
    /// launchctl exited 0.
    Succeeded,
    /// launchctl answered with a non-zero exit status and this diagnostic.
    Refused(String),
    /// launchctl did not answer (could not start, timed out, passed a cap, signaled, or I/O error).
    NoAnswer(String),
}

/// What asking launchd whether it has the job answered.
#[derive(Debug, PartialEq, Eq)]
enum JobState {
    /// launchd has the job (`print` exited 0).
    Loaded,
    /// launchd answered that it has no such job: `print` exited with its own status for a
    /// service it could not find, `NO_SUCH_SERVICE`.
    NotLoaded(String),
    /// launchd did not say: `print` failed otherwise, did not answer within bounds, or could not
    /// be run.
    Unknown(String),
}

/// The exit status of `launchctl print` for a service it could not find.
const NO_SUCH_SERVICE: i32 = 113;

/// How `service.rs` runs `launchctl` and waits for a stopping job. Production uses the module's
/// fixed limits (`Launchctl::new`); tests may use shorter limits to exercise timeouts quickly.
#[derive(Clone, Copy)]
struct Launchctl<'a> {
    path: &'a Path,
    call_limit: Duration,
    bootout_limit: Duration,
    leaves_within: Duration,
    refused_leaves_within: Duration,
}

/// Output caps for `launchctl` and `plutil`: `launchctl print gui/<uid>` dumps the whole GUI
/// domain (typically 100-500 KiB), so 8 MiB gives wide headroom; diagnostics on stderr (and
/// `plutil` streams) use 64 KiB.
const LAUNCHCTL_STDOUT_CAP: u64 = 8 * 1024 * 1024;
const LAUNCHCTL_STDERR_CAP: u64 = 64 * 1024;
const PLUTIL_CAP: u64 = 64 * 1024;

impl<'a> Launchctl<'a> {
    fn new(path: &'a Path) -> Self {
        Self {
            path,
            call_limit: LAUNCHCTL_LIMIT,
            bootout_limit: BOOTOUT_LIMIT,
            leaves_within: LEAVES_WITHIN,
            refused_leaves_within: REFUSED_LEAVES_WITHIN,
        }
    }

    /// Runs launchctl with `args` under `limit`, keeping "launchd refused" apart from "launchctl
    /// did not answer".
    fn run(&self, args: &[&str], limit: Duration) -> LaunchctlOutcome {
        match self.exited(args, limit) {
            Ok((None, _)) => LaunchctlOutcome::Succeeded,
            Ok((Some(_), said)) => LaunchctlOutcome::Refused(said),
            Err(said) => LaunchctlOutcome::NoAnswer(said),
        }
    }

    /// Runs launchctl with `args` under `limit`: `Ok` with `None` when it exited 0, its exit status
    /// (`-1` for none) and what it said when it failed; `Err` with why when it did not answer.
    fn exited(&self, args: &[&str], limit: Duration) -> Result<(Option<i32>, String), String> {
        let out = Run::new(self.path, limit)
            .args(args)
            .stdout(LAUNCHCTL_STDOUT_CAP)
            .stderr(LAUNCHCTL_STDERR_CAP)
            .output()
            .map_err(|e| match e {
                ToolFailed::Start(err) => format!("{}: {err}", self.path.display()),
                other => format!("{}: {other}", self.path.display()),
            })?;
        Ok(match out.status.success() {
            true => (None, String::new()),
            false => (Some(out.status.code().unwrap_or(-1)), said(&out)),
        })
    }

    fn call(&self, args: &[&str]) -> LaunchctlOutcome {
        self.run(args, self.call_limit)
    }

    fn bootout(&self, job: &str) -> LaunchctlOutcome {
        self.run(&["bootout", job], self.bootout_limit)
    }

    fn job_state(&self, job: &str) -> JobState {
        match self.exited(&["print", job], self.call_limit) {
            Ok((None, _)) => JobState::Loaded,
            Ok((Some(NO_SUCH_SERVICE), said)) => JobState::NotLoaded(said),
            Ok((Some(code), said)) => {
                JobState::Unknown(format!("launchctl print exited with {code}: {said}"))
            }
            Err(said) => JobState::Unknown(said),
        }
    }
}

/// Why stopping a loaded job did not confirm it gone.
enum StopFailed {
    /// launchd answered `bootout` (accepted or refused), and `print` confirmed the job stayed.
    StillLoaded(String),
    /// `bootout` did not answer; a single follow-up `print` either found the job still loaded
    /// (`print_no_answer: None`) or also did not answer (`Some`).
    BootoutNoAnswer {
        bootout: String,
        print_no_answer: Option<String>,
    },
    /// `bootout` answered, then `print` did not answer while checking whether the job left.
    PrintNoAnswer(String),
}

/// Stops the loaded job and waits until launchd no longer has it.
///
/// launchd can answer a stop before the job is gone, and can refuse a stop that is already under
/// way; a job registered while the old one is still there is refused. So a stop is judged by
/// whether the job left and not by what `bootout` returned. A `bootout` that did not answer has
/// an unknown outcome: `print` is asked once; if the job is not loaded, the job is gone and the
/// stop succeeds, otherwise what was seen is reported. A `print` that did not answer is never
/// treated as "the job is gone".
fn stop(launchctl: Launchctl<'_>, job: &str) -> Result<(), StopFailed> {
    let (within, refused) = match launchctl.bootout(job) {
        LaunchctlOutcome::Succeeded => (launchctl.leaves_within, None),
        LaunchctlOutcome::Refused(said) => (launchctl.refused_leaves_within, Some(said)),
        LaunchctlOutcome::NoAnswer(bootout) => {
            return match launchctl.job_state(job) {
                JobState::NotLoaded(_) => Ok(()),
                JobState::Loaded => Err(StopFailed::BootoutNoAnswer {
                    bootout,
                    print_no_answer: None,
                }),
                JobState::Unknown(print_said) => Err(StopFailed::BootoutNoAnswer {
                    bootout,
                    print_no_answer: Some(print_said),
                }),
            };
        }
    };
    let until = Instant::now() + within;
    loop {
        match launchctl.job_state(job) {
            JobState::NotLoaded(_) => return Ok(()),
            JobState::Unknown(said) => return Err(StopFailed::PrintNoAnswer(said)),
            JobState::Loaded => {}
        }
        if Instant::now() >= until {
            return Err(StopFailed::StillLoaded(refused.unwrap_or_else(|| {
                format!(
                    "launchd still had the job {} seconds after it took the stop; it may leave later",
                    within.as_secs()
                )
            })));
        }
        std::thread::sleep(ASKED_EVERY);
    }
}

/// Runs the system's plutil with `args` and then `path`.
fn plutil(args: &[&str], path: &Path) -> Result<(), String> {
    // Editing or linting a < 2 KiB login-job property list takes milliseconds; 10 s bounds a
    // wedged tool. Never run by the watcher.
    const LIMIT: Duration = Duration::from_secs(10);
    let out = Run::new(PLUTIL, LIMIT)
        .args(args)
        .arg(path)
        .stdout(PLUTIL_CAP)
        .stderr(PLUTIL_CAP)
        .output()
        .map_err(|e| match e {
            ToolFailed::Start(err) => err.to_string(),
            other => other.to_string(),
        })?;
    if out.status.success() {
        Ok(())
    } else {
        Err(said(&out))
    }
}

/// What is staged under temporary names, removed when it goes out of scope unless it was moved
/// into place.
#[derive(Default)]
struct Staged {
    /// A folder inside the store's folder that holds the new property list.
    folder: Option<PathBuf>,
    /// A new copy of the core inside `bin`.
    copy: Option<PathBuf>,
}

impl Drop for Staged {
    fn drop(&mut self) {
        if let Some(copy) = self.copy.take() {
            let _ = fs::remove_file(copy);
        }
        if let Some(folder) = self.folder.take() {
            let _ = fs::remove_dir_all(folder);
        }
    }
}

/// A name in `dir` that no file has, made from `stem`, this process and the time: the caller
/// creates it exclusively and tries again if another took it meanwhile.
fn temporary(dir: &Path, stem: &str, attempt: u32) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    dir.join(format!(".{stem}.{}.{nanos}.{attempt}", std::process::id()))
}

/// Makes a new folder of mode 0700 under a temporary name in `dir`.
fn stage_folder(dir: &Path) -> io::Result<PathBuf> {
    let mut attempt = 0;
    loop {
        let path = temporary(dir, LABEL, attempt);
        match DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempt < 16 => attempt += 1,
            Err(e) => return Err(e),
        }
    }
}

/// Reads the `CFBundleIdentifier` of the outermost app whose `Contents` encloses `exe`.
/// An identifier can contain 1 to 155 bytes of ASCII letters, digits, `.` and `-`.
/// It reaches plutil as one argument after `-string`. A missing or invalid identifier uses
/// `FALLBACK_BUNDLE_ID`.
fn app_bundle_id(exe: &Path) -> String {
    let app = exe
        .ancestors()
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.len() > 4 && n.as_bytes().ends_with(b".app"))
                && exe
                    .strip_prefix(p)
                    .is_ok_and(|rest| rest.starts_with("Contents"))
        })
        .last();
    app.and_then(|app| plist_string(&app.join("Contents/Info.plist"), "CFBundleIdentifier").ok())
        .filter(|id| {
            (1..=155).contains(&id.len())
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        })
        .unwrap_or_else(|| FALLBACK_BUNDLE_ID.to_string())
}

/// Writes the job's property list at `path` with plutil, key by key, and lints it. `app` is the
/// bundle identifier Login Items shows the job under (`app_bundle_id`).
fn write_plist(path: &Path, program: &Path, home: &Path, app: &str) -> Result<(), String> {
    let text = |p: &Path| {
        p.to_str()
            .map(str::to_string)
            .ok_or_else(|| format!("{} is not UTF-8", p.display()))
    };
    let (program, home) = (text(program)?, text(home)?);
    let steps: [&[&str]; 15] = [
        &["-create", "xml1"],
        &["-insert", "Label", "-string", LABEL],
        &["-insert", "ProgramArguments", "-array"],
        &["-insert", "ProgramArguments.0", "-string", &program],
        &["-insert", "ProgramArguments.1", "-string", "watch"],
        &["-insert", "ProgramArguments.2", "-string", "--background"],
        &["-insert", "EnvironmentVariables", "-dictionary"],
        &["-insert", "EnvironmentVariables.HOME", "-string", &home],
        &["-insert", "StandardOutPath", "-string", "/dev/null"],
        &["-insert", "StandardErrorPath", "-string", "/dev/null"],
        &["-insert", "KeepAlive", "-bool", "YES"],
        &["-insert", "ThrottleInterval", "-integer", "30"],
        &["-insert", "AssociatedBundleIdentifiers", "-array"],
        &["-insert", "AssociatedBundleIdentifiers.0", "-string", app],
        &["-lint", "-s"],
    ];
    for step in steps {
        plutil(step, path)?;
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())
}

/// Copies `source` to a new file of mode 0755 under a temporary name in `dir`, created
/// exclusively and synced.
fn stage_copy(source: &Path, dir: &Path) -> io::Result<PathBuf> {
    let mut from = File::open(source)?;
    let mut attempt = 0;
    let (path, mut to) = loop {
        let path = temporary(dir, PROGRAM, attempt);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&path)
        {
            Ok(f) => break (path, f),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempt < 16 => attempt += 1,
            Err(e) => return Err(e),
        }
    };
    let written = io::copy(&mut from, &mut to)
        .and_then(|_| to.set_permissions(fs::Permissions::from_mode(0o755)))
        .and_then(|()| to.sync_all());
    match written {
        Ok(()) => Ok(path),
        Err(e) => {
            let _ = fs::remove_file(&path);
            Err(e)
        }
    }
}

/// The device and inode of a file, to tell whether two paths are one file.
fn identity(m: &fs::Metadata) -> (u64, u64) {
    (m.dev(), m.ino())
}

/// The running executable, which must be a regular file, and whether it is the installed copy
/// itself.
fn source(program: &Path) -> Result<(PathBuf, bool), Failed> {
    let not_file = |detail: String| {
        failed(
            "source_not_a_file",
            "the binary install was run from is not a regular file; nothing was changed",
            detail,
        )
    };
    let exe = std::env::current_exe().map_err(|e| not_file(e.to_string()))?;
    let exe = fs::canonicalize(&exe).map_err(|e| not_file(format!("{}: {e}", exe.display())))?;
    let m = fs::metadata(&exe).map_err(|e| not_file(format!("{}: {e}", exe.display())))?;
    if !m.is_file() {
        return Err(not_file(exe.display().to_string()));
    }
    // `refusals` has made sure that `bin/immunity`, when it is there, is a regular file and no link.
    let same = fs::symlink_metadata(program).is_ok_and(|p| identity(&p) == identity(&m));
    Ok((exe, same))
}

/// What `lstat` gave of one part of a path: its owner and its mode, with the bits of its kind.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Part {
    uid: u32,
    mode: u32,
}

/// Whether only root can replace the file whose path's parts, from `/` to the file itself, are
/// `parts`, as `lstat` gave them for a path whose links were resolved: every part is owned by root
/// and writable by neither its group nor anyone else. A sticky folder anyone may write is passed,
/// since in it only root can replace a part root owns, which the part directly inside it must be
/// like every part. Which account runs the command plays no part: a core another account or a
/// group could replace would let them choose what the job runs as this user. A part that is a
/// symbolic link means the path was not resolved. With no parts there is nothing to judge, and
/// the core is copied, as it always was.
fn root_only_parts(parts: &[Part]) -> bool {
    let last = parts.len().saturating_sub(1);
    !parts.is_empty()
        && parts.iter().enumerate().all(|(i, part)| {
            let kind = part.mode & libc::S_IFMT as u32;
            let sticky = part.mode & libc::S_ISVTX as u32 != 0;
            part.uid == 0
                && kind != libc::S_IFLNK as u32
                && (part.mode & 0o022 == 0 || (sticky && i < last))
        })
}

/// Whether the core at `path` is one only root can replace (`root_only_parts`). `path` is resolved
/// first, so a link anywhere on the way is followed and each part it leads through is judged. A
/// path whose parts cannot all be looked at is not.
fn root_only(path: &Path) -> bool {
    let Ok(resolved) = fs::canonicalize(path) else {
        return false;
    };
    let mut parts = Vec::new();
    for part in resolved.ancestors() {
        let Ok(m) = fs::symlink_metadata(part) else {
            return false;
        };
        parts.push(Part {
            uid: m.uid(),
            mode: m.mode(),
        });
    }
    parts.reverse();
    root_only_parts(&parts)
}

fn answered_at() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// The job's watcher's word that Immunity Core is on, in the transaction of its reading: `turned_on`,
/// unless it is already the latest of the two in the journal's order. So it is written once for
/// each turning on, whatever reading or restart of the watcher comes first.
pub fn note_on(tx: &rusqlite::Transaction, at: i64) -> rusqlite::Result<usize> {
    tx.execute(
        "INSERT INTO journal (at, run_id, entry, text) SELECT ?1, ?2, 'turned_on', ''
         WHERE (SELECT entry FROM journal WHERE run_id = ?2
                AND entry IN ('turned_on', 'turned_off') ORDER BY seq DESC LIMIT 1)
               IS NOT 'turned_on'",
        rusqlite::params![at, JOURNAL_RUN],
    )
}

/// Writes `turned_off` with the time alone into the job's store, a short write as every command
/// that writes a little writes (`store::write`). A store that is not there, or is not one of this
/// build's format, is left as it is. Why it was not written, by the one mapping of outcomes
/// (`outcome::of`): a skip is `busy`, and any other failure `store_refused`; `None` when it was
/// written.
fn record_off(places: &Places) -> Option<v1::NotRecorded> {
    use crate::outcome::{Kind, Outcome};
    use crate::store;
    match store::exists(&places.store) {
        Ok(false) => return Some(v1::NotRecorded::NoStore),
        Ok(true) => {}
        Err(_) => return Some(v1::NotRecorded::StoreRefused),
    }
    let written = store::write(&places.store, store::LOCK_WAIT, store::open, |tx| {
        store::journal_note(tx, answered_at(), JOURNAL_RUN, "turned_off", "").map_err(Outcome::from)
    });
    written.err().map(|o| match o.kind {
        Kind::Skip => v1::NotRecorded::Busy,
        _ => v1::NotRecorded::StoreRefused,
    })
}

/// Where the event collector's recording switch sits and how long to wait for its answer.
/// Production uses `/` and `event_log::files::SWITCH_SOCKET`; when tests pass `--launchctl`
/// and `--home`, the real `/` and real socket are never touched.
#[derive(Clone, Debug)]
struct Switch {
    root: PathBuf,
    socket: PathBuf,
    timeout: Duration,
}

impl Switch {
    fn for_home(home: Option<&Path>) -> Self {
        let root = match home {
            Some(dir) => dir.to_path_buf(),
            None => PathBuf::from("/"),
        };
        let socket = root.join(crate::event_log::files::SWITCH_SOCKET);
        Self {
            root,
            socket,
            timeout: SWITCH_TIMEOUT,
        }
    }
}

/// Classifies an absent recording switch socket by inspecting `/Library/LaunchDaemons` under
/// `root`: no collector at all; an older collector installed before the switch, recording, or
/// paused by the person (`uninstall --keep-log`: the cleanup job's list without the recording
/// lists), which nothing records and `on` leaves paused; or a switch whose property list is
/// present without its socket, of which what became of the recording is not known.
fn absent_socket(root: &Path, verb: Verb) -> v1::Recording {
    use crate::event_log::files::{FILTER_PLIST, PLIST, SWITCH_PLIST, TIDY_PLIST};
    let exists = |rel: &str| match fs::symlink_metadata(root.join(rel)) {
        Ok(_) => Ok(true),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(e.kind()),
    };
    let mut there = [false; 4];
    for (i, rel) in [SWITCH_PLIST, PLIST, FILTER_PLIST, TIDY_PLIST]
        .iter()
        .enumerate()
    {
        match exists(rel) {
            Ok(found) => there[i] = found,
            Err(io::ErrorKind::PermissionDenied) => return v1::Recording::NotPermitted,
            Err(_) => return v1::Recording::NotKnown,
        }
    }
    match there {
        [true, ..] => v1::Recording::NotKnown,
        [false, false, false, false] => match exists(crate::event_log::files::COLLECTOR_PLIST) {
            Ok(false) => v1::Recording::NoCollector,
            // A folder that refuses a look was met above, at the earlier lists.
            _ => v1::Recording::NotKnown,
        },
        [false, false, false, true] => match verb {
            Verb::Off => v1::Recording::NothingRecording,
            Verb::On => v1::Recording::LeftPaused,
        },
        _ => v1::Recording::OlderCollector,
    }
}

/// Sends one byte to the event collector's recording switch and reads its one-word reply. A write
/// or a read of it waits at most `switch.timeout`, and none begins once that time has passed
/// since before the connection. Never fails the command;
/// every error maps to a value of `v1::Recording`. Only the handler's own word `failed` is
/// `Failed`: a connection that did not carry the request and its reply, an empty reply and a
/// word that is not known are `NotKnown`.
fn ask_switch(switch: &Switch, verb: Verb) -> v1::Recording {
    let deadline = Instant::now() + switch.timeout;
    let remaining = || deadline.checked_duration_since(Instant::now());
    let mut stream = match UnixStream::connect(&switch.socket) {
        Ok(s) => s,
        Err(e) => {
            return match e.kind() {
                io::ErrorKind::PermissionDenied => v1::Recording::NotPermitted,
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => {
                    absent_socket(&switch.root, verb)
                }
                io::ErrorKind::InvalidInput => match fs::symlink_metadata(&switch.socket) {
                    Err(m)
                        if matches!(
                            m.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        ) =>
                    {
                        absent_socket(&switch.root, verb)
                    }
                    Err(m) if m.kind() == io::ErrorKind::PermissionDenied => {
                        v1::Recording::NotPermitted
                    }
                    _ => v1::Recording::NotKnown,
                },
                _ => v1::Recording::NotKnown,
            };
        }
    };
    let req = [match verb {
        Verb::Off => REQUEST_OFF,
        Verb::On => REQUEST_ON,
    }];
    // Both limits are set before the request is sent. macOS refuses to set one on a socket whose
    // other end has closed, and a switch that answers at once has closed by the time its reply is
    // read: asked for then, the limit made a given answer not known.
    let Some(left) = remaining() else {
        return v1::Recording::NotKnown;
    };
    if stream.set_write_timeout(Some(left)).is_err() || stream.set_read_timeout(Some(left)).is_err()
    {
        return v1::Recording::NotKnown;
    }
    loop {
        if remaining().is_none() {
            return v1::Recording::NotKnown;
        }
        match stream.write(&req) {
            Ok(1) => break,
            Ok(_) => return v1::Recording::NotKnown,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return v1::Recording::NotKnown;
            }
            Err(_) => return v1::Recording::NotKnown,
        }
    }
    let _ = stream.shutdown(Shutdown::Write);
    let mut buf = [0u8; REPLY_CAP];
    let mut len = 0;
    while len < buf.len() {
        if remaining().is_none() {
            return v1::Recording::NotKnown;
        }
        match stream.read(&mut buf[len..]) {
            Ok(0) => break,
            Ok(n) => {
                len += n;
                if buf[..len].contains(&b'\n') {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return v1::Recording::NotKnown;
            }
            Err(_) => return v1::Recording::NotKnown,
        }
    }
    recording_of(verb, &buf[..len])
}

/// What the switch's reply to `verb` says became of the recording: its first line, one of the
/// words the handler writes. A word for the other verb, any other word and no word are not
/// known, never a success and never the handler's own failure.
fn recording_of(verb: Verb, reply: &[u8]) -> v1::Recording {
    let reply = reply
        .split(|&b| b == b'\n' || b == b'\r')
        .next()
        .unwrap_or(&[]);
    match (verb, reply) {
        (Verb::Off, b"stopped") => v1::Recording::Stopped,
        (Verb::On, b"started") => v1::Recording::Started,
        (Verb::On, b"left_paused") => v1::Recording::LeftPaused,
        (Verb::Off, b"not_recording") => v1::Recording::NothingRecording,
        (Verb::On, b"already_recording") => v1::Recording::AlreadyRecording,
        (_, b"no_collector") => v1::Recording::NoCollector,
        (_, b"busy") => v1::Recording::Busy,
        (_, b"failed") => v1::Recording::Failed,
        _ => v1::Recording::NotKnown,
    }
}

/// Plain-language clause describing `r` inside a post-stop `Failure` of `immunity off`.
fn off_recording_summary(r: v1::Recording) -> &'static str {
    use v1::Recording::*;
    match r {
        Stopped => "recording was stopped",
        NothingRecording => "nothing was recording",
        NoCollector => "no event collector is installed",
        OlderCollector => {
            "recording was not stopped, because the collector was installed before this version"
        }
        NotPermitted => "recording was not stopped, because this user may not ask the collector",
        Busy => "the recording may still be running, because the collector switch was busy",
        Failed => {
            "whether program starts are still recorded is not known, because the collector switch failed (see scripts.err in the event log folder)"
        }
        _ => "whether the recording stopped is not known",
    }
}

/// What the command left, for the answer.
struct Left {
    installed: bool,
    loaded: bool,
    replaced: bool,
    /// The core the job runs or ran, and whether it is run where it is.
    program: PathBuf,
    in_place: Option<bool>,
    /// What the status said of the store's watcher after the job was loaded; `None` when it could
    /// not be told, and after `off`.
    seen: Option<crate::watch::Seen>,
    not_recorded: Option<v1::NotRecorded>,
    recording: Option<v1::Recording>,
}

fn answer(places: &Places, left: Left) -> v1::Service {
    use crate::watch::Seen;
    v1::Service {
        format: 1,
        answered_at: answered_at(),
        label: LABEL.to_string(),
        program_path_text: whole(&left.program.to_string_lossy()),
        plist_path_text: whole(&places.plist.to_string_lossy()),
        installed: left.installed,
        loaded: left.loaded,
        replaced: left.replaced,
        in_place: left.in_place,
        watching: left.seen.as_ref().map(|seen| *seen == Seen::Live),
        started: left.seen.as_ref().map(Seen::started),
        watcher_note: left
            .seen
            .as_ref()
            .filter(|seen| **seen != Seen::Live)
            .map(Seen::words),
        not_recorded: left.not_recorded.map(|n| n as i32),
        recording: left.recording.map(|r| r as i32),
    }
}

/// What the status says of the watcher on `store`, asked until a watcher watches it live or
/// `WATCHER_WITHIN` has passed: the last answer, `None` when it could not be told.
fn watcher_after_load(store: &Path) -> Option<crate::watch::Seen> {
    let until = Instant::now() + WATCHER_WITHIN;
    loop {
        let seen = crate::watch::seen(store);
        if seen == Some(crate::watch::Seen::Live) || Instant::now() >= until {
            return seen;
        }
        std::thread::sleep(WATCHER_ASKED_EVERY);
    }
}

/// Removes the copy of the core in `bin`, if there is one, and `bin` when nothing else is in it.
/// `refusals` has made sure that `bin` is a folder and the copy a regular file, neither a link.
fn remove_copy(places: &Places) -> Result<(), (&Path, io::Error)> {
    match fs::remove_file(&places.program) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err((&places.program, e)),
        _ => {}
    }
    match fs::remove_dir(&places.bin) {
        Err(e)
            if !matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::DirectoryNotEmpty
            ) =>
        {
            Err((&places.bin, e))
        }
        _ => Ok(()),
    }
}

/// `immunity on`. `root_only` judges the core it was run from (`root_only` above, for the
/// command), so that a test can give the judgement.
fn on(
    launchctl: &Path,
    home: Option<&Path>,
    root_only: impl Fn(&Path) -> bool,
) -> Result<v1::Service, Failed> {
    on_with(
        Launchctl::new(launchctl),
        home,
        &Switch::for_home(home),
        root_only,
    )
}

/// Stages the new property list, which names the core `runs`, and with `copied` a copy of the core
/// at `exe`, under temporary names. The job's files in place are not touched. What was staged is
/// written into `staged`, the caller's to remove; gives where the new property list is.
fn stage(
    places: &Places,
    exe: &Path,
    runs: &Path,
    copied: bool,
    staged: &mut Staged,
) -> Result<PathBuf, Failed> {
    let not_staged = |what: &Path, e: String| {
        failed(
            "not_staged",
            "could not prepare the core job's files; the core job, its property list and the installed core were not touched",
            format!("{}: {e}", what.display()),
        )
    };
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&places.agents)
        .map_err(|e| not_staged(&places.agents, e.to_string()))?;
    fs::create_dir_all(&places.folder).map_err(|e| not_staged(&places.folder, e.to_string()))?;
    let folder =
        stage_folder(&places.folder).map_err(|e| not_staged(&places.folder, e.to_string()))?;
    staged.folder = Some(folder.clone());
    let new_plist = folder.join(format!("{LABEL}.plist"));
    write_plist(&new_plist, runs, &places.home, &app_bundle_id(exe))
        .map_err(|e| not_staged(&new_plist, e))?;
    if copied {
        match DirBuilder::new().mode(0o700).create(&places.bin) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && places.bin.is_dir() => {}
            Err(e) => return Err(not_staged(&places.bin, e.to_string())),
        }
        let copy = stage_copy(exe, &places.bin).map_err(|e| not_staged(exe, e.to_string()))?;
        staged.copy = Some(copy);
    }
    Ok(new_plist)
}

/// Puts the copy of `staged`, when there is one, and then the property list at `new_plist` in
/// place under the running job, which keeps the binary it opened and the configuration launchd
/// loaded. A file that cannot be replaced fails here, before anything is stopped. The copy goes
/// first, so a property list never names a core that is not there.
fn put_in_place(places: &Places, staged: &Staged, new_plist: &Path) -> Result<(), Failed> {
    if let Some(copy) = &staged.copy {
        fs::rename(copy, &places.program).map_err(|e| {
            failed(
                "not_installed",
                "could not put the new core in place; the installed core, the property list and the job launchd has were not touched",
                format!("{}: {e}", places.program.display()),
            )
        })?;
    }
    fs::rename(new_plist, &places.plist).map_err(|e| {
        let core = if staged.copy.is_some() {
            "the new core is in place, and"
        } else {
            "the installed core,"
        };
        failed(
            "not_installed",
            format!(
                "could not put the core job's property list in place; {core} the property list and the job launchd has were not touched. Run immunity on again"
            ),
            format!("{}: {e}", places.plist.display()),
        )
    })
}

/// Stops the job that runs and waits until launchd no longer has it, with the new files already in
/// place: whether launchd had the job, from its answers.
fn stop_the_previous(launchctl: Launchctl<'_>, job: &str) -> Result<bool, Failed> {
    let loaded_before = match launchctl.job_state(job) {
        JobState::Loaded => true,
        JobState::NotLoaded(_) => false,
        JobState::Unknown(said) => {
            return Err(failed(
                "launchd_no_answer",
                "launchd did not say whether the core job is loaded: the core and its property list are in place, and nothing was stopped, removed or changed from that point. Run immunity on again",
                said,
            ));
        }
    };
    if loaded_before && let Err(why) = stop(launchctl, job) {
        return Err(match why {
            StopFailed::StillLoaded(said) => failed(
                "stop_failed",
                "could not see the core job stop in time: the core and its property list are in place, and launchd still has the previous job, which it was told to stop. Run immunity on again",
                said,
            ),
            StopFailed::BootoutNoAnswer {
                bootout,
                print_no_answer: None,
            } => failed(
                "stop_failed",
                "launchd did not answer the stop request, and a follow-up check found the previous job is still loaded: the core and its property list are in place, and nothing was removed or changed from that point. Run immunity on again",
                bootout,
            ),
            StopFailed::BootoutNoAnswer {
                bootout,
                print_no_answer: Some(print_said),
            } => failed(
                "stop_failed",
                "launchd did not answer the stop request or the follow-up check, so the previous job may still be loaded: the core and its property list are in place, and nothing was removed or changed from that point. Run immunity on again",
                format!("bootout: {bootout}; print: {print_said}"),
            ),
            StopFailed::PrintNoAnswer(said) => failed(
                "stop_failed",
                "launchd did not say, while checking, whether the previous job stopped, so the previous job may still be loaded: the core and its property list are in place, and nothing was removed or changed from that point. Run immunity on again",
                said,
            ),
        });
    }
    Ok(loaded_before)
}

/// Registers the job again and confirms, from what `launchctl print` says, that launchd has it.
/// `recording` is what the recording switch said it did before; one it started is stopped again
/// through `switch` when the job is not loaded.
fn load(
    launchctl: Launchctl<'_>,
    places: &Places,
    switch: &Switch,
    recording: v1::Recording,
) -> Result<(), Failed> {
    // What a failure from here says of the recording.
    let said = match recording {
        v1::Recording::Started => "Recording was started",
        v1::Recording::NotKnown | v1::Recording::Failed => {
            "What became of the recording is not known"
        }
        _ => "Recording was not changed",
    };
    // No watcher will read the log, so a recording this call started is stopped again.
    let not_loaded = |what: &str, detail: String| {
        let said = match recording {
            v1::Recording::Started => match ask_switch(switch, Verb::Off) {
                v1::Recording::Stopped => "Recording was started and stopped again",
                _ => "Recording was started and could not be seen to stop",
            },
            _ => said,
        };
        let what = format!(
            "{what}. The store was kept. The core and its property list are in place. {said}. Run immunity on again to recover"
        );
        failed("not_loaded", what, detail)
    };
    let plist = places.plist.to_string_lossy().into_owned();
    let bootstrap_no_answer = match launchctl.call(&["bootstrap", &places.domain, &plist]) {
        LaunchctlOutcome::Succeeded => None,
        LaunchctlOutcome::Refused(said) => {
            return Err(not_loaded(
                "could not load the core job; the core job may be stopped",
                said,
            ));
        }
        LaunchctlOutcome::NoAnswer(said) => Some(said),
    };
    match launchctl.job_state(&places.job) {
        JobState::Loaded => {}
        JobState::NotLoaded(said) => {
            return Err(match bootstrap_no_answer {
                Some(boot_said) => not_loaded(
                    "launchd did not answer the load request, and the core job is not loaded",
                    boot_said,
                ),
                None => not_loaded(
                    "could not find the core job loaded; the core job may be stopped",
                    said,
                ),
            });
        }
        JobState::Unknown(print_said) => {
            let detail = match bootstrap_no_answer {
                Some(boot_said) => format!("bootstrap: {boot_said}; print: {print_said}"),
                None => print_said,
            };
            return Err(failed(
                "launchd_no_answer",
                format!(
                    "launchd did not say, when asked, whether the core job loaded, so the core job may be loaded. The store was kept. The core and its property list are in place. {said}. Run immunity on again to recover"
                ),
                detail,
            ));
        }
    }
    Ok(())
}

fn on_with(
    launchctl: Launchctl<'_>,
    home: Option<&Path>,
    switch: &Switch,
    root_only: impl Fn(&Path) -> bool,
) -> Result<v1::Service, Failed> {
    let (places, plist_there) = refusals(launchctl, home)?;
    let (exe, same) = source(&places.program)?;
    let program_there = places.program.is_file();
    // A core only root can replace is run where it is: a copy under the home folder would be one
    // any program of the account could replace. The installed copy itself is the account's, so
    // it is never judged one and never removed as a copy an earlier `on` left.
    let in_place = root_only(&exe);
    let runs = if in_place {
        exe.clone()
    } else {
        places.program.clone()
    };

    // What is staged and not moved into place goes with this, on every way out.
    let mut staged = Staged::default();
    let new_plist = stage(&places, &exe, &runs, !same && !in_place, &mut staged)?;
    put_in_place(&places, &staged, &new_plist)?;
    let loaded_before = stop_the_previous(launchctl, &places.job)?;
    let replaced = loaded_before || plist_there || program_there;

    // From here the job may be stopped: every failure says how to recover.
    let after = |code: &'static str, what: &str, detail: String| {
        failed(code, format!("could not {what}{RECOVER}"), detail)
    };
    // A copy an earlier `on` left goes once no job runs it: the property list in place names
    // the core where it is.
    if in_place {
        remove_copy(&places).map_err(|(path, e)| {
            after(
                "not_removed",
                "remove the copy of the core an earlier immunity on left",
                format!("{}: {e}", path.display()),
            )
        })?;
    }
    match launchctl.call(&["enable", &places.job]) {
        LaunchctlOutcome::Succeeded => {}
        LaunchctlOutcome::Refused(said) => {
            return Err(after("not_loaded", "enable the core job", said));
        }
        LaunchctlOutcome::NoAnswer(said) => {
            return Err(failed(
                "not_loaded",
                format!("launchd did not answer when asked to enable the core job{RECOVER}"),
                said,
            ));
        }
    }
    // Asked before the watcher starts: `off` moved the recording jobs' property lists out of the
    // folder of launch daemons, and a watcher that read it first would raise their removal.
    let recording = ask_switch(switch, Verb::On);
    load(launchctl, &places, switch, recording)?;
    let seen = watcher_after_load(&places.store);
    Ok(answer(
        &places,
        Left {
            installed: true,
            loaded: true,
            replaced,
            program: runs,
            in_place: Some(in_place),
            seen,
            not_recorded: None,
            recording: Some(recording),
        },
    ))
}

/// `immunity off`. `root_only` judges the core running the command, as `immunity on` judges it; the
/// property list, which any program of the account can write, is never read for a path.
fn off(
    launchctl: &Path,
    home: Option<&Path>,
    root_only: impl Fn(&Path) -> bool,
) -> Result<v1::Service, Failed> {
    off_with(
        Launchctl::new(launchctl),
        home,
        &Switch::for_home(home),
        root_only,
    )
}

fn off_with(
    launchctl: Launchctl<'_>,
    home: Option<&Path>,
    switch: &Switch,
    root_only: impl Fn(&Path) -> bool,
) -> Result<v1::Service, Failed> {
    let (places, plist_there) = refusals(launchctl, home)?;
    let program_there = places.program.is_file();
    let exe = std::env::current_exe().and_then(fs::canonicalize).ok();
    let in_place = exe.as_deref().filter(|exe| root_only(exe));
    let loaded_before = match launchctl.job_state(&places.job) {
        JobState::Loaded => true,
        JobState::NotLoaded(_) => false,
        JobState::Unknown(said) => {
            return Err(failed(
                "launchd_no_answer",
                "launchd did not say whether the core job is loaded; nothing was stopped, removed or changed",
                said,
            ));
        }
    };
    if loaded_before && let Err(why) = stop(launchctl, &places.job) {
        return Err(match why {
            StopFailed::StillLoaded(said) => failed(
                "stop_failed",
                "could not stop the core job; its property list and the installed core were kept, and recording was not stopped",
                said,
            ),
            StopFailed::BootoutNoAnswer {
                bootout,
                print_no_answer: None,
            } => failed(
                "stop_failed",
                "launchd did not answer the stop request, and a follow-up check found the core job is still loaded; its property list and the installed core were kept, and recording was not stopped",
                bootout,
            ),
            StopFailed::BootoutNoAnswer {
                bootout,
                print_no_answer: Some(print_said),
            } => failed(
                "stop_failed",
                "launchd did not answer the stop request or the follow-up check, so the core job may still be loaded; its property list and the installed core were kept, and recording was not stopped",
                format!("bootout: {bootout}; print: {print_said}"),
            ),
            StopFailed::PrintNoAnswer(said) => failed(
                "stop_failed",
                "launchd did not say, while checking, whether the core job stopped, so the core job may still be loaded; its property list and the installed core were kept, and recording was not stopped",
                said,
            ),
        });
    }
    match fs::remove_file(&places.plist) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            return Err(failed(
                "not_removed",
                "the core job is stopped, and its property list could not be removed and is still there; the store was kept, and recording was not stopped. Run immunity off again",
                format!("{}: {e}", places.plist.display()),
            ));
        }
        _ => {}
    }
    let recording = ask_switch(switch, Verb::Off);
    // The job and its property list are gone even if removing its copy now fails.
    let turned_off = loaded_before || plist_there;
    let not_recorded = turned_off.then(|| record_off(&places)).flatten();
    // The copy in `bin` is always `on`'s own, whatever the job ran; `bin` goes only when
    // nothing else is in it.
    remove_copy(&places).map_err(|(path, e)| {
        let rec = off_recording_summary(recording);
        // Failure has no Service message. Preserve the journal outcome in its detail.
        let mut detail = format!("{}: {e}", path.display());
        if let Some(reason) = not_recorded {
            detail.push('\n');
            detail.push_str(reason.as_str_name());
        }
        failed(
            "not_removed",
            format!(
                "the core job is stopped and its property list is gone, and the installed core could not be removed and is still there; the store was kept; {rec}. Run immunity off again"
            ),
            detail,
        )
    })?;
    Ok(answer(
        &places,
        Left {
            installed: false,
            loaded: false,
            replaced: loaded_before || plist_there || program_there,
            program: in_place.map_or_else(|| places.program.clone(), Path::to_path_buf),
            in_place: Some(in_place.is_some()),
            seen: None,
            not_recorded,
            recording: Some(recording),
        },
    ))
}

#[cfg(test)]
mod tests;
