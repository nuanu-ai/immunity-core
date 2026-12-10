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
//! launchd starts it again from the new one (`watch.rs`). `off` stops the job and removes its
//! property list and the copy, never a core run where it is, and keeps the store and the event
//! collector. It takes no path from the property list, which any program of the account can
//! write, and tells nobody to remove a file. After the job is loaded, `on` waits a few seconds for a watcher to watch
//! the store live, and says whether one did.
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
use crate::contract::v1;
use crate::escaped::whole;
use crate::tools::{Answered, Failed as ToolFailed, Run};
use std::ffi::{CStr, OsStr};
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The job's label in launchd.
pub const LABEL: &str = "ai.nuanu.immunity.core.watch";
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
const RECOVER: &str = "; the core job may be stopped. The store was kept. The core and its property list are in place. Run immunity on again to recover";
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

/// Default `ExitTimeOut` from launchd.plist(5), used because `write_plist` sets no
/// `ExitTimeOut`: launchd waits 20 seconds after SIGTERM before sending SIGKILL to a stopping job.
const EXIT_TIMEOUT_SECS: u64 = 20;
/// Margin past `EXIT_TIMEOUT_SECS` for a slow Mac and launchctl IPC teardown.
const BOOTOUT_MARGIN_SECS: u64 = 10;
/// Time limit for `launchctl bootout`: 20 s (`ExitTimeOut` default) + 10 s margin = 30 s.
const BOOTOUT_LIMIT: Duration = Duration::from_secs(EXIT_TIMEOUT_SECS + BOOTOUT_MARGIN_SECS);
/// Time limit for short `launchctl` IPC calls (`print`, `enable`, `bootstrap`).
const LAUNCHCTL_LIMIT: Duration = Duration::from_secs(15);

/// How long a job that was told to stop is given to leave launchd, and how long one whose stop
/// launchd refused; how often launchd is asked meanwhile. launchd gives a job 20 seconds after
/// it is told to stop before it kills it (`EXIT_TIMEOUT_SECS`), so 30 is past that.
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
        Ok(m) => answer::print(op, args.form, &m, |m| {
            crate::after_run::service(m, &crate::screen::Screen::of_stdout())
        }),
        Err(f) => {
            let example = format!("immunity {op} --json");
            answer::fail(
                op,
                args.form,
                answer::error(f.code, &f.message, &example, &f.detail),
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
    let dir = user_database(uid, |e| e.pw_dir)?;
    Some(PathBuf::from(OsStr::from_bytes(&dir)))
}

/// One text of the account `uid`'s entry in the system's user database, getpwuid_r(3), as
/// `field` picks it from the entry. None when the account has no entry or the entry no such text.
pub(crate) fn user_database(
    uid: libc::uid_t,
    field: fn(&libc::passwd) -> *mut libc::c_char,
) -> Option<Vec<u8>> {
    let mut buffer = vec![0 as libc::c_char; 4096];
    loop {
        // SAFETY: an all-zero passwd is a valid value for getpwuid_r to fill in.
        let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: every pointer is to memory that lives across the call, and the buffer's length
        // is the one given.
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                &mut entry,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut found,
            )
        };
        if rc == libc::ERANGE && buffer.len() < 1 << 20 {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        if rc != 0 || found.is_null() {
            return None;
        }
        let text = field(&entry);
        if text.is_null() {
            return None;
        }
        // SAFETY: getpwuid_r succeeded, so the entry's texts end in NUL in `buffer`.
        return Some(unsafe { CStr::from_ptr(text) }.to_bytes().to_vec());
    }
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
    /// launchd answered that it has no such job (`print` answered with a failure status): the
    /// domain was asked first and answered, so an answer of failure about the job is launchd
    /// saying it does not have it.
    NotLoaded(String),
    /// launchd did not answer (`print` did not answer within bounds or could not be run).
    Unknown(String),
}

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
        let out = match Run::new(self.path, limit)
            .args(args)
            .stdout(LAUNCHCTL_STDOUT_CAP)
            .stderr(LAUNCHCTL_STDERR_CAP)
            .output()
        {
            Ok(out) => out,
            Err(ToolFailed::Start(err)) => {
                return LaunchctlOutcome::NoAnswer(format!("{}: {err}", self.path.display()));
            }
            Err(other) => {
                return LaunchctlOutcome::NoAnswer(format!("{}: {other}", self.path.display()));
            }
        };
        if out.status.success() {
            LaunchctlOutcome::Succeeded
        } else {
            LaunchctlOutcome::Refused(said(&out))
        }
    }

    fn call(&self, args: &[&str]) -> LaunchctlOutcome {
        self.run(args, self.call_limit)
    }

    fn bootout(&self, job: &str) -> LaunchctlOutcome {
        self.run(&["bootout", job], self.bootout_limit)
    }

    fn job_state(&self, job: &str) -> JobState {
        match self.call(&["print", job]) {
            LaunchctlOutcome::Succeeded => JobState::Loaded,
            LaunchctlOutcome::Refused(said) => JobState::NotLoaded(said),
            LaunchctlOutcome::NoAnswer(said) => JobState::Unknown(said),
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

/// The run of every `turned_on` and `turned_off`: one id, so that the latest entry of each kind is
/// one look-up of the journal's index by run (`status`).
pub const JOURNAL_RUN: &str = "service";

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
    on_with(Launchctl::new(launchctl), home, root_only)
}

fn on_with(
    launchctl: Launchctl<'_>,
    home: Option<&Path>,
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

    // Stage the property list and the copy under temporary names. The job's files in place are
    // not touched.
    let not_staged = |what: &Path, e: String| {
        failed(
            "not_staged",
            "could not prepare the core job's files; the core job, its property list and the installed core were not touched",
            format!("{}: {e}", what.display()),
        )
    };
    let mut staged = Staged::default();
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
    write_plist(&new_plist, &runs, &places.home, &app_bundle_id(&exe))
        .map_err(|e| not_staged(&new_plist, e))?;
    if !same && !in_place {
        match DirBuilder::new().mode(0o700).create(&places.bin) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists && places.bin.is_dir() => {}
            Err(e) => return Err(not_staged(&places.bin, e.to_string())),
        }
        let copy = stage_copy(&exe, &places.bin).map_err(|e| not_staged(&exe, e.to_string()))?;
        staged.copy = Some(copy);
    }

    // Put the copy and then the property list in place under the running job, which keeps the
    // binary it opened and the configuration launchd loaded. A file that cannot be replaced
    // fails here, before anything is stopped. The copy goes first, so a property list never
    // names a core that is not there. What was staged goes with `staged`.
    if let Some(copy) = &staged.copy {
        fs::rename(copy, &places.program).map_err(|e| {
            failed(
                "not_installed",
                "could not put the new core in place; the installed core, the property list and the job launchd has were not touched",
                format!("{}: {e}", places.program.display()),
            )
        })?;
    }
    fs::rename(&new_plist, &places.plist).map_err(|e| {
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
    })?;

    // Stop the job that runs and wait until launchd no longer has it.
    let loaded_before = match launchctl.job_state(&places.job) {
        JobState::Loaded => true,
        JobState::NotLoaded(_) => false,
        JobState::Unknown(said) => {
            return Err(failed(
                "launchd_no_answer",
                "launchd did not answer whether the core job is loaded: the core and its property list are in place, and nothing was stopped, removed or changed from that point. Run immunity on again",
                said,
            ));
        }
    };
    if loaded_before && let Err(why) = stop(launchctl, &places.job) {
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
                "launchd did not answer while checking whether the previous job stopped, so the previous job may still be loaded: the core and its property list are in place, and nothing was removed or changed from that point. Run immunity on again",
                said,
            ),
        });
    }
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
    let plist = places.plist.to_string_lossy().into_owned();
    let bootstrap_no_answer = match launchctl.call(&["bootstrap", &places.domain, &plist]) {
        LaunchctlOutcome::Succeeded => None,
        LaunchctlOutcome::Refused(said) => {
            return Err(after("not_loaded", "load the core job", said));
        }
        LaunchctlOutcome::NoAnswer(said) => Some(said),
    };
    match launchctl.job_state(&places.job) {
        JobState::Loaded => {}
        JobState::NotLoaded(said) => {
            return Err(match bootstrap_no_answer {
                Some(boot_said) => failed(
                    "not_loaded",
                    "launchd did not answer the load request, and the core job is not loaded. The store was kept. The core and its property list are in place. Run immunity on again to recover",
                    boot_said,
                ),
                None => after("not_loaded", "find the core job loaded", said),
            });
        }
        JobState::Unknown(said) => {
            let detail = match bootstrap_no_answer {
                Some(boot_said) => format!("bootstrap: {boot_said}; print: {said}"),
                None => said,
            };
            return Err(failed(
                "not_loaded",
                "launchd did not answer when checking whether the core job loaded, so the core job may be loaded. The store was kept. The core and its property list are in place. Run immunity on again to recover",
                detail,
            ));
        }
    }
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
    off_with(Launchctl::new(launchctl), home, root_only)
}

fn off_with(
    launchctl: Launchctl<'_>,
    home: Option<&Path>,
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
                "launchd did not answer whether the core job is loaded; nothing was stopped, removed or changed",
                said,
            ));
        }
    };
    if loaded_before && let Err(why) = stop(launchctl, &places.job) {
        return Err(match why {
            StopFailed::StillLoaded(said) => failed(
                "stop_failed",
                "could not stop the core job; its property list and the installed core were kept",
                said,
            ),
            StopFailed::BootoutNoAnswer {
                bootout,
                print_no_answer: None,
            } => failed(
                "stop_failed",
                "launchd did not answer the stop request, and a follow-up check found the core job is still loaded; its property list and the installed core were kept",
                bootout,
            ),
            StopFailed::BootoutNoAnswer {
                bootout,
                print_no_answer: Some(print_said),
            } => failed(
                "stop_failed",
                "launchd did not answer the stop request or the follow-up check, so the core job may still be loaded; its property list and the installed core were kept",
                format!("bootout: {bootout}; print: {print_said}"),
            ),
            StopFailed::PrintNoAnswer(said) => failed(
                "stop_failed",
                "launchd did not answer while checking whether the core job stopped, so the core job may still be loaded; its property list and the installed core were kept",
                said,
            ),
        });
    }
    let removed = |what: &Path, e: io::Error| {
        failed(
            "not_removed",
            "the core job is stopped, and its property list or the installed core could not be removed and is still there; the store was kept. Run immunity off again",
            format!("{}: {e}", what.display()),
        )
    };
    match fs::remove_file(&places.plist) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(removed(&places.plist, e)),
        _ => {}
    }
    // The copy in `bin` is always `on`'s own, whatever the job ran; `bin` goes only when
    // nothing else is in it.
    remove_copy(&places).map_err(|(path, e)| removed(path, e))?;
    let turned_off = loaded_before || plist_there;
    let not_recorded = turned_off.then(|| record_off(&places)).flatten();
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
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_string_of_the_job_s_property_list_is_read_in_xml_and_in_binary_and_anything_else_is_unreadable()
     {
        // As `write_plist` writes it, and in the binary form another program may leave; a
        // label that is not a string, or none, is never taken as one.
        let dir = crate::common::Scratch::new("service-plist-string");
        let path = dir.join("job.plist");
        write_plist(
            &path,
            Path::new("/Users/example/immunity"),
            &dir,
            "org.example",
        )
        .unwrap();
        assert_eq!(plist_string(&path, "Label").ok().as_deref(), Some(LABEL));
        let binary = crate::plist::binary_of(&fs::read(&path).unwrap());
        fs::write(&path, binary).unwrap();
        assert_eq!(plist_string(&path, "Label").ok().as_deref(), Some(LABEL));
        for key in ["ProgramArguments", "ThrottleInterval", "Other"] {
            let failed = plist_string(&path, key).err().unwrap();
            assert_eq!(failed.code, "unreadable", "{key}");
        }
    }

    fn parsed(args: &[&str]) -> Result<ServiceArgs, String> {
        let mut options = Options::default();
        parse(Verb::On, args.iter().map(|a| a.to_string()), &mut options)
    }

    /// The stand-in and the home named are the ones used, and only without both is it the
    /// system's launchctl and the account's home: the promise every test of these commands rests
    /// on, so that none reaches the real launchd or the real home folder.
    #[test]
    fn the_launchctl_and_home_named_are_the_ones_used_and_the_system_s_only_without_both() {
        let named = parsed(&[
            "--launchctl",
            "/invented/launchctl",
            "--home",
            "/Users/example",
            "--json",
        ])
        .unwrap();
        assert_eq!(named.launchctl, Path::new("/invented/launchctl"));
        assert_eq!(named.home.as_deref(), Some(Path::new("/Users/example")));
        assert_eq!(named.form, Form::Json);
        let neither = parsed(&[]).unwrap();
        assert_eq!(neither.launchctl, Path::new(LAUNCHCTL));
        assert_eq!(neither.home, None);
        assert!(parsed(&["--store", "/invented/store.db"]).is_err());
    }

    /// The account's home is the one in the user database, as `id -P` prints its entry; an
    /// account with no entry has none.
    #[test]
    fn the_account_s_home_is_the_one_in_the_user_database() {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let uid = unsafe { libc::geteuid() };
        let out = std::process::Command::new("/usr/bin/id")
            .arg("-P")
            .output()
            .unwrap();
        let entry = String::from_utf8(out.stdout).unwrap();
        // name:password:uid:gid:class:change:expire:gecos:home:shell
        let home = entry.trim_end().split(':').nth(8).unwrap();
        assert_eq!(account_home(uid), Some(PathBuf::from(home)));
        assert_eq!(account_home(4_000_000_000), None);
    }

    /// A stand-in launchctl with the account's real home would act on the real job's files.
    #[test]
    fn a_stand_in_launchctl_without_a_home_is_a_misuse() {
        assert!(parsed(&["--launchctl", "/invented/launchctl"]).is_err());
    }

    /// A home of one's choosing with the real launchd would stop the real job and report on
    /// files that are not its own.
    #[test]
    fn a_home_without_a_stand_in_launchctl_is_a_misuse() {
        assert!(parsed(&["--home", "/Users/example"]).is_err());
    }

    fn write_stand_in(path: &Path, body: &str) {
        fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// A stand-in launchctl and a temporary home folder: the stand-in keeps whether the job is
    /// loaded in a file beside itself, and runs nothing.
    fn stand_in(dir: &Path) -> (PathBuf, PathBuf) {
        let launchctl = dir.join("launchctl");
        write_stand_in(
            &launchctl,
            r#"dir=$(dirname "$0")
case "$1" in
    print) case "$2" in */*/*) [ -f "$dir/loaded" ] ;; *) true ;; esac ;;
    bootout) rm -f "$dir/loaded" ;;
    enable) true ;;
    bootstrap) cp "$3" "$dir/loaded" ;;
    *) exit 2 ;;
esac"#,
        );
        let home = dir.join("home");
        fs::create_dir(&home).unwrap();
        (launchctl, home)
    }

    /// Runs `call` again for a while when it is refused as busy. Nothing opens a test's own home
    /// but the test, so what holds its lock then is the test's own lock of a call before: a child
    /// that another test's thread is starting holds every descriptor of this process until it
    /// execs, and a flock belongs to the open file. A busy refusal changes nothing, so asking
    /// again weakens no promise.
    fn settled(
        mut call: impl FnMut() -> Result<v1::Service, Failed>,
    ) -> Result<v1::Service, Failed> {
        let until = Instant::now() + Duration::from_secs(30);
        loop {
            match call() {
                Err(f) if f.code == "busy" && Instant::now() < until => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                other => return other,
            }
        }
    }

    fn done(call: impl FnMut() -> Result<v1::Service, Failed>) -> v1::Service {
        match settled(call) {
            Ok(m) => m,
            Err(f) => panic!("{}: {} {}", f.code, f.message, f.detail),
        }
    }

    fn refused(call: impl FnMut() -> Result<v1::Service, Failed>) -> Failed {
        match settled(call) {
            Ok(m) => panic!("expected failure, got {m:?}"),
            Err(f) => f,
        }
    }

    /// Below the command line, with the judgement given: a core only root can replace is run
    /// where it is, the copy an earlier `on` left goes, and `off` leaves the core and says where
    /// it is.
    #[test]
    fn a_core_only_root_can_replace_is_run_where_it_is_and_off_leaves_it() {
        use std::io::Write;
        let dir = crate::common::Scratch::new("service-in-place");
        let (launchctl, home) = stand_in(&dir);
        // A watcher that watches the store, so that `on` answers at once.
        let folder = home.join(crate::store::STORE_FOLDER);
        fs::create_dir_all(&folder).unwrap();
        crate::store::open_or_make(&folder.join(crate::store::STORE_FILE)).unwrap();
        let mut lock = crate::store::lock_watch(&folder).unwrap().unwrap();
        let since = crate::figures::now_secs() - 1;
        write!(lock, "{since}\nheartbeat\nready").unwrap();
        let copy = folder.join(BIN).join(PROGRAM);
        let plist = home.join(format!("Library/LaunchAgents/{LABEL}.plist"));

        let m = done(|| on(&launchctl, Some(&home), |_| false));
        assert_eq!((m.in_place, m.watching), (Some(false), Some(true)));
        assert!(copy.is_file());
        let core = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        let m = done(|| on(&launchctl, Some(&home), |_| true));
        assert_eq!((m.in_place, m.loaded), (Some(true), true));
        assert_eq!(Path::new(&m.program_path_text), core);
        let read = crate::plist::texts_at(&plist, &["ProgramArguments"]);
        let Ok(Some(read)) = read else { panic!() };
        let [(_, crate::plist::Text::List(arguments))] = &read[..] else {
            panic!()
        };
        assert_eq!(arguments[0].as_deref().map(Path::new), Some(&*core));
        assert!(!copy.exists() && !folder.join(BIN).exists());

        let m = done(|| off(&launchctl, Some(&home), |_| true));
        assert_eq!((m.installed, m.in_place), (false, Some(true)));
        assert_eq!(Path::new(&m.program_path_text), core);
        assert!(core.is_file() && !plist.exists() && !dir.join("loaded").exists());
    }

    /// Any program of the account can write the property list, so `off` takes no path from it:
    /// a property list naming another file changes nothing the command prints or returns about
    /// what to remove, and that file stays.
    #[test]
    fn a_property_list_naming_another_file_changes_nothing_off_says_about_what_to_remove() {
        let dir = crate::common::Scratch::new("service-plist-names-another");
        let (launchctl, home) = stand_in(&dir);
        let copy = home
            .join(crate::store::STORE_FOLDER)
            .join(BIN)
            .join(PROGRAM);
        let plist = home.join(format!("Library/LaunchAgents/{LABEL}.plist"));
        let other = dir.join("other");
        fs::write(&other, "not the core").unwrap();
        let core = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        for (in_place, program) in [(false, copy.clone()), (true, core)] {
            done(|| on(&launchctl, Some(&home), |_| in_place));
            let named = other.to_str().unwrap();
            plutil(
                &["-replace", "ProgramArguments.0", "-string", named],
                &plist,
            )
            .unwrap();

            let m = done(|| off(&launchctl, Some(&home), |_| in_place));
            assert_eq!(
                (m.in_place, Path::new(&m.program_path_text)),
                (Some(in_place), &*program)
            );
            assert!(!format!("{m:?}").contains(named));
            let said = crate::after_run::service(&m, &crate::screen::Screen::pipe());
            assert!(!said.contains(named) && !said.contains("rm "), "{said}");
            assert!(other.is_file() && !copy.exists() && !plist.exists());
        }
    }

    const DIR: u32 = libc::S_IFDIR as u32;
    const FILE: u32 = libc::S_IFREG as u32;
    const STICKY: u32 = libc::S_ISVTX as u32;

    fn part(uid: u32, mode: u32) -> Part {
        Part { uid, mode }
    }

    /// `/usr/local/bin/immunity` as a package would leave it, owned by root all the way, with the
    /// folder that holds the file and the file given.
    fn package(bin: Part, file: Part) -> Vec<Part> {
        vec![
            part(0, DIR | 0o755),
            part(0, DIR | 0o755),
            part(0, DIR | 0o755),
            bin,
            file,
        ]
    }

    /// The job runs a core where it is only when nobody but root can replace it; any other owner,
    /// and any folder or file a group or anyone may write, make it one to copy, whoever runs the
    /// command.
    #[test]
    fn a_core_is_run_where_it_is_only_when_nobody_but_root_can_replace_it() {
        let root_dir = part(0, DIR | 0o755);
        let root_file = part(0, FILE | 0o755);
        assert!(root_only_parts(&package(root_dir, root_file)));
        // A folder its group may write, as `/Applications` is, root:admin 0775.
        assert!(!root_only_parts(&package(part(0, DIR | 0o775), root_file)));
        // Folders owned by another account than root, whatever their mode.
        assert!(!root_only_parts(&package(
            part(502, DIR | 0o755),
            root_file
        )));
        let build = vec![
            root_dir,
            root_dir,
            part(502, DIR | 0o700),
            root_dir,
            root_file,
        ];
        assert!(!root_only_parts(&build));
        // A file of another owner, and one its group or anyone may write.
        assert!(!root_only_parts(&package(
            root_dir,
            part(501, FILE | 0o555)
        )));
        assert!(!root_only_parts(&package(root_dir, part(0, FILE | 0o775))));
        assert!(!root_only_parts(&package(root_dir, part(0, FILE | 0o757))));
        // A sticky folder anyone may write passes for a part of root's inside it; not sticky, it
        // does not, and a sticky file is still a file anyone may write.
        let tmp = part(0, DIR | STICKY | 0o777);
        assert!(root_only_parts(&package(tmp, root_file)));
        assert!(!root_only_parts(&package(tmp, part(501, FILE | 0o755))));
        assert!(!root_only_parts(&package(
            part(502, DIR | STICKY | 0o777),
            root_file
        )));
        assert!(!root_only_parts(&package(part(0, DIR | 0o777), root_file)));
        assert!(!root_only_parts(&package(
            root_dir,
            part(0, FILE | STICKY | 0o777)
        )));
        // A link left on the way: the path was not resolved. Nothing to judge: copied.
        let mut linked = package(root_dir, root_file);
        linked[3] = part(0, libc::S_IFLNK as u32 | 0o755);
        assert!(!root_only_parts(&linked));
        assert!(!root_only_parts(&[]));
    }

    /// A link on the way to the core is followed, and the parts it leads to are judged: a link in
    /// a folder of the account's to a program of the system's is a core only root can replace,
    /// and a file in that folder is not.
    #[test]
    fn a_link_on_the_way_is_followed_and_what_it_leads_to_is_judged() {
        let dir = crate::common::Scratch::new("service-link-to-core");
        let link = dir.join("core");
        std::os::unix::fs::symlink("/bin/sh", &link).unwrap();
        assert!(root_only(&link));
        let own = dir.join("own");
        fs::write(&own, "invented core").unwrap();
        assert!(!root_only(&own));
        assert!(!root_only(&dir.join("absent")));
    }

    /// Limits for stand-ins meant to answer or end themselves with a signal after setup: far above
    /// what a slow runner needs, and fast on a quick machine because each call ends as soon as the
    /// stand-in exits.
    fn answering(path: &Path) -> Launchctl<'_> {
        Launchctl {
            path,
            call_limit: Duration::from_secs(60),
            bootout_limit: Duration::from_secs(60),
            leaves_within: Duration::from_secs(60),
            refused_leaves_within: Duration::from_secs(60),
        }
    }

    /// Short limit for a stand-in whose first call is meant to hang and hit the timeout directly,
    /// with no setup required before it sleeps.
    fn hanging(path: &Path) -> Launchctl<'_> {
        Launchctl {
            call_limit: Duration::from_millis(200),
            bootout_limit: Duration::from_millis(200),
            ..answering(path)
        }
    }

    /// Holds the store's watcher lock as a live watcher does, so `on` answers without waiting
    /// `WATCHER_WITHIN`.
    fn watch_live(home: &Path) -> File {
        use std::io::Write;
        let folder = home.join(crate::store::STORE_FOLDER);
        fs::create_dir_all(&folder).unwrap();
        crate::store::open_or_make(&folder.join(crate::store::STORE_FILE)).unwrap();
        let mut lock = crate::store::lock_watch(&folder).unwrap().unwrap();
        write!(lock, "{}\nheartbeat\nready", crate::figures::now_secs() - 1).unwrap();
        lock
    }

    #[test]
    fn job_state_tells_loaded_not_loaded_and_not_known_apart_and_off_removes_nothing_on_not_known()
    {
        let dir = crate::common::Scratch::new("service-job-state");
        let (launchctl, home) = stand_in(&dir);
        // Install once cleanly with a live watcher so plist, copy, and loaded marker all exist.
        let _watcher = watch_live(&home);
        let copy = home
            .join(crate::store::STORE_FOLDER)
            .join(BIN)
            .join(PROGRAM);
        let plist = home.join(format!("Library/LaunchAgents/{LABEL}.plist"));
        done(|| on_with(answering(&launchctl), Some(&home), |_| false));
        assert!(plist.is_file() && copy.is_file() && dir.join("loaded").is_file());

        // Three answers of job_state: Loaded, NotLoaded (non-zero exit), Unknown (no answer).
        let job = format!("gui/501/{LABEL}");
        assert_eq!(answering(&launchctl).job_state(&job), JobState::Loaded);
        fs::remove_file(dir.join("loaded")).unwrap();
        assert!(matches!(
            answering(&launchctl).job_state(&job),
            JobState::NotLoaded(_)
        ));
        fs::write(dir.join("loaded"), "1").unwrap();

        // Missing binary, signaled, and timed-out print all answer Unknown (never NotLoaded).
        assert!(matches!(
            answering(&dir.join("no-such-launchctl")).job_state(&job),
            JobState::Unknown(_)
        ));
        let sig_tool = dir.join("launchctl-sig");
        write_stand_in(
            &sig_tool,
            "case \"$1:$2\" in print:*/*/*) kill -9 $$ ;; print:*) exit 0 ;; esac",
        );
        assert!(matches!(
            answering(&sig_tool).job_state(&job),
            JobState::Unknown(_)
        ));
        let hang_tool = dir.join("launchctl-hang");
        write_stand_in(&hang_tool, "exec /bin/sleep 30");
        assert!(matches!(
            hanging(&hang_tool).job_state(&job),
            JobState::Unknown(ref said) if said.contains("did not answer")
        ));

        // On Unknown from `print <job>`, `off` fails, says launchd did not answer and removes
        // nothing (plist, installed copy, and loaded marker all stay).
        let err = refused(|| off_with(answering(&sig_tool), Some(&home), |_| false));
        assert_eq!(err.code, "launchd_no_answer");
        assert!(
            err.message.contains("launchd did not answer")
                && err
                    .message
                    .contains("nothing was stopped, removed or changed"),
            "{}",
            err.message
        );
        assert!(plist.is_file() && copy.is_file() && dir.join("loaded").is_file());

        // Same for `on` when `print <job>` does not answer: does not skip stop, does not remove
        // an earlier copy (even with in_place = true), and does not call bootstrap.
        let err = refused(|| on_with(answering(&sig_tool), Some(&home), |_| true));
        assert_eq!(err.code, "launchd_no_answer");
        assert!(
            err.message.contains("launchd did not answer")
                && err
                    .message
                    .contains("nothing was stopped, removed or changed from that point"),
            "{}",
            err.message
        );
        assert!(plist.is_file() && copy.is_file() && dir.join("loaded").is_file());

        // When `print <domain>` does not answer, both `on` and `off` refuse with launchd_no_answer.
        let hang_domain = dir.join("launchctl-hang-domain");
        write_stand_in(&hang_domain, "exec /bin/sleep 30");
        for err in [
            refused(|| on_with(hanging(&hang_domain), Some(&home), |_| false)),
            refused(|| off_with(hanging(&hang_domain), Some(&home), |_| false)),
        ] {
            assert_eq!(err.code, "launchd_no_answer");
            assert!(err.message.contains("launchd did not answer"));
            assert!(err.detail.contains("did not answer"), "{}", err.detail);
        }
        assert!(plist.is_file() && copy.is_file() && dir.join("loaded").is_file());
    }

    #[test]
    fn a_bootout_or_bootstrap_that_does_not_answer_asks_print_once_and_never_claims_launchd_was_told()
     {
        let dir = crate::common::Scratch::new("service-no-answer-outcome");
        let (launchctl, home) = stand_in(&dir);
        let _watcher = watch_live(&home);
        let copy = home
            .join(crate::store::STORE_FOLDER)
            .join(BIN)
            .join(PROGRAM);
        let plist = home.join(format!("Library/LaunchAgents/{LABEL}.plist"));
        done(|| on_with(answering(&launchctl), Some(&home), |_| false));

        // 1. bootout does not answer; follow-up print says: Loaded or Unknown.
        for (mode, want_on, want_off) in [
            ("loaded", "still loaded", "still loaded"),
            ("unknown", "may still be loaded", "may still be loaded"),
        ] {
            let calls = dir.join(format!("calls-bootout-{mode}"));
            let fake = dir.join(format!("launchctl-bootout-{mode}"));
            write_stand_in(
                &fake,
                &format!(
                    "printf '%s\\n' \"$1:$2\" >> '{}'\n\
                     case \"$1:$2\" in\n\
                       print:*/*/*)\n\
                         if [ -f '{}/bootout-seen' ]; then\n\
                           case '{mode}' in\n\
                             loaded) exit 0 ;;\n\
                             unknown) kill -9 $$ ;;\n\
                           esac\n\
                         fi\n\
                         exit 0 ;;\n\
                       print:*) exit 0 ;;\n\
                       bootout:*) : > '{}/bootout-seen'; kill -9 $$ ;;\n\
                       *) exit 0 ;;\n\
                     esac",
                    calls.display(),
                    dir.display(),
                    dir.display(),
                ),
            );
            let _ = fs::remove_file(dir.join("bootout-seen"));
            let err_off = refused(|| off_with(answering(&fake), Some(&home), |_| false));
            assert_eq!(err_off.code, "stop_failed");
            assert!(
                err_off.message.contains(want_off),
                "{mode}: {}",
                err_off.message
            );
            assert!(
                !err_off.message.contains("was told"),
                "{mode}: {}",
                err_off.message
            );
            if mode == "unknown" {
                assert!(
                    err_off.detail.contains("bootout:") && err_off.detail.contains("print:"),
                    "{}",
                    err_off.detail
                );
            }
            assert!(plist.is_file() && copy.is_file());
            // Verify print was called once after bootout (print domain, print job, bootout, print job).
            let log = fs::read_to_string(&calls).unwrap();
            assert_eq!(log.lines().count(), 4, "{mode}: {log}");

            let _ = fs::remove_file(dir.join("bootout-seen"));
            let _ = fs::remove_file(&calls);
            let err_on = refused(|| on_with(answering(&fake), Some(&home), |_| false));
            assert_eq!(err_on.code, "stop_failed");
            assert!(
                err_on.message.contains(want_on),
                "{mode}: {}",
                err_on.message
            );
            assert!(
                !err_on.message.contains("was told"),
                "{mode}: {}",
                err_on.message
            );
            if mode == "unknown" {
                assert!(
                    err_on.detail.contains("bootout:") && err_on.detail.contains("print:"),
                    "{}",
                    err_on.detail
                );
            }
            let log = fs::read_to_string(&calls).unwrap();
            assert_eq!(log.lines().count(), 4, "{mode}: {log}");
        }

        // 2. bootout answers 0, then print stops answering during the wait loop -> never treated
        // as stopped; off keeps plist and copy.
        let print_dies = dir.join("launchctl-print-dies");
        write_stand_in(
            &print_dies,
            &format!(
                "case \"$1:$2\" in\n\
                   print:*/*/*)\n\
                     if [ -f '{0}/bootout-done' ]; then kill -9 $$; fi\n\
                     exit 0 ;;\n\
                   print:*) exit 0 ;;\n\
                   bootout:*) : > '{0}/bootout-done'; exit 0 ;;\n\
                 esac",
                dir.display(),
            ),
        );
        let _ = fs::remove_file(dir.join("bootout-done"));
        let err_off = refused(|| off_with(answering(&print_dies), Some(&home), |_| false));
        assert_eq!(err_off.code, "stop_failed");
        assert!(
            err_off.message.contains("may still be loaded"),
            "{}",
            err_off.message
        );
        assert!(plist.is_file() && copy.is_file());
        let _ = fs::remove_file(dir.join("bootout-done"));
        let err_on = refused(|| on_with(answering(&print_dies), Some(&home), |_| false));
        assert_eq!(err_on.code, "stop_failed");
        assert!(
            err_on.message.contains("may still be loaded"),
            "{}",
            err_on.message
        );

        // 3. bootstrap does not answer; the job_state check that follows says NotLoaded or Unknown.
        for (mode, want) in [
            ("not_loaded", "is not loaded"),
            ("unknown", "may be loaded"),
        ] {
            let calls = dir.join(format!("calls-boot-{mode}"));
            let fake = dir.join(format!("launchctl-boot-{mode}"));
            write_stand_in(
                &fake,
                &format!(
                    "printf '%s\\n' \"$1:$2\" >> '{1}'\n\
                     case \"$1:$2\" in\n\
                       print:*/*/*)\n\
                         if [ -f '{0}/boot-seen' ]; then\n\
                           case '{mode}' in\n\
                             not_loaded) printf 'could not find service\\n' >&2; exit 1 ;;\n\
                             unknown) kill -9 $$ ;;\n\
                           esac\n\
                         fi\n\
                         exit 1 ;;\n\
                       print:*) exit 0 ;;\n\
                       enable:*) exit 0 ;;\n\
                       bootstrap:*) : > '{0}/boot-seen'; kill -9 $$ ;;\n\
                     esac",
                    dir.display(),
                    calls.display(),
                ),
            );
            let _ = fs::remove_file(dir.join("boot-seen"));
            let err = refused(|| on_with(answering(&fake), Some(&home), |_| false));
            assert_eq!(err.code, "not_loaded");
            assert!(err.message.contains(want), "{mode}: {}", err.message);
            assert!(!err.message.contains("was told"), "{mode}: {}", err.message);
            if mode == "not_loaded" {
                assert!(
                    err.detail.contains("ended by signal 9")
                        && !err.detail.contains("could not find service"),
                    "expected bootstrap detail, got: {}",
                    err.detail
                );
            } else {
                assert!(
                    err.detail.contains("bootstrap:") && err.detail.contains("print:"),
                    "{}",
                    err.detail
                );
            }
            // print domain, print job (not loaded), enable, bootstrap, print job (once).
            let log = fs::read_to_string(&calls).unwrap();
            assert_eq!(log.lines().count(), 5, "{mode}: {log}");
        }

        // 4. enable or post-bootstrap print not answering fails cleanly.
        let enable_hang = dir.join("launchctl-enable-hang");
        write_stand_in(
            &enable_hang,
            "case \"$1:$2\" in print:*/*/*) exit 1 ;; print:*) exit 0 ;; enable:*) kill -9 $$ ;; esac",
        );
        let err = refused(|| on_with(answering(&enable_hang), Some(&home), |_| false));
        assert_eq!(err.code, "not_loaded");
        assert!(
            err.message.contains("launchd did not answer"),
            "{}",
            err.message
        );

        let confirm_hang = dir.join("launchctl-confirm-hang");
        write_stand_in(
            &confirm_hang,
            &format!(
                "case \"$1:$2\" in\n\
                   print:*/*/*)\n\
                     if [ -f '{0}/bootstrapped' ]; then kill -9 $$; fi\n\
                     exit 1 ;;\n\
                   print:*) exit 0 ;;\n\
                   enable:*) exit 0 ;;\n\
                   bootstrap:*) : > '{0}/bootstrapped'; exit 0 ;;\n\
                 esac",
                dir.display(),
            ),
        );
        let err = refused(|| on_with(answering(&confirm_hang), Some(&home), |_| false));
        assert_eq!(err.code, "not_loaded");
        assert!(err.message.contains("may be loaded"), "{}", err.message);

        // 5. Bootout limit arithmetic (20 s ExitTimeOut + 10 s margin = 30 s), `bootout` hitting
        // `bootout_limit`, and `stop` waiting across multiple polls until the job leaves.
        assert_eq!(BOOTOUT_LIMIT, Duration::from_secs(30));
        let bootout_hang = dir.join("launchctl-bootout-hang");
        write_stand_in(
            &bootout_hang,
            "case \"$1\" in bootout) exec /bin/sleep 30 ;; print) exit 0 ;; esac",
        );
        let bootout_short = Launchctl {
            bootout_limit: Duration::from_millis(200),
            ..answering(&bootout_hang)
        };
        assert!(matches!(
            stop(bootout_short, &format!("gui/501/{LABEL}")),
            Err(StopFailed::BootoutNoAnswer { bootout, print_no_answer: None })
                if bootout.contains("did not answer")
        ));
        let delayed = dir.join("launchctl-delayed");
        write_stand_in(
            &delayed,
            &format!(
                "case \"$1\" in\n\
                   bootout) echo 2 > '{0}/left'; exit 0 ;;\n\
                   print)\n\
                     n=$(cat '{0}/left')\n\
                     if [ \"$n\" -gt 0 ]; then echo $((n - 1)) > '{0}/left'; printf 'still here\\n'; exit 0; fi\n\
                     exit 1 ;;\n\
                 esac",
                dir.display(),
            ),
        );
        assert!(stop(answering(&delayed), &format!("gui/501/{LABEL}")).is_ok());
    }

    #[test]
    fn a_bootout_that_does_not_answer_succeeds_when_the_follow_up_print_finds_the_job_gone() {
        let dir = crate::common::Scratch::new("service-bootout-no-answer-gone");
        let (launchctl, home) = stand_in(&dir);
        let _watcher = watch_live(&home);
        let copy = home
            .join(crate::store::STORE_FOLDER)
            .join(BIN)
            .join(PROGRAM);
        let plist = home.join(format!("Library/LaunchAgents/{LABEL}.plist"));
        done(|| on_with(answering(&launchctl), Some(&home), |_| false));

        // bootout removes the loaded marker and then stops answering; the one follow-up print sees
        // NotLoaded and treats the job as gone.
        let calls = dir.join("calls");
        let fake = dir.join("launchctl-bootout-gone");
        write_stand_in(
            &fake,
            &format!(
                "printf '%s\\n' \"$1:$2\" >> '{1}'\n\
                 case \"$1:$2\" in\n\
                   print:*/*/*) [ -f '{0}/loaded' ] ;;\n\
                   print:*) exit 0 ;;\n\
                   bootout:*) rm -f '{0}/loaded'; kill -9 $$ ;;\n\
                   enable:*) exit 0 ;;\n\
                   bootstrap:*) cp \"$3\" '{0}/loaded' ;;\n\
                 esac",
                dir.display(),
                calls.display(),
            ),
        );

        // `on` continues past the silent bootout, reloads the job, and succeeds.
        let m = done(|| on_with(answering(&fake), Some(&home), |_| false));
        assert!(m.installed && m.loaded && m.replaced);
        assert!(dir.join("loaded").is_file());
        // print domain, print job (loaded), bootout, print job (gone), enable, bootstrap, print job (loaded).
        let log = fs::read_to_string(&calls).unwrap();
        assert_eq!(log.lines().count(), 7, "{log}");

        // `off` continues past the silent bootout, removes plist and copy, and succeeds.
        let _ = fs::remove_file(&calls);
        let m = done(|| off_with(answering(&fake), Some(&home), |_| false));
        assert!(!m.installed && !m.loaded);
        assert!(!plist.exists() && !copy.exists() && !dir.join("loaded").exists());
        // print domain, print job (loaded), bootout, print job (gone).
        let log = fs::read_to_string(&calls).unwrap();
        assert_eq!(log.lines().count(), 4, "{log}");
    }

    #[test]
    fn a_bootstrap_that_does_not_answer_succeeds_when_the_job_state_check_finds_it_loaded() {
        let dir = crate::common::Scratch::new("service-bootstrap-no-answer-loaded");
        let (_, home) = stand_in(&dir);
        let _watcher = watch_live(&home);

        // bootstrap loads the job and then stops answering; `on` goes straight to the job_state
        // check that already follows bootstrap, sees Loaded, and succeeds.
        let calls = dir.join("calls");
        let fake = dir.join("launchctl-bootstrap-loaded");
        write_stand_in(
            &fake,
            &format!(
                "printf '%s\\n' \"$1:$2\" >> '{1}'\n\
                 case \"$1:$2\" in\n\
                   print:*/*/*) [ -f '{0}/loaded' ] ;;\n\
                   print:*) exit 0 ;;\n\
                   enable:*) exit 0 ;;\n\
                   bootstrap:*) cp \"$3\" '{0}/loaded'; kill -9 $$ ;;\n\
                 esac",
                dir.display(),
                calls.display(),
            ),
        );

        let m = done(|| on_with(answering(&fake), Some(&home), |_| false));
        assert!(m.installed && m.loaded);
        assert!(dir.join("loaded").is_file());
        // print domain, print job (not loaded), enable, bootstrap, print job (once, loaded).
        let log = fs::read_to_string(&calls).unwrap();
        assert_eq!(log.lines().count(), 5, "{log}");
    }
}
