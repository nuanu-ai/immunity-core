//! Which programs the program runs, how it finds them, and the one way every tool is started
//! and waited for (`Run`). What a tool prints becomes facts about this Mac, so a program
//! planted where a lookup would find it could write any facts, and a tool that hangs, floods
//! its output or leaves a child holding its pipes open would stop a reading or a watcher.
//!
//! Tools that come with macOS are run by their absolute path and never looked up. Homebrew
//! and Tailscale are looked for only in the places their installers put them, and only a
//! regular file that may be executed is run. Nothing of the caller's environment, PATH
//! included, decides which program runs or what is found: the same Mac gives the same reading
//! whoever starts the check, and a program in the current folder or anywhere on PATH is
//! never run.
//!
//! Every tool the core starts and waits for goes through `Run`, with a time limit and byte
//! caps on the output streams it reads (`scripts/lint.sh` fails `Command::new` outside this
//! module, `src/background.rs` and tests). Standard input, standard output and standard error
//! are moved without blocking through `poll(2)`, so reading both output streams never
//! deadlocks.
//!
//! `Run` follows Go's `os/exec` model (`Cmd.Cancel` and `Cmd.WaitDelay`):
//! - Caller's process group: a tool stays in its caller's process group, never a group of its
//!   own, so outer stops (Ctrl-C, launchd stopping a job, the watcher stopping a background
//!   check) reach the tool and anything it started.
//! - Answered means exited and read to the end: `Answered` is returned only after the tool
//!   has exited and every captured output stream has reached end of file. Each turn of the
//!   wait looks for that before it looks at the clock, so a whole answer that lands as the
//!   limit runs out still counts.
//!   An output only empty for the moment (`WouldBlock`) is never end of file. If the tool
//!   exited while something still holds an output open until the limit runs out, the result
//!   is `Failed::TimedOut` with `output_held_open: true`, never `Answered` with a prefix.
//! - Failure path: on a time limit, a cap overflow, a system error, a consumer error or drop
//!   while running, the tool itself is killed (`Child::kill`), waited for within `END_MARGIN`
//!   (2 seconds), and the pipes are dropped before returning the failure. Descendants are not
//!   hunted: anything the tool left running loses its pipe reader and ends with the caller's
//!   group. Nothing else is signalled.
//! - One deadline: taken before the tool starts with `Instant::checked_add` (an
//!   unrepresentable limit is refused as `Failed::Start`, never a panic). The longest a
//!   caller of `output` or `output_with_stdin` can wait is `limit + END_MARGIN`.
//! - `Run::stream`: `limit` bounds one wait by the consumer without a byte and the final
//!   exit and stderr drain after the consumer returns, not consumer work between reads;
//!   `stdout(cap)` is enforced in `StreamReader`; once the supervisor stops the tool,
//!   `StreamReader` returns an error and never more bytes; the consumer's own error wins over
//!   a tool failure unless the consumer failed because `StreamReader` reported the stop.
//!
//! This does not protect against a process running as the owner, which can replace a tool in
//! any folder the owner can write, the Homebrew prefix included.

use crate::store::{Cause, Gap, NotRead};
use crate::unit::Unit;
use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How the reason of a reading goes on after a tool's name when the tool is not at the places
/// this version looks and the store holds what an earlier check read from it: lost sight of,
/// never "not installed". The places follow, for a person; each is also a row of what the
/// reading did not read, said by `LOOKED_FOR`.
pub const READ_BEFORE: &str =
    " was read before and is not found now at the places this version looks for it: ";

/// The word of `unread_how` for a place a tool read before was looked for and not found.
pub const LOOKED_FOR: &str = "looked_for";

/// The gap of the reading of a tool read before and not found now at `places`: not given, with
/// a row for each place, so that what is told of them never splits a name (`covered.rs`).
pub fn lost(places: &[String]) -> Gap {
    let row = |p: &String| NotRead::said(Some(Unit::whole(p)), Cause::NotGiven, LOOKED_FOR);
    Gap {
        not_read: places.iter().map(row).collect(),
        ..Gap::of(Cause::NotGiven)
    }
}

/// The system's own tools, where every Mac has them.
pub const SCUTIL: &str = "/usr/sbin/scutil";
pub const HOSTNAME: &str = "/bin/hostname";
pub const OPEN: &str = "/usr/bin/open";
pub const PS: &str = "/bin/ps";
pub const DSCL: &str = "/usr/bin/dscl";
pub const CRONTAB: &str = "/usr/bin/crontab";
pub const SECURITY: &str = "/usr/bin/security";

/// Whether `path` may be run: a regular file, after following links, with an execute bit.
pub fn runnable(path: &Path) -> io::Result<bool> {
    use std::os::unix::fs::PermissionsExt;
    let m = std::fs::metadata(path)?;
    Ok(m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// What looking for a program found.
#[derive(Debug, PartialEq)]
pub struct Found {
    /// The program to run, by the path it was found at.
    pub at: Option<PathBuf>,
    /// Folders macOS asks permission for that a place to look led into, not looked into.
    pub guarded: Vec<PathBuf>,
    /// Places that could not be looked at for a reason other than `NotFound`, with the system's
    /// reason and error number when it gave one.
    pub failed: Vec<(PathBuf, String, Option<i32>)>,
}

/// Why a place could not be looked at, with the system's error number when it gave one.
pub type NotLooked = (String, Option<i32>);

fn not_looked(path: &Path, why: &str, errno: Option<i32>) -> NotLooked {
    (format!("cannot look at {}: {why}", path.display()), errno)
}

impl Found {
    /// The program, or `None` when every place it was looked for in has none. A place that could
    /// not be looked at is no proof of that and fails the lookup, unless the program was found.
    pub fn told(self) -> Result<Option<PathBuf>, NotLooked> {
        match (self.at, self.failed.first()) {
            (None, Some((path, why, errno))) => Err(not_looked(path, why, *errno)),
            (at, _) => Ok(at),
        }
    }
}

/// The program at the one place a person gave: `None` when no regular file is there, and why
/// when the place could not be looked at.
pub fn given(path: &Path) -> Result<Option<PathBuf>, NotLooked> {
    match std::fs::metadata(path) {
        Ok(m) => Ok(m.is_file().then(|| path.to_path_buf())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(not_looked(path, &e.to_string(), e.raw_os_error())),
    }
}

/// The first runnable program among `known`. A place that leads into a folder macOS asks
/// permission for, whatever name leads there, is not looked into: it is named in `guarded`.
/// A place that cannot be looked at for any reason other than `NotFound` is named in `failed`.
/// `homes` are the home folder's names.
pub fn find(known: &[PathBuf], homes: &[&Path]) -> Found {
    find_with(known, homes, runnable)
}

fn find_with(
    known: &[PathBuf],
    homes: &[&Path],
    check: impl Fn(&Path) -> io::Result<bool>,
) -> Found {
    let mut guarded = Vec::new();
    let mut failed = Vec::new();
    for candidate in known.iter().cloned() {
        match crate::guarded::real(&candidate, homes) {
            crate::guarded::Real::At(real) => match check(&real) {
                Ok(true) => {
                    return Found {
                        at: Some(candidate),
                        guarded,
                        failed,
                    };
                }
                Ok(false) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => failed.push((candidate, e.to_string(), e.raw_os_error())),
            },
            crate::guarded::Real::Guarded(g) if !guarded.contains(&g) => guarded.push(g),
            crate::guarded::Real::Guarded(_) => {}
            crate::guarded::Real::Failed(e) if e.kind() == io::ErrorKind::NotFound => {}
            crate::guarded::Real::Failed(e) => {
                failed.push((candidate, e.to_string(), e.raw_os_error()));
            }
        }
    }
    Found {
        at: None,
        guarded,
        failed,
    }
}

/// How often the wait loop wakes to check whether a tool has exited when a child it left
/// still holds a pipe open. Normal tools close their pipes on exit and wake `poll(2)` at once.
const POLL_SLICE: Duration = Duration::from_millis(20);
/// Wait step when all pipes are already closed or null and the tool is still finishing exit.
const CLOSED_SLICE: Duration = Duration::from_millis(5);
/// Most bytes read per `poll` turn from one pipe, so neither stream nor a timeout is starved.
const READ_CHUNK: usize = 16 * 1024;
/// Fixed margin past `limit` for ending and reaping the tool.
/// The longest a caller of `output` / `output_with_stdin` can wait is `limit + END_MARGIN`.
pub(crate) const END_MARGIN: Duration = Duration::from_secs(2);

/// Which output stream of a tool passed its byte cap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    Stdout,
    Stderr,
}

impl std::fmt::Display for Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Stream::Stdout => f.write_str("standard output"),
            Stream::Stderr => f.write_str("standard error"),
        }
    }
}

pub const SHORT: usize = 80;

/// The first line of a tool's error, cut short.
pub fn short(stderr: &str) -> String {
    let Some(first) = stderr.lines().map(str::trim).find(|l| !l.is_empty()) else {
        return "no reason given".to_string();
    };
    match first.char_indices().nth(SHORT) {
        Some((i, _)) => format!("{}…", &first[..i]),
        None => first.to_string(),
    }
}

/// What a tool that ran to exit answered. A tool ended by a signal is `Failed::Signaled`.
#[derive(Debug)]
pub struct Answered {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// Whether every given stdin byte was written (always true when no stdin was given).
    pub stdin_written: bool,
}

/// Why a tool did not answer.
#[derive(Debug)]
pub enum Failed {
    /// The tool could not be started.
    Start(io::Error),
    /// The tool did not finish within its time limit and was stopped.
    /// `output_held_open` is true when the tool itself exited but something still held an output
    /// open until the limit ran out.
    TimedOut {
        limit: Duration,
        output_held_open: bool,
    },
    /// The tool wrote more than `cap` bytes to `stream` and was stopped.
    Over { stream: Stream, cap: u64 },
    /// The tool was ended by this signal.
    Signaled(i32),
    /// Waiting on or reading from the tool failed with a system error.
    Io(io::Error),
}

impl Failed {
    /// The system's error number, when the system refused to start or wait for the tool.
    pub fn errno(&self) -> Option<i32> {
        match self {
            Failed::Start(e) | Failed::Io(e) => e.raw_os_error(),
            _ => None,
        }
    }
}

impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Failed::Start(e) => write!(f, "could not be started: {e}"),
            Failed::TimedOut {
                limit,
                output_held_open: false,
            } => write!(f, "did not answer in {}", duration_words(*limit)),
            Failed::TimedOut {
                limit,
                output_held_open: true,
            } => write!(
                f,
                "exited, but its output was still held open after {}",
                duration_words(*limit)
            ),
            Failed::Over { stream, cap } => {
                write!(f, "{stream} exceeded the cap of {cap} bytes")
            }
            Failed::Signaled(sig) => write!(f, "ended by signal {sig}"),
            Failed::Io(e) => write!(f, "could not be waited for: {e}"),
        }
    }
}

impl std::error::Error for Failed {}

fn duration_words(d: Duration) -> String {
    if d.as_secs() > 0 {
        format!("{} seconds", d.as_secs())
    } else {
        format!("{} ms", d.as_millis())
    }
}

/// What a streaming tool answered once its stdout consumer and the tool itself both finished.
#[derive(Debug)]
pub struct Streamed<T> {
    pub value: T,
    pub status: ExitStatus,
    pub stderr: Vec<u8>,
}

/// Why a streaming tool did not finish cleanly.
#[derive(Debug)]
pub enum StreamFailed<E> {
    Tool(Failed),
    Consumer(E),
}

/// One bounded invocation of an external tool. Every tool stays in its caller's process group
/// with a time limit; each output stream is `/dev/null` unless capped by `stdout` or `stderr`.
pub struct Run {
    command: Command,
    limit: Duration,
    stdout_cap: Option<u64>,
    stderr_cap: Option<u64>,
}

impl Run {
    /// Prepare to run `program` for at most `limit`.
    pub fn new(program: impl AsRef<OsStr>, limit: Duration) -> Self {
        Self {
            command: Command::new(program),
            limit,
            stdout_cap: None,
            stderr_cap: None,
        }
    }

    pub fn arg(&mut self, arg: impl AsRef<OsStr>) -> &mut Self {
        self.command.arg(arg);
        self
    }

    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.command.args(args);
        self
    }

    pub fn env(&mut self, key: impl AsRef<OsStr>, value: impl AsRef<OsStr>) -> &mut Self {
        self.command.env(key, value);
        self
    }

    pub fn envs<I, K, V>(&mut self, vars: I) -> &mut Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<OsStr>,
        V: AsRef<OsStr>,
    {
        self.command.envs(vars);
        self
    }

    pub fn env_clear(&mut self) -> &mut Self {
        self.command.env_clear();
        self
    }

    pub fn current_dir(&mut self, dir: impl AsRef<Path>) -> &mut Self {
        self.command.current_dir(dir);
        self
    }

    /// Capture standard output, stopping the tool if it writes more than `cap` bytes.
    pub fn stdout(&mut self, cap: u64) -> &mut Self {
        self.stdout_cap = Some(cap);
        self
    }

    /// Capture standard error, stopping the tool if it writes more than `cap` bytes.
    pub fn stderr(&mut self, cap: u64) -> &mut Self {
        self.stderr_cap = Some(cap);
        self
    }

    /// Start the tool with `/dev/null` on standard input and wait up to `limit`.
    pub fn output(&mut self) -> Result<Answered, Failed> {
        self.output_with_stdin(None)
    }

    /// Start the tool, feed `input` on standard input if given, and wait up to `limit`.
    pub fn output_with_stdin(&mut self, input: Option<&[u8]>) -> Result<Answered, Failed> {
        let deadline = deadline_for(self.limit)?;
        let input = input.filter(|b| !b.is_empty());
        self.command
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(if self.stdout_cap.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stderr(if self.stderr_cap.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            });
        let mut child = self.command.spawn().map_err(Failed::Start)?;
        let mut stdin_pipe = child.stdin.take();
        let mut stdout_pipe = child.stdout.take();
        let mut stderr_pipe = child.stderr.take();
        let mut guard = ChildGuard::new(child);
        if let Some(p) = &stdin_pipe {
            set_nonblocking(p.as_raw_fd()).map_err(Failed::Io)?;
        }
        if let Some(p) = &stdout_pipe {
            set_nonblocking(p.as_raw_fd()).map_err(Failed::Io)?;
        }
        if let Some(p) = &stderr_pipe {
            set_nonblocking(p.as_raw_fd()).map_err(Failed::Io)?;
        }

        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let mut stdin_pos = 0usize;
        let mut stdin_written = input.is_none();

        loop {
            let status = match guard.try_wait() {
                Ok(status) => status,
                Err(e) => {
                    guard.kill_and_wait();
                    return Err(Failed::Io(e));
                }
            };

            if let Some(status) = status
                && stdout_pipe.is_none()
                && stderr_pipe.is_none()
            {
                return classify(status, stdout_buf, stderr_buf, stdin_written);
            }

            let now = Instant::now();
            if now >= deadline {
                guard.kill_and_wait();
                return Err(Failed::TimedOut {
                    limit: self.limit,
                    output_held_open: status.is_some(),
                });
            }
            let slice = deadline.saturating_duration_since(now).min(POLL_SLICE);

            let mut fds = [libc::pollfd {
                fd: 0,
                events: 0,
                revents: 0,
            }; 3];
            let mut nfds = 0usize;
            let (mut in_idx, mut out_idx, mut err_idx) = (None, None, None);
            if let Some(p) = &stdin_pipe {
                in_idx = Some(nfds);
                fds[nfds] = libc::pollfd {
                    fd: p.as_raw_fd(),
                    events: libc::POLLOUT,
                    revents: 0,
                };
                nfds += 1;
            }
            if let Some(p) = &stdout_pipe {
                out_idx = Some(nfds);
                fds[nfds] = libc::pollfd {
                    fd: p.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                nfds += 1;
            }
            if let Some(p) = &stderr_pipe {
                err_idx = Some(nfds);
                fds[nfds] = libc::pollfd {
                    fd: p.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                nfds += 1;
            }

            if nfds == 0 {
                std::thread::sleep(slice.min(CLOSED_SLICE));
                continue;
            }
            if let Err(e) = poll_fds(&mut fds[..nfds], slice) {
                guard.kill_and_wait();
                return Err(Failed::Io(e));
            }

            if let Some(idx) = in_idx
                && fds[idx].revents != 0
                && let (Some(bytes), Some(pipe)) = (input, stdin_pipe.as_mut())
            {
                match write_once(pipe, &bytes[stdin_pos..]) {
                    WriteOutcome::Wrote(n) => {
                        stdin_pos += n;
                        if stdin_pos == bytes.len() {
                            stdin_pipe = None;
                            stdin_written = true;
                        }
                    }
                    WriteOutcome::Again => {}
                    WriteOutcome::Closed => stdin_pipe = None,
                    WriteOutcome::Err(e) => {
                        guard.kill_and_wait();
                        return Err(Failed::Io(e));
                    }
                }
            }

            if let Some(idx) = out_idx
                && fds[idx].revents != 0
                && let Some(pipe) = stdout_pipe.as_mut()
            {
                let cap = self.stdout_cap.unwrap_or(0);
                match read_once(pipe, &mut stdout_buf, cap) {
                    ReadOutcome::Read | ReadOutcome::WouldBlock => {}
                    ReadOutcome::Eof => stdout_pipe = None,
                    ReadOutcome::Over => {
                        guard.kill_and_wait();
                        return Err(Failed::Over {
                            stream: Stream::Stdout,
                            cap,
                        });
                    }
                    ReadOutcome::Err(e) => {
                        guard.kill_and_wait();
                        return Err(Failed::Io(e));
                    }
                }
            }

            if let Some(idx) = err_idx
                && fds[idx].revents != 0
                && let Some(pipe) = stderr_pipe.as_mut()
            {
                let cap = self.stderr_cap.unwrap_or(0);
                match read_once(pipe, &mut stderr_buf, cap) {
                    ReadOutcome::Read | ReadOutcome::WouldBlock => {}
                    ReadOutcome::Eof => stderr_pipe = None,
                    ReadOutcome::Over => {
                        guard.kill_and_wait();
                        return Err(Failed::Over {
                            stream: Stream::Stderr,
                            cap,
                        });
                    }
                    ReadOutcome::Err(e) => {
                        guard.kill_and_wait();
                        return Err(Failed::Io(e));
                    }
                }
            }
        }
    }

    /// Start the tool and pass its standard output to `consume` as a `Read` stream while
    /// enforcing the per-wait limit, optional stdout cap, bounded stderr, and failure-path
    /// stop of the tool. The answer covers what the consumer read, so a consumer that needs
    /// the whole output reads to end of file, as the vulnerability feed's does.
    pub fn stream<T, E>(
        &mut self,
        consume: impl FnOnce(StreamReader) -> Result<T, E>,
    ) -> Result<Streamed<T>, StreamFailed<E>> {
        let _ = deadline_for(self.limit).map_err(StreamFailed::Tool)?;
        self.command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(if self.stderr_cap.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            });
        let mut child = self
            .command
            .spawn()
            .map_err(|e| StreamFailed::Tool(Failed::Start(e)))?;
        let stdout_pipe = child.stdout.take().expect("stdout is piped for streaming");
        let stderr_pipe = child.stderr.take();
        let guard = ChildGuard::new(child);
        set_nonblocking(stdout_pipe.as_raw_fd()).map_err(|e| StreamFailed::Tool(Failed::Io(e)))?;
        if let Some(p) = &stderr_pipe {
            set_nonblocking(p.as_raw_fd()).map_err(|e| StreamFailed::Tool(Failed::Io(e)))?;
        }

        let limit = self.limit;
        let stdout_cap = self.stdout_cap;
        let stderr_cap = self.stderr_cap;
        let control = Arc::new(StreamControl {
            consumer: AtomicU8::new(CONSUMER_RUNNING),
            stopped: AtomicBool::new(false),
            stdout_over: AtomicBool::new(false),
            reader_saw_stop: AtomicBool::new(false),
            waiting_since: Mutex::new(None),
        });
        let reader = StreamReader {
            pipe: stdout_pipe,
            control: Arc::clone(&control),
            stdout_cap,
            stdout_read: 0,
        };
        let sup_control = Arc::clone(&control);

        let (consumed, supervised) = std::thread::scope(|scope| {
            let supervisor = scope.spawn(move || {
                supervise_stream(
                    guard,
                    stderr_pipe,
                    stdout_cap,
                    stderr_cap,
                    limit,
                    &sup_control,
                )
            });
            let mut guard = AbortOnDrop(&control, true);
            let consumed = consume(reader);
            if consumed.is_ok() {
                guard.1 = false;
                control.consumer.store(CONSUMER_DONE, Ordering::Release);
            }
            drop(guard);
            let supervised = supervisor
                .join()
                .unwrap_or(SupervisorOutcome::Failed(Failed::Io(io::Error::other(
                    "stream supervisor panicked",
                ))));
            (consumed, supervised)
        });

        match supervised {
            SupervisorOutcome::Failed(f) => match consumed {
                Err(e) if !control.reader_saw_stop.load(Ordering::Acquire) => {
                    Err(StreamFailed::Consumer(e))
                }
                _ => Err(StreamFailed::Tool(f)),
            },
            SupervisorOutcome::Aborted => match consumed {
                Err(e) => Err(StreamFailed::Consumer(e)),
                Ok(_) => Err(StreamFailed::Tool(Failed::Io(io::Error::other(
                    "stream aborted unexpectedly",
                )))),
            },
            SupervisorOutcome::Exited(status, stderr) => {
                let value = consumed.map_err(StreamFailed::Consumer)?;
                if let Some(sig) = status.signal() {
                    return Err(StreamFailed::Tool(Failed::Signaled(sig)));
                }
                Ok(Streamed {
                    value,
                    status,
                    stderr,
                })
            }
        }
    }
}

const CONSUMER_RUNNING: u8 = 0;
const CONSUMER_DONE: u8 = 1;
const CONSUMER_ABORT: u8 = 2;

struct StreamControl {
    consumer: AtomicU8,
    stopped: AtomicBool,
    stdout_over: AtomicBool,
    reader_saw_stop: AtomicBool,
    waiting_since: Mutex<Option<Instant>>,
}

struct WaitGuard<'a>(&'a Mutex<Option<Instant>>);

impl<'a> WaitGuard<'a> {
    fn start(slot: &'a Mutex<Option<Instant>>) -> Self {
        *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
        Self(slot)
    }
}

impl Drop for WaitGuard<'_> {
    fn drop(&mut self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

struct AbortOnDrop<'a>(&'a StreamControl, bool);

impl Drop for AbortOnDrop<'_> {
    fn drop(&mut self) {
        if self.1 {
            self.0.consumer.store(CONSUMER_ABORT, Ordering::Release);
        }
    }
}

enum SupervisorOutcome {
    Exited(ExitStatus, Vec<u8>),
    Failed(Failed),
    Aborted,
}

fn supervise_stream(
    mut guard: ChildGuard,
    mut stderr_pipe: Option<std::process::ChildStderr>,
    stdout_cap: Option<u64>,
    stderr_cap: Option<u64>,
    limit: Duration,
    control: &StreamControl,
) -> SupervisorOutcome {
    let mut stderr_buf = Vec::new();
    let mut finish_deadline: Option<Instant> = None;

    let stop = |control: &StreamControl, guard: &mut ChildGuard, outcome: SupervisorOutcome| {
        control.stopped.store(true, Ordering::Release);
        guard.kill_and_wait();
        outcome
    };

    loop {
        if control.stdout_over.load(Ordering::Acquire) {
            return stop(
                control,
                &mut guard,
                SupervisorOutcome::Failed(Failed::Over {
                    stream: Stream::Stdout,
                    cap: stdout_cap.unwrap_or(0),
                }),
            );
        }
        let consumer_state = control.consumer.load(Ordering::Acquire);
        if consumer_state == CONSUMER_ABORT {
            return stop(control, &mut guard, SupervisorOutcome::Aborted);
        }
        let consumer_done = consumer_state == CONSUMER_DONE;

        let status = match guard.try_wait() {
            Ok(status) => status,
            Err(e) => {
                return stop(
                    control,
                    &mut guard,
                    SupervisorOutcome::Failed(Failed::Io(e)),
                );
            }
        };

        if consumer_done
            && let Some(status) = status
            && stderr_pipe.is_none()
        {
            return SupervisorOutcome::Exited(status, stderr_buf);
        }

        let active_deadline = if consumer_done {
            Some(*finish_deadline.get_or_insert_with(|| {
                Instant::now()
                    .checked_add(limit)
                    .unwrap_or_else(Instant::now)
            }))
        } else {
            control
                .waiting_since
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .map(|since| since.checked_add(limit).unwrap_or_else(Instant::now))
        };

        let now = Instant::now();
        if let Some(deadline) = active_deadline
            && now >= deadline
        {
            return stop(
                control,
                &mut guard,
                SupervisorOutcome::Failed(Failed::TimedOut {
                    limit,
                    output_held_open: status.is_some(),
                }),
            );
        }

        let slice = match active_deadline {
            Some(deadline) => deadline.saturating_duration_since(now).min(POLL_SLICE),
            None => POLL_SLICE,
        };

        if let Some(pipe) = stderr_pipe.as_mut() {
            let mut fds = [libc::pollfd {
                fd: pipe.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            }];
            if let Err(e) = poll_fds(&mut fds, slice) {
                return stop(
                    control,
                    &mut guard,
                    SupervisorOutcome::Failed(Failed::Io(e)),
                );
            }
            if fds[0].revents != 0 {
                let cap = stderr_cap.unwrap_or(0);
                match read_once(pipe, &mut stderr_buf, cap) {
                    ReadOutcome::Read | ReadOutcome::WouldBlock => {}
                    ReadOutcome::Eof => stderr_pipe = None,
                    ReadOutcome::Over => {
                        return stop(
                            control,
                            &mut guard,
                            SupervisorOutcome::Failed(Failed::Over {
                                stream: Stream::Stderr,
                                cap,
                            }),
                        );
                    }
                    ReadOutcome::Err(e) => {
                        return stop(
                            control,
                            &mut guard,
                            SupervisorOutcome::Failed(Failed::Io(e)),
                        );
                    }
                }
            }
        } else {
            std::thread::sleep(slice.min(CLOSED_SLICE));
        }
    }
}

/// Non-blocking reader over a streamed tool's stdout. Marks when it is waiting for bytes so
/// the supervisor can bound tool silence without counting consumer work between reads, enforces
/// any `stdout(cap)`, and returns an error (never more bytes) once the supervisor stops the
/// tool.
pub struct StreamReader {
    pipe: std::process::ChildStdout,
    control: Arc<StreamControl>,
    stdout_cap: Option<u64>,
    stdout_read: u64,
}

impl StreamReader {
    fn stopped_err(&self) -> io::Error {
        self.control.reader_saw_stop.store(true, Ordering::Release);
        io::Error::other("tool was stopped")
    }
}

impl Read for StreamReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.control.stopped.load(Ordering::Acquire) {
            return Err(self.stopped_err());
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let mut wait: Option<WaitGuard<'_>> = None;
        loop {
            if self.control.stopped.load(Ordering::Acquire) {
                return Err(self.stopped_err());
            }
            match read_chunk(&mut self.pipe, buf) {
                Ok(Some(n)) => {
                    if self.control.stopped.load(Ordering::Acquire) {
                        return Err(self.stopped_err());
                    }
                    self.stdout_read = self.stdout_read.saturating_add(n as u64);
                    if let Some(cap) = self.stdout_cap
                        && self.stdout_read > cap
                    {
                        self.control.stdout_over.store(true, Ordering::Release);
                        self.control.stopped.store(true, Ordering::Release);
                        return Err(self.stopped_err());
                    }
                    return Ok(n);
                }
                Ok(None) => {
                    if wait.is_none() {
                        wait = Some(WaitGuard::start(&self.control.waiting_since));
                    }
                    let mut pfd = [libc::pollfd {
                        fd: self.pipe.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    }];
                    poll_fds(&mut pfd, POLL_SLICE)?;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

fn deadline_for(limit: Duration) -> Result<Instant, Failed> {
    Instant::now().checked_add(limit).ok_or_else(|| {
        Failed::Start(io::Error::new(
            io::ErrorKind::InvalidInput,
            "time limit is too large",
        ))
    })
}

/// Polls `try_reap` every `CLOSED_SLICE` until it reports done or `margin` elapses.
fn wait_bounded(margin: Duration, mut try_reap: impl FnMut() -> bool) -> bool {
    let end = Instant::now()
        .checked_add(margin)
        .unwrap_or_else(Instant::now);
    loop {
        if try_reap() {
            return true;
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return false;
        }
        std::thread::sleep(left.min(CLOSED_SLICE));
    }
}

enum ChildState {
    Running(Child),
    Exited(ExitStatus),
    Stopped,
}

/// A spawned tool, killed and reaped within `END_MARGIN` if stopped or dropped while running.
struct ChildGuard(ChildState);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(ChildState::Running(child))
    }

    fn status(&self) -> Option<ExitStatus> {
        match self.0 {
            ChildState::Exited(status) => Some(status),
            ChildState::Running(_) | ChildState::Stopped => None,
        }
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if let ChildState::Running(child) = &mut self.0
            && let Some(status) = child.try_wait()?
        {
            self.0 = ChildState::Exited(status);
        }
        Ok(self.status())
    }

    fn kill_and_wait(&mut self) {
        let ChildState::Running(mut child) = std::mem::replace(&mut self.0, ChildState::Stopped)
        else {
            return;
        };
        let _ = child.kill();
        wait_bounded(END_MARGIN, || !matches!(child.try_wait(), Ok(None)));
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

fn classify(
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdin_written: bool,
) -> Result<Answered, Failed> {
    if let Some(sig) = status.signal() {
        return Err(Failed::Signaled(sig));
    }
    Ok(Answered {
        status,
        stdout,
        stderr,
        stdin_written,
    })
}

fn set_nonblocking(fd: std::os::fd::RawFd) -> io::Result<()> {
    // SAFETY: fcntl F_GETFL/F_SETFL on an open pipe descriptor owned by this process.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn poll_fds(fds: &mut [libc::pollfd], timeout: Duration) -> io::Result<()> {
    let ms = timeout.as_millis().clamp(1, i32::MAX as u128) as i32;
    // SAFETY: `fds` is a valid slice of initialized pollfd entries for the duration of the call.
    let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            return Ok(());
        }
        return Err(err);
    }
    Ok(())
}

enum WriteOutcome {
    Wrote(usize),
    Again,
    Closed,
    Err(io::Error),
}

fn write_once(pipe: &mut impl Write, bytes: &[u8]) -> WriteOutcome {
    match pipe.write(bytes) {
        Ok(0) => WriteOutcome::Closed,
        Ok(n) => WriteOutcome::Wrote(n),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) =>
        {
            WriteOutcome::Again
        }
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => WriteOutcome::Closed,
        Err(e) => WriteOutcome::Err(e),
    }
}

/// Non-blocking single read: retries `Interrupted`, returns `Ok(None)` on `WouldBlock`.
fn read_chunk(pipe: &mut impl Read, buf: &mut [u8]) -> io::Result<Option<usize>> {
    loop {
        match pipe.read(buf) {
            Ok(n) => return Ok(Some(n)),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(None),
            Err(e) => return Err(e),
        }
    }
}

enum ReadOutcome {
    Read,
    WouldBlock,
    Eof,
    Over,
    Err(io::Error),
}

fn read_once(pipe: &mut impl Read, buf: &mut Vec<u8>, cap: u64) -> ReadOutcome {
    let limit = cap.saturating_add(1);
    let left = limit.saturating_sub(buf.len() as u64);
    let want = (left as usize).min(READ_CHUNK);
    let mut tmp = [0u8; READ_CHUNK];
    match read_chunk(pipe, &mut tmp[..want]) {
        Ok(Some(0)) => ReadOutcome::Eof,
        Ok(Some(n)) => {
            buf.extend_from_slice(&tmp[..n]);
            if buf.len() as u64 > cap {
                ReadOutcome::Over
            } else {
                ReadOutcome::Read
            }
        }
        Ok(None) => ReadOutcome::WouldBlock,
        Err(e) => ReadOutcome::Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A file at `path` with these permissions.
    fn file(path: &Path, mode: u32) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn only_a_runnable_file_at_a_known_place_is_taken() {
        // What a found tool prints is stored as facts about this Mac: a folder or a file that
        // may not be run is passed over for the next place.
        let base = crate::common::Scratch::at(
            std::env::temp_dir().join(format!("immunity-tools-{}", std::process::id())),
        );
        file(&base.join("not-executable/tool"), 0o644);
        std::fs::create_dir_all(base.join("folder/tool")).unwrap();
        file(&base.join("known/tool"), 0o755);
        let known = [
            base.join("not-executable/tool"),
            base.join("folder/tool"),
            base.join("known/tool"),
        ];
        let found = find(&known, &[&base]);
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(found.at, Some(base.join("known/tool")));
    }

    #[test]
    fn a_known_place_in_a_folder_macos_asks_permission_for_is_not_looked_into_whatever_name_leads_there()
     {
        // A run the app starts must not make macOS ask the owner for his Documents because a
        // place to look leads there, directly or through a link.
        let base = crate::common::Scratch::at(
            std::env::temp_dir().join(format!("immunity-tools-guarded-{}", std::process::id())),
        );
        file(&base.join("Documents/bin/tool"), 0o755);
        std::os::unix::fs::symlink(base.join("Documents/bin"), base.join("bin")).unwrap();
        let known = [base.join("bin/tool"), base.join("Documents/bin/tool")];
        let real = std::fs::canonicalize(&base).unwrap();
        let found = find(&known, &[&base, &real]);
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(
            found,
            Found {
                at: None,
                guarded: vec![base.join("Documents")],
                failed: Vec::new(),
            }
        );
    }

    #[test]
    fn an_unsearchable_parent_is_recorded_as_failed_not_absent() {
        let dir = crate::common::Scratch::new("tools-unsearchable");
        let locked = dir.join("locked");
        file(&locked.join("tool"), 0o755);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();

        let known = [locked.join("tool"), dir.join("missing/tool")];
        let found = find(&known, &[&dir]);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(found.at, None);
        assert!(found.guarded.is_empty());
        assert_eq!(found.failed.len(), 1);
        assert_eq!(found.failed[0].0, locked.join("tool"));
        assert_eq!(found.failed[0].2, Some(libc::EACCES));
        assert!(matches!(found.told(), Err((_, Some(libc::EACCES)))));
    }

    #[test]
    fn a_program_found_after_a_place_that_could_not_be_looked_at_is_the_one_to_run() {
        let dir = crate::common::Scratch::new("tools-found-after");
        let (shut, tool) = (dir.join("shut/tool"), dir.join("bin/tool"));
        file(&shut, 0o755);
        file(&tool, 0o755);
        let mode = |m| {
            let of = std::fs::Permissions::from_mode(m);
            std::fs::set_permissions(dir.join("shut"), of).unwrap();
        };
        mode(0o000);
        let found = find(&[shut, tool.clone()], &[&dir]).told();
        mode(0o755);
        assert_eq!(found, Ok(Some(tool)));
        assert_eq!(find(&[dir.join("none")], &[&dir]).told(), Ok(None));
    }

    #[test]
    fn an_error_other_than_not_found_when_checking_a_resolved_tool_is_a_failed_lookup_never_absence()
     {
        // Between resolving a candidate path and checking whether it is runnable, only NotFound
        // counts as absence; any other I/O error is recorded as failed.
        let dir = crate::common::Scratch::new("tools-resolved-error");
        let gone = dir.join("gone/tool");
        let broken = dir.join("broken/tool");
        file(&gone, 0o755);
        file(&broken, 0o755);
        let gone_real = std::fs::canonicalize(&gone).unwrap();
        let broken_real = std::fs::canonicalize(&broken).unwrap();

        let found = find_with(&[gone.clone(), broken.clone()], &[&dir], |real| {
            if real == gone_real {
                Err(io::Error::from_raw_os_error(libc::ENOENT))
            } else if real == broken_real {
                Err(io::Error::from_raw_os_error(libc::EIO))
            } else {
                Ok(false)
            }
        });

        assert_eq!(found.at, None);
        assert!(found.guarded.is_empty());
        assert_eq!(found.failed.len(), 1, "{:?}", found.failed);
        assert_eq!(found.failed[0].0, broken);
        assert_eq!(found.failed[0].2, Some(libc::EIO));
    }

    #[test]
    fn the_systems_own_tools_are_named_by_paths_every_mac_has() {
        // A system tool found through PATH could be any program named like it.
        for tool in [SCUTIL, HOSTNAME, OPEN, PS, crate::threats::CURL] {
            assert!(
                Path::new(tool).is_absolute() && runnable(Path::new(tool)).is_ok_and(|ok| ok),
                "{tool}"
            );
        }
    }

    /// An executable shell script in `dir` named `name`.
    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// Creates a FIFO-backed `PipeWatch` and a script whose own process holds the FIFO open
    /// (signalling 'R'), then runs `body`, so `expect_eof` observes when the tool itself exits.
    fn watched_script(dir: &Path, name: &str, body: &str) -> (PathBuf, PipeWatch) {
        let pipe = PipeWatch::new(dir.join(format!("{name}.fifo")));
        let full = format!("exec 3>'{}'; printf 'R' >&3\n{body}", pipe.path().display());
        (script(dir, name, &full), pipe)
    }

    /// Creates a FIFO-backed `PipeWatch` and a script that starts a short-lived background child
    /// holding stdout and the FIFO open for 4 s (self-ending, well past the 1 s limits of the tests that use it, so a slow machine does not change what they see), waits until it is ready, then
    /// runs `tail`.
    fn held_script(dir: &Path, name: &str, tail: &str) -> (PathBuf, PipeWatch) {
        let pipe = PipeWatch::new(dir.join(format!("{name}.fifo")));
        let ready = dir.join(format!("{name}.ready"));
        let body = format!(
            "(exec 3>'{}'; printf 'R' >&3; : > '{}'; exec /bin/sleep 4) &\n\
             while [ ! -f '{}' ]; do /bin/sleep 0.01; done\n\
             {tail}",
            pipe.path().display(),
            ready.display(),
            ready.display(),
        );
        (script(dir, name, &body), pipe)
    }

    /// A named pipe used to observe whether a child process started and whether it is still
    /// running or exited, without ever sending a signal to any PID.
    struct PipeWatch {
        path: PathBuf,
        reader: std::fs::File,
        keep_open: Option<std::fs::File>,
    }

    impl PipeWatch {
        fn new(path: PathBuf) -> Self {
            use std::{ffi::CString, os::unix::ffi::OsStrExt, os::unix::fs::OpenOptionsExt};
            let cpath = CString::new(path.as_os_str().as_bytes()).unwrap();
            // SAFETY: valid NUL-terminated path for mkfifo.
            assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);
            let open = |rd| {
                std::fs::OpenOptions::new()
                    .read(rd)
                    .write(!rd)
                    .custom_flags(libc::O_NONBLOCK)
                    .open(&path)
                    .unwrap()
            };
            let (reader, keep_open) = (open(true), Some(open(false)));
            Self {
                path,
                reader,
                keep_open,
            }
        }

        fn path(&self) -> &Path {
            &self.path
        }

        fn poll_read(&mut self, buf: &mut [u8], limit: Duration, why: &str) -> usize {
            let end = Instant::now() + limit;
            loop {
                match self.reader.read(buf) {
                    Ok(n) => return n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < end, "{why}");
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => panic!("test pipe read failed: {e}"),
                }
            }
        }

        fn expect_byte(&mut self, expected: u8, limit: Duration) {
            let mut b = [0u8; 1];
            let n = self.poll_read(
                &mut b,
                limit,
                &format!(
                    "timed out waiting for {expected:?} on {}",
                    self.path.display()
                ),
            );
            assert_eq!(n, 1, "test pipe reached EOF before {expected:?}");
            assert_eq!(b[0], expected);
            self.keep_open = None;
        }

        fn expect_eof(&mut self, limit: Duration) {
            if self.keep_open.is_some() {
                self.expect_byte(b'R', limit);
            }
            let mut buf = [0u8; 16];
            while self.poll_read(&mut buf, limit, "child holding test pipe did not exit") > 0 {}
        }
    }

    fn assert_over(err: &Failed, stream: Stream, cap: u64) {
        assert!(
            matches!(err, Failed::Over { stream: s, cap: c } if *s == stream && *c == cap),
            "{err:?}"
        );
    }

    fn assert_timed_out(err: &Failed, limit: Duration, held: bool) {
        assert!(
            matches!(
                err,
                Failed::TimedOut { limit: d, output_held_open: h } if *d == limit && *h == held
            ),
            "{err:?}"
        );
    }

    #[test]
    fn a_tool_that_answers_in_time_gives_its_exit_status_and_both_outputs() {
        let dir = crate::common::Scratch::new("tools-answers");
        let tool = script(
            &dir,
            "echo-both",
            "printf 'out:%s:%s' \"$1\" \"$VAL\"; printf 'err:%s' \"$(pwd)\" >&2; exit \"$2\"",
        );
        let real_dir = dir.canonicalize().unwrap();
        let out = Run::new(&tool, Duration::from_secs(5))
            .env_clear()
            .env("VAL", "ok")
            .envs([("UNUSED", "1")])
            .current_dir(&real_dir)
            .args(["hi", "0"])
            .stdout(64)
            .stderr(256)
            .output()
            .unwrap();
        assert!(out.status.success());
        assert!(out.stdin_written);
        assert_eq!(out.stdout, b"out:hi:ok");
        assert_eq!(out.stderr, format!("err:{}", real_dir.display()).as_bytes());

        // Non-zero exit code is still an answer, not a start/signal failure.
        let out = Run::new(&tool, Duration::from_secs(5))
            .args(["fail", "7"])
            .stdout(64)
            .stderr(256)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(7));

        // Exact cap boundary succeeds (cap bytes is within cap; cap + 1 is over).
        let exact = script(&dir, "exact", "printf 'four'");
        let out = Run::new(&exact, Duration::from_secs(5))
            .stdout(4)
            .output()
            .unwrap();
        assert_eq!(out.stdout, b"four");
        let err = Run::new(&exact, Duration::from_secs(5))
            .stdout(3)
            .output()
            .unwrap_err();
        assert_over(&err, Stream::Stdout, 3);

        // Stdin larger than the kernel pipe buffer (128 KiB) echoed back to stdout without deadlock.
        let cat = script(&dir, "cat", "exec /bin/cat");
        let payload = vec![b'a'; 128 * 1024];
        let out = Run::new(&cat, Duration::from_secs(5))
            .stdout(256 * 1024)
            .output_with_stdin(Some(&payload))
            .unwrap();
        assert!(out.status.success());
        assert!(out.stdin_written);
        assert_eq!(out.stdout, payload);

        // Empty stdin works and marks stdin_written true.
        let out = Run::new(&cat, Duration::from_secs(5))
            .stdout(64)
            .output_with_stdin(Some(b""))
            .unwrap();
        assert!(out.status.success());
        assert!(out.stdin_written);
        assert!(out.stdout.is_empty());
    }

    #[test]
    fn a_tool_started_by_run_is_in_its_callers_process_group() {
        let dir = crate::common::Scratch::new("tools-caller-pgid");
        let tool = script(&dir, "pgid", "exec /bin/ps -o pgid= -p $$");
        // SAFETY: getpgrp has no preconditions and cannot fail.
        let caller_pgid = unsafe { libc::getpgrp() };

        let out = Run::new(&tool, Duration::from_secs(5))
            .stdout(64)
            .output()
            .unwrap();
        assert!(out.status.success());
        let tool_pgid: libc::pid_t = String::from_utf8(out.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(tool_pgid, caller_pgid);

        let streamed = Run::new(&tool, Duration::from_secs(5))
            .stream(read_all)
            .unwrap();
        assert!(streamed.status.success());
        let streamed_pgid: libc::pid_t = String::from_utf8(streamed.value)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(streamed_pgid, caller_pgid);
    }

    #[test]
    fn a_tool_that_never_answers_is_stopped_within_the_limit() {
        let dir = crate::common::Scratch::new("tools-timeout");
        let (hang, mut pipe) = watched_script(&dir, "hang", "exec /bin/sleep 5");
        let limit = Duration::from_secs(1);
        let start = Instant::now();
        let err = Run::new(&hang, limit)
            .stdout(64)
            .stderr(64)
            .output()
            .unwrap_err();
        let elapsed = start.elapsed();
        assert_timed_out(&err, limit, false);
        assert!(elapsed >= limit, "returned before limit: {elapsed:?}");
        assert!(
            elapsed < limit + END_MARGIN,
            "took too long to stop hung tool: {elapsed:?}"
        );
        assert_eq!(err.to_string(), "did not answer in 1 seconds");
        assert_eq!(err.errno(), None);
        assert_eq!(
            Failed::TimedOut {
                limit: Duration::from_millis(250),
                output_held_open: false,
            }
            .to_string(),
            "did not answer in 250 ms"
        );
        pipe.expect_eof(Duration::from_secs(3));
    }

    #[test]
    fn a_tool_that_floods_stdout_or_stderr_stops_at_the_cap() {
        let dir = crate::common::Scratch::new("tools-flood");
        let (flood_out, mut pipe) = watched_script(
            &dir,
            "flood-out",
            "/usr/bin/head -c 262144 /dev/zero; exec /bin/sleep 5",
        );
        let err = Run::new(&flood_out, Duration::from_secs(5))
            .stdout(4096)
            .stderr(4096)
            .output()
            .unwrap_err();
        assert_over(&err, Stream::Stdout, 4096);
        assert_eq!(
            err.to_string(),
            "standard output exceeded the cap of 4096 bytes"
        );
        pipe.expect_eof(Duration::from_secs(3));

        let flood_err = script(
            &dir,
            "flood-err",
            "/usr/bin/head -c 262144 /dev/zero >&2; exec /bin/sleep 5",
        );
        let err = Run::new(&flood_err, Duration::from_secs(5))
            .stdout(4096)
            .stderr(4096)
            .output()
            .unwrap_err();
        assert_over(&err, Stream::Stderr, 4096);
        assert_eq!(
            err.to_string(),
            "standard error exceeded the cap of 4096 bytes"
        );

        // Both stdout and stderr larger than a pipe buffer (128 KiB each) read without deadlock.
        let both = script(
            &dir,
            "both",
            "/usr/bin/head -c 131072 /dev/zero >&2; /usr/bin/head -c 131072 /dev/zero",
        );
        let out = Run::new(&both, Duration::from_secs(5))
            .stdout(256 * 1024)
            .stderr(256 * 1024)
            .output()
            .unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout.len(), 131_072);
        assert_eq!(out.stderr.len(), 131_072);
    }

    #[test]
    fn a_wrapper_that_prints_a_prefix_leaves_a_writer_and_exits_zero_is_a_failure_not_an_answer() {
        let dir = crate::common::Scratch::new("tools-prefix-held");
        // Wrapper prints a valid prefix, leaves a short-lived child holding stdout open past the
        // limit, and exits 0. `WouldBlock` must not be taken as EOF; this fails as output held
        // open without waiting for the child.
        let (wrapper, mut pipe) = held_script(&dir, "wrapper", "printf 'valid-prefix'; exit 0");
        let limit = Duration::from_secs(1);
        let start = Instant::now();
        let err = Run::new(&wrapper, limit)
            .stdout(64)
            .stderr(64)
            .output()
            .unwrap_err();
        assert_timed_out(&err, limit, true);
        assert!(
            err.to_string().contains("output was still held open"),
            "{err}"
        );
        assert!(start.elapsed() < limit + END_MARGIN);
        pipe.expect_eof(Duration::from_secs(10));

        // By contrast, a wrapper that hands the rest of stdout to a child that finishes within
        // the limit returns the complete output from both.
        let handoff = script(
            &dir,
            "handoff",
            "printf 'prefix:'; (/bin/sleep 0.1; printf 'suffix') & exit 0",
        );
        let out = Run::new(&handoff, Duration::from_secs(3))
            .stdout(64)
            .output()
            .unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, b"prefix:suffix");
    }

    #[test]
    fn an_unrepresentable_time_limit_is_refused_without_panicking_and_wait_bounded_honors_its_margin()
     {
        let err = Run::new("/usr/bin/true", Duration::MAX)
            .output()
            .unwrap_err();
        assert!(matches!(
            err,
            Failed::Start(ref e) if e.kind() == io::ErrorKind::InvalidInput
        ));
        let err = Run::new("/usr/bin/true", Duration::MAX)
            .stream(|_| Ok::<_, ()>(()))
            .unwrap_err();
        assert!(matches!(
            err,
            StreamFailed::Tool(Failed::Start(ref e)) if e.kind() == io::ErrorKind::InvalidInput
        ));

        let mut tries = 0;
        assert!(wait_bounded(Duration::from_secs(1), || {
            tries += 1;
            tries >= 2
        }));
        assert_eq!(tries, 2);

        let start = Instant::now();
        assert!(!wait_bounded(Duration::from_millis(30), || false));
        assert!(start.elapsed() >= Duration::from_millis(25));
    }

    #[test]
    fn a_tool_that_cannot_start_ends_by_signal_or_closes_stdin_early_is_told_apart() {
        let dir = crate::common::Scratch::new("tools-outcomes");
        let err = Run::new(dir.join("missing-tool"), Duration::from_secs(5))
            .output()
            .unwrap_err();
        assert!(matches!(err, Failed::Start(_)), "{err:?}");
        assert_eq!(err.errno(), Some(libc::ENOENT));
        assert!(err.to_string().starts_with("could not be started:"));

        let killer = script(&dir, "killer", "kill -9 $$");
        let err = Run::new(&killer, Duration::from_secs(5))
            .stdout(64)
            .output()
            .unwrap_err();
        assert!(matches!(err, Failed::Signaled(libc::SIGKILL)), "{err:?}");
        assert_eq!(
            err.to_string(),
            format!("ended by signal {}", libc::SIGKILL)
        );
        assert_eq!(err.errno(), None);

        // Tool exits without reading stdin -> BrokenPipe sets stdin_written = false cleanly.
        let ignore_in = script(&dir, "ignore-in", "exit 0");
        let big = vec![b'x'; 256 * 1024];
        let out = Run::new(&ignore_in, Duration::from_secs(5))
            .stdout(64)
            .output_with_stdin(Some(&big))
            .unwrap();
        assert!(out.status.success());
        assert!(!out.stdin_written);
    }

    fn read_all(mut r: StreamReader) -> io::Result<Vec<u8>> {
        let mut out = Vec::new();
        r.read_to_end(&mut out)?;
        Ok(out)
    }

    fn tool_err<E: std::fmt::Debug>(err: StreamFailed<E>) -> Failed {
        match err {
            StreamFailed::Tool(f) => f,
            other => panic!("expected tool error, got: {other:?}"),
        }
    }

    #[test]
    fn a_streamed_tool_enforces_stdout_and_stderr_caps_and_reports_signals() {
        let dir = crate::common::Scratch::new("tools-stream-caps");

        let ok_tool = script(&dir, "ok", "printf 'stream-data'; printf 'warn' >&2");
        let res = Run::new(&ok_tool, Duration::from_secs(5))
            .stdout(11)
            .stderr(64)
            .stream(read_all)
            .unwrap();
        assert!(res.status.success() && res.value == b"stream-data" && res.stderr == b"warn");

        let (out_flood, mut out_pipe) =
            watched_script(&dir, "out-flood", "printf '0123456789X'; exec /bin/sleep 5");
        let f = tool_err(
            Run::new(&out_flood, Duration::from_secs(5))
                .stdout(10)
                .stderr(64)
                .stream(read_all)
                .unwrap_err(),
        );
        assert_over(&f, Stream::Stdout, 10);
        out_pipe.expect_eof(Duration::from_secs(3));

        let err_flood = script(
            &dir,
            "err-flood",
            "/usr/bin/head -c 262144 /dev/zero >&2; exec /bin/sleep 5",
        );
        let f = tool_err(
            Run::new(&err_flood, Duration::from_secs(5))
                .stderr(4096)
                .stream(read_all)
                .unwrap_err(),
        );
        assert_over(&f, Stream::Stderr, 4096);

        let sig_tool = script(&dir, "sig", "kill -9 $$");
        let f = tool_err(
            Run::new(&sig_tool, Duration::from_secs(5))
                .stderr(64)
                .stream(read_all)
                .unwrap_err(),
        );
        assert!(matches!(f, Failed::Signaled(libc::SIGKILL)));
    }

    #[test]
    fn a_stream_consumer_error_wins_over_tool_failure_and_aborts_the_tool() {
        let dir = crate::common::Scratch::new("tools-stream-consumer-err");

        let (abort_tool, mut pipe) =
            watched_script(&dir, "abort", "printf 'first'; exec /bin/sleep 5");
        let err = Run::new(&abort_tool, Duration::from_secs(5))
            .stderr(64)
            .stream(|mut r| -> Result<(), &'static str> {
                let mut b = [0u8; 5];
                r.read_exact(&mut b).unwrap();
                assert_eq!(&b, b"first");
                Err("stopped early")
            })
            .unwrap_err();
        assert!(matches!(err, StreamFailed::Consumer("stopped early")));
        pipe.expect_eof(Duration::from_secs(3));

        // Consumer's own store error wins even when the tool has already failed on stderr cap.
        // The tool floods only once the consumer has read its record (the `go` file), and the
        // FIFO EOF proves the supervisor stopped the tool before the consumer returns.
        let go = dir.join("both-fail.go");
        let (both_fail, mut both_pipe) = watched_script(
            &dir,
            "both-fail",
            &format!(
                "printf 'rec1'; while [ ! -f '{}' ]; do /bin/sleep 0.01; done; \
                 /usr/bin/head -c 262144 /dev/zero >&2; exec /bin/sleep 5",
                go.display()
            ),
        );
        let err = Run::new(&both_fail, Duration::from_secs(5))
            .stderr(4096)
            .stream(|mut r| -> Result<(), &'static str> {
                let mut b = [0u8; 4];
                r.read_exact(&mut b).unwrap();
                assert_eq!(&b, b"rec1");
                std::fs::write(&go, b"").unwrap();
                both_pipe.expect_eof(Duration::from_secs(3));
                // Consumer hits its own store error without calling read() again.
                Err("store error")
            })
            .unwrap_err();
        assert!(
            matches!(err, StreamFailed::Consumer("store error")),
            "expected consumer error to win, got: {err:?}"
        );
    }

    #[test]
    fn a_stream_whose_consumer_is_slow_between_reads_succeeds_and_a_silent_tool_is_ended() {
        let dir = crate::common::Scratch::new("tools-stream-wait");

        // Consumer sleeps 1.2 s between reads while the per-wait limit is 1 s: total time
        // exceeds the limit, yet each wait for bytes from the tool is brief, so it succeeds.
        let steady = script(
            &dir,
            "steady",
            "printf 'part1'; /bin/sleep 0.02; printf 'part2'",
        );
        let res = Run::new(&steady, Duration::from_secs(1))
            .stderr(64)
            .stream(|mut r| -> Result<Vec<u8>, io::Error> {
                let mut out = Vec::new();
                let mut buf = [0u8; 5];
                r.read_exact(&mut buf)?;
                out.extend_from_slice(&buf);
                std::thread::sleep(Duration::from_millis(1200));
                r.read_exact(&mut buf)?;
                out.extend_from_slice(&buf);
                assert_eq!(r.read(&mut buf)?, 0);
                Ok(out)
            })
            .unwrap();
        assert!(res.status.success());
        assert_eq!(res.value, b"part1part2");

        // A tool that goes silent while the consumer waits is ended at the limit.
        let (silent, mut hang_pipe) =
            watched_script(&dir, "silent", "printf 'start'; exec /bin/sleep 5");
        // The per-wait clock starts when the consumer needs bytes. Wait for the
        // child to start before reading, so process startup cannot look like silence.
        let ready = Duration::from_secs(5);
        let limit = Duration::from_secs(1);
        let mut start = None;
        let f = tool_err(
            Run::new(&silent, limit)
                .stderr(64)
                .stream(|mut r| {
                    hang_pipe.expect_byte(b'R', ready);
                    let mut prefix = [0; 5];
                    r.read_exact(&mut prefix)?;
                    assert_eq!(&prefix, b"start");
                    start = Some(Instant::now());
                    read_all(r)
                })
                .unwrap_err(),
        );
        assert!(start.unwrap().elapsed() < limit + END_MARGIN);
        assert_timed_out(&f, limit, false);
        hang_pipe.expect_eof(Duration::from_secs(3));

        // A wrapper in a stream that prints a prefix, leaves a short-lived child holding stdout
        // open and exits 0 fails with output_held_open: true instead of returning EOF.
        let (held, mut held_pipe) = held_script(&dir, "stream-held", "printf 'prefix'; exit 0");
        let f = tool_err(
            Run::new(&held, limit)
                .stderr(64)
                .stream(|r| {
                    held_pipe.expect_byte(b'R', ready);
                    read_all(r)
                })
                .unwrap_err(),
        );
        assert_timed_out(&f, limit, true);
        held_pipe.expect_eof(Duration::from_secs(10));

        // After stdout EOF, a tool that keeps running or leaves stderr open past `limit` is ended.
        let (after_eof, mut after_pipe) = watched_script(
            &dir,
            "after-eof",
            "printf 'done'; exec >&- 2>&-; exec /bin/sleep 5",
        );
        let mut start = None;
        let f = tool_err(
            Run::new(&after_eof, limit)
                .stderr(64)
                .stream(|r| -> io::Result<()> {
                    after_pipe.expect_byte(b'R', ready);
                    assert_eq!(read_all(r)?, b"done");
                    start = Some(Instant::now());
                    Ok(())
                })
                .unwrap_err(),
        );
        assert!(start.unwrap().elapsed() < limit + END_MARGIN);
        assert_timed_out(&f, limit, false);
        after_pipe.expect_eof(Duration::from_secs(3));

        let (err_held, mut err_pipe) = held_script(&dir, "err-held", "printf 'done'; exit 0");
        let f = tool_err(
            Run::new(&err_held, limit)
                .stderr(64)
                .stream(|mut r| -> io::Result<()> {
                    err_pipe.expect_byte(b'R', ready);
                    let mut b = [0u8; 4];
                    r.read_exact(&mut b)?;
                    assert_eq!(&b, b"done");
                    Ok(())
                })
                .unwrap_err(),
        );
        assert_timed_out(&f, limit, true);
        err_pipe.expect_eof(Duration::from_secs(10));
    }

    #[test]
    fn stream_reader_gives_no_bytes_after_the_supervisor_ends_the_tool() {
        let dir = crate::common::Scratch::new("tools-stream-no-bytes-after-stop");
        let mut tool_pipe = PipeWatch::new(dir.join("tool.fifo"));
        let mut child_pipe = PipeWatch::new(dir.join("child.fifo"));
        let ready = dir.join("ready");
        // A short-lived child writes bytes into stdout before the tool floods stderr past the
        // cap, then survives the tool's kill for 1 s (self-ending). Waiting for tool_pipe EOF
        // proves the supervisor has stopped the tool while stdout holds unread bytes;
        // StreamReader must return an error and never those bytes.
        let leaky = script(
            &dir,
            "leaky",
            &format!(
                "(exec 2>/dev/null; exec 4>'{}'; printf 'leaked'; printf 'R' >&4; : > '{}'; exec /bin/sleep 1) &\n\
                 while [ ! -f '{}' ]; do /bin/sleep 0.01; done\n\
                 exec 3>'{}'; printf 'R' >&3\n\
                 /usr/bin/head -c 262144 /dev/zero >&2\n\
                 exec /bin/sleep 5",
                child_pipe.path().display(),
                ready.display(),
                ready.display(),
                tool_pipe.path().display(),
            ),
        );
        let err = Run::new(&leaky, Duration::from_secs(5))
            .stderr(4096)
            .stream(|mut r| -> Result<(), io::Error> {
                tool_pipe.expect_eof(Duration::from_secs(3));
                child_pipe.expect_byte(b'R', Duration::from_secs(3));
                let mut buf = [0u8; 64];
                for _ in 0..5 {
                    let res = r.read(&mut buf);
                    assert!(
                        res.is_err(),
                        "StreamReader returned bytes after tool stop: {res:?}"
                    );
                }
                Err(io::Error::other("saw stop"))
            })
            .unwrap_err();
        let StreamFailed::Tool(f) = err else {
            panic!("{err:?}")
        };
        assert_over(&f, Stream::Stderr, 4096);
        child_pipe.expect_eof(Duration::from_secs(3));
    }

    #[test]
    fn dropping_a_running_child_guard_stops_and_reaps_the_tool() {
        let dir = crate::common::Scratch::new("tools-drop-guard");
        let (hang, mut pipe) = watched_script(&dir, "hang", "exec /bin/sleep 5");
        let mut cmd = Command::new(&hang);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = cmd.spawn().unwrap();
        let pid = child.id() as libc::pid_t;
        let guard = ChildGuard::new(child);
        pipe.expect_byte(b'R', Duration::from_secs(3));
        drop(guard);
        pipe.expect_eof(Duration::from_secs(3));
        // The child must already be reaped when `drop(guard)` returns, leaving no zombie.
        let mut status: libc::c_int = 0;
        // SAFETY: waitpid with WNOHANG only checks our own direct child and sends no signal.
        let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        assert_eq!(rc, -1, "dropped ChildGuard left child unreaped");
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
    }

    #[test]
    fn read_once_handles_interrupted_wouldblock_eof_errors_and_caps() {
        use std::collections::VecDeque;

        struct FakePipe(VecDeque<io::Result<Vec<u8>>>);

        impl Read for FakePipe {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                match self.0.pop_front() {
                    None => Ok(0),
                    Some(Ok(bytes)) => {
                        let n = bytes.len().min(buf.len());
                        buf[..n].copy_from_slice(&bytes[..n]);
                        Ok(n)
                    }
                    Some(Err(e)) => Err(e),
                }
            }
        }

        use ReadOutcome as R;
        use io::ErrorKind::{BrokenPipe, Interrupted, WouldBlock};
        let mut pipe = FakePipe(VecDeque::from([
            Err(io::Error::from(Interrupted)),
            Ok(b"ab".to_vec()),
            Err(io::Error::from(WouldBlock)),
            Ok(b"cd".to_vec()),
        ]));
        let mut buf = Vec::new();
        assert!(matches!(read_once(&mut pipe, &mut buf, 4), R::Read));
        assert!(matches!(read_once(&mut pipe, &mut buf, 4), R::WouldBlock));
        assert!(matches!(read_once(&mut pipe, &mut buf, 4), R::Read));
        assert!(matches!(read_once(&mut pipe, &mut buf, 4), R::Eof));
        assert_eq!(buf, b"abcd");

        let eio = || io::Error::from_raw_os_error(libc::EIO);
        let mut failing = FakePipe(VecDeque::from([Err(eio())]));
        let mut buf = Vec::new();
        assert!(
            matches!(read_once(&mut failing, &mut buf, 16), R::Err(e) if e.raw_os_error() == Some(libc::EIO))
        );

        let mut over = FakePipe(VecDeque::from([Ok(b"abc".to_vec()), Ok(b"de".to_vec())]));
        let mut buf = Vec::new();
        assert!(matches!(read_once(&mut over, &mut buf, 4), R::Read));
        assert!(matches!(read_once(&mut over, &mut buf, 4), R::Over));

        // read_chunk retries Interrupted, yields None on WouldBlock, and propagates real errors.
        let mut cp = FakePipe(VecDeque::from([
            Err(io::Error::from(Interrupted)),
            Ok(b"hi".to_vec()),
            Err(io::Error::from(WouldBlock)),
            Err(eio()),
        ]));
        let mut b = [0u8; 4];
        assert_eq!(read_chunk(&mut cp, &mut b).unwrap(), Some(2));
        assert_eq!(read_chunk(&mut cp, &mut b).unwrap(), None);
        assert_eq!(
            read_chunk(&mut cp, &mut b).unwrap_err().raw_os_error(),
            Some(libc::EIO)
        );

        // write_once handles Interrupted, WouldBlock, BrokenPipe, Ok(0), and real errors.
        struct FakeWriter(VecDeque<io::Result<usize>>);
        impl Write for FakeWriter {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                self.0.pop_front().unwrap()
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut w = FakeWriter(VecDeque::from([
            Err(io::Error::from(Interrupted)),
            Err(io::Error::from(WouldBlock)),
            Ok(2),
            Err(io::Error::from(BrokenPipe)),
            Ok(0),
            Err(eio()),
        ]));
        assert!(matches!(write_once(&mut w, b"ab"), WriteOutcome::Again));
        assert!(matches!(write_once(&mut w, b"ab"), WriteOutcome::Again));
        assert!(matches!(write_once(&mut w, b"ab"), WriteOutcome::Wrote(2)));
        assert!(matches!(write_once(&mut w, b"ab"), WriteOutcome::Closed));
        assert!(matches!(write_once(&mut w, b"ab"), WriteOutcome::Closed));
        assert!(
            matches!(write_once(&mut w, b"ab"), WriteOutcome::Err(e) if e.raw_os_error() == Some(libc::EIO))
        );
    }
}
