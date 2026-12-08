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
//! Every tool the core starts and waits for runs in its own process group (`process_group(0)`),
//! with a time limit and byte caps on the output streams it reads (`scripts/lint.sh` fails
//! `Command::new` outside this module, `src/background.rs` and tests). Standard input,
//! standard output and standard error are moved without blocking through `poll(2)`, so reading
//! both output streams never deadlocks.
//!
//! Rules kept by `Run`:
//! - Answered means exited and read to the end: `Answered` is returned only after the tool has
//!   exited and every captured output stream has reached end of file inside the limit.
//!   `WouldBlock` is never treated as end of file. If something the tool left still holds an
//!   output open when the limit expires, the result is `Failed::TimedOut` with
//!   `output_held_open: true`, never `Answered` with a partial prefix.
//! - Nothing is signalled on a good answer: once the tool has exited and its captured outputs
//!   have ended, the child is reaped without sending any signal. Signals are sent only on
//!   failure paths (timeout, cap overflow, system error, or drop while running).
//! - On a failure path while the direct child is not yet reaped, `Child::kill()` is sent to
//!   the direct child first (so a tool that left its process group is still stopped) and
//!   `SIGKILL` is sent to its original process group second, then the child is reaped.
//! - No signal without a child known to be waiting: if `waitid(2)` reports `ECHILD`, the child
//!   is marked gone and unregistered, and nothing is signalled.
//! - One deadline: taken before the tool starts with `Instant::checked_add` (a limit too large
//!   to add is refused as `Failed::Start`, never a panic). Every wait and read of `output` /
//!   `output_with_stdin` is measured against that deadline. The longest a caller can wait is
//!   `limit + END_MARGIN` (`END_MARGIN` = 2 seconds for ending and reaping).
//! - `Run::stream`: `limit` bounds a single wait by the consumer without a byte (and the final
//!   exit and stderr drain after the consumer returns), not the consumer's own work between
//!   reads; `stdout(cap)` is enforced when set; once the supervisor stops the tool,
//!   `StreamReader` returns an error and never more bytes; the consumer's own error wins over
//!   a tool failure unless the consumer failed because `StreamReader` reported the stop.
//! - Active tool process groups are kept in a set under one lock (added at start, removed
//!   before the leader is reaped) so `background::supervise` stops every running tool group
//!   before ending its own, without ever signalling a group after its leader was reaped.
//!
//! This does not protect against a process running as the owner, which can replace a tool in
//! any folder the owner can write, the Homebrew prefix included.

use crate::baseline::Unit;
use crate::store::{Cause, Gap, NotRead};
use std::ffi::OsStr;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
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

/// Whether `path` may be run: a regular file, after following links, with an execute bit.
pub fn runnable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// What looking for a program found.
#[derive(Debug, PartialEq)]
pub struct Found {
    /// The program to run, by the path it was found at.
    pub at: Option<PathBuf>,
    /// Folders macOS asks permission for that a place to look led into, not looked into.
    pub guarded: Vec<PathBuf>,
}

/// The first runnable program among `known`. A place that leads into a folder macOS asks
/// permission for, whatever name leads there, is not looked into: it is named in `guarded`.
/// `homes` are the home folder's names.
pub fn find(known: &[PathBuf], homes: &[&Path]) -> Found {
    let mut guarded = Vec::new();
    for candidate in known.iter().cloned() {
        match crate::guarded::real(&candidate, homes) {
            crate::guarded::Real::At(real) if runnable(&real) => {
                return Found {
                    at: Some(candidate),
                    guarded,
                };
            }
            crate::guarded::Real::Guarded(g) if !guarded.contains(&g) => guarded.push(g),
            _ => {}
        }
    }
    Found { at: None, guarded }
}

/// How often the wait loop wakes to check whether a tool has exited when a child it left
/// still holds a pipe open. Normal tools close their pipes on exit and wake `poll(2)` at once.
const POLL_SLICE: Duration = Duration::from_millis(20);
/// Wait step when all pipes are already closed or null and the tool is still finishing exit.
const CLOSED_SLICE: Duration = Duration::from_millis(5);
/// Most bytes read per `poll` turn from one pipe, so neither stream nor a timeout is starved.
const READ_CHUNK: usize = 16 * 1024;
/// Fixed margin past `limit` for ending the tool and its group and reaping the direct child.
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
    /// The tool did not finish within its time limit and its process group was stopped.
    /// `output_held_open` is true when the tool itself exited but something still held an output
    /// open until the limit ran out.
    TimedOut {
        limit: Duration,
        output_held_open: bool,
    },
    /// The tool wrote more than `cap` bytes to `stream` and its process group was stopped.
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

/// One bounded invocation of an external tool. Every tool runs in its own process group with a
/// time limit; each output stream is `/dev/null` unless capped by `stdout` or `stderr`.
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
        let mut group = ChildGroup::spawn(&mut self.command)?;
        let mut stdin_pipe = group.child.stdin.take();
        let mut stdout_pipe = group.child.stdout.take();
        let mut stderr_pipe = group.child.stderr.take();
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
        let mut child_exited = false;

        loop {
            if !child_exited {
                match group.poll_exited() {
                    Ok(true) => child_exited = true,
                    Ok(false) => {}
                    Err(e) => {
                        group.kill_and_wait();
                        return Err(Failed::Io(e));
                    }
                }
            }

            if child_exited && stdout_pipe.is_none() && stderr_pipe.is_none() {
                let status = group.reap().map_err(Failed::Io)?;
                return classify(status, stdout_buf, stderr_buf, stdin_written);
            }

            let now = Instant::now();
            if now >= deadline {
                group.kill_and_wait();
                return Err(Failed::TimedOut {
                    limit: self.limit,
                    output_held_open: child_exited,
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
                group.kill_and_wait();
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
                        group.kill_and_wait();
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
                        group.kill_and_wait();
                        return Err(Failed::Over {
                            stream: Stream::Stdout,
                            cap,
                        });
                    }
                    ReadOutcome::Err(e) => {
                        group.kill_and_wait();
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
                        group.kill_and_wait();
                        return Err(Failed::Over {
                            stream: Stream::Stderr,
                            cap,
                        });
                    }
                    ReadOutcome::Err(e) => {
                        group.kill_and_wait();
                        return Err(Failed::Io(e));
                    }
                }
            }
        }
    }

    /// Start the tool and pass its standard output to `consume` as a `Read` stream while
    /// enforcing the per-wait limit, optional stdout cap, bounded stderr, and failure-path
    /// process-group cleanup.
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
        let mut group = ChildGroup::spawn(&mut self.command).map_err(StreamFailed::Tool)?;
        let stdout_pipe = group
            .child
            .stdout
            .take()
            .expect("stdout is piped for streaming");
        let stderr_pipe = group.child.stderr.take();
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
                    group,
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
    mut group: ChildGroup,
    mut stderr_pipe: Option<std::process::ChildStderr>,
    stdout_cap: Option<u64>,
    stderr_cap: Option<u64>,
    limit: Duration,
    control: &StreamControl,
) -> SupervisorOutcome {
    let mut stderr_buf = Vec::new();
    let mut child_exited = false;
    let mut finish_deadline: Option<Instant> = None;

    let stop = |control: &StreamControl, group: &mut ChildGroup, outcome: SupervisorOutcome| {
        control.stopped.store(true, Ordering::Release);
        group.kill_and_wait();
        outcome
    };

    loop {
        if control.stdout_over.load(Ordering::Acquire) {
            return stop(
                control,
                &mut group,
                SupervisorOutcome::Failed(Failed::Over {
                    stream: Stream::Stdout,
                    cap: stdout_cap.unwrap_or(0),
                }),
            );
        }
        let consumer_state = control.consumer.load(Ordering::Acquire);
        if consumer_state == CONSUMER_ABORT {
            return stop(control, &mut group, SupervisorOutcome::Aborted);
        }
        let consumer_done = consumer_state == CONSUMER_DONE;

        if !child_exited {
            match group.poll_exited() {
                Ok(true) => child_exited = true,
                Ok(false) => {}
                Err(e) => {
                    return stop(
                        control,
                        &mut group,
                        SupervisorOutcome::Failed(Failed::Io(e)),
                    );
                }
            }
        }

        if consumer_done && child_exited && stderr_pipe.is_none() {
            return match group.reap() {
                Ok(status) => SupervisorOutcome::Exited(status, stderr_buf),
                Err(e) => {
                    control.stopped.store(true, Ordering::Release);
                    SupervisorOutcome::Failed(Failed::Io(e))
                }
            };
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
                &mut group,
                SupervisorOutcome::Failed(Failed::TimedOut {
                    limit,
                    output_held_open: child_exited,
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
                    &mut group,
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
                            &mut group,
                            SupervisorOutcome::Failed(Failed::Over {
                                stream: Stream::Stderr,
                                cap,
                            }),
                        );
                    }
                    ReadOutcome::Err(e) => {
                        return stop(
                            control,
                            &mut group,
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

/// Process groups of currently running tools whose leaders have not yet been reaped.
/// Entries are added at spawn and removed before reaping under this lock, so
/// `stop_active_groups_and` never signals a group after its leader was reaped.
static ACTIVE_GROUPS: Mutex<Vec<libc::pid_t>> = Mutex::new(Vec::new());

fn active_groups() -> MutexGuard<'static, Vec<libc::pid_t>> {
    ACTIVE_GROUPS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Stops every active tool's direct child and process group while holding `ACTIVE_GROUPS`,
/// then runs `after` under the same lock. Used by `background::supervise` before ending its
/// own process group so no tool survives a stopped background check.
pub(crate) fn stop_active_groups_and(after: impl FnOnce()) {
    let groups = active_groups();
    for &pgid in groups.iter() {
        // SAFETY: every pgid in ACTIVE_GROUPS belongs to an unreaped direct child started
        // with process_group(0), and holding the lock keeps any leader from being reaped.
        unsafe {
            libc::kill(pgid, libc::SIGKILL);
            libc::kill(-pgid, libc::SIGKILL);
        }
    }
    after();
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

/// A child running as leader of its own process group, stopped and reaped on failure or drop.
struct ChildGroup {
    child: Child,
    pgid: libc::pid_t,
    reaped: bool,
    registered: bool,
}

impl ChildGroup {
    fn spawn(command: &mut Command) -> Result<Self, Failed> {
        command.process_group(0);
        let mut groups = active_groups();
        let child = command.spawn().map_err(Failed::Start)?;
        let pgid = child.id() as libc::pid_t;
        groups.push(pgid);
        Ok(Self {
            child,
            pgid,
            reaped: false,
            registered: true,
        })
    }

    fn unregister(&mut self) {
        if self.registered {
            let mut groups = active_groups();
            if let Some(pos) = groups.iter().position(|&p| p == self.pgid) {
                groups.swap_remove(pos);
            }
            self.registered = false;
        }
    }

    /// Checks without blocking whether the direct child has exited, keeping it unreaped
    /// (`WNOWAIT`) so its PID stays reserved until either a good-answer reap or a failure-path
    /// kill. On `ECHILD`, marks the child gone and unregisters its group so nothing is signalled.
    fn poll_exited(&mut self) -> io::Result<bool> {
        if self.reaped {
            return Ok(true);
        }
        // SAFETY: initialized siginfo_t written by waitid. WNOWAIT keeps the child's pid
        // reserved until we either reap it on a good answer or stop its group on failure.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                self.child.id(),
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if rc == -1 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                return Ok(false);
            }
            if err.raw_os_error() == Some(libc::ECHILD) {
                self.unregister();
                self.reaped = true;
            }
            return Err(err);
        }
        // SAFETY: waitid succeeded; si_pid is 0 when WNOHANG found no exited child.
        Ok(unsafe { info.si_pid() } != 0)
    }

    /// Reaps an already-exited direct child without sending any signal.
    fn reap(&mut self) -> io::Result<ExitStatus> {
        self.unregister();
        let status = self.child.wait();
        self.reaped = true;
        status
    }

    /// Ends the direct child first (in case it moved to another process group), then its
    /// original process group while the leader's PID is still reserved, then reaps the child
    /// within `END_MARGIN`.
    fn kill_and_wait(&mut self) {
        if self.reaped {
            return;
        }
        let _ = self.child.kill();
        // SAFETY: this unreaped child heads the private group made by process_group(0),
        // so its pid is reserved in the process table and cannot have been reused.
        unsafe { libc::kill(-self.pgid, libc::SIGKILL) };
        self.unregister();
        wait_bounded(END_MARGIN, || !matches!(self.child.try_wait(), Ok(None)));
        self.reaped = true;
    }
}

impl Drop for ChildGroup {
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
    loop {
        match pipe.read(&mut tmp[..want]) {
            Ok(0) => return ReadOutcome::Eof,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                return if buf.len() as u64 > cap {
                    ReadOutcome::Over
                } else {
                    ReadOutcome::Read
                };
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return ReadOutcome::WouldBlock,
            Err(e) => return ReadOutcome::Err(e),
        }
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
                guarded: vec![base.join("Documents")]
            }
        );
    }

    #[test]
    fn every_place_a_tool_read_before_was_looked_for_is_given_never_only_a_first_three() {
        // Tailscale alone is looked for at four places: the item's words do not name them, so
        // a first three would leave one unsaid.
        use crate::covered::{EXAMPLES, Example, TOOL_LOST, Uncovered};
        let places = crate::tailnet::places(Path::new("/Users/example"));
        let mut lost = Uncovered::new(&TOOL_LOST, 1);
        lost.examples = places.iter().map(Example::named).collect();
        assert!(places.len() > EXAMPLES);
        assert_eq!(lost.examples(), lost.examples.as_slice());
    }

    #[test]
    fn the_systems_own_tools_are_named_by_paths_every_mac_has() {
        // A system tool found through PATH could be any program named like it.
        for tool in [SCUTIL, HOSTNAME, OPEN, PS, crate::threats::CURL] {
            assert!(
                Path::new(tool).is_absolute() && runnable(Path::new(tool)),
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

    /// Creates a FIFO-backed `PipeWatch` and a script that starts a background child holding the
    /// FIFO open (signalling 'R' and sleeping 5 s), waits until it is ready, then runs `tail`.
    fn bg_script(dir: &Path, name: &str, tail: &str) -> (PathBuf, PipeWatch) {
        let pipe = PipeWatch::new(dir.join(format!("{name}.fifo")));
        let ready = dir.join(format!("{name}.ready"));
        let body = format!(
            "(exec 3>'{}'; printf 'R' >&3; : > '{}'; exec /bin/sleep 5) &\n\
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
                &format!("timed out waiting for {expected:?}"),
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
    fn a_tool_that_never_answers_is_stopped_with_its_children_within_the_limit() {
        let dir = crate::common::Scratch::new("tools-timeout");
        let mut pipe = PipeWatch::new(dir.join("hang.fifo"));
        let hang = script(
            &dir,
            "hang",
            &format!(
                "(exec 3>'{}'; printf 'R' >&3; exec /bin/sleep 5) & wait",
                pipe.path().display()
            ),
        );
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
    fn a_tool_that_floods_stdout_or_stderr_stops_at_the_cap_with_its_children() {
        let dir = crate::common::Scratch::new("tools-flood");
        let (flood_out, mut pipe) =
            bg_script(&dir, "flood-out", "/usr/bin/head -c 262144 /dev/zero; wait");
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
        // Wrapper prints a valid prefix, leaves a child holding stdout open past the limit, and
        // exits 0. `WouldBlock` must not be taken as EOF; this fails as output held open.
        let (wrapper, mut pipe) = bg_script(&dir, "wrapper", "printf 'valid-prefix'; exit 0");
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
        pipe.expect_eof(Duration::from_secs(3));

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
    fn nothing_is_signalled_after_a_good_answer() {
        let dir = crate::common::Scratch::new("tools-no-signal-good");
        let mut pipe = PipeWatch::new(dir.join("alive.fifo"));
        let ready = dir.join("ready");
        let go = dir.join("go");
        // Child stays in the tool's process group, closes stdout/stderr, and waits for `go`
        // (self-bounded to 3 s) before writing 'A' to the FIFO.
        let tool = script(
            &dir,
            "good-with-bg",
            &format!(
                "(\n\
                 exec >/dev/null 2>&1\n\
                 exec 3>'{}'\n\
                 printf 'R' >&3\n\
                 : > '{}'\n\
                 i=0\n\
                 while [ ! -f '{}' ] && [ \"$i\" -lt 60 ]; do /bin/sleep 0.05; i=$((i + 1)); done\n\
                 if [ -f '{}' ]; then printf 'A' >&3; fi\n\
                 ) &\n\
                 while [ ! -f '{}' ]; do /bin/sleep 0.01; done\n\
                 printf 'good-answer'; exit 0",
                pipe.path().display(),
                ready.display(),
                go.display(),
                go.display(),
                ready.display(),
            ),
        );
        let out = Run::new(&tool, Duration::from_secs(5))
            .stdout(64)
            .stderr(64)
            .output()
            .unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, b"good-answer");
        // Signal the child via a file AFTER Run::output() returned: receiving 'A' proves the
        // child in the tool's group survived the good answer without sending any signal.
        pipe.expect_byte(b'R', Duration::from_secs(3));
        std::fs::write(&go, "").unwrap();
        pipe.expect_byte(b'A', Duration::from_secs(3));
        pipe.expect_eof(Duration::from_secs(3));
    }

    #[test]
    fn a_tool_that_leaves_its_group_and_sleeps_is_ended_inside_the_limit_plus_the_margin() {
        let dir = crate::common::Scratch::new("tools-left-group");
        let mut pipe = PipeWatch::new(dir.join("moved.fifo"));
        // The tool forks a short-lived helper that starts a new process group, moves itself into
        // that new group with setpgid(0, $c), then sleeps 5 s. Only Child::kill() hits it; a
        // group-only kill(-orig_pgid) would miss it and block for 5 s.
        let mover = dir.join("mover.pl");
        std::fs::write(
            &mover,
            format!(
                "#!/usr/bin/perl\n\
                 use POSIX;\n\
                 open(my $f, '>', '{}') or die $!;\n\
                 select($f); $| = 1;\n\
                 my $c = fork();\n\
                 if ($c == 0) {{\n\
                     close($f); close(STDOUT); close(STDERR);\n\
                     POSIX::setpgid(0, 0);\n\
                     select(undef, undef, undef, 1.5);\n\
                     exit 0;\n\
                 }}\n\
                 for (1..50) {{\n\
                     last if defined POSIX::setpgid(0, $c);\n\
                     select(undef, undef, undef, 0.01);\n\
                 }}\n\
                 print $f 'R';\n\
                 sleep 5;\n",
                pipe.path().display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&mover, std::fs::Permissions::from_mode(0o755)).unwrap();

        let limit = Duration::from_secs(1);
        let start = Instant::now();
        let err = Run::new(&mover, limit)
            .stdout(64)
            .stderr(64)
            .output()
            .unwrap_err();
        let elapsed = start.elapsed();
        assert_timed_out(&err, limit, false);
        assert!(elapsed >= limit, "returned before limit: {elapsed:?}");
        assert!(
            elapsed < limit + END_MARGIN,
            "tool that left its group was not stopped within limit + END_MARGIN: {elapsed:?}"
        );
        pipe.expect_eof(Duration::from_secs(3));
    }

    #[test]
    fn echild_from_waitid_marks_the_child_gone_and_sends_nothing() {
        let mut cmd = Command::new("/usr/bin/true");
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut group = ChildGroup::spawn(&mut cmd).unwrap();
        let pgid = group.pgid;
        assert!(active_groups().contains(&pgid));
        // Reap our own direct child outside ChildGroup so waitid reports ECHILD.
        let mut status: libc::c_int = 0;
        // SAFETY: pgid is our own unreaped direct child.
        assert_eq!(unsafe { libc::waitpid(pgid, &mut status, 0) }, pgid);
        let err = group.poll_exited().unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ECHILD));
        assert!(group.reaped);
        assert!(!group.registered);
        assert!(!active_groups().contains(&pgid));
        drop(group);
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

        let (out_flood, mut out_pipe) = bg_script(&dir, "out-flood", "printf '0123456789X'; wait");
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

        let (abort_tool, mut pipe) = bg_script(&dir, "abort", "printf 'first'; wait");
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
        let both_fail = script(
            &dir,
            "both-fail",
            "printf 'rec1'; /usr/bin/head -c 262144 /dev/zero >&2; exec /bin/sleep 5",
        );
        let err = Run::new(&both_fail, Duration::from_secs(5))
            .stderr(4096)
            .stream(|mut r| -> Result<(), &'static str> {
                let mut b = [0u8; 4];
                r.read_exact(&mut b).unwrap();
                assert_eq!(&b, b"rec1");
                // Give supervisor time to hit stderr cap and stop the tool.
                std::thread::sleep(Duration::from_millis(150));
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
        let (silent, mut hang_pipe) = bg_script(&dir, "silent", "printf 'start'; wait");
        let limit = Duration::from_secs(1);
        let start = Instant::now();
        let f = tool_err(
            Run::new(&silent, limit)
                .stderr(64)
                .stream(read_all)
                .unwrap_err(),
        );
        assert!(start.elapsed() < limit + END_MARGIN);
        assert_timed_out(&f, limit, false);
        hang_pipe.expect_eof(Duration::from_secs(3));

        // A wrapper in a stream that prints a prefix, leaves a child holding stdout open and
        // exits 0 fails with output_held_open: true instead of returning EOF.
        let (held, mut held_pipe) = bg_script(&dir, "stream-held", "printf 'prefix'; exit 0");
        let f = tool_err(
            Run::new(&held, limit)
                .stderr(64)
                .stream(read_all)
                .unwrap_err(),
        );
        assert_timed_out(&f, limit, true);
        held_pipe.expect_eof(Duration::from_secs(3));

        // After stdout EOF, a tool that keeps running or leaves stderr open past `limit` is ended.
        let after_eof = script(
            &dir,
            "after-eof",
            "printf 'done'; exec >&- 2>&-; /bin/sleep 5",
        );
        let start = Instant::now();
        let f = tool_err(
            Run::new(&after_eof, limit)
                .stderr(64)
                .stream(read_all)
                .unwrap_err(),
        );
        assert!(start.elapsed() < limit + END_MARGIN);
        assert_timed_out(&f, limit, false);

        let err_held = script(
            &dir,
            "err-held",
            "(/bin/sleep 5 >/dev/null) & printf 'done'; exit 0",
        );
        let f = tool_err(
            Run::new(&err_held, limit)
                .stderr(64)
                .stream(read_all)
                .unwrap_err(),
        );
        assert_timed_out(&f, limit, true);
    }

    #[test]
    fn stream_reader_gives_no_bytes_after_the_supervisor_ends_the_tool() {
        let dir = crate::common::Scratch::new("tools-stream-no-bytes-after-stop");
        let mut pipe = PipeWatch::new(dir.join("detached.fifo"));
        // A detached child (`set -m`) survives the tool's group kill and keeps writing bytes to
        // stdout for ~1 s (self-ending), while the tool itself immediately floods stderr past
        // the cap so the supervisor stops it. Once stopped, StreamReader must return an error
        // and never any of the surviving writer's bytes.
        let leaky = script(
            &dir,
            "leaky",
            &format!(
                "set -m\n\
                 (exec 3>'{}'; printf 'R' >&3; i=0; while [ \"$i\" -lt 25 ]; do /bin/sleep 0.04; printf 'leaked'; i=$((i + 1)); done) &\n\
                 /usr/bin/head -c 262144 /dev/zero >&2\n\
                 exec /bin/sleep 5",
                pipe.path().display()
            ),
        );
        let err = Run::new(&leaky, Duration::from_secs(5))
            .stderr(4096)
            .stream(|mut r| -> Result<(), io::Error> {
                // Wait for the supervisor to stop the tool on stderr cap while the detached
                // writer is actively pushing bytes into stdout.
                std::thread::sleep(Duration::from_millis(200));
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
        // Wait for the self-ending detached writer to finish cleanly.
        pipe.expect_eof(Duration::from_secs(5));
    }

    #[test]
    fn dropping_a_running_child_group_stops_the_tool_and_its_children() {
        let dir = crate::common::Scratch::new("tools-drop-group");
        let mut pipe = PipeWatch::new(dir.join("drop.fifo"));
        let hang = script(
            &dir,
            "hang",
            &format!(
                "(exec 3>'{}'; printf 'R' >&3; exec /bin/sleep 5) & wait",
                pipe.path().display()
            ),
        );
        let mut cmd = Command::new(&hang);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let group = ChildGroup::spawn(&mut cmd).unwrap();
        let pgid = group.pgid;
        assert!(active_groups().contains(&pgid));
        pipe.expect_byte(b'R', Duration::from_secs(3));
        drop(group);
        assert!(!active_groups().contains(&pgid));
        pipe.expect_eof(Duration::from_secs(3));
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
