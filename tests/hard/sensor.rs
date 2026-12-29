//! The parts of the case `sensor_under_load`: a stand-in for eslogger that makes whole `exec`
//! messages at a set rate and never waits for its reader, the collector's own collect.sh run as
//! installed over a FIFO with the stand-ins of `tests/event_level.rs`, a stand-in for launchd
//! that stops the sensor when collect.sh asks and starts collect.sh again when it ends, a tally
//! of the log it writes, and a recorder that reads all of them once a second.
//!
//! eslogger was seen on overloaded Macs to keep in its own memory, without bound, what its
//! reader had not taken, while the filter (then `jq` into `rotatelogs`) got a few percent of a
//! processor. The stand-in does the same: its lines are made on a thread of the test at the
//! user-interactive QoS class, so the load that starves the filter does not slow it, and what
//! the pipe has not taken is held in a queue, in order, and written as the pipe takes it.

#![allow(dead_code)]

use crate::collector::{CAP, LIB, SCRIPTS, collector_at, ended, full, token};
use crate::common;
use crate::measure::{param, tree_readings};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// How often the sensor makes the lines that are due.
const TICK: Duration = Duration::from_millis(4);
/// How long the writer waits on a full pipe, or an empty queue, before it looks again.
const WRITER_WAIT: Duration = Duration::from_millis(100);
/// The log is level when its last line is at most this old and the sensor holds at most one
/// second of lines.
pub const LEVEL_DELAY_MS: i64 = 2_000;
/// The seconds of lines past the filter's bound (HELD_MIB in collect.sh, taken as the seconds of
/// lines at the rate that fill it) the stand allows for the stop itself: the filter measures what
/// the sensor holds only on a line it reads (every fiftieth), then collect.sh asks for eslogger's
/// stop and ends, and launchd starts it again. The two waits the scripts name on that way are the
/// 5 seconds collect.sh gives eslogger to stop (GRACE) and the 10 seconds launchd keeps between
/// two starts of the filter (ThrottleInterval): 15 together. What the stand-in holds stays under
/// the rate times the bound's seconds and this, and the log's delay under those seconds and this.
pub const SLACK_SECS: u64 = 15;

/// The case's parameters: defaults for the full and the small mode, each changed by its
/// environment variable.
pub struct Params {
    /// Lines the sensor makes a second.
    pub rate: u64,
    pub calm: Duration,
    pub load: Duration,
    /// The most the relief phase lasts.
    pub relief: Duration,
    /// Busy processes for each logical core during the load.
    pub busy_per_core: usize,
    /// The most bytes the sensor may hold; reaching it ends the phase.
    pub queue_limit: u64,
    /// The filter's pipeline runs under `taskpolicy -c utility`, as a daemon below a person's work.
    pub utility: bool,
}

impl Params {
    pub fn read() -> Params {
        let class = std::env::var("IMMUNITY_STAND_SENSOR_CLASS").unwrap_or_default();
        assert!(
            matches!(class.as_str(), "" | "default" | "utility"),
            "IMMUNITY_STAND_SENSOR_CLASS is default or utility, not {class:?}"
        );
        Params {
            rate: param("IMMUNITY_STAND_SENSOR_RATE", 1_250, 1_250).max(1),
            calm: Duration::from_secs(param("IMMUNITY_STAND_SENSOR_CALM_SECS", 20, 3)),
            load: Duration::from_secs(param("IMMUNITY_STAND_SENSOR_LOAD_SECS", 180, 5)),
            relief: Duration::from_secs(param("IMMUNITY_STAND_SENSOR_RELIEF_SECS", 120, 10)),
            busy_per_core: param("IMMUNITY_STAND_SENSOR_BUSY_PER_CORE", 10, 10) as usize,
            queue_limit: param("IMMUNITY_STAND_SENSOR_QUEUE_MIB", 2_048, 256) << 20,
            utility: class == "utility",
        }
    }

    /// The figures file: the variation in the lower class writes its own.
    pub fn case_name(&self) -> &'static str {
        if self.utility {
            "sensor_under_load_utility"
        } else {
            "sensor_under_load"
        }
    }
}

/// Puts the calling thread in the user-interactive QoS class, above the busy processes and the
/// filter, which run at the default class.
pub fn raise_this_thread() {
    // SAFETY: sets the QoS class of the calling thread only; no memory is passed.
    let rc = unsafe {
        libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_USER_INTERACTIVE, 0)
    };
    assert_eq!(rc, 0, "pthread_set_qos_class_self_np failed: {rc}");
    let mut class = libc::qos_class_t::QOS_CLASS_UNSPECIFIED;
    let mut relative = 0;
    // SAFETY: reads the QoS class of the calling thread into two locals.
    let rc =
        unsafe { libc::pthread_get_qos_class_np(libc::pthread_self(), &mut class, &mut relative) };
    assert!(
        rc == 0 && class as u32 == libc::qos_class_t::QOS_CLASS_USER_INTERACTIVE as u32,
        "the thread is not user-interactive: {rc} {class:?}"
    );
}

/// Microseconds since the epoch now.
pub fn now_micros() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros() as i64
}

/// eslogger's `time` (`2026-10-04T00:00:02.000000002Z`, any number of digits after the seconds)
/// as microseconds since the epoch.
pub fn epoch_micros(text: &str) -> Option<i64> {
    let digits = text.strip_suffix('Z')?;
    let num = |from: usize, to: usize| digits.get(from..to)?.parse::<i32>().ok();
    // SAFETY: `tm` is a plain C structure; all zeroes is a valid value (a null `tm_zone`).
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    tm.tm_year = num(0, 4)? - 1900;
    tm.tm_mon = num(5, 7)? - 1;
    tm.tm_mday = num(8, 10)?;
    tm.tm_hour = num(11, 13)?;
    tm.tm_min = num(14, 16)?;
    tm.tm_sec = num(17, 19)?;
    // SAFETY: `tm` is a valid, initialized structure that timegm reads and normalizes.
    let secs = unsafe { libc::timegm(&mut tm) } as i64;
    let micros = match digits.get(19..) {
        None | Some("") => 0,
        Some(rest) => {
            let frac = rest.strip_prefix('.')?;
            let six = &frac[..frac.len().min(6)];
            six.parse::<i64>().ok()? * 10i64.pow(6 - six.len() as u32)
        }
    };
    Some(secs * 1_000_000 + micros)
}

// ---------------------------------------------------------------------------
// The stand-in sensor
// ---------------------------------------------------------------------------

const SEQ_MARK: u64 = 7_777_777_001;
const TIME_MARK: &str = "@made@";

enum Field {
    Seq,
    Time,
}

/// eslogger's whole `exec` message (`full` in `tests/event_level.rs`, invented content, forty
/// environment variables) cut at its numbers and its time, so a line costs a few copies.
pub struct LineMaker {
    parts: Vec<Vec<u8>>,
    fields: Vec<Field>,
}

impl LineMaker {
    pub fn new() -> LineMaker {
        let mut message = full(0, &["git", "status", "--short"], token(402));
        message["seq_num"] = json!(SEQ_MARK);
        message["global_seq_num"] = json!(SEQ_MARK + 1);
        message["time"] = json!(TIME_MARK);
        let text = message.to_string();
        let mut at: Vec<(usize, usize, Field)> = [
            (SEQ_MARK.to_string(), Field::Seq),
            ((SEQ_MARK + 1).to_string(), Field::Seq),
            (TIME_MARK.to_string(), Field::Time),
        ]
        .into_iter()
        .map(|(mark, field)| {
            assert_eq!(text.matches(&mark).count(), 1, "{mark} in {text}");
            (text.find(&mark).unwrap(), mark.len(), field)
        })
        .collect();
        at.sort_by_key(|&(start, _, _)| start);
        let mut parts = Vec::new();
        let mut fields = Vec::new();
        let mut from = 0;
        for (start, len, field) in at {
            parts.push(text.as_bytes()[from..start].to_vec());
            fields.push(field);
            from = start + len;
        }
        parts.push(text.as_bytes()[from..].to_vec());
        LineMaker { parts, fields }
    }

    /// Appends one line, its newline included.
    pub fn line(&self, out: &mut Vec<u8>, seq: u64, time: &str) {
        for (part, field) in self.parts.iter().zip(&self.fields) {
            out.extend_from_slice(part);
            match field {
                Field::Seq => write!(out, "{seq}").unwrap(),
                Field::Time => out.extend_from_slice(time.as_bytes()),
            }
        }
        out.extend_from_slice(self.parts.last().unwrap());
        out.push(b'\n');
    }

    /// The longest a line can be: twenty digits for each number.
    pub fn max_len(&self) -> u64 {
        let mut out = Vec::new();
        self.line(&mut out, u64::MAX, "2026-10-04T00:00:02.000000002Z");
        out.len() as u64
    }
}

impl Default for LineMaker {
    fn default() -> LineMaker {
        LineMaker::new()
    }
}

/// What the sensor holds, behind one lock so its counts are read together.
#[derive(Default)]
struct Held {
    queue: VecDeque<(Vec<u8>, u64)>,
    /// Whether a run of the sensor is on. A line made while none is, between the collector's end
    /// and its next start, is an event nobody saw.
    running: bool,
    /// The last number given in this run: a new run numbers from the start, as a new eslogger.
    seq: u64,
    /// Every line made, seen or not.
    lines_made: u64,
    /// The bytes of the lines made in a run.
    bytes_made: u64,
    /// Lines that were due while the queue was at its safety limit, and so were not made.
    lines_not_made: u64,
    /// Lines made while no run was on.
    lines_unseen: u64,
    /// Lines and bytes held when a run ended, gone with it, the part of a line the run was
    /// writing included.
    lines_dropped: u64,
    bytes_dropped: u64,
    /// The lines each run that ended had made.
    runs: Vec<u64>,
}

#[derive(Default)]
struct Shared {
    held: Mutex<Held>,
    ready: Condvar,
    bytes_written: AtomicU64,
    stop_making: AtomicBool,
    stop_writing: AtomicBool,
    give_up: AtomicBool,
    write_error: Mutex<Option<String>>,
}

/// The sensor's counts at one moment.
#[derive(Clone, Copy, Debug, Default)]
pub struct Counts {
    pub lines_made: u64,
    pub bytes_made: u64,
    pub bytes_written: u64,
    pub lines_not_made: u64,
    pub lines_unseen: u64,
    pub lines_dropped: u64,
    pub bytes_dropped: u64,
}

impl Counts {
    /// Bytes the sensor holds that the pipe has not taken.
    pub fn held(&self) -> u64 {
        self.bytes_made
            .saturating_sub(self.bytes_written)
            .saturating_sub(self.bytes_dropped)
    }

    /// The bytes of a line made in a run, on average.
    pub fn line_bytes(&self) -> u64 {
        self.bytes_made
            .checked_div(self.lines_made - self.lines_unseen)
            .unwrap_or(0)
    }
}

impl Shared {
    fn counts(&self) -> Counts {
        // Written first: what was made can only have grown since, so held is never below zero.
        let bytes_written = self.bytes_written.load(Ordering::SeqCst);
        let held = self.held.lock().unwrap();
        Counts {
            lines_made: held.lines_made,
            bytes_made: held.bytes_made,
            bytes_written,
            lines_not_made: held.lines_not_made,
            lines_unseen: held.lines_unseen,
            lines_dropped: held.lines_dropped,
            bytes_dropped: held.bytes_dropped,
        }
    }
}

/// A handle that reads the sensor's counts.
#[derive(Clone)]
pub struct Gauge(Arc<Shared>);

impl Gauge {
    pub fn counts(&self) -> Counts {
        self.0.counts()
    }
}

/// How the sensor ended: its last counts, what the last run still held, dropped unwritten, what
/// each run made, and the first error a write met.
pub struct SensorEnd {
    pub counts: Counts,
    pub lines_dropped: u64,
    pub bytes_dropped: u64,
    /// The lines each run made, in order, the last run's included.
    pub runs: Vec<u64>,
    pub write_error: Option<String>,
}

/// One run of the sensor: its writer, and what tells it to stop at once.
struct Run {
    abort: Arc<AtomicBool>,
    writer: JoinHandle<u64>,
}

/// The stand-in for eslogger: one thread makes lines at the set rate whatever the pipe takes,
/// and while a run is on, another writes them into the pipe as it takes them. A run ends when
/// the collector asks for its stop: what it holds is gone and the pipe's end is closed. The next
/// run starts with nothing held and numbers from the start. The threads are stopped and joined
/// when it is finished or dropped.
pub struct Sensor {
    shared: Arc<Shared>,
    maker: Option<JoinHandle<()>>,
    run: Option<Run>,
}

impl Sensor {
    /// Starts making `rate` lines a second, holding at most `limit` bytes, and the first run,
    /// into `end`, the pipe's end opened without waiting.
    pub fn start(end: File, rate: u64, limit: u64, maker: LineMaker) -> Sensor {
        let shared = Arc::new(Shared::default());
        let mut sensor = Sensor {
            shared: Arc::clone(&shared),
            maker: None,
            run: None,
        };
        sensor.begin_run(end);
        let making = Arc::clone(&shared);
        sensor.maker = Some(std::thread::spawn(move || {
            make(&making, rate, limit, &maker)
        }));
        sensor
    }

    pub fn gauge(&self) -> Gauge {
        Gauge(Arc::clone(&self.shared))
    }

    /// Starts a run into `end`, numbered from the start.
    pub fn begin_run(&mut self, end: File) {
        assert!(self.run.is_none(), "a run is already on");
        let abort = Arc::new(AtomicBool::new(false));
        let (writing, stop) = (Arc::clone(&self.shared), Arc::clone(&abort));
        let writer = std::thread::spawn(move || write_out(&writing, end, &stop));
        let mut held = self.shared.held.lock().unwrap();
        held.seq = 0;
        held.running = true;
        self.run = Some(Run { abort, writer });
    }

    /// Ends the run at once, as eslogger ends on the collector's stop: no line made after this
    /// is seen, what is held is dropped and counted, and the pipe's end is closed.
    pub fn end_run(&mut self) {
        let Some(run) = self.run.take() else {
            return;
        };
        self.shared.held.lock().unwrap().running = false;
        run.abort.store(true, Ordering::SeqCst);
        self.shared.ready.notify_all();
        let left = run.writer.join().expect("the sensor's writer failed");
        let mut held = self.shared.held.lock().unwrap();
        let (lines, bytes) = held.queue.drain(..).fold((0, left), |(l, b), (batch, n)| {
            (l + n, b + batch.len() as u64)
        });
        held.lines_dropped += lines;
        held.bytes_dropped += bytes;
        let made = held.seq;
        held.runs.push(made);
    }

    /// Stops making lines, lets the writer finish the batch it is in, so no line is cut, and
    /// closes the pipe's end. What is still held is dropped and counted apart from what runs
    /// that ended before dropped.
    pub fn finish(mut self) -> SensorEnd {
        self.shared.stop_making.store(true, Ordering::SeqCst);
        if let Some(h) = self.maker.take() {
            h.join().expect("the sensor's maker failed");
        }
        self.shared.stop_writing.store(true, Ordering::SeqCst);
        self.shared.ready.notify_all();
        let left = match self.run.take() {
            Some(run) => run.writer.join().expect("the sensor's writer failed"),
            None => 0,
        };
        let mut counts = self.shared.counts();
        let mut held = self.shared.held.lock().unwrap();
        let mut runs = held.runs.clone();
        let (lines_dropped, bytes_dropped) = if held.running {
            runs.push(held.seq);
            held.running = false;
            held.queue.iter().fold((0, left), |(l, b), (batch, n)| {
                (l + n, b + batch.len() as u64)
            })
        } else {
            (0, 0)
        };
        counts.bytes_dropped += bytes_dropped;
        SensorEnd {
            counts,
            lines_dropped,
            bytes_dropped,
            runs,
            write_error: self.shared.write_error.lock().unwrap().clone(),
        }
    }
}

impl Drop for Sensor {
    fn drop(&mut self) {
        self.shared.stop_making.store(true, Ordering::SeqCst);
        self.shared.stop_writing.store(true, Ordering::SeqCst);
        self.shared.give_up.store(true, Ordering::SeqCst);
        if let Some(run) = &self.run {
            run.abort.store(true, Ordering::SeqCst);
        }
        self.shared.ready.notify_all();
        if let Some(h) = self.maker.take() {
            let _ = h.join();
        }
        if let Some(run) = self.run.take() {
            let _ = run.writer.join();
        }
    }
}

fn make(shared: &Shared, rate: u64, limit: u64, maker: &LineMaker) {
    raise_this_thread();
    let max_len = maker.max_len();
    let t0 = Instant::now();
    let mut due_done: u64 = 0;
    let mut second = (i64::MIN, String::new());
    while !shared.stop_making.load(Ordering::SeqCst) {
        let elapsed = t0.elapsed();
        let due = (elapsed.as_secs_f64() * rate as f64) as u64;
        let n = due.saturating_sub(due_done);
        if n > 0 {
            due_done = due;
            let full = shared.counts().held() + n * max_len > limit;
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            let secs = now.as_secs() as i64;
            if second.0 != secs {
                second = (secs, common::utc_iso(secs));
            }
            // Nine digits after the seconds, as eslogger writes its time.
            let time = format!("{}.{:09}Z", second.1, now.subsec_nanos());
            let mut held = shared.held.lock().unwrap();
            if !held.running {
                held.lines_made += n;
                held.lines_unseen += n;
            } else if full {
                held.lines_not_made += n;
            } else {
                let mut batch = Vec::with_capacity((n * max_len) as usize);
                for _ in 0..n {
                    held.seq += 1;
                    maker.line(&mut batch, held.seq, &time);
                }
                held.bytes_made += batch.len() as u64;
                held.lines_made += n;
                held.queue.push_back((batch, n));
                drop(held);
                shared.ready.notify_one();
            }
        }
        let ticks = (t0.elapsed().as_micros() / TICK.as_micros()) as u32 + 1;
        std::thread::sleep((t0 + TICK * ticks).saturating_duration_since(Instant::now()));
    }
}

/// Writes what the sensor holds into `end` until told to stop; returns how many bytes of the
/// batch it was writing it had not written.
fn write_out(shared: &Shared, mut end: File, abort: &AtomicBool) -> u64 {
    raise_this_thread();
    let fd = end.as_raw_fd();
    let mut current: Option<(Vec<u8>, usize)> = None;
    let mut stopped: Option<Instant> = None;
    let left = |current: &Option<(Vec<u8>, usize)>| {
        current
            .as_ref()
            .map_or(0, |(batch, off)| (batch.len() - off) as u64)
    };
    loop {
        if abort.load(Ordering::SeqCst) {
            return left(&current);
        }
        if current.is_none() {
            let mut held = shared.held.lock().unwrap();
            loop {
                if shared.stop_writing.load(Ordering::SeqCst) || abort.load(Ordering::SeqCst) {
                    return 0;
                }
                if let Some((batch, _)) = held.queue.pop_front() {
                    current = Some((batch, 0));
                    break;
                }
                held = shared.ready.wait_timeout(held, WRITER_WAIT).unwrap().0;
            }
        }
        let (batch, off) = current.as_mut().unwrap();
        match end.write(&batch[*off..]) {
            Ok(n) => {
                stopped = None;
                *off += n;
                shared.bytes_written.fetch_add(n as u64, Ordering::SeqCst);
                if *off == batch.len() {
                    current = None;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if shared.give_up.load(Ordering::SeqCst) {
                    return left(&current);
                }
                // Told to stop, it finishes the batch it is in, unless the pipe takes nothing
                // for ten seconds, as when the filter is gone.
                if shared.stop_writing.load(Ordering::SeqCst) {
                    let since = *stopped.get_or_insert_with(Instant::now);
                    if since.elapsed() > Duration::from_secs(10) {
                        *shared.write_error.lock().unwrap() =
                            Some("the pipe took nothing for 10 s after the stop".to_string());
                        return left(&current);
                    }
                }
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                // SAFETY: pfd is one valid pollfd for an open descriptor this thread owns.
                unsafe { libc::poll(&mut pfd, 1, WRITER_WAIT.as_millis() as libc::c_int) };
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => {
                *shared.write_error.lock().unwrap() = Some(e.to_string());
                return left(&current);
            }
        }
    }
}

/// Makes the pipe eslogger writes into, and opens the sensor's end of it (`sensor_end`).
pub fn sensor_pipe(dir: &Path) -> (PathBuf, File) {
    let fifo = dir.join("events.fifo");
    let made = Command::new("/usr/bin/mkfifo").arg(&fifo).status().unwrap();
    assert!(made.success(), "mkfifo failed");
    let end = sensor_end(&fifo);
    (fifo, end)
}

/// Opens the sensor's end of the pipe for reading and writing without waiting: with that end
/// open before collect.sh starts, the filter never reads an end of the pipe before the sensor
/// closes it, and the end is never read from. Once the sensor's end and the collector's are closed,
/// nothing holds the pipe and what was in it is gone, as when eslogger and the filter end.
pub fn sensor_end(fifo: &Path) -> File {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(fifo)
        .unwrap()
}

// ---------------------------------------------------------------------------
// The collector
// ---------------------------------------------------------------------------

/// One run of collect.sh as installed, with the stand-ins of `tests/event_level.rs` for
/// launchctl, mkfifo and sleep, in a process group of its own, under a system root of its own.
/// Its stand-in for launchctl starts a job that holds the pipe for a moment and ends; the lines
/// come from the `Sensor`. The group is killed and reaped when the guard is dropped before
/// `finish`, including on panic.
pub struct Collector {
    child: Option<Child>,
    group: libc::pid_t,
    ended: bool,
    pub root: PathBuf,
    pub lib: PathBuf,
    pub log: PathBuf,
    said: PathBuf,
}

impl Collector {
    /// Starts run `n` (from 0) of collect.sh, which prints into a file of its own.
    pub fn start(dir: &Path, fifo: &Path, utility: bool, n: usize) -> Collector {
        let root = dir.join("collector");
        let (lib, log) = collector_at(&root, CAP);
        let said = dir.join(format!("collect-{n}.err"));
        let mut command = if utility {
            let mut c = Command::new("/usr/sbin/taskpolicy");
            c.args(["-c", "utility", "/bin/sh"]);
            c
        } else {
            Command::new("/bin/sh")
        };
        command
            .env_clear()
            .env("PATH", "/nonexistent")
            // The bound on what the sensor holds that collect.sh ships with, not the stand-ins',
            // on what this process holds: the sensor's lines wait here, in the `Sensor`'s queue.
            .env("KEEP_HELD", "1")
            .env("SENSOR_PID", std::process::id().to_string())
            .arg(lib.join("collect.sh"))
            .arg(&lib)
            .arg(fifo)
            .arg(&log)
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(File::create(&said).unwrap());
        let child = command.spawn().expect("failed to start collect.sh");
        let group = child.id() as libc::pid_t;
        Collector {
            child: Some(child),
            group,
            ended: false,
            root,
            lib,
            log,
            said,
        }
    }

    pub fn pid(&self) -> u32 {
        self.group as u32
    }

    pub fn said(&self) -> String {
        std::fs::read_to_string(&self.said).unwrap_or_default()
    }

    /// Waits until the stand-in for launchctl has started the sensor's job and the filter reads.
    pub fn wait_reading(&mut self, limit: Duration) {
        let deadline = Instant::now() + limit;
        loop {
            let started = self.lib.join("running").exists();
            let readings = tree_readings(self.pid());
            if started
                && readings
                    .iter()
                    .any(|r| r.path.ends_with("/immunity-filter"))
            {
                return;
            }
            if let Some(child) = self.child.as_mut()
                && let Ok(Some(status)) = child.try_wait()
            {
                panic!(
                    "collect.sh ended with {status} before the filter read: {}",
                    self.said()
                );
            }
            assert!(
                Instant::now() < deadline,
                "the filter was not reading the pipe within {limit:?} (job started: {started}, \
                 processes: {:?}, group: {}): {}",
                readings.iter().map(|r| &r.path).collect::<Vec<_>>(),
                String::from_utf8_lossy(
                    &Command::new("/bin/ps")
                        .args([
                            "-o",
                            "pid,ppid,stat,wchan,command",
                            "-g",
                            &self.group.to_string()
                        ])
                        .output()
                        .unwrap()
                        .stdout
                ),
                self.said()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// How many times collect.sh has asked launchd, here its stand-in, to stop eslogger with
    /// SIGTERM, as every end of collect.sh does first.
    pub fn stops_asked(&self) -> usize {
        std::fs::read_to_string(self.lib.join("launchctl"))
            .unwrap_or_default()
            .lines()
            .filter(|l| l.starts_with("kill SIGTERM "))
            .count()
    }

    /// Whether collect.sh has ended.
    pub fn exited(&mut self) -> bool {
        self.child
            .as_mut()
            .is_some_and(|c| matches!(c.try_wait(), Ok(Some(_))))
    }

    /// Once the sensor has closed its end, waits for collect.sh to end as `ended` does, with
    /// nothing of its group left behind, and returns its exit code and what it printed.
    pub fn finish(mut self) -> (Option<i32>, String) {
        let out = ended(self.child.take().unwrap());
        self.ended = true;
        (out.status.code(), self.said())
    }
}

impl Drop for Collector {
    /// Kills what is left of the group, as when `ended` failed on something left behind.
    fn drop(&mut self) {
        if !self.ended {
            // SAFETY: the group is collect.sh's own, made by `process_group(0)` at its start;
            // killpg only sends a signal.
            unsafe { libc::killpg(self.group, libc::SIGKILL) };
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.wait();
        }
    }
}

/// launchd's ThrottleInterval for the filter's job, as its plist ships it: launchd starts the
/// job again when it ends (KeepAlive), but never sooner than this after its last start.
pub fn throttle() -> Duration {
    let plist = std::fs::read_to_string(
        Path::new(SCRIPTS).join("ai.nuanu.immunity.core.event-filter.plist"),
    )
    .unwrap();
    let after = plist.split("<key>ThrottleInterval</key>").nth(1).unwrap();
    let value = after
        .trim_start()
        .strip_prefix("<integer>")
        .and_then(|v| v.split('<').next())
        .unwrap();
    Duration::from_secs(value.parse().unwrap())
}

/// A number collect.sh ships, as it sets `name`.
pub fn shipped(name: &str) -> u64 {
    let collect = std::fs::read_to_string(Path::new(SCRIPTS).join("collect.sh")).unwrap();
    let set: Vec<&str> = collect
        .lines()
        .filter_map(|l| l.strip_prefix(name)?.strip_prefix('='))
        .collect();
    assert_eq!(set.len(), 1, "{name}: {set:?}");
    set[0].parse().unwrap()
}

/// How one run of collect.sh ended: its exit code and what it printed.
pub type RunEnd = (Option<i32>, String);

/// What the stand-in for launchd leaves when it is told to finish: the sensor, the run of
/// collect.sh that is on, if one is, and how each run before it ended.
pub struct Supervised {
    pub sensor: Sensor,
    pub collector: Option<Collector>,
    pub ends: Vec<RunEnd>,
}

/// Plays launchd for the filter's job and eslogger's, on a thread of its own in the
/// user-interactive class. When collect.sh asks for eslogger's stop, the sensor's run ends at
/// once; when collect.sh has ended, it is started again no sooner than `throttle()` after its
/// last start, as launchd starts a job that is kept alive, and once the filter reads, the sensor
/// starts a new run. The pid of the collect.sh that runs, 0 while none does, and the restarts so far
/// are shared with the recorder.
pub struct Launchd {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<Supervised>>,
    gauge: Gauge,
    pub pid: Arc<AtomicU32>,
    pub restarts: Arc<AtomicU64>,
    pub root: PathBuf,
    pub log: PathBuf,
}

impl Launchd {
    pub fn start(dir: &Path, rate: u64, limit: u64, utility: bool) -> Launchd {
        let (fifo, end) = sensor_pipe(dir);
        let mut collector = Collector::start(dir, &fifo, utility, 0);
        let started = Instant::now();
        collector.wait_reading(Duration::from_secs(30));
        let sensor = Sensor::start(end, rate, limit, LineMaker::new());
        let gauge = sensor.gauge();
        let (root, log) = (collector.root.clone(), collector.log.clone());
        let stop = Arc::new(AtomicBool::new(false));
        let pid = Arc::new(AtomicU32::new(collector.pid()));
        let restarts = Arc::new(AtomicU64::new(0));
        let (stop_bg, pid_bg, restarts_bg) =
            (Arc::clone(&stop), Arc::clone(&pid), Arc::clone(&restarts));
        let dir = dir.to_path_buf();
        let handle = std::thread::spawn(move || {
            supervise(
                &dir,
                &fifo,
                utility,
                sensor,
                collector,
                started,
                &stop_bg,
                &pid_bg,
                &restarts_bg,
            )
        });
        Launchd {
            stop,
            handle: Some(handle),
            gauge,
            pid,
            restarts,
            root,
            log,
        }
    }

    pub fn gauge(&self) -> Gauge {
        self.gauge.clone()
    }

    /// Stops playing launchd and hands back what it runs.
    pub fn finish(mut self) -> Supervised {
        self.stop.store(true, Ordering::SeqCst);
        match self.handle.take().unwrap().join() {
            Ok(supervised) => supervised,
            Err(panic) => std::panic::resume_unwind(panic),
        }
    }
}

impl Drop for Launchd {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn supervise(
    dir: &Path,
    fifo: &Path,
    utility: bool,
    mut sensor: Sensor,
    first: Collector,
    mut started: Instant,
    stop: &AtomicBool,
    pid: &AtomicU32,
    restarts: &AtomicU64,
) -> Supervised {
    raise_this_thread();
    let mut ends = Vec::new();
    let mut asked = first.stops_asked();
    let mut collector = Some(first);
    while !stop.load(Ordering::SeqCst) {
        let Some(c) = collector.as_mut() else {
            // Between two runs: launchd starts the job again no sooner than its throttle after
            // the last start.
            if started.elapsed() < throttle() {
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
            let end = sensor_end(fifo);
            let mut c = Collector::start(dir, fifo, utility, ends.len());
            started = Instant::now();
            pid.store(c.pid(), Ordering::SeqCst);
            c.wait_reading(Duration::from_secs(120));
            asked = c.stops_asked();
            sensor.begin_run(end);
            collector = Some(c);
            continue;
        };
        if c.stops_asked() == asked && !c.exited() {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        }
        // collect.sh asked for eslogger's stop, or ended: eslogger ends, and what it held with
        // it.
        sensor.end_run();
        let c = collector.take().unwrap();
        ends.push(c.finish());
        pid.store(0, Ordering::SeqCst);
        restarts.fetch_add(1, Ordering::SeqCst);
    }
    Supervised {
        sensor,
        collector,
        ends,
    }
}

// ---------------------------------------------------------------------------
// The log and the recorder
// ---------------------------------------------------------------------------

/// The lines the collector wrote, counted as they come, file by file in the order of their
/// names, which is the order they were written in, with the last whole line kept.
pub struct LogTally {
    dir: PathBuf,
    files: BTreeMap<String, (u64, Vec<u8>)>,
    pub lines: u64,
    last: Option<Vec<u8>>,
}

/// The line the filter writes when it ends a run at its bound.
const ENDED_AT_BOUND: &[u8] = br#"{"schema_version":1,"event":{"ended_at_bound":{}}}"#;

impl LogTally {
    pub fn new(dir: &Path) -> LogTally {
        LogTally {
            dir: dir.to_path_buf(),
            files: BTreeMap::new(),
            lines: 0,
            last: None,
        }
    }

    /// Reads what was written since the last update.
    pub fn update(&mut self) {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return;
        };
        let mut names: Vec<String> = entries
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| n.starts_with("exec-") && n.ends_with(".jsonl"))
            .collect();
        names.sort();
        for name in names {
            let Ok(mut f) = File::open(self.dir.join(&name)) else {
                continue;
            };
            let (offset, partial) = self.files.entry(name).or_default();
            let mut new = Vec::new();
            if f.seek(SeekFrom::Start(*offset)).is_err() || f.read_to_end(&mut new).is_err() {
                continue;
            }
            if new.is_empty() {
                continue;
            }
            *offset += new.len() as u64;
            let mut data = std::mem::take(partial);
            data.extend_from_slice(&new);
            match data.iter().rposition(|&b| b == b'\n') {
                Some(end) => {
                    // The filter's own line at its bound is no line of the sensor's: it is not
                    // counted and is never the last.
                    let whole =
                        || (data[..end].split(|&b| b == b'\n')).filter(|l| *l != ENDED_AT_BOUND);
                    self.lines += whole().count() as u64;
                    if let Some(line) = whole().rev().find(|l| !l.is_empty()) {
                        self.last = Some(line.to_vec());
                    }
                    *partial = data[end + 1..].to_vec();
                }
                None => *partial = data,
            }
        }
    }

    /// The `time` of the last whole line with one, as microseconds since the epoch.
    pub fn last_time(&self) -> Option<i64> {
        let line: Value = serde_json::from_slice(self.last.as_deref()?).ok()?;
        epoch_micros(line["time"].as_str()?)
    }
}

/// What the core's reader counts in the log the collector wrote under `root`, by running a check
/// over that system root and reading `immunity status --json`'s `event_level` object, once the
/// system root also holds what an install leaves for the reader: eslogger's launch daemon and the
/// record of what it collects. A reading that fails gives `failed` with what the command printed.
pub fn read_by_the_core(root: &Path) -> Value {
    let plist = root.join("Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist");
    std::fs::create_dir_all(plist.parent().unwrap()).unwrap();
    std::fs::copy(
        Path::new(SCRIPTS).join("ai.nuanu.immunity.core.event-filter.plist"),
        plist.with_file_name("ai.nuanu.immunity.core.event-filter.plist"),
    )
    .unwrap();
    std::fs::copy(
        Path::new(SCRIPTS).join("ai.nuanu.immunity.core.eslogger.plist"),
        &plist,
    )
    .unwrap();
    std::fs::write(
        root.join(LIB.trim_start_matches('/')).join("collects"),
        common::cached_collects(),
    )
    .unwrap();
    let home = root.join("home");
    let absent = root.join("absent");
    let store = root.join("store.db");
    let brew = root.join("brew.json");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::write(&brew, r#"{"formulae": [], "casks": []}"#).unwrap();
    let run = Command::new(env!("CARGO_BIN_EXE_immunity"))
        .env("HOME", &home)
        .current_dir(&home)
        .args([
            "run",
            "--dscl",
            common::DSCL,
            "--crontab",
            common::CRONTAB,
            "--security",
            common::SECURITY,
            "--machine-name",
            "mac",
            "--store",
        ])
        .arg(&store)
        .arg("--brew-input")
        .arg(&brew)
        .args(["--tailscale", "absent", "--threats-input", "absent"])
        .args([
            "--osv-crates-input",
            "absent",
            "--osv-npm-input",
            "absent",
            "--osv-pypi-input",
            "absent",
            "--osv-go-input",
            "absent",
        ])
        .args(["--curl", "/usr/bin/false"])
        .arg("--servers-input")
        .arg(&absent)
        .arg("--checkouts-root")
        .arg(&home)
        .arg("--sessions-root")
        .arg(&absent)
        .arg("--system-root")
        .arg(root)
        .output()
        .unwrap();
    if !run.status.success() {
        return json!({
            "failed": String::from_utf8_lossy(&run.stderr),
            "code": run.status.code(),
        });
    }
    let out = Command::new(env!("CARGO_BIN_EXE_immunity"))
        .env("HOME", &home)
        .current_dir(&home)
        .args([
            "status",
            "--system-root",
            root.to_str().unwrap(),
            "--json",
            "--store",
        ])
        .arg(&store)
        .output()
        .unwrap();
    serde_json::from_slice::<Value>(&out.stdout)
        .map(|v| v["event_level"].clone())
        .unwrap_or_else(
            |_| json!({"failed": String::from_utf8_lossy(&out.stderr), "code": out.status.code()}),
        )
}

/// What one run of collect.sh wrote: the number of its last line, the whole second of that
/// line's `time`, and when the file holding it was last modified (microseconds since the epoch).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct RunLog {
    pub last: u64,
    pub last_time_secs: Option<i64>,
    pub written_at_micros: Option<i64>,
}

impl RunLog {
    /// How far behind the clock the last line was when written, to the second as the filter's
    /// look measures it, in microseconds.
    pub fn last_delay_micros(&self) -> Option<i64> {
        Some(self.written_at_micros? - self.last_time_secs? * 1_000_000)
    }
}

/// What each run of collect.sh wrote, in the order of the runs: a log file is
/// `exec-<run>-<start>.jsonl`, and `<run>` is when its run began, to the second.
pub fn runs_in_log(log: &Path) -> Vec<RunLog> {
    let mut names: Vec<String> = std::fs::read_dir(log)
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.starts_with("exec-") && n.ends_with(".jsonl"))
        .collect();
    names.sort();
    let mut runs: Vec<(String, RunLog)> = Vec::new();
    for name in names {
        let run = name["exec-".len()..][..15].to_string();
        let path = log.join(&name);
        let text = std::fs::read(&path).unwrap();
        let mtime = std::fs::metadata(&path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_micros() as i64);
        if runs.last().is_none_or(|(r, _)| *r != run) {
            runs.push((run, RunLog::default()));
        }
        let this = &mut runs.last_mut().unwrap().1;
        for l in text.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
            if let Ok(v) = serde_json::from_slice::<Value>(l)
                && let Some(n) = v["seq_num"].as_u64()
                && n >= this.last
            {
                this.last = n;
                this.last_time_secs = v["time"]
                    .as_str()
                    .and_then(epoch_micros)
                    .map(|us| us.div_euclid(1_000_000));
                this.written_at_micros = mtime;
            }
        }
    }
    runs.into_iter().map(|(_, r)| r).collect()
}

/// Processor time since the last reading and the footprint now, of the processes of one part
/// of the filter.
#[derive(Clone, Copy, Debug, Default)]
pub struct PartUse {
    pub user_ms: u64,
    pub sys_ms: u64,
    pub footprint_bytes: u64,
    pub alive: bool,
    pub qos: &'static str,
}

impl PartUse {
    pub fn cpu_ms(&self) -> u64 {
        self.user_ms + self.sys_ms
    }
}

/// One reading of everything, once a second.
#[derive(Clone, Copy, Debug)]
pub struct Sample {
    pub at: Instant,
    pub counts: Counts,
    pub lines_written: u64,
    pub delay_ms: Option<i64>,
    /// How many times collect.sh had been started again.
    pub restarts: u64,
    pub shell: PartUse,
    pub filter: PartUse,
    pub rotatelogs: PartUse,
}

/// Reads the sensor, the log and the filter's processes once a second on a thread of its own,
/// in the user-interactive class, so the readings keep their time under the load. The filter's
/// processes are those of the collect.sh that runs (`Launchd::pid`), none between two runs.
pub struct Recorder {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<LogTally>>,
    rx: Receiver<Sample>,
}

impl Recorder {
    pub fn start(launchd: &Launchd) -> Recorder {
        let (pid, restarts, gauge) = (
            Arc::clone(&launchd.pid),
            Arc::clone(&launchd.restarts),
            launchd.gauge(),
        );
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let (tx, rx) = channel();
        let log = launchd.log.clone();
        let handle = std::thread::spawn(move || {
            raise_this_thread();
            let mut tally = LogTally::new(&log);
            let mut before: HashMap<i32, (u64, u64)> = HashMap::new();
            let t0 = Instant::now();
            let mut n: u32 = 0;
            while !stop_bg.load(Ordering::SeqCst) {
                let counts = gauge.counts();
                let restarts = restarts.load(Ordering::SeqCst);
                let root = pid.load(Ordering::SeqCst);
                tally.update();
                let delay_ms = tally.last_time().map(|t| (now_micros() - t) / 1_000);
                let mut parts = [PartUse::default(); 3];
                let mut now = HashMap::new();
                let readings = if root == 0 {
                    Vec::new()
                } else {
                    tree_readings(root)
                };
                for r in readings {
                    let i = if r.pid == root as i32 {
                        0
                    } else if r.path.ends_with("/immunity-filter") {
                        1
                    } else if r.path == "/usr/sbin/rotatelogs" {
                        2
                    } else {
                        continue;
                    };
                    let (user, sys) = before.get(&r.pid).copied().unwrap_or((0, 0));
                    let part = &mut parts[i];
                    part.user_ms += r.user_ms.saturating_sub(user);
                    part.sys_ms += r.sys_ms.saturating_sub(sys);
                    part.footprint_bytes += r.footprint_bytes;
                    part.alive = true;
                    part.qos = r.qos;
                    now.insert(r.pid, (r.user_ms, r.sys_ms));
                }
                before = now;
                let sample = Sample {
                    at: Instant::now(),
                    counts,
                    lines_written: tally.lines,
                    delay_ms,
                    restarts,
                    shell: parts[0],
                    filter: parts[1],
                    rotatelogs: parts[2],
                };
                if tx.send(sample).is_err() {
                    break;
                }
                n += 1;
                let next = t0 + Duration::from_secs(1) * n;
                while !stop_bg.load(Ordering::SeqCst) && Instant::now() < next {
                    std::thread::sleep(
                        next.saturating_duration_since(Instant::now())
                            .min(Duration::from_millis(50)),
                    );
                }
            }
            tally
        });
        Recorder {
            stop,
            handle: Some(handle),
            rx,
        }
    }

    /// The next reading; a recorder silent for ten seconds fails the case.
    pub fn next(&self) -> Sample {
        self.rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the recorder gave no reading for ten seconds")
    }

    /// Stops reading and returns the tally of the log, to be brought up to date once the
    /// collector has ended.
    pub fn finish(mut self) -> LogTally {
        self.stop.store(true, Ordering::SeqCst);
        self.handle.take().unwrap().join().unwrap()
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

// ---------------------------------------------------------------------------
// The phases
// ---------------------------------------------------------------------------

/// What one phase saw, from the reading that began it to the one that ended it.
pub struct PhaseStats {
    pub name: &'static str,
    pub base: Sample,
    pub last: Sample,
    pub busy: usize,
    pub held_peak: u64,
    pub delay_peak_ms: Option<i64>,
    pub slowest_rate: Option<f64>,
    pub user_ms: u64,
    pub sys_ms: u64,
    pub filter_cpu_ms: u64,
    pub rotatelogs_cpu_ms: u64,
    pub shell_cpu_ms: u64,
    pub footprint_peak: u64,
    pub filter_footprint_peak: u64,
    pub filter_qos: &'static str,
    pub level_after: Option<Duration>,
    pub ended_by: &'static str,
}

impl PhaseStats {
    pub fn new(name: &'static str, base: Sample, busy: usize) -> PhaseStats {
        PhaseStats {
            name,
            base,
            last: base,
            busy,
            held_peak: base.counts.held(),
            delay_peak_ms: base.delay_ms,
            slowest_rate: None,
            user_ms: 0,
            sys_ms: 0,
            filter_cpu_ms: 0,
            rotatelogs_cpu_ms: 0,
            shell_cpu_ms: 0,
            footprint_peak: 0,
            filter_footprint_peak: 0,
            filter_qos: "none",
            level_after: None,
            ended_by: "time",
        }
    }

    pub fn elapsed(&self) -> Duration {
        self.last.at.saturating_duration_since(self.base.at)
    }

    /// Takes in one reading and says whether the phase is over and why.
    pub fn add(&mut self, s: Sample, p: &Params, limit: Duration) -> bool {
        let gap = s.at.saturating_duration_since(self.last.at).as_secs_f64();
        if gap > 0.0 {
            let rate = (s.counts.lines_made - self.last.counts.lines_made) as f64 / gap;
            self.slowest_rate = Some(self.slowest_rate.map_or(rate, |r| r.min(rate)));
        }
        self.last = s;
        self.held_peak = self.held_peak.max(s.counts.held());
        if let Some(d) = s.delay_ms {
            self.delay_peak_ms = Some(self.delay_peak_ms.map_or(d, |p| p.max(d)));
        }
        let parts = [s.shell, s.filter, s.rotatelogs];
        self.user_ms += parts.iter().map(|u| u.user_ms).sum::<u64>();
        self.sys_ms += parts.iter().map(|u| u.sys_ms).sum::<u64>();
        self.footprint_peak = self
            .footprint_peak
            .max(parts.iter().map(|u| u.footprint_bytes).sum());
        self.filter_cpu_ms += s.filter.cpu_ms();
        self.rotatelogs_cpu_ms += s.rotatelogs.cpu_ms();
        self.shell_cpu_ms += s.shell.cpu_ms();
        self.filter_footprint_peak = self.filter_footprint_peak.max(s.filter.footprint_bytes);
        if s.filter.alive {
            self.filter_qos = s.filter.qos;
        }
        if s.counts.lines_not_made > self.base.counts.lines_not_made {
            self.ended_by = "queue_limit";
            return true;
        }
        if self.name == "relief" && level(&s, p) {
            self.level_after = Some(self.elapsed());
            self.ended_by = "level";
            return true;
        }
        self.elapsed() >= limit
    }

    pub fn lines_made(&self) -> u64 {
        self.last.counts.lines_made - self.base.counts.lines_made
    }

    /// How many times collect.sh was started again during the phase.
    pub fn restarts(&self) -> u64 {
        self.last.restarts - self.base.restarts
    }

    pub fn lines_written(&self) -> u64 {
        self.last.lines_written - self.base.lines_written
    }

    pub fn rate_reached(&self) -> f64 {
        self.lines_made() as f64 / self.elapsed().as_secs_f64().max(1e-3)
    }

    /// Growth of what the sensor holds, in bytes a second, from the phase's start to its end.
    pub fn held_growth(&self) -> f64 {
        (self.last.counts.held() as f64 - self.base.counts.held() as f64)
            / self.elapsed().as_secs_f64().max(1e-3)
    }

    pub fn filter_share(&self) -> f64 {
        self.filter_cpu_ms as f64 / self.elapsed().as_millis().max(1) as f64
    }

    pub fn line(&self, p: &Params) -> Value {
        let wall_ms = self.elapsed().as_millis() as u64;
        json!({
            "case": p.case_name(),
            "kind": "phase",
            "item": self.name,
            "mode": crate::measure::mode_name(),
            "phase": self.name,
            "wall_ms": wall_ms,
            "user_ms": self.user_ms,
            "sys_ms": self.sys_ms,
            "peak_footprint_bytes": self.footprint_peak,
            "busy_processes": self.busy,
            "rate_asked": p.rate,
            "rate_reached": round1(self.rate_reached()),
            "slowest_second_rate": self.slowest_rate.map(round1),
            "lines_made": self.lines_made(),
            "lines_written": self.lines_written(),
            "lines_unseen": self.last.counts.lines_unseen - self.base.counts.lines_unseen,
            "lines_dropped_at_restarts": self.last.counts.lines_dropped - self.base.counts.lines_dropped,
            "restarts": self.restarts(),
            "held_start_bytes": self.base.counts.held(),
            "held_end_bytes": self.last.counts.held(),
            "held_peak_bytes": self.held_peak,
            "held_growth_bytes_per_sec": self.held_growth().round() as i64,
            "delay_end_ms": self.last.delay_ms,
            "delay_peak_ms": self.delay_peak_ms,
            "filter_cpu_ms": self.filter_cpu_ms,
            "filter_share": round3(self.filter_share()),
            "filter_peak_footprint_bytes": self.filter_footprint_peak,
            "filter_qos": self.filter_qos,
            "rotatelogs_cpu_ms": self.rotatelogs_cpu_ms,
            "shell_cpu_ms": self.shell_cpu_ms,
            "level_after_ms": self.level_after.map(|d| d.as_millis() as u64),
            "ended_by": self.ended_by,
            "note": format!(
                "rate {}/{:.0}/s held {}->{} (peak {}, {}/s) delay end {} peak {} filter {:.0}% restarts {} ended by {}",
                p.rate,
                self.rate_reached(),
                mib(self.base.counts.held() as f64),
                mib(self.last.counts.held() as f64),
                mib(self.held_peak as f64),
                mib(self.held_growth()),
                secs(self.last.delay_ms),
                secs(self.delay_peak_ms),
                self.filter_share() * 100.0,
                self.restarts(),
                self.ended_by,
            ),
        })
    }
}

/// The log is level: its last line is at most `LEVEL_DELAY_MS` old and the sensor holds at most
/// one second of lines.
pub fn level(s: &Sample, p: &Params) -> bool {
    s.counts.held() <= p.rate * s.counts.line_bytes()
        && s.delay_ms.is_some_and(|d| d <= LEVEL_DELAY_MS)
}

/// One reading as a line of the figures.
pub fn second_line(p: &Params, phase: &PhaseStats, s: &Sample, t0: Instant) -> Value {
    let part = |u: &PartUse| {
        json!({
            "cpu_ms": u.cpu_ms(),
            "footprint_bytes": u.footprint_bytes,
            "alive": u.alive,
        })
    };
    json!({
        "case": p.case_name(),
        "kind": "second",
        "item": format!("{} {}s", phase.name, phase.elapsed().as_secs()),
        "mode": crate::measure::mode_name(),
        "phase": phase.name,
        "t_ms": s.at.saturating_duration_since(t0).as_millis() as u64,
        "phase_ms": phase.elapsed().as_millis() as u64,
        "lines_made": s.counts.lines_made,
        "lines_not_made": s.counts.lines_not_made,
        "lines_unseen": s.counts.lines_unseen,
        "restarts": s.restarts,
        "bytes_made": s.counts.bytes_made,
        "bytes_held": s.counts.held(),
        "lines_written": s.lines_written,
        "log_delay_ms": s.delay_ms,
        "filter": part(&s.filter),
        "rotatelogs": part(&s.rotatelogs),
        "shell": part(&s.shell),
    })
}

pub fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

pub fn round3(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}

pub fn mib(bytes: f64) -> String {
    format!("{:.1}M", bytes / 1_048_576.0)
}

pub fn secs(ms: Option<i64>) -> String {
    ms.map_or("-".to_string(), |ms| format!("{:.1}s", ms as f64 / 1000.0))
}
