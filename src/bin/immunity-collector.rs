//! A standalone reader for eslogger. Only the filter is shared, with immunity-filter.
//! The caller supplies a trusted daemon folder and sensor. The reader account's access
//! comes from the search and inherited read ACLs on switch/ and log/ respectively.
#![deny(unsafe_code)]

#[path = "immunity-filter.rs"]
#[allow(dead_code)] // The filter's own command line and main.
mod filter;

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, IntoRawFd};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const GIB: u64 = 1 << 30;
/// What the log may take once a file is a day old or the newer ones pass it.
const DEFAULT_CAP: u64 = 2 * GIB;
const MINUTE: Duration = Duration::from_secs(60);
const KINDS: [&str; 5] = [
    "exec",
    "create",
    "rename",
    "deleteextattr",
    "gatekeeper_user_override",
];

struct Settings {
    dir: PathBuf,
    log: PathBuf,
    switch: PathBuf,
    eslogger: String,
    cap: u64,
    bound: u64,
    restart: Duration,
}

fn settings() -> io::Result<Settings> {
    let mut dir = PathBuf::from("/Library/Application Support/ai.nuanu.immunity.core/event-level");
    let mut eslogger = "/usr/bin/eslogger".to_owned();
    let mut cap = DEFAULT_CAP;
    let mut bound = GIB;
    let mut restart = Duration::from_secs(10);
    let mut args = std::env::args().skip(1);
    let usage = || {
        io::Error::other(
            "immunity-collector [--dir folder] [--eslogger path] [--bound MiB] \
         [--log-gib GiB] [--restart-ms milliseconds]",
        )
    };
    while let Some(key) = args.next() {
        let value = args.next().filter(|v| !v.is_empty()).ok_or_else(usage)?;
        let number = || value.parse::<u64>().map_err(|_| usage());
        match key.as_str() {
            "--dir" => dir = value.into(),
            "--eslogger" => eslogger = value,
            "--log-gib" => {
                let n = number()?;
                if !(1..=1_048_576).contains(&n) {
                    return Err(usage());
                }
                cap = n * GIB;
            }
            "--bound" => bound = number()?.checked_mul(1 << 20).ok_or_else(usage)?,
            "--restart-ms" => restart = Duration::from_millis(number()?),
            _ => return Err(usage()),
        }
    }
    if !Path::new(&eslogger).is_absolute() {
        return Err(usage());
    }
    Ok(Settings {
        log: dir.join("log"),
        switch: dir.join("switch"),
        dir,
        eslogger,
        cap,
        bound,
        restart,
    })
}

fn private(dir: &Path, owner: u32) -> io::Result<()> {
    match DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        result => result?,
    }
    let m = dir.symlink_metadata()?;
    if !m.is_dir() || m.uid() != owner || m.mode() & 0o077 != 0 {
        return Err(io::Error::other(format!(
            "{} is not private",
            dir.display()
        )));
    }
    Ok(())
}

fn append(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

fn report(log: &Path, error: io::Error) {
    if let Ok(mut file) = append(&log.join("scripts.err")) {
        let _ = writeln!(file, "immunity-collector: {error}");
    }
}

fn replace(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let temp = path.with_extension("new");
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(mode)
        .open(&temp)?;
    file.write_all(bytes)?;
    file.set_permissions(Permissions::from_mode(mode))?;
    fs::rename(temp, path)
}

// The main thread owns the pipe and the child. A stop can reach the child even
// during a blocking read. Nobody can signal a pid after wait has released it.
struct Control {
    enabled: bool,
    ending: bool,
    pid: Option<libc::pid_t>,
}

static CONTROL: Mutex<Control> = Mutex::new(Control {
    enabled: false,
    ending: false,
    pid: None,
});
static CHANGED: Condvar = Condvar::new();

#[allow(unsafe_code)]
fn stop_sensor(pid: libc::pid_t) {
    // SAFETY: CONTROL keeps our child unreaped until we signal its positive pid.
    // Stop even a sensor that ignores TERM or has closed stdout but stayed alive.
    unsafe { libc::kill(pid, libc::SIGKILL) };
}

fn stop(ending: bool) {
    let mut state = CONTROL.lock().unwrap();
    state.enabled = false;
    state.ending |= ending;
    if let Some(pid) = state.pid {
        stop_sensor(pid);
    }
    CHANGED.notify_all();
    while state.pid.is_some() {
        state = CHANGED.wait(state).unwrap();
    }
}

#[allow(unsafe_code)]
fn on_signals() -> io::Result<()> {
    static FD: AtomicI32 = AtomicI32::new(-1);
    extern "C" fn wake(_: libc::c_int) {
        // SAFETY: __error gives this thread's errno. The write end stays open
        // for the life of the process. write is signal-safe and reads one byte.
        unsafe {
            let saved = *libc::__error();
            libc::write(FD.load(Ordering::SeqCst), [1u8].as_ptr().cast(), 1);
            *libc::__error() = saved;
        }
    }
    let (mut read, write) = io::pipe()?;
    // SAFETY: the pipe is open. A full pipe already holds a stop request.
    if unsafe { libc::fcntl(write.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } == -1 {
        return Err(io::Error::last_os_error());
    }
    FD.store(write.into_raw_fd(), Ordering::SeqCst);
    for signal in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: zero is an empty sigaction. The handler has C linkage and
        // the right signature. sigaction copies action and needs no old action.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = wake as extern "C" fn(libc::c_int) as libc::sighandler_t;
        action.sa_flags = libc::SA_RESTART;
        if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    thread::spawn(move || {
        let _ = read.read_exact(&mut [0]);
        stop(true);
    });
    Ok(())
}

struct Sensor {
    child: Child,
    input: BufReader<ChildStdout>,
    kinds: Vec<&'static str>,
}

impl Sensor {
    fn start(settings: &Settings, errors: &Path) -> io::Result<Self> {
        let kinds = Self::kinds(settings, errors)?;
        let errors = append(errors)?;
        let mut state = CONTROL.lock().unwrap();
        if !state.enabled || state.ending {
            return Err(io::ErrorKind::Interrupted.into());
        }
        // eslogger(1): "eslogger automatically suppresses events for all processes
        // that are part of its process group." It numbers an event before it leaves it
        // out (macOS 26.6.2), and every reader counts a gap in a kind's numbers as events
        // lost. So it has a group of its own: this daemon's few events (a log file made,
        // the mark of the minute) are recorded like anybody's and no number goes missing.
        let mut child = Command::new(&settings.eslogger)
            .args(&kinds)
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(errors)
            .spawn()?;
        state.pid = Some(child.id() as libc::pid_t);
        let input = BufReader::with_capacity(filter::BUFFER, child.stdout.take().unwrap());
        Ok(Self {
            child,
            input,
            kinds,
        })
    }

    fn kinds(settings: &Settings, errors: &Path) -> io::Result<Vec<&'static str>> {
        let output = Command::new(&settings.eslogger)
            .arg("--list-events")
            .stderr(append(errors)?)
            .output()?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "eslogger --list-events: {}",
                output.status
            )));
        }
        let list = String::from_utf8(output.stdout).map_err(io::Error::other)?;
        let kinds: Vec<_> = KINDS
            .into_iter()
            .filter(|k| list.lines().any(|line| line == *k))
            .collect();
        if kinds.is_empty() {
            return Err(io::Error::other("eslogger listed no usable events"));
        }
        Ok(kinds)
    }
}

impl Drop for Sensor {
    fn drop(&mut self) {
        let mut state = CONTROL.lock().unwrap();
        if let Some(pid) = state.pid {
            stop_sensor(pid);
            let _ = self.child.wait();
        }
        state.pid = None;
        CHANGED.notify_all();
        // Only now does Child drop the pipe, including on a filter or log error.
    }
}

fn recording(path: &Path) -> io::Result<&'static str> {
    match fs::read_to_string(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok("on"),
        Err(e) => Err(e),
        Ok(word) => match word.trim_end() {
            "off" => Ok("off"),
            "paused" => Ok("paused"),
            _ => Err(io::Error::other("unknown recording state")),
        },
    }
}

fn change(path: &Path, log: &Path, byte: u8) -> io::Result<&'static str> {
    if byte == b'0' {
        stop(false);
        let saved = match recording(path) {
            Ok("on") => replace(path, b"off\n", 0o600),
            Ok(_) => return Ok("not_recording"),
            Err(e) => Err(e),
        };
        if let Err(e) = saved {
            report(log, e);
        }
        return Ok("stopped");
    }
    match recording(path)? {
        "paused" => return Ok("left_paused"),
        "off" => fs::remove_file(path)?,
        _ => {}
    }
    let mut state = CONTROL.lock().unwrap();
    let already = state.enabled;
    state.enabled = true;
    CHANGED.notify_all();
    Ok(if already {
        "already_recording"
    } else {
        "started"
    })
}

fn serve(listener: UnixListener, path: PathBuf, log: PathBuf) {
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let mut byte = [0];
        let reply = if stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .is_err()
            || stream.read_exact(&mut byte).is_err()
            || !matches!(byte[0], b'0' | b'1')
        {
            "refused"
        } else {
            change(&path, &log, byte[0]).unwrap_or_else(|e| {
                report(&log, e);
                "failed"
            })
        };
        let _ = writeln!(stream, "{reply}");
    }
}

fn listen(path: &Path) -> io::Result<UnixListener> {
    if let Ok(meta) = path.symlink_metadata()
        && meta.file_type().is_socket()
        && UnixStream::connect(path).is_err_and(|e| e.kind() == io::ErrorKind::ConnectionRefused)
    {
        fs::remove_file(path)?;
    }
    let listener = UnixListener::bind(path)
        .map_err(|e| io::Error::other(format!("binding {}: {e}", path.display())))?;
    fs::set_permissions(path, Permissions::from_mode(0o666))?;
    Ok(listener)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

// The same civil-from-days calculation as figures::civil. The root program
// cannot import the core or call gmtime_r, and needs only UTC to the second.
fn stamp(second: u64) -> String {
    let z = second / 86_400 + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}T{:02}{:02}{:02}",
        second / 3600 % 24,
        second / 60 % 60,
        second % 60
    )
}

// Two starts in one second, including across a daemon restart, must never
// share a run. Check all segments, since retention may have taken the first.
fn run_name(log: &Path, at: u64, last: &mut u64) -> io::Result<String> {
    let mut second = at.max(*last + 1);
    let mut names = Vec::new();
    for entry in fs::read_dir(log)? {
        names.push(entry?.file_name());
    }
    loop {
        let run = stamp(second);
        let prefix = format!("exec-{run}-");
        if !names
            .iter()
            .any(|n| n.as_encoded_bytes().starts_with(prefix.as_bytes()))
        {
            *last = second;
            return Ok(run);
        }
        second += 1;
    }
}

const SEGMENT: u64 = 128 << 20;

struct Log<'a> {
    dir: &'a Path,
    run: String,
    rotated: &'a SyncSender<()>,
    file: Option<File>,
    start: u64,
    bytes: u64,
}

impl Log<'_> {
    fn line(&mut self, second: u64, line: &[u8]) -> io::Result<()> {
        let hour = second / 3600 * 3600;
        let start = match &mut self.file {
            None => hour,
            Some(_) if hour > self.start => hour,
            Some(_) if self.bytes >= SEGMENT && second > self.start => second,
            Some(file) => {
                file.write_all(line)?;
                self.bytes += line.len() as u64;
                return Ok(());
            }
        };
        let path = self
            .dir
            .join(format!("exec-{}-{}.jsonl", self.run, stamp(start)));
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)?;
        if let Err(e) = file.write_all(line) {
            let _ = fs::remove_file(path);
            return Err(e);
        }
        self.file = Some(file);
        self.start = start;
        self.bytes = line.len() as u64;
        // A pass already queued will see this file too.
        let _ = self.rotated.try_send(());
        Ok(())
    }
}

impl Write for Log<'_> {
    fn write(&mut self, line: &[u8]) -> io::Result<usize> {
        self.line(now(), line)?;
        Ok(line.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// Only the sensor keeps an append descriptor open. Replace the others so
// a reader of removed sees either the old file or the complete tail.
fn trim(path: &Path) -> io::Result<()> {
    let mut file = match OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        result => result?,
    };
    let meta = file.metadata()?;
    if meta.len() > 64 << 10 {
        let mut tail = [0; 16 << 10];
        file.seek(SeekFrom::End(-(tail.len() as i64)))?;
        file.read_exact(&mut tail)?;
        if file.metadata()?.len() == meta.len() {
            if !path.ends_with("eslogger.err") {
                return replace(path, &tail, 0o600);
            }
            file.rewind()?;
            file.write_all(&tail)?;
            file.set_len(tail.len() as u64)?;
            file.set_modified(meta.modified()?)?;
        }
    }
    Ok(())
}

fn log_name(name: &str) -> bool {
    let Some(base) = name
        .strip_prefix("exec-")
        .and_then(|n| n.strip_suffix(".jsonl"))
    else {
        return false;
    };
    let time = |s: &str| {
        s.bytes().enumerate().all(|(i, b)| {
            if i == 8 {
                b == b'T'
            } else {
                b.is_ascii_digit()
            }
        })
    };
    match base.split_once('-') {
        Some((run, start)) => run.len() == 15 && start.len() == 15 && time(run) && time(start),
        None => base.len() == 11 && time(base),
    }
}

fn retain(dir: &Path, cap: u64) -> io::Result<()> {
    let at = now();
    let mut files = Vec::new();
    let mut total = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !log_name(&name) {
            continue;
        }
        let meta = match entry.metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            result => result?,
        };
        if meta.is_file() {
            total += meta.len();
            files.push((meta.mtime(), meta.mtime_nsec(), name, meta.len()));
        }
    }
    files.sort_unstable();
    // In last-write order all expired files come before any taken by the cap. The last written
    // is the one being written, and is never taken.
    for (written, _, name, size) in files.iter().take(files.len().saturating_sub(1)) {
        let why = if (at as i64).saturating_sub(*written) > 86_400 {
            "age"
        } else if total > cap {
            "cap"
        } else {
            break;
        };
        fs::remove_file(dir.join(name))?;
        total -= size;
        writeln!(append(&dir.join("removed"))?, "{at} {name} {size} {why}")?;
    }
    Ok(())
}

fn tidy(dir: PathBuf, cap: u64, rotated: Receiver<()>) {
    loop {
        if let Err(e) = retain(&dir, cap) {
            report(&dir, e);
        }
        for name in ["scripts.err", "eslogger.err", "removed"] {
            if let Err(e) = trim(&dir.join(name)) {
                report(&dir, e);
            }
        }
        if let Err(RecvTimeoutError::Disconnected) = rotated.recv_timeout(MINUTE) {
            break;
        }
    }
}

fn heartbeat(log: PathBuf, every: Duration, mark: &str) {
    loop {
        let (state, _) = CHANGED
            .wait_timeout_while(CONTROL.lock().unwrap(), every, |s| !s.ending)
            .unwrap();
        if state.ending {
            return;
        }
        if state.pid.is_none() {
            continue;
        }
        drop(state);
        // A line that has to pass the sensor, the filter and the log.
        let beat = Command::new(mark).status();
        if let Err(e) = beat {
            report(&log, e);
        }
    }
}

// The old installation alone has run/. Until it goes, even sensor diagnostics
// stay outside event-level. Check again under both locks after the probe, so
// an off or a pause during the probe wins.
fn handover(top: &Path, phase: &str) -> io::Result<()> {
    let status = Command::new("/bin/sh")
        .env_clear()
        .args(["-c", r#". "$1" && handover "$2""#, "collector"])
        .arg(top.join("jobs.sh"))
        .arg(phase)
        .stderr(append(&top.join("collector.err"))?)
        .status()?;
    if !status.success() {
        return Err(io::Error::other(format!("handover {phase}: {status}")));
    }
    Ok(())
}

fn evidence(input: &mut BufReader<ChildStdout>) -> io::Result<()> {
    let (mut start, mut file) = (false, false);
    let mut line = Vec::new();
    let mut kept = Vec::new();
    while !start || !file {
        line.clear();
        kept.clear();
        if input.read_until(b'\n', &mut line)? == 0 {
            return Err(io::Error::other("sensor ended before both events arrived"));
        }
        if !filter::filter_line(&line, false, &mut kept) {
            continue;
        }
        let msg: serde_json::Value = serde_json::from_slice(&kept)?;
        let event = &msg["event"];
        start |= event["exec"]["target"]["executable"]["path"].is_string();
        file |= event["create"]["destination"].is_string()
            || event["rename"]["destination"].is_string()
            || event["deleteextattr"]["target"].is_string()
            || event["gatekeeper_user_override"]["file"].is_string();
    }
    Ok(())
}

fn probe(settings: &Settings, top: &Path) -> io::Result<Sensor> {
    let errors = top.join("collector.err");
    trim(&errors)?;
    handover(top, "check")?;
    let mut sensor = Sensor::start(settings, &errors)?;
    // The check itself starts programs and creates a file even on a quiet Mac.
    // It can also wake a blocking read when the earlier switch turns off.
    thread::scope(|scope| {
        let (done, rx) = mpsc::channel::<()>();
        scope.spawn(move || {
            while let Err(RecvTimeoutError::Timeout) = rx.recv_timeout(Duration::from_secs(1)) {
                if handover(top, "check").is_err() {
                    // The owner will reap the child after this scope joins.
                    let mut state = CONTROL.lock().unwrap();
                    state.enabled = false;
                    if let Some(pid) = state.pid {
                        stop_sensor(pid);
                    }
                    break;
                }
            }
        });
        let result = evidence(&mut sensor.input);
        drop(done);
        result
    })?;
    {
        let mut state = CONTROL.lock().unwrap();
        if sensor.child.try_wait()?.is_some() {
            state.pid = None;
            return Err(io::Error::other("probe sensor exited"));
        }
        if !state.enabled || state.ending {
            return Err(io::ErrorKind::Interrupted.into());
        }
    }
    handover(top, "ready")?;
    Ok(sensor)
}

fn collect(
    settings: &Settings,
    mut sensor: Sensor,
    rotated: &SyncSender<()>,
    last: &mut u64,
) -> io::Result<()> {
    let args: Vec<_> = std::iter::once(settings.eslogger.as_str())
        .chain(sensor.kinds.iter().copied())
        .collect();
    replace(
        &settings.dir.join("collects"),
        &serde_json::to_vec(&args)?,
        0o644,
    )?;
    let log = Log {
        dir: &settings.log,
        run: run_name(&settings.log, now(), last)?,
        rotated,
        file: None,
        start: 0,
        bytes: 0,
    };
    let pid = sensor.child.id() as libc::pid_t;
    // run gives write_all one whole line. BufWriter flushes before a line
    // that won't fit, and Log accepts the whole batch or returns an error.
    let mut output = BufWriter::with_capacity(filter::BUFFER, log);
    filter::run(&mut sensor.input, &mut output, settings.bound, || {
        filter::footprint(pid)
    })
    .map_err(|e| match e {
        filter::Failure::Read(e) | filter::Failure::Write(e) => e,
        filter::Failure::Gone => io::ErrorKind::BrokenPipe.into(),
    })
}

fn main() -> io::Result<()> {
    let settings = settings()?;
    let dir = settings.dir.symlink_metadata()?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    #[allow(unsafe_code)]
    let owner = unsafe { libc::geteuid() };
    if !dir.is_dir() || dir.uid() != owner || dir.mode() & 0o022 != 0 {
        return Err(io::Error::other("expected a trusted collector folder"));
    }
    on_signals().map_err(|e| io::Error::other(format!("setting up signals: {e}")))?;
    let mut first = None;
    while settings.dir.join("run").try_exists()? {
        let top = settings
            .dir
            .parent()
            .ok_or_else(|| io::Error::other("missing parent"))?;
        let meta = top.symlink_metadata()?;
        if !meta.is_dir() || meta.uid() != owner || meta.mode() & 0o022 != 0 {
            return Err(io::Error::other("expected a trusted install folder"));
        }
        CONTROL.lock().unwrap().enabled = true;
        match probe(&settings, top) {
            Ok(sensor) => {
                first = Some(sensor);
                break;
            }
            Err(e) => {
                if let Ok(mut errors) = append(&top.join("collector.err")) {
                    let _ = writeln!(errors, "{e}");
                }
                let (state, _) = CHANGED
                    .wait_timeout_while(CONTROL.lock().unwrap(), settings.restart, |s| !s.ending)
                    .unwrap();
                if state.ending {
                    return Ok(());
                }
            }
        }
    }
    private(&settings.log, owner)?;
    private(&settings.switch, owner)?;
    let path = settings.dir.join("recording");
    CONTROL.lock().unwrap().enabled = recording(&path)? == "on";
    let socket = settings.switch.join("sock");
    let listener = listen(&socket)?;
    let log = settings.log.clone();
    thread::spawn(move || serve(listener, path, log));
    let (rotated, rx) = mpsc::sync_channel(1);
    let log = settings.log.clone();
    let cleanup = thread::spawn(move || tidy(log, settings.cap, rx));
    let log = settings.log.clone();
    let pulse = thread::spawn(move || heartbeat(log, MINUTE, "/usr/bin/true"));

    let mut last = 0;
    let mut delay = Duration::ZERO;
    loop {
        let since = Instant::now();
        let mut state = CONTROL.lock().unwrap();
        while !state.ending {
            if !state.enabled && first.is_some() {
                drop(state);
                drop(first.take());
                state = CONTROL.lock().unwrap();
            } else if !state.enabled {
                state = CHANGED.wait(state).unwrap();
            } else if let Some(left) = delay.checked_sub(since.elapsed()) {
                state = CHANGED.wait_timeout(state, left).unwrap().0;
            } else {
                break;
            }
        }
        if state.ending {
            break;
        }
        drop(state);
        let result = first
            .take()
            .map_or_else(
                || Sensor::start(&settings, &settings.log.join("eslogger.err")),
                Ok,
            )
            .and_then(|sensor| collect(&settings, sensor, &rotated, &mut last));
        if let Err(e) = result
            && CONTROL.lock().unwrap().enabled
        {
            report(&settings.log, e);
        }
        delay = settings.restart;
    }
    drop(rotated);
    let _ = pulse.join();
    let _ = cleanup.join();
    fs::remove_file(socket)
}

#[cfg(test)]
#[path = "../../tests/common/mod.rs"]
#[allow(unsafe_code)] // The existing test helper checks UTC against macOS.
mod common;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mark_is_started_at_each_interval_while_a_sensor_runs_and_never_without_one() {
        let dir = common::Scratch::new("mark");
        let mark = dir.join("mark");
        fs::write(&mark, "#!/bin/sh\necho >> \"$0.ran\"\n").unwrap();
        fs::set_permissions(&mark, Permissions::from_mode(0o700)).unwrap();
        let ran = dir.join("mark.ran");
        let marks = || fs::read(&ran).map_or(0, |b| b.len());
        let (log, program) = (dir.to_path_buf(), mark.to_str().unwrap().to_owned());
        let pulse = thread::spawn(move || heartbeat(log, Duration::from_millis(10), &program));
        thread::sleep(Duration::from_millis(100));
        assert_eq!(marks(), 0);
        // No test signals this pid: only `stop` and the main loop do, and neither runs here.
        CONTROL.lock().unwrap().pid = Some(libc::pid_t::MAX);
        let since = Instant::now();
        while marks() < 2 {
            assert!(since.elapsed() < Duration::from_secs(10));
            thread::sleep(Duration::from_millis(5));
        }
        CONTROL.lock().unwrap().ending = true;
        CHANGED.notify_all();
        pulse.join().unwrap();
        *CONTROL.lock().unwrap() = Control {
            enabled: false,
            ending: false,
            pid: None,
        };
    }

    #[test]
    fn a_restart_in_the_same_second_skips_a_run_with_only_a_later_segment_left() {
        let dir = common::Scratch::new("restart");
        let at = 1_709_251_198;
        let mut last = 0;
        let first = run_name(&dir, at, &mut last).unwrap();
        assert_eq!(run_name(&dir, at, &mut last).unwrap(), stamp(at + 1));
        let later = format!("exec-{first}-{}.jsonl", stamp(at + 2));
        File::create(dir.join(later)).unwrap();
        assert_eq!(run_name(&dir, at, &mut 0).unwrap(), stamp(at + 1));
    }

    #[test]
    fn rotation_keeps_whole_lines_in_one_run_and_wakes_retention_at_size_and_hour() {
        let dir = common::Scratch::new("rotation");
        let (tx, rx) = mpsc::sync_channel(1);
        let mut log = Log {
            dir: &dir,
            run: stamp(1_709_251_198),
            rotated: &tx,
            file: None,
            start: 0,
            bytes: 0,
        };
        let second = 1_709_251_198; // The last two seconds of leap day 2024.
        let utc = |s| common::utc_iso(s).replace(['-', ':'], "");
        let path = |s| dir.join(format!("exec-{}-{}.jsonl", utc(second), utc(s)));
        log.line(second as u64, b"first\n").unwrap();
        rx.try_recv().unwrap();
        log.bytes = (128 << 20) - 1;
        log.line(second as u64, b"last\n").unwrap();
        assert!(rx.try_recv().is_err());
        log.line(second as u64 + 1, b"size\n").unwrap();
        rx.try_recv().unwrap();
        log.line(second as u64 + 2, b"hour\n").unwrap();
        rx.try_recv().unwrap();
        assert_eq!(fs::read(path(second - 3598)).unwrap(), b"first\nlast\n");
        assert_eq!(fs::read(path(second + 1)).unwrap(), b"size\n");
        assert_eq!(fs::read(path(second + 2)).unwrap(), b"hour\n");
    }

    #[test]
    fn retention_notes_age_before_cap_and_keeps_the_last_written_even_above_cap() {
        let dir = common::Scratch::new("retention");
        let old = "exec-20261212T18.jsonl";
        let large = "exec-20261212T180000-20261212T180000.jsonl";
        let newest = "exec-20261212T170000-20261212T170000.jsonl";
        let short = "exec-20261212T180000.jsonl";
        let other = "exec-20261212T180000-20261212T18000x.jsonl";
        for (name, age, bytes) in [
            (old, 86401, 2),
            (large, 60, 5),
            (newest, 1, 7),
            (short, 86402, 3),
            (other, 86402, 3),
        ] {
            let file = File::create(dir.join(name)).unwrap();
            file.set_len(bytes).unwrap();
            file.set_modified(SystemTime::now() - Duration::from_secs(age))
                .unwrap();
        }
        retain(&dir, 6).unwrap();
        assert!(!dir.join(old).exists() && !dir.join(large).exists());
        for name in [short, other] {
            assert_eq!(dir.join(name).metadata().unwrap().len(), 3);
        }
        assert_eq!(dir.join(newest).metadata().unwrap().len(), 7);
        let notes = fs::read_to_string(dir.join("removed")).unwrap();
        let notes: Vec<_> = notes
            .lines()
            .map(|s| {
                let (when, rest) = s.split_once(' ').unwrap();
                assert!(when.parse::<u64>().unwrap() <= now());
                rest
            })
            .collect();
        assert_eq!(notes, [format!("{old} 2 age"), format!("{large} 5 cap")]);
    }

    #[test]
    fn trimming_replaces_removed_and_scripts_err_and_leaves_open_readers_the_old_file() {
        let dir = common::Scratch::new("trim");
        for name in ["removed", "scripts.err"] {
            let path = dir.join(name);
            trim(&path).unwrap();
            let mut old = append(&path).unwrap();
            old.set_len(65536).unwrap();
            old.write_all(&[2; 16384]).unwrap();
            trim(&path).unwrap();
            assert_eq!(old.metadata().unwrap().len(), 65536 + 16384);
            assert_eq!(fs::read(path).unwrap(), [2; 16384]);
        }
    }

    #[test]
    fn trimming_keeps_the_tail_and_the_sensors_open_append_handle() {
        let dir = common::Scratch::new("trim");
        let path = dir.join("eslogger.err");
        let mut file = append(&path).unwrap();
        file.set_len(65536).unwrap();
        trim(&path).unwrap();
        assert_eq!(file.metadata().unwrap().len(), 65536);
        file.write_all(&[1; 16384]).unwrap();
        trim(&path).unwrap();
        file.write_all(&[2]).unwrap();
        let mut expected = vec![1; 16384];
        expected.push(2);
        assert_eq!(fs::read(path).unwrap(), expected);
    }
}
