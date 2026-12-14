//! Outside resource sampler, JSONL figure writer, and process guards for the hard-conditions stand.
//!
//! All measurements come from outside the core through macOS `proc_pid_rusage` (`rusage_info_v4`)
//! over the target process and its descendants. Nothing here touches the core's store or code.

#![allow(dead_code)]

use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::mem::MaybeUninit;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Sampling cadence for the outside measure (5 times a second).
const SAMPLE_EVERY: Duration = Duration::from_millis(200);

/// Whether the stand runs in quick development mode (`IMMUNITY_STAND=small`).
pub fn is_small() -> bool {
    std::env::var("IMMUNITY_STAND").as_deref() == Ok("small")
}

pub fn mode_name() -> &'static str {
    if is_small() { "small" } else { "full" }
}

/// A whole number from the environment variable `name`, else `small` in small mode and `full`
/// otherwise.
pub fn param(name: &str, full: u64, small: u64) -> u64 {
    match std::env::var(name) {
        Ok(text) => text
            .parse()
            .unwrap_or_else(|_| panic!("{name} is a whole number, not {text:?}")),
        Err(_) if is_small() => small,
        Err(_) => full,
    }
}

/// Cumulative and peak resource measurements for a process tree.
#[derive(Clone, Copy, Debug, Default)]
pub struct Usage {
    pub wall_ms: u64,
    pub user_ms: u64,
    pub sys_ms: u64,
    pub curr_footprint_bytes: u64,
    pub peak_footprint_bytes: u64,
    pub disk_read_bytes: u64,
    pub disk_write_bytes: u64,
}

impl Usage {
    /// Delta between a later snapshot and an earlier snapshot of the same running process tree.
    pub fn delta_since(self, earlier: Usage, round_wall_ms: u64, round_peak_bytes: u64) -> Usage {
        Usage {
            wall_ms: round_wall_ms,
            user_ms: self.user_ms.saturating_sub(earlier.user_ms),
            sys_ms: self.sys_ms.saturating_sub(earlier.sys_ms),
            curr_footprint_bytes: self.curr_footprint_bytes,
            peak_footprint_bytes: round_peak_bytes.max(self.curr_footprint_bytes),
            disk_read_bytes: self.disk_read_bytes.saturating_sub(earlier.disk_read_bytes),
            disk_write_bytes: self
                .disk_write_bytes
                .saturating_sub(earlier.disk_write_bytes),
        }
    }

    /// Accumulates multiple sequential process runs into one combined summary.
    pub fn accumulate(&mut self, other: Usage) {
        self.user_ms = self.user_ms.saturating_add(other.user_ms);
        self.sys_ms = self.sys_ms.saturating_add(other.sys_ms);
        self.curr_footprint_bytes = other.curr_footprint_bytes;
        self.peak_footprint_bytes = self.peak_footprint_bytes.max(other.peak_footprint_bytes);
        self.disk_read_bytes = self.disk_read_bytes.saturating_add(other.disk_read_bytes);
        self.disk_write_bytes = self.disk_write_bytes.saturating_add(other.disk_write_bytes);
    }
}

struct SampleState {
    root_pid: i32,
    started: Instant,
    seen: HashMap<i32, libc::rusage_info_v4>,
    curr_footprint_bytes: u64,
    peak_combined_footprint_bytes: u64,
    round_peak_footprint_bytes: u64,
}

impl SampleState {
    fn sample(&mut self) {
        let pids = tree_pids(self.root_pid);
        let mut live_footprint: u64 = 0;
        for pid in pids {
            if let Some(info) = pid_rusage(pid) {
                live_footprint = live_footprint.saturating_add(info.ri_phys_footprint);
                self.seen.insert(pid, info);
            }
        }
        if live_footprint > 0 {
            self.curr_footprint_bytes = live_footprint;
            self.peak_combined_footprint_bytes =
                self.peak_combined_footprint_bytes.max(live_footprint);
            self.round_peak_footprint_bytes = self.round_peak_footprint_bytes.max(live_footprint);
        }
    }

    fn usage(&self) -> Usage {
        let mut desc_user: u64 = 0;
        let mut desc_sys: u64 = 0;
        let mut disk_read: u64 = 0;
        let mut disk_write: u64 = 0;
        let mut max_lifetime: u64 = 0;
        for (&pid, info) in &self.seen {
            if pid != self.root_pid {
                desc_user = desc_user.saturating_add(info.ri_user_time);
                desc_sys = desc_sys.saturating_add(info.ri_system_time);
            }
            disk_read = disk_read.saturating_add(info.ri_diskio_bytesread);
            disk_write = disk_write.saturating_add(info.ri_diskio_byteswritten);
            max_lifetime = max_lifetime.max(info.ri_lifetime_max_phys_footprint);
        }
        let (root_user, root_sys, child_user, child_sys) = self
            .seen
            .get(&self.root_pid)
            .map(|r| {
                (
                    r.ri_user_time,
                    r.ri_system_time,
                    r.ri_child_user_time,
                    r.ri_child_system_time,
                )
            })
            .unwrap_or((0, 0, 0, 0));
        // `ri_child_*_time` accounts for short-lived children already reaped by `root_pid`
        // between samples; taking max with sampled live descendants avoids double-counting.
        let total_user_ticks = root_user.saturating_add(desc_user.max(child_user));
        let total_sys_ticks = root_sys.saturating_add(desc_sys.max(child_sys));
        Usage {
            wall_ms: self.started.elapsed().as_millis() as u64,
            user_ms: mach_ticks_to_ms(total_user_ticks),
            sys_ms: mach_ticks_to_ms(total_sys_ticks),
            curr_footprint_bytes: self.curr_footprint_bytes,
            peak_footprint_bytes: self.peak_combined_footprint_bytes.max(max_lifetime),
            disk_read_bytes: disk_read,
            disk_write_bytes: disk_write,
        }
    }
}

/// Samples a process and every descendant of it in a background thread at `SAMPLE_EVERY`.
pub struct Sampler {
    state: Arc<Mutex<SampleState>>,
    wake: Arc<(Mutex<bool>, Condvar)>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl Sampler {
    pub fn start(root_pid: u32) -> Sampler {
        let state = Arc::new(Mutex::new(SampleState {
            root_pid: root_pid as i32,
            started: Instant::now(),
            seen: HashMap::new(),
            curr_footprint_bytes: 0,
            peak_combined_footprint_bytes: 0,
            round_peak_footprint_bytes: 0,
        }));
        {
            state.lock().unwrap().sample();
        }
        let wake = Arc::new((Mutex::new(false), Condvar::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let bg_state = Arc::clone(&state);
        let bg_wake = Arc::clone(&wake);
        let bg_stop = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            let (lock, cvar) = &*bg_wake;
            let mut stopped = lock.lock().unwrap();
            while !*stopped && !bg_stop.load(Ordering::Relaxed) {
                let (guard, _) = cvar.wait_timeout(stopped, SAMPLE_EVERY).unwrap();
                stopped = guard;
                if *stopped || bg_stop.load(Ordering::Relaxed) {
                    break;
                }
                drop(stopped);
                bg_state.lock().unwrap().sample();
                stopped = lock.lock().unwrap();
            }
        });
        Sampler {
            state,
            wake,
            stop,
            handle: Some(handle),
        }
    }

    /// Takes an immediate sample now.
    pub fn sample_now(&self) {
        self.state.lock().unwrap().sample();
    }

    /// Returns a snapshot of cumulative usage so far after taking an immediate sample.
    pub fn snapshot(&self) -> Usage {
        let mut s = self.state.lock().unwrap();
        s.sample();
        s.usage()
    }

    /// Resets the per-round footprint high-water mark and returns the current snapshot.
    pub fn begin_round(&self) -> Usage {
        let mut s = self.state.lock().unwrap();
        s.sample();
        s.round_peak_footprint_bytes = s.curr_footprint_bytes;
        s.usage()
    }

    /// Returns `(current_snapshot, round_peak_footprint_bytes)`.
    pub fn end_round(&self) -> (Usage, u64) {
        let mut s = self.state.lock().unwrap();
        s.sample();
        (s.usage(), s.round_peak_footprint_bytes)
    }

    /// Stops background sampling immediately, takes one final sample, and returns total usage.
    pub fn finish(mut self) -> Usage {
        let wall_ms = {
            let mut s = self.state.lock().unwrap();
            s.sample();
            s.started.elapsed().as_millis() as u64
        };
        self.stop_bg();
        let mut usage = self.state.lock().unwrap().usage();
        usage.wall_ms = wall_ms;
        usage
    }

    fn stop_bg(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let (lock, cvar) = &*self.wake;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for Sampler {
    fn drop(&mut self) {
        self.stop_bg();
    }
}

/// Waits for `child` up to `limit`, sampling its zombie state via `WNOWAIT` right before reaping
/// so even short-lived commands get an exact final `proc_pid_rusage` reading.
pub fn wait_measured(child: &mut Child, limit: Duration, sampler: &Sampler) -> Option<ExitStatus> {
    let pid = child.id() as libc::pid_t;
    let deadline = Instant::now() + limit;
    loop {
        let mut info = MaybeUninit::<libc::siginfo_t>::zeroed();
        // SAFETY: waitid with WNOWAIT inspects child exit status without reaping it.
        let rc = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                info.as_mut_ptr(),
                libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
            )
        };
        if rc == 0 {
            // SAFETY: waitid succeeded; si_pid is 0 if WNOHANG found the child still running.
            let si_pid = unsafe { (*info.as_ptr()).si_pid };
            if si_pid == pid {
                sampler.sample_now();
                return Some(child.wait().unwrap());
            }
        } else if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        if Instant::now() >= deadline {
            sampler.sample_now();
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Converts macOS Mach absolute time ticks (the unit of `ri_user_time` and `ri_system_time`) to ms.
/// `libc` deprecates `mach_timebase_info` in favour of `mach2`, which is not on the allowlist.
#[allow(deprecated)]
fn mach_ticks_to_ms(ticks: u64) -> u64 {
    static TIMEBASE: OnceLock<(u64, u64)> = OnceLock::new();
    let &(numer, denom) = TIMEBASE.get_or_init(|| {
        let mut info = libc::mach_timebase_info { numer: 0, denom: 0 };
        // SAFETY: info is a valid pointer to mach_timebase_info.
        let rc = unsafe { libc::mach_timebase_info(&mut info) };
        assert_eq!(rc, 0, "mach_timebase_info failed: {rc}");
        (u64::from(info.numer), u64::from(info.denom).max(1))
    });
    let ns = (u128::from(ticks) * u128::from(numer)) / u128::from(denom);
    (ns / 1_000_000) as u64
}

fn pid_rusage(pid: i32) -> Option<libc::rusage_info_v4> {
    let mut info = MaybeUninit::<libc::rusage_info_v4>::zeroed();
    // SAFETY: proc_pid_rusage fills rusage_info_v4 when flavor is RUSAGE_INFO_V4.
    let rc = unsafe {
        libc::proc_pid_rusage(
            pid,
            libc::RUSAGE_INFO_V4,
            info.as_mut_ptr().cast::<libc::rusage_info_t>(),
        )
    };
    if rc == 0 {
        // SAFETY: rc == 0 guarantees kernel initialized the struct.
        Some(unsafe { info.assume_init() })
    } else {
        None
    }
}

/// Returns `root_pid` and all current descendant PIDs using `libc::proc_listchildpids`.
fn tree_pids(root_pid: i32) -> Vec<i32> {
    let mut visited = HashSet::new();
    let mut out = Vec::with_capacity(8);
    let mut stack = vec![root_pid];
    let mut buf = vec![0i32; 256];
    // Cap traversal so a pathological process tree cannot loop unboundedly.
    const MAX_PIDS: usize = 512;
    while let Some(pid) = stack.pop() {
        if out.len() >= MAX_PIDS || !visited.insert(pid) {
            continue;
        }
        out.push(pid);
        let bytes = (buf.len() * std::mem::size_of::<libc::pid_t>()) as libc::c_int;
        // SAFETY: buf is valid writable memory of `bytes` bytes.
        let count = unsafe {
            libc::proc_listchildpids(pid, buf.as_mut_ptr().cast::<libc::c_void>(), bytes)
        };
        // libproc's proc_listchildpids returns how many pids it wrote, not how many bytes
        // (proc_listpids, which it calls, returns bytes, and it divides them by a pid's size).
        if count > 0 {
            for &child in &buf[..(count as usize).min(buf.len())] {
                if child > 0 && !visited.contains(&child) {
                    stack.push(child);
                }
            }
        }
    }
    out
}

/// One process as the outside measure reads it once: its program, its processor time so far,
/// the QoS class most of that time ran at, and its footprint now.
#[derive(Clone, Debug)]
pub struct Reading {
    pub pid: i32,
    pub path: String,
    pub user_ms: u64,
    pub sys_ms: u64,
    pub footprint_bytes: u64,
    pub qos: &'static str,
}

/// Reads one process, or `None` when it is gone.
pub fn reading(pid: i32) -> Option<Reading> {
    let info = pid_rusage(pid)?;
    let by_class = [
        ("default", info.ri_cpu_time_qos_default),
        ("maintenance", info.ri_cpu_time_qos_maintenance),
        ("background", info.ri_cpu_time_qos_background),
        ("utility", info.ri_cpu_time_qos_utility),
        ("legacy", info.ri_cpu_time_qos_legacy),
        ("user_initiated", info.ri_cpu_time_qos_user_initiated),
        ("user_interactive", info.ri_cpu_time_qos_user_interactive),
    ];
    let qos = by_class
        .into_iter()
        .filter(|&(_, time)| time > 0)
        .max_by_key(|&(_, time)| time)
        .map_or("none", |(class, _)| class);
    Some(Reading {
        pid,
        path: pid_path(pid),
        user_ms: mach_ticks_to_ms(info.ri_user_time),
        sys_ms: mach_ticks_to_ms(info.ri_system_time),
        footprint_bytes: info.ri_phys_footprint,
        qos,
    })
}

/// Reads `root_pid` and every descendant of it once, the root first.
pub fn tree_readings(root_pid: u32) -> Vec<Reading> {
    tree_pids(root_pid as i32)
        .into_iter()
        .filter_map(reading)
        .collect()
}

/// The program a process runs, or an empty text when it cannot be read.
fn pid_path(pid: i32) -> String {
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: buf is writable memory of the length given; proc_pidpath writes at most that much.
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n <= 0 {
        return String::new();
    }
    String::from_utf8_lossy(&buf[..n as usize]).into_owned()
}

/// Returns `(store_bytes, wal_bytes)` for `store.db` and its `-wal` sibling.
pub fn store_sizes(store: &Path) -> (u64, u64) {
    let db = std::fs::metadata(store).map(|m| m.len()).unwrap_or(0);
    let mut wal_os: OsString = store.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal = std::fs::metadata(PathBuf::from(wal_os))
        .map(|m| m.len())
        .unwrap_or(0);
    (db, wal)
}

/// Folder where the stand writes JSONL figures (`target/stand/`).
pub fn stand_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("IMMUNITY_STAND_OUTPUT") {
        PathBuf::from(dir)
    } else if let Ok(dir) = std::env::var("CARGO_TARGET_DIR") {
        PathBuf::from(dir).join("stand")
    } else {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("stand")
    }
}

/// Writes one JSON object per line under `target/stand/<case>.jsonl`.
pub struct Figures {
    file: File,
}

impl Figures {
    pub fn create(case: &str) -> Figures {
        let dir = stand_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(format!("{case}.jsonl"));
        let file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&path)
            .unwrap_or_else(|e| panic!("cannot open {}: {e}", path.display()));
        Figures { file }
    }

    pub fn write(&mut self, value: &Value) {
        writeln!(self.file, "{value}").unwrap();
        self.file.flush().unwrap();
    }
}

/// Guard that runs `/usr/bin/yes` with stdout discarded, a number of them for each logical core,
/// and kills and reaps every child by PID when dropped, including on panic.
pub struct BusyLoops {
    children: Vec<Child>,
}

impl BusyLoops {
    /// One busy process for each logical core: every core is taken.
    pub fn start_per_core() -> BusyLoops {
        BusyLoops::start(1)
    }

    /// `per_core` busy processes for each logical core: with many more runnable processes than
    /// cores, each process gets a small share of a processor, as on a Mac with a load average
    /// of `per_core` times its cores.
    pub fn start(per_core: usize) -> BusyLoops {
        let cores = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(4);
        // The guard holds each child as it is started, so a failed start reaps the rest.
        let mut busy = BusyLoops {
            children: Vec::with_capacity(cores * per_core),
        };
        for _ in 0..cores * per_core {
            let child = Command::new("/usr/bin/yes")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("failed to spawn /usr/bin/yes");
            busy.children.push(child);
        }
        busy
    }

    pub fn count(&self) -> usize {
        self.children.len()
    }

    pub fn stop(mut self) {
        self.kill_all();
    }

    fn kill_all(&mut self) {
        for child in &mut self.children {
            let pid = child.id() as libc::pid_t;
            // SAFETY: pid belongs to a child process spawned by this guard.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
        for child in &mut self.children {
            let _ = child.wait();
        }
        self.children.clear();
    }
}

impl Drop for BusyLoops {
    fn drop(&mut self) {
        self.kill_all();
    }
}

/// Small deterministic SplitMix64 generator for reproducible delays.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed)
    }

    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform value in `[lo, hi]` inclusive.
    pub fn range(&mut self, lo: u64, hi: u64) -> u64 {
        if hi <= lo {
            return lo;
        }
        lo + (self.next_u64() % (hi - lo + 1))
    }
}

/// Returns `(median, worst)` for a slice of durations in milliseconds.
pub fn median_and_worst(values: &[u64]) -> (u64, u64) {
    if values.is_empty() {
        return (0, 0);
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let median = sorted[sorted.len() / 2];
    let worst = *sorted.last().unwrap();
    (median, worst)
}
