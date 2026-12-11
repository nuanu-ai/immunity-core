//! Debug-only test gate for holding a check at a named point without reading any environment
//! variable. Compiled only into debug builds; release builds refuse the hidden flag and include
//! none of this code.
//!
//! A test passes `--test-gate <point>=<dir>` to `immunity run`. The gate opens `<dir>` once with
//! `O_NOFOLLOW_ANY` (refusing a folder that is a link or reached through one), and creates and
//! polls every file through that descriptor. When the check reaches `<point>`, `Gate::wait`
//! creates `ready` atomically without following links and without truncating any file already
//! there (`O_CREAT | O_EXCL | O_NOFOLLOW`), then waits up to a bounded limit for `go` to appear.
//! The same seam records how many times each source was read during `gather` or under the lock,
//! written once to `counts` with the same atomic creation flags.

#[cfg(debug_assertions)]
mod inner {
    use std::collections::BTreeMap;
    use std::ffi::{CStr, CString};
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::path::Path;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    /// Maximum time a gated check waits for the test to write `<dir>/go`.
    const MAX_WAIT: Duration = Duration::from_secs(30);
    const POLL: Duration = Duration::from_millis(10);

    /// A debug-only gate passed via `--test-gate <point>=<dir>`.
    pub struct Gate {
        point: String,
        dir: OwnedFd,
        counts: Mutex<BTreeMap<(&'static str, &'static str), usize>>,
    }

    impl Gate {
        /// Parses `<point>=<dir>` and opens `<dir>` with `O_NOFOLLOW_ANY`. `<point>` must be a
        /// non-empty ASCII identifier (`a-z`, `0-9`, `-`, `_`) and `<dir>` an existing real
        /// folder not reached through any symbolic link.
        pub fn parse(spec: &str) -> Result<Self, String> {
            let Some((point, dir)) = spec.split_once('=') else {
                return Err("--test-gate takes <point>=<dir>".to_string());
            };
            if point.is_empty()
                || !point.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_')
                })
            {
                return Err(format!("invalid --test-gate point: {point}"));
            }
            if dir.is_empty() {
                return Err("--test-gate needs a folder after '='".to_string());
            }
            let dir = open_dir(Path::new(dir))?;
            Ok(Self {
                point: point.to_string(),
                dir,
                counts: Mutex::new(BTreeMap::new()),
            })
        }

        /// Holds the check if `point` matches this gate's point, waiting up to `MAX_WAIT` for
        /// `go` in the gate folder.
        pub fn wait(&self, point: &str) -> Result<(), String> {
            self.wait_for(point, MAX_WAIT)
        }

        /// `wait` with an explicit bound on how long it may wait.
        pub fn wait_for(&self, point: &str, limit: Duration) -> Result<(), String> {
            if self.point != point {
                return Ok(());
            }
            let _ready = create_exclusive_at(self.dir.as_raw_fd(), c"ready")?;
            let deadline = Instant::now() + limit;
            while !exists_at(self.dir.as_raw_fd(), c"go") {
                let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                    break;
                };
                if left.is_zero() {
                    break;
                }
                std::thread::sleep(left.min(POLL));
            }
            Ok(())
        }

        /// Records one read of `source` during `gather` (before the run lock is taken).
        pub fn note_gather(&self, source: &'static str) {
            self.note(source, "gather");
        }

        /// Records one read of `source` while the run lock is held.
        pub fn note_under_lock(&self, source: &'static str) {
            self.note(source, "under_lock");
        }

        fn note(&self, source: &'static str, when: &'static str) {
            if let Ok(mut counts) = self.counts.lock() {
                *counts.entry((source, when)).or_default() += 1;
            }
        }

        /// Writes the recorded read counts to `counts` in the gate folder without following links
        /// or truncating an existing file.
        pub fn write_counts(&self) {
            let Ok(counts) = self.counts.lock() else {
                return;
            };
            if counts.is_empty() {
                return;
            }
            let mut body = String::new();
            for ((source, when), n) in counts.iter() {
                use std::fmt::Write as _;
                let _ = writeln!(body, "{source} {when}={n}");
            }
            if let Ok(mut file) = create_exclusive_at(self.dir.as_raw_fd(), c"counts") {
                let _ = file.write_all(body.as_bytes());
            }
        }
    }

    /// Opens `dir` as a directory descriptor without traversing any symbolic link along the path.
    fn open_dir(dir: &Path) -> Result<OwnedFd, String> {
        let cpath = CString::new(dir.as_os_str().as_encoded_bytes())
            .map_err(|_| format!("gate folder holds a NUL byte: {}", dir.display()))?;
        let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW_ANY | libc::O_CLOEXEC;
        // SAFETY: `cpath` is NUL-terminated and `open` takes no mode without `O_CREAT`.
        let fd = unsafe { libc::open(cpath.as_ptr(), flags) };
        if fd < 0 {
            return Err(format!(
                "cannot open gate folder {}: {}",
                dir.display(),
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `fd` was just returned by `open` and is owned exclusively here.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// Creates a brand-new regular file `name` inside `dir_fd` without following a symbolic link
    /// and without truncating anything already there.
    fn create_exclusive_at(dir_fd: RawFd, name: &CStr) -> Result<std::fs::File, String> {
        let flags =
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: `dir_fd` is a valid open directory descriptor, `name` is NUL-terminated, and
        // the variadic mode argument is promoted to `c_uint` as C requires.
        let fd = unsafe { libc::openat(dir_fd, name.as_ptr(), flags, 0o600 as libc::c_uint) };
        if fd < 0 {
            return Err(format!(
                "cannot create gate file {}: {}",
                name.to_string_lossy(),
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: `fd` was just returned by `openat` and is owned exclusively here.
        Ok(unsafe { std::fs::File::from_raw_fd(fd) })
    }

    /// Whether an entry `name` exists inside `dir_fd`, without following a symbolic link.
    fn exists_at(dir_fd: RawFd, name: &CStr) -> bool {
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `dir_fd` is a valid open directory descriptor, `name` is NUL-terminated, and
        // `st` points to writable `stat` storage.
        unsafe {
            libc::fstatat(
                dir_fd,
                name.as_ptr(),
                st.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            ) == 0
        }
    }
}

#[cfg(debug_assertions)]
pub use inner::Gate;

#[cfg(test)]
mod tests {
    #[cfg(debug_assertions)]
    mod debug {
        use super::super::Gate;
        use std::os::unix::fs::symlink;
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        #[test]
        fn gate_creates_marker_waits_for_go_and_bounds_wait_time() {
            let dir = crate::common::Scratch::new("gate-wait");
            let gate = Arc::new(Gate::parse(&format!("after-gather={}", dir.display())).unwrap());

            // A non-matching point returns immediately without creating a marker.
            gate.wait_for("other-point", Duration::from_secs(5))
                .unwrap();
            assert!(!dir.join("ready").exists());

            // Matching point creates `ready` and blocks until `go` appears.
            let g = Arc::clone(&gate);
            let handle = std::thread::spawn(move || {
                g.wait_for("after-gather", Duration::from_secs(5)).unwrap();
            });
            let mut waited = 0;
            while !dir.join("ready").exists() {
                assert!(waited < 200, "gate never created ready marker");
                std::thread::sleep(Duration::from_millis(10));
                waited += 1;
            }
            std::fs::write(dir.join("go"), "").unwrap();
            handle.join().unwrap();

            // Without `go`, wait stops at its bound rather than hanging forever.
            let dir2 = crate::common::Scratch::new("gate-timeout");
            let gate2 = Gate::parse(&format!("after-gather={}", dir2.display())).unwrap();
            let start = Instant::now();
            gate2
                .wait_for("after-gather", Duration::from_millis(60))
                .unwrap();
            assert!(start.elapsed() >= Duration::from_millis(50));
            assert!(start.elapsed() < Duration::from_secs(2));
            assert!(dir2.join("ready").exists());
        }

        #[test]
        fn gate_refuses_to_truncate_an_existing_file_or_follow_a_link() {
            // Existing regular file at `ready` must not be truncated.
            let dir = crate::common::Scratch::new("gate-existing");
            let ready = dir.join("ready");
            std::fs::write(&ready, "keep-me").unwrap();
            let gate = Gate::parse(&format!("after-gather={}", dir.display())).unwrap();
            assert!(
                gate.wait_for("after-gather", Duration::from_millis(50))
                    .is_err()
            );
            assert_eq!(std::fs::read_to_string(&ready).unwrap(), "keep-me");

            // Symlink to an existing file at `ready` must not be followed or truncate its target.
            let dir2 = crate::common::Scratch::new("gate-link-existing");
            let target = dir2.join("target");
            std::fs::write(&target, "secret").unwrap();
            symlink(&target, dir2.join("ready")).unwrap();
            let gate2 = Gate::parse(&format!("after-gather={}", dir2.display())).unwrap();
            assert!(
                gate2
                    .wait_for("after-gather", Duration::from_millis(50))
                    .is_err()
            );
            assert_eq!(std::fs::read_to_string(&target).unwrap(), "secret");

            // Dangling symlink at `ready` must not be followed to create its target.
            let dir3 = crate::common::Scratch::new("gate-link-dangling");
            let missing = dir3.join("should-not-exist");
            symlink(&missing, dir3.join("ready")).unwrap();
            let gate3 = Gate::parse(&format!("after-gather={}", dir3.display())).unwrap();
            assert!(
                gate3
                    .wait_for("after-gather", Duration::from_millis(50))
                    .is_err()
            );
            assert!(!missing.exists());

            // A gate folder that is a symlink, or reached through one, is refused.
            let dir4 = crate::common::Scratch::new("gate-link-dir");
            let real = dir4.join("real");
            let sub = real.join("sub");
            std::fs::create_dir_all(&sub).unwrap();
            let link = dir4.join("link");
            symlink(&real, &link).unwrap();
            assert!(Gate::parse(&format!("after-gather={}", link.display())).is_err());
            assert!(Gate::parse(&format!("after-gather={}", link.join("sub").display())).is_err());
            assert!(!real.join("ready").exists());
            assert!(!sub.join("ready").exists());
        }

        #[test]
        fn gate_records_and_writes_read_counts_without_truncating() {
            let dir = crate::common::Scratch::new("gate-counts");
            let gate = Gate::parse(&format!("after-gather={}", dir.display())).unwrap();
            gate.note_gather("brew");
            gate.note_gather("other");
            gate.note_under_lock("lockfiles");
            gate.write_counts();
            assert_eq!(
                std::fs::read_to_string(dir.join("counts")).unwrap(),
                "brew gather=1\nlockfiles under_lock=1\nother gather=1\n"
            );
            // A second write must not truncate or overwrite the existing counts file.
            gate.note_gather("brew");
            gate.write_counts();
            assert_eq!(
                std::fs::read_to_string(dir.join("counts")).unwrap(),
                "brew gather=1\nlockfiles under_lock=1\nother gather=1\n"
            );
        }

        #[test]
        fn gate_parse_rejects_bad_specs() {
            assert!(Gate::parse("no-equals").is_err());
            assert!(Gate::parse("=/tmp/x").is_err());
            assert!(Gate::parse("../bad=/tmp/x").is_err());
            assert!(Gate::parse("after-gather=").is_err());
        }
    }
}
