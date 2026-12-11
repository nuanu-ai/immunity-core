//! Debug-only test gate for holding a check at a named point without reading any environment
//! variable. Compiled only into debug builds; release builds refuse the hidden flag and include
//! none of this code.
//!
//! A test passes `--test-gate <point>=<dir>` to `immunity run`. When the check reaches `<point>`,
//! `Gate::wait` creates `<dir>/ready` atomically without following links and without truncating
//! any file already there (`O_CREAT | O_EXCL | O_NOFOLLOW`), then waits up to a bounded limit
//! for `<dir>/go` to appear. The same seam records how many times each gathered source was read
//! before the lock and re-read under the lock, written once to `<dir>/counts` with the same
//! atomic creation flags.

#[cfg(debug_assertions)]
mod inner {
    use std::collections::BTreeMap;
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    /// Maximum time a gated check waits for the test to write `<dir>/go`.
    const MAX_WAIT: Duration = Duration::from_secs(30);
    const POLL: Duration = Duration::from_millis(10);

    /// A debug-only gate passed via `--test-gate <point>=<dir>`.
    pub struct Gate {
        point: String,
        dir: PathBuf,
        counts: Mutex<BTreeMap<&'static str, (usize, usize)>>,
    }

    impl Gate {
        /// Parses `<point>=<dir>`. `<point>` must be a non-empty ASCII identifier (`a-z`, `0-9`,
        /// `-`, `_`) and `<dir>` non-empty.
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
            Ok(Self {
                point: point.to_string(),
                dir: PathBuf::from(dir),
                counts: Mutex::new(BTreeMap::new()),
            })
        }

        /// Holds the check if `point` matches this gate's point, waiting up to `MAX_WAIT` for
        /// `<dir>/go`.
        pub fn wait(&self, point: &str) -> Result<(), String> {
            self.wait_for(point, MAX_WAIT)
        }

        /// `wait` with an explicit bound on how long it may wait.
        pub fn wait_for(&self, point: &str, limit: Duration) -> Result<(), String> {
            if self.point != point {
                return Ok(());
            }
            let marker = self.dir.join("ready");
            create_exclusive(&marker)?;
            let go = self.dir.join("go");
            let deadline = Instant::now() + limit;
            while std::fs::symlink_metadata(&go).is_err() {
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
            if let Ok(mut counts) = self.counts.lock() {
                counts.entry(source).or_default().0 += 1;
            }
        }

        /// Records one re-read of `source` during `apply` (under the run lock).
        pub fn note_apply(&self, source: &'static str) {
            if let Ok(mut counts) = self.counts.lock() {
                counts.entry(source).or_default().1 += 1;
            }
        }

        /// Writes the recorded read counts to `<dir>/counts` without following links or
        /// truncating an existing file.
        pub fn write_counts(&self) {
            let Ok(counts) = self.counts.lock() else {
                return;
            };
            if counts.is_empty() {
                return;
            }
            let mut body = String::new();
            for (source, (g, a)) in counts.iter() {
                use std::fmt::Write as _;
                let _ = writeln!(body, "{source} gather={g} apply={a}");
            }
            if let Ok(mut file) = create_exclusive(&self.dir.join("counts")) {
                let _ = file.write_all(body.as_bytes());
            }
        }
    }

    /// Creates a brand-new regular file at `path` without following a symbolic link and without
    /// truncating anything already there.
    fn create_exclusive(path: &Path) -> Result<std::fs::File, String> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| format!("cannot create gate marker {}: {e}", path.display()))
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
        }

        #[test]
        fn gate_records_and_writes_read_counts_without_truncating() {
            let dir = crate::common::Scratch::new("gate-counts");
            let gate = Gate::parse(&format!("after-gather={}", dir.display())).unwrap();
            gate.note_gather("brew");
            gate.note_apply("brew");
            gate.note_gather("other");
            gate.write_counts();
            assert_eq!(
                std::fs::read_to_string(dir.join("counts")).unwrap(),
                "brew gather=1 apply=1\nother gather=1 apply=0\n"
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
