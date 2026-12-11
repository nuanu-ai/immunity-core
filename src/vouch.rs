//! Whether files and folders a gather read or found absent are still as they were when the
//! check writes its result under the run lock, and the wrapper (`Taken`) that binds each
//! gathered value to the time its gather began.
//!
//! A gather records each path before reading it, with what `lstat` (or `lstat` plus `stat` for a
//! path allowed to follow links) gives: absent, or its device, inode, mode, size, modification
//! time and change time. Before applying what was gathered, the check stats the recorded paths
//! again. Where all still match, the gathered value and its own `observed_at` stand without
//! reading the source again under the lock; where any differs, or could not be looked at, the
//! apply reads that source again under the lock with the time of that read.

use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// How a path is looked at: `lstat` alone (never follows links, so safe beside folders macOS
/// protects), or `lstat` and, when the path is a symbolic link, `stat` on its target (only for a
/// path the reader is allowed to follow, such as a file given by a flag).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Look {
    Entry,
    Followed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Meta {
    dev: u64,
    ino: u64,
    mode: u32,
    size: u64,
    mtime: i64,
    mtime_nsec: i64,
    ctime: i64,
    ctime_nsec: i64,
}

impl Meta {
    fn of(m: &std::fs::Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            mode: m.mode(),
            size: m.size(),
            mtime: m.mtime(),
            mtime_nsec: m.mtime_nsec(),
            ctime: m.ctime(),
            ctime_nsec: m.ctime_nsec(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Stat {
    Absent,
    Present(Meta),
    /// Could not be looked at (e.g. `EACCES` on a parent folder): never vouches for itself.
    Unreadable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Stamp {
    entry: Stat,
    /// Present only for `Look::Followed` when `entry` is a symbolic link.
    target: Option<Stat>,
}

impl Stamp {
    fn of(path: &Path, look: Look) -> Self {
        let entry = stat_one(std::fs::symlink_metadata(path));
        let target = match (look, &entry) {
            (Look::Followed, Stat::Present(m)) if is_symlink_mode(m.mode) => {
                Some(stat_one(std::fs::metadata(path)))
            }
            _ => None,
        };
        Self { entry, target }
    }

    fn same(&self, other: &Self) -> bool {
        let same_stat = |a: &Stat, b: &Stat| match (a, b) {
            (Stat::Absent, Stat::Absent) => true,
            (Stat::Present(x), Stat::Present(y)) => x == y,
            _ => false,
        };
        same_stat(&self.entry, &other.entry)
            && match (&self.target, &other.target) {
                (None, None) => true,
                (Some(a), Some(b)) => same_stat(a, b),
                _ => false,
            }
    }
}

fn is_symlink_mode(mode: u32) -> bool {
    (mode & u32::from(libc::S_IFMT)) == u32::from(libc::S_IFLNK)
}

fn stat_one(res: std::io::Result<std::fs::Metadata>) -> Stat {
    match res {
        Ok(m) => Stat::Present(Meta::of(&m)),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            Stat::Absent
        }
        Err(_) => Stat::Unreadable,
    }
}

/// Paths a gather looked at, each with what `stat` gave then.
#[derive(Clone, Debug, Default)]
pub struct Vouch {
    seen: Vec<(PathBuf, Look, Stamp)>,
}

impl Vouch {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records `path` as `lstat` sees it now, without following a symbolic link. Call before
    /// reading `path` so any change during or after the read is caught at apply.
    pub fn record(&mut self, path: impl Into<PathBuf>) {
        self.push(path.into(), Look::Entry);
    }

    /// Records `path` as `lstat` sees it now and, if it is a symbolic link, what `stat` sees at
    /// its target. Use only for a path the reader is allowed to follow (never one that could lead
    /// into a folder macOS protects).
    pub fn record_followed(&mut self, path: impl Into<PathBuf>) {
        self.push(path.into(), Look::Followed);
    }

    fn push(&mut self, path: PathBuf, look: Look) {
        if self.seen.iter().any(|(p, l, _)| *p == path && *l == look) {
            return;
        }
        let stamp = Stamp::of(&path, look);
        self.seen.push((path, look, stamp));
    }

    /// Combines another `Vouch`'s recorded paths into this one, keeping the earlier stamp when a
    /// path was already recorded with the same lookup kind.
    #[allow(dead_code)]
    pub fn extend(&mut self, other: Vouch) {
        for (path, look, stamp) in other.seen {
            if !self.seen.iter().any(|(p, l, _)| *p == path && *l == look) {
                self.seen.push((path, look, stamp));
            }
        }
    }

    /// Whether every recorded path is still as it was when recorded.
    pub fn unchanged(&self) -> bool {
        self.seen
            .iter()
            .all(|(path, look, before)| before.same(&Stamp::of(path, *look)))
    }

    /// The recorded paths that differ from when they were recorded (or could not be looked at),
    /// in the order recorded. Empty when `unchanged()` is true.
    #[allow(dead_code)]
    pub fn changed(&self) -> Vec<&Path> {
        self.seen
            .iter()
            .filter(|(path, look, before)| !before.same(&Stamp::of(path, *look)))
            .map(|(path, _, _)| path.as_path())
            .collect()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// One source's gathered value, the time its gather began (`observed_at`), and the paths whose
/// `stat` vouches for it.
///
/// The fields are private so an apply cannot extract the value without checking `vouch` and
/// taking the `observed_at` that belongs to the value it writes.
pub struct Taken<T> {
    value: T,
    observed_at: i64,
    vouch: Vouch,
}

impl<T> Taken<T> {
    /// Gathers a source: reads the clock first, then runs `read` with an empty `Vouch` so every
    /// path inspected is recorded before it is read.
    pub fn gather(read: impl FnOnce(&mut Vouch) -> T) -> Self {
        let observed_at = crate::figures::now_secs();
        let mut vouch = Vouch::new();
        let value = read(&mut vouch);
        Self {
            value,
            observed_at,
            vouch,
        }
    }

    /// Returns `(value, observed_at)` for apply: when every recorded path still matches, returns
    /// what was gathered with its own `observed_at` without calling `reread`; otherwise reads the
    /// clock and runs `reread` under the lock.
    pub fn into_applied(self, reread: impl FnOnce() -> T) -> (T, i64) {
        if self.vouch.unchanged() {
            (self.value, self.observed_at)
        } else {
            let observed_at = crate::figures::now_secs();
            (reread(), observed_at)
        }
    }

    #[allow(dead_code)]
    pub fn observed_at(&self) -> i64 {
        self.observed_at
    }

    #[allow(dead_code)]
    pub fn changed(&self) -> Vec<&Path> {
        self.vouch.changed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn absent_paths_stay_unchanged_until_something_appears_there() {
        let dir = crate::common::Scratch::new("vouch-absent");
        let a = dir.join("a");
        let b = dir.join("b");
        let c = dir.join("c");
        let mut v = Vouch::new();
        v.record(&a);
        v.record(&b);
        v.record(&c);
        assert!(v.unchanged());
        assert!(v.changed().is_empty());

        // A file, a folder and a dangling symlink each break the vouch on their path alone.
        std::fs::write(&a, "x").unwrap();
        assert!(!v.unchanged());
        assert_eq!(v.changed(), vec![a.as_path()]);

        std::fs::create_dir(&b).unwrap();
        symlink(dir.join("nowhere"), &c).unwrap();
        assert_eq!(v.changed(), vec![a.as_path(), b.as_path(), c.as_path()]);
    }

    #[test]
    fn file_content_mode_replacement_and_removal_are_all_detected() {
        let dir = crate::common::Scratch::new("vouch-file");
        let file = dir.join("input.json");
        std::fs::write(&file, "first").unwrap();
        let mut v = Vouch::new();
        v.record(&file);
        assert!(v.unchanged());

        // Content change (different size / mtime / ctime).
        std::fs::write(&file, "second-longer").unwrap();
        assert!(!v.unchanged());
        assert_eq!(v.changed(), vec![file.as_path()]);

        // Re-record, then change permissions only (mode + ctime).
        let mut v = Vouch::new();
        v.record(&file);
        assert!(v.unchanged());
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!v.unchanged());

        // Re-record, then atomic rename replacement (new inode, same size).
        let mut v = Vouch::new();
        v.record(&file);
        assert!(v.unchanged());
        let tmp = dir.join("tmp.json");
        std::fs::write(&tmp, "second-longer").unwrap();
        std::fs::rename(&tmp, &file).unwrap();
        assert!(!v.unchanged());

        // Re-record, then delete.
        let mut v = Vouch::new();
        v.record(&file);
        assert!(v.unchanged());
        std::fs::remove_file(&file).unwrap();
        assert!(!v.unchanged());
    }

    #[test]
    fn folder_changes_when_an_entry_is_added_or_removed() {
        let dir = crate::common::Scratch::new("vouch-folder");
        let sub = dir.join("sub");
        std::fs::create_dir(&sub).unwrap();
        let mut v = Vouch::new();
        v.record(&sub);
        assert!(v.unchanged());

        let child = sub.join("new.txt");
        std::fs::write(&child, "hi").unwrap();
        assert!(!v.unchanged());
        assert_eq!(v.changed(), vec![sub.as_path()]);

        let mut v = Vouch::new();
        v.record(&sub);
        assert!(v.unchanged());
        std::fs::remove_file(&child).unwrap();
        assert!(!v.unchanged());
    }

    #[test]
    fn followed_vouch_catches_both_link_retargeting_and_target_changes() {
        let dir = crate::common::Scratch::new("vouch-symlink");
        let target_a = dir.join("a.json");
        let target_b = dir.join("b.json");
        let link = dir.join("link.json");
        std::fs::write(&target_a, "v1").unwrap();
        std::fs::write(&target_b, "other").unwrap();
        symlink(&target_a, &link).unwrap();

        // Entry-only vouch watches the link itself, not what it points to.
        let mut entry_only = Vouch::new();
        entry_only.record(&link);
        // Followed vouch watches both the link and its target.
        let mut followed = Vouch::new();
        followed.record_followed(&link);
        assert!(entry_only.unchanged());
        assert!(followed.unchanged());

        // Editing target_a in place: followed catches it, entry-only does not follow the link.
        std::fs::write(&target_a, "v2-edited").unwrap();
        assert!(entry_only.unchanged());
        assert!(!followed.unchanged());

        // Retargeting the symlink: both catch it.
        let mut followed = Vouch::new();
        followed.record_followed(&link);
        std::fs::remove_file(&link).unwrap();
        symlink(&target_b, &link).unwrap();
        assert!(!entry_only.unchanged());
        assert!(!followed.unchanged());

        // Deleting target_b (dangling link): followed catches it.
        let mut followed = Vouch::new();
        followed.record_followed(&link);
        assert!(followed.unchanged());
        std::fs::remove_file(&target_b).unwrap();
        assert!(!followed.unchanged());
    }

    #[test]
    fn an_unreadable_parent_never_vouches_for_its_path() {
        let dir = crate::common::Scratch::new("vouch-unreadable");
        let locked = dir.join("locked");
        std::fs::create_dir(&locked).unwrap();
        let inside = locked.join("f");
        std::fs::write(&inside, "x").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();

        let mut v = Vouch::new();
        v.record(&inside);
        let unchanged = v.unchanged();
        let changed_len = v.changed().len();

        // Restore permissions so Scratch cleanup removes it cleanly.
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!unchanged);
        assert_eq!(changed_len, 1);
    }

    #[test]
    fn taken_skips_reread_when_unchanged_and_rereads_with_fresh_time_when_changed() {
        let dir = crate::common::Scratch::new("vouch-taken");
        let file = dir.join("data.txt");
        std::fs::write(&file, "first").unwrap();

        // Fast path: unchanged file is not read again under the lock.
        let rereads = AtomicUsize::new(0);
        let taken = Taken::gather(|v| {
            v.record_followed(&file);
            std::fs::read_to_string(&file).unwrap()
        });
        let gathered_at = taken.observed_at();
        let (val, observed_at) = taken.into_applied(|| {
            rereads.fetch_add(1, Ordering::SeqCst);
            std::fs::read_to_string(&file).unwrap()
        });
        assert_eq!(val, "first");
        assert_eq!(observed_at, gathered_at);
        assert_eq!(rereads.load(Ordering::SeqCst), 0);

        // Changed path: file modified after gather is read again with a new observed_at.
        let taken = Taken::gather(|v| {
            v.record_followed(&file);
            std::fs::read_to_string(&file).unwrap()
        });
        let gathered_at = taken.observed_at();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        std::fs::write(&file, "second").unwrap();
        let (val, observed_at) = taken.into_applied(|| {
            rereads.fetch_add(1, Ordering::SeqCst);
            std::fs::read_to_string(&file).unwrap()
        });
        assert_eq!(val, "second");
        assert!(
            observed_at > gathered_at,
            "reread observed_at {observed_at} should be newer than gather {gathered_at}"
        );
        assert_eq!(rereads.load(Ordering::SeqCst), 1);
    }
}
