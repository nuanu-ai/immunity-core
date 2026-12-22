//! Watched roots and the in-process folder filter for `immunity watch`.
//!
//! Watching every file individually loads macOS's `fseventsd` on a Mac with many projects.
//! Instead, this module derives from one list of watched places (`places`) both:
//! - the smallest set of existing real-path root folders to hand to FSEvents (the home folder,
//!   each system place's folder from the table, each checkout outside the home folder, and any
//!   external link target's folder, dropping any root that lies under another); and
//! - a folder-to-readings filter table (`Table`), keeping an in-memory `lstat` signature for
//!   each watched name in exact-matched folders so writes to unrelated files in those folders
//!   trigger no reading, and a listing of each folder watched by its entries. FSEvents' callback
//!   only looks folders up in its `Index`; the watcher's own thread probes them. At the look
//!   every minute a new table takes them all again, and those that differ from the ones kept
//!   are read (`Table::compare`), whatever the events said.

mod derive;

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::checkouts;
use crate::fsevents::{self, Batch};
use crate::look::Absent;
use crate::watched::Reading;
#[cfg(test)]
use crate::{autorun, watched};

/// What watched readings have pending file-system changes: none yet, a set of readings
/// attributed from `Table` (never more entries than there are watched readings), or every place
/// (dropped, coalesced or unnamed events, or a full reading).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) enum Changed {
    #[default]
    None,
    Readings(BTreeSet<Reading>),
    EveryPlace,
}

impl Changed {
    /// These readings, or none.
    pub(super) fn of(readings: BTreeSet<Reading>) -> Changed {
        if readings.is_empty() {
            Changed::None
        } else {
            Changed::Readings(readings)
        }
    }

    pub(super) fn and(self, other: Changed) -> Changed {
        match (self, other) {
            (Changed::None, x) | (x, Changed::None) => x,
            (Changed::Readings(mut a), Changed::Readings(b)) => {
                a.extend(b);
                Changed::Readings(a)
            }
            _ => Changed::EveryPlace,
        }
    }
}

/// What `lstat` observed of a watched name: absent (`ENOENT`), present with its device, inode,
/// change time with nanoseconds, size and mode, not looked at because its folder no longer
/// leads to itself, or a failure with its error number. Kept in memory only, never in a file or
/// the store.
///
/// A change time is to the second on some volumes, so two changes in one second can leave the
/// same signature. As git does with an index entry that is "racily clean", a signature taken
/// less than `SETTLE_NS` after the change time it holds is not `settled`: it stands for nothing,
/// differs at the next comparison, and is taken again then. Once the change time is that much
/// older than the taking, the signature is trusted, so this never repeats for a file at rest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Signature {
    Absent,
    Present {
        dev: u64,
        ino: u64,
        ctime: i64,
        ctime_nsec: i64,
        size: u64,
        mode: u32,
        settled: bool,
    },
    Elsewhere,
    Failed(i32),
}

/// The change times, in nanoseconds since the epoch, that are settled for a signature taken at
/// `now`: those before it. One taking of many uses the time it began, which is earlier than
/// each one's own and so never trusts more.
pub(super) fn settled_before(now: std::time::SystemTime) -> i64 {
    now.duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX))
        .saturating_sub(crate::agent_folders::SETTLE_NS)
}

impl Signature {
    pub(super) fn of(path: &Path, settled_before: i64) -> Signature {
        Self::from_result(std::fs::symlink_metadata(path), settled_before)
    }

    fn from_meta(m: &std::fs::Metadata, settled_before: i64) -> Signature {
        use std::os::unix::fs::MetadataExt;
        Signature::Present {
            dev: m.dev(),
            ino: m.ino(),
            ctime: m.ctime(),
            ctime_nsec: m.ctime_nsec(),
            size: m.size(),
            mode: m.mode(),
            settled: m
                .ctime()
                .saturating_mul(1_000_000_000)
                .saturating_add(m.ctime_nsec())
                < settled_before,
        }
    }

    fn from_result(res: std::io::Result<std::fs::Metadata>, settled_before: i64) -> Signature {
        match res {
            Ok(m) => Self::from_meta(&m, settled_before),
            Err(e) if Absent::of(&e).is_some() => Signature::Absent,
            Err(e) => Signature::Failed(e.raw_os_error().unwrap_or(0)),
        }
    }

    /// Whether `now`, taken after `self`, says something changed: it is another signature, or
    /// `self` was not settled. The same failure again is no difference.
    fn differs(self, now: Signature) -> bool {
        matches!(self, Signature::Present { settled: false, .. }) || self != now
    }

    fn is(self, kind: libc::mode_t) -> bool {
        matches!(self, Signature::Present { mode, .. } if mode & libc::S_IFMT as u32 == kind as u32)
    }
}

/// What a folder watched by its entries held: its own `lstat` signature and the signature of
/// each direct entry, by name. An entry added, removed or changed, or the folder made, removed,
/// replaced or failing otherwise, is a difference. Kept in memory only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Listing {
    folder: Signature,
    entries: BTreeMap<OsString, Signature>,
}

impl Listing {
    /// Lists `dir`, whose parent was made real just before: it is read only when `lstat` says
    /// it is a folder, so a link in its place is never followed.
    pub(super) fn of(dir: &Path, settled_before: i64) -> Listing {
        let folder = Signature::of(dir, settled_before);
        Self::of_dir(dir, folder, settled_before)
    }

    /// Like `of`, using a `folder` signature already taken from `lstat(dir)`.
    fn of_dir(dir: &Path, folder: Signature, settled_before: i64) -> Listing {
        let mut entries = BTreeMap::new();
        if folder.is(libc::S_IFDIR) {
            let failed =
                |e: std::io::Error| Listing::only(Signature::Failed(e.raw_os_error().unwrap_or(0)));
            let list = match std::fs::read_dir(dir) {
                Ok(list) => list,
                Err(e) => return failed(e),
            };
            for entry in list {
                crate::progress::mark(crate::progress::Place::Entry);
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(e) => return failed(e),
                };
                entries.insert(
                    entry.file_name(),
                    Signature::of(&entry.path(), settled_before),
                );
            }
        }
        Listing { folder, entries }
    }

    /// The listing of a folder that was not listed, for what `folder` says.
    fn only(folder: Signature) -> Listing {
        Listing {
            folder,
            entries: BTreeMap::new(),
        }
    }

    fn differs(&self, now: &Listing) -> bool {
        self.folder.differs(now.folder)
            || self.entries.len() != now.entries.len()
            || self
                .entries
                .iter()
                .any(|(name, kept)| now.entries.get(name).is_none_or(|n| kept.differs(*n)))
    }
}

/// One or more distinct readings a watched name or folder belongs to: kept inline with no heap
/// allocation for the common case of one reading, and as a sorted, unique `Vec` for several.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Readings {
    One(Arc<Reading>),
    Many(Vec<Arc<Reading>>),
}

impl Readings {
    fn as_slice(&self) -> &[Arc<Reading>] {
        match self {
            Readings::One(r) => std::slice::from_ref(r),
            Readings::Many(v) => v.as_slice(),
        }
    }

    fn insert(&mut self, reading: Arc<Reading>) {
        match self {
            Readings::One(existing) => {
                if Arc::ptr_eq(existing, &reading) || *existing == reading {
                    return;
                }
                let mut v = Vec::with_capacity(2);
                if *existing < reading {
                    v.push(Arc::clone(existing));
                    v.push(reading);
                } else {
                    v.push(reading);
                    v.push(Arc::clone(existing));
                }
                *self = Readings::Many(v);
            }
            Readings::Many(v) => {
                if let Err(pos) = v.binary_search(&reading) {
                    v.insert(pos, reading);
                }
            }
        }
    }

    fn from_vec(mut v: Vec<Arc<Reading>>) -> Option<Self> {
        if v.is_empty() {
            return None;
        }
        v.sort();
        v.dedup();
        if v.len() == 1 {
            Some(Readings::One(v.pop().unwrap()))
        } else {
            v.shrink_to_fit();
            Some(Readings::Many(v))
        }
    }

    fn merge(&mut self, other: Readings) {
        match other {
            Readings::One(r) => self.insert(r),
            Readings::Many(v) => {
                for r in v {
                    self.insert(r);
                }
            }
        }
    }

    fn shrink_to_fit(&mut self) {
        if let Readings::Many(v) = self {
            v.shrink_to_fit();
        }
    }

    fn extend_owned(&self, out: &mut BTreeSet<Reading>) {
        for r in self.as_slice() {
            if !out.contains(r.as_ref()) {
                out.insert((**r).clone());
            }
        }
    }

    fn is_subset_of(&self, set: &BTreeSet<Reading>) -> bool {
        self.as_slice().iter().all(|r| set.contains(r.as_ref()))
    }

    #[cfg(test)]
    fn contains(&self, reading: &Reading) -> bool {
        match self {
            Readings::One(one) => one.as_ref() == reading,
            Readings::Many(v) => v.binary_search_by(|r| r.as_ref().cmp(reading)).is_ok(),
        }
    }
}

/// One watched name in an exact-matched folder: the readings it belongs to and the `lstat`
/// signature last observed for it.
///
/// Invariant: a signature kept is one that a reading due at or after its taking reads. The same
/// holds of the listing kept for a folder watched by its entries (`Subtree`). Only the watcher's
/// own thread takes them, one taking after another: when it probes the folders events named
/// (`probe`), at the look every minute (`compare`), each time making the readings of every
/// one that differs due, and right before a reading, for what that reading reads (`refresh`).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Watched {
    readings: Readings,
    signature: Signature,
}

/// A folder watched by its entries: the readings it belongs to and its listing last taken.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Subtree {
    readings: Readings,
    listing: Listing,
}

/// Maps each watched folder (by real path) to what a change in it means.
///
/// `exact` holds folders where specific direct names are watched (a file's folder, a link's
/// parent, or the nearest existing folder and missing folders on the way to a place whose own
/// folder is absent). Each folder's names are sorted and unique, and each watched name carries
/// its last `lstat` signature so a probe of the folder marks only the readings of names whose
/// signature differs from the one kept.
/// `subtrees` holds folders watched by their entries, where an event in the folder itself or
/// any folder under it marks its readings; each keeps its listing for the look every minute
/// (`compare`). `links` holds, sorted, every link the table resolved (a place that is a link, and
/// a link listed in a folder watched by its entries) with where it led: links on the way to a
/// target are not watched, so a link turned to another watched target of the same readings is
/// seen only there. `homes` are the home folders whose guarded folders a probe never enters.
/// The watcher's own thread owns the table; FSEvents' callback sees only its `Index`.
#[derive(Clone, Debug, Default)]
pub(super) struct Table {
    exact: HashMap<PathBuf, Vec<(PathBuf, Watched)>>,
    subtrees: HashMap<PathBuf, Subtree>,
    links: Vec<Link>,
    homes: Vec<PathBuf>,
}

/// A link resolved while a table was built and the final target it led to, `None` when it led
/// nowhere readable (nowhere, or into a guarded folder).
type Link = (PathBuf, Option<PathBuf>);

/// What one walk comparing a new `Table` against the one kept before it reports: the readings
/// whose kept signature or listing differs, and whether both tables watch the same folders,
/// names and readings.
pub(super) struct Comparison {
    pub changed: BTreeSet<Reading>,
    pub same_structure: bool,
}

/// What FSEvents' callback looks an event's folder up in: the exact-matched folders and the
/// readings of each folder watched by its entries. It makes no call to the file system.
#[derive(Debug, Default)]
pub(super) struct Index {
    exact: HashSet<PathBuf>,
    subtrees: HashMap<PathBuf, Readings>,
}

/// What one batch names: the readings of the folders watched by their entries that it is in,
/// or every place, and the exact-matched folders it names, to be probed.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Named<'a> {
    pub changed: Changed,
    pub folders: Vec<&'a Path>,
}

impl Index {
    /// Looks the folders of `batch` up. A batch that does not place its changes is every place.
    pub(super) fn attribute<'a>(&self, batch: Batch<'a>) -> Named<'a> {
        let Batch::Folders(folders) = batch else {
            return Named {
                changed: Changed::EveryPlace,
                folders: Vec::new(),
            };
        };
        let mut readings = BTreeSet::new();
        let mut exact = Vec::new();
        for folder in folders {
            if self.exact.contains(folder) {
                exact.push(folder);
            }
            for ancestor in folder.ancestors() {
                if let Some(r) = self.subtrees.get(ancestor) {
                    r.extend_owned(&mut readings);
                }
            }
        }
        Named {
            changed: Changed::of(readings),
            folders: exact,
        }
    }
}

impl Table {
    #[cfg(test)]
    pub(super) fn insert_exact(
        &mut self,
        folder: PathBuf,
        watched: PathBuf,
        existing: bool,
        reading: Arc<Reading>,
        settled_before: i64,
    ) {
        let entries = self.exact.entry(folder).or_default();
        match entries.binary_search_by(|(p, _)| p.cmp(&watched)) {
            Ok(i) => entries[i].1.readings.insert(reading),
            Err(i) => {
                let signature = if existing {
                    Signature::of(&watched, settled_before)
                } else {
                    Signature::Absent
                };
                entries.insert(
                    i,
                    (
                        watched,
                        Watched {
                            readings: Readings::One(reading),
                            signature,
                        },
                    ),
                );
            }
        }
    }

    #[cfg(test)]
    pub(super) fn insert_subtree(
        &mut self,
        folder: PathBuf,
        reading: Arc<Reading>,
        listing: Listing,
    ) {
        match self.subtrees.entry(folder) {
            std::collections::hash_map::Entry::Occupied(mut e) => {
                e.get_mut().readings.insert(reading);
            }
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert(Subtree {
                    readings: Readings::One(reading),
                    listing,
                });
            }
        }
    }

    /// Looks up one watched name in an exact-matched folder by binary search.
    #[cfg(test)]
    fn exact_entry(&self, folder: &Path, watched: &Path) -> Option<&Watched> {
        let entries = self.exact.get(folder)?;
        let idx = entries
            .binary_search_by(|(p, _)| p.as_path().cmp(watched))
            .ok()?;
        Some(&entries[idx].1)
    }

    /// What FSEvents' callback needs of this table.
    pub(super) fn index(&self) -> Index {
        Index {
            exact: self.exact.keys().cloned().collect(),
            subtrees: self
                .subtrees
                .iter()
                .map(|(folder, sub)| (folder.clone(), sub.readings.clone()))
                .collect(),
        }
    }

    /// Compares `self` with `old` in one walk: returns the readings of every watched name and
    /// entries folder held by both whose signature or listing, taken by this table as it was
    /// built, differs from the one `old` kept, together with whether `self` and `old` watch the
    /// same folders, names and readings (ignoring signatures and listings) and resolved the same
    /// links to the same targets.
    ///
    /// The differing readings are what makes a change read within about a minute whatever
    /// FSEvents said of it: a path spelled otherwise, a hard link written through its other
    /// name, a folder above renamed, or an event macOS coalesced away.
    pub(super) fn compare(&self, old: &Table) -> Comparison {
        let mut changed = BTreeSet::new();
        let mut same = self.exact.len() == old.exact.len()
            && self.subtrees.len() == old.subtrees.len()
            && self.links == old.links;

        for (folder, fresh_entries) in &self.exact {
            let Some(kept_entries) = old.exact.get(folder) else {
                same = false;
                continue;
            };
            let (mut i, mut j) = (0, 0);
            while i < fresh_entries.len() && j < kept_entries.len() {
                let (fp, fresh) = &fresh_entries[i];
                let (kp, kept) = &kept_entries[j];
                match fp.cmp(kp) {
                    Ordering::Equal => {
                        if fresh.readings != kept.readings {
                            same = false;
                        }
                        if kept.signature.differs(fresh.signature) {
                            fresh.readings.extend_owned(&mut changed);
                        }
                        i += 1;
                        j += 1;
                    }
                    Ordering::Less => {
                        same = false;
                        i += 1;
                    }
                    Ordering::Greater => {
                        same = false;
                        j += 1;
                    }
                }
            }
            if i < fresh_entries.len() || j < kept_entries.len() {
                same = false;
            }
        }

        for (folder, fresh) in &self.subtrees {
            let Some(kept) = old.subtrees.get(folder) else {
                same = false;
                continue;
            };
            if fresh.readings != kept.readings {
                same = false;
            }
            if kept.listing.differs(&fresh.listing) {
                fresh.readings.extend_owned(&mut changed);
            }
        }

        Comparison {
            changed,
            same_structure: same,
        }
    }

    /// Probes the exact-matched `folders` that events named: the readings of every watched name
    /// whose signature differs from the one kept, which keeps the new one. A folder that is not
    /// in the table, as after a look that dropped it, names nothing.
    pub(super) fn probe(
        &mut self,
        folders: &BTreeSet<PathBuf>,
        settled_before: i64,
    ) -> BTreeSet<Reading> {
        let homes: Vec<&Path> = self.homes.iter().map(PathBuf::as_path).collect();
        let mut out = BTreeSet::new();
        for folder in folders {
            crate::progress::mark(crate::progress::Place::Folder);
            if let Some(entries) = self.exact.get_mut(folder) {
                probe_folder(
                    folder,
                    entries,
                    &homes,
                    &|_| true,
                    settled_before,
                    Some(&mut out),
                );
            }
        }
        out
    }

    /// Takes again, right before a reading, the signature of every watched name and the listing
    /// of every folder watched by its entries that the reading reads whole: all of them for a
    /// reading of every place (`only` is `None`), else those whose readings are all in `only`.
    /// A name that also belongs to a reading not read keeps its signature, so a change to it is
    /// still a difference for that reading.
    pub(super) fn refresh(&mut self, only: Option<&BTreeSet<Reading>>, settled_before: i64) {
        let read = |readings: &Readings| only.is_none_or(|o| readings.is_subset_of(o));
        let homes: Vec<&Path> = self.homes.iter().map(PathBuf::as_path).collect();
        for (folder, entries) in &mut self.exact {
            crate::progress::mark(crate::progress::Place::Folder);
            if entries.iter().any(|(_, w)| read(&w.readings)) {
                probe_folder(folder, entries, &homes, &read, settled_before, None);
            }
        }
        for (folder, sub) in &mut self.subtrees {
            crate::progress::mark(crate::progress::Place::Folder);
            if read(&sub.readings) {
                sub.listing = match here(folder.parent().unwrap_or(folder), &homes) {
                    None => Listing::of(folder, settled_before),
                    Some(all) => Listing::only(all),
                };
            }
        }
    }
}

/// What every name in `folder` is now without looking at any, or `None` when `folder` still
/// leads to itself and its names are to be looked at: `Absent` when it or a folder on the way
/// is not there, `Elsewhere` when it leads elsewhere or into a guarded folder, `Failed` when it
/// could not be looked at.
fn here(folder: &Path, homes: &[&Path]) -> Option<Signature> {
    match crate::guarded::real(folder, homes) {
        crate::guarded::Real::At(real) if real == folder => None,
        crate::guarded::Real::Failed(e) if Absent::on_the_way(&e).is_some() => {
            Some(Signature::Absent)
        }
        crate::guarded::Real::Failed(e) => Some(Signature::Failed(e.raw_os_error().unwrap_or(0))),
        _ => Some(Signature::Elsewhere),
    }
}

/// Probes the watched names of one exact-matched folder whose readings `read` takes with
/// `lstat`, keeping each new signature, and adds to `changed`, when given, the readings of
/// every name whose signature differed.
///
/// The folder's path was real when the table was built, but a folder on the way may have been
/// replaced by a link since, and `lstat` of a name follows every link on the way to it, into a
/// folder macOS asks permission for too. So the folder is made real again first, by
/// `guarded::real`, which never enters a guarded folder, and its names are probed only when it
/// is still the same path. Otherwise no name is looked at, and each takes what `here` says of
/// the folder: a difference when it becomes so, and none while it stays so.
fn probe_folder(
    folder: &Path,
    entries: &mut [(PathBuf, Watched)],
    homes: &[&Path],
    read: &dyn Fn(&Readings) -> bool,
    settled_before: i64,
    mut changed: Option<&mut BTreeSet<Reading>>,
) {
    let all = here(folder, homes);
    for (path, watched) in entries.iter_mut() {
        crate::progress::mark(crate::progress::Place::Entry);
        if !read(&watched.readings) {
            continue;
        }
        let now = all.unwrap_or_else(|| Signature::of(path, settled_before));
        if let Some(out) = changed.as_deref_mut()
            && watched.signature.differs(now)
        {
            watched.readings.extend_owned(out);
        }
        watched.signature = now;
    }
}

/// The roots, filter table and metadata derived in one pass from `places`.
pub(super) struct Derived {
    /// Existing real-path root folders to hand to FSEvents, each accepted by `fsevents::refuses`
    /// and none lying under another.
    pub roots: Vec<PathBuf>,
    /// In-process folder-to-readings filter table for every covered watched place.
    pub table: Table,
    /// Count of distinct watched paths covered by `table` and `roots` (for the `watching` line).
    pub places: usize,
    /// Places that could not be looked at, or whose root FSEvents refuses, each with why.
    pub left: BTreeMap<PathBuf, String>,
}

/// One watched place: its path, whether it is a folder whose entries are watched, and the
/// reading it belongs to.
#[cfg(test)]
pub(super) struct Place {
    pub path: PathBuf,
    pub folder: bool,
    pub reading: Arc<Reading>,
}

/// Visits every watched place on this machine: the table of places, the hooks folder and Git
/// configuration of each checkout, the files of each checkout through which something runs by
/// itself (`autorun::files`), and the places of the home folder through which a tool's own
/// settings do (`autorun::home_places`). Each distinct reading is allocated once and shared.
#[cfg(test)]
fn for_each_place(
    home: &Path,
    system: &Path,
    machine: &str,
    found: &[checkouts::Checkout],
    homes: &[&Path],
    parsed: &mut crate::git_hooks::Parsed,
    mut visit: impl FnMut(Place),
) {
    let mut machine_readings: HashMap<String, Arc<Reading>> = HashMap::new();
    let mut for_machine = |kind: &str| -> Arc<Reading> {
        if let Some(r) = machine_readings.get(kind) {
            return Arc::clone(r);
        }
        let r = Arc::new((machine.to_string(), kind.to_string()));
        machine_readings.insert(kind.to_string(), Arc::clone(&r));
        r
    };
    let hook_readings: Vec<Arc<Reading>> = found
        .iter()
        .map(|c| {
            Arc::new((
                format!("checkout:{machine}/{}", c.rel),
                watched::HOOK_KIND.to_string(),
            ))
        })
        .collect();
    let mut emit = |path: PathBuf, folder: bool, reading: &Arc<Reading>| {
        visit(Place {
            path,
            folder,
            reading: Arc::clone(reading),
        });
    };
    for (p, (_, kind)) in autorun::places().filter(|(p, _)| p.watch == autorun::Watch::Live) {
        let folder = p.part == autorun::Part::Entries;
        match p.scope {
            autorun::Scope::Home => {
                let reading = for_machine(kind);
                for path in p.paths {
                    emit(home.join(path), folder, &reading);
                }
            }
            autorun::Scope::System => {
                let reading = for_machine(kind);
                for path in p.paths {
                    emit(system.join(path), folder, &reading);
                }
            }
            _ => {
                for path in p.paths {
                    for (i, c) in found.iter().enumerate() {
                        if kind == watched::HOOK_KIND {
                            emit(c.path.join(path), folder, &hook_readings[i]);
                        } else {
                            let reading = Arc::new((
                                format!("checkout:{machine}/{}", c.rel),
                                kind.to_string(),
                            ));
                            emit(c.path.join(path), folder, &reading);
                        }
                    }
                }
            }
        }
    }
    let git = (!found.is_empty())
        .then(|| crate::git_hooks::Config::new(home, system, homes, std::mem::take(parsed)));
    let checkout_files: Vec<(&'static str, Arc<Reading>)> = if found.is_empty() {
        Vec::new()
    } else {
        autorun::files()
            .into_iter()
            .map(|(file, kind)| (file, for_machine(&kind)))
            .collect()
    };
    for (i, c) in found.iter().enumerate() {
        use crate::git_hooks::{Folder, Unread};
        let git = git.as_ref().unwrap();
        let hook = &hook_readings[i];
        // `.git/hooks` is watched above; the configuration adds the folder it names.
        for config in git.sources() {
            emit(config.clone(), false, hook);
        }
        for path in [".git/config", ".git/config.worktree", ".git/commondir"] {
            emit(c.path.join(path), false, hook);
        }
        let folder = git.folder(&c.path, home, homes, &[]);
        for (path, names) in folder.configured() {
            for name in names {
                emit(path.join(name), false, hook);
            }
        }
        if let Folder::Unknown(Unread::GitFile) = folder {
            emit(c.path.join(".git"), false, hook);
        }
        for (file, reading) in &checkout_files {
            emit(c.path.join(file), false, reading);
        }
    }
    for (place, folder, kind) in autorun::home_places() {
        let reading = for_machine(&kind);
        emit(home.join(place), folder, &reading);
    }
    // The look decides what is kept, and one with no checkout keeps nothing: a reading only adds.
    *parsed = git.map(|git| git.parsed()).unwrap_or_default();
}

#[cfg(test)]
pub(super) fn places(
    home: &Path,
    system: &Path,
    machine: &str,
    found: &[checkouts::Checkout],
    homes: &[&Path],
    parsed: &mut crate::git_hooks::Parsed,
) -> Vec<Place> {
    let mut out = Vec::new();
    for_each_place(home, system, machine, found, homes, parsed, |p| out.push(p));
    out
}

/// Derives the watched roots and folder filter table in one pass over the watched places, its
/// signatures settled when their change time is before `settled_before` (`settled_before`).
#[cfg(test)]
pub(super) fn derive(
    home: &Path,
    system: &Path,
    machine: &str,
    found: &[checkouts::Checkout],
    homes: &[&Path],
    parsed: &mut crate::git_hooks::Parsed,
    settled_before: i64,
) -> Derived {
    derive::derive(
        home,
        system,
        machine,
        found,
        homes,
        parsed,
        settled_before,
        false,
    )
}

/// Like `derive`, skipping checkouts in `found` whose path leads into a guarded folder (checked
/// once per checkout during the pass rather than in a separate pre-pass).
pub(super) fn derive_unguarded(
    home: &Path,
    system: &Path,
    machine: &str,
    found: &[checkouts::Checkout],
    homes: &[&Path],
    parsed: &mut crate::git_hooks::Parsed,
    settled_before: i64,
) -> Derived {
    derive::derive(
        home,
        system,
        machine,
        found,
        homes,
        parsed,
        settled_before,
        true,
    )
}

/// An entry whose own root FSEvents refuses (or whose signatures wait for `finish`), deferred
/// until candidate roots are collapsed.
struct Deferred {
    watched: PathBuf,
    readings: Readings,
    kind: EntryKind,
    root: PathBuf,
}

/// Accumulates resolved places directly into sorted, deduplicated per-folder entries without a
/// second copy of the table, deferring only entries whose own root FSEvents refuses until all
/// candidate roots are collapsed. Each exact entry carries whether it is itself a watched place
/// (`bool`) as opposed to a missing intermediate folder.
#[derive(Default)]
struct Builder {
    candidates: BTreeSet<PathBuf>,
    exact: HashMap<PathBuf, Vec<(PathBuf, Watched, bool)>>,
    subtrees: HashMap<PathBuf, Subtree>,
    deferred: Vec<Deferred>,
    left: BTreeMap<PathBuf, String>,
}

impl Builder {
    fn add_candidate(&mut self, root: &Path) {
        if !self.candidates.contains(root) {
            self.candidates.insert(root.to_path_buf());
        }
    }

    /// Inserts one already-probed exact entry into `folder`, keeping its entries sorted and
    /// unique in place.
    fn insert_exact(
        &mut self,
        folder: &Path,
        watched: PathBuf,
        readings: Readings,
        signature: Signature,
        is_place: bool,
    ) {
        if let Some(entries) = self.exact.get_mut(folder) {
            match entries.binary_search_by(|(p, _, _)| p.as_path().cmp(&watched)) {
                Ok(i) => {
                    entries[i].1.readings.merge(readings);
                    entries[i].2 |= is_place;
                }
                Err(i) => {
                    entries.insert(
                        i,
                        (
                            watched,
                            Watched {
                                readings,
                                signature,
                            },
                            is_place,
                        ),
                    );
                }
            }
        } else {
            self.exact.insert(
                folder.to_path_buf(),
                vec![(
                    watched,
                    Watched {
                        readings,
                        signature,
                    },
                    is_place,
                )],
            );
        }
    }

    /// Inserts a pre-sorted, unique batch of exact entries for `folder`, moving it directly when
    /// `folder` is new and merging in sorted order on the rare collision.
    fn insert_sorted_folder(&mut self, folder: PathBuf, incoming: Vec<(PathBuf, Watched, bool)>) {
        if incoming.is_empty() {
            return;
        }
        match self.exact.entry(folder) {
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert(incoming);
            }
            std::collections::hash_map::Entry::Occupied(mut e) => {
                let existing = e.get_mut();
                let old = std::mem::take(existing);
                let mut merged = Vec::new();
                let mut a_iter = old.into_iter().peekable();
                let mut b_iter = incoming.into_iter().peekable();
                while let (Some((ap, _, _)), Some((bp, _, _))) = (a_iter.peek(), b_iter.peek()) {
                    match ap.cmp(bp) {
                        Ordering::Less => merged.push(a_iter.next().unwrap()),
                        Ordering::Greater => merged.push(b_iter.next().unwrap()),
                        Ordering::Equal => {
                            let (p, mut w, a_place) = a_iter.next().unwrap();
                            let (_, bw, b_place) = b_iter.next().unwrap();
                            w.readings.merge(bw.readings);
                            merged.push((p, w, a_place || b_place));
                        }
                    }
                }
                merged.extend(a_iter);
                merged.extend(b_iter);
                *existing = merged;
            }
        }
    }

    #[cfg(test)]
    fn add(&mut self, entry: Entry) {
        self.add_candidate(&entry.root);
        self.deferred.push(Deferred {
            watched: entry.watched,
            readings: Readings::One(entry.reading),
            kind: entry.kind,
            root: entry.root,
        });
    }

    fn add_readings(
        &mut self,
        watched: PathBuf,
        readings: Readings,
        kind: EntryKind,
        root: PathBuf,
        settled_before: i64,
    ) {
        // `fsevents::refuses` rejects a path only when it is not UTF-8 or longer than `LONGEST`.
        // Every candidate root is canonical, so an ancestor of an accepted `root` is shorter and
        // valid UTF-8 too, and can never be refused. Only entries whose own root fails `refuses`
        // can end up under a refused root (or be saved by an accepted ancestor root seen later),
        // so only those wait for `collapse_roots`.
        if fsevents::refuses(&root).is_some() {
            self.candidates.insert(root.clone());
            self.deferred.push(Deferred {
                watched,
                readings,
                kind,
                root,
            });
            return;
        }
        self.candidates.insert(root);
        self.accept(watched, readings, kind, settled_before);
    }

    fn accept(
        &mut self,
        watched: PathBuf,
        readings: Readings,
        kind: EntryKind,
        settled_before: i64,
    ) {
        match kind {
            EntryKind::Exact(steps) => {
                self.add_exact(steps, readings, true, settled_before);
            }
            EntryKind::Subtree(listing) => {
                self.add_subtree(watched, readings, listing);
            }
            EntryKind::Both(steps, listing) => {
                self.add_exact(steps, readings.clone(), false, settled_before);
                self.add_subtree(watched, readings, listing);
            }
        }
    }

    fn add_exact(
        &mut self,
        steps: Vec<(PathBuf, PathBuf, bool)>,
        readings: Readings,
        mark_place: bool,
        settled_before: i64,
    ) {
        let last = steps.len().saturating_sub(1);
        let mut readings = Some(readings);
        for (i, (folder, watched, existing)) in steps.into_iter().enumerate() {
            let is_place = mark_place && i == last;
            let r = if i == last {
                readings.take().unwrap()
            } else {
                readings.as_ref().unwrap().clone()
            };
            let signature = if existing {
                Signature::of(&watched, settled_before)
            } else {
                Signature::Absent
            };
            self.insert_exact(&folder, watched, r, signature, is_place);
        }
    }

    fn add_subtree(&mut self, folder: PathBuf, readings: Readings, listing: Listing) {
        match self.subtrees.entry(folder) {
            std::collections::hash_map::Entry::Occupied(mut e) => {
                e.get_mut().readings.merge(readings);
            }
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert(Subtree { readings, listing });
            }
        }
    }

    /// Collapses candidate roots, drops any root FSEvents refuses (moving deferred entries under
    /// it to `left` and accepting the rest), moves each folder's sorted exact entries into the
    /// table without re-sorting, and counts distinct covered paths without an extra set.
    fn finish(mut self, settled_before: i64) -> Derived {
        let collapsed = collapse_roots(std::mem::take(&mut self.candidates));
        let mut roots = Vec::new();
        let mut refused: Vec<(PathBuf, &'static str)> = Vec::new();
        for root in collapsed {
            match fsevents::refuses(&root) {
                None => roots.push(root),
                Some(why) => refused.push((root, why)),
            }
        }

        let deferred = std::mem::take(&mut self.deferred);
        for entry in deferred {
            crate::progress::mark(crate::progress::Place::Folder);
            if let Some((_, why)) = refused.iter().find(|(bad, _)| entry.root.starts_with(bad)) {
                self.left.insert(entry.watched, (*why).to_string());
                continue;
            }
            self.accept(entry.watched, entry.readings, entry.kind, settled_before);
        }

        for sub in self.subtrees.values_mut() {
            sub.readings.shrink_to_fit();
        }

        // Every accepted watched path is either in `subtrees` or marked `is_place` in its parent
        // folder in `exact` (a path appears in at most one folder in `exact`). Counting `subtrees`
        // plus the exact entries marked `is_place` that are not also in `subtrees` gives the
        // distinct watched path count with no separate set.
        let mut places = self.subtrees.len();
        let mut exact = HashMap::with_capacity(self.exact.len());
        for (folder, entries) in self.exact {
            let mut out = Vec::with_capacity(entries.len());
            for (watched, mut w, is_place) in entries {
                w.readings.shrink_to_fit();
                if is_place && !self.subtrees.contains_key(&watched) {
                    places += 1;
                }
                out.push((watched, w));
            }
            exact.insert(folder, out);
        }

        Derived {
            roots,
            table: Table {
                exact,
                subtrees: self.subtrees,
                links: Vec::new(),
                homes: Vec::new(),
            },
            places,
            left: self.left,
        }
    }
}

/// Drops any candidate root that lies under another candidate root. `BTreeSet<PathBuf>` iterates
/// in component order, where every descendant of a path immediately follows it before any
/// sibling, so checking the last kept root alone suffices.
fn collapse_roots(candidates: BTreeSet<PathBuf>) -> Vec<PathBuf> {
    let mut kept: Vec<PathBuf> = Vec::new();
    for path in candidates {
        if kept.last().is_some_and(|root| path.starts_with(root)) {
            continue;
        }
        kept.push(path);
    }
    kept
}

/// What a resolved watched path puts in `Table`: exact-matched steps, a folder watched by its
/// entries, or both (when an entries folder is missing, a link, or not a directory).
enum EntryKind {
    Exact(Vec<(PathBuf, PathBuf, bool)>),
    Subtree(Listing),
    Both(Vec<(PathBuf, PathBuf, bool)>, Listing),
}

/// One resolved watched path (a place itself or a link target it reaches) with what it puts in
/// `Table` and the existing real-path folder that must be covered by a root.
#[cfg(test)]
struct Entry {
    watched: PathBuf,
    reading: Arc<Reading>,
    kind: EntryKind,
    root: PathBuf,
}

#[cfg(test)]
use derive::{exact_steps, resolve};

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn reading(scope: &str, kind: &str) -> Reading {
        (scope.to_string(), kind.to_string())
    }

    /// Taken long after every change: every signature settled.
    const LATER: i64 = i64::MAX;

    /// What the watcher makes of `batch`: the callback looks its folders up, and the watcher's
    /// own thread probes the exact-matched ones, long after every change.
    fn event(table: &mut Table, batch: Batch<'_>) -> Changed {
        let named = table.index().attribute(batch);
        let folders = named.folders.iter().map(|f| f.to_path_buf()).collect();
        let probed = table.probe(&folders, LATER);
        named.changed.and(Changed::of(probed))
    }

    fn has_exact(table: &Table, folder: &Path, watched: &Path, r: &Reading) -> bool {
        table
            .exact_entry(folder, watched)
            .is_some_and(|w| w.readings.contains(r))
    }

    fn has_subtree(table: &Table, folder: &Path, r: &Reading) -> bool {
        folder.ancestors().any(|a| {
            table
                .subtrees
                .get(a)
                .is_some_and(|s| s.readings.contains(r))
        })
    }

    /// Holds the first-version invariant: every watched path derived from `places` has a folder
    /// in `Table` that an FSEvents folder event for a change of that path would name, mapped to
    /// its reading, and covered by an existing real-path root in `Derived.roots`.
    #[test]
    fn every_derived_watched_path_has_a_folder_in_the_table_and_a_root_that_covers_it() {
        let dir = crate::common::Scratch::new("watch-roots-invariant");
        let home = dir.join("home");
        let sys = dir.join("sys");
        let external = dir.join("external");
        let dotfiles = external.join("dotfiles");
        let linked_tools = external.join("tools");
        let linked_agents = external.join("agents");
        let outside_checkout = external.join("checkouts/outside-app");
        for d in [
            home.join("Library/LaunchAgents"),
            home.join("dev/in-home/.git/hooks"),
            sys.join("etc"),
            sys.join("Library/LaunchDaemons"),
            dotfiles.clone(),
            linked_tools.clone(),
            linked_agents.clone(),
            outside_checkout.join(".git/hooks"),
        ] {
            std::fs::create_dir_all(d).unwrap();
        }
        // 1. Existing files in home and system.
        std::fs::write(home.join(".bashrc"), "export A=1\n").unwrap();
        std::fs::write(sys.join("etc/zshrc"), "setopt nobeep\n").unwrap();
        // 2. Files whose folders do not exist yet (`.vscode` in both checkouts,
        // `~/Library/Preferences`, `sys/etc/pam.d`).
        // 3. Places watched by entries: existing (`~/Library/LaunchAgents`,
        // `sys/Library/LaunchDaemons`, `.git/hooks`) and missing (`~/.vscode/extensions`,
        // `sys/etc/ssh/ssh_config.d`).
        // 4. Places reached through links:
        //    - file symlink (`~/.zshrc` -> `external/dotfiles/zshrc`)
        //    - symlink entry in an entries folder (`~/Library/LaunchAgents/a.plist` -> `external/tools/a.plist`)
        //    - directory symlink (`sys/Library/LaunchAgents` -> `external/agents`)
        let dot_zshrc = dotfiles.join("zshrc");
        std::fs::write(&dot_zshrc, "export B=2\n").unwrap();
        symlink(&dot_zshrc, home.join(".zshrc")).unwrap();
        let ext_plist = linked_tools.join("a.plist");
        std::fs::write(&ext_plist, "<plist/>\n").unwrap();
        symlink(&ext_plist, home.join("Library/LaunchAgents/a.plist")).unwrap();
        symlink(&linked_agents, sys.join("Library/LaunchAgents")).unwrap();
        // 5. Checkouts both under home and outside home.
        std::fs::write(home.join("dev/in-home/.git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(outside_checkout.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();

        let mut found = vec![
            checkouts::Checkout {
                rel: "dev/in-home".into(),
                path: home.join("dev/in-home"),
            },
            checkouts::Checkout {
                rel: outside_checkout.to_string_lossy().into_owned(),
                path: outside_checkout.clone(),
            },
        ];
        let homes_owned = watched::homes(&home);
        let homes = [homes_owned[0].as_path(), homes_owned[1].as_path()];

        let mut parsed = Default::default();
        let derived = derive(
            &home,
            &sys,
            "machine:mac",
            &found,
            &homes,
            &mut parsed,
            LATER,
        );
        assert!(derived.left.is_empty(), "{:?}", derived.left);

        // Every root is an existing real directory, and no root lies under another.
        for (i, root) in derived.roots.iter().enumerate() {
            let meta = std::fs::symlink_metadata(root).unwrap();
            assert!(meta.is_dir(), "root is not a dir: {}", root.display());
            assert_eq!(
                std::fs::canonicalize(root).unwrap(),
                *root,
                "root is not canonical"
            );
            for (j, other) in derived.roots.iter().enumerate() {
                if i != j {
                    assert!(
                        !root.starts_with(other),
                        "{} lies under {}",
                        root.display(),
                        other.display()
                    );
                }
            }
        }
        let covered_by_root = |folder: &Path| derived.roots.iter().any(|r| folder.starts_with(r));

        // Exhaustive check: every single watched path derived from `places` must map to its
        // reading in `derived.table` at the folder an FSEvents event would name, and be covered
        // by a root in `derived.roots`.
        let mut parsed_check = Default::default();
        let all_places = places(
            &home,
            &sys,
            "machine:mac",
            &found,
            &homes,
            &mut parsed_check,
        );
        for place in &all_places {
            let res = resolve(&place.path, &homes).unwrap().unwrap();
            if place.folder {
                assert!(
                    has_subtree(&derived.table, &res.path, &place.reading),
                    "entries folder {} missing {:?}",
                    res.path.display(),
                    place.reading
                );
                assert!(
                    has_subtree(&derived.table, &res.path.join("nested"), &place.reading),
                    "entries subfolder of {} missing {:?}",
                    res.path.display(),
                    place.reading
                );
                assert!(covered_by_root(&res.path));
                if !res.missing.is_empty()
                    || !std::fs::symlink_metadata(&res.path).is_ok_and(|m| m.is_dir())
                {
                    for (folder, watched, _) in exact_steps(&res) {
                        assert!(
                            has_exact(&derived.table, &folder, &watched, &place.reading),
                            "entries exact ({}, {}) missing {:?}",
                            folder.display(),
                            watched.display(),
                            place.reading
                        );
                        assert!(covered_by_root(&folder));
                    }
                }
            } else {
                for (folder, watched, _) in exact_steps(&res) {
                    assert!(
                        has_exact(&derived.table, &folder, &watched, &place.reading),
                        "file exact ({}, {}) missing {:?}",
                        folder.display(),
                        watched.display(),
                        place.reading
                    );
                    assert!(covered_by_root(&folder));
                }
            }
        }

        // Link targets outside home and system must also be in the table and covered by roots.
        let dotfiles_real = std::fs::canonicalize(&dotfiles).unwrap();
        let tools_real = std::fs::canonicalize(&linked_tools).unwrap();
        let agents_real = std::fs::canonicalize(&linked_agents).unwrap();
        let outside_real = std::fs::canonicalize(&outside_checkout).unwrap();
        let home_real = std::fs::canonicalize(&home).unwrap();

        assert!(has_exact(
            &derived.table,
            &dotfiles_real,
            &dotfiles_real.join("zshrc"),
            &reading("machine:mac", watched::PROFILE_KIND)
        ));
        assert!(has_exact(
            &derived.table,
            &tools_real,
            &tools_real.join("a.plist"),
            &reading("machine:mac", watched::AUTOSTART_KIND)
        ));
        assert!(has_subtree(
            &derived.table,
            &agents_real,
            &reading("machine:mac", watched::AUTOSTART_KIND)
        ));
        assert!(has_subtree(
            &derived.table,
            &agents_real.join("sub"),
            &reading("machine:mac", watched::AUTOSTART_KIND)
        ));
        for expected_root in [
            &home_real,
            &dotfiles_real,
            &tools_real,
            &agents_real,
            &outside_real,
        ] {
            assert!(
                covered_by_root(expected_root),
                "{} not covered by {:?}",
                expected_root.display(),
                derived.roots
            );
        }

        // Adding or removing a checkout under home does not change `roots`.
        let extra = home.join("dev/second-in-home");
        std::fs::create_dir_all(extra.join(".git/hooks")).unwrap();
        std::fs::write(extra.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        found.push(checkouts::Checkout {
            rel: "dev/second-in-home".into(),
            path: extra,
        });
        let derived_more = derive(
            &home,
            &sys,
            "machine:mac",
            &found,
            &homes,
            &mut Default::default(),
            LATER,
        );
        assert_eq!(derived_more.roots, derived.roots);
        assert!(!derived_more.table.compare(&derived.table).same_structure);
    }

    #[test]
    fn exact_folder_events_mark_only_changed_watched_names_drop_unrelated_writes_and_mark_a_failure_once()
     {
        let dir = crate::common::Scratch::new("watch-roots-signatures");
        let home = dir.join("home");
        let agents = home.join("Library/LaunchAgents");
        std::fs::create_dir_all(&agents).unwrap();
        let zshrc = home.join(".zshrc");
        let ssh_dir = home.join(".ssh");
        std::fs::write(&zshrc, "export A=1\n").unwrap();

        let profiles = reading("machine:mac", watched::PROFILE_KIND);
        let ssh = reading("machine:mac", watched::SSH_KIND);
        let autostart = reading("machine:mac", watched::AUTOSTART_KIND);

        let mut table = Table::default();
        table.insert_exact(
            home.clone(),
            zshrc.clone(),
            true,
            Arc::new(profiles.clone()),
            LATER,
        );
        table.insert_exact(
            home.clone(),
            ssh_dir.clone(),
            true,
            Arc::new(ssh.clone()),
            LATER,
        );
        table.insert_exact(
            ssh_dir.clone(),
            ssh_dir.join("config"),
            false,
            Arc::new(ssh.clone()),
            LATER,
        );
        table.insert_subtree(
            agents.clone(),
            Arc::new(autostart.clone()),
            Listing::of(&agents, LATER),
        );

        // Writing an unrelated file in `home` leaves watched signatures unchanged: dropped.
        std::fs::write(home.join(".zsh_history"), "ls\n").unwrap();
        assert_eq!(
            event(&mut table, Batch::Folders(vec![&home])),
            Changed::None
        );
        // Unwatched folders are dropped.
        assert_eq!(
            event(&mut table, Batch::Folders(vec![Path::new("/elsewhere")])),
            Changed::None
        );

        // Rewriting `.zshrc` with content of the same length moves ctime and marks ONLY profiles.
        std::fs::write(&zshrc, "export A=2\n").unwrap();
        assert_eq!(
            event(&mut table, Batch::Folders(vec![&home])),
            Changed::Readings([profiles.clone()].into())
        );
        // A second event with no further change is dropped.
        assert_eq!(
            event(&mut table, Batch::Folders(vec![&home])),
            Changed::None
        );

        // A mode change moves mode/ctime and marks profiles.
        std::fs::set_permissions(&zshrc, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            event(&mut table, Batch::Folders(vec![&home])),
            Changed::Readings([profiles.clone()].into())
        );

        // Removing the watched file marks profiles; another event after removal is dropped.
        std::fs::remove_file(&zshrc).unwrap();
        assert_eq!(
            event(&mut table, Batch::Folders(vec![&home])),
            Changed::Readings([profiles.clone()].into())
        );
        assert_eq!(
            event(&mut table, Batch::Folders(vec![&home])),
            Changed::None
        );

        // Creating a missing folder marks ssh; writing another file inside it is dropped;
        // creating the watched file inside it marks ssh.
        std::fs::create_dir(&ssh_dir).unwrap();
        assert_eq!(
            event(&mut table, Batch::Folders(vec![&home])),
            Changed::Readings([ssh.clone()].into())
        );
        std::fs::write(ssh_dir.join("known_unrelated"), "x\n").unwrap();
        assert_eq!(
            event(&mut table, Batch::Folders(vec![&ssh_dir])),
            Changed::None
        );
        std::fs::write(ssh_dir.join("config"), "Host a\n").unwrap();
        assert_eq!(
            event(&mut table, Batch::Folders(vec![&ssh_dir])),
            Changed::Readings([ssh.clone()].into())
        );

        // An lstat error other than ENOENT (unsearchable folder -> EACCES) is a difference when
        // it begins, and the same failure again is none: the reading says what it cannot read.
        std::fs::set_permissions(&ssh_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        let first_err = event(&mut table, Batch::Folders(vec![&ssh_dir]));
        let second_err = event(&mut table, Batch::Folders(vec![&ssh_dir]));
        std::fs::set_permissions(&ssh_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(first_err, Changed::Readings([ssh.clone()].into()));
        assert_eq!(second_err, Changed::None);
        // Recovering from it is a difference once, then settles.
        assert_eq!(
            event(&mut table, Batch::Folders(vec![&ssh_dir])),
            Changed::Readings([ssh.clone()].into())
        );
        assert_eq!(
            event(&mut table, Batch::Folders(vec![&ssh_dir])),
            Changed::None
        );

        // A place watched by its entries marks its readings on any event in or under it.
        assert_eq!(
            event(&mut table, Batch::Folders(vec![&agents])),
            Changed::Readings([autostart.clone()].into())
        );
        assert_eq!(
            event(&mut table, Batch::Folders(vec![&agents.join("nested")])),
            Changed::Readings([autostart].into())
        );

        // Batch::Anywhere marks EveryPlace and leaves signatures as they are, so a later
        // folder event still sees an unrecorded change.
        let _ = event(&mut table, Batch::Folders(vec![&home]));
        std::fs::write(&zshrc, "export A=3\n").unwrap();
        assert_eq!(event(&mut table, Batch::Anywhere), Changed::EveryPlace);
        assert_eq!(
            event(&mut table, Batch::Folders(vec![&home])),
            Changed::Readings([profiles].into())
        );
    }

    /// A scratch home and system folder, and the table the look at what to watch derives for
    /// them, with no checkout.
    struct Look {
        dir: crate::common::Scratch,
        home: PathBuf,
        sys: PathBuf,
    }

    impl Look {
        fn new(tag: &str) -> Look {
            let dir = crate::common::Scratch::new(tag);
            let (home, sys) = (dir.join("home"), dir.join("sys"));
            std::fs::create_dir_all(home.join("Library/LaunchAgents")).unwrap();
            std::fs::create_dir_all(sys.join("etc")).unwrap();
            Look { dir, home, sys }
        }

        fn derive(&self) -> Table {
            let homes = watched::homes(&self.home);
            let homes = [homes[0].as_path(), homes[1].as_path()];
            let derived = derive(
                &self.home,
                &self.sys,
                "machine:mac",
                &[],
                &homes,
                &mut Default::default(),
                LATER,
            );
            assert!(derived.left.is_empty(), "{:?}", derived.left);
            derived.table
        }
    }

    #[test]
    fn a_watched_file_changed_with_no_event_attributed_to_it_is_read_at_the_next_look() {
        let look = Look::new("watch-roots-look-file");
        let zshrc = look.home.join(".zshrc");
        std::fs::write(&zshrc, "export A=1\n").unwrap();
        let kept = look.derive();
        // A look where nothing changed reads nothing.
        assert!(look.derive().compare(&kept).changed.is_empty());
        // Written through a hard link under another name, of the same length: no event would
        // name the folder of `.zshrc`, and the table is given no batch at all.
        let other = look.dir.join("other-name");
        std::fs::hard_link(&zshrc, &other).unwrap();
        let kept = look.derive();
        std::fs::write(&other, "export A=2\n").unwrap();
        let fresh = look.derive();
        assert_eq!(
            fresh.compare(&kept).changed,
            [reading("machine:mac", watched::PROFILE_KIND)].into()
        );
        // The look keeps the fresh signature: the next look reads it no more.
        assert!(look.derive().compare(&fresh).changed.is_empty());
    }

    #[test]
    fn an_entry_added_to_a_folder_watched_by_its_entries_with_no_event_is_read_at_the_next_look() {
        let look = Look::new("watch-roots-look-entries");
        let agents = look.home.join("Library/LaunchAgents");
        let autostart: BTreeSet<Reading> = [reading("machine:mac", watched::AUTOSTART_KIND)].into();
        let mut kept = look.derive();
        assert!(look.derive().compare(&kept).changed.is_empty());
        std::fs::write(agents.join("org.example.plist"), "<plist/>\n").unwrap();
        assert_eq!(look.derive().compare(&kept).changed, autostart);
        // A reading of that kind takes the listing again before it reads: the next look then
        // reads nothing more for that entry.
        kept.refresh(Some(&autostart), LATER);
        assert!(look.derive().compare(&kept).changed.is_empty());
        // Removing an entry is a difference too.
        std::fs::remove_file(agents.join("org.example.plist")).unwrap();
        assert_eq!(look.derive().compare(&kept).changed, autostart);
    }

    #[test]
    fn a_folder_whose_path_no_longer_leads_to_itself_is_not_probed_and_its_readings_are_marked_once()
     {
        let dir = crate::common::Scratch::new("watch-roots-moved-folder");
        let home = dir.join("home");
        let place = dir.join("place");
        std::fs::create_dir_all(&place).unwrap();
        std::fs::create_dir_all(home.join("Documents/place")).unwrap();
        let real = std::fs::canonicalize(&place).unwrap();
        let rc = real.join("rc");
        std::fs::write(&rc, "x\n").unwrap();
        std::fs::write(home.join("Documents/place/rc"), "x\n").unwrap();
        let profiles = reading("machine:mac", watched::PROFILE_KIND);
        let mut table = Table {
            homes: watched::homes(&home).to_vec(),
            ..Table::default()
        };
        table.insert_exact(
            real.clone(),
            rc.clone(),
            true,
            Arc::new(profiles.clone()),
            LATER,
        );
        assert_eq!(
            event(&mut table, Batch::Folders(vec![&real])),
            Changed::None
        );
        // The folder becomes a link into a folder macOS asks permission for.
        std::fs::rename(&place, dir.join("place-before")).unwrap();
        std::os::unix::fs::symlink(home.join("Documents/place"), &place).unwrap();
        assert_eq!(
            event(&mut table, Batch::Folders(vec![&real])),
            Changed::Readings([profiles].into())
        );
        // Nothing in it was looked at: a probe through the link would have kept the signature
        // of the file there. While it stays so, it is no difference.
        assert_eq!(
            table.exact_entry(&real, &rc).unwrap().signature,
            Signature::Elsewhere
        );
        assert_eq!(
            event(&mut table, Batch::Folders(vec![&real])),
            Changed::None
        );
        table.refresh(None, LATER);
        assert_eq!(
            table.exact_entry(&real, &rc).unwrap().signature,
            Signature::Elsewhere
        );
    }

    #[test]
    fn a_signature_taken_within_a_second_of_its_change_differs_at_the_next_comparison_and_then_is_trusted()
     {
        let dir = crate::common::Scratch::new("watch-roots-settle");
        let home = dir.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let zshrc = home.join(".zshrc");
        std::fs::write(&zshrc, "export A=1\n").unwrap();
        let profiles: BTreeSet<Reading> = [reading("machine:mac", watched::PROFILE_KIND)].into();
        let now = || settled_before(std::time::SystemTime::now());
        let mut table = Table::default();
        // Taken at the exact change time: still not before it, so unsettled and a difference.
        let exact_ctime = {
            use std::os::unix::fs::MetadataExt;
            let m = std::fs::symlink_metadata(&zshrc).unwrap();
            m.ctime()
                .saturating_mul(1_000_000_000)
                .saturating_add(m.ctime_nsec())
        };
        table.insert_exact(
            home.clone(),
            zshrc,
            true,
            Arc::new(profiles.first().unwrap().clone()),
            exact_ctime,
        );
        let folders: BTreeSet<PathBuf> = [home].into();
        assert_eq!(table.probe(&folders, now()), profiles);
        // Taken once the change is older than the second: a difference once more, then trusted.
        assert_eq!(table.probe(&folders, LATER), profiles);
        assert!(table.probe(&folders, LATER).is_empty());
    }

    #[test]
    fn a_place_is_named_by_the_real_path_of_its_folder_before_it_exists_and_one_not_looked_at_fails()
     {
        let dir = crate::common::temp().join(format!("immunity-watch-real-{}", std::process::id()));
        let _removed = crate::common::Scratch::at(dir.clone());
        std::fs::create_dir_all(dir.join("real")).unwrap();
        let _ = std::fs::remove_file(dir.join("link"));
        symlink(dir.join("real"), dir.join("link")).unwrap();
        let base = std::fs::canonicalize(&dir).unwrap();
        let homes = [base.as_path()];
        let res = resolve(&dir.join("link/not/yet/there"), &homes)
            .unwrap()
            .unwrap();
        assert_eq!(res.path, base.join("real/not/yet/there"));
        assert_eq!(res.existing_folder, base.join("real"));
        assert_eq!(
            exact_steps(&res),
            vec![
                (base.join("real"), base.join("real/not"), true),
                (base.join("real/not"), base.join("real/not/yet"), false),
                (
                    base.join("real/not/yet"),
                    base.join("real/not/yet/there"),
                    false
                ),
            ]
        );
        // The place itself is not resolved: a link there is watched as a link.
        let res = resolve(&dir.join("link"), &homes).unwrap().unwrap();
        assert_eq!(res.path, base.join("link"));
        assert!(res.missing.is_empty());
        // A regular file on the way as parent leaves nothing watchable now, and is no failure.
        std::fs::write(dir.join("regular"), "x").unwrap();
        assert!(
            resolve(&dir.join("regular/child"), &homes)
                .unwrap()
                .is_none()
        );
        // A folder whose whole path is longer than the system takes, every name in it short,
        // may be there: not being able to look at it is a failure. Made from inside.
        let name = "d".repeat(200);
        let made = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                &format!(
                    "cd \"$1\" && {}",
                    vec![format!("mkdir {name} && cd {name}"); 6].join(" && ")
                ),
                "sh",
            ])
            .arg(&dir)
            .status()
            .unwrap();
        assert!(made.success());
        let deep = dir.join(vec![name; 6].join("/")).join("hooks/pre-commit");
        assert!(resolve(&deep, &homes).is_err());
        // A place whose own name is longer than a file's name can be, in a folder that is
        // there, could not be looked at either.
        assert!(resolve(&dir.join("real").join("l".repeat(256)), &homes).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_hooks_subscription_excludes_aliases_of_guarded_folders() {
        let dir = crate::common::Scratch::new("hook-watch-guarded");
        let home = dir.0.join("invented-home");
        let sys = dir.0.join("sys");
        let app = home.join("dev/app");
        let target = home.join("Documents/pre-commit");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::create_dir_all(app.join(".git/hooks")).unwrap();
        std::fs::create_dir_all(sys.join("etc")).unwrap();
        std::fs::write(&target, "# fixture\n").unwrap();
        let homes = watched::homes(&home);
        let homes_ref: &[&Path] = &[&homes[0], &homes[1]];
        let found = [checkouts::Checkout {
            rel: "dev/app".into(),
            path: app.clone(),
        }];
        let aliases = [
            home.with_file_name("INVENTED-HOME").join("Documents"),
            Path::new("/System/Volumes/Data")
                .join(homes[1].strip_prefix("/").unwrap())
                .join("Documents"),
        ];
        for hooks_path in aliases {
            std::fs::write(
                app.join(".git/config"),
                format!("[core]\n\thooksPath = {}\n", hooks_path.display()),
            )
            .unwrap();
            let derived = derive_unguarded(
                &home,
                &sys,
                "machine:mac",
                &found,
                homes_ref,
                &mut Default::default(),
                LATER,
            );
            let is_guarded = |p: &Path| {
                homes_ref
                    .iter()
                    .any(|h| crate::guarded::folder_of(p, h).is_some())
            };
            for root in &derived.roots {
                assert!(!is_guarded(root), "guarded root: {}", root.display());
            }
            for (folder, entries) in &derived.table.exact {
                assert!(!is_guarded(folder), "guarded folder: {}", folder.display());
                for (name, _) in entries {
                    assert!(!is_guarded(name), "guarded entry: {}", name.display());
                }
            }
            for folder in derived.table.subtrees.keys() {
                assert!(!is_guarded(folder), "guarded subtree: {}", folder.display());
            }
        }
    }

    #[test]
    fn a_root_fsevents_refuses_leaves_its_places_unwatched_with_the_reason() {
        use std::ffi::OsStr;
        let ok_root = PathBuf::from("/Users/example");
        let bad_root = PathBuf::from(OsStr::from_bytes(b"/opt/bad\xff"));
        let bad_file = bad_root.join("hooks/pre-commit");
        let ok_file = ok_root.join(".zshrc");
        let missing_dir = ok_root.join(".ssh");
        let missing_file = missing_dir.join("config");
        let profiles = reading("machine:mac", watched::PROFILE_KIND);
        let ssh = reading("machine:mac", watched::SSH_KIND);
        let hooks = reading("checkout:machine:mac/ext", watched::HOOK_KIND);
        let mut builder = Builder {
            candidates: [ok_root.clone(), bad_root.clone()].into(),
            ..Builder::default()
        };
        builder.add(Entry {
            watched: ok_file.clone(),
            reading: Arc::new(profiles.clone()),
            kind: EntryKind::Exact(vec![(ok_root.clone(), ok_file.clone(), true)]),
            root: ok_root.clone(),
        });
        builder.add(Entry {
            watched: missing_file.clone(),
            reading: Arc::new(ssh),
            kind: EntryKind::Exact(vec![
                (ok_root.clone(), missing_dir.clone(), true),
                (missing_dir, missing_file, false),
            ]),
            root: ok_root.clone(),
        });
        builder.add(Entry {
            watched: bad_file.clone(),
            reading: Arc::new(hooks.clone()),
            kind: EntryKind::Exact(vec![(bad_root.join("hooks"), bad_file.clone(), true)]),
            root: bad_root.join("hooks"),
        });
        let derived = builder.finish(LATER);
        assert_eq!(derived.roots, vec![ok_root.clone()]);
        assert_eq!(derived.places, 2);
        assert!(has_exact(&derived.table, &ok_root, &ok_file, &profiles));
        assert!(!has_exact(
            &derived.table,
            &bad_root.join("hooks"),
            &bad_file,
            &hooks
        ));
        assert_eq!(
            derived.left.get(&bad_file).map(String::as_str),
            fsevents::refuses(&bad_root)
        );
    }

    #[test]
    fn a_name_that_is_a_step_to_one_place_and_a_place_itself_is_counted_as_a_place() {
        let dir = crate::common::Scratch::new("watch-roots-step-and-place");
        let root = std::fs::canonicalize(&*dir).unwrap();
        let folder = root.join(".config");
        let file = folder.join("settings");
        let profiles = Arc::new(reading("machine:mac", watched::PROFILE_KIND));
        // The folder is not there: its name is a step to the file, and it is a place of its own.
        let step = |builder: &mut Builder| {
            builder.add(Entry {
                watched: file.clone(),
                reading: Arc::clone(&profiles),
                kind: EntryKind::Exact(vec![
                    (root.clone(), folder.clone(), true),
                    (folder.clone(), file.clone(), false),
                ]),
                root: root.clone(),
            });
        };
        let place = |builder: &mut Builder| {
            builder.add(Entry {
                watched: folder.clone(),
                reading: Arc::clone(&profiles),
                kind: EntryKind::Exact(vec![(root.clone(), folder.clone(), true)]),
                root: root.clone(),
            });
        };
        for step_first in [true, false] {
            let mut builder = Builder {
                candidates: [root.clone()].into(),
                ..Builder::default()
            };
            if step_first {
                step(&mut builder);
                place(&mut builder);
            } else {
                place(&mut builder);
                step(&mut builder);
            }
            assert_eq!(builder.finish(LATER).places, 2, "step first: {step_first}");
        }
        // The same when a folder's entries arrive as one sorted list over those already there.
        for place_there in [true, false] {
            let mut builder = Builder::default();
            let entry = |is_place| {
                (
                    folder.clone(),
                    Watched {
                        readings: Readings::One(Arc::clone(&profiles)),
                        signature: Signature::Absent,
                    },
                    is_place,
                )
            };
            builder.insert_sorted_folder(root.clone(), vec![entry(place_there)]);
            builder.insert_sorted_folder(root.clone(), vec![entry(!place_there)]);
            assert_eq!(
                builder.finish(LATER).places,
                1,
                "place there: {place_there}"
            );
        }
    }
}
