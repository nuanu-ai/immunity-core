//! The `checkouts` reader: which local checkouts exist on this machine. It walks the home
//! folder, or the one folder it is given, and only lists folders: it opens no file. A walk
//! of a given folder is partial, since it did not look at the rest of the home folder.
//! `pointer`, which reads one line of a pointer file of git, is here for the modules that read a
//! checkout's `.git`; the walk does not use it.
//!
//! A checkout is a folder that holds `.git`. A checkout is not searched for further
//! checkouts. Paths are relative to the home folder, so the same checkout has the same id
//! whoever runs it and wherever the walk starts.
//!
//! The walk stays on the file system its root is on, as `find -xdev` does: it does not go
//! down into a folder on another device. Its reading is then partial with the cause `not_given`
//! and names the folder (`ANOTHER_FILE_SYSTEM`), as a walk of a given folder is partial. It
//! only stops finding new projects there; a checkout the store holds is looked at again as any
//! other. Such a folder is often a container tool's view of its containers, a disk image or a
//! network share, and may hold the person's own work: a project there is found when an agent
//! works in it (`agent_folders.rs`), or when `--checkouts-root` points into it. The root is
//! followed, since a home folder may be reached through a link; a root whose device cannot be
//! read is not walked and is said as a folder that could not be listed.

use crate::agent_folders::still_there;
use crate::guarded;
use crate::look::Absent;
pub use crate::unit::rel;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub const READER: &str = "checkouts";
pub const KIND: &str = "checkouts under the home folder";
pub const BASIS: &str = "observed";
/// The entity type of a checkout, which the questions call a project.
pub const TYPE: &str = "checkout";
/// Why a walk of a folder given instead of the home folder is partial.
pub const ONLY_GIVEN: &str = "only the given folder was walked";
/// The word of `unread_how` its row is said by (`covered::projects_found`).
pub const GIVEN: &str = "only_given";
/// What is said of a checkout the store holds that is still there in another form.
pub const MOVED: &str = "is no longer a folder there, as when a link to a folder elsewhere took its place: it was not looked into, and what was known of it is kept";
/// How the reading says which folders the walk did not go down into because they are on another
/// file system than its root; they follow, named as checkouts are.
pub const ANOTHER_FILE_SYSTEM: &str = "on another file system, not walked: ";
/// How the reading says which checkouts the store holds are there through a link on their path
/// (`Linked`), not walked into; they follow, named as checkouts are.
pub const UNDER_LINK: &str =
    "known checkouts there through a link on their path, not walked into, kept as they were: ";

/// The device of the file system `path` is on: of what it leads to when `follow`, as the
/// walk's root is taken, since a home folder may be reached through a link; of `path` itself
/// otherwise, as a folder the walk may go down into. `None` when it cannot be looked at.
fn device(path: &Path, follow: bool) -> Option<u64> {
    #[cfg(test)]
    if let Some(d) = tests::simulated(path, follow) {
        return d;
    }
    let meta = match follow {
        true => std::fs::metadata(path),
        false => std::fs::symlink_metadata(path),
    };
    meta.ok().map(|m| m.dev())
}

/// The checkouts the store holds on `machine`, by their paths as ids name them, that are still
/// there in another form, as looking again from where the walk started finds (`look`). One
/// outside the walk's root is not looked at. A checkout a reader found is a folder, so it is
/// never among them.
pub fn moved(
    conn: &rusqlite::Connection,
    machine: &str,
    start: &Start,
) -> rusqlite::Result<Vec<String>> {
    let prefix = format!("checkout:{machine}/");
    Ok(crate::store::live_subjects(conn, READER)?
        .into_iter()
        .filter_map(|id| id.strip_prefix(&prefix).map(str::to_string))
        .filter(|rel| {
            crate::progress::mark(crate::progress::Place::Checkout);
            let path = start.home.join(rel);
            path.strip_prefix(&start.root)
                .is_ok_and(|under| matches!(look(start, under), Some(Again::Kept)))
        })
        .collect())
}

/// Where a walk starts, and the home folder as it meets it there.
pub struct Start {
    pub root: PathBuf,
    /// The home folder as written when the walk starts in it, and made real otherwise: ids
    /// are named relative to it.
    pub home: PathBuf,
    /// The home folder made real, as the disk spells it.
    pub real_home: PathBuf,
}

/// Where a walk of the folder `given`, or of the home folder, starts. A folder given is made
/// real, so that no id names a checkout through a link, `..` or the working folder: the
/// person gave it, so following it is asked for. One that cannot be made real stays as given,
/// and the walk says it is not a folder.
pub fn start(given: Option<&Path>, home: &Path) -> Start {
    let real_home = guarded::real_root(home.to_path_buf());
    // Made real either way, since every place is opened by a path with no link in it.
    let root = guarded::real_root(given.unwrap_or(home).to_path_buf());
    let home = match root.starts_with(home) {
        true => home.to_path_buf(),
        false => real_home.clone(),
    };
    Start {
        root,
        home,
        real_home,
    }
}

/// How a checkout the store holds, at `under` below the walk's `root`, is looked at again:
/// as the walk goes, down real folders from `root`, taken as given. First, as written, it may
/// be in a folder macOS asks permission for under `home` that the walk was not given. Then,
/// one part at a time, it is gone where a part is missing or a part above it is neither a
/// folder nor a link, since that path cannot hold it. At a link above it, it is looked at
/// through the link (`through_link`); something other than a folder at its own place is it
/// in another form, kept, and nothing past it is looked up. `None` when every part is a folder.
fn look(start: &Start, under: &Path) -> Option<Again> {
    let (root, home) = (&start.root, &start.home);
    if let Some(g) = guarded::folder_of(&root.join(under), home)
        && !root.starts_with(&g)
    {
        return Some(Again::Guarded(g));
    }
    let mut at = root.to_path_buf();
    let mut parts = under.components().peekable();
    while let Some(part) = parts.next() {
        at.push(part);
        match std::fs::symlink_metadata(&at) {
            Ok(m) if m.is_dir() => {}
            Ok(_) if parts.peek().is_none() => return Some(Again::Kept),
            Ok(m) if m.is_symlink() => return Some(through_link(start, &root.join(under))),
            Ok(_) => return Some(Again::Gone),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(Again::Gone),
            Err(_) => return Some(Again::NotTold),
        }
    }
    None
}

/// A known checkout at `path`, with a link above it, looked at through the link as a path
/// from data is (`guarded::real`): no folder macOS asks permission for is entered, a walk
/// pointed into one included, and one the link leads into is `Guarded`, nothing past it
/// looked up. Its `.git` there is `Linked`; proof that nothing is there (`look::Absent`) is
/// `Gone`; the disk not saying, a link loop among it, is `NotTold`.
fn through_link(start: &Start, path: &Path) -> Again {
    let homes = [start.home.as_path(), start.real_home.as_path()];
    match guarded::real(path, &homes) {
        guarded::Real::Guarded(g) => Again::Guarded(g),
        guarded::Real::At(real) => match still_there(&real) {
            Ok(true) => Again::Linked,
            Ok(false) => Again::Gone,
            Err(_) => Again::NotTold,
        },
        guarded::Real::Failed(e) if Absent::on_the_way(&e).is_some() => Again::Gone,
        guarded::Real::Failed(_) => Again::NotTold,
    }
}

const MAX_DEPTH: usize = 5;

/// Where projects are looked for, in a person's words made from the walk's own depth, so the
/// words cannot drift from the code.
pub fn walked() -> String {
    format!(
        "They are looked for in your home folder, up to {MAX_DEPTH} folders down, and in the folders Claude Code and Codex CLI worked in."
    )
}
/// Folders that are never descended into, wherever they are: tools keep copies of other
/// people's code there, not checkouts.
const PRUNED: [&str; 3] = ["node_modules", "target", "vendor"];
/// Folders macOS makes in the home folder that hold media, applications or settings.
/// Pruned only directly under the home folder: elsewhere they are ordinary names.
const PRUNED_IN_HOME: [&str; 6] = [
    LIBRARY,
    "Applications",
    "Movies",
    "Music",
    "Pictures",
    "Public",
];
/// The home folder's Library, where iCloud Drive and other cloud storage keep their files.
const LIBRARY: &str = "Library";

pub struct Checkout {
    /// Path relative to the home folder, with `/` between parts; the full path when the
    /// checkout is outside the home folder.
    pub rel: String,
    pub path: PathBuf,
}

/// Where a checkout the store holds is, by its `rel`: under `home`, or the full path it gives.
pub fn path_of(home: &Path, rel: &str) -> PathBuf {
    match rel.starts_with('/') {
        true => PathBuf::from(rel),
        false => home.join(rel),
    }
}

/// What a walk found.
pub struct Walk {
    pub checkouts: Vec<Checkout>,
    /// Folders that could not be listed, named as checkouts are, each with why and the
    /// system's error number.
    pub unlisted: Vec<(String, String, Option<i32>)>,
    /// Folders macOS asks permission for that the walk did not enter (`guarded.rs`).
    pub guarded: Vec<PathBuf>,
    /// Folders on another file system than the walk's root, not gone down into, named as
    /// checkouts are.
    pub mounted: Vec<String>,
    /// Folders listed in full, named as checkouts are: a checkout that appears in one later
    /// is new (`baseline.rs`).
    pub listed: Vec<String>,
    /// Every folder found in a folder that was listed, entered or not.
    pub seen: Vec<String>,
}

impl Walk {
    /// Whether a checkout the store holds, at `under` below the walk's root, that the walk did
    /// not meet is still there: as looking again finds (`look`), then as it is where it was,
    /// as an agent's working folder is (`still_there`). It is never read from here: one the
    /// walk does not reach is kept as it was. A folder there that the disk spells otherwise,
    /// as a volume that ignores case lets it, and that the walk met under the disk's name is
    /// gone: it is held under that name.
    pub fn look_again(&self, under: &Path, start: &Start) -> Again {
        if let Some(again) = look(start, under) {
            return again;
        }
        let path = start.root.join(under);
        match still_there(&path) {
            Ok(true) => {}
            Ok(false) => return Again::Gone,
            Err(_) => return Again::NotTold,
        }
        match std::fs::canonicalize(&path).map(|real| rel(&start.real_home, &real)) {
            Ok(named) if self.checkouts.iter().any(|c| c.rel == named) => Again::Gone,
            _ => Again::Kept,
        }
    }
}

/// What looking again at a known checkout found.
pub enum Again {
    Gone,
    /// It is there, as it was or in another form: kept as it was, nothing in it read.
    Kept,
    /// The disk could not say.
    NotTold,
    /// A folder above it is now a link, and its `.git` is there through the link: the walk does
    /// not go through links, so nothing in it was read, and what was known of it is kept.
    Linked,
    /// It is in this folder macOS asks permission for, which was not entered.
    Guarded(PathBuf),
}

/// The largest pointer file read: git writes one path and a newline.
const POINTER_CAP: u64 = 4096;

/// The one line a pointer file of git holds, trimmed. The file is reached without following a
/// link into a guarded folder and is opened without waiting.
pub fn pointer(path: &Path, homes: &[&Path]) -> Option<String> {
    let path = guarded::followed(path, homes).ok()?;
    let bytes = crate::open::read(&path, crate::open::Reach::Place, POINTER_CAP).ok()?;
    Some(String::from_utf8(bytes).ok()?.trim().to_string())
}

/// What one folder holds: the folders to descend into, every folder in it, and what the system
/// said of an entry that could not be read.
struct Listed {
    descend: Vec<PathBuf>,
    folders: Vec<PathBuf>,
    missed: Option<std::io::Error>,
}

/// The folders inside `dir`, or what the system said when the folder could not be listed.
fn subfolders(dir: &Path, in_home: bool) -> std::io::Result<Listed> {
    let mut out = Vec::new();
    let mut folders = Vec::new();
    let mut missed = None;
    for entry in std::fs::read_dir(dir)? {
        crate::progress::mark(crate::progress::Place::Entry);
        // Symbolic links are not followed: they lead out of the tree or into a loop.
        let (entry, file_type) = match entry.and_then(|e| e.file_type().map(|t| (e, t))) {
            Ok(found) => found,
            Err(e) => {
                missed.get_or_insert(e);
                continue;
            }
        };
        if !file_type.is_dir() {
            continue;
        }
        folders.push(entry.path());
        let name = entry.file_name().to_string_lossy().into_owned();
        let pruned = name.starts_with('.')
            || PRUNED.contains(&name.as_str())
            || (in_home && PRUNED_IN_HOME.contains(&name.as_str()));
        if !pruned {
            out.push(entry.path());
        }
    }
    out.sort();
    Ok(Listed {
        descend: out,
        folders,
        missed,
    })
}

/// Why a folder whose device cannot be looked at is not walked.
const NO_DEVICE: &str = "the file system it is on could not be told";

/// Walks `root` to a fixed depth. The home folder, met from whatever root, is never taken for
/// a checkout: a home folder under git is a store of settings, and taking it would hide every
/// checkout inside it. Its own folders that hold media, applications or settings are pruned.
/// It stays on the file system of `root`, followed; a folder whose device cannot be looked at,
/// the root included, is not gone down into and is said as one that could not be listed.
pub fn walk(root: &Path, home: &Path) -> Walk {
    let mut checkouts = Vec::new();
    let mut unlisted = Vec::new();
    let mut guarded = Vec::new();
    let mut mounted = Vec::new();
    let mut listed = Vec::new();
    let mut seen = Vec::new();
    let base = device(root, true);
    let mut stack = Vec::new();
    match base {
        Some(_) => stack.push((root.to_path_buf(), 0)),
        None => unlisted.push((rel(home, root), NO_DEVICE.to_string(), None)),
    }
    while let Some((dir, depth)) = stack.pop() {
        let top = dir == home;
        let said = |e: std::io::Error| (rel(home, &dir), e.to_string(), e.raw_os_error());
        match still_there(&dir) {
            _ if top => {}
            Ok(true) => {
                checkouts.push(Checkout {
                    rel: rel(home, &dir),
                    path: dir,
                });
                continue;
            }
            Ok(false) => {}
            // It may be a checkout.
            Err(e) => {
                unlisted.push(said(e));
                continue;
            }
        }
        if depth == MAX_DEPTH {
            continue;
        }
        let found = match subfolders(&dir, top) {
            Ok(found) => found,
            Err(e) => {
                unlisted.push(said(e));
                continue;
            }
        };
        match found.missed {
            None => listed.push(rel(home, &dir)),
            Some(e) => unlisted.push(said(e)),
        }
        seen.extend(found.folders.iter().map(|f| rel(home, f)));
        for path in found.descend.into_iter().rev() {
            // Entering it would ask the owner's permission, from a run he did not start.
            if let Err(folder) = crate::guarded::may_enter(&path, root, home) {
                guarded.push(folder);
                continue;
            }
            match device(&path, false) {
                None => unlisted.push((rel(home, &path), NO_DEVICE.to_string(), None)),
                Some(d) if Some(d) != base => mounted.push(rel(home, &path)),
                Some(_) => stack.push((path, depth + 1)),
            }
        }
    }
    checkouts.sort_by(|a, b| a.rel.cmp(&b.rel));
    unlisted.sort();
    guarded.sort();
    guarded.dedup();
    mounted.sort();
    Walk {
        checkouts,
        unlisted,
        guarded,
        mounted,
        listed,
        seen,
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    thread_local! {
        /// The file systems a test sets up on this thread: each folder with the device of what
        /// is at or below it, `None` where the device cannot be read.
        static FILE_SYSTEMS: std::cell::RefCell<Vec<(PathBuf, Option<u64>)>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }

    /// Has this thread's walks see each of `folders`, and what is below it, on its own device.
    pub fn file_systems(folders: Vec<(PathBuf, Option<u64>)>) {
        FILE_SYSTEMS.with(|f| *f.borrow_mut() = folders);
    }

    /// The device a test set up for `path`, looked at as `super::device` looks at it: what it
    /// leads to when `follow`, else the link itself, through the links above it. The innermost
    /// file system set up that holds it gives it; `None` when the test set up none there.
    pub(super) fn simulated(path: &Path, follow: bool) -> Option<Option<u64>> {
        let real = match follow {
            true => std::fs::canonicalize(path).ok()?,
            false => std::fs::canonicalize(path.parent()?)
                .ok()?
                .join(path.file_name()?),
        };
        FILE_SYSTEMS.with(|f| {
            f.borrow()
                .iter()
                .filter(|(at, _)| real.starts_with(at))
                .max_by_key(|(at, _)| at.components().count())
                .map(|(_, d)| *d)
        })
    }

    /// A home folder on a file system of its own, with a project beside a container tool's
    /// file system, which holds a project and a file system of its own.
    fn home_with_mounts(tag: &str) -> (crate::common::Scratch, PathBuf) {
        let base = crate::common::Scratch::new(tag);
        for project in ["dev/api", "OrbStack/proj", "OrbStack/nested/deep"] {
            std::fs::create_dir_all(base.join(project).join(".git")).unwrap();
        }
        let home = std::fs::canonicalize(&base).unwrap();
        file_systems(vec![
            (home.clone(), Some(1)),
            (home.join("OrbStack"), Some(2)),
            (home.join("OrbStack/nested"), Some(3)),
        ]);
        (base, home)
    }

    fn found(w: &Walk) -> Vec<String> {
        w.checkouts.iter().map(|c| c.rel.clone()).collect()
    }

    #[test]
    fn a_walk_rooted_inside_another_file_system_finds_its_projects_and_does_not_enter_one_nested_in_it()
     {
        // Pointed there with `--checkouts-root`, the walk stays on that file system in turn.
        let (_base, home) = home_with_mounts("walk-mount-root");
        let given = walk(&home.join("OrbStack"), &home);
        assert_eq!(found(&given), ["OrbStack/proj"]);
        assert_eq!(given.mounted, ["OrbStack/nested"]);
    }

    #[test]
    fn a_home_folder_reached_through_a_link_is_walked_on_its_own_file_system() {
        // The link lies on another file system than the home folder it leads to: the root is
        // followed, and what is below it is on the home folder's.
        let (base, home) = home_with_mounts("walk-mount-link");
        let link = base.with_file_name(format!("{}-link", base.file_name().unwrap().display()));
        let _link = crate::common::Scratch::at(link.clone());
        std::os::unix::fs::symlink(&home, &link).unwrap();
        let whole = walk(&link, &link);
        assert_eq!(found(&whole), ["dev/api"]);
        assert_eq!(whole.mounted, ["OrbStack"]);
    }

    #[test]
    fn a_folder_or_a_root_whose_device_cannot_be_read_is_not_entered_and_is_said_as_not_listed() {
        let (_base, home) = home_with_mounts("walk-mount-unread");
        file_systems(vec![(home.join("OrbStack"), None)]);
        let whole = walk(&home, &home);
        assert_eq!(found(&whole), ["dev/api"]);
        let unlisted = |at: &str| [(at.to_string(), NO_DEVICE.to_string(), None)];
        assert_eq!(whole.unlisted, unlisted("OrbStack"));
        assert!(whole.mounted.is_empty());
        // The root's: nothing is walked blind.
        file_systems(vec![(home.clone(), None)]);
        let whole = walk(&home, &home);
        assert!(found(&whole).is_empty());
        assert_eq!(whole.unlisted, unlisted("."));
    }

    #[test]
    fn a_folder_the_walk_could_not_list_carries_the_systems_number() {
        use std::os::unix::fs::PermissionsExt;
        let base = crate::common::Scratch::new("walk-shut");
        let shut = base.join("dev/shut");
        std::fs::create_dir_all(&shut).unwrap();
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o000)).unwrap();
        let whole = walk(&base, &base);
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o755)).unwrap();
        let why = std::io::Error::from_raw_os_error(libc::EACCES).to_string();
        let said = [("dev/shut".to_string(), why, Some(libc::EACCES))];
        assert_eq!(whole.unlisted, said);
    }

    #[test]
    fn a_folder_whose_git_folder_could_not_be_looked_for_is_said_and_not_taken_for_no_checkout() {
        use std::os::unix::fs::PermissionsExt;
        // Its names can be listed and nothing in it looked at.
        let base = crate::common::Scratch::new("walk-names-only");
        let shut = base.join("dev/shop");
        std::fs::create_dir_all(shut.join(".git")).unwrap();
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o444)).unwrap();
        let whole = walk(&base, &base);
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(found(&whole).is_empty());
        assert_eq!(whole.unlisted.len(), 1);
        assert_eq!(whole.unlisted[0].0, "dev/shop");
        assert!(!whole.listed.contains(&"dev/shop".to_string()));
    }

    #[test]
    fn a_link_followed_is_on_the_file_system_it_leads_to_and_unfollowed_on_its_own() {
        // The real calls, with nothing set up: `/dev` is the device file system on every Mac,
        // and a link to it made in the temporary folder lies on another.
        let base = crate::common::Scratch::new("device-link");
        let link = base.join("dev");
        std::os::unix::fs::symlink("/dev", &link).unwrap();
        let there = device(Path::new("/dev"), false);
        assert!(there.is_some());
        assert_eq!(device(&link, true), there);
        assert_ne!(device(&link, false), there);
    }
}
