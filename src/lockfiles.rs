//! The `lockfiles` reader: dependencies that lockfiles declare in local checkouts.
//! It only reads: it never runs git or a package manager and writes nothing where it reads.
//!
//! The checkouts come from the `checkouts` and `agent-folders` readers. Lockfiles are kept under version
//! control, so the raw input is a manifest of their paths, sizes and the checkout's commit
//! instead of a copy.
//!
//! A component is named by the package an entry really is, not by the name it was installed
//! under, and carries where the entry comes from (`Source`). Only an entry from its ecosystem's
//! public registry is named bare, `component:<checkout>/npm/<name>`; any other source is part of
//! the name, `component:<checkout>/npm/<name> (git)`, so a package from git and the registry's
//! package of the same name are two components and never one. No registry name holds a space,
//! so such a name can never equal one an advisory gives.

use crate::checkouts::Checkout;
use crate::look::{Look, Said, Unread};
use crate::store::Statement;
use crate::store::{Cause, Gap, Lack};
use crate::unit::Unit;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

mod bun;
mod cargo;
mod commit;
mod gomod;
mod npm;
mod pdm;
mod pipfile;
mod pnpm;
mod poetry;
mod pylock;
mod pypi;
mod requirements;
mod source;
mod uv;
mod yarn;

use bun::bun;
use cargo::cargo;
pub use commit::commit;
use gomod::gomod;
use npm::npm;
use pnpm::pnpm;
pub use pypi::pypi_normalized;
pub use source::{Source, component_name, split_name};
use yarn::yarn;

pub const READER: &str = "lockfiles";
pub const KIND: &str = "lockfile dependencies";
pub const BASIS: &str = "declared";
/// The note of a full reading of a checkout in which no lockfile this version knows was found:
/// it was opened, and there was nothing to read. A checkout with no reading was never opened.
pub const NONE_FOUND_NOTE: &str = "no lockfile this version knows of was found in it";
/// What this build has no reader for among lockfiles, in its own words: a kind, by name.
pub const LOCKFILE_KIND: &str = "lockfile kind";

/// What this build reads of a lockfile with entries whose package cannot be told: its kind, by
/// name. The lockfile was read, and those entries were left out.
pub const NOT_TOLD: &str = "lockfile entries whose package cannot be told";
/// What this build reads of a lockfile that is a symbolic link: its kind, by name. Links are not
/// followed, so it was not opened.
pub const LINKED: &str = "lockfile that is a link";
/// How a partial reading's reason begins a clause for what its lacks name (`Gap::lacks`): the
/// kinds with no reader and the lockfiles not opened, those that are links. The lacks decide
/// what such a clause leaves unknown; the words are for a person.
const NOT_SUPPORTED_SAID: &str = "not supported yet: ";
const NOT_OPENED_SAID: &str = "not opened: ";

/// The project's top folders are its own folder and those at most this deep below it, outside
/// `vendor` and hidden folders. A lockfile is opened wherever the walk finds it, as OSV-Scanner
/// and Trivy do; the top folders only bound where marks count (`ENVIRONMENT_MARK` and the rest).
const MAX_DEPTH: usize = 4;
/// A lockfile, or git's `packed-refs`, larger than this is not read: the cap this build has
/// for a file read whole. A real one is far under it.
const CAP: u64 = crate::targets::CAP;
/// Folders never entered, at any depth, since none holds what the project itself declares:
/// `.git` is git's own database, never a working file; `node_modules` holds installed copies of
/// packages, which the project's lockfile beside it declares, and a lockfile inside one is a
/// published package's own, about how that package was built; `target` is build output, made
/// from the project's own files. Every other hidden folder, and `vendor`, can hold code of the
/// project's own with its own lockfile, a CI action or a vendored app: they are entered, and
/// lie outside the top folders (`MAX_DEPTH`).
const NEVER_ENTERED: [&str; 3] = [".git", "node_modules", "target"];
const VENDOR_FOLDER: &str = "vendor";
/// What marks a folder, or part of one, as holding nothing of the project's own. Marks count
/// only outside the top folders, below `MAX_DEPTH` and in `vendor` and hidden folders: in the
/// top folders every lockfile is opened whatever marks are there. Outside them, what a marked
/// folder holds is not the project's and is not looked at.
/// - `pyvenv.cfg` marks a Python virtual environment (PEP 405). People make one in place in a
///   project's folder, so only the subfolders of an environment's own layout, as `venv` makes
///   them on POSIX and on Windows, are not looked into; the folder's own files and its other
///   subfolders are looked at as any other.
/// - `conda-meta` marks a conda environment, a folder of its own by construction.
/// - `CACHEDIR.TAG` beginning with its signature marks a cache (the Cache Directory Tagging
///   Specification, bford.info/cachedir).
/// - `.git`, a folder or a file (a worktree, a submodule, a nested repository), below the
///   project's own folder marks another project.
const ENVIRONMENT_MARK: &str = "pyvenv.cfg";
const ENVIRONMENT_LAYOUT: [&str; 8] = [
    "lib", "lib64", "bin", "include", "share", "Scripts", "Lib", "Include",
];
const CONDA_MARK: &str = "conda-meta";
const CACHE_MARK: &str = "CACHEDIR.TAG";
const CACHE_SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";
const CHECKOUT_MARK: &str = ".git";

/// How a lockfile is read: from its text and its kind's name, which `npm` needs to tell
/// `package-lock.json` from `npm-shrinkwrap.json` and the other readers leave unused.
type Reader = fn(&str, &str) -> Parsed;

/// The kinds of lockfile this build knows a reader's place for: a kind's name, the ecosystem
/// whose packages it declares, as OSV names it, and its reader, `None` until one is written. A
/// kind whose reader is `None` is named as having no reader and never opened, as a kind of
/// `NOT_SUPPORTED` is. A kind is read only by the reader of its own row.
/// `npm-shrinkwrap.json` is in the format of `package-lock.json`, as npm documents it.
/// `yarn.lock` is read in the formats of Yarn 1 and of Yarn 2 and later. A row gets a reader
/// only with a feed for its ecosystem in `osv::FEEDS` (a test below holds it).
const FORMATS: [(&str, &str, Option<Reader>); 13] = [
    ("package-lock.json", "npm", Some(npm)),
    ("npm-shrinkwrap.json", "npm", Some(npm)),
    ("pnpm-lock.yaml", "npm", Some(|text, _| pnpm(text))),
    ("yarn.lock", "npm", Some(|text, _| yarn(text))),
    ("bun.lock", "npm", Some(|text, _| bun(text))),
    ("Cargo.lock", "crates.io", Some(|text, _| cargo(text))),
    ("uv.lock", "PyPI", uv::READ),
    ("poetry.lock", "PyPI", poetry::READ),
    ("pdm.lock", "PyPI", pdm::READ),
    ("pylock.toml", "PyPI", pylock::READ),
    ("Pipfile.lock", "PyPI", pipfile::READ),
    ("requirements.txt", "PyPI", requirements::READ),
    (GO_MOD, "Go", Some(|text, _| gomod(text))),
];
const GO_MOD: &str = "go.mod";
/// A Go workspace.
const GO_WORK: &str = "go.work";
/// Kinds a file is also named by in a pattern: the prefix, one or more characters none of
/// which is `.`, and the suffix, ignoring case. PEP 751 names a named lock `pylock.<name>.toml`,
/// `^pylock\.([^.]+)\.toml$` (packaging.python.org, "pylock.toml specification").
const PATTERNS: [(&str, &str, &str); 1] = [("pylock.", ".toml", "pylock.toml")];

/// The reader of a kind of lockfile, by the kind's name; `None` for a kind with none.
fn reader_of(kind: &str) -> Option<Reader> {
    FORMATS.iter().find(|(k, ..)| *k == kind).and_then(|f| f.2)
}

/// Whether this build reads some kind of lockfile of an ecosystem, as OSV names it, so that a
/// feed of it has packages to be matched against.
pub fn has_reader(ecosystem: &str) -> bool {
    (FORMATS.iter()).any(|(_, of, read)| *of == ecosystem && read.is_some())
}

/// Lockfiles this build has no reader for, by name, with the ecosystem whose packages each
/// declares, as OSV names it. Data, from OSV-Scanner's list of supported lockfiles
/// (google.github.io/osv-scanner, "Supported languages and lockfiles", read on 16 November
/// 2026), with Go's `go.work`, Swift's `Package.resolved`, CocoaPods' `Podfile.lock` and Nix's
/// `flake.lock`, whose ecosystems OSV does not name, and Bun's binary `bun.lockb`, which Bun's
/// documentation of its lockfile (bun.com/docs/install/lockfile) gives as the earlier form of
/// `bun.lock`. A `go.work` chooses versions across the modules of a workspace, so what their
/// `go.mod` files list is not what is built. `go.sum` is not here: it holds checksums of modules
/// that are not built too, and `go.mod` is read. The
/// manifests that page lists beside the lockfiles (`pom.xml`, `deps.json` and the
/// like) are not lockfiles and are not here. A lockfile of a name on no list is not known to be
/// one and cannot be said (docs/threats.md).
const NOT_SUPPORTED: [(&str, Option<&str>); 17] = [
    ("bun.lockb", Some("npm")),
    ("composer.lock", Some("Packagist")),
    (GO_WORK, Some("Go")),
    ("Package.resolved", Some("SwiftURL")),
    ("Gemfile.lock", Some("RubyGems")),
    ("gems.locked", Some("RubyGems")),
    ("mix.lock", Some("Hex")),
    ("pubspec.lock", Some("Pub")),
    ("renv.lock", Some("CRAN")),
    ("gradle.lockfile", Some("Maven")),
    ("buildscript-gradle.lockfile", Some("Maven")),
    ("packages.lock.json", Some("NuGet")),
    ("conan.lock", Some("ConanCenter")),
    ("cabal.project.freeze", Some("Hackage")),
    ("stack.yaml.lock", Some("Hackage")),
    ("Podfile.lock", None),
    ("flake.lock", None),
];

/// The ecosystem whose dependencies a kind of lockfile declares, by its name as `read` names
/// it, a version of its format with no reader as `<kind> version <n>`; `None` for one not known
/// here.
pub fn ecosystem_of(kind: &str) -> Option<&'static str> {
    let kind = kind.split_once(" version ").map_or(kind, |(kind, _)| kind);
    (FORMATS.iter().map(|(name, of, _)| (*name, Some(*of))))
        .chain(NOT_SUPPORTED)
        .find(|(name, _)| *name == kind)
        .and_then(|(_, ecosystem)| ecosystem)
}

/// The predicate of a lockfile found in a checkout: the checkout `has_lockfile` the file at
/// this path relative to it.
pub const HAS_LOCKFILE: &str = "has_lockfile";

/// The ecosystem whose dependencies the lockfile at a path declares, by its file name as
/// `lockfile_kind` tells it; `None` for a kind of no ecosystem a record can be about.
pub fn ecosystem_of_file(path: &str) -> Option<&'static str> {
    lockfile_kind(path.rsplit('/').next()?).and_then(ecosystem_of)
}

/// Whether a partial reading leaves the dependencies of one ecosystem in part unknown. What the
/// reading names it has no reader for, `lacks` by their names (a kind with no reader, a lockfile
/// not opened, a kind with entries not told), leaves the ecosystem of each name unknown and no
/// other: a name of no ecosystem a record can be about, such as `flake.lock`, leaves none. A
/// lack with no name, folders not looked through, counts for every ecosystem. The rows of what
/// it did not read (`store::unread_of`) decide the rest, those with no reader aside, which their
/// lacks say: a lockfile that could not be read or has entries not told counts for the
/// ecosystem its file's name gives; anything else, a folder not listed or what is no unit,
/// counts for every ecosystem, so that nothing reads as fully known that is not. The reason is
/// words for a person and decides nothing.
pub fn partial_for(
    rows: &[crate::store::Unread],
    lacks: &[Option<String>],
    ecosystem: &str,
) -> bool {
    let of_it = |name: &str| ecosystem_of(name) == Some(ecosystem);
    let lockfile = [Said::Lockfile("").word(), Said::Untold.word()];
    lacks.iter().any(|name| name.as_deref().is_none_or(of_it))
        || (rows.iter())
            .filter(|u| u.cause != Cause::NoReader.literal())
            .any(|u| match &u.path {
                Some(path) if lockfile.contains(&u.how.as_str()) => {
                    ecosystem_of_file(path).is_none_or(|e| e == ecosystem)
                }
                _ => true,
            })
}

/// What a reading of the checkout `id` with this gap lets go of when it does not find it again,
/// decided as what it leaves unknown is (`partial_for`), over the rows the store keeps of it
/// (`Gap::rows`): a component when its ecosystem is not left in part unknown. What is said of
/// the checkout itself goes only when no ecosystem with a reader is: while packages may be held,
/// every path known to have held a lockfile stays, since a walk that misses one is made again
/// under the store (`walk_misses_held_lockfile`). An ecosystem with no reader has no packages
/// to hold. Anything else is held.
pub fn may_go(id: &str, gap: &Gap) -> impl Fn(&str) -> bool + use<> {
    let rows: Vec<_> = gap.rows().map(|n| crate::store::Unread::of(&n)).collect();
    let lacks: Vec<_> = gap.lacks.iter().map(|l| l.name.clone()).collect();
    let (unknown, known): (BTreeSet<&str>, BTreeSet<&str>) =
        (FORMATS.iter().map(|(_, ecosystem, _)| *ecosystem))
            .partition(|ecosystem| partial_for(&rows, &lacks, ecosystem));
    let (checkout, components) = (id.to_string(), format!("component:{id}/"));
    move |subject| {
        if subject == checkout {
            return unknown.is_empty();
        }
        (subject.strip_prefix(&components))
            .and_then(|rest| rest.split_once('/'))
            .is_some_and(|(ecosystem, _)| known.contains(ecosystem))
    }
}

/// What reading one checkout found.
pub struct Outcome {
    pub completeness: &'static str,
    pub reason: Option<String>,
    /// Why the reading is incomplete, and the lockfile kinds this build has no reader for.
    pub gap: Gap,
    pub statements: Vec<Statement>,
}

/// The kind of lockfile a file's name says, as this build names the kind; `None` for a name of
/// no lockfile. Names are matched ignoring case: macOS volumes ignore case by default, so
/// `Package-Lock.json` is the same file to its tool. A name of no kind is matched against
/// `PATTERNS`, ignoring case too.
fn lockfile_kind(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    let in_pattern = |(prefix, suffix, _): &&(&str, &str, &str)| {
        let middle = lower
            .strip_prefix(prefix)
            .and_then(|r| r.strip_suffix(suffix));
        middle.is_some_and(|middle| !middle.is_empty() && !middle.contains('.'))
    };
    (FORMATS.iter().map(|(kind, ..)| *kind))
        .chain(NOT_SUPPORTED.iter().map(|(kind, _)| *kind))
        .find(|kind| kind.eq_ignore_ascii_case(name))
        .or_else(|| PATTERNS.iter().find(in_pattern).map(|(.., kind)| *kind))
}

/// What the walk found a lockfile to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Where {
    /// A file, opened wherever it is.
    Opened,
    /// A symbolic link, anywhere: not followed, so not opened.
    Linked,
}

/// A lockfile's identity, size and change time as seen by the walk.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp {
    identity: (u64, u64),
    size: u64,
    changed: (i64, i64),
}

impl Stamp {
    fn of(m: &Metadata) -> Self {
        Self {
            identity: (m.dev(), m.ino()),
            size: m.len(),
            changed: (m.ctime(), m.ctime_nsec()),
        }
    }
}

#[derive(Clone)]
struct Lockfile {
    rel: String,
    kind: &'static str,
    at: Where,
    stamp: Option<Stamp>,
}

/// What the walk of a checkout found: lockfiles relative to it, each with its kind and where,
/// and the folders and entries it met, before a reading formats its `Look` in its own words.
/// A folder listed is read; a folder that could not be listed in full and an entry named as a
/// lockfile that is neither a regular file nor a link are units not read, with why; what it
/// passes over by design, every entry of a folder listed that it neither goes into nor opens
/// and a folder a mark sets aside, is aside. Of the folders listed in full one is kept, the
/// first: no reading asks which folders were listed, only whether any was, so a walk holds what
/// it found and what it did not read, however many folders the project has.
pub struct Walk {
    lockfiles: Vec<Lockfile>,
    present: usize,
    /// The first folder listed in full, the checkout's own unless that one failed.
    listed: Option<String>,
    aside: Vec<String>,
    unread: Vec<WalkUnread>,
}

enum WalkUnread {
    Folder(String, Option<i32>, String),
    File(String, &'static str, String),
}

impl Walk {
    /// Whether the walk found a lockfile at `rel` (relative to the checkout).
    pub fn has_lockfile(&self, rel: &str) -> bool {
        self.lockfiles.iter().any(|file| file.rel == rel)
    }

    /// Number of entries this walk holds in memory (lockfiles, aside and unread, and the one
    /// folder kept of those listed).
    pub fn entries(&self) -> usize {
        let listed = usize::from(self.listed.is_some());
        self.lockfiles.len() + listed + self.aside.len() + self.unread.len()
    }

    fn look(&self, prefix: &str, say: Say) -> Look {
        let mut look = Look::default();
        let unit = |rel: &str| Unit::whole(format!("{prefix}{rel}"));
        look.present = self.present;
        if let Some(rel) = &self.listed {
            look.listed(unit(rel));
        }
        for rel in &self.aside {
            look.aside(unit(rel));
        }
        for u in &self.unread {
            match u {
                WalkUnread::Folder(rel, errno, why) => {
                    look.unread_as(unit(rel), say.folder, *errno, why.clone());
                }
                WalkUnread::File(rel, kind, why) => {
                    look.unread_as(unit(rel), (say.file)(kind), None, why.clone());
                }
            }
        }
        look
    }
}

/// How a walk says what it did not read, in the words of the reading it is for: a folder it
/// could not list and a lockfile of a kind with a reader that is not a regular file.
struct Say {
    folder: Said,
    file: fn(&'static str) -> Said,
}

/// Whether a file is a cache's tag: `CACHE_MARK` beginning with its signature.
fn cache_tag(name: &str, path: &Path) -> bool {
    use std::io::Read;
    let mut head = [0u8; CACHE_SIGNATURE.len()];
    name == CACHE_MARK
        && crate::open::open(path, crate::open::Reach::Place, crate::open::UNCAPPED)
            .is_ok_and(|(mut f, _)| f.read_exact(&mut head).is_ok())
        && head == CACHE_SIGNATURE
}

/// Walks a checkout for lockfiles without opening them, in every folder but those never
/// entered: each one that is a file is opened later wherever it is. Links are not followed.
/// Outside the top folders (`MAX_DEPTH`) a folder a mark says is not the project's is not
/// looked at; in the top folders marks change nothing.
pub fn walk(checkout: &Path) -> Walk {
    let mut out = Walk {
        lockfiles: Vec::new(),
        present: 0,
        listed: None,
        aside: Vec::new(),
        unread: Vec::new(),
    };
    // Each folder with whether it is one of the top folders and whether a mark above it says it
    // is not the project's.
    let mut stack = vec![(String::new(), checkout.to_path_buf(), 0, true, false)];
    while let Some((rel, dir, depth, top, not_own)) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) => {
                out.unread
                    .push(WalkUnread::Folder(rel, e.raw_os_error(), e.to_string()));
                continue;
            }
        };
        out.present += 1;
        let (mut files, mut special, mut folders, mut missed) =
            (Vec::new(), Vec::new(), Vec::new(), None);
        let (mut environment, mut whole) = (false, not_own);
        for entry in entries {
            crate::progress::mark(crate::progress::Place::Entry);
            let (entry, file_type) = match entry.and_then(|e| e.file_type().map(|t| (e, t))) {
                Ok(found) => found,
                Err(e) => {
                    missed.get_or_insert(e);
                    continue;
                }
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            environment |= file_type.is_file() && name == ENVIRONMENT_MARK;
            whole |= depth > 0
                && (name == CHECKOUT_MARK
                    || (file_type.is_dir() && name == CONDA_MARK)
                    || (file_type.is_file() && cache_tag(&name, &entry.path())));
            if file_type.is_dir() && !NEVER_ENTERED.contains(&name.as_str()) {
                folders.push((name, entry.path()));
                continue;
            }
            // A file is known by its name: nothing lies under it. A kind with no reader is never
            // opened, so it is that kind whatever the entry is.
            let (kind, link) = (lockfile_kind(&name), file_type.is_symlink());
            let no_reader = kind.is_some_and(|kind| reader_of(kind).is_none());
            if file_type.is_file() || no_reader {
                files.extend(kind.map(|kind| Lockfile {
                    rel: format!("{rel}{name}"),
                    kind,
                    at: Where::Opened,
                    stamp: entry.metadata().ok().map(|m| Stamp::of(&m)),
                }));
                continue;
            }
            // A lockfile of a kind with a reader that is neither a regular file nor a link, such
            // as a named pipe, is met and cannot be read: it is never opened, and said with what
            // it is.
            if let (false, Some(kind)) = (link, kind) {
                let what = crate::open::kind_of(file_type);
                special.push((name, kind, what));
                continue;
            }
            // Neither gone into nor opened, whatever the reason: a folder never entered, a link
            // of any kind, which is not followed, or an entry of another kind. Indicator matches
            // under it are kept. It leaves the reading full, so the packages read there before are
            // let go unless something else makes this reading of the project partial. A lockfile that is a link is also said.
            out.aside.push(format!("{rel}{name}"));
            if link {
                files.extend(kind.map(|kind| Lockfile {
                    rel: format!("{rel}{name}"),
                    kind,
                    at: Where::Linked,
                    stamp: None,
                }));
            }
        }
        match missed {
            Some(e) => {
                out.unread.push(WalkUnread::Folder(
                    rel.clone(),
                    e.raw_os_error(),
                    e.to_string(),
                ));
            }
            None => {
                out.listed.get_or_insert_with(|| rel.clone());
            }
        }
        // Outside the top folders, what a mark says is not the project's is not looked at.
        if !top && whole {
            out.aside.push(rel);
            continue;
        }
        for (name, kind, what) in special {
            let why = format!("{}{what}", crate::watched::NOT_A_FILE);
            out.unread
                .push(WalkUnread::File(format!("{rel}{name}"), kind, why));
        }
        out.lockfiles.extend(files);
        for (name, path) in folders {
            let next = top && depth < MAX_DEPTH && !name.starts_with('.') && name != VENDOR_FOLDER;
            let not_own = whole || (environment && ENVIRONMENT_LAYOUT.contains(&name.as_str()));
            stack.push((format!("{rel}{name}/"), path, depth + 1, next, not_own));
        }
    }
    out.lockfiles
        .sort_by(|a, b| (&a.rel, a.kind, a.at).cmp(&(&b.rel, b.kind, b.at)));
    out
}

/// What one walk of a checkout gives the indicators reader to look for strings in: the
/// lockfiles of the kinds read here that are opened as text and those found and not opened,
/// links, relative to the checkout, and what the walk did not read (`Walk`) in the words of that
/// reader, each unit by its path relative to the home folder.
pub struct Texts {
    pub opened: Vec<String>,
    pub not_opened: Vec<String>,
    pub look: Look,
}

/// Whether the file at `rel` in a checkout is one the walk of `read_as_text` looks for: a
/// lockfile, by its name in any case.
pub fn looked_for_as_text(rel: &str) -> bool {
    lockfile_kind(rel.rsplit('/').next().unwrap_or(rel)).is_some()
}

/// Formats a walk already made of `checkout` for the indicators reader.
pub fn texts_from_walk(checkout: &Checkout, walked: &Walk) -> Texts {
    let say = Say {
        folder: Said::Failed,
        file: |_| Said::Failed,
    };
    let prefix = format!("{}/", checkout.rel);
    let (opened, not_opened) = (walked.lockfiles.iter())
        .filter(|file| reader_of(file.kind).is_some())
        .partition::<Vec<_>, _>(|file| file.at == Where::Opened);
    let paths = |found: Vec<&Lockfile>| found.into_iter().map(|file| file.rel.clone()).collect();
    Texts {
        opened: paths(opened),
        not_opened: paths(not_opened),
        look: walked.look(&prefix, say),
    }
}

pub fn read_as_text(checkout: &Checkout) -> Texts {
    texts_from_walk(checkout, &walk(&checkout.path))
}

/// Reads one checkout. `None` when it holds no lockfile at all: then there is nothing
/// to cover. Where the checkout is, is said by the `checkouts` reader.
#[cfg(test)]
pub fn read(checkout: &Checkout, id: &str) -> Option<Outcome> {
    read_within(checkout, id, CAP)
}

/// `read`, with lockfiles read up to `cap`.
#[cfg(test)]
fn read_within(checkout: &Checkout, id: &str, cap: u64) -> Option<Outcome> {
    open_within(checkout, cap).map(|found| found.read(id))
}

/// What the walk of a checkout found and the bytes of every lockfile it opens, before any is
/// parsed: a reading whose files are all as they were at its last full reading is not parsed
/// again (`unchanged.rs`).
pub struct Opened {
    prefix: String,
    lockfiles: Vec<Lockfile>,
    look: Look,
    /// Each lockfile the walk found, in the walk's order: `None` for one not opened, a link.
    taken: Vec<Option<Taken>>,
    /// A workspace that holds for its `go.mod` from above it (`workspace_above`).
    above: Option<String>,
}

/// A lockfile that is opened: its own size, and for a kind with a reader the text
/// it was read as with the SHA-256 of its bytes, or the error number and why it could not be
/// read.
struct Taken {
    size: u64,
    text: Option<Result<(String, String), Unreadable>>,
}

/// Why a file could not be read: the system's error number, when it gave one, and its words.
type Unreadable = (Option<i32>, String);

/// Walks one checkout and takes every lockfile it opens. `None` when it holds no lockfile at
/// all: then there is nothing to cover. Where the checkout is, is said by the `checkouts`
/// reader.
#[cfg(test)]
pub fn open(checkout: &Checkout) -> Option<Opened> {
    open_within(checkout, CAP)
}

/// Takes every lockfile `walked` found to open in `checkout`. `None` when the walk found no
/// lockfile and no gap.
pub fn take_walk(checkout: &Checkout, walked: &Walk) -> Option<Opened> {
    take_within(checkout, walked, CAP)
}

/// Takes one lockfile that is opened. Its size is as seen by the walk, 0 when
/// unavailable. A file that has changed since discovery is unread in this walk.
fn take(path: &Path, readable: bool, stamp: Option<Stamp>, cap: u64) -> Taken {
    let size = stamp.map_or(0, |m| m.size);
    let read = || {
        use crate::open::{Reach, Refused, bounded, open};
        let (file, meta) = open(path, Reach::Place, cap)?;
        if stamp != Some(Stamp::of(&meta)) {
            return Err(Refused::Changed);
        }
        bounded(file, cap)
    };
    let text = readable.then(|| {
        let bytes = read().map_err(|e| (e.errno(), e.to_string()))?;
        let sha256 = crate::sha256::hex(&bytes);
        let text = String::from_utf8(bytes).map_err(|_| (None, "not UTF-8 text".to_string()))?;
        Ok((text, sha256))
    });
    Taken { size, text }
}

/// `open`, with lockfiles read up to `cap`.
#[cfg(test)]
fn open_within(checkout: &Checkout, cap: u64) -> Option<Opened> {
    take_within(checkout, &walk(&checkout.path), cap)
}

/// The `go.work` in the nearest folder above a checkout, up to the home folder, by its path as a
/// checkout's is given. Go looks for one upward from where it is run, so it chooses the versions of
/// a `go.mod` in the checkout as one inside it does.
fn workspace_above(checkout: &Checkout) -> Option<String> {
    let (mut rel, mut dir) = (checkout.rel.as_str(), checkout.path.as_path());
    while !["", "."].contains(&rel) {
        rel = rel.rsplit_once('/').map_or("", |(above, _)| above);
        dir = dir.parent()?;
        let found = std::fs::symlink_metadata(dir.join(GO_WORK));
        if !found.is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
            return Some(
                format!("{rel}/{GO_WORK}")
                    .trim_start_matches('/')
                    .to_string(),
            );
        }
    }
    None
}

fn take_within(checkout: &Checkout, walked: &Walk, cap: u64) -> Option<Opened> {
    let prefix = if checkout.rel == "." {
        String::new()
    } else {
        format!("{}/", checkout.rel)
    };
    let say = Say {
        folder: Said::Unlisted,
        file: Said::Lockfile,
    };
    let look = walked.look(&prefix, say);
    if walked.lockfiles.is_empty() && look.cause().is_none() {
        return None;
    }
    let taken = (walked.lockfiles.iter())
        .map(|file| {
            let readable = reader_of(file.kind).is_some();
            (file.at == Where::Opened)
                .then(|| take(&checkout.path.join(&file.rel), readable, file.stamp, cap))
        })
        .collect();
    Some(Opened {
        prefix,
        lockfiles: walked.lockfiles.clone(),
        look,
        taken,
        above: (walked.lockfiles.iter().any(|file| file.kind == GO_MOD))
            .then(|| workspace_above(checkout))
            .flatten(),
    })
}

impl Opened {
    /// Every lockfile found that is opened, of any kind, with its size: the raw
    /// input of the reading, which is the manifest of where they are.
    pub fn lockfiles(&self) -> Vec<(String, u64)> {
        (self.lockfiles.iter().zip(&self.taken))
            .filter_map(|(file, t)| {
                Some((format!("{}{}", self.prefix, file.rel), t.as_ref()?.size))
            })
            .collect()
    }

    /// The files a full reading of the checkout opens, each by its path as the reading names
    /// it, with the SHA-256 of the bytes its reader got. `None` when the reading cannot
    /// be full whatever those files hold: the walk did not read all it looked at, or a lockfile
    /// it found is a link, has no reader, or could not be read as text, or a workspace is above.
    pub fn files(&self) -> Option<Vec<crate::unchanged::File>> {
        if self.look.cause().is_some() || self.above.is_some() {
            return None;
        }
        (self.lockfiles.iter().zip(&self.taken))
            .map(|(file, taken)| match taken.as_ref()?.text.as_ref()? {
                Ok((_, sha256)) => Some(crate::unchanged::File {
                    path: format!("{}{}", self.prefix, file.rel),
                    sha256: sha256.clone(),
                }),
                Err(_) => None,
            })
            .collect()
    }

    /// Parses what was taken and says what the checkout declares, as the reading `id`.
    pub fn read(self, id: &str) -> Outcome {
        read_taken(self, id)
    }
}

/// The reading of what a walk found and took (`Opened::read`).
fn read_taken(opened: Opened, id: &str) -> Outcome {
    let Opened {
        prefix,
        lockfiles,
        look: walked_look,
        taken,
        above,
    } = opened;
    let mut look = Look::default();
    // Kinds and versions with no reader, with the lockfiles of each.
    let mut not_supported: BTreeMap<String, Vec<Unit>> = BTreeMap::new();
    let mut not_told_kinds: BTreeSet<&str> = BTreeSet::new();
    // Lockfiles of a kind read here that are links, so not opened, and their kinds.
    let mut linked: Vec<String> = Vec::new();
    let mut linked_kinds: BTreeSet<&str> = BTreeSet::new();
    // (ecosystem, name with its source) -> where it was first read, and version -> where
    // that version was first read.
    let mut deps: BTreeMap<(&str, String), Found> = BTreeMap::new();
    let mut no_reader = |kind: String, unit| not_supported.entry(kind).or_default().push(unit);

    if let Some(work) = above {
        no_reader(GO_WORK.to_string(), Unit::whole(work));
    }
    for (file, taken) in lockfiles.iter().zip(taken) {
        let source = format!("{prefix}{}", file.rel);
        let (name, unit) = (file.kind, Unit::whole(&source));
        // A kind with no reader is that wherever it is; one read here is not opened when it is
        // a link, and is named as such.
        if file.at == Where::Linked {
            if reader_of(name).is_some() {
                linked.push(source);
                linked_kinds.insert(name);
            } else {
                no_reader(name.to_string(), unit);
            }
            continue;
        }
        // A kind with no reader is never opened.
        let (Some(reader), Some(text)) = (reader_of(name), taken.and_then(|t| t.text)) else {
            no_reader(name.to_string(), unit);
            continue;
        };
        let parsed = match text {
            Err((errno, why)) => {
                look.unread_as(unit, Said::Lockfile(name), errno, why);
                continue;
            }
            Ok((t, _)) => reader(&t, name),
        };
        let (ecosystem, found) = match parsed {
            Parsed::Deps(ecosystem, found, unknown) => {
                if !unknown.is_empty() {
                    not_told_kinds.insert(name);
                }
                // Never a guess: an entry that is not known to be the package it names is
                // left out, and the reading is partial, so it never says that a package is
                // not there.
                for key in &unknown {
                    look.unread_as(Unit::part(&source, key), Said::Untold, None, String::new());
                }
                look.read(unit);
                (ecosystem, found)
            }
            Parsed::NoReader(kind) => {
                no_reader(kind, unit);
                continue;
            }
            Parsed::Failed => {
                let why = "it could not be parsed".to_string();
                look.unread_as(unit, Said::Lockfile(name), None, why);
                continue;
            }
        };
        for dep in found {
            let at = match &dep.at {
                At::Line(n) => format!("{source}:{n}"),
                At::Key(key) => format!("{source}#{key}"),
            };
            let (_, versions) = deps
                .entry((ecosystem, component_name(&dep.name, dep.source)))
                .or_insert_with(|| (at.clone(), BTreeMap::new()));
            if let Some(version) = dep.version {
                versions.entry(version).or_insert(at);
            }
        }
    }

    // Every lockfile found, of any kind, read or not: the ecosystems matching has something to
    // say of in this checkout (`vulnerabilities::match_all`).
    let mut statements: Vec<Statement> = (lockfiles.iter())
        .map(|file| Statement {
            subject: id.to_string(),
            predicate: HAS_LOCKFILE,
            object: file.rel.clone(),
            source_ref: file.rel.clone(),
        })
        .collect();
    for ((ecosystem, name), (first, versions)) in deps {
        let component = format!("component:{id}/{ecosystem}/{name}");
        statements.push(Statement {
            subject: component.clone(),
            predicate: "part_of",
            object: id.to_string(),
            source_ref: first,
        });
        for (version, at) in versions {
            statements.push(Statement {
                subject: component.clone(),
                predicate: "has_version",
                object: version,
                source_ref: at,
            });
        }
    }

    // Kinds with no reader and lockfiles that are links are said together, each with its lack
    // by name, so that what it leaves unknown is decided from the lacks (`partial_for`).
    if !not_supported.is_empty() {
        let names: Vec<&str> = not_supported.keys().map(String::as_str).collect();
        let why = format!("{NOT_SUPPORTED_SAID}{}", names.join(", "));
        let units = not_supported.values().flatten().cloned();
        look.short_of(units, Cause::NoReader, why);
    }
    if !linked.is_empty() {
        let place = if linked.len() == 1 {
            "that is a link"
        } else {
            "that are links"
        };
        let n = counted(linked.len(), "lockfile", "lockfiles");
        let why = format!("{NOT_OPENED_SAID}{n} {place}: {}", some_of(&linked));
        look.short_of(linked.iter().map(Unit::whole), Cause::NoReader, why);
    }
    for name in not_supported.keys() {
        look.lack(Lack::new(LOCKFILE_KIND, Some(name)));
    }
    for name in linked_kinds {
        look.lack(Lack::new(LINKED, Some(name)));
    }
    for name in not_told_kinds {
        look.lack(Lack::new(NOT_TOLD, Some(name)));
    }
    look.add(walked_look);
    let (completeness, reason) = look.completeness_noted(None);
    Outcome {
        completeness,
        reason,
        gap: look.gap(),
        statements,
    }
}

/// The clause of the units of one kind a reading of lockfiles did not read (`look::Said`):
/// lockfiles that could not be read, by their kinds; entries whose package cannot be told; and
/// folders that could not be listed in full, each with what the system said. Words for a person:
/// `partial_for` decides by the rows.
pub fn said(units: &[&Unread]) -> String {
    let n = units.len();
    let some = |each: fn(&Unread) -> String| {
        let named: Vec<String> = units.iter().map(|u| each(u)).collect();
        some_of(&named)
    };
    match units[0].said {
        Said::Lockfile(_) => {
            let kinds: BTreeSet<&str> = (units.iter())
                .filter_map(|u| match u.said {
                    Said::Lockfile(kind) => Some(kind),
                    _ => None,
                })
                .collect();
            format!("could not be read: {}", Vec::from_iter(kinds).join(", "))
        }
        Said::Untold => format!(
            "the package of {} cannot be told: {}",
            counted(n, "entry", "entries"),
            some(|u| format!("{}#{}", u.unit.path, u.unit.part))
        ),
        _ => format!(
            "{} could not be listed: {}",
            counted(n, "folder", "folders"),
            some(|u| format!("{} ({})", u.unit, u.why))
        ),
    }
}

/// `n` things, as a reason counts them.
fn counted(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The first three of `items`, and "…" when there are more: a reason names some and counts all.
fn some_of(items: &[String]) -> String {
    let more = if items.len() > 3 { ", …" } else { "" };
    format!("{}{more}", items[..items.len().min(3)].join(", "))
}

/// Where a component was first read, and each of its versions with where it was first read.
type Found = (String, BTreeMap<String, String>);

/// Where in its lockfile an entry was read.
enum At {
    Line(usize),
    /// The key of `package-lock.json`'s `packages` map. It names an alias as it was
    /// installed, so a person finds the entry. For `pnpm-lock.yaml`, the key of its `packages`
    /// map, or the path to a dependency as `<where>/<field>/<name>`. For `yarn.lock`, an entry's
    /// key as written; for `bun.lock`, the install path that keys `packages`.
    Key(String),
}

/// One entry of a lockfile: the package it really is, its version, and where it comes from.
struct Dep {
    at: At,
    name: String,
    /// `None` only for an entry not from a registry that its lockfile gives no version, as a
    /// linked entry whose target has none.
    version: Option<String>,
    source: Source,
}

enum Parsed {
    /// The ecosystem, the entries, and the keys of entries whose package cannot be told.
    Deps(&'static str, Vec<Dep>, Vec<String>),
    /// A lockfile of a kind this build has no reader for, by name.
    NoReader(String),
    Failed,
}

/// npm's public registry. An entry is from it when its address is here; one that names no
/// address is from an unrecorded index. An address here is the package's own only as
/// `registry_tarball` says; any other is not its package. A mirror counts as another registry.
const NPM_REGISTRY: &str = "https://registry.npmjs.org/";

/// How an address of a git repository begins, in the lockfiles of npm and Bun.
const GIT: [&str; 5] = ["git+", "git://", "github:", "gitlab:", "bitbucket:"];
/// How the address of a tarball on the web begins, in the lockfiles of Yarn and Bun: another
/// registry's, or no registry's.
const WEB: [&str; 2] = ["https://", "http://"];
/// The keys that make an entry a version-control requirement, in PDM's `VCS_SCHEMA` and
/// pipenv's `VCS_LIST`.
const VCS: [&str; 4] = ["git", "hg", "svn", "bzr"];

/// A mapping from string keys to values of a parsed lockfile (`serde_json::Value`,
/// `serde_norway::Value`, `toml::de::DeTable`, or Yarn 1's `[yarn1::Entry]`).
trait Fields {
    type Value;
    fn field(&self, key: &str) -> Option<&Self::Value>;
    fn as_text(v: &Self::Value) -> Option<&str>;
}

impl Fields for serde_json::Value {
    type Value = Self;
    fn field(&self, key: &str) -> Option<&Self> {
        self.get(key)
    }
    fn as_text(v: &Self) -> Option<&str> {
        v.as_str()
    }
}

impl Fields for serde_norway::Value {
    type Value = Self;
    fn field(&self, key: &str) -> Option<&Self> {
        self.get(key)
    }
    fn as_text(v: &Self) -> Option<&str> {
        v.as_str()
    }
}

impl<'de> Fields for toml::de::DeTable<'de> {
    type Value = toml::Spanned<toml::de::DeValue<'de>>;
    fn field(&self, key: &str) -> Option<&Self::Value> {
        self.get(key)
    }
    fn as_text(v: &Self::Value) -> Option<&str> {
        v.get_ref().as_str()
    }
}

impl Fields for [crate::yarn1::Entry] {
    type Value = crate::yarn1::Entry;
    fn field(&self, key: &str) -> Option<&Self::Value> {
        self.iter().find(|f| f.keys.iter().any(|k| k == key))
    }
    fn as_text(v: &Self::Value) -> Option<&str> {
        match &v.value {
            crate::yarn1::Value::Text(t) => Some(t.as_str()),
            _ => None,
        }
    }
}

/// Tri-state string field lookup: `Some(Some(s))` when `key` is a string, `Some(None)` when
/// absent, and `None` when present with another type.
fn field_text<'a, M: Fields + ?Sized>(map: &'a M, key: &str) -> Option<Option<&'a str>> {
    match map.field(key) {
        None => Some(None),
        Some(v) => M::as_text(v).map(Some),
    }
}

/// What one entry of a TOML lockfile is: its name, its version and its source; `None` when the
/// lockfile does not tell its package.
type Told = Option<(String, Option<String>, Source)>;

/// What TOML lockfiles share: the file is parsed whole by the `toml` crate, `head` checks the
/// format's header and gives the key of the array of entries, and each entry is a table with a
/// string `name`, at whose line it is recorded. `head` gives `Err` with what the reading is
/// instead: a kind with no reader, or failed. `entry` tells from a table and its name what the
/// entry is (`Told`), and gives `None` when the tool would refuse it, which fails the reading.
/// An entry not told is keyed `L<line of its name>`. A file that is not TOML, an array of
/// entries that is not an array of tables, and an entry with no string `name` fail too; no
/// array is no entry.
fn toml_lock(
    text: &str,
    ecosystem: &'static str,
    head: impl Fn(&toml::de::DeTable) -> Result<&'static str, Parsed>,
    entry: impl Fn(&toml::de::DeTable, &str) -> Option<Told>,
) -> Parsed {
    use toml::de::{DeTable, DeValue};
    let Ok(lock) = DeTable::parse(text) else {
        return Parsed::Failed;
    };
    let lock = lock.get_ref();
    let key = match head(lock) {
        Ok(key) => key,
        Err(parsed) => return parsed,
    };
    let packages = match lock.get(key).map(|p| p.get_ref()) {
        None => &[][..],
        Some(DeValue::Array(packages)) => &packages[..],
        Some(_) => return Parsed::Failed,
    };
    // Where each line break is, to tell the line of a name from its offset.
    let breaks: Vec<usize> = text.match_indices('\n').map(|(i, _)| i).collect();
    let (mut out, mut unknown) = (Vec::new(), Vec::new());
    for package in packages {
        let Some(package) = package.get_ref().as_table() else {
            return Parsed::Failed;
        };
        let Some((at, Some(name))) =
            (package.get_key_value("name")).map(|(k, v)| (k.span().start, v.get_ref().as_str()))
        else {
            return Parsed::Failed;
        };
        let line = breaks.partition_point(|&b| b < at) + 1;
        match entry(package, name) {
            None => return Parsed::Failed,
            Some(Some((name, version, source))) => out.push(Dep {
                at: At::Line(line),
                name,
                version,
                source,
            }),
            Some(None) => unknown.push(format!("L{line}")),
        }
    }
    Parsed::Deps(ecosystem, out, unknown)
}

/// Whether `path`, the part of an address after `NPM_REGISTRY`, is the registry's file of the
/// package `name` at `version`: exactly `<name>/-/<unscoped name>-<version>.tgz`, the unscoped
/// name being `name` without its `@scope/`, with nothing after `.tgz`. Any other address names
/// another package, another version or a file not known here. `version` must parse as a full
/// SemVer version: a version holding `/..` would make an address whose dot segments a client
/// resolves to another package's file, while the text still names this one.
fn registry_tarball(path: &str, name: &str, version: &str) -> bool {
    let unscoped = name.rsplit_once('/').map_or(name, |(_, n)| n);
    semver::Version::parse(version).is_ok() && path == format!("{name}/-/{unscoped}-{version}.tgz")
}

/// A package name as npm allows it: what `encodeURIComponent` leaves unchanged, so that a
/// registry that decodes an address serves the package the text names. ASCII letters, digits
/// and `-_.!~*'()`, with one slash only in `@scope/name`. A name with no scope does not start
/// with `.` or `_`; a scope and the name after it may (`@_sh/widget` is a package), and neither
/// is `.` or `..`, which an address would take for a folder. The rule is npm's
/// `validate-npm-package-name` as remembered, not read again for this.
fn npm_name(name: &str) -> bool {
    let part = |s: &str| {
        !matches!(s, "" | "." | "..")
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&c))
    };
    match name.split_once('/') {
        None => part(name) && !name.starts_with(['.', '_']),
        Some((scope, rest)) => scope.strip_prefix('@').is_some_and(part) && part(rest),
    }
}

/// A version of a lockfile's format in the shape pnpm and Yarn write one: digits, letters, dots
/// and dashes, as `5.4` or `5.4-inlineSpecifiers`. Anything else is not a version.
fn version_shape(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 32
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

#[cfg(test)]
mod tests;
