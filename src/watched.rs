//! The `watched-places` reader: the few places on a Mac where persistence lives and that
//! rarely change for a good reason. It keeps a checksum of each file there, so the lifecycle
//! turns a difference between two runs into an event; of a file another account closed to this
//! one, its attributes instead (`Content::Attributes`). Content is never kept or printed, but for
//! what a proxy in the network settings is (`Content::Proxy`). Of a
//! preferences file only a few keys count, and each is an entry of its own with the checksum
//! of its value (`Part::Keys`). The places are rows of the table of autorun points
//! (`autorun::POINTS`), and what is read is recorded through `look.rs`.
//!
//! Two kinds of reading. One per kind of place and scope says which entries are there: a
//! file `watched_as` its kind and `located_on` the machine, or on the checkout for git hooks.
//! One per file says what is in it: `has_content`, and `links_to` for a symbolic link. A file
//! that cannot be read is then a reading of its own that read nothing, so nothing about it is
//! retracted or reported as changed, and every other file is still compared in full. A file
//! that is gone takes its content reading with it, as a checkout takes what is inside it.
//! Whether a git hook is executable is a reading of a reader of its own (`HOOK_READER`), since
//! Git runs only a hook that is.
//!
//! Nothing that is not a regular file is ever read, and nothing is opened in a way that can
//! block: a named pipe, a socket or a device is recorded as present with what it is.

use crate::autorun::{Kind, Part, Point, Scope, places};
use crate::closed::{By, Failure};
use crate::git_hooks::{Folder, Unread};
use crate::guarded::{self, Real};
use crate::look::{Absent, Look};
use crate::open::{self, Reach, Refused};
use crate::unit::Unit;
use std::collections::{BTreeMap, HashMap};
use std::fs::Metadata;
use std::path::{Path, PathBuf};

use crate::store::{Cause, Gap, Lack};

/// A reading of the watched places as `immunity run` writes its coverage: its scope and kind.
pub type Reading = (String, String);

pub const READER: &str = crate::store::WATCHED_READER;
pub const BASIS: &str = "observed";
/// The kind of the reading of one file's content, scoped to the file.
pub const CONTENT: &str = "content of a watched file";
/// The raw copy: one line per entry with its kind, path and content as `has_content` says it.
pub const RAW: &str = "watched-places.txt";
/// The same, of a watcher's reading of the places a change touched.
pub const RAW_SOME: &str = "watched-places-touched.txt";
/// The note of a full reading of a checkout's hooks when it has none.
pub const NO_HOOKS: &str = "the checkout has no hooks";
/// Journal note for a removal from one scope while a reading of its kind in another, as another
/// checkout's reading of the same hook, still places it.
pub const HOOK_STILL_ACTIVE: &str = "this hook is still watched in another checkout";
/// Journal note for a thing a reading places that a reading of its kind in another scope, as
/// another checkout's reading of the same hook, placed when the run began.
pub const HOOK_ALREADY_WATCHED: &str = "this hook is already watched in another checkout";
/// Why the hooks of a checkout whose `.git` is a file were not read.
pub const GIT_FILE: &str = ".git is a file, as in a worktree or a submodule: the hooks are kept elsewhere and were not read";
/// What this build has no reader for among watched places, in its own words.
pub const HOOKS_ELSEWHERE: &str = "git hooks of a checkout whose .git is a file";
pub const OVER_CAP: &str = "watched file over the size cap";

pub const AUTOSTART: &str = "autostart item";
pub const LOGIN_HOOK: &str = "login or logout hook";
pub const PROFILE: &str = "shell profile";
pub const SSH: &str = "ssh access file";
pub const AUTH: &str = "authentication module";
pub const SUDO: &str = "sudo policy file";
pub const REMOTE: &str = "remote access setting";
pub const PROXY: &str = "proxy setting";
pub const CRON: &str = "cron table";
pub const HOOK: &str = "git hook";
pub const AUTOSTART_KIND: &str = "launch agents and daemons";
pub const LOGIN_HOOK_KIND: &str = "login and logout hooks in the login window's preferences";
pub const PROFILE_KIND: &str = "shell profiles of zsh and bash";
pub const SSH_KIND: &str = "ssh access files";
pub const AUTH_KIND: &str = "PAM policies and modules, and authorization plugins";
pub const SUDO_KIND: &str = "the sudo policy";
pub const REMOTE_KIND: &str = "remote access settings";
pub const PROXY_KIND: &str = "proxy settings";
pub const TRUST: &str = "trusted certificates";
pub const TRUST_ADMIN: &str = "trust-admin";
pub const TRUST_USER: &str = "trust-user";
pub const CRON_KIND: &str = "cron tables";
pub const TABS: &str = "/private/var/at/tabs";
pub const HOOK_KIND: &str = "hooks in the checkout's .git folder";
/// The reader of whether a git hook is executable, one reading for each hook, by its id. It is
/// apart from `READER`, whose readings a build that does not know the fact makes too, as an older
/// watcher left running beside a newer check: a full reading retracts what it does not say, and
/// a kind of `READER` with no row in a build is retired by it (`look::retire_unread`).
pub const HOOK_READER: &str = "hook-executable";
pub const HOOK_EXECUTABLE: &str = "whether a git hook is executable";
/// Whether this account may execute a git hook, `yes` or `no`.
pub const EXECUTABLE: &str = "executable";
pub const YES: &str = "yes";
pub const NO: &str = "no";

/// Entries of a hooks folder that git itself never runs.
const SAMPLE: &str = ".sample";

/// The kinds of place, each the literal of `watched_as` and the coverage kind of its reading.
/// The places themselves are rows of the table of autorun points (`autorun::POINTS`).
pub const AUTOSTARTS: Kind = (AUTOSTART, AUTOSTART_KIND);
pub const LOGIN_HOOKS: Kind = (LOGIN_HOOK, LOGIN_HOOK_KIND);
pub const PROFILES: Kind = (PROFILE, PROFILE_KIND);
pub const SSH_FILES: Kind = (SSH, SSH_KIND);
pub const AUTHS: Kind = (AUTH, AUTH_KIND);
pub const SUDO_FILES: Kind = (SUDO, SUDO_KIND);
pub const REMOTE_SWITCHES: Kind = (REMOTE, REMOTE_KIND);
pub const PROXIES: Kind = (PROXY, PROXY_KIND);
pub const CRON_TABLES: Kind = (CRON, CRON_KIND);
pub const HOOKS: Kind = (HOOK, HOOK_KIND);

/// Journals the digest a file that is gone had as the removal of its content, so that the
/// finding that it is gone rests on it (`findings::raise`). The file took its content reading
/// with it and journaled nothing (`lifecycle::retract_inside`). An entry watched only for
/// presence, or whose content was never read, had no digest and journals nothing. Nor does a
/// file whose content another place still reads: what this run retracted of it is a digest a
/// change replaced, not one the file went with.
pub fn content_gone(
    tx: &rusqlite::Transaction,
    r: &crate::store::Reading,
    id: &str,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO journal (at, run_id, entry, reader, scope, kind, subject, predicate,
                              old_value)
         SELECT ?1, ?2, 'removed', reader, scope, kind, subject, predicate, object
         FROM assertion
         WHERE layer = 'retracted' AND retracted_by = ?2
           AND reader = ?3 AND scope = ?4 AND kind = ?5
           AND predicate = 'has_content'
           AND (object GLOB 'sha256:*' OR object GLOB 'value sha256:*')
           AND NOT EXISTS (SELECT 1 FROM assertion
                           WHERE layer = 'live' AND reader = ?3 AND scope = ?4 AND kind = ?5
                             AND predicate = 'has_content')",
        rusqlite::params![r.at, r.run_id, READER, id, CONTENT],
    )?;
    Ok(())
}

/// The unit a reading of a checkout's hooks reads when it tells the folder Git runs hooks
/// from: recorded, so that a later run knows an earlier one told it (`baseline.rs`).
pub fn hooks_told(checkout: &str) -> Unit {
    Unit::part(format!("{checkout}/.git/config"), "core.hooksPath")
}

/// Registers the coverage kinds of the places, on every open: a store of the current format
/// takes a kind added since without a rebuild.
pub fn add_kinds(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    for (_, kind) in kinds() {
        conn.execute(
            "INSERT OR IGNORE INTO coverage_kind (name) VALUES (?1)",
            [kind],
        )?;
    }
    Ok(())
}

/// The kinds of place in the order of the table, each once.
pub fn kinds() -> Vec<(&'static str, &'static str)> {
    let mut out: Vec<(&str, &str)> = Vec::new();
    for (_, kind) in places() {
        if !out.iter().any(|(w, _)| *w == kind.0) {
            out.push(kind);
        }
    }
    // What the places' files name as the program they start: no row of its own (`targets.rs`).
    out.push((crate::targets::TARGET, crate::targets::KIND));
    out
}

/// The start of the `has_content` literal of something that is not a regular file.
pub const NOT_A_FILE: &str = "not a regular file: ";
/// What a person or an agent reads of the content of an entry watched only for presence: a
/// folder such as a plugin's bundle, or a pipe, socket or device. Its arrival and departure
/// are seen, a change inside it is not, so it is never said to be unchanged.
pub const PRESENCE_ONLY: &str = "a change inside it is not seen, only whether it is there";
/// The start of the `has_content` literal of a regular file another account closed to this one,
/// read by its attributes alone (`Content::Attributes`): never a checksum.
pub const ATTRIBUTES: &str = "attributes: ";
/// The start of the `has_content` literal of a proxy that is on (`Content::Proxy`).
pub const PROXY_SET: &str = "proxy ";
/// What a person or an agent reads of an entry read by its attributes alone. It is never said to
/// be unchanged in its content, only in what its attributes show.
pub const ATTRIBUTES_ONLY: &str = "its content is closed to this account: a change is seen by its size, mode, owner, group and modification time, which a program running as root can put back";
/// What is read of the content of an entry no reading has read yet.
pub const NEVER_READ: &str = "not known: its content has not been read";
/// What is read of an entry whose content the latest check did not read in full, before why.
pub const NOT_READ_NOW: &str = "not read at the last check";
/// Why, when the entry's kind was read in full and its content was not read with it.
pub const CONTENT_NOT_READ: &str = "its content was not read";

/// One reading of the watched places for the status and the report of a run.
#[derive(Default)]
pub struct Counts {
    pub files: i64,
    pub by_kind: BTreeMap<String, i64>,
    pub presence_only: BTreeMap<String, i64>,
    pub attributes_only: BTreeMap<String, i64>,
    /// For changes in the journal, the latest kind of each file, even one now gone.
    pub kind_of: HashMap<String, String>,
}

pub fn counts(conn: &rusqlite::Connection) -> rusqlite::Result<Counts> {
    // One row per file and kind, even when several checkouts watch the same hook. Count a
    // file once across kinds and once in each live kind. The last kind by id wins for the
    // journal. Presence is a fact, but attributes alone must be the latest content reading:
    // a failed reading leaves the fact live and takes the file out of that count.
    // Both are asked only of a kind that is live: a store with a long history holds many
    // more kinds that were withdrawn, which need neither.
    let mut stmt = conn.prepare(&format!(
        "SELECT w.subject, w.object, MAX(w.layer = 'live'),
                CASE WHEN MAX(w.layer = 'live') THEN
                EXISTS (SELECT 1 FROM assertion c
                        WHERE c.subject = w.subject AND c.predicate = 'has_content'
                          AND +c.layer = 'live' AND c.reader = ?1 AND substr(c.object, 1, ?2) = ?3)
                END,
                CASE WHEN MAX(w.layer = 'live') THEN
                EXISTS (SELECT 1 FROM coverage c WHERE c.id = {} AND c.reason = ?5)
                END
         FROM assertion w
         WHERE w.layer IN ('live', 'retracted') AND w.reader = ?1 AND w.predicate = 'watched_as'
         GROUP BY w.subject, w.object ORDER BY w.subject, MAX(w.id)",
        crate::store::latest_id_of("?1", "w.subject", "?4")
    ))?;
    let mut rows = stmt.query(rusqlite::params![
        READER,
        NOT_A_FILE.len() as i64,
        NOT_A_FILE,
        CONTENT,
        ATTRIBUTES_ONLY
    ])?;
    let mut counts = Counts::default();
    let mut last = None;
    while let Some(row) = rows.next()? {
        let subject: String = row.get(0)?;
        let kind: String = row.get(1)?;
        if row.get::<_, bool>(2)? {
            if last.as_ref() != Some(&subject) {
                counts.files += 1;
                last = Some(subject.clone());
            }
            *counts.by_kind.entry(kind.clone()).or_default() += 1;
            if row.get::<_, Option<bool>>(3)? == Some(true) {
                *counts.presence_only.entry(kind.clone()).or_default() += 1;
            }
            if row.get::<_, Option<bool>>(4)? == Some(true) {
                *counts.attributes_only.entry(kind.clone()).or_default() += 1;
            }
        }
        counts.kind_of.insert(subject, kind);
    }
    Ok(counts)
}

/// What the last retained observation of an entry could see.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Seen {
    /// The content the reader checks.
    Content,
    /// Only that the entry was there.
    Presence,
    /// Its attributes alone (`ATTRIBUTES`).
    Attributes,
}

/// What the last retained observation of an entry could see. An entry that went can still have
/// an observation; a missing or unrecognised content value says nothing.
pub fn last_seen(conn: &rusqlite::Connection, subject: &str) -> rusqlite::Result<Option<Seen>> {
    use rusqlite::OptionalExtension;
    let latest: Option<String> = conn
        .query_row(
            "SELECT object FROM assertion
             WHERE reader = ?1 AND subject = ?2 AND predicate = 'has_content'
               AND layer IN ('live', 'retracted')
             ORDER BY id DESC LIMIT 1",
            rusqlite::params![READER, subject],
            |r| r.get(0),
        )
        .optional()?;
    Ok(match latest.as_deref() {
        Some(content) if content.starts_with(NOT_A_FILE) => Some(Seen::Presence),
        Some(content) if content.starts_with(ATTRIBUTES) => Some(Seen::Attributes),
        Some(content)
            if ["sha256:", "value sha256:", PROXY_SET]
                .iter()
                .any(|p| content.starts_with(p)) =>
        {
            Some(Seen::Content)
        }
        _ => None,
    })
}

/// What is in one watched file, as `has_content` says it, or why it could not be read.
#[derive(Debug, PartialEq)]
pub enum Content {
    /// `sha256:<64 hex>` of a regular file.
    Hash(String),
    /// `sha256:<64 hex>` of a part taken from a file, not of the file: said as
    /// `value sha256:<64 hex>`, so that nothing takes it for a file's checksum.
    Value(String),
    /// A proxy that is on, as the JSON of `ProxySet`, its texts as the settings hold them but for a
    /// secret: said after `proxy `. Without it nobody could tell which proxy a finding is about.
    Proxy(String),
    /// Present and not a regular file: what it is.
    Special(&'static str),
    /// A regular file another account closed to this one and never read here (`closed::settle`):
    /// its size, mode, owner, group and modification time, as `Attributes::said` says them. Said as
    /// `attributes: ...`, so that nothing takes it for a checksum or for its content.
    Attributes(String),
    /// A symbolic link whose target is not there.
    Dangling,
    /// A path named, not a link, where nothing is: a program a startup item names.
    Missing,
    /// Present and not read, with why as data and the reason in words, and the system's error
    /// number where why is what the system said.
    Unread(Cause, String, Option<i32>),
    /// Present and its bytes could not be read, as the system said it: `closed::settle` makes
    /// it `Unread` before anything is written.
    Failed(crate::closed::Failure),
}

impl Content {
    /// The `has_content` literal, or `None` when nothing was read.
    pub fn literal(&self) -> Option<String> {
        match self {
            Content::Hash(h) => Some(h.clone()),
            Content::Value(h) => Some(format!("value {h}")),
            Content::Proxy(json) => Some(format!("{PROXY_SET}{json}")),
            Content::Special(what) => Some(format!("{NOT_A_FILE}{what}")),
            Content::Attributes(said) => Some(format!("{ATTRIBUTES}{said}")),
            Content::Dangling => Some("dangling link".to_string()),
            Content::Missing => Some("not there".to_string()),
            Content::Unread(..) | Content::Failed(_) => None,
        }
    }
}

/// One entry found in a watched place.
pub struct Entry {
    pub unit: Unit,
    pub watched_as: &'static str,
    pub content: Content,
    /// The target text of a symbolic link, when the path is one.
    pub link: Option<String>,
    /// Whether this account may execute it, for a regular file Git runs as a hook by its name.
    pub executable: Option<bool>,
    /// The bytes its content was taken of, for a file that names a program, up to
    /// `targets::KEPT`, shared by the parts of one file.
    pub bytes: Option<std::sync::Arc<[u8]>>,
}

/// Where a place is on disk, and its path as ids name it.
pub struct Roots<'a> {
    pub home: &'a Path,
    pub system: &'a Path,
}

/// The home folder by its names, as `guarded::real` takes them: as given and made real.
pub fn homes(home: &Path) -> [PathBuf; 2] {
    [home.to_path_buf(), real(home.to_path_buf())]
}

/// A root the readers start from, made real, or as given when it cannot be.
pub fn real(root: PathBuf) -> PathBuf {
    std::fs::canonicalize(&root).unwrap_or(root)
}

/// What a tool of macOS answered about a thing no file shows: the digest of its stdout, which is
/// never kept, a proven absence, or a reading that failed with the tool's own short diagnostic.
pub enum ToolReading {
    Digest(String),
    Absent(Absent),
    Failed(String),
}

pub fn tool_reading(
    program: &Path,
    args: &[&str],
    diagnostic: &str,
    limit: std::time::Duration,
) -> ToolReading {
    let answer = crate::tools::Run::new(program, limit)
        .args(args)
        .stdout(open::CAP)
        .stderr(64 * 1024)
        .output();
    match answer {
        Ok(out) if out.status.success() => ToolReading::Digest(hash(&out.stdout)),
        Ok(out) => match Absent::tool(&out, diagnostic) {
            Some(absent) => ToolReading::Absent(absent),
            None => {
                let detail = crate::tools::short(&String::from_utf8_lossy(&out.stderr));
                ToolReading::Failed(format!("exited with {} ({detail})", out.status))
            }
        },
        Err(e) => ToolReading::Failed(e.to_string()),
    }
}

/// Only root can open the spool. Compare the installed bytes the account can read,
/// without the header that changes at each install. Keep only their checksum.
pub fn crontab(program: &Path, limit: std::time::Duration) -> Look {
    fn failed(reason: String) -> Look {
        let mut look = Look::default();
        look.short(Cause::Failed, reason);
        look.unplaced();
        look
    }

    // SAFETY: getuid takes no arguments and always returns the real user id.
    let uid = unsafe { libc::getuid() };
    let Some(name) = crate::account::user_database(uid, |e| e.pw_name)
        .and_then(|s| String::from_utf8(s).ok())
        .filter(|s| !s.is_empty())
    else {
        return failed("cannot name the account's cron table".into());
    };
    let mut look = Look::default();
    let unit = Unit::whole(format!("{TABS}/{name}"));
    match tool_reading(program, &["-l"], "no crontab for", limit) {
        ToolReading::Digest(digest) => {
            look.present += 1;
            look.read(unit.clone());
            look.entries.push(Entry {
                unit,
                watched_as: CRON,
                content: Content::Hash(digest),
                link: None,
                executable: None,
                bytes: None,
            });
        }
        ToolReading::Absent(absent) => look.absent(unit, absent),
        ToolReading::Failed(reason) => return failed(format!("crontab -l {reason}")),
    }
    look
}

pub(crate) fn hash(bytes: &[u8]) -> String {
    format!("sha256:{}", crate::sha256::hex(bytes))
}

/// Looks at every place of one kind on this machine. A system place is named by its path
/// from `/` whatever root it was read under.
pub fn look_machine(roots: &Roots, kind: &str) -> Look {
    let mut look = Look::default();
    let homes = homes(roots.home);
    let at = Where {
        homes: [homes[0].as_path(), homes[1].as_path()],
        home: roots.home,
        given: &[],
    };
    for (p, k) in places().filter(|(_, k)| k.1 == kind) {
        for path in p.paths {
            let (base, shown) = match p.scope {
                Scope::Home => (roots.home, path.to_string()),
                Scope::System => (roots.system, format!("/{path}")),
                _ => continue,
            };
            look_place(&mut look, p, k, path, base, &shown, &at);
        }
    }
    crate::autorun::leave_out_managed(&mut look.entries);
    look
}

/// How the hooks of one checkout could be looked at.
pub enum Hooks {
    /// What was read, short of the folder Git's configuration names when it could not be told.
    Looked(Box<Look>),
    /// `.git` is a file: the hooks are elsewhere.
    GitFile,
}

/// How the reason of a checkout's hooks reading says the configured folder was not told.
const UNTOLD: &str = "the folder Git's configuration names for hooks could not be told: ";

/// The places of each checkout: its hooks.
fn in_checkout() -> impl Iterator<Item = (&'static Point, Kind, &'static str)> {
    places()
        .filter(|(p, _)| p.scope == Scope::Checkout)
        .flat_map(|(p, k)| p.paths.iter().map(move |path| (p, k, *path)))
}

/// Looks at the hooks of one checkout: `.git/hooks` as it always was, whatever Git's
/// configuration says, and besides it the folder the configuration names (`git_hooks`) when
/// that can be told. When it cannot, `.git/hooks` is still read and the reason says why.
pub fn look_checkout(
    checkout: &crate::checkouts::Checkout,
    home: &Path,
    homes: [&Path; 2],
    folder: Folder,
    given: &[&Path],
) -> Hooks {
    let at = Where { homes, home, given };
    let mut look = Look::default();
    let untold = match &folder {
        Folder::Unknown(Unread::GitFile) => return Hooks::GitFile,
        Folder::Unknown(Unread::Guarded(g)) => {
            look.met(g.clone());
            let into = guarded::shown(g, home);
            let why =
                format!("Git's configuration leads into {into}, which macOS asks permission for");
            Some((Cause::NotGiven, format!("{UNTOLD}{why}")))
        }
        Folder::Unknown(Unread::Failed(why)) => Some((Cause::Failed, format!("{UNTOLD}{why}"))),
        _ => None,
    };
    for (p, k, path) in in_checkout() {
        let shown = format!("{}/{path}", checkout.rel);
        look_place(&mut look, p, k, path, &checkout.path, &shown, &at);
    }
    let mut told = untold.is_none();
    let before = look.not_read().count();
    for (path, names) in folder.configured() {
        // Named as its hooks are, by the home folder it is under, as given or made real.
        let home = (at.homes.into_iter()).find(|h| path.starts_with(h));
        let unit = Unit::whole(crate::checkouts::rel(home.unwrap_or(at.homes[0]), path));
        configured_hooks(&mut look, path, unit.clone(), names, &at);
        // A folder that could not be looked at is not told yet.
        told &= !look.not_read().any(|u| u.unit == unit);
    }
    // A hook read outside `.git/hooks` may be in any folder the configuration names: while
    // that folder cannot be told, or anything there could not be read, only what was read
    // itself is covered.
    if look.not_read().count() > before {
        look.unplaced();
    }
    match untold {
        Some((cause, why)) => {
            look.short_named([hooks_told(&checkout.rel)], cause, why);
            look.unplaced();
        }
        None if told => look.read(hooks_told(&checkout.rel)),
        None => {}
    }
    Hooks::Looked(Box::new(look))
}

/// Reads the hooks Git runs by `names` from a configured folder, `path` as written and
/// `unit` as ids name it.
fn configured_hooks(look: &mut Look, path: &Path, unit: Unit, names: &[&str], at: &Where) {
    // The checkout's hooks were looked at, whatever this folder turns out to be.
    look.present += 1;
    if look.not_read().any(|u| u.unit == unit) {
        return;
    }
    let folder = match guarded::real_in(path, &at.homes, at.given) {
        Real::At(folder) => folder,
        Real::Guarded(g) => return look.not_into(unit, g, at.home),
        Real::Failed(e) => match Absent::on_the_way(&e) {
            // Not there: read in full, it holds no hook (`baseline.rs`).
            Some(absent) => return look.absent(unit, absent),
            None => return look.not_looked_at(unit, e.raw_os_error(), reason(&e)),
        },
    };
    match std::fs::metadata(&folder) {
        Ok(meta) if meta.is_dir() => {}
        // A non-directory cannot contain a Git hook. This does not open a FIFO,
        // socket or device configured as the hooks path.
        Ok(_) => return,
        Err(e) => return look.not_looked_at(unit, e.raw_os_error(), reason(&e)),
    }
    let shown = crate::checkouts::rel(at.homes[1], &folder);
    for name in names {
        let entry = if shown == "/" {
            format!("/{name}")
        } else {
            format!("{shown}/{name}")
        };
        let path = folder.join(name);
        let examined = examine(&path, look, at, None);
        take(look, HOOKS, None, &path, entry, examined, at);
    }
}

/// What a look needs to tell a guarded folder: the home folder by its names, and as ids
/// name it.
struct Where<'a> {
    homes: [&'a Path; 2],
    home: &'a Path,
    given: &'a [&'a Path],
}

/// The keys of a file whose parts count, and how they are taken from its bytes.
type Keyed = (&'static [&'static str], Taken);
type Taken = fn(&[u8], &[&'static str]) -> Result<Parts, &'static str>;
/// The parts of a file, each as its unit names it after the `/`: what it holds, or why it was not
/// read.
pub type Parts = Vec<(String, Result<Content, &'static str>)>;

/// The values at keys as parts, each by the checksum of its encoding.
fn hashed(values: crate::plist::Values) -> Parts {
    let part = |value: Vec<u8>| Content::Value(hash(&value));
    (values.into_iter())
        .map(|(key, value)| (key.to_string(), value.map(part)))
        .collect()
}

/// The keys of a row whose parts count, `None` for a row read whole.
fn keys_of(p: &Point) -> Option<Keyed> {
    match p.part {
        Part::Keys(keys) => Some((keys, |b, k| crate::plist::values(b, k).map(hashed))),
        Part::FalseKeys(keys) => Some((keys, |b, k| crate::plist::falses(b, k).map(hashed))),
        // No key of it fails alone: what cannot be made out fails the file.
        Part::Proxies => Some((&[], |b, _| crate::proxies::read(b))),
        _ => None,
    }
}

/// Looks at one place, `path` of row `p`, under `base`. Its folder is reached one part at a
/// time and a link on the way is made real, so that nothing in a folder macOS asks permission
/// for is looked at.
fn look_place(
    look: &mut Look,
    p: &Point,
    kind: Kind,
    path: &str,
    base: &Path,
    shown: &str,
    at: &Where,
) {
    let rel = Path::new(path);
    let (Some(folder), Some(name)) = (rel.parent(), rel.file_name()) else {
        return;
    };
    let path = match crate::guarded::under(base, folder, &at.homes) {
        Ok(folder) => folder.join(name),
        Err(guarded) => return look.not_into(Unit::whole(shown), guarded, at.home),
    };
    let keys = keys_of(p);
    if p.part != Part::Entries {
        let examined = examine(&path, look, at, keys);
        match examined {
            // A single file not there was read in full: it holds nothing.
            Examined::Absent(absent) => look.absent(Unit::whole(shown), absent),
            Examined::Present(..) | Examined::Parts(..) => look.present += 1,
            _ => {}
        }
        return take(look, kind, keys, &path, shown.to_string(), examined, at);
    }
    let path = match crate::guarded::followed(&path, &at.homes) {
        Ok(path) => path,
        Err(guarded) => return look.not_into(Unit::whole(shown), guarded, at.home),
    };
    // Listing what is not a folder, a named pipe included, fails at once without waiting.
    let listing = std::fs::read_dir(&path).and_then(|entries| {
        entries
            .map(|entry| entry.map(|e| e.file_name()))
            .collect::<std::io::Result<Vec<_>>>()
    });
    let names = match listing {
        Ok(names) => names,
        Err(e) => {
            // A folder that is not there was listed in full: it holds nothing.
            return match Absent::of(&e) {
                Some(absent) => look.absent(Unit::whole(shown), absent),
                None => look.not_looked_at(Unit::whole(shown), e.raw_os_error(), e.to_string()),
            };
        }
    };
    look.present += 1;
    look.listed(Unit::whole(shown));
    for name in names {
        crate::progress::mark(crate::progress::Place::Entry);
        let text = name.to_string_lossy();
        if p.scope == Scope::Checkout && text.ends_with(SAMPLE) {
            continue;
        }
        let entry = format!("{shown}/{text}");
        let path = path.join(&name);
        let examined = examine(&path, look, at, keys);
        take(look, kind, keys, &path, entry, examined, at);
    }
}

/// Keeps what was found at `path`, named `shown`, as the place's entries, or says why
/// nothing was, and records the unit it is (`baseline.rs`). A file whose parts count is one
/// unit, as a file read whole is: its parts, `<file>#/<key>`, are entries of it, and the file
/// is read in full only when every part there was read. A part that could not be read is
/// named as it is, so that what was known of it is kept and only of it; the file is then seen
/// and not read, and losing sight of it is judged as for any unit.
fn take(
    look: &mut Look,
    kind: Kind,
    keys: Option<Keyed>,
    path: &Path,
    shown: String,
    examined: Examined,
    at: &Where,
) {
    let shown = Unit::whole(shown);
    // The bytes are kept only where a file names a program, for `targets.rs` to read.
    let names = crate::targets::runs_of(kind.0).is_some();
    let kept = |b: Option<Vec<u8>>| b.filter(|b| names && b.len() <= crate::targets::KEPT);
    let kept = |b| kept(b).map(std::sync::Arc::<[u8]>::from);
    let entry = |unit, content, link, bytes: &Option<std::sync::Arc<[u8]>>| Entry {
        unit,
        watched_as: kind.0,
        content,
        link,
        executable: None,
        bytes: bytes.clone(),
    };
    match examined {
        // Listed and gone before it was looked at: the listing read in full holds it.
        Examined::Absent(_) => {}
        Examined::Unknown(why, errno) | Examined::Unread(why, errno) => {
            look.unread(shown, errno, why)
        }
        Examined::Unreached(guarded) => look.there_not_into(shown, guarded, at.home),
        Examined::Present(content, link, bytes) => {
            look.read(shown.clone());
            // Asked only of a regular file just reached, read or over the cap, so a link was
            // followed and leads nowhere guarded. One that could not be read is told as that.
            let regular = matches!(
                content,
                Content::Hash(_) | Content::Unread(Cause::NoReader, ..)
            );
            let executable = (kind == HOOKS && regular && crate::git_hooks::runs(path))
                .then(|| crate::closed::may_execute(path));
            look.entries.push(Entry {
                executable,
                ..entry(shown, content, link, &kept(bytes))
            });
        }
        Examined::Parts(parts, failed, link, bytes) => {
            let bytes = kept(bytes);
            if failed.is_empty() {
                look.read(shown.clone());
            } else {
                // A key read or known absent can lose coverage again, even if another key failed.
                for key in keys.map_or(&[][..], |(keys, _)| keys) {
                    if !failed.iter().any(|(unread, _)| unread == key) {
                        look.read_part(&shown, format!("/{key}"));
                    }
                }
                look.there(shown.clone());
            }
            for (key, content) in parts {
                let unit = Unit::part(&shown.path, format!("/{key}"));
                look.entries
                    .push(entry(unit, content, link.clone(), &bytes));
            }
            for (key, why) in failed {
                let unit = Unit::part(&shown.path, format!("/{key}"));
                look.not_looked_at(unit, None, why.to_string());
            }
        }
    }
}

enum Examined {
    Absent(Absent),
    /// Whether it is there is not known, with the reason and the system's error number.
    Unknown(String, Option<i32>),
    /// A file whose parts count, there and not read, with the reason and the system's error
    /// number.
    Unread(String, Option<i32>),
    /// A link into this folder macOS asks permission for, of a file whose parts count: what
    /// it holds is not known.
    Unreached(PathBuf),
    Present(Content, Option<String>, Option<Vec<u8>>),
    /// A file whose parts count: each part there and read, by its key; each part there and
    /// not read, with why; the link it was reached by; and the bytes read.
    Parts(
        Vec<(String, Content)>,
        Vec<(String, &'static str)>,
        Option<String>,
        Option<Vec<u8>>,
    ),
}

/// What is at a path, whose folder was reached. A symbolic link is followed to its final
/// target for the content, unless that target is in a folder macOS asks permission for:
/// then the link is there and what it leads to was not looked into.
fn examine(path: &Path, look: &mut Look, at: &Where, keys: Option<Keyed>) -> Examined {
    let own = std::fs::symlink_metadata(path).and_then(|m| {
        if !m.file_type().is_symlink() {
            return Ok((m, None));
        }
        let target = std::fs::read_link(path)?;
        Ok((m, Some(target.to_string_lossy().into_owned())))
    });
    let link = match own {
        Ok((m, None)) => return counted(path, &m, keys, None),
        Ok((_, Some(link))) => link,
        Err(e) => {
            return match Absent::of(&e) {
                Some(absent) => Examined::Absent(absent),
                None => Examined::Unknown(e.to_string(), e.raw_os_error()),
            };
        }
    };
    // The link is made real once, and a refusal on the way is told by that same walk.
    let (target, stopped) = match guarded::real_to(path, &at.homes) {
        (Real::At(target), _) => (Ok(target), None),
        (Real::Guarded(guarded), _) if keys.is_some() => return Examined::Unreached(guarded),
        (Real::Guarded(guarded), _) => {
            let why = format!(
                "{}{}",
                crate::guarded::NOT_LOOKED_INTO,
                crate::guarded::leads_into(&guarded, at.home)
            );
            look.met(guarded);
            return Examined::Present(
                Content::Unread(Cause::NotGiven, why, None),
                Some(link),
                None,
            );
        }
        (Real::Failed(e), stopped) => (Err(e), Some(stopped)),
    };
    match target.and_then(|t| std::fs::metadata(&t).map(|meta| (t, meta))) {
        Ok((target, meta)) => counted(&target, &meta, keys, Some(link)),
        // A link to nothing holds no part: what reads the file reads nothing there.
        Err(e) if Absent::of(&e).is_some() && keys.is_some() => {
            Examined::Parts(Vec::new(), Vec::new(), Some(link), None)
        }
        Err(e) if Absent::of(&e).is_some() => {
            Examined::Present(Content::Dangling, Some(link), None)
        }
        Err(e) if keys.is_some() => Examined::Unread(reason(&e), e.raw_os_error()),
        // A target that failed after its walk reached it is not told by any walk.
        Err(e) => {
            let by =
                (stopped.as_ref()).map_or(crate::closed::By::Untold, crate::closed::By::stopped);
            let failed = crate::closed::Failure::of(&e, by, path, reason(&e));
            Examined::Present(Content::Failed(failed), Some(link), None)
        }
    }
}

/// What a file reached holds, as `counts` takes it. Of a file whose parts count, anything but
/// a property list that was read is a place that failed: an entry of the whole file beside
/// its parts would make a reading that cannot see them say they are gone.
fn counted(path: &Path, meta: &Metadata, keys: Option<Keyed>, link: Option<String>) -> Examined {
    let bytes = match bytes(path, meta, open::CAP) {
        Ok(bytes) => bytes,
        Err(mut not) if keys.is_none() => {
            // What the file was when looked at, for `closed::settle` to read it by if another
            // account closed it: `open` refuses anything but a regular file before opening it.
            if let Content::Failed(f) = &mut not {
                f.attributes = Some(Box::new(Attributes::of(meta)));
            }
            return Examined::Present(not, link, None);
        }
        Err(Content::Unread(_, why, errno)) => return Examined::Unread(why, errno),
        Err(Content::Failed(f)) => return Examined::Unread(f.why(), f.errno()),
        Err(other) => return Examined::Unread(other.literal().unwrap_or_default(), None),
    };
    let Some((keys, taken)) = keys else {
        let hash = Content::Hash(hash(&bytes));
        return Examined::Present(hash, link, Some(bytes));
    };
    match taken(&bytes, keys) {
        Err(why) => Examined::Unread(why.to_string(), None),
        Ok(values) => {
            let (mut parts, mut failed) = (Vec::new(), Vec::new());
            for (key, value) in values {
                match value {
                    Ok(content) => parts.push((key, content)),
                    Err(why) => failed.push((key, why)),
                }
            }
            Examined::Parts(parts, failed, link, Some(bytes))
        }
    }
}

/// A regular file's size, mode, owner, group and modification time, which `has_content` says
/// after `ATTRIBUTES`. The change time and the inode are left out: extended attributes and
/// updates of macOS move them with nothing in the file changed.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Attributes {
    size: u64,
    mode: u32,
    owner: u32,
    group: u32,
    modified: (i64, i64),
}

impl Attributes {
    pub fn of(meta: &Metadata) -> Attributes {
        use std::os::unix::fs::MetadataExt;
        Attributes {
            size: meta.len(),
            mode: meta.mode() & 0o7777,
            owner: meta.uid(),
            group: meta.gid(),
            modified: (meta.mtime(), meta.mtime_nsec()),
        }
    }

    /// As `has_content` says them after `ATTRIBUTES`.
    pub fn said(&self) -> String {
        let (seconds, nanoseconds) = self.modified;
        format!(
            "size {}, mode {:04o}, owner {}, group {}, modified {seconds}.{nanoseconds:09}",
            self.size, self.mode, self.owner, self.group
        )
    }
}

fn reason(e: &std::io::Error) -> String {
    if e.raw_os_error() == Some(libc::ELOOP) {
        "link loop".to_string()
    } else {
        e.to_string()
    }
}

/// Why a file another account owns was not read when its permissions do not let this account
/// open it.
pub const CLOSED: &str = "another account's file, closed to this account";

/// Why a file was not read when a folder another account owns on its path does not let this
/// account in.
pub const CLOSED_ON_THE_WAY: &str =
    "a folder of another account on its path, closed to this account";

/// The completeness, the reason and the gap of the reading of a file's content, from what was
/// found there, reached through a link or not (`linked`): full when read, with what it rests on
/// when read by its attributes alone, else `none` with why.
/// A link whose target is not given is `partial`, as a link into a folder macOS asks
/// permission for: where it points is read, what it leads to is not, and what was known of
/// that stays. A failure not decided yet (`closed::settle`) failed.
pub fn content_coverage(content: &Content, linked: bool) -> (&'static str, Option<&str>, Gap) {
    let (cause, why, errno) = match content {
        Content::Unread(cause, why, errno) => (*cause, why.as_str(), *errno),
        Content::Failed(f) => (Cause::Failed, f.why.as_str(), f.errno),
        // Read in full as far as this account may: the reason says what it rests on, and tells
        // the reading apart from one of the content (`closed::Read::of`).
        Content::Attributes(_) => return ("full", Some(ATTRIBUTES_ONLY), Gap::default()),
        _ => return ("full", None, Gap::default()),
    };
    let mut gap = match cause {
        Cause::Failed => Gap::failed(errno),
        _ => Gap::of(cause),
    };
    if cause == Cause::NotGiven && linked {
        return ("partial", Some(why), gap);
    }
    if cause == Cause::NoReader {
        gap.lacks.push(Lack::new(OVER_CAP, None));
    }
    ("none", Some(why), gap)
}

/// The bytes of the file at `path`, at most `cap` of them, or what it is instead, read by
/// `open::read` as a place on the Mac. A failure to read it is said with the file as `meta`
/// found it before and as it is after the failure (`closed::By::file`), for `closed::cause`;
/// a file that changed since it was looked at failed.
pub fn bytes(path: &Path, meta: &Metadata, cap: u64) -> Result<Vec<u8>, Content> {
    crate::open::read(path, Reach::Place, cap).map_err(|refused| unread(refused, path, meta))
}

/// The content of the file at `path`, `sha256:` and the hash of its bytes, refused as `bytes`
/// refuses it. Hashed as it is read, so a large file is never held.
pub fn digest(path: &Path, meta: &Metadata, cap: u64) -> Result<String, Content> {
    crate::open::hash(path, Reach::Place, cap)
        .map(|hex| format!("sha256:{hex}"))
        .map_err(|refused| unread(refused, path, meta))
}

/// What a file `open` refused is, as a reading says it.
fn unread(refused: Refused, path: &Path, meta: &Metadata) -> Content {
    let failed = |e: &std::io::Error, by| Content::Failed(Failure::of(e, by, path, reason(e)));
    match refused {
        Refused::Kind("symbolic link") | Refused::Changed => {
            Content::Unread(Cause::Failed, crate::open::CHANGED.to_string(), None)
        }
        Refused::Kind(what) => Content::Special(what),
        // The file is there and this build does not read a file that large.
        Refused::Over(cap) => Content::Unread(
            Cause::NoReader,
            format!("over the size cap of {} MiB", cap >> 20),
            None,
        ),
        Refused::Look(e) | Refused::Failed(e) => failed(&e, By::file(path, meta)),
    }
}

/// A field of the raw copy: one line per entry, fields apart by tabs.
pub fn field(s: &str) -> String {
    s.replace(['\t', '\n', '\r'], " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_crontab_diagnostic_proves_absence_only_with_exit_one_and_no_table_bytes() {
        use std::os::unix::process::ExitStatusExt;
        let mut out = crate::tools::Answered {
            status: std::process::ExitStatus::from_raw(2 << 8),
            stdout: Vec::new(),
            stderr: include_bytes!("../tests/answers/crontab/absent.err").to_vec(),
            stdin_written: true,
        };
        assert!(Absent::tool(&out, "no crontab for").is_none());
        out.status = std::process::ExitStatus::from_raw(1 << 8);
        out.stdout = include_bytes!("../tests/answers/crontab/table.out").to_vec();
        assert!(Absent::tool(&out, "no crontab for").is_none());
    }

    #[test]
    fn a_crontab_over_the_file_cap_or_out_of_time_fails_without_naming_an_unreadable_file() {
        use std::time::Duration;
        let dir = crate::common::Scratch::new("cron-limit");
        let answer = include_bytes!("../tests/answers/crontab/table.out");
        let mut bytes = answer.repeat(open::CAP as usize / answer.len() + 1);
        let program = crate::common::crontab_with_table(&dir, &bytes);
        let read = || crontab(&program, Duration::from_secs(30));
        assert_eq!(read().cause(), Some(Cause::Failed));
        bytes.truncate(open::CAP as usize);
        std::fs::write(dir.join("table"), bytes).unwrap();
        let table = read();
        assert_eq!((table.present, table.entries.len()), (1, 1));
        std::fs::write(&program, "#!/bin/sh\nexec /bin/cat \"${0%/*}/table\" >&2\n").unwrap();
        assert_eq!(read().cause(), Some(Cause::Failed));
        std::fs::write(&program, "#!/bin/sh\nexec /bin/sleep 1\n").unwrap();
        let slow = crontab(&program, Duration::from_millis(20));
        assert_eq!(slow.cause(), Some(Cause::Failed));
        assert_eq!(slow.not_read().count(), 0);
    }

    #[test]
    fn one_file_counts_once_in_each_live_kind_and_its_latest_kind_names_past_changes() {
        let dir = crate::common::Scratch::new("watched-kinds");
        let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
        let tx = conn.transaction().unwrap();
        let file = "file:machine:mac/bin/tool";
        crate::store::put_entity(&tx, file).unwrap();
        for (kind, layer, end) in [
            ("hook", "live", None),
            ("hook", "live", None),
            ("target", "live", None),
            ("agent", "retracted", Some(2)),
        ] {
            tx.execute(
                "INSERT INTO assertion (layer, subject, predicate, object, reader, scope, kind,
                                        source_ref, basis, observed_at, run_id, retracted_at)
                 VALUES (?1, ?2, 'watched_as', ?3, ?4, ?2, ?5, 's', 'observed', 1, 'run', ?6)",
                rusqlite::params![layer, file, kind, READER, HOOK_KIND, end],
            )
            .unwrap();
        }
        let c = counts(&tx).unwrap();
        assert_eq!(c.files, 1);
        assert_eq!(
            c.by_kind,
            BTreeMap::from([("hook".into(), 1), ("target".into(), 1)])
        );
        assert_eq!(c.kind_of[file], "agent");
    }

    #[test]
    fn a_closed_file_is_said_failed_with_the_systems_number_and_whose_it_is_and_nothing_of_it_read()
    {
        // No reader picks the calm cause: a file its permissions keep closed is a failure with
        // what `closed::cause` weighs, and until it is weighed its content reading failed.
        use crate::closed::Object;
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::common::Scratch::new("watched-closed");
        let path = dir.join("helper");
        std::fs::write(&path, "invented\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let meta = std::fs::metadata(&path).unwrap();
        // The file as looked at before the open and as it is after the refusal, which may be
        // two objects: here one of root's was looked at.
        let before = std::fs::metadata("/usr/bin/true").unwrap();
        let Err(Content::Failed(f)) = bytes(&path, &before, open::CAP) else {
            panic!("read");
        };
        let why = "Permission denied (os error 13)";
        let said = crate::closed::Failure {
            errno: Some(libc::EACCES),
            by: crate::closed::By::File(Object::of(&before), Some(Object::of(&meta))),
            // SAFETY: geteuid has no preconditions and cannot fail.
            us: unsafe { libc::geteuid() },
            real: path.clone().into(),
            why: why.to_string(),
            attributes: None,
        };
        assert_eq!(f, said);
        let failed = Content::Failed(f);
        let none = ("none", Some(why), Gap::failed(Some(libc::EACCES)));
        assert_eq!(content_coverage(&failed, true), none);
        // A file whose parts count is a unit of its kind's reading that failed, with the same.
        let keyed = counted(
            &path,
            &meta,
            Some((&["LoginHook"], |b, k| {
                crate::plist::values(b, k).map(hashed)
            })),
            None,
        );
        assert!(matches!(keyed, Examined::Unread(w, Some(libc::EACCES)) if w == why));
    }

    #[test]
    fn a_link_whose_target_a_folder_on_its_path_keeps_closed_is_said_failed_with_that_folder_by_its_walk()
     {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::common::Scratch::new("watched-closed-folder");
        let shut = std::fs::canonicalize(&*dir).unwrap().join("shut");
        std::fs::create_dir_all(&shut).unwrap();
        std::fs::write(shut.join("helper"), "invented\n").unwrap();
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o000)).unwrap();
        let link = dir.join("profile");
        std::os::unix::fs::symlink("shut/helper", &link).unwrap();
        let d: &Path = &dir;
        let at = Where {
            homes: [d, d],
            home: d,
            given: &[],
        };
        let examined = examine(&link, &mut Look::default(), &at, None);
        let Examined::Present(Content::Failed(f), Some(to), None) = examined else {
            panic!("examined");
        };
        assert_eq!(to, "shut/helper");
        // SAFETY: geteuid has no preconditions and cannot fail.
        let us = unsafe { libc::geteuid() };
        // The walk that refused is the one that made the link real, and it passed folders and
        // a link of this account's own.
        let found = crate::closed::Folder {
            path: shut,
            owner: us,
            dir: true,
            own_on_the_way: true,
            search: false,
        };
        assert_eq!(f.by, crate::closed::By::Folder(found));
        assert_eq!(f.errno, Some(libc::EACCES));
        assert_eq!(f.why, "Permission denied (os error 13)");
    }

    #[test]
    fn a_watched_link_of_this_accounts_into_roots_home_is_failed_with_root_s_folder_named() {
        // The walk names root's home, of root's and closed to this account, and passed the
        // link and the folders of this account's that hold it, so it is never the limit. A
        // watched link of another account's in folders of other accounts, which would be,
        // cannot be made without root.
        let Some(home) = crate::closed::real_folder::root_home() else {
            return;
        };
        let dir = crate::common::Scratch::new("watched-into-roots-home");
        let target = home.join(crate::closed::real_folder::NOT_THERE);
        let link = dir.join("profile");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let d: &Path = &dir;
        let at = Where {
            homes: [d, d],
            home: d,
            given: &[],
        };
        let Examined::Present(failed @ Content::Failed(_), ..) =
            examine(&link, &mut Look::default(), &at, None)
        else {
            panic!("examined");
        };
        let Content::Failed(f) = &failed else {
            unreachable!()
        };
        let found = crate::closed::Folder {
            path: home.to_path_buf(),
            owner: 0,
            dir: true,
            own_on_the_way: true,
            search: false,
        };
        assert_eq!(f.by, crate::closed::By::Folder(found));
        let mut look = Look::default();
        look.entries.push(Entry {
            unit: Unit::whole("profile"),
            watched_as: PROFILE,
            content: failed,
            link: Some(target.to_string_lossy().into_owned()),
            executable: None,
            bytes: None,
        });
        let conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
        let roots = Roots {
            home: d,
            system: Path::new("/"),
        };
        crate::closed::settle(&conn, "example-mac", &roots, &mut [&mut look], &[]).unwrap();
        let why = "Permission denied (os error 13)".to_string();
        let decided = Content::Unread(Cause::Failed, why, Some(libc::EACCES));
        assert_eq!(look.entries[0].content, decided);
    }

    #[test]
    fn a_file_swapped_for_a_named_pipe_after_it_was_looked_at_never_holds_the_run() {
        // Between looking at a regular file and opening it, it may become a named pipe, which
        // a plain open waits on for a writer forever.
        let dir =
            crate::common::temp().join(format!("immunity-watched-swap-{}", std::process::id()));
        let _removed = crate::common::Scratch::at(dir.clone());
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("profile");
        std::fs::write(&path, "regular\n").unwrap();
        let looked = std::fs::metadata(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        let c = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);

        let (tx, rx) = std::sync::mpsc::channel();
        let swapped = path.clone();
        std::thread::spawn(move || tx.send(bytes(&swapped, &looked, open::CAP).err()).unwrap());
        let got = rx.recv_timeout(std::time::Duration::from_secs(10));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(got, Ok(Some(Content::Special("fifo"))));
    }

    #[test]
    fn a_pipe_a_link_to_a_device_and_a_file_over_the_cap_are_said_as_they_are_and_never_as_content()
    {
        let dir = crate::common::Scratch::new("watched-refused");
        let [pipe, zero, ..] = crate::open::tests::refusals(&dir);
        let over = dir.join("over");
        std::fs::File::create(&over)
            .unwrap()
            .set_len(open::CAP + 1)
            .unwrap();
        let examined = |p: PathBuf| {
            let d = dir.to_path_buf();
            crate::open::tests::within(move || {
                let at = Where {
                    homes: [&d, &d],
                    home: &d,
                    given: &[],
                };
                match examine(&p, &mut Look::default(), &at, None) {
                    Examined::Present(content, link, _) => (content, link),
                    _ => panic!("examined"),
                }
            })
            .expect("the reading waited")
        };
        assert_eq!(examined(pipe), (Content::Special("fifo"), None));
        let device = (
            Content::Special("character device"),
            Some("/dev/zero".into()),
        );
        assert_eq!(examined(zero), device);
        let (over, _) = examined(over);
        let why = "over the size cap of 8 MiB".to_string();
        assert_eq!(over, Content::Unread(Cause::NoReader, why, None));
        assert_eq!(content_coverage(&over, false).0, "none");
        // A link where the reader made the path real and found a file: it changed since.
        let link = dir.join("link");
        std::os::unix::fs::symlink(dir.join("four"), &link).unwrap();
        let looked = std::fs::metadata(&link).unwrap();
        let changed = Content::Unread(Cause::Failed, crate::open::CHANGED.to_string(), None);
        assert_eq!(bytes(&link, &looked, open::CAP), Err(changed));
    }
}
