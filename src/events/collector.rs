//! The collector as it is installed: its own launch daemons, the cap of its log, whether it
//! runs or has gone silent while the Mac was awake, and a look at its files beside what the
//! store says was read.

use super::counts::left;
use super::reader::open;
use super::{
    AWAKE, ESLOGGER_TEMPLATE, FAILING, FILTER_PLIST, FILTER_TEMPLATE, NO_TIDY, NOT_PERMITTED,
    REFUSED, RUNNING, SILENT, SILENT_AFTER, SWITCH_PLIST, SWITCH_TEMPLATE, TIDY_PLIST,
    TIDY_TEMPLATE,
};
use crate::event_log::files::{
    self, COLLECTOR_PLIST, ESLOGGER_SAID, PLIST, SCRIPTS_SAID, head_of, tail, whole_line_from,
};
use crate::event_log::{CONNECTION_AT, FILE_KINDS};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// How many runs of the cleanup job may pass without a line before the level is silent: three,
/// because one start of the job may come late or be lost, and the lines of a run may reach the
/// log behind the events. The filter bounds the memory eslogger holds (`HELD_MIB` in
/// `collect.sh`), not that delay, but while it is behind it is writing the lines that came
/// before, so the log is written meanwhile.
const RUNS: i64 = 3;

/// Every minute the daemon starts a program whose line must pass the sensor, filter
/// and log. Allow three such starts while awake, regardless of the plist's contents.
const COLLECTOR_SILENT_AFTER: i64 = 180;
const COLLECTOR_NAME: &str = "Immunity Events";

/// Settings from the active collector or its cleanup job (`tidy_job`).
pub struct TidyJob {
    /// The cap of the log in bytes, or why it could not be read.
    pub(crate) cap: Result<u64, String>,
    /// The limit in force, in seconds of awake time: no line for this long is silent.
    pub(crate) silent_after: i64,
}

impl Default for TidyJob {
    /// Before any look: no cap read, and the longest limit.
    fn default() -> TidyJob {
        TidyJob {
            cap: Err("the cleanup job's launch daemon has not been read yet".to_string()),
            silent_after: SILENT_AFTER,
        }
    }
}

/// The installed collector's cap and silence limit. The single daemon takes a whole
/// number of GiB and has a fixed heartbeat. The earlier cleanup job works as follows.
///
/// The cap of the log, in bytes, is the fourth argument the job is given. A launch daemon that
/// is there and cannot be read, or whose argument is not a whole number of bytes, is a failed
/// reading with its reason, never a guess. The cap is read only from that launch daemon, which
/// belongs to root and which only the installer writes. No file or setting a program running as
/// the user can change sets it: a cap such a program could shrink would let it empty the log,
/// and that is quieting.
///
/// The limit in force is three runs of the job by its `StartInterval` (`RUNS`), and never more
/// than `SILENT_AFTER`, the limit before the job ran every minute: a collector installed before
/// that runs it every 600 seconds, which gives `SILENT_AFTER` as it is. With no launch daemon,
/// one that cannot be read, or no `StartInterval` that is a whole number above zero, the limit is
/// `SILENT_AFTER`. Only a shorter limit than that can come from the file, so what it says can
/// make the level silent sooner and never later.
pub fn tidy_job(root: &Path) -> TidyJob {
    collector_job(root).unwrap_or_else(|| earlier_job(root))
}

/// Only the single daemon's settings, once it has taken over.
pub fn collector_job(root: &Path) -> Option<TidyJob> {
    if !files::single_daemon(root) {
        return None;
    }
    let cap = crate::plist::texts_at(&root.join(COLLECTOR_PLIST), &["ProgramArguments"])
        .map_err(|why| why.to_string())
        .and_then(|texts| {
            if let Some([(_, crate::plist::Text::List(args))]) = texts.as_deref()
                && let [Some(_), Some(flag), Some(n)] = args.as_slice()
                && flag == "--log-gib"
                && let Some(bytes) = gib(n)
            {
                return Ok(bytes);
            }
            Err("expected --log-gib followed by a whole number from 1 to 1048576".into())
        });
    Some(TidyJob {
        cap,
        silent_after: COLLECTOR_SILENT_AFTER,
    })
}

fn earlier_job(root: &Path) -> TidyJob {
    let failed = |e: &str| format!("the cap of the event level's log could not be read: {e}");
    let keys = ["ProgramArguments", "StartInterval"];
    let texts = match crate::plist::texts_at(&root.join(TIDY_PLIST), &keys) {
        Ok(None) => {
            return TidyJob {
                cap: Err(NO_TIDY.to_string()),
                ..TidyJob::default()
            };
        }
        Err(why) => {
            return TidyJob {
                cap: Err(failed(&why.to_string())),
                ..TidyJob::default()
            };
        }
        Ok(Some(texts)) => texts,
    };
    let at = |key: &str| texts.iter().find(|(k, _)| *k == key).map(|(_, t)| t);
    let cap = match at("ProgramArguments") {
        Some(crate::plist::Text::List(list)) => list.get(3).cloned().flatten(),
        _ => None,
    }
    .as_deref()
    .and_then(bytes_of)
    .ok_or_else(|| {
        failed("its fourth argument is not a cap tidy.sh takes, a whole number of bytes of at least 1 GiB")
    });
    let every = match at("StartInterval") {
        Some(crate::plist::Text::Number(n)) => n.parse::<i64>().ok().filter(|n| *n > 0),
        _ => None,
    };
    TidyJob {
        cap,
        silent_after: every.map_or(SILENT_AFTER, |e| e.saturating_mul(RUNS).min(SILENT_AFTER)),
    }
}

/// The collector installer's decimal GiB argument, converted to bytes.
fn gib(text: &str) -> Option<u64> {
    let n = text.parse::<u64>().ok()?;
    (n.to_string() == text && (1..=(CAP_CEILING >> 30)).contains(&n)).then_some(n << 30)
}

/// A cap as tidy.sh takes one: digits only, so no sign, without a leading zero, at most 16 of
/// them, and at least 1 GiB, the smallest the installer writes. tidy.sh refuses anything else
/// and deletes nothing to keep the log under it.
pub(super) fn bytes_of(text: &str) -> Option<u64> {
    let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let form = digits && text.len() <= 16 && !text.starts_with('0');
    form.then(|| text.parse().ok())
        .flatten()
        .filter(|n| *n >= 1 << 30)
}

/// Required and optional event kinds `scripts/event-level/install` (`choose_events`) writes into
/// `ai.nuanu.immunity.core.eslogger.plist`, in the exact order the script writes them.
const REQUIRED_EVENTS: [&str; 3] = ["exec", FILE_KINDS[0], FILE_KINDS[1]];
const OPTIONAL_EVENTS: [&str; 2] = [FILE_KINDS[2], FILE_KINDS[3]];
/// The largest log cap in bytes `scripts/event-level/install` (`CEILING_GIB * GIB`) writes into
/// `ai.nuanu.immunity.core.event-tidy.plist`: 1,048,576 GiB (1 PiB).
const CAP_CEILING: u64 = 1_048_576 * (1 << 30);

pub(super) const COLLECTOR_TEMPLATE: &str =
    include_str!("../../scripts/collector/ai.nuanu.immunity.core.collector.plist");

/// Whether `entry` is one of this build's event-level launch daemons in
/// `/Library/LaunchDaemons`, read as a regular file (never a link) whose parsed property list
/// equals what this build's installer writes. Judged on the bytes the run
/// already read and hashed (`entry.bytes`), never on a second read.
pub fn own_collector_daemon(entry: &crate::watched::Entry) -> bool {
    if !entry.unit.part.is_empty()
        || entry.link.is_some()
        || !matches!(entry.content, crate::watched::Content::Hash(_))
    {
        return false;
    }
    let Some(rel) = entry.unit.path.strip_prefix('/') else {
        return false;
    };
    let Some(bytes) = entry.bytes.as_deref() else {
        return false;
    };
    own_collector_bytes(rel, bytes)
}

fn own_collector_bytes(rel: &str, bytes: &[u8]) -> bool {
    match rel {
        COLLECTOR_PLIST => {
            let Some(args) = program_arguments(bytes) else {
                return false;
            };
            let Some(cap) = args.get(2).filter(|n| gib(n).is_some()) else {
                return false;
            };
            let template = COLLECTOR_TEMPLATE
                .replace("@NAME@", COLLECTOR_NAME)
                .replace("@GIB@", cap);
            const IDS: &str = "AssociatedBundleIdentifiers";
            same_plist(bytes, template.as_bytes(), Some(IDS))
                && crate::plist::texts(bytes, &[IDS]).is_ok_and(|values| match values.as_slice() {
                    [] => true,
                    [(_, crate::plist::Text::List(ids))] => matches!(ids.as_slice(), [Some(id)]
                        if (1..=155).contains(&id.len())
                            && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))),
                    _ => false,
                })
        }
        FILTER_PLIST => same_plist(bytes, FILTER_TEMPLATE, None),
        SWITCH_PLIST => same_plist(bytes, SWITCH_TEMPLATE, None),
        PLIST => {
            same_plist(bytes, ESLOGGER_TEMPLATE, Some("ProgramArguments"))
                && program_arguments(bytes).is_some_and(|args| valid_eslogger_args(&args))
        }
        TIDY_PLIST => {
            same_plist(bytes, TIDY_TEMPLATE, Some("ProgramArguments"))
                && program_arguments(bytes).is_some_and(|args| valid_tidy_args(&args))
        }
        _ => false,
    }
}

fn same_plist(bytes: &[u8], template: &[u8], skip: Option<&str>) -> bool {
    let want = crate::plist::canonical(template, skip).expect("shipped plist is valid");
    crate::plist::canonical(bytes, skip).is_ok_and(|got| got == want)
}

pub(super) fn program_arguments(bytes: &[u8]) -> Option<Vec<String>> {
    let texts = crate::plist::texts(bytes, &["ProgramArguments"]).ok()?;
    match texts.into_iter().next() {
        Some((_, crate::plist::Text::List(items))) => items.into_iter().collect(),
        _ => None,
    }
}

fn valid_eslogger_args(args: &[String]) -> bool {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let Some(rest) = args.strip_prefix(&["/usr/bin/eslogger"]) else {
        return false;
    };
    let Some(rest) = rest.strip_prefix(&REQUIRED_EVENTS) else {
        return false;
    };
    let mut optional = OPTIONAL_EVENTS.iter().copied();
    rest.iter()
        .all(|&arg| optional.any(|candidate| candidate == arg))
}

fn valid_tidy_args(args: &[String]) -> bool {
    let shipped =
        program_arguments(TIDY_TEMPLATE).expect("shipped tidy plist has ProgramArguments");
    args.len() == shipped.len()
        && args[..3] == shipped[..3]
        && bytes_of(&args[3]).is_some_and(|n| n <= CAP_CEILING)
}

/// Empty files and times beyond the clock allowance give no evidence of a write.
/// Use the same time for the assessment and for the timestamp reported to callers.
pub(super) fn last_write(files: impl Iterator<Item = (u64, i64)>, now: i64) -> Option<i64> {
    files
        .filter(|(len, time)| *len > 0 && crate::store::age(*time, now).is_some())
        .map(|(_, time)| time)
        .max()
}

/// The state the root side's own evidence gives. Stopped is shown by the log alone: the Mac has
/// been awake for more than `silent_after`, the limit in force (`tidy_job`), with nothing written
/// since the last write or, before any, the install (`quiet_awake`). A collector so stopped is
/// failing when `eslogger` or the scripts printed something after the last write, with the line
/// as the reason, and silent when they did not. A line printed is no sign by itself that the
/// recording stopped, since the scripts also note what they went on from, so before the limit
/// it leaves the collector running; except that a collector that has written nothing yet and
/// printed something is failing at once, and one `eslogger` says it may not run is refused at
/// once, which that line means. The
/// count of awake time does not depend on the limit, so a limit that changed since the reading
/// before, as when a collector is updated, is applied to the whole count. With it, what the next
/// reading counts from, when the clocks can be read and the time has an age.
pub(super) fn judge(
    dir: &Path,
    installed_at: i64,
    written: Option<i64>,
    now: i64,
    awake: &Awake,
    silent_after: i64,
) -> (&'static str, Option<(&'static str, String)>, Option<Before>) {
    let quiet = quiet_awake(
        written.unwrap_or(installed_at),
        written,
        awake.before.as_ref(),
        awake.clocks.as_ref(),
        now,
    );
    // The last write kept never goes down, so a line out of sight for one reading, as after a
    // clock set back, is not taken for a new one when it is seen again.
    let latest = written.max(awake.before.as_ref().and_then(|b| b.written));
    let kept = awake
        .clocks
        .clone()
        .zip(quiet)
        .map(|(clocks, quiet)| Before {
            clocks,
            written: latest,
            quiet,
        });
    let stopped = quiet.is_none_or(|q| q > silent_after);
    for (by, name) in [("eslogger", ESLOGGER_SAID), ("scripts", SCRIPTS_SAID)] {
        let path = dir.join(name);
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if meta.len() == 0 || written.is_some_and(|w| meta.mtime() <= w) {
            continue;
        }
        let tail = tail(&path).unwrap_or_default();
        let state = if by == "eslogger" && tail.contains(NOT_PERMITTED) {
            REFUSED
        } else if stopped || written.is_none() {
            FAILING
        } else {
            continue;
        };
        let last = tail
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or_default()
            .trim()
            .to_string();
        return (state, Some((by, last)), kept);
    }
    match stopped {
        true => (SILENT, None, kept),
        false => (RUNNING, None, kept),
    }
}

/// What the clocks say at a reading: which boot this is, as `kern.bootsessionuuid` names it,
/// and how long the Mac has been awake since, in whole seconds, by `CLOCK_UPTIME_RAW`, which
/// does not go on while the system is asleep (`clock_gettime(3)`).
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Clocks {
    pub(super) boot: String,
    pub(super) up: i64,
}

impl Clocks {
    /// The clocks now, or `None` when one cannot be read.
    pub(super) fn now() -> Option<Clocks> {
        let mut t = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `t` is a plain C structure that clock_gettime fills, and it outlives the call.
        if unsafe { libc::clock_gettime(libc::CLOCK_UPTIME_RAW, &mut t) } != 0 {
            return None;
        }
        let mut buf = [0u8; 64];
        let mut len = buf.len();
        // SAFETY: the name ends in NUL, `buf` holds `len` bytes, and nothing is set.
        let r = unsafe {
            libc::sysctlbyname(
                c"kern.bootsessionuuid".as_ptr(),
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        // sysctl(3) does not say what the buffer holds after a failure.
        if r != 0 {
            return None;
        }
        Some(Clocks {
            boot: boot_id(buf.get(..len)?)?,
            up: t.tv_sec,
        })
    }
}

/// The boot's id from the bytes `sysctlbyname` gave, with or without the NUL that ends a string:
/// a text that is not empty and holds no space or control character, or `None`.
pub(super) fn boot_id(bytes: &[u8]) -> Option<String> {
    let id = std::str::from_utf8(bytes.strip_suffix(b"\0").unwrap_or(bytes)).ok()?;
    let fit = !id.is_empty() && !id.chars().any(|c| c == ' ' || c.is_control());
    fit.then(|| id.to_string())
}

/// What a reading keeps for the next: the clocks then, the log's last write as it saw it, and
/// how long the Mac had been awake with no new line.
#[derive(Debug, PartialEq)]
pub(super) struct Before {
    pub(super) clocks: Clocks,
    pub(super) written: Option<i64>,
    pub(super) quiet: i64,
}

/// What a reading counts the time the Mac was awake from: what the reading before kept, and
/// the clocks now. With either missing, the calendar decides.
#[derive(Default)]
pub struct Awake {
    pub(super) before: Option<Before>,
    pub(super) clocks: Option<Clocks>,
}

impl Awake {
    /// What the reading before kept in `conn`, and the clocks now.
    pub fn read(conn: &Connection) -> rusqlite::Result<Awake> {
        Ok(Awake {
            before: before(conn)?,
            clocks: Clocks::now(),
        })
    }
}

/// What the reading before kept, read from its row of `meta` alone: `<boot> <up> <written> <quiet>`,
/// with `-` for no write. A value of any other shape is no record, and the calendar decides: one
/// that is not text, not UTF-8 or longer than 128 bytes among them. What the value holds never
/// fails the reading.
pub(super) fn before(conn: &Connection) -> rusqlite::Result<Option<Before>> {
    let value = conn
        .query_row("SELECT value FROM meta WHERE key = ?1", [AWAKE], |r| {
            Ok(match r.get_ref(0)? {
                rusqlite::types::ValueRef::Text(t) if t.len() <= 128 => {
                    std::str::from_utf8(t).ok().map(str::to_string)
                }
                _ => None,
            })
        })
        .optional()?
        .flatten();
    Ok(value.and_then(|v| {
        let [boot, up, written, quiet] = v.split(' ').collect::<Vec<_>>()[..] else {
            return None;
        };
        let written = match written {
            "-" => None,
            w => Some(w.parse().ok()?),
        };
        let clocks = Clocks {
            boot: boot.to_string(),
            up: up.parse().ok()?,
        };
        let quiet = quiet.parse().ok()?;
        Some(Before {
            clocks,
            written,
            quiet,
        })
    }))
}

/// Keeps what this reading counts the next from, or nothing when it is not known.
pub(super) fn put_awake(tx: &Transaction, kept: Option<&Before>) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM meta WHERE key = ?1", [AWAKE])?;
    if let Some(b) = kept {
        let written = b.written.map_or("-".to_string(), |w| w.to_string());
        let value = format!("{} {} {written} {}", b.clocks.boot, b.clocks.up, b.quiet);
        tx.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)",
            params![AWAKE, value],
        )?;
    }
    Ok(())
}

/// How long the Mac has been awake with nothing written since `quiet_since`, at `now`; `None`
/// when that time has no age (`store::age`). The count is never more than the calendar's.
///
/// With no record, or clocks that cannot be read, the calendar decides. After a boot it is the
/// time awake since the boot: awake time before the shutdown is not known, so after a boot the
/// count starts again. In the same boot, `d` is the time awake since the reading before. When
/// the log's last write `written` is later than the one the record saw, the line came after that
/// reading, so the count is `d`, never less than the time awake since the line: it errs toward
/// silent by at most the time awake between that reading and the line. An older write or none,
/// as when the tidy job removed a file, is not a new line, and the count adds `d`.
///
/// Two limitations are taken. When more than the limit in force (`tidy_job`) of awake
/// time with sleep among it passes between two readings and a line was written early in it, a
/// collector that runs can be told silent once. A clock set back shortens the count at that
/// reading.
///
/// The record is data a program could write. One row written once can delay silent by up to the
/// limit in force of awake time; holding it longer takes writing it again before the readings,
/// as rewriting the level's own row could already.
pub(super) fn quiet_awake(
    quiet_since: i64,
    written: Option<i64>,
    before: Option<&Before>,
    clocks: Option<&Clocks>,
    now: i64,
) -> Option<i64> {
    let calendar = crate::store::age(quiet_since, now)?;
    let counted = || {
        let (b, c) = (before?, clocks?);
        if b.quiet < 0 || b.clocks.up < 0 {
            return None;
        }
        if b.clocks.boot != c.boot {
            return Some(c.up);
        }
        let d = Some(c.up - b.clocks.up).filter(|d| *d >= 0)?;
        Some(match written > b.written {
            true => d,
            false => b.quiet.saturating_add(d),
        })
    };
    Some(counted().map_or(calendar, |q| q.min(calendar)))
}

/// The collector as its own files say at `now`, the way a reading judges it (`open`, `judge`),
/// beside what the store says was read of the log. Nothing is evaluated and nothing is written.
pub enum Source {
    /// No collector is installed.
    NotInstalled,
    /// The collector keeps its log with recording stopped, as after
    /// `immunity off` or `uninstall --keep-log`. `waiting` is true when the kept log holds a whole
    /// line past where the store says its file was read.
    Paused {
        waiting: bool,
    },
    /// A property list, the log folder, or a file in it cannot be read (or `eslogger`'s or the
    /// cleanup job's property list is there and the log folder is not): why, in the program's
    /// words.
    Failed(String),
    Read(Box<Looked>),
}

impl Source {
    /// The collector's own files say that it records now.
    pub(crate) fn runs(&self) -> bool {
        matches!(self, Source::Read(s) if s.state == RUNNING)
    }
}

/// What a look at an installed collector's files found.
pub struct Looked {
    /// `running`, `silent`, `refused` or `failing`, by `judge`.
    pub state: &'static str,
    /// The limit `judge` took, in seconds of awake time (`tidy_job`).
    pub silent_after: i64,
    /// Who printed what, when the root side printed something after the log was last written.
    pub said: Option<(&'static str, crate::secrets::Text)>,
    /// When a log file was last written to.
    pub written: Option<i64>,
    pub collects: bool,
    /// Whether the collector's record as it is now establishes that each kind in `FILE_KINDS`
    /// that is eslogger's is collected, and why not when it does not.
    pub(crate) kinds: [Result<(), crate::event_log::files::NotCollected>; CONNECTION_AT],
    /// The same of forks.
    pub(crate) forks: Result<(), crate::event_log::files::NotCollected>,
    /// Whether a whole line waits past where the store says its file was read: a file the store
    /// holds no place for, or holds one for another generation of, from its start.
    pub waiting: bool,
    /// The latest file is of a run of the collector no line was read of: whether connections are
    /// collected in it is not known, and what the run before it said of them is over.
    pub new_run: bool,
    /// How many files in the log folder are not the collector's.
    pub foreign: u64,
}

/// Looks at the source at `now` for `immunity matches`, as a reading does before it reads, with
/// the active collector's silence limit.
pub fn source_now(conn: &Connection, root: &Path, now: i64) -> rusqlite::Result<Source> {
    let silent_after = if files::single_daemon(root) {
        COLLECTOR_SILENT_AFTER
    } else {
        earlier_job(root).silent_after
    };
    let opened = match open(root, None) {
        Ok(opened) => opened,
        Err(None) => return Ok(Source::NotInstalled),
        Err(Some((why, _))) => return Ok(Source::Failed(why)),
    };
    let left = left(conn)?;
    let mut waiting = false;
    for f in &opened.files {
        // The file read on, as the reader takes it (`FileAt::goes_on`); any other from its start.
        let held = left.files.get(&f.name).filter(|p| !p.gone);
        let waits = f.handle().and_then(|file| {
            let from = match held {
                Some(p) if p.goes_on(f.inode, &head_of(file, f.len)?, f.len) => p.offset,
                _ => 0,
            };
            whole_line_from(file, from)
        });
        match waits {
            Ok(true) => {
                waiting = true;
                break;
            }
            Ok(false) => {}
            Err(e) => {
                let why = format!("{} in the event level's log: {e}", f.name);
                return Ok(Source::Failed(why));
            }
        }
    }
    let Some(installed_at) = opened.installed_at else {
        return Ok(Source::Paused { waiting });
    };
    let written = last_write(opened.files.iter().map(|f| (f.len, f.mtime.0)), now);
    let awake = Awake::read(conn)?;
    let (state, said, _) = judge(
        &opened.dir,
        installed_at,
        written,
        now,
        &awake,
        silent_after,
    );
    let collects = opened.collects.create_rename().is_ok();
    let crate::event_log::files::FileCollects(kinds, forks) = opened.collects;
    Ok(Source::Read(Box::new(Looked {
        state,
        silent_after,
        said: said.map(|(by, text)| (by, crate::secrets::Text::source(&text))),
        written,
        collects,
        kinds,
        forks,
        waiting,
        new_run: (opened.files.last()).is_some_and(|f| left.last_run != Some(f.key.run)),
        foreign: opened.foreign,
    })))
}
