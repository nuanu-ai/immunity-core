//! The ancestor chain of a detached process (`processes.detached-inline-code`), read from the
//! event log when one finding is given whole (`immunity finding <id>`), with the store let go,
//! by a deadline when the caller sets one. Nothing of it is stored.
//!
//! A segment is the lines of one run of the collector's filter with no fall of their sequence
//! number, as `src/parents.rs` takes it, and no start line that cannot be decoded: a restart of
//! the collector cannot be told from a boot, after which a pid with its version names another
//! image, and an unread line may hide one, so nothing is joined across. The legacy log of run 0, which names no run, is not read.
//!
//! Images of one process are linked exactly. A start line names the image it replaced, the
//! instigator with its pid version, and the image it starts, the target with the new version:
//! the previous image of a process is the line whose target is exactly that `(pid, version)`,
//! and its first image is the one with no such line before it in the segment. Start times only
//! find the sampled process: its pid and a start equal at six fractional digits.
//!
//! The walk. A start line names its parent by the parent's audit token at that moment, a
//! `(pid, version)`, which resolves to the one line of the segment with that target and a version
//! below the line that names it: that line is the entry of the chain. It is the image the
//! earliest known image of the process below names as its parent, so the process below may be
//! shown with a later program than the one that started it. The walk then goes back through the
//! ancestor's earlier images to its first, whose parent is next. macOS draws the pid version of
//! a fork and of an `exec` from one counter (`src/parents.rs`), so every chain ends.

use crate::event_log::decode::{self, Line};
use crate::event_log::files::{self, At, Joined, LogFile, Next, Presence};
use crate::event_log::types::{Identity, ProcessStart};
use std::collections::HashMap;
use std::io::BufReader;
use std::path::Path;
use std::time::Instant;

/// The most the chain takes of an answer, counted on each start's program, folder and arguments
/// as the log gives them. The entries and their arguments are written by whoever started the
/// processes, so a chain made deep on purpose could swell the answer about one finding without
/// end; the bound is the one the text of one program start already has (`secrets::LINE_CAP`),
/// over which the cutter withholds a command line whole.
const ANSWER_MOST: usize = crate::secrets::LINE_CAP;

/// Why the ancestor chain ends where it ends, or why no chain is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// The parent token names pid 1. Never called whole: a process whose parent has exited is
    /// given to launchd, so its line names pid 1 like a job launchd started.
    ReachedLaunchd,
    /// No start line that can be taken as the parent's: none in this segment of the log, more
    /// than one, or one that does not come before the child.
    ParentNotFound,
    /// The process itself has no start line in the log.
    ProcessNotInLog,
    /// More than one start in the log could be this process.
    ProcessAmbiguous,
    /// There is no event log: the event level is not installed, or its log folder is not there.
    NoEventLog,
    /// The event log could not be read.
    EventLogUnreadable,
    /// The next ancestor would take the chain past `ANSWER_MOST`.
    ChainTooLong,
    /// The event log was not read by the deadline the reading was given. The chain is not known,
    /// and the rest of the answer is whole.
    EventLogNotReadInTime,
}

impl Cause {
    /// The contract's snake_case word for this cause.
    pub fn word(self) -> &'static str {
        match self {
            Cause::ReachedLaunchd => "reached_launchd",
            Cause::ParentNotFound => "parent_not_found",
            Cause::ProcessNotInLog => "process_not_in_log",
            Cause::ProcessAmbiguous => "process_ambiguous",
            Cause::NoEventLog => "no_event_log",
            Cause::EventLogUnreadable => "event_log_unreadable",
            Cause::ChainTooLong => "chain_too_long",
            Cause::EventLogNotReadInTime => "event_log_not_read_in_time",
        }
    }
}

/// The ancestor chain of a detached process, nearest first, each entry its program start as the
/// log gives it, and why it ends where it ends.
#[derive(Clone, Debug, PartialEq)]
pub struct Ancestry {
    pub chain: Vec<ProcessStart>,
    pub cause: Cause,
}

impl Ancestry {
    pub fn ended(cause: Cause) -> Self {
        Self {
            chain: Vec::new(),
            cause,
        }
    }
}

/// Whether `deadline` has passed. A look at the clock costs far less than reading one line of
/// the log, so the reading looks at every line.
fn late(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|d| Instant::now() >= d)
}

/// Reads the ancestor chains of `targets`, each `(pid, start_micros)`, in one reading of the
/// event log under `system_root`. Never fails: a log that is not there or cannot be read is the
/// cause of every chain, and so is a `deadline` passed before the reading ended
/// (`EventLogNotReadInTime`), with no chain.
pub fn read(
    system_root: &Path,
    targets: &[(i32, i64)],
    deadline: Option<Instant>,
) -> HashMap<(i32, i64), Ancestry> {
    if targets.is_empty() {
        return HashMap::new();
    }
    let log = match files::presence(system_root) {
        Ok(Presence::Removed) => Err(Cause::NoEventLog),
        Err(_) => Err(Cause::EventLogUnreadable),
        // A paused collector's log is kept, and is read like any other.
        Ok(Presence::Installed(_) | Presence::Paused) => {
            match files::list(&system_root.join(files::LOG)) {
                Ok((log, _)) => Ok(log),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(Cause::NoEventLog),
                Err(_) => Err(Cause::EventLogUnreadable),
            }
        }
    };
    let found = log.and_then(|log| find(&log, targets, deadline).map(|found| (log, found)));
    let (log, found) = match found {
        Ok(found) => found,
        Err(cause) => {
            return (targets.iter())
                .map(|&t| (t, Ancestry::ended(cause)))
                .collect();
        }
    };
    (targets.iter().zip(found))
        .map(|(&t, f)| {
            let ancestry = match f {
                Found::Process(first, mut records) => {
                    records.sort_unstable_by_key(|r| r.version);
                    walk(system_root, &log, &records, first, deadline)
                }
                Found::Not(cause) => Ancestry::ended(cause),
            };
            (t, ancestry)
        })
        .collect()
}

/// The place of a start line of a segment and the image it starts, `(pid, version)`: what the
/// walk searches by.
#[derive(Clone, Copy)]
struct Record {
    pid: i64,
    version: i64,
    file: u32,
    offset: u64,
}

/// The first image of a process: its pid version and its parent token.
struct Image {
    version: Option<i64>,
    parent: Identity,
}

/// What the pass found of one target.
enum Found {
    /// Its first image, and the records of its segment before its first line.
    Process(Image, Vec<Record>),
    Not(Cause),
}

/// A line that fits a target by pid and start: the image it starts and the one it replaced.
struct Fit {
    segment: usize,
    version: Option<i64>,
    instigator: Identity,
    parent: Identity,
}

/// What a target has gathered in the pass.
#[derive(Default)]
struct Gathered {
    fits: Vec<Fit>,
    /// The records of the segment before its first fitting line.
    records: Vec<Record>,
    doubt: Option<Cause>,
}

/// One pass over the start lines of the log, run 0 left out: for each target the lines that fit
/// it by pid and start, and the records of its segment before the first of them. A line of its
/// pid whose start cannot be read at six fractional digits, or that cannot be decoded at all,
/// leaves the target in doubt. A line that cannot be decoded ends the segment, as a fall of the
/// sequence number does: what came before it is not joined with what comes after.
fn find(
    log: &[LogFile],
    targets: &[(i32, i64)],
    deadline: Option<Instant>,
) -> Result<Vec<Found>, Cause> {
    let needles: Vec<Vec<u8>> = (targets.iter())
        .map(|(pid, _)| pid.to_string().into_bytes())
        .collect();
    let mut gathered: Vec<Gathered> = targets.iter().map(|_| Gathered::default()).collect();
    let mut segment = 0usize;
    let mut last: Option<(u64, u64)> = None;
    let mut records: Vec<Record> = Vec::new();
    let mut from = 0;
    for k in 0..log.len() {
        let run = log[k].key.run;
        if run == 0 {
            from = 0;
            continue;
        }
        from = starts(log, k, from, deadline, |offset, bytes| {
            let Ok(Line::Exec { seq, start, .. }) = decode::line(bytes) else {
                for (i, n) in needles.iter().enumerate() {
                    if holds_number(bytes, n) {
                        gathered[i].doubt = Some(Cause::EventLogUnreadable);
                    }
                }
                (segment, last) = (segment + 1, None);
                records.clear();
                return;
            };
            if last.is_none_or(|(r, s)| r != run || seq <= s) {
                segment += 1;
                records.clear();
            }
            last = Some((run, seq));
            for (i, &(pid, micros)) in targets.iter().enumerate() {
                if start.pid != i64::from(pid) {
                    continue;
                }
                let g = &mut gathered[i];
                match start.who.started.as_deref().map(micros_of) {
                    Some(Some(at)) if at != micros => continue,
                    Some(Some(_)) => {}
                    // A start this reader cannot read at six digits could be the process.
                    _ => {
                        g.doubt.get_or_insert(Cause::ProcessAmbiguous);
                        continue;
                    }
                }
                if g.fits.is_empty() {
                    g.records = records.clone();
                }
                g.fits.push(Fit {
                    segment,
                    version: start.who.pid_version,
                    instigator: start.who.instigator.clone(),
                    parent: start.who.parent.clone(),
                });
            }
            // Once every target has a line, the records of a later segment are of no use.
            let wanted = gathered.iter().any(|g| g.fits.is_empty());
            if let (true, Some(version)) = (wanted, start.who.pid_version) {
                records.push(Record {
                    pid: start.pid,
                    version,
                    file: k as u32,
                    offset,
                });
            }
        })?;
    }
    Ok((targets.iter().zip(gathered))
        .map(|(&(pid, _), g)| match g.doubt {
            Some(cause) => Found::Not(cause),
            None => first_image(i64::from(pid), g),
        })
        .collect())
}

/// The first image of a target from the lines that fit it: they must be one process, each image
/// the one its successor replaced, in one segment, and no earlier image of it may be in the
/// records before them, as that one did not fit.
fn first_image(pid: i64, mut g: Gathered) -> Found {
    if g.fits.is_empty() {
        return Found::Not(Cause::ProcessNotInLog);
    }
    g.fits.sort_by_key(|f| f.version);
    let one_process = (g.fits.windows(2)).all(|w| {
        w[0].segment == w[1].segment
            && w[0].version.is_some()
            && w[1].instigator.pid == Some(pid)
            && w[1].instigator.pid_version == w[0].version
    });
    let first = &g.fits[0];
    let earlier = match (first.instigator.pid, first.instigator.pid_version) {
        (Some(p), Some(v)) if p == pid => {
            (g.records.iter()).any(|r| r.pid == pid && r.version == v)
        }
        _ => false,
    };
    if !one_process || earlier {
        return Found::Not(Cause::ProcessAmbiguous);
    }
    let first = g.fits.swap_remove(0);
    Found::Process(
        Image {
            version: first.version,
            parent: first.parent,
        },
        g.records,
    )
}

/// A start time the log gives, `text`, in microseconds, libproc's precision and the precision
/// of `es_process_t::start_time`, a `struct timeval`; `None` when it does not hold six
/// fractional digits or cannot be read, so it names no process for certain.
fn micros_of(text: &str) -> Option<i64> {
    let digits = text.split_once('.')?.1.trim_end_matches('Z').len();
    if digits < 6 {
        return None;
    }
    Some(decode::nanos(text)?.div_euclid(1_000))
}

/// The walk from the first image of the process up its parents, nearest first, within the
/// records of its segment sorted by version.
fn walk(
    root: &Path,
    log: &[LogFile],
    records: &[Record],
    first: Image,
    deadline: Option<Instant>,
) -> Ancestry {
    let mut used = 0;
    let mut chain = Vec::new();
    let (mut below, mut parent) = (first.version, first.parent);
    let cause = loop {
        if late(deadline) {
            return Ancestry::ended(Cause::EventLogNotReadInTime);
        }
        // macOS gives a process whose parent has exited to launchd, so a line naming pid 1 does
        // not say the chain is whole.
        if parent.pid == Some(1) {
            break Cause::ReachedLaunchd;
        }
        let (Some(pid), Some(version), Some(child)) = (parent.pid, parent.pid_version, below)
        else {
            break Cause::ParentNotFound;
        };
        // One counter: the parent's image named by the child's line came before it.
        let found = if version < child {
            named(records, pid, version)
        } else {
            Named::None
        };
        let Named::One(entry) = found else {
            break Cause::ParentNotFound;
        };
        let Some(start) = start_at(root, log, entry) else {
            break Cause::EventLogUnreadable;
        };
        let mut image = (version, (*start.who).clone());
        let size = start.executable.len()
            + start.working_directory.as_ref().map_or(0, String::len)
            + start.args.iter().map(String::len).sum::<usize>();
        if used + size > ANSWER_MOST {
            break Cause::ChainTooLong;
        }
        used += size;
        chain.push(start);
        // The earlier images of the ancestor's process, each the one its successor replaced.
        let earliest = loop {
            if late(deadline) {
                return Ancestry::ended(Cause::EventLogNotReadInTime);
            }
            let (at, who) = &image;
            let earlier = match (who.instigator.pid, who.instigator.pid_version) {
                (Some(p), Some(v)) if p == pid && v < *at => v,
                _ => break Ok(()),
            };
            let r = match named(records, pid, earlier) {
                Named::None => break Ok(()),
                Named::One(r) => r,
                Named::Several => break Err(Cause::ParentNotFound),
            };
            match start_at(root, log, r) {
                Some(s) => image = (earlier, *s.who),
                None => break Err(Cause::EventLogUnreadable),
            }
        };
        if let Err(cause) = earliest {
            break cause;
        }
        (below, parent) = (Some(image.0), image.1.parent);
    };
    Ancestry { chain, cause }
}

/// The records of one `(pid, version)`: none, one, or more than one.
enum Named<'a> {
    None,
    One(&'a Record),
    Several,
}

/// The records of `(pid, version)`, in records sorted by version.
fn named(records: &[Record], pid: i64, version: i64) -> Named<'_> {
    let at = records.partition_point(|r| r.version < version);
    let mut named = (records[at..].iter())
        .take_while(|r| r.version == version)
        .filter(|r| r.pid == pid);
    match (named.next(), named.next()) {
        (None, _) => Named::None,
        (Some(r), None) => Named::One(r),
        (Some(_), Some(_)) => Named::Several,
    }
}

/// The program start at the place of `r`, read again there, when it is still the one of `r`.
fn start_at(root: &Path, log: &[LogFile], r: &Record) -> Option<ProcessStart> {
    let f = &log[r.file as usize];
    let Ok(files::Held::Line(bytes)) = files::line_at(root, &f.name, f.inode, r.offset) else {
        return None;
    };
    match decode::line(&bytes) {
        Ok(Line::Exec { start, .. })
            if start.pid == r.pid && start.who.pid_version == Some(r.version) =>
        {
            Some(*start)
        }
        _ => None,
    }
}

/// Every whole start line of `log[k]` from `from` (`decode::keyed`), with its offset, read as a
/// reading takes them (`files::next_line`). A line cut at the end of a file that is over is
/// joined with the start of the next file of its run, as `events::scan` does. Returns where the
/// first whole line of `log[k + 1]` begins. Stops with `EventLogNotReadInTime` at the first
/// line read past `deadline`, and with `EventLogUnreadable` when the file cannot be read.
fn starts(
    log: &[LogFile],
    k: usize,
    from: u64,
    deadline: Option<Instant>,
    mut each: impl FnMut(u64, &[u8]),
) -> Result<u64, Cause> {
    let unreadable = |_: std::io::Error| Cause::EventLogUnreadable;
    if late(deadline) {
        return Err(Cause::EventLogNotReadInTime);
    }
    let f = &log[k];
    let file = f.handle().map_err(unreadable)?;
    let mut lines = BufReader::new(At { file, pos: from });
    let (mut at, mut buf) = (from, Vec::new());
    let mut take = |at: u64, bytes: &[u8]| {
        if decode::keyed(bytes) {
            each(at, bytes);
        }
    };
    loop {
        if late(deadline) {
            return Err(Cause::EventLogNotReadInTime);
        }
        match files::next_line(&mut lines, &mut buf).map_err(unreadable)? {
            Next::End => break,
            Next::Long(n) => at += n as u64,
            Next::Line(n) => {
                take(at, &buf[..n - 1]);
                at += n as u64;
            }
        }
    }
    if f.over
        && at < file.metadata().map_err(unreadable)?.len()
        && let Some(next) = files::next_of(log, k)
    {
        let next = next.handle().map_err(unreadable)?;
        match files::join_line(file, at, next, &mut buf).map_err(unreadable)? {
            Joined::Line { tail, .. } => {
                take(at, &buf[..buf.len() - 1]);
                return Ok(tail);
            }
            Joined::Long { tail, .. } => return Ok(tail),
            Joined::Waiting { .. } => {}
        }
    }
    Ok(0)
}

/// Whether `bytes` hold the digits `number` as a whole number: not within a longer one.
fn holds_number(bytes: &[u8], number: &[u8]) -> bool {
    let digit = |i: Option<usize>| i.and_then(|i| bytes.get(i)).is_some_and(u8::is_ascii_digit);
    (bytes.windows(number.len()).enumerate())
        .any(|(i, w)| w == number && !digit(i.checked_sub(1)) && !digit(Some(i + number.len())))
}

#[cfg(test)]
mod tests;
