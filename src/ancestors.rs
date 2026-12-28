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
use crate::event_log::files::{self, Ended, Joined, LogFile, Presence};
use crate::event_log::parent::{Cause as Why, Order};
use crate::event_log::types::{Identity, ProcessStart, instance};
use std::collections::HashMap;
use std::ops::ControlFlow;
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
pub(crate) fn late(deadline: Option<Instant>) -> bool {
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
/// walk searches by, with the mark of possible loss at that line (`Order`).
#[derive(Clone, Copy)]
struct Record {
    pid: i64,
    version: i64,
    file: u32,
    offset: u64,
    mark_at: i64,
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

/// A line that fits a target: the image it starts, the one it replaced, and its place for
/// `locate`.
struct Fit {
    segment: usize,
    run: u64,
    file: usize,
    offset: u64,
    seq: u64,
    version: Option<i64>,
    instigator: Identity,
    parent: Identity,
    mark_at: i64,
    start: Option<Box<ProcessStart>>,
}

/// What a target has gathered in the pass.
#[derive(Default)]
struct Gathered {
    fits: Vec<Fit>,
    /// The records of the segment before its first fitting line.
    records: Vec<Record>,
    seg_first_micros: Option<i64>,
    doubt: Option<Cause>,
}

enum GatherErr {
    Time(Option<i64>),
    Failed(String),
}

/// Segment state during one forward pass over the event log.
#[derive(Default)]
struct Seg {
    id: usize,
    records: Vec<Record>,
    first_micros: Option<i64>,
    order: Order,
}

impl Seg {
    /// A new segment begins: nothing read before is joined with what follows.
    fn begin(&mut self) {
        self.id += 1;
        self.records.clear();
        self.first_micros = None;
    }

    /// Ends the segment at a line that cannot be read: the next start begins one.
    fn reset(&mut self) {
        self.begin();
        self.order = Order::default();
    }

    fn note_exec(&mut self, run: u64, seq: u64, start: &ProcessStart) {
        let (version, before) = (start.who.pid_version, start.who.instigator.pid_version);
        if self.order.start(Some(run), seq, start.pid, version, before) == Some(Why::Restart) {
            self.begin();
        }
    }
}

/// A line by which a writer of connections is there from here on, or is not
/// (`decode::writer_there`).
struct Writer {
    run: u64,
    place: (usize, u64),
    there: bool,
}

struct Pass<'a> {
    queries: &'a [Query<'a>],
    needles: Vec<Option<Vec<u8>>>,
    gathered: Vec<Gathered>,
    seg: Seg,
    log_first_micros: Option<i64>,
    history: bool,
    /// With `history`, each line of a run that changes whether a writer of connections is there.
    writers: Vec<Writer>,
}

impl<'a> Pass<'a> {
    fn new(queries: &'a [Query<'a>], history: bool) -> Self {
        let needles = queries
            .iter()
            .map(|q| match q {
                Query::PidStarted { pid, .. } => Some(pid.to_string().into_bytes()),
                Query::Instance(_) => None,
            })
            .collect();
        Self {
            queries,
            needles,
            gathered: queries.iter().map(|_| Gathered::default()).collect(),
            seg: Seg::default(),
            log_first_micros: None,
            history,
            writers: Vec::new(),
        }
    }

    fn note_time(&mut self, ts: &str) {
        if let Some(us) = decode::nanos(ts).map(|n| n.div_euclid(1_000)) {
            self.log_first_micros.get_or_insert(us);
            self.seg.first_micros.get_or_insert(us);
        }
    }

    fn record_exec(&mut self, run: u64, k: usize, offset: u64, seq: u64, start: &ProcessStart) {
        for (i, q) in self.queries.iter().enumerate() {
            let g = &mut self.gathered[i];
            let matched = match q {
                Query::PidStarted { pid, started } if start.pid == i64::from(*pid) => {
                    match start.who.started.as_deref().map(micros_of) {
                        Some(Some(at)) => at == *started,
                        _ => {
                            g.doubt.get_or_insert(Cause::ProcessAmbiguous);
                            false
                        }
                    }
                }
                Query::PidStarted { .. } => false,
                Query::Instance(word) => start.who.pid_version.is_some_and(|v| {
                    instance(Some(run), Some(start.pid), Some(v)).as_deref() == Some(*word)
                }),
            };
            if matched {
                if g.fits.is_empty() {
                    g.records = self.seg.records.clone();
                    if self.history {
                        g.seg_first_micros = self.seg.first_micros;
                    }
                }
                g.fits.push(Fit {
                    segment: self.seg.id,
                    run,
                    file: k,
                    offset,
                    seq,
                    version: start.who.pid_version,
                    instigator: start.who.instigator.clone(),
                    parent: start.who.parent.clone(),
                    mark_at: self.seg.order.mark.at,
                    start: self.history.then(|| Box::new(start.clone())),
                });
            }
        }
        // Once every target has a line, the records of a later segment are of no use.
        if self.gathered.iter().any(|g| g.fits.is_empty())
            && let Some(version) = start.who.pid_version
        {
            self.seg.records.push(Record {
                pid: start.pid,
                version,
                file: k as u32,
                offset,
                mark_at: self.seg.order.mark.at,
            });
        }
    }

    /// A line of the log: a program start is read; any other line holding the key of one cannot
    /// be read as one, so it ends the segment and leaves a target whose pid it names in doubt.
    fn line(&mut self, run: u64, k: usize, offset: u64, bytes: &[u8]) {
        if !decode::keyed(bytes) {
            if self.history
                && let Some(there) = decode::writer_there(bytes)
                && (self.writers.last()).is_none_or(|w| (w.run, w.there) != (run, there))
            {
                let place = (k, offset);
                self.writers.push(Writer { run, place, there });
            }
            return;
        }
        match decode::line(bytes) {
            Ok(Line::Exec { seq, start, .. }) => {
                self.seg.note_exec(run, seq, &start);
                if self.history {
                    self.note_time(&start.timestamp);
                }
                self.record_exec(run, k, offset, seq, &start);
            }
            _ => {
                for (i, n) in self.needles.iter().enumerate() {
                    if n.as_deref().is_some_and(|n| holds_number(bytes, n)) {
                        self.gathered[i].doubt = Some(Cause::EventLogUnreadable);
                    }
                }
                self.seg.reset();
            }
        }
    }

    /// Reads `log[k]` from `from`, and returns where the next file of its run begins.
    fn file(
        &mut self,
        log: &[LogFile],
        k: usize,
        from: u64,
        deadline: Option<Instant>,
    ) -> Result<u64, GatherErr> {
        let run = log[k].key.run;
        let len = || Ok(log[k].handle()?.metadata()?.len());
        let ended = files::walk_file(log, k, from, None, len, |offset, line| {
            if let Some(bytes) = line {
                self.line(run, k, offset, bytes);
            }
            match late(deadline) {
                true => ControlFlow::Break(()),
                false => ControlFlow::Continue(()),
            }
        })
        .map_err(|e| GatherErr::Failed(format!("{} in the event level's log: {e}", log[k].name)))?;
        match ended {
            Ended::Stopped(()) => Err(GatherErr::Time(self.log_first_micros)),
            Ended::Joined {
                joined: Joined::Line { tail, .. } | Joined::Long { tail, .. },
                ..
            } => Ok(tail),
            _ => Ok(0),
        }
    }
}

/// One pass over the start lines of the log, run 0 left out: gathers matching start lines for
/// `queries` and the records of each target's segment before its first fit. With `history`, also
/// keeps each fit's start, the earliest times of the log and of the segment, and the writers of
/// connections for `locate`.
fn gather<'a>(
    log: &[LogFile],
    queries: &'a [Query<'a>],
    deadline: Option<Instant>,
    history: bool,
) -> Result<Pass<'a>, GatherErr> {
    let mut pass = Pass::new(queries, history);
    let mut from = 0u64;
    for k in 0..log.len() {
        if log[k].key.run == 0 {
            from = 0;
            continue;
        }
        from = pass.file(log, k, from, deadline)?;
    }
    Ok(pass)
}

/// One pass over the start lines of the log, run 0 left out: for each target the lines that fit
/// it by pid and start, and the records of its segment before the first of them.
fn find(
    log: &[LogFile],
    targets: &[(i32, i64)],
    deadline: Option<Instant>,
) -> Result<Vec<Found>, Cause> {
    let queries: Vec<Query<'_>> = targets
        .iter()
        .map(|&(pid, started)| Query::PidStarted { pid, started })
        .collect();
    let pass = gather(log, &queries, deadline, false).map_err(|e| match e {
        GatherErr::Time(_) => Cause::EventLogNotReadInTime,
        GatherErr::Failed(_) => Cause::EventLogUnreadable,
    })?;
    Ok((targets.iter().zip(pass.gathered))
        .map(|(&(pid, _), g)| match g.doubt {
            Some(cause) => Found::Not(cause),
            None => match first_image(i64::from(pid), g) {
                Ok((first, records, _)) => Found::Process(
                    Image {
                        version: first.version,
                        parent: first.parent,
                    },
                    records,
                ),
                Err(cause) => Found::Not(cause),
            },
        })
        .collect())
}

/// The first image of a target from the lines that fit it: they must be one process, each image
/// the one its successor replaced, in one segment, and no earlier image of it may be in the
/// records before them, as that one did not fit.
fn first_image(pid: i64, mut g: Gathered) -> Result<(Fit, Vec<Record>, Option<i64>), Cause> {
    if g.fits.is_empty() {
        return Err(Cause::ProcessNotInLog);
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
        return Err(Cause::ProcessAmbiguous);
    }
    Ok((g.fits.swap_remove(0), g.records, g.seg_first_micros))
}

/// Whether earlier images of an image at `version` cannot be ruled out when the image it replaced
/// is not in the segment. By macOS's single counter for forks and `exec`s (`Order`), a version
/// of the replaced image above `mark_at` was drawn by a fork, never by a missed `exec`; one at
/// or below `mark_at`, one not below `version`, or none, leaves earlier images not known.
fn earlier_images_not_known(version: Option<i64>, instigator: &Identity, mark_at: i64) -> bool {
    match (version, instigator.pid_version) {
        (Some(ver), Some(before)) if before < ver => before <= mark_at,
        _ => true,
    }
}

/// A start time the log gives, `text`, in microseconds, libproc's precision and the precision
/// of `es_process_t::start_time`, a `struct timeval`; `None` when it does not hold six
/// fractional digits or cannot be read, so it names no process for certain.
pub(crate) fn micros_of(text: &str) -> Option<i64> {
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

/// The program start at the place of `r`, read again there with its `seq_num`, when it is still
/// the one of `r`.
fn start_at_with_seq(root: &Path, log: &[LogFile], r: &Record) -> Option<(u64, ProcessStart)> {
    let f = &log[r.file as usize];
    let Ok(files::Held::Line(bytes)) = files::line_at(root, &f.name, f.inode, r.offset) else {
        return None;
    };
    match decode::line(&bytes) {
        Ok(Line::Exec { seq, start, .. })
            if start.pid == r.pid && start.who.pid_version == Some(r.version) =>
        {
            Some((seq, *start))
        }
        _ => None,
    }
}

/// The program start at the place of `r`, read again there, when it is still the one of `r`.
fn start_at(root: &Path, log: &[LogFile], r: &Record) -> Option<ProcessStart> {
    start_at_with_seq(root, log, r).map(|(_, s)| s)
}

/// How `immunity history` names the process to locate in the event log.
#[derive(Clone, Copy)]
pub(crate) enum Query<'a> {
    PidStarted { pid: i32, started: i64 },
    Instance(&'a str),
}

/// A process located in one unbroken segment of the event log, at its earliest recorded image,
/// with its ancestor chain walked from there.
pub(crate) struct Located {
    pub run: u64,
    pub file: usize,
    pub offset: u64,
    pub seq: u64,
    pub first_start: ProcessStart,
    pub ancestry: Ancestry,
    pub segment_first_micros: Option<i64>,
    pub earlier_images_not_known: bool,
    /// Whether a writer of connections was there at this image, by the last line of its run before
    /// it that tells; `None` when the log holds no such line.
    pub writer_there: Option<bool>,
}

/// Result of locating one process for `immunity history`.
pub(crate) enum Locate {
    Found(Box<Located>),
    NotFound {
        cause: Cause,
        log_first_micros: Option<i64>,
    },
    Failed(String),
}

/// Locates the earliest recorded image of the process named by `query` in `log` and walks its
/// ancestors through the same locator as `read`. Returns `Locate::Failed` on I/O error or schema
/// mismatch.
pub(crate) fn locate(
    system_root: &Path,
    log: &[LogFile],
    query: Query<'_>,
    deadline: Option<Instant>,
) -> Locate {
    let queries = [query];
    let Pass {
        mut gathered,
        log_first_micros,
        writers,
        ..
    } = match gather(log, &queries, deadline, true) {
        Ok(pass) => pass,
        Err(GatherErr::Time(log_first_micros)) => {
            return Locate::NotFound {
                cause: Cause::EventLogNotReadInTime,
                log_first_micros,
            };
        }
        Err(GatherErr::Failed(why)) => return Locate::Failed(why),
    };
    match resolve_located(system_root, log, query, gathered.swap_remove(0), deadline) {
        Ok(mut located) => {
            let first = (located.file, located.offset);
            let before = |w: &&Writer| w.run == located.run && w.place < first;
            located.writer_there = writers.iter().rev().find(before).map(|w| w.there);
            Locate::Found(Box::new(located))
        }
        Err(LocateErr::NotFound(cause)) => Locate::NotFound {
            cause,
            log_first_micros,
        },
        Err(LocateErr::Failed(why)) => Locate::Failed(why),
    }
}

enum LocateErr {
    NotFound(Cause),
    Failed(String),
}

fn resolve_located(
    system_root: &Path,
    log: &[LogFile],
    query: Query<'_>,
    mut g: Gathered,
    deadline: Option<Instant>,
) -> Result<Located, LocateErr> {
    match g.doubt {
        Some(Cause::EventLogUnreadable) => {
            return Err(LocateErr::Failed(
                "an unreadable start line in the event log names this pid".into(),
            ));
        }
        Some(cause) => return Err(LocateErr::NotFound(cause)),
        None => {}
    }
    let (run, file, offset, seq, start, mark_at, records, seg_first) = match query {
        Query::PidStarted { pid, .. } => {
            let (first, mut records, seg_first) =
                first_image(i64::from(pid), g).map_err(LocateErr::NotFound)?;
            records.sort_unstable_by_key(|r| r.version);
            (
                first.run,
                first.file,
                first.offset,
                first.seq,
                *first.start.expect("history mode keeps ProcessStart"),
                first.mark_at,
                records,
                seg_first,
            )
        }
        Query::Instance(_) => {
            if g.fits.is_empty() {
                return Err(LocateErr::NotFound(Cause::ProcessNotInLog));
            }
            if g.fits.len() > 1 {
                return Err(LocateErr::NotFound(Cause::ProcessAmbiguous));
            }
            let hit = g.fits.swap_remove(0);
            let run = hit.run;
            g.records.sort_unstable_by_key(|r| r.version);
            let seg_first = g.seg_first_micros;
            let (file, offset, seq, start, mark_at) =
                walk_back_instance(system_root, log, &g.records, hit, deadline)?;
            g.records
                .retain(|r| (r.file, r.offset) < (file as u32, offset));
            (run, file, offset, seq, start, mark_at, g.records, seg_first)
        }
    };
    let earlier_unknown =
        earlier_images_not_known(start.who.pid_version, &start.who.instigator, mark_at);
    let ancestry = walk(
        system_root,
        log,
        &records,
        Image {
            version: start.who.pid_version,
            parent: start.who.parent.clone(),
        },
        deadline,
    );
    Ok(Located {
        run,
        file,
        offset,
        seq,
        first_start: start,
        ancestry,
        segment_first_micros: seg_first,
        earlier_images_not_known: earlier_unknown,
        writer_there: None,
    })
}

/// Walks backward from an `--instance` match through earlier `exec` images of the same process in
/// `records`, and refuses when an unlinked earlier start of the same pid could be the same
/// process.
fn walk_back_instance(
    system_root: &Path,
    log: &[LogFile],
    records: &[Record],
    hit: Fit,
    deadline: Option<Instant>,
) -> Result<(usize, u64, u64, ProcessStart, i64), LocateErr> {
    let (mut file, mut offset, mut seq, mut mark_at) = (hit.file, hit.offset, hit.seq, hit.mark_at);
    let mut start = *hit.start.expect("history mode keeps ProcessStart");
    loop {
        if late(deadline) {
            return Err(LocateErr::NotFound(Cause::EventLogNotReadInTime));
        }
        // An image replaced by an `exec` drew a lower version (`Order`), so the walk ends.
        let earlier = match (start.who.instigator.pid_version, start.who.pid_version) {
            (Some(v), Some(at)) if v < at => v,
            _ => break,
        };
        let r = match named(records, start.pid, earlier) {
            Named::None => break,
            Named::One(r) => *r,
            Named::Several => return Err(LocateErr::NotFound(Cause::ProcessAmbiguous)),
        };
        let Some((s_seq, s)) = start_at_with_seq(system_root, log, &r) else {
            return Err(LocateErr::Failed(
                "an earlier image of this process in the event log could not be read".into(),
            ));
        };
        (file, offset, seq, start, mark_at) = (r.file as usize, r.offset, s_seq, s, r.mark_at);
    }
    // Start times that disagree between linked images are refused by `immunity history`'s
    // reading of the tree, which meets every image after the first.
    let known_started = start.who.started.as_deref().and_then(micros_of);
    let earlier_unknown =
        earlier_images_not_known(start.who.pid_version, &start.who.instigator, mark_at);
    for r in records
        .iter()
        .filter(|r| r.pid == start.pid && (r.file, r.offset) < (file as u32, offset))
    {
        if late(deadline) {
            return Err(LocateErr::NotFound(Cause::EventLogNotReadInTime));
        }
        let Some(s) = start_at(system_root, log, r) else {
            return Err(LocateErr::Failed(
                "an earlier start of this pid in the event log could not be read".into(),
            ));
        };
        let unlinked_same = match (known_started, s.who.started.as_deref().and_then(micros_of)) {
            (Some(a), Some(b)) => a == b,
            _ => earlier_unknown,
        };
        if unlinked_same {
            return Err(LocateErr::NotFound(Cause::ProcessAmbiguous));
        }
    }
    Ok((file, offset, seq, start, mark_at))
}

/// Whether `bytes` hold the digits `number` as a whole number: not within a longer one.
fn holds_number(bytes: &[u8], number: &[u8]) -> bool {
    let digit = |i: Option<usize>| i.and_then(|i| bytes.get(i)).is_some_and(u8::is_ascii_digit);
    (bytes.windows(number.len()).enumerate())
        .any(|(i, w)| w == number && !digit(i.checked_sub(1)) && !digit(Some(i + number.len())))
}

#[cfg(test)]
mod tests;
