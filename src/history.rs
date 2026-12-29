//! `immunity history`: what the tree of one process did, or who created or renamed a path (`by_path`),
//! read from the event log on disk without opening the store, printed as the
//! contract's `History` message (`contract/immunity/v1/history.proto`).
//!
//! For a process, over one opened snapshot of the log folder, all on `files::walk_file`:
//! 1. `ancestors::locate` finds the process's earliest recorded image in one unbroken segment and
//!    walks its ancestors up from there.
//! 2. Pass 1 reads program starts only to the end of the segment and settles tree membership:
//!    every image of the process, every start whose parent by exact `(pid, pid_version)` is in the
//!    tree, every `exec` in place of a member, and for each member joined by its parent the image
//!    its start names as instigator. The starts are kept and joined once all are read, so the
//!    tree is the same whatever the order of the lines.
//! 3. Pass 2 reads every line from that image to where Pass 1 ended and lists descendant starts
//!    and in-tree file events and connections in log order, recording `gaps` over what Pass 2 read,
//!    and whether a writer of connections was there. It also says whether one process is
//!    established, in the order of the log.

use crate::ancestors::{self, Cause, Locate, Located, Query};
use crate::contract::{unescape, v1, value_of};
use crate::event_log::decode::{self, Line};
use crate::event_log::files::{self, Ended, Joined, LogFile, Presence};
use crate::event_log::types::{FileEvent, Identity, ProcessStart};
use crate::event_log::{CONNECTION_AT, FILE_KINDS};
use crate::events::Evidence;
use crate::{answer, finding_answer, matches};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::ControlFlow::{self, Break, Continue};
use std::path::{Path, PathBuf};
use std::time::Instant;
use v1::{
    HistoryCut as Cut, HistoryEmpty as Empty, HistoryGap as Gap, HistoryNotRecorded as NotRecorded,
};

mod by_path;

const FORMAT: u32 = 1;

/// How the caller names what is asked: a process, or a path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Instance(String),
    PidStarted {
        pid: i32,
        started: i64,
    },
    /// An absolute path, compared as text with what the log holds (`by_path`).
    Path(String),
}

/// `immunity history`.
pub struct HistoryArgs {
    pub target: Target,
    pub system_root: PathBuf,
    pub form: answer::Form,
}

fn once<T>(slot: &mut Option<T>, value: T, flag: &str) -> Result<(), String> {
    slot.replace(value)
        .map_or(Ok(()), |_| Err(format!("{flag} is given once")))
}

fn key(id: &Identity) -> Option<(i64, i64)> {
    id.pid.zip(id.pid_version)
}

fn started_of(s: &ProcessStart) -> Option<i64> {
    s.who.started.as_deref().and_then(ancestors::micros_of)
}

/// Reads the arguments after `history`.
pub fn parse(
    it: impl Iterator<Item = String>,
    options: &mut answer::Options,
) -> Result<HistoryArgs, String> {
    let (mut instance, mut pid, mut started) = (None, None, None);
    let (mut path, mut root) = (None::<String>, None);
    options.read(it, |arg, it| {
        match arg.as_str() {
            // A word that is no instance, or a pid no start has, is not in the log.
            "--instance" => once(&mut instance, answer::value(it, &arg)?, "--instance")?,
            "--pid" => {
                let n = answer::value(it, &arg)?.parse::<i32>();
                once(
                    &mut pid,
                    n.map_err(|_| "--pid takes a whole number")?,
                    "--pid",
                )?;
            }
            "--started" => {
                let us = answer::value(it, &arg)?.parse::<i64>().map_err(
                    |_| "--started takes a whole number of microseconds since the epoch",
                )?;
                once(&mut started, us, "--started")?;
            }
            "--path" => once(&mut path, answer::value(it, &arg)?, "--path")?,
            "--system-root" => root = Some(answer::value(it, &arg)?.into()),
            _ => return Err(format!("unexpected argument: {arg}")),
        }
        Ok(())
    })?;
    if options.store_named() {
        Err("immunity history takes no --store: it reads the event log and never opens the store")?;
    }
    let target = match (instance, pid, started) {
        (None, None, None) if path.is_some() => {
            // As the core prints it, a hidden character and a backslash are written `\u{…}`.
            let absolute = path.map(|p| unescape(&p)).filter(|p| p.starts_with('/'));
            Target::Path(absolute.ok_or("--path takes an absolute path")?)
        }
        _ if path.is_some() => Err("give --path without --instance, --pid or --started")?,
        (Some(w), None, None) => Target::Instance(w),
        (None, Some(pid), Some(started)) => Target::PidStarted { pid, started },
        (Some(_), ..) => Err("give either --instance or --pid with --started, not both")?,
        (None, Some(_), None) | (None, None, Some(_)) => Err("--pid and --started go together")?,
        (None, None, None) => Err(
            "immunity history needs --instance <word>, --pid <n> --started <microseconds> or --path <path>",
        )?,
    };
    Ok(HistoryArgs {
        target,
        system_root: root.unwrap_or_else(|| PathBuf::from("/")),
        form: options.form(),
    })
}

type Snapshot = (Vec<LogFile>, BTreeSet<(u64, u64)>, bool);

/// Opens a snapshot of the event log, deletion notes, and collector config under `root`. The
/// deadline is checked from the first read of the log on, as `ancestors` does.
fn open_log(root: &Path) -> Result<Result<Snapshot, Empty>, String> {
    let collects_files = match files::presence(root) {
        Ok(Presence::Removed) => return Ok(Err(Empty::NoEventLog)),
        // A paused collector's log is kept and read; what it collected cannot be checked.
        Ok(Presence::Paused) => false,
        Ok(Presence::Installed(d)) => files::collects(root, &d).0.iter().all(Result::is_ok),
        Err((why, _)) => return Err(why),
    };
    let dir = root.join(files::LOG);
    let files = match files::list(&dir) {
        Ok((files, _)) => files,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Err(Empty::NoEventLog)),
        Err(e) => return Err(format!("the event level's log: {e}")),
    };
    let notes = files::notes(&dir)
        .map_err(|e| format!("{} in the event level's log: {e}", files::REMOVED))?;
    let present: HashSet<&str> = files.iter().map(|f| f.name.as_str()).collect();
    let removed = notes
        .into_iter()
        .filter_map(|(_, n)| n)
        .filter(|(name, bytes, _)| *bytes > 0 && !present.contains(name.as_str()))
        .filter_map(|(name, _, _)| files::key_of(&name).filter(|k| k.run != 0))
        .map(|k| (k.run, k.at))
        .collect();
    Ok(Ok((files, removed, collects_files)))
}

fn empty_answer(now: i64, reason: Empty) -> v1::History {
    v1::History {
        format: FORMAT,
        answered_at: now,
        empty_reason: Some(reason as i32),
        ..Default::default()
    }
}

/// What no collector records, so no answer holds it.
const NEVER_RECORDED: [NotRecorded; 3] = [
    NotRecorded::FileReads,
    NotRecorded::FileWritesInPlace,
    NotRecorded::FileDeletions,
];

fn program_start(start: ProcessStart, run: u64) -> v1::ProgramStart {
    match matches::event(&Evidence::Start(start), Some(run), &Default::default()).body {
        Some(v1::event::Body::ProgramStart(p)) => p,
        _ => unreachable!("Evidence::Start always yields ProgramStart"),
    }
}

/// Reads the process history using the standard bounds (`matches::LIMIT`, `matches::BYTES`,
/// `finding_answer::ANCESTORS_WITHIN`).
pub(crate) fn read(args: &HistoryArgs, now: i64) -> Result<v1::History, String> {
    let d = Instant::now().checked_add(finding_answer::ANCESTORS_WITHIN);
    read_deadlines(args, now, (matches::LIMIT, matches::BYTES), (d, d))
}

/// The process `query` names as `ancestors::locate` finds it in `files`, or why the answer about it
/// is empty.
fn find_process(
    args: &HistoryArgs,
    files: &[LogFile],
    query: Query<'_>,
    deadline: Option<Instant>,
) -> Result<Result<Box<Located>, Empty>, String> {
    match ancestors::locate(&args.system_root, files, query, deadline) {
        Locate::Failed(why) => Err(why),
        Locate::NotFound {
            cause,
            log_first_micros,
        } => Ok(Err(match cause {
            Cause::EventLogNotReadInTime => Empty::NotReadInTime,
            Cause::ProcessAmbiguous => Empty::ProcessAmbiguous,
            Cause::ProcessNotInLog if matches!(args.target, Target::PidStarted { started, .. } if log_first_micros.is_some_and(|f| f > started)) => {
                Empty::LogBeginsAfter
            }
            _ => Empty::ProcessNotInLog,
        })),
        Locate::Found(located) => Ok(Ok(located)),
    }
}

/// The gaps known before the tree is read: of what the collector collects, and of what the log
/// holds of the process `located`, which started at `started`.
fn gaps_before(collects_files: bool, located: &Located, started: Option<i64>) -> BTreeSet<Gap> {
    let mut gaps = BTreeSet::new();
    if !collects_files {
        gaps.insert(Gap::FileEventsNotCollected);
    }
    if located.earlier_images_not_known {
        gaps.insert(Gap::EarlierImagesNotKnown);
    }
    if located
        .segment_first_micros
        .zip(started)
        .is_none_or(|(s, t)| s > t)
    {
        gaps.insert(Gap::LogBeginsAfterStart);
    }
    gaps
}

/// Pass 1: adds to `starts` the program starts of the segment after the image `located`. Gives what
/// `walk_segment` gives: the stop, the bound reached and where the walk ended.
fn read_starts(
    files: &[LogFile],
    located: &Located,
    deadline: Option<Instant>,
    starts: &mut Vec<Start>,
) -> Result<(Option<Stop>, u64, Extent), String> {
    let start_at = (located.file, Some(located.offset));
    let mut pass1_seq = located.seq;
    walk_segment(files, located.run, start_at, None, deadline, |line| {
        let Some(bytes) = line.filter(|b| decode::keyed(b)) else {
            return Continue(());
        };
        match decode::line(bytes) {
            Err(why) => Break(Stop::Schema(why)),
            Ok(Line::Exec { seq, start, .. }) => {
                if seq <= pass1_seq {
                    return Break(Stop::Restart);
                }
                pass1_seq = seq;
                starts.push(Start::of(&start));
                Continue(())
            }
            Ok(_) => Continue(()),
        }
    })
}

/// Reads the process history with explicit event/byte limits and deadlines (locate and pass 1,
/// and pass 2).
fn read_deadlines(
    args: &HistoryArgs,
    now: i64,
    (limit, bytes_limit): (usize, usize),
    (setup_deadline, pass2_deadline): (Option<Instant>, Option<Instant>),
) -> Result<v1::History, String> {
    let snapshot = match open_log(&args.system_root)? {
        Ok(snap) => snap,
        Err(reason) => return Ok(empty_answer(now, reason)),
    };
    let query = match &args.target {
        Target::Instance(w) => Query::Instance(w.as_str()),
        Target::PidStarted { pid, started } => Query::PidStarted {
            pid: *pid,
            started: *started,
        },
        Target::Path(path) => {
            let limits = (limit, bytes_limit);
            return by_path::read(path, &snapshot, now, limits, pass2_deadline);
        }
    };
    let (files, removed, collects_files) = snapshot;
    let located = match find_process(args, &files, query, setup_deadline)? {
        Ok(located) => *located,
        Err(reason) => return Ok(empty_answer(now, reason)),
    };
    let Some(first_ver) = located.first_start.who.pid_version else {
        return Ok(empty_answer(now, Empty::ProcessAmbiguous));
    };
    let run = located.run;
    let started = match args.target {
        Target::PidStarted { started, .. } => Some(started),
        _ => started_of(&located.first_start),
    };
    let gaps = gaps_before(collects_files, &located, started);
    let mut tree = Tree::new(located.first_start.pid, started, first_ver);
    // The program starts of the extent, joined by `Tree::settle` once all are read.
    let mut starts = Vec::new();
    let (pass1_stop, pass1_upper, extent) =
        read_starts(&files, &located, setup_deadline, &mut starts)?;
    tree.settle(&starts);
    drop(starts);
    #[cfg(test)]
    if let Some(grow) = BETWEEN_PASSES.with(|b| b.borrow_mut().take()) {
        grow();
    }
    let first_at = files[located.file].key.at;
    let writer = located.writer_there;
    tree.latest_target_version = first_ver;
    let first = program_start(located.first_start, run);
    let mut pass2 = Pass2::new(
        run,
        (limit, bytes_limit),
        tree,
        first,
        located.seq,
        gaps,
        writer,
    );
    // Pass 2 reads what Pass 1 read and no more: a line written since is left to a later answer.
    // Where it reaches Pass 1's end with no stop of its own, Pass 1's stop is the answer's.
    let walked = walk_segment(
        &files,
        run,
        (located.file, Some(located.offset)),
        Some(extent),
        pass2_deadline,
        |line| pass2.step(line),
    )?;
    let (stop_reason, upper) = match walked {
        (None, ..) => (pass1_stop, pass1_upper),
        (stop, upper, _) => (stop, upper),
    };
    let cut = match stop_reason {
        Some(Stop::Schema(why)) => return Err(why),
        Some(Stop::Ambiguous) => return Ok(empty_answer(now, Empty::ProcessAmbiguous)),
        Some(Stop::Restart) => {
            pass2.gaps.insert(Gap::CollectorRestarted);
            None
        }
        Some(Stop::Limit) => Some(Cut::Limit),
        Some(Stop::Time) => Some(Cut::TimeLimit),
        None => None,
    };
    if upper > first_at
        && removed
            .range((run, first_at.saturating_add(1))..=(run, upper))
            .next()
            .is_some()
    {
        pass2.gaps.insert(Gap::LogFilesRemoved);
    }
    Ok(answer_of(now, pass2, located.ancestry, cut))
}

/// The answer from what Pass 2 read, with the ancestors `ancestry` and what cut it short.
fn answer_of(
    now: i64,
    pass2: Pass2,
    ancestry: ancestors::Ancestry,
    cut: Option<Cut>,
) -> v1::History {
    v1::History {
        format: FORMAT,
        answered_at: now,
        process: pass2.images,
        ancestors: ancestry
            .chain
            .into_iter()
            .map(|s| program_start(s, pass2.run))
            .collect(),
        ancestors_cause: Some(value_of::<v1::AncestorsCause>(ancestry.cause.word())),
        events: pass2.events,
        gaps: pass2.gaps.into_iter().map(|r| r as i32).collect(),
        cut: cut.map(|c| c as i32),
        empty_reason: None,
        not_recorded: (NEVER_RECORDED.into_iter().chain(pass2.connections))
            .map(|n| n as i32)
            .collect(),
    }
}

enum Stop {
    Limit,
    Time,
    Restart,
    Ambiguous,
    Schema(String),
}

/// Where a walk of a segment ended: the index of the last file it read, and the place in that
/// file a later walk stops at, `None` when it read the file to its end as it is over.
type Extent = (usize, Option<u64>);

/// Walks one collector run forward in `first_file` after the line at `after`, or from the file's
/// start when it is `None`, calling `on_line` for each line (`None` for an overlong line or an unfinished trailing fragment at the
/// end of a finished file), and no further than `upto` when given. Returns any stop reason, the
/// `key.at` bound reached (`u64::MAX` when every file of `run` after `first_file` was passed),
/// and where the walk ended. A walk stopped by `on_line` ends before the line that stopped it.
fn walk_segment(
    log: &[LogFile],
    run: u64,
    (first_file, after): (usize, Option<u64>),
    upto: Option<Extent>,
    deadline: Option<Instant>,
    mut on_line: impl FnMut(Option<&[u8]>) -> ControlFlow<Stop>,
) -> Result<(Option<Stop>, u64, Extent), String> {
    let (mut from, mut last_at) = (after.unwrap_or(0), log[first_file].key.at);
    let mut end = (first_file, Some(from));
    for k in first_file..log.len() {
        if log[k].key.run != run {
            return Ok((Some(Stop::Restart), u64::MAX, end));
        }
        if ancestors::late(deadline) {
            return Ok((Some(Stop::Time), last_at, end));
        }
        last_at = log[k].key.at;
        let last = upto.filter(|(f, _)| *f == k);
        let mut at = from;
        let len = || Ok(log[k].handle()?.metadata()?.len());
        let ended = files::walk_file(log, k, from, last.and_then(|l| l.1), len, |offset, line| {
            at = offset;
            if ancestors::late(deadline) {
                return Break(Stop::Time);
            }
            if k == first_file && Some(offset) == after {
                return Continue(());
            }
            on_line(line)
        })
        .map_err(|e| format!("{} in the event level's log: {e}", log[k].name))?;
        from = match ended {
            Ended::Stopped(reason) => return Ok((Some(reason), last_at, (k, Some(at)))),
            Ended::Joined {
                joined: Joined::Line { tail, .. } | Joined::Long { tail, .. },
                ..
            } => tail,
            Ended::Cut
            | Ended::Joined {
                joined: Joined::Waiting { .. },
                next: LogFile { over: true, .. },
                ..
            } => {
                let _ = on_line(None);
                end = (k, None);
                0
            }
            Ended::End(at) | Ended::Bound(at) => {
                end = (k, Some(at));
                0
            }
            Ended::Joined { .. } => 0,
        };
        if last.is_some() {
            return Ok((None, last_at, end));
        }
    }
    Ok((None, u64::MAX, end))
}

struct Pass2 {
    run: u64,
    limit: usize,
    bytes_limit: usize,
    tree: Tree,
    images: Vec<v1::ProgramStart>,
    /// The program of each start in the tree read so far: a connection's line names it by pid and
    /// pid version alone.
    programs: HashMap<(i64, i64), v1::Process>,
    events: Vec<v1::Event>,
    bytes_used: usize,
    last_exec_seq: u64,
    last_file_seq: [Option<u64>; FILE_KINDS.len()],
    pending_markers: u64,
    gaps: BTreeSet<Gap>,
    /// Whether a writer of connections is there, `None` while no line told.
    writer: Option<bool>,
    /// What the answer says of connections not recorded in what was read so far.
    connections: Option<NotRecorded>,
}

impl Pass2 {
    /// Pass 2 before its first line: the image `first` at `seq` is read and nothing else.
    fn new(
        run: u64,
        (limit, bytes_limit): (usize, usize),
        tree: Tree,
        first: v1::ProgramStart,
        seq: u64,
        gaps: BTreeSet<Gap>,
        writer: Option<bool>,
    ) -> Self {
        let programs = (first.process.clone())
            .map(|p| ((tree.target_pid, tree.latest_target_version), p))
            .into_iter()
            .collect();
        Self {
            run,
            limit,
            bytes_limit,
            tree,
            images: vec![first],
            programs,
            events: Vec::new(),
            bytes_used: 0,
            last_exec_seq: seq,
            last_file_seq: [None; FILE_KINDS.len()],
            pending_markers: 0,
            gaps,
            writer,
            // Named unless the log shows a writer of connections there: with no line that tells, an
            // answer without connections must not read as "it connected nowhere".
            connections: (writer != Some(true)).then_some(NotRecorded::Connections),
        }
    }

    fn over_limit(&self) -> bool {
        self.events.len() >= self.limit || self.bytes_used >= self.bytes_limit
    }

    fn step(&mut self, line: Option<&[u8]>) -> ControlFlow<Stop> {
        let Some(bytes) = line else {
            self.gaps.insert(Gap::LinesNotRead);
            return Continue(());
        };
        match decode::line(bytes) {
            Err(why) => Break(Stop::Schema(why)),
            Ok(Line::Exec { seq, start, .. }) => self.step_exec(seq, *start, bytes.len() + 1),
            Ok(Line::File { kind, seq, event }) => {
                if kind == CONNECTION_AT {
                    self.writer_seen();
                }
                self.step_file(kind, seq, event.map(|b| *b), bytes.len() + 1)
            }
            Ok(line @ (Line::Marker | Line::Unreadable)) => {
                self.gaps.insert(Gap::LinesNotRead);
                self.pending_markers += u64::from(matches!(line, Line::Marker));
                Continue(())
            }
            Ok(Line::Attached(since)) => {
                // What passed from when a writer went is not seen, also when another came at once.
                if since.is_none() || self.writer == Some(true) {
                    self.gaps.insert(Gap::ConnectionsLost);
                }
                if since.is_none() {
                    self.connections = Some(NotRecorded::Connections);
                }
                self.writer = Some(since.is_some());
                Continue(())
            }
            Ok(Line::Started { seq }) => {
                self.writer_seen();
                // What passed while no writer ran was not seen, when one was read before.
                if self.last_file_seq[CONNECTION_AT].replace(seq).is_some() {
                    self.gaps.insert(Gap::ConnectionsLost);
                }
                Continue(())
            }
            Ok(Line::ConnectionsLost) => {
                self.writer_seen();
                self.gaps.insert(Gap::ConnectionsLost);
                Continue(())
            }
            // Neither a fork nor the filter's end at its bound is a part of the answer.
            Ok(Line::Fork { .. } | Line::EndedAtBound | Line::Other) => Continue(()),
        }
    }

    /// A line only a writer that is there gives. With none before it that told, the line by which
    /// that writer came has left the log, and it was there from the first line read.
    fn writer_seen(&mut self) {
        if self.writer.replace(true).is_none() {
            self.connections = None;
        }
    }

    fn step_exec(&mut self, seq: u64, start: ProcessStart, raw_len: usize) -> ControlFlow<Stop> {
        if seq <= self.last_exec_seq {
            return Break(Stop::Restart);
        }
        let class = self.tree.classify_exec(&Start::of(&start));
        if class == ExecClass::Ambiguous {
            return Break(Stop::Ambiguous);
        }
        // A loss before this line is inside what was read even when the limit stops at it.
        self.note_gap(seq - self.last_exec_seq - 1, Gap::ProgramStartsLost);
        self.last_exec_seq = seq;
        let over = match class {
            ExecClass::Descendant(_) => self.over_limit(),
            ExecClass::TargetImage => self.bytes_used >= self.bytes_limit,
            _ => false,
        };
        if over {
            return Break(Stop::Limit);
        }
        // A child that joined by its parent and names no pid version for the image it replaced
        // leaves what it did before its first `exec` impossible to place.
        if class == ExecClass::NotKnown
            || (class != ExecClass::Outside && start.who.pid_version.is_none())
            || (class == ExecClass::Descendant(true) && key(&start.who.instigator).is_none())
        {
            self.gaps.insert(Gap::MembershipNotKnown);
        }
        let target = class == ExecClass::TargetImage;
        if !target && !matches!(class, ExecClass::Descendant(_)) {
            return Continue(());
        }
        let image = Some(start.pid).zip(start.who.pid_version);
        let start = program_start(start, self.run);
        self.programs.extend(image.zip(start.process.clone()));
        self.bytes_used += raw_len;
        if target {
            if let Some((_, v)) = image {
                self.tree.latest_target_version = v;
            }
            self.images.push(start);
        } else {
            let body = Some(v1::event::Body::ProgramStart(start));
            self.events.push(v1::Event { body });
        }
        Continue(())
    }

    fn step_file(
        &mut self,
        kind: usize,
        seq: Option<u64>,
        event: Option<FileEvent>,
        raw_len: usize,
    ) -> ControlFlow<Stop> {
        // A writer of connections that began its numbering again is no restart of the collector.
        if let Some(s) = seq
            && kind != CONNECTION_AT
            && self.last_file_seq[kind].is_some_and(|l| s <= l)
        {
            return Break(Stop::Restart);
        }
        // A loss before this line is inside what was read even when the limit stops at it.
        if let Some(s) = seq {
            match self.last_file_seq[kind].replace(s) {
                // The filter's markers stand for lines of eslogger's, never for a connection.
                Some(prev) if kind == CONNECTION_AT => {
                    if prev.checked_add(1) != Some(s) {
                        self.gaps.insert(Gap::ConnectionsLost);
                    }
                }
                Some(prev) => self.note_gap(s - prev - 1, Gap::FileEventsLost),
                None => {}
            }
        }
        let in_tree = event
            .as_ref()
            .map(|f| key(&f.instigator).map(|k| self.tree.members.contains(&k)));
        if in_tree == Some(Some(true)) && self.over_limit() {
            return Break(Stop::Limit);
        }
        match (event, in_tree) {
            (Some(f), Some(Some(true))) => {
                let program = key(&f.instigator).and_then(|k| self.programs.get(&k));
                let mut event =
                    matches::event(&Evidence::File(f), Some(self.run), &Default::default());
                if let Some(v1::event::Body::Connection(c)) = &mut event.body
                    && program.is_some()
                {
                    c.process = program.cloned();
                }
                self.events.push(event);
                self.bytes_used += raw_len;
            }
            (Some(_), Some(None)) => {
                self.gaps.insert(Gap::MembershipNotKnown);
            }
            (None, _) => {
                self.gaps.insert(Gap::LinesNotRead);
            }
            (Some(_), _) => {}
        }
        Continue(())
    }

    fn note_gap(&mut self, gap: u64, reason: Gap) {
        let markers = gap.min(self.pending_markers);
        self.pending_markers -= markers;
        if gap > markers {
            self.gaps.insert(reason);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExecClass {
    TargetImage,
    Descendant(bool),
    Outside,
    NotKnown,
    Ambiguous,
}

/// What membership in the tree reads of one program start.
#[derive(Clone, Copy)]
struct Start {
    pid: i64,
    version: Option<i64>,
    parent: Option<(i64, i64)>,
    instigator: Option<(i64, i64)>,
    started: Option<i64>,
}

impl Start {
    fn of(s: &ProcessStart) -> Self {
        Self {
            pid: s.pid,
            version: s.who.pid_version,
            parent: key(&s.who.parent),
            instigator: key(&s.who.instigator),
            started: started_of(s),
        }
    }
}

struct Tree {
    target_pid: i64,
    target_started: Option<i64>,
    latest_target_version: i64,
    members: HashSet<(i64, i64)>,
    member_pids: HashSet<i64>,
    /// Members not yet looked up by `settle`.
    added: Vec<(i64, i64)>,
}

impl Tree {
    fn new(pid: i64, started: Option<i64>, version: i64) -> Self {
        let mut tree = Self {
            target_pid: pid,
            target_started: started,
            latest_target_version: version,
            members: HashSet::new(),
            member_pids: HashSet::new(),
            added: Vec::new(),
        };
        tree.add_member(pid, version);
        tree
    }

    fn add_member(&mut self, pid: i64, ver: i64) {
        if self.members.insert((pid, ver)) {
            self.added.push((pid, ver));
        }
        self.member_pids.insert(pid);
    }

    /// Joins every start of `starts` that the members let join, until nothing changes, whatever
    /// the order of the lines. A start joins by its parent or by the image it replaced, so it is
    /// looked at when one of those joins. Whether one process is established is Pass 2's to say,
    /// in the order of the log.
    fn settle(&mut self, starts: &[Start]) {
        let mut waiting: HashMap<(i64, i64), Vec<usize>> = HashMap::new();
        for (i, s) in starts.iter().enumerate() {
            for k in [s.parent, s.instigator].into_iter().flatten() {
                waiting.entry(k).or_default().push(i);
            }
        }
        while let Some(member) = self.added.pop() {
            for i in waiting.remove(&member).unwrap_or_default() {
                if let class @ (ExecClass::TargetImage | ExecClass::Descendant(_)) =
                    self.classify_exec(&starts[i])
                {
                    self.join_exec(&starts[i], class);
                }
            }
        }
    }

    fn classify_exec(&self, start: &Start) -> ExecClass {
        if start.pid == self.target_pid {
            let linked = start.instigator == Some((self.target_pid, self.latest_target_version));
            match (linked, self.target_started.zip(start.started)) {
                (true, Some((a, b))) if a != b => return ExecClass::Ambiguous,
                (true, _) => return ExecClass::TargetImage,
                (false, Some((a, b))) if a == b => return ExecClass::Ambiguous,
                (false, _) => {}
            }
        }
        let by_parent = start.parent.map(|k| self.members.contains(&k));
        // An `exec` in place of a member: the image it replaced is one.
        let by_exec = match start.instigator {
            _ if !self.member_pids.contains(&start.pid) => Some(false),
            Some(k) => Some(self.members.contains(&k)),
            None => None,
        };
        match (by_parent, by_exec) {
            (Some(true), _) => ExecClass::Descendant(true),
            (_, Some(true)) => ExecClass::Descendant(false),
            (Some(false), Some(false)) => ExecClass::Outside,
            _ => ExecClass::NotKnown,
        }
    }

    fn join_exec(&mut self, start: &Start, class: ExecClass) {
        match class {
            ExecClass::TargetImage => {
                if let Some(v) = start.version {
                    self.add_member(self.target_pid, v);
                    self.latest_target_version = v;
                }
                self.target_started = self.target_started.or(start.started);
            }
            ExecClass::Descendant(by_parent) => {
                if let Some(v) = start.version {
                    self.add_member(start.pid, v);
                }
                if by_parent
                    && let Some((ip, iv)) = start.instigator
                    && ip == start.pid
                {
                    self.add_member(ip, iv);
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
std::thread_local! {
    /// Run once between the two passes, so a test can make the log grow there.
    static BETWEEN_PASSES: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
mod tests;
