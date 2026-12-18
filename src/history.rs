//! `immunity history`: what the tree of one process did, read from the event log on disk without
//! opening the store, printed as the contract's `History` message
//! (`contract/immunity/v1/history.proto`).
//!
//! Over one opened snapshot of the log folder, all on `files::walk_file`:
//! 1. `ancestors::locate` finds the process's earliest recorded image in one unbroken segment and
//!    walks its ancestors up from there.
//! 2. Pass 1 reads program starts only to the end of the segment and settles tree membership:
//!    every image of the process, every start whose parent by exact `(pid, pid_version)` is in the
//!    tree, every `exec` in place of a member, and for each member joined by its parent the image
//!    its start names as instigator. A start that does not join when it is read is kept and
//!    looked at again once its parent or its instigator joins, so the tree is the same whatever
//!    the order of the lines.
//! 3. Pass 2 reads every line from that image to where Pass 1 ended and lists descendant starts
//!    and in-tree file events in log order, recording `gaps` over what Pass 2 read.

use crate::ancestors::{self, Cause, Locate, Query};
use crate::contract::{v1, value_of};
use crate::event_log::FILE_KINDS;
use crate::event_log::decode::{self, Line};
use crate::event_log::files::{self, Ended, Joined, LogFile, Presence};
use crate::event_log::types::{FileEvent, Identity, ProcessStart};
use crate::events::Evidence;
use crate::{answer, finding_answer, matches};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::ControlFlow::{self, Break, Continue};
use std::path::{Path, PathBuf};
use std::time::Instant;
use v1::{HistoryCut as Cut, HistoryEmpty as Empty, HistoryGap as Gap};

const FORMAT: u32 = 1;

/// How the caller names the process to inspect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Instance(String),
    PidStarted { pid: i32, started: i64 },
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
    let (mut instance, mut pid, mut started, mut root) = (None, None, None, None);
    options.read(it, |arg, it| {
        match arg.as_str() {
            "--instance" => {
                let w = Some(answer::value(it, &arg)?).filter(|w| {
                    w.len() == 33
                        && w.starts_with('p')
                        && w[1..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                });
                once(&mut instance, w.ok_or("--instance takes a Process.instance word (p and 32 lowercase hexadecimal digits), as immunity matches prints")?, "--instance")?;
            }
            "--pid" => {
                let n = answer::value(it, &arg)?.parse::<i32>().ok().filter(|n| *n > 0);
                once(&mut pid, n.ok_or("--pid takes a positive whole number")?, "--pid")?;
            }
            "--started" => {
                let us = answer::value(it, &arg)?
                    .parse::<i64>()
                    .map_err(|_| "--started takes a whole number of microseconds since the epoch")?;
                once(&mut started, us, "--started")?;
            }
            "--system-root" => root = Some(answer::value(it, &arg)?.into()),
            _ => return Err(format!("unexpected argument: {arg}")),
        }
        Ok(())
    })?;
    if options.store_named() {
        Err("immunity history takes no --store: it reads the event log and never opens the store")?;
    }
    let target = match (instance, pid, started) {
        (Some(w), None, None) => Target::Instance(w),
        (None, Some(pid), Some(started)) => Target::PidStarted { pid, started },
        (Some(_), ..) => Err("give either --instance or --pid with --started, not both")?,
        (None, Some(_), None) | (None, None, Some(_)) => Err("--pid and --started go together")?,
        (None, None, None) => {
            Err("immunity history needs --instance <word> or --pid <n> --started <microseconds>")?
        }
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
    let (paused, collects_files) = match files::presence(root) {
        Ok(Presence::Removed) => return Ok(Err(Empty::NoEventLog)),
        Ok(Presence::Paused) => (true, false),
        Ok(Presence::Installed(d)) => {
            (false, files::collects(root, &d).0.iter().all(Result::is_ok))
        }
        Err((why, _)) => return Err(why),
    };
    let dir = root.join(files::LOG);
    let files = match files::list(&dir) {
        Ok((files, _)) if paused && files.is_empty() => return Ok(Err(Empty::NoEventLog)),
        Ok((files, _)) => files,
        Err(e)
            if (paused && e.kind() == std::io::ErrorKind::NotFound)
                || matches!(files::presence(root), Ok(Presence::Removed)) =>
        {
            return Ok(Err(Empty::NoEventLog));
        }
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

fn program_start(start: ProcessStart, run: u64) -> v1::ProgramStart {
    match matches::event(&Evidence::Start(start), Some(run)).body {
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

/// Reads the process history with explicit event/byte limits and deadlines (locate and pass 1,
/// and pass 2).
fn read_deadlines(
    args: &HistoryArgs,
    now: i64,
    (limit, bytes_limit): (usize, usize),
    (setup_deadline, pass2_deadline): (Option<Instant>, Option<Instant>),
) -> Result<v1::History, String> {
    let (files, removed, collects_files) = match open_log(&args.system_root)? {
        Ok(snap) => snap,
        Err(reason) => return Ok(empty_answer(now, reason)),
    };
    let query = match &args.target {
        Target::Instance(w) => Query::Instance(w.as_str()),
        Target::PidStarted { pid, started } => Query::PidStarted {
            pid: *pid,
            started: *started,
        },
    };
    let located = match ancestors::locate(
        &args.system_root,
        &files,
        &removed,
        query,
        setup_deadline,
    ) {
        Locate::Failed(why) => return Err(why),
        Locate::NotFound {
            cause,
            log_first_micros,
        } => {
            return match cause {
                Cause::EventLogNotReadInTime => Ok(empty_answer(now, Empty::NotReadInTime)),
                Cause::ProcessAmbiguous => Ok(empty_answer(now, Empty::ProcessAmbiguous)),
                Cause::ProcessNotInLog if matches!(args.target, Target::PidStarted { started, .. } if log_first_micros.is_some_and(|f| f > started)) => {
                    Ok(empty_answer(now, Empty::LogBeginsAfter))
                }
                _ => Ok(empty_answer(now, Empty::ProcessNotInLog)),
            };
        }
        Locate::Found(located) => *located,
    };
    let Some(first_ver) = located.first_start.who.pid_version else {
        return Ok(empty_answer(now, Empty::ProcessAmbiguous));
    };
    let run = located.run;
    let started = match args.target {
        Target::PidStarted { started, .. } => Some(started),
        Target::Instance(_) => started_of(&located.first_start),
    };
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
    let mut tree = Tree::new(located.first_start.pid, started, first_ver);
    let start_at = (located.file, located.offset);
    let mut pass1_seq = located.seq;
    // The starts that did not join when they were read, looked at again by `Tree::settle`.
    let mut rest = Vec::new();
    let pass1 = walk_segment(&files, run, start_at, None, setup_deadline, |line| {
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
                let start = Start::of(&start);
                match tree.classify_exec(&start) {
                    ExecClass::Ambiguous => Break(Stop::Ambiguous),
                    class @ (ExecClass::TargetImage | ExecClass::Descendant(_)) => {
                        tree.join_exec(&start, class);
                        Continue(())
                    }
                    _ => {
                        rest.push(start);
                        Continue(())
                    }
                }
            }
            Ok(_) => Continue(()),
        }
    })?;
    let (mut pass1_stop, pass1_upper, extent) = pass1;
    if !matches!(
        pass1_stop,
        Some(Stop::Schema(_) | Stop::Ambiguous | Stop::Time)
    ) && tree.settle(&rest).is_break()
    {
        pass1_stop = Some(Stop::Ambiguous);
    }
    drop(rest);
    #[cfg(test)]
    if let Some(grow) = BETWEEN_PASSES.with(|b| b.borrow_mut().take()) {
        grow();
    }
    let first_at = files[located.file].key.at;
    tree.latest_target_version = first_ver;
    let mut pass2 = Pass2 {
        run,
        limit,
        bytes_limit,
        tree,
        images: vec![program_start(located.first_start, run)],
        events: Vec::new(),
        bytes_used: 0,
        last_exec_seq: located.seq,
        last_file_seq: [None; FILE_KINDS.len()],
        pending_markers: 0,
        gaps,
    };
    // Pass 2 reads what Pass 1 read and no more: a line written since is left to a later answer.
    // Where it reaches Pass 1's end with no stop of its own, Pass 1's stop is the answer's.
    let (stop_reason, upper) = match pass1_stop {
        Some(stop @ (Stop::Schema(_) | Stop::Ambiguous | Stop::Time)) => (Some(stop), first_at),
        _ => match walk_segment(
            &files,
            run,
            start_at,
            Some(extent),
            pass2_deadline,
            |line| pass2.step(line),
        )? {
            (None, ..) => (pass1_stop, pass1_upper),
            (stop, upper, _) => (stop, upper),
        },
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
    Ok(v1::History {
        format: FORMAT,
        answered_at: now,
        process: pass2.images,
        ancestors: located
            .ancestry
            .chain
            .into_iter()
            .map(|s| program_start(s, run))
            .collect(),
        ancestors_cause: Some(value_of::<v1::AncestorsCause>(
            located.ancestry.cause.word(),
        )),
        events: pass2.events,
        gaps: pass2.gaps.into_iter().map(|r| r as i32).collect(),
        cut: cut.map(|c| c as i32),
        empty_reason: None,
    })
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

/// Walks one collector run forward from `(first_file, first_offset)`, calling `on_line` for each
/// line after that start (`None` for an overlong line or an unfinished trailing fragment at the
/// end of a finished file), and no further than `upto` when given. Returns any stop reason, the
/// `key.at` bound reached (`u64::MAX` when every file of `run` after `first_file` was passed),
/// and where the walk ended. A walk stopped by `on_line` ends before the line that stopped it.
fn walk_segment(
    log: &[LogFile],
    run: u64,
    (first_file, first_offset): (usize, u64),
    upto: Option<Extent>,
    deadline: Option<Instant>,
    mut on_line: impl FnMut(Option<&[u8]>) -> ControlFlow<Stop>,
) -> Result<(Option<Stop>, u64, Extent), String> {
    let (mut from, mut last_at) = (first_offset, log[first_file].key.at);
    let mut end = (first_file, Some(first_offset));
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
            if k == first_file && offset == first_offset {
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
    events: Vec<v1::Event>,
    bytes_used: usize,
    last_exec_seq: u64,
    last_file_seq: [Option<u64>; FILE_KINDS.len()],
    pending_markers: u64,
    gaps: BTreeSet<Gap>,
}

impl Pass2 {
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
                self.step_file(kind, seq, event.map(|b| *b), bytes.len() + 1)
            }
            Ok(line @ (Line::Marker | Line::Unreadable)) => {
                self.gaps.insert(Gap::LinesNotRead);
                self.pending_markers += u64::from(matches!(line, Line::Marker));
                Continue(())
            }
            Ok(Line::Other) => Continue(()),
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
        match class {
            ExecClass::TargetImage => {
                if let Some(v) = start.who.pid_version {
                    self.tree.latest_target_version = v;
                }
                self.bytes_used += raw_len;
                self.images.push(program_start(start, self.run));
            }
            ExecClass::Descendant(_) => {
                self.bytes_used += raw_len;
                self.events
                    .push(matches::event(&Evidence::Start(start), Some(self.run)));
            }
            _ => {}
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
        if let Some(s) = seq
            && self.last_file_seq[kind].is_some_and(|l| s <= l)
        {
            return Break(Stop::Restart);
        }
        // A loss before this line is inside what was read even when the limit stops at it.
        if let Some(s) = seq {
            if let Some(prev) = self.last_file_seq[kind] {
                self.note_gap(s - prev - 1, Gap::FileEventsLost);
            }
            self.last_file_seq[kind] = Some(s);
        }
        let in_tree = event
            .as_ref()
            .map(|f| key(&f.instigator).map(|k| self.tree.members.contains(&k)));
        if in_tree == Some(Some(true)) && self.over_limit() {
            return Break(Stop::Limit);
        }
        match (event, in_tree) {
            (Some(f), Some(Some(true))) => {
                self.events
                    .push(matches::event(&Evidence::File(f), Some(self.run)));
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

    /// Joins every start of `rest` that the members now let join, until nothing changes. A start
    /// joins by its parent or by the image it replaced, so it is looked at again only when one of
    /// those joins.
    fn settle(&mut self, rest: &[Start]) -> ControlFlow<()> {
        let mut waiting: HashMap<(i64, i64), Vec<usize>> = HashMap::new();
        for (i, s) in rest.iter().enumerate() {
            for k in [s.parent, s.instigator].into_iter().flatten() {
                waiting.entry(k).or_default().push(i);
            }
        }
        while let Some(member) = self.added.pop() {
            for i in waiting.remove(&member).unwrap_or_default() {
                match self.classify_exec(&rest[i]) {
                    ExecClass::Ambiguous => return Break(()),
                    class @ (ExecClass::TargetImage | ExecClass::Descendant(_)) => {
                        self.join_exec(&rest[i], class);
                    }
                    _ => {}
                }
            }
        }
        Continue(())
    }

    fn classify_exec(&self, start: &Start) -> ExecClass {
        if start.pid == self.target_pid {
            let linked = start.instigator == Some((self.target_pid, self.latest_target_version));
            match (linked, self.target_started.zip(start.started)) {
                (true, Some((a, b))) if a != b => return ExecClass::Ambiguous,
                (true, _) => {
                    return match start.version {
                        Some(v) if v <= self.latest_target_version => ExecClass::NotKnown,
                        _ => ExecClass::TargetImage,
                    };
                }
                (false, Some((a, b))) if a == b => return ExecClass::Ambiguous,
                (false, _) => {}
            }
        }
        let by_parent = start.parent.map(|k| self.members.contains(&k));
        let by_exec = if !self.member_pids.contains(&start.pid) {
            Some(false)
        } else {
            start.instigator.and_then(|(ip, iv)| {
                if ip == start.pid && self.members.contains(&(ip, iv)) {
                    start
                        .version
                        .map_or(Some(true), |v| (v > iv).then_some(true))
                } else {
                    Some(false)
                }
            })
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
                    && start.version.is_none_or(|v| iv < v)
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
