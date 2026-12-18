//! `immunity history`: what the tree of one process did, read from the event log on disk without
//! opening the store, printed as the contract's `History` message
//! (`contract/immunity/v1/history.proto`).
//!
//! Two passes over one opened snapshot of the log folder, both on `files::walk_file`:
//! 1. `ancestors::locate` finds the process's earliest recorded image in one unbroken segment of
//!    the collector's log and walks its ancestors up from there.
//! 2. A forward pass from that image builds tree membership by exact `(pid, pid_version)` within
//!    that segment, lists every descendant start and every file event whose actor is in the tree
//!    in log order, and builds `not_whole` anew on every call without carrying counts between
//!    pages.

use crate::ancestors::{self, Cause, Locate, Located, Query};
use crate::contract::{v1, value_of};
use crate::event_log::FILE_KINDS;
use crate::event_log::decode::{self, Line};
use crate::event_log::files::{self, Ended, Joined, LogFile, Presence};
use crate::event_log::types::{FileEvent, ProcessStart};
use crate::events::Evidence;
use crate::{answer, finding_answer, matches};
use std::collections::{BTreeSet, HashSet};
use std::ops::ControlFlow::{self, Break, Continue};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use v1::{HistoryCut as Cut, HistoryEmpty as Empty, HistoryNotWhole as NW};

const FORMAT: u32 = 1;
const PLACE_VERSION: u64 = 1;
const AFTER: &str = "--after takes the place an earlier answer of immunity history printed in continue_after, whole and as printed; run immunity history without --after to start from the process's first recorded image";

/// How the caller names the process to inspect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Instance(String),
    PidStarted { pid: i32, started: i64 },
}

/// `immunity history`.
pub struct HistoryArgs {
    pub target: Target,
    pub after: Option<(String, Place)>,
    pub system_root: PathBuf,
    pub form: answer::Form,
}

fn once<T>(slot: &mut Option<T>, value: T, flag: &str) -> Result<(), String> {
    match slot.replace(value) {
        None => Ok(()),
        Some(_) => Err(format!("{flag} is given once")),
    }
}

/// Reads the arguments after `history`.
pub fn parse(
    it: impl Iterator<Item = String>,
    options: &mut answer::Options,
) -> Result<HistoryArgs, String> {
    let (mut instance, mut pid, mut started, mut after, mut root) = (None, None, None, None, None);
    options.read(it, |arg, it| {
        match arg.as_str() {
            "--instance" => {
                let w = answer::value(it, &arg)?;
                if !ancestors::is_instance_shape(&w) {
                    return Err("--instance takes a Process.instance word (p and 32 lowercase hexadecimal digits), as immunity matches prints".into());
                }
                once(&mut instance, w, "--instance")?;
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
            "--after" => {
                let text = answer::value(it, &arg)?;
                let place = Place::parse(&text).ok_or(AFTER)?;
                once(&mut after, (text, place), "--after")?;
            }
            "--system-root" => root = Some(answer::value(it, &arg)?.into()),
            _ => return Err(format!("unexpected argument: {arg}")),
        }
        Ok(())
    })?;
    if options.store_named() {
        return Err(
            "immunity history takes no --store: it reads the event log and never opens the store"
                .into(),
        );
    }
    let target =
        match (instance, pid, started) {
            (Some(w), None, None) => Target::Instance(w),
            (None, Some(pid), Some(started)) => Target::PidStarted { pid, started },
            (Some(_), ..) => {
                return Err("give either --instance or --pid with --started, not both".into());
            }
            (None, Some(_), None) | (None, None, Some(_)) => {
                return Err("--pid and --started go together".into());
            }
            (None, None, None) => return Err(
                "immunity history needs --instance <word> or --pid <n> --started <microseconds>"
                    .into(),
            ),
        };
    Ok(HistoryArgs {
        target,
        after,
        system_root: root.unwrap_or_else(|| PathBuf::from("/")),
        form: options.form(),
    })
}

/// Where to read on from: the log file's key `(run, at)`, its inode, and the byte offset of the
/// last line processed. Carries no account of losses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    run: u64,
    at: u64,
    inode: u64,
    offset: u64,
}

impl std::fmt::Display for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let mut bytes = Vec::new();
        for n in [PLACE_VERSION, self.run, self.at, self.inode, self.offset] {
            prost::encoding::encode_varint(n, &mut bytes);
        }
        bytes.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl Place {
    /// A place as `immunity history` prints it; `None` for any other text.
    pub fn parse(text: &str) -> Option<Place> {
        let bytes = matches::unhex(text)?;
        let mut buf = bytes.as_slice();
        let mut next = || prost::encoding::decode_varint(&mut buf).ok();
        next()?; // version varint is checked by the exact round trip below.
        let p = Place {
            run: next().filter(|r| *r != 0)?,
            at: next()?,
            inode: next()?,
            offset: next()?,
        };
        (buf.is_empty() && p.to_string() == text).then_some(p)
    }

    #[cfg(test)]
    pub(crate) fn example() -> String {
        Place {
            run: 1,
            at: 1,
            inode: 1,
            offset: 0,
        }
        .to_string()
    }
}

#[derive(Debug)]
pub(crate) enum Failure {
    Log(String),
    Place,
}

struct Snapshot {
    files: Vec<LogFile>,
    removed: BTreeSet<(u64, u64)>,
    collects_files: bool,
}

/// Opens a snapshot of the event log, deletion notes, and collector config under `root`.
/// `Ok(None)` when no event log is present (not installed, or paused with no log).
fn open_log(root: &Path) -> Result<Option<Snapshot>, String> {
    let (paused, collects_files) = match files::presence(root) {
        Ok(Presence::Removed) => return Ok(None),
        Ok(Presence::Paused) => (true, false),
        Ok(Presence::Installed(d)) => (false, files::collects(root, &d).create_rename().is_ok()),
        Err((why, _)) => return Err(why),
    };
    let dir = root.join(files::LOG);
    let files = match files::list(&dir) {
        Ok((files, _)) if paused && files.is_empty() => return Ok(None),
        Ok((files, _)) => files,
        Err(e) if paused && e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) if matches!(files::presence(root), Ok(Presence::Removed)) => return Ok(None),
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
    Ok(Some(Snapshot {
        files,
        removed,
        collects_files,
    }))
}

/// Reads the process history using the standard bounds (`matches::LIMIT`, `matches::BYTES`,
/// `finding_answer::ANCESTORS_WITHIN`).
pub(crate) fn read(args: &HistoryArgs, now: i64) -> Result<v1::History, Failure> {
    read_with(
        args,
        now,
        matches::LIMIT,
        matches::BYTES,
        Some(finding_answer::ANCESTORS_WITHIN),
    )
}

/// Reads the process history with explicit event limit, byte limit, and reading time limit.
pub(crate) fn read_with(
    args: &HistoryArgs,
    now: i64,
    limit: usize,
    bytes_limit: usize,
    within: Option<Duration>,
) -> Result<v1::History, Failure> {
    let deadline = within.and_then(|d| Instant::now().checked_add(d));
    let Some(snap) = open_log(&args.system_root).map_err(Failure::Log)? else {
        return Ok(empty_answer(args, now, Empty::NoEventLog));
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
        &snap.files,
        &snap.removed,
        query,
        deadline,
    ) {
        Locate::Failed(why) => return Err(Failure::Log(why)),
        Locate::NotFound {
            cause: Cause::EventLogUnreadable,
            ..
        } => {
            return Err(Failure::Log("the event log could not be read".into()));
        }
        Locate::NotFound {
            cause,
            log_first_micros,
        } => {
            let after_start = matches!(args.target, Target::PidStarted { started, .. } if log_first_micros.is_some_and(|f| f > started));
            let reason = match cause {
                Cause::EventLogNotReadInTime => Empty::NotReadInTime,
                Cause::ProcessAmbiguous => Empty::ProcessAmbiguous,
                Cause::NoEventLog => Empty::NoEventLog,
                Cause::ProcessNotInLog if after_start => Empty::LogBeginsAfter,
                _ => Empty::ProcessNotInLog,
            };
            return Ok(empty_answer(args, now, reason));
        }
        Locate::Found(located) => *located,
    };
    forward(&snap, located, args, now, (limit, bytes_limit, deadline))
}

fn empty_answer(args: &HistoryArgs, now: i64, reason: Empty) -> v1::History {
    v1::History {
        format: FORMAT,
        answered_at: now,
        after: args.after.as_ref().map(|(s, _)| s.clone()),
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

enum Stop {
    Limit,
    Time,
    Restart,
    Ambiguous,
    Schema(String),
}

struct Forward {
    run: u64,
    limit: usize,
    bytes_limit: usize,
    tree: Tree,
    events: Vec<v1::Event>,
    bytes_used: usize,
    last_exec_seq: u64,
    last_file_seq: [Option<u64>; FILE_KINDS.len()],
    pending_markers: u64,
    not_whole: BTreeSet<NW>,
    after: Option<Place>,
    listing: bool,
    listed_any: bool,
    last_place: Place,
}

impl Forward {
    fn step(&mut self, place: Place, line: Option<&[u8]>) -> ControlFlow<Stop> {
        let Some(bytes) = line else {
            self.not_whole.insert(NW::LinesNotRead);
            self.listed_any |= self.listing;
            self.advance(place);
            return Continue(());
        };
        if self.listing || decode::keyed(bytes) {
            match decode::line(bytes) {
                Err(why) => return Break(Stop::Schema(why)),
                Ok(Line::Exec { seq, start, .. }) => {
                    self.step_exec(seq, *start, bytes.len() + 1)?
                }
                Ok(Line::File { kind, seq, event }) if self.listing => {
                    self.step_file(kind, seq, event.map(|b| *b), bytes.len() + 1)?;
                }
                Ok(line @ (Line::Marker | Line::Unreadable)) => {
                    self.listed_any |= self.listing;
                    self.not_whole.insert(NW::LinesNotRead);
                    if matches!(line, Line::Marker) {
                        self.pending_markers += u64::from(self.listing);
                    }
                }
                Ok(Line::Other | Line::File { .. }) => self.listed_any |= self.listing,
            }
        }
        self.advance(place);
        Continue(())
    }

    fn step_exec(&mut self, seq: u64, start: ProcessStart, raw_len: usize) -> ControlFlow<Stop> {
        if seq <= self.last_exec_seq {
            return Break(Stop::Restart);
        }
        let class = self.tree.classify_exec(&start);
        if matches!(class, ExecClass::Ambiguous) {
            return Break(Stop::Ambiguous);
        }
        if self.listing {
            let over = match class {
                ExecClass::Descendant => {
                    self.events.len() >= self.limit || self.bytes_used >= self.bytes_limit
                }
                ExecClass::TargetImage(_) => self.bytes_used >= self.bytes_limit,
                _ => false,
            };
            if over {
                return Break(Stop::Limit);
            }
            self.listed_any = true;
        }
        self.note_gap(seq - self.last_exec_seq - 1, NW::ProgramStartsLost);
        self.last_exec_seq = seq;
        if matches!(class, ExecClass::NotKnown | ExecClass::TargetImage(None))
            || (matches!(class, ExecClass::Descendant) && start.who.pid_version.is_none())
        {
            self.not_whole.insert(NW::MembershipNotKnown);
        }
        if self.listing && matches!(class, ExecClass::TargetImage(_) | ExecClass::Descendant) {
            self.bytes_used += raw_len;
        }
        if let Some(ev) = self.tree.apply_exec(start, class, self.listing) {
            self.events.push(ev);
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
        let in_tree = event.as_ref().map(|f| self.tree.file_in_tree(f));
        if in_tree == Some(Some(true))
            && (self.events.len() >= self.limit || self.bytes_used >= self.bytes_limit)
        {
            return Break(Stop::Limit);
        }
        self.listed_any = true;
        if let Some(s) = seq {
            if let Some(prev) = self.last_file_seq[kind] {
                self.note_gap(s - prev - 1, NW::FileEventsLost);
            }
            self.last_file_seq[kind] = Some(s);
        }
        match (event, in_tree) {
            (Some(f), Some(Some(true))) => {
                self.events
                    .push(matches::event(&Evidence::File(f), Some(self.run)));
                self.bytes_used += raw_len;
            }
            (Some(_), Some(None)) => {
                self.not_whole.insert(NW::MembershipNotKnown);
            }
            (Some(_), _) => {}
            (None, _) => {
                self.not_whole.insert(NW::LinesNotRead);
            }
        }
        Continue(())
    }

    fn note_gap(&mut self, gap: u64, reason: NW) {
        let markers = gap.min(self.pending_markers);
        self.pending_markers -= markers;
        if gap > markers {
            self.not_whole.insert(reason);
        }
    }

    fn advance(&mut self, place: Place) {
        if self.listing || self.after == Some(place) {
            self.listing = true;
            self.last_place = place;
        }
    }

    fn walk_segment(
        &mut self,
        log: &[LogFile],
        first_file: usize,
        first_offset: u64,
        deadline: Option<Instant>,
    ) -> Result<(Option<Stop>, u64), Failure> {
        let (mut from, mut current_at) = (first_offset, log[first_file].key.at);
        for k in first_file..log.len() {
            if log[k].key.run != self.run {
                return Ok((Some(Stop::Restart), current_at));
            }
            if ancestors::late(deadline) {
                return Ok((Some(Stop::Time), current_at));
            }
            let (at, inode) = (log[k].key.at, log[k].inode);
            current_at = at;
            let len = || Ok(log[k].handle()?.metadata()?.len());
            let ended = files::walk_file(log, k, from, None, len, |offset, line| {
                if ancestors::late(deadline) {
                    return Break(Stop::Time);
                }
                if k == first_file && offset == first_offset {
                    return Continue(());
                }
                self.step(
                    Place {
                        run: self.run,
                        at,
                        inode,
                        offset,
                    },
                    line,
                )
            })
            .map_err(|e| Failure::Log(format!("{} in the event level's log: {e}", log[k].name)))?;
            from = match ended {
                Ended::Stopped(reason) => return Ok((Some(reason), current_at)),
                Ended::Joined { joined, next, .. } => match joined {
                    Joined::Line { tail, .. } => tail,
                    Joined::Long { tail, .. } => {
                        self.not_whole.insert(NW::LinesNotRead);
                        tail
                    }
                    Joined::Waiting { .. } => {
                        if next.over {
                            self.not_whole.insert(NW::LinesNotRead);
                        }
                        0
                    }
                },
                Ended::Cut => {
                    self.not_whole.insert(NW::LinesNotRead);
                    0
                }
                Ended::End(_) | Ended::Bound(_) => 0,
            };
        }
        Ok((None, current_at))
    }

    fn finish(
        mut self,
        snap: &Snapshot,
        first_at: u64,
        ancestry: ancestors::Ancestry,
        args: &HistoryArgs,
        now: i64,
        (stop_reason, current_at): (Option<Stop>, u64),
    ) -> Result<v1::History, Failure> {
        let cut = match stop_reason {
            Some(Stop::Schema(why)) => return Err(Failure::Log(why)),
            Some(Stop::Ambiguous) => return Ok(empty_answer(args, now, Empty::ProcessAmbiguous)),
            Some(Stop::Restart) => {
                self.not_whole.insert(NW::CollectorRestarted);
                None
            }
            Some(Stop::Limit) => Some(Cut::Limit),
            Some(Stop::Time) => Some(Cut::TimeLimit),
            None => None,
        };
        if self.after.is_some()
            && (!self.listing || (cut == Some(Cut::TimeLimit) && !self.listed_any))
        {
            return match cut {
                Some(Cut::TimeLimit) => Ok(empty_answer(args, now, Empty::NotReadInTime)),
                _ => Err(Failure::Place),
            };
        }
        let upper = match cut {
            Some(_) => self.last_place.at,
            None if matches!(stop_reason, Some(Stop::Restart)) => current_at,
            None => u64::MAX,
        };
        if snap
            .removed
            .range((self.run, first_at.saturating_add(1))..=(self.run, upper))
            .next()
            .is_some()
        {
            self.not_whole.insert(NW::LogFilesRemoved);
        }
        Ok(v1::History {
            format: FORMAT,
            answered_at: now,
            after: args.after.as_ref().map(|(s, _)| s.clone()),
            process: self.tree.images,
            ancestors: ancestry
                .chain
                .into_iter()
                .map(|s| program_start(s, self.run))
                .collect(),
            ancestors_cause: Some(value_of::<v1::AncestorsCause>(ancestry.cause.word())),
            events: self.events,
            not_whole: self.not_whole.into_iter().map(|r| r as i32).collect(),
            continue_after: cut.map(|_| self.last_place.to_string()),
            cut: cut.map(|c| c as i32),
            empty_reason: None,
        })
    }
}

/// Pass 2: walks forward from `located`'s first recorded image within its collector segment.
fn forward(
    snap: &Snapshot,
    located: Located,
    args: &HistoryArgs,
    now: i64,
    (limit, bytes_limit, deadline): (usize, usize, Option<Instant>),
) -> Result<v1::History, Failure> {
    let Some(first_ver) = located.first_start.who.pid_version else {
        return Ok(empty_answer(args, now, Empty::ProcessAmbiguous));
    };
    let run = located.run;
    let after = match &args.after {
        None => None,
        Some((_, p)) if p.run != run => return Err(Failure::Place),
        Some((_, p)) => Some(*p),
    };
    let started = match args.target {
        Target::PidStarted { started, .. } => Some(started),
        Target::Instance(_) => located
            .first_start
            .who
            .started
            .as_deref()
            .and_then(ancestors::micros_of),
    };
    let mut not_whole = BTreeSet::new();
    if !snap.collects_files {
        not_whole.insert(NW::FileEventsNotCollected);
    }
    if located.earlier_images_not_known {
        not_whole.insert(NW::EarlierImagesNotKnown);
    }
    if located
        .segment_first_micros
        .zip(started)
        .is_none_or(|(seg, st)| seg > st)
    {
        not_whole.insert(NW::LogBeginsAfterStart);
    }
    let f0 = &snap.files[located.file];
    let first_place = Place {
        run,
        at: f0.key.at,
        inode: f0.inode,
        offset: located.offset,
    };
    let pid = located.first_start.pid;
    let mut state = Forward {
        run,
        limit,
        bytes_limit,
        tree: Tree {
            run,
            target_pid: pid,
            target_started: started,
            latest_target_version: first_ver,
            members: HashSet::from([(pid, first_ver)]),
            member_pids: HashSet::from([pid]),
            images: vec![program_start(located.first_start, run)],
        },
        events: Vec::new(),
        bytes_used: 0,
        last_exec_seq: located.seq,
        last_file_seq: [None; FILE_KINDS.len()],
        pending_markers: 0,
        not_whole,
        after,
        listing: after.is_none_or(|p| p == first_place),
        listed_any: false,
        last_place: first_place,
    };
    let stop = state.walk_segment(&snap.files, located.file, located.offset, deadline)?;
    state.finish(snap, f0.key.at, located.ancestry, args, now, stop)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExecClass {
    TargetImage(Option<i64>),
    Descendant,
    Outside,
    NotKnown,
    Ambiguous,
}

struct Tree {
    run: u64,
    target_pid: i64,
    target_started: Option<i64>,
    latest_target_version: i64,
    members: HashSet<(i64, i64)>,
    member_pids: HashSet<i64>,
    images: Vec<v1::ProgramStart>,
}

impl Tree {
    fn classify_exec(&self, start: &ProcessStart) -> ExecClass {
        let who = &start.who;
        if start.pid == self.target_pid
            && who.instigator.pid == Some(self.target_pid)
            && who.instigator.pid_version == Some(self.latest_target_version)
        {
            if let (Some(a), Some(b)) = (
                self.target_started,
                who.started.as_deref().and_then(ancestors::micros_of),
            ) && a != b
            {
                return ExecClass::Ambiguous;
            }
            return match who.pid_version {
                Some(v) if v > self.latest_target_version => ExecClass::TargetImage(Some(v)),
                None => ExecClass::TargetImage(None),
                Some(_) => ExecClass::NotKnown,
            };
        }
        let by_parent = who
            .parent
            .pid
            .zip(who.parent.pid_version)
            .map(|k| self.members.contains(&k));
        let by_exec = if !self.member_pids.contains(&start.pid) {
            Some(false)
        } else if let (Some(ip), Some(iv)) = (who.instigator.pid, who.instigator.pid_version) {
            if ip == start.pid && self.members.contains(&(ip, iv)) {
                who.pid_version
                    .map_or(Some(true), |v| (v > iv).then_some(true))
            } else {
                Some(false)
            }
        } else {
            None
        };
        match (by_parent, by_exec) {
            (Some(true), _) | (_, Some(true)) => ExecClass::Descendant,
            (Some(false), Some(false)) => ExecClass::Outside,
            _ => ExecClass::NotKnown,
        }
    }

    fn apply_exec(
        &mut self,
        start: ProcessStart,
        class: ExecClass,
        emit: bool,
    ) -> Option<v1::Event> {
        match class {
            ExecClass::TargetImage(ver) => {
                if let Some(v) = ver {
                    self.members.insert((self.target_pid, v));
                    self.latest_target_version = v;
                }
                self.target_started = self
                    .target_started
                    .or_else(|| start.who.started.as_deref().and_then(ancestors::micros_of));
                self.images.push(program_start(start, self.run));
                None
            }
            ExecClass::Descendant => {
                if let Some(v) = start.who.pid_version {
                    self.members.insert((start.pid, v));
                    self.member_pids.insert(start.pid);
                }
                emit.then(|| matches::event(&Evidence::Start(start), Some(self.run)))
            }
            _ => None,
        }
    }

    fn file_in_tree(&self, f: &FileEvent) -> Option<bool> {
        f.instigator
            .pid
            .zip(f.instigator.pid_version)
            .map(|k| self.members.contains(&k))
    }
}

#[cfg(test)]
mod tests;
