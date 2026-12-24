//! `immunity history --path`: every file event of the log about one path or about something beneath
//! it, each with who did it.
//!
//! The question is not about one process, so the whole log is read, across runs of the collector,
//! and the newest file first: when a stop cuts the answer, what is kept is the latest. Of a file
//! the time ran out in, nothing is kept, as what was left unread of it is later than what was read.

use super::{Cut, Empty, FORMAT, Gap, NEVER_RECORDED, Snapshot, Stop, empty_answer, walk_segment};
use crate::contract::v1;
use crate::event_log::decode::{self, Line};
use crate::event_log::files::{self, LogFile};
use crate::event_log::types::FileEvent;
use crate::event_log::{CONNECTION_AT, FILE_KINDS};
use crate::events::{Evidence, LINKED};
use crate::matches;
use std::collections::{BTreeSet, VecDeque};
use std::ops::Bound::{Excluded, Unbounded};
use std::ops::ControlFlow::{self, Break, Continue};
use std::os::unix::fs::FileExt;
use std::time::Instant;

/// Whether `path` is `asked` or beneath it, as text. `asked` has no closing slash, so it is empty
/// for `/`; an event that names no file has an empty path.
fn within(asked: &str, path: &str) -> bool {
    path.strip_prefix(asked)
        .is_some_and(|rest| rest.starts_with('/') || (rest.is_empty() && !path.is_empty()))
}

/// `path` through the link at the top of every Mac when it is in one of the folders `LINKED`, as a
/// person and a finding write it: `/etc/x` for `/private/etc/x`. Any other path as it is.
fn through_link(path: &str) -> &str {
    let linked = |l: &&str| within(l.trim_end_matches('/'), path);
    match LINKED.iter().any(linked) {
        true => &path["/private".len()..],
        false => path,
    }
}

/// Whether an event about `path` is asked for, whichever side of such a link either is written on.
fn asked_for(asked: &str, path: &str) -> bool {
    within(asked, path) || within(through_link(asked), through_link(path))
}

/// What a file says of losses, in the order of its lines.
enum Mark {
    /// The filter's marker for a message it could not read.
    Marker,
    /// File events of one kind with no number missing between them.
    Numbers { kind: usize, from: u64, to: u64 },
}

/// What one log file gave.
struct FileRead {
    key: files::Key,
    /// The latest events asked for, each with the bytes of its line, as many as there is room for.
    kept: VecDeque<(FileEvent, usize)>,
    bytes: usize,
    /// How many events and how many bytes of lines the later files left room for.
    room: (usize, usize),
    /// An event was let go for want of room.
    full: bool,
    marks: Vec<Mark>,
    /// Where in `marks` the numbers of each kind go on.
    open: [Option<usize>; FILE_KINDS.len()],
    lines_not_read: bool,
}

impl FileRead {
    fn step(&mut self, line: Option<&[u8]>, asked: &str) -> ControlFlow<Stop> {
        let Some(bytes) = line else {
            self.lines_not_read = true;
            return Continue(());
        };
        // A program start is no part of the answer.
        if decode::keyed(bytes) {
            return Continue(());
        }
        match decode::line(bytes) {
            Err(why) => return Break(Stop::Schema(why)),
            // A connection names no path.
            Ok(Line::File { kind, .. }) if kind == CONNECTION_AT => {}
            Ok(Line::File { kind, seq, event }) => {
                if let Some(seq) = seq {
                    self.number(kind, seq);
                }
                match event {
                    None => self.lines_not_read = true,
                    Some(e)
                        if asked_for(asked, &e.path)
                            || e.source.as_deref().is_some_and(|s| asked_for(asked, s)) =>
                    {
                        self.keep(*e, bytes.len() + 1);
                    }
                    Some(_) => {}
                }
            }
            Ok(Line::Marker) => {
                self.lines_not_read = true;
                self.marks.push(Mark::Marker);
            }
            Ok(Line::Unreadable) => self.lines_not_read = true,
            Ok(_) => {}
        }
        Continue(())
    }

    fn number(&mut self, kind: usize, seq: u64) {
        if let Some(Mark::Numbers { to, .. }) = self.open[kind].map(|i| &mut self.marks[i])
            && to.checked_add(1) == Some(seq)
        {
            *to = seq;
            return;
        }
        self.open[kind] = Some(self.marks.len());
        self.marks.push(Mark::Numbers {
            kind,
            from: seq,
            to: seq,
        });
    }

    /// Takes an event and lets the earliest go while the later ones fill the room without them.
    fn keep(&mut self, event: FileEvent, bytes: usize) {
        self.kept.push_back((event, bytes));
        self.bytes += bytes;
        while let Some((_, first)) = self.kept.front()
            && (self.kept.len() > self.room.0 || self.bytes - first >= self.room.1)
        {
            self.bytes -= first;
            self.kept.pop_front();
            self.full = true;
        }
    }
}

/// Whether the first line of `log[k]` is the end of one the file before it began, which the reading
/// of that file joins (`files::walk_file`).
fn begins_inside_a_line(log: &[LogFile], k: usize) -> std::io::Result<bool> {
    let Some(before) = k.checked_sub(1) else {
        return Ok(false);
    };
    if !log[before].over || files::next_of(log, before).is_none() {
        return Ok(false);
    }
    let file = log[before].handle()?;
    let Some(at) = file.metadata()?.len().checked_sub(1) else {
        return Ok(false);
    };
    let mut last = [0];
    file.read_exact_at(&mut last, at)?;
    Ok(last != *b"\n")
}

/// The losses the files read tell of, from the earliest. A jump in the numbers after a marker is
/// the marker's line, told as a line not read.
fn losses(read: &[FileRead]) -> BTreeSet<Gap> {
    let mut gaps = BTreeSet::new();
    let none = [None; FILE_KINDS.len()];
    let (mut last, mut markers, mut run) = (none, 0, None);
    for file in read {
        if file.lines_not_read {
            gaps.insert(Gap::LinesNotRead);
        }
        if run.replace(file.key.run).is_some_and(|r| r != file.key.run) {
            gaps.insert(Gap::CollectorRestarted);
            (last, markers) = (none, 0);
        }
        for mark in &file.marks {
            let Mark::Numbers { kind, from, to } = *mark else {
                markers += 1;
                continue;
            };
            match last[kind] {
                Some(l) if from <= l => {
                    gaps.insert(Gap::CollectorRestarted);
                    (last, markers) = (none, 0);
                }
                Some(l) => {
                    let lost = from - l - 1;
                    let told = lost.min(markers);
                    markers -= told;
                    if lost > told {
                        gaps.insert(Gap::FileEventsLost);
                    }
                }
                None => {}
            }
            last[kind] = Some(to);
        }
    }
    gaps
}

/// Reads the file events about `asked` or something beneath it.
pub(super) fn read(
    asked: &str,
    (log, removed, collects_files): &Snapshot,
    now: i64,
    (limit, bytes_limit): (usize, usize),
    deadline: Option<Instant>,
) -> Result<v1::History, String> {
    let asked = asked.trim_end_matches('/');
    let mut read: Vec<FileRead> = Vec::new();
    let (mut room, mut cut) = ((limit, bytes_limit), None);
    for (k, f) in log.iter().enumerate().rev() {
        let inside = begins_inside_a_line(log, k)
            .map_err(|e| format!("{} in the event level's log: {e}", f.name))?;
        let mut file = FileRead {
            key: f.key,
            kept: VecDeque::new(),
            bytes: 0,
            room,
            full: false,
            marks: Vec::new(),
            open: [None; FILE_KINDS.len()],
            lines_not_read: false,
        };
        let from = (k, inside.then_some(0));
        let whole = Some((k, None));
        let (stop, ..) = walk_segment(log, f.key.run, from, whole, deadline, |line| {
            file.step(line, asked)
        })?;
        match stop {
            Some(Stop::Schema(why)) => return Err(why),
            Some(_) => {
                cut = Some(Cut::TimeLimit);
                break;
            }
            None => {}
        }
        room.0 -= file.kept.len();
        room.1 = room.1.saturating_sub(file.bytes);
        let full = file.full;
        read.push(file);
        if full {
            cut = Some(Cut::Limit);
            break;
        }
    }
    read.reverse();
    let found = read.iter().any(|f| !f.kept.is_empty());
    if !found && cut.is_some() {
        return Ok(empty_answer(now, Empty::NotReadInTime));
    }
    let mut gaps = losses(&read);
    if !collects_files {
        gaps.insert(Gap::FileEventsNotCollected);
    }
    // The log lets its oldest files go every day: one is missing only past the first one read.
    if let Some(first) = read.first().map(|f| (f.key.run, f.key.at))
        && removed.range((Excluded(first), Unbounded)).next().is_some()
    {
        gaps.insert(Gap::LogFilesRemoved);
    }
    let mut events = Vec::new();
    for FileRead { key, kept, .. } in read {
        events.extend(
            kept.into_iter().map(|(e, _)| {
                matches::event(&Evidence::File(e), Some(key.run), &Default::default())
            }),
        );
    }
    Ok(v1::History {
        format: FORMAT,
        answered_at: now,
        events,
        gaps: gaps.into_iter().map(|g| g as i32).collect(),
        cut: cut.map(|c| c as i32),
        empty_reason: (!found).then_some(Empty::PathNotInLog as i32),
        not_recorded: NEVER_RECORDED.map(|n| n as i32).to_vec(),
        ..Default::default()
    })
}
