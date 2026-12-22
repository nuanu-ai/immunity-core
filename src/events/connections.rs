//! The connections as events: the second folder of the log, which a writer outside this repository
//! fills (`docs/event-level.md`), read in the order of time with the collector's own lines so that
//! each connection meets the memory of processes and the sequences where it happened.
//!
//! How far each of its files was read is a row of `event_file`, as for the log's. The numbering,
//! the counts and what was not collected are one value in `meta`, a table every store has, so the
//! store's format stays.

use super::evaluate::{Into, count_seq};
use super::reader::FileAt;
use super::{DAY, HOUR, RUNNING};
use crate::event_log::decode::{ConnectionLine, connection_line};
use crate::event_log::files::{
    At, CONNECTIONS, CONNECTIONS_PREFIX, LogFile, Next, head_of, list_of, next_line, unread,
};
use crate::sigma::Subject;
use rusqlite::{Connection as Store, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::BufReader;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// The key in `meta` under which `Connections` is kept.
const KEY: &str = "event_level_connections";
/// How long, in milliseconds, a connection waits for the collector's log to pass its time, since
/// the start of its process may still be on its way there: the time after which the level says
/// itself that nothing arrives.
const WAIT: i64 = super::collector::COLLECTOR_SILENT_AFTER * 1_000;

pub(crate) const NO_FOLDER: &str = "nothing on this Mac writes connections as events";
const NO_LINE: &str = "no line of connections has been read yet";
const UNREAD: &str = "the folder of connections could not be read";
const NOT_RUNNING: &str = "the event level does not run, and a connection is read beside it";

/// What the lines of a span came to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Counts {
    pub read: i64,
    pub lost: i64,
    pub unknown_losses: i64,
    pub unreadable: i64,
    pub without_start: i64,
    pub not_judged: i64,
}

impl Counts {
    fn all(&mut self) -> [&mut i64; 6] {
        [
            &mut self.read,
            &mut self.lost,
            &mut self.unknown_losses,
            &mut self.unreadable,
            &mut self.without_start,
            &mut self.not_judged,
        ]
    }

    fn add(&mut self, mut other: Counts) {
        for (n, more) in self.all().into_iter().zip(other.all()) {
            *n += *more;
        }
    }

    /// Nothing was lost or unreadable.
    pub fn whole(&self) -> bool {
        self.lost + self.unknown_losses + self.unreadable == 0
    }
}

/// Where the reading of connections stands, a part of the reader's frontier, and what it told.
/// Times of lines are in seconds.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Connections {
    /// Why the latest look found no folder to read; `None` when it did.
    pub why: Option<String>,
    run: Option<u64>,
    last_seq: Option<u64>,
    /// The time of the latest line read, and of the first.
    pub last_at: Option<i64>,
    pub since: Option<i64>,
    /// The latest span nothing was written in, from the last line before it to the first after.
    pub gap: Option<(i64, i64)>,
    /// Counted since the latest full check read the log, its own reading included.
    pub check: Counts,
    /// By the hour of the reading, over the last day.
    hours: BTreeMap<i64, Counts>,
}

impl Connections {
    /// Why connections are not collected as events, `None` when they are: the level runs, the
    /// folder is there and a line of it was read.
    pub fn not_collected(&self, state: &str) -> Option<String> {
        if let Some(why) = &self.why {
            return Some(why.clone());
        }
        match self.since {
            None => Some(NO_LINE.to_string()),
            Some(_) if state != RUNNING => Some(NOT_RUNNING.to_string()),
            Some(_) => None,
        }
    }

    /// The counts of the last day, in whole hours.
    pub fn last_day(&self, now: i64) -> Counts {
        let mut sum = Counts::default();
        for (_, c) in self.hours.range((now - DAY) / HOUR..) {
            sum.add(*c);
        }
        sum
    }

    fn count(&mut self, now: i64, c: Counts) {
        self.check.add(c);
        self.hours.entry(now / HOUR).or_default().add(c);
        self.hours.retain(|h, _| *h >= (now - DAY) / HOUR);
    }

    /// Takes in what the latest look at the folder came to. Without a folder no loss stands: what
    /// was lost is then what this Mac does not collect.
    pub(super) fn looked(&mut self, why: Option<&str>) {
        self.why = why.map(str::to_string);
        if why == Some(NO_FOLDER) {
            self.check = Counts::default();
        }
    }

    /// Takes in a line's number and time. A writer that started, or a number that fell back, is a
    /// loss of unknown size from the last line before it, unless nothing was read before.
    fn line(&mut self, run: u64, started: bool, seq: u64, at: i64, c: &mut Counts) {
        if (started && self.since.is_some()) || self.run.is_some_and(|r| r != run) {
            c.unknown_losses += 1;
        } else if !started {
            count_seq(
                seq,
                &mut self.last_seq,
                (&mut c.lost, &mut c.unknown_losses),
                &mut 0,
            );
        }
        if c.unknown_losses > 0
            && let Some(from) = self.last_at
        {
            self.gap = Some((from, at));
        }
        (self.run, self.last_seq) = (Some(run), Some(seq));
        self.since.get_or_insert(at);
        self.last_at = Some(at);
    }
}

pub(super) fn stored(conn: &Store) -> rusqlite::Result<Connections> {
    let value: Option<String> = conn
        .query_row("SELECT value FROM meta WHERE key = ?1", [KEY], |r| r.get(0))
        .optional()?;
    // A value no build wrote is no reading: nothing is claimed as collected.
    let read = value.and_then(|v| serde_json::from_str(&v).ok());
    Ok(read.unwrap_or_else(|| Connections {
        why: Some(NO_FOLDER.to_string()),
        ..Connections::default()
    }))
}

pub(super) fn put(tx: &Transaction, c: &Connections) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM meta WHERE key = ?1", [KEY])?;
    tx.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2)",
        params![KEY, serde_json::json!(c).to_string()],
    )?;
    Ok(())
}

/// The files of the connections' folder under `root`; or why there are none, in the core's words,
/// and whether the folder is there and could not be read, so that nothing is known of its files.
pub(super) fn look(root: &Path) -> Result<Vec<LogFile>, (&'static str, bool)> {
    match list_of(&root.join(CONNECTIONS), CONNECTIONS_PREFIX) {
        Ok((files, _)) => Ok(files),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err((NO_FOLDER, false)),
        Err(_) => Err((UNREAD, true)),
    }
}

/// Whether a line of the folder may wait to be read.
pub(super) fn waiting(files: &[LogFile], places: &BTreeMap<String, FileAt>) -> bool {
    let place = |f: &LogFile| places.get(&f.name).map(|p| (p.inode, p.offset));
    files.iter().any(|f| unread(f, place(f)))
}

/// The lines of the folder from where the store says they were read, one ahead of what is taken.
pub(super) struct Feed<'a> {
    pub(super) state: &'a mut Connections,
    files: &'a [LogFile],
    places: &'a BTreeMap<String, FileAt>,
    open: Option<BufReader<At<'a>>>,
    /// The next line, when it was read and is not yet taken: its length and what it holds.
    next: Option<(u64, Vec<u8>, ConnectionLine)>,
    /// How far each file was read, for the frontier.
    pub(super) read: BTreeMap<String, FileAt>,
    /// The file now read, by its place in `files`, its first bytes, and where `next` begins.
    k: usize,
    head: Vec<u8>,
    at: u64,
}

impl<'a> Feed<'a> {
    pub(super) fn new(
        state: &'a mut Connections,
        files: &'a [LogFile],
        places: &'a BTreeMap<String, FileAt>,
    ) -> Feed<'a> {
        Feed {
            state,
            files,
            places,
            open: None,
            next: None,
            read: BTreeMap::new(),
            k: 0,
            head: Vec::new(),
            at: 0,
        }
    }

    /// The place reached in the file now read. `ended` when no line of it is left.
    fn reached(&mut self, ended: bool) {
        let f = &self.files[self.k];
        let at = FileAt::of(f.inode, &self.head, self.at, ended);
        self.read.insert(f.name.clone(), at);
    }

    /// Reads the next line when none is held. A file of the folder that cannot be read stops the
    /// connections, said in the state, and never the level.
    fn fill(&mut self, into: &mut Into) {
        while self.next.is_none() && self.k < self.files.len() {
            if self.fill_from(into).is_err() {
                self.state.why = Some(UNREAD.to_string());
                self.k = self.files.len();
            }
        }
    }

    fn fill_from(&mut self, into: &mut Into) -> std::io::Result<()> {
        let f = &self.files[self.k];
        let file = f.handle()?;
        if self.open.is_none() {
            let len = file.metadata()?.len();
            self.head = head_of(file, len)?;
            let held = self.places.get(&f.name);
            let goes_on = held.filter(|h| h.goes_on(f.inode, &self.head, len));
            if let Some(h) = held.filter(|_| goes_on.is_none()) {
                into.batch.lets_go(&f.name, !h.ended, false);
            }
            self.at = goes_on.map_or(0, |h| h.offset);
            self.open = Some(BufReader::new(At { file, pos: self.at }));
        }
        let mut buf = Vec::new();
        match next_line(self.open.as_mut().expect("opened above"), &mut buf)? {
            Next::Line(n) => {
                buf.pop();
                let line = connection_line(&buf);
                self.next = Some((n as u64, buf, line));
            }
            Next::Long(n) => self.next = Some((n as u64, Vec::new(), ConnectionLine::Unreadable)),
            // The writer puts whole lines in a file and goes on in the next: a piece of a line at
            // the end of one that is over is a line that could not be read.
            Next::End if f.over => {
                let left = file.metadata()?.size().saturating_sub(self.at);
                if left > 0 {
                    self.next = Some((left, Vec::new(), ConnectionLine::Unreadable));
                } else {
                    self.reached(true);
                    self.open = None;
                    self.k += 1;
                }
            }
            Next::End => self.k = self.files.len(),
        }
        Ok(())
    }
}

/// Judges every connection up to the time `upto`, in milliseconds, until the budget. `Ok(false)`
/// when lines up to it are left. `at` is where the collector's file stands and `line` its next
/// line, which the memory of processes is brought to before the first connection.
pub(super) fn feed(into: &mut Into, upto: i64, at: u64, line: &[u8]) -> std::io::Result<bool> {
    let Some(mut feed) = into.feed.take() else {
        return Ok(true);
    };
    let fed = (|| {
        loop {
            feed.fill(into);
            let due = match &feed.next {
                None => return Ok(true),
                Some((_, _, ConnectionLine::Unreadable)) => true,
                Some((
                    _,
                    _,
                    ConnectionLine::Started { time, .. } | ConnectionLine::Connection { time, .. },
                )) => *time <= upto,
            };
            if !due {
                return Ok(true);
            }
            if into.batch.charge() >= into.budget {
                return Ok(false);
            }
            into.placed(at, line)?;
            let (len, bytes, line) = feed.next.take().expect("seen above");
            let f = &feed.files[feed.k];
            let (name, inode, begins) = (f.name.as_str().into(), f.inode, feed.at);
            let run = f.key.run;
            feed.at += len;
            feed.reached(false);
            into.batch.bytes += len;
            let own = (
                std::mem::replace(&mut into.file, name),
                std::mem::replace(&mut into.inode, inode),
            );
            let judged = judge(into, feed.state, run, begins, &bytes, line);
            (into.file, into.inode) = own;
            judged?;
        }
    })();
    into.feed = Some(feed);
    fed
}

/// Until when connections are judged once the collector's log is read to its end: to the latest
/// time read of it, and past the wait whatever it holds.
pub(super) fn settled(into: &Into) -> i64 {
    (*into.passed).max(into.now * 1_000 - WAIT)
}

fn judge(
    into: &mut Into,
    state: &mut Connections,
    run: u64,
    begins: u64,
    bytes: &[u8],
    line: ConnectionLine,
) -> std::io::Result<()> {
    let mut c = Counts::default();
    let mut lost = true;
    match line {
        ConnectionLine::Unreadable => c.unreadable = 1,
        ConnectionLine::Started { seq, time } => {
            state.line(run, true, seq, time / 1_000, &mut c);
            lost = !c.whole();
        }
        ConnectionLine::Connection { seq, time, event } => {
            state.line(run, false, seq, time / 1_000, &mut c);
            c.unreadable = i64::from(event.is_none());
            lost = !c.whole();
            if let Some(mut e) = event {
                c.read = 1;
                let joined = into.parents.join(into.root, &mut e);
                c.without_start = i64::from(!joined.map_err(std::io::Error::other)?);
                into.seq.beside(time);
                let judged = into.rules.judge(&*e);
                c.not_judged = i64::from(!judged.not_judged.is_empty());
                into.add(judged, Subject::File(&e), begins, bytes, None);
            }
        }
    }
    // A step of a sequence may be in what was lost.
    if let Some(w) = into
        .window
        .filter(|_| lost && into.rules.sequences_connect())
    {
        into.seq.unreadable(w);
    }
    state.count(into.now, c);
    Ok(())
}
