//! One file of the log read line by line: each line judged, its parent placed and its number
//! counted, and the walk that builds the memory of processes.

use super::arrivals::Arrivals;
use super::level::KindCollected;
use super::reader::{Batch, FileAt};
use super::records::{LineAt, line_hash};
use super::{CONNECTIONS_ENDED, CONNECTIONS_GIVEN};
use crate::event_log::decode::{Line, filled_file, filled_start, line, second_of};
use crate::event_log::files::{
    At, Ended, HEAD, Joined, LogFile, Next, head_of, join_line, next_line, walk_file,
};
use crate::event_log::types::ProcessStart;
use crate::event_log::{CONNECTION_AT, FILE_KINDS, Keeps};
use crate::sigma::{Judgement, Kind, Rules, Subject};
use std::io::{BufRead, BufReader};
use std::ops::ControlFlow;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;

enum Stop {
    Io(std::io::Error),
    Schema(String),
}

/// Why a log file was not read.
pub(super) enum ReadFailed {
    /// The system gave no more of it: why, and its error number when it gave one.
    System(String, Option<i32>),
    /// It holds a line this version cannot read, which stays so however often it is read.
    Line(String),
}

/// A pass that is not written leaves nothing in memory: the memory of processes and the state of
/// the sequences it fed are let go, and built again from the log at the next reading's place
/// (`parents::Table::place`). Called wherever what was read is let go unwritten: a reading that
/// stops (`read_file`), a write not committed (`Reader::forget`) and a look that failed
/// (`Reader::wrote`).
pub(super) fn unwritten(
    parents: &mut crate::parents::Table,
    sequences: &mut crate::sequences::State,
) {
    *parents = crate::parents::Table::default();
    sequences.reset();
}

/// Where a reading puts what it reads: the reader's batch, and the parts of its frontier the
/// lines move on.
pub(super) struct Into<'a> {
    /// The system root the log is under, where a parent's own line is read again.
    pub(super) root: &'a Path,
    pub(super) batch: &'a mut Batch,
    /// The state of the sequences, the window it is built over (`Rules::window`), `None` without
    /// a sequence rule, and the run of the filter the file is of (`Key::run`).
    pub(super) seq: &'a mut crate::sequences::State,
    pub(super) window: Option<i64>,
    pub(super) run: u64,
    /// The inode of the file being read, as opened.
    pub(super) inode: u64,
    pub(super) last_seq: &'a mut Option<u64>,
    pub(super) file_seq: &'a mut [Option<u64>; FILE_KINDS.len()],
    pub(super) fork_seq: &'a mut Option<u64>,
    /// What the lines of the run say of the writer of connections (`Left::connected`).
    pub(super) connected: &'a mut KindCollected,
    /// The run of the filter that the held sequence numbers were last taken in (`Left::last_run`).
    pub(super) last_run: &'a mut Option<u64>,
    /// What the lines say of each of `KEEPS`, taken on line by line, while the reading reads the
    /// file the collector is writing now (`writing`); `None` for any other file.
    pub(super) arrivals: Option<&'a mut Arrivals>,
    /// Markers read whose number in eslogger's numbering no gap has taken in yet.
    pub(super) pending: &'a mut Pending,
    /// The time of the reading: a line whose time cannot be read is taken to be of it.
    pub(super) now: i64,
    pub(super) rules: &'static Rules,
    /// The log file being read, by its name: where each line evaluated is.
    pub(super) file: Arc<str>,
    /// How many bytes of whole lines it reads (`Batch::bytes`) before it stops at a line's end
    /// and writes.
    pub(super) budget: u64,
    /// The memory of processes, which gives each program start read its parent and takes it in.
    pub(super) parents: &'a mut crate::parents::Table,
    /// Where the memory of processes is to be brought before the first whole line of the file
    /// is read; `None` once it was. A file with no whole line to read never moves it, so a reader
    /// with nothing to read never builds it.
    pub(super) place: Option<Placing<'a>>,
}

/// The file a reading reads, as `Table::place` takes it: the files as the latest look listed them,
/// and this one's index among them.
pub(super) struct Placing<'a> {
    pub(super) files: &'a [LogFile],
    pub(super) k: usize,
}

impl Into<'_> {
    /// Brings the memory of processes and the state of the sequences to `from`, where the first
    /// whole line read begins, `line` (empty for a line too long to keep), once. The state is built
    /// over the window before that line's time: what is pending then rests only on the events of
    /// the window (`sequences`). A line with no time gives no window, and every line is walked.
    fn placed(&mut self, from: u64, line: &[u8]) -> std::io::Result<()> {
        let Some(p) = self.place.take() else {
            return Ok(());
        };
        let window = self.window;
        let mut walk = Walk {
            state: self.seq,
            rules: self.rules,
            root: self.root,
            window,
            from: window.and_then(|w| Some(crate::sequences::facts(line).time? - w)),
            connected: self.connected.collected,
        };
        self.parents.place(p.files, p.k, from, &mut walk)
    }

    /// Before a line's number is counted: when the line's file is of a run other than the one
    /// the held numbers were taken in, or that run is not known, counts one restart for program
    /// starts and one for file events whenever anything was read before (the held run is known,
    /// or any number is held), and forgets every held number and pending marker; the held run
    /// is then this file's. Only when nothing at all was read before (no held run and no held
    /// number) does it count nothing. A new run of the filter is a new `eslogger` numbered from
    /// its start, and what passed between the two was not seen, whatever the numbers say, of
    /// either group: a run that wrote only program starts still let file events pass unseen, and
    /// so did the time before a migrated store's first run. A line lost before its head was read
    /// holds no number and does not cross: the next line that carries one does.
    fn cross_run(&mut self) {
        if *self.last_run == Some(self.run) {
            return;
        }
        let had_seq = self.last_seq.take().is_some();
        let mut had_file = false;
        for s in self.file_seq.iter_mut() {
            had_file |= s.take().is_some();
        }
        if self.last_run.is_some() || had_seq || had_file {
            self.batch.tally.unknown_gaps += 1;
            self.batch.file_tally.unknown_gaps += 1;
        }
        // Forks unseen between the two are part of the loss counted with the program starts.
        *self.fork_seq = None;
        *self.pending = Pending::default();
        *self.connected = KindCollected::default();
        *self.last_run = Some(self.run);
    }

    /// A line was lost before its head was read: a shadow of the sequences opens at the next
    /// time read (`sequences::State::lost`).
    fn lost_line(&mut self) {
        if self.window.is_some() {
            self.seq.lost();
        }
    }

    /// The line just taken in could not be read, or its event made out: a shadow of the sequences
    /// opens (`sequences::State::unreadable`).
    fn unread_line(&mut self) {
        if let Some(w) = self.window {
            self.seq.unreadable(w);
        }
    }

    /// A connection was read. With no line before it that told of its writer, the one by which it
    /// came has left the log, and the starts read since were not asked for a sequence with a step
    /// over a connection.
    fn writer_seen(&mut self) {
        if !self.connected.collected && self.connected.why.is_none() {
            self.connected.collected = true;
            self.unread_line();
        }
    }

    /// Takes in which of `KEEPS` one event of `kind`, at `timestamp`, holds the key of (`kept`)
    /// and a value under (`filled`): into what arrives, when this file speaks of it, and into what
    /// the judged lines lacked.
    fn keeps(&mut self, kind: Kind, kept: Keeps, filled: Keeps, timestamp: &str) {
        if let Some(arrivals) = self.arrivals.as_deref_mut() {
            arrivals.line(kind, kept, filled, second_of(timestamp, self.now));
        }
        self.batch.lacked.line(kind, kept, filled);
    }

    /// Takes in what the rules of its kind answered of one event, `Rules::judge` called once per
    /// line where it is read: what the store records, counts and raises comes from this. Its
    /// steps are fed to the sequences, and the event is counted when it is judged in a shadow.
    /// `begins` is where the event's line begins, `line` the line, its newline left out, and
    /// `named` the start time of the process its parent token names, when known.
    fn add(
        &mut self,
        judged: Judgement<'static>,
        subject: Subject,
        begins: u64,
        line: &[u8],
        named: Option<i64>,
    ) {
        let mut taken = crate::sequences::Taken::default();
        if let Some(w) = self.window {
            self.batch.shadowed += i64::from(self.seq.shadowed());
            let (file, inode) = (self.file.clone(), self.inode);
            let mut place = || crate::sequences::Place {
                file: file.clone(),
                inode,
                offset: begins,
                line: line_hash(line).into(),
            };
            taken = (self.seq).steps(w, self.rules, &judged.steps, subject, named, &mut place);
        }
        (self.batch.matched).count_not_judged(&judged, &taken.not_judged, self.rules, subject);
        // The line is hashed and the rest of a row made only for an event that gets one.
        if judged.matched.is_empty() && taken.completed.is_empty() {
            return;
        }
        let at = LineAt {
            file: self.file.to_string(),
            row: 0,
            offset: begins,
        };
        let hash = line_hash(line);
        (self.batch.matched).add(&judged, taken.completed, self.rules, (subject, &at, &hash));
    }
}

/// What an event says beside `KEEPS`: that a writer gives connections where it stands, or not.
fn given(connected: bool) -> Keeps {
    if connected { CONNECTIONS_GIVEN } else { 0 }
}

/// Reads the parent's arguments and signer from the same line.
/// Only the arguments can be kept in a finding's evidence, cut.
fn load_parent_args(root: &Path, s: &mut ProcessStart) -> std::io::Result<()> {
    let token = s.who.parent.clone();
    if let Some(p) = s.parent_seen.as_deref_mut() {
        crate::parents::read_args(root, p, &token).map_err(std::io::Error::other)?;
    }
    Ok(())
}

/// The program of the process macOS holds responsible for `s`: `found`, from its own start in the
/// log, else what macOS says runs now under that pid and pid version. An app open since before the
/// collector started, or longer than the log is kept, has no start there.
fn responsible(s: &ProcessStart, found: Option<Arc<str>>) -> Option<Arc<str>> {
    let token = &s.who.responsible;
    found.or_else(|| crate::processes::program_of(token.pid?, token.pid_version?).map(Arc::from))
}

/// The state of the sequences as a reading moves it over lines it does not evaluate: those
/// between where the memory of processes stands and a reader's place (`parents::Table::place`).
/// Every line is taken in as a reading takes it in (`sequences::State::begin`); the steps of a line
/// are asked only from the time `from` on, the window before the place, and what they complete was
/// recorded by the reading that evaluated the line.
pub(crate) struct Walk<'a> {
    pub(crate) state: &'a mut crate::sequences::State,
    pub(crate) rules: &'static Rules,
    pub(super) root: &'a Path,
    /// The longest `maxspan` and τ (`Rules::window`); `None` without a sequence rule, and then
    /// nothing of the sequences is done.
    pub(crate) window: Option<i64>,
    /// The time from which the steps of a line are asked; `None` for every line.
    pub(super) from: Option<i64>,
    /// Whether a writer gives connections at the line walked. It begins as it is at the place walked
    /// to, and a line that says one came or went sets it. Before the first such line it may have been
    /// otherwise, which that line's shadow covers.
    pub(super) connected: bool,
}

impl<'a> Walk<'a> {
    /// A walk for rules with no sequence rule: it moves nothing but the memory of processes.
    #[cfg(test)]
    pub(crate) fn idle(state: &'a mut crate::sequences::State) -> Walk<'a> {
        Walk {
            state,
            rules: Rules::shipped(),
            root: Path::new("/"),
            window: None,
            from: None,
            connected: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        state: &'a mut crate::sequences::State,
        rules: &'static Rules,
        root: &'a Path,
    ) -> Walk<'a> {
        Walk {
            state,
            rules,
            root,
            window: rules.window(),
            from: None,
            connected: false,
        }
    }

    /// A line that could not be kept or read whole, lost before its head was read.
    fn lost_line(&mut self) {
        if self.window.is_some() {
            self.state.lost();
        }
    }

    /// Takes in the whole line `bytes` at `offset` in the log file `f` of inode `inode`, into the
    /// memory of processes `table` and the state, as `read_from` takes in a line it evaluates.
    fn line(
        &mut self,
        table: &mut crate::parents::Table,
        f: &LogFile,
        inode: u64,
        offset: u64,
        bytes: &[u8],
    ) -> std::io::Result<()> {
        let Some(w) = self.window else {
            table.scanned(offset, bytes);
            return Ok(());
        };
        self.state
            .begin(self.rules, f.key.run, &crate::sequences::facts(bytes));
        // A line before the window is not parsed. A line with no time of its own, which may run
        // its shadow into the window, was taken in by its head (`State::begin`), as every reader
        // takes it. Any other shadow it would open, as a line with a time that cannot be read or a
        // step not judged does, opens at its clock, before the window, and ends before the time of
        // the reader's place, so it covers no line the reader judges. What it would have made
        // pending, or taken, began before the window and can complete nothing after it.
        let before = |c: i64| self.from.is_some_and(|from| c < from);
        if self.state.clock().is_none_or(before) {
            table.scanned(offset, bytes);
            return Ok(());
        }
        let file: Arc<str> = f.name.as_str().into();
        let mut place = || crate::sequences::Place {
            file: file.clone(),
            inode,
            offset,
            line: line_hash(bytes).into(),
        };
        let (rules, state) = (self.rules, &mut *self.state);
        match line(bytes) {
            Ok(Line::Exec { seq, mut start, .. }) => {
                let resolved = table.start(offset, bytes, seq, &start);
                start.parent_seen = Some(Box::new(resolved.parent));
                start.responsible_program = responsible(&start, resolved.responsible);
                start.kept |= given(self.connected);
                let root = self.root;
                let steps = rules
                    .judge_steps_start(&mut start, |s| load_parent_args(root, s))?
                    .steps;
                state.steps(
                    w,
                    rules,
                    &steps,
                    Subject::Start(&start),
                    resolved.named,
                    &mut place,
                );
            }
            Ok(Line::Fork {
                seq: Some(seq),
                fork: Some(f),
            }) => table.fork(bytes, seq, &f),
            Ok(Line::File {
                event: Some(mut e), ..
            }) => {
                if e.connection.is_some() && rules.asks(Kind::Connection, true) {
                    (table.join(self.root, &mut e)).map_err(std::io::Error::other)?;
                }
                e.kept |= given(self.connected);
                let steps = rules.judge_steps(&*e).steps;
                state.steps(w, rules, &steps, Subject::File(&e), None, &mut place);
            }
            Ok(Line::File { event: None, .. } | Line::Started { .. } | Line::Unreadable) => {
                state.unreadable(w)
            }
            Ok(Line::Attached(since)) => {
                self.connected = since.is_some();
                state.unreadable(w)
            }
            _ => {}
        }
        Ok(())
    }
}

/// What a reading of one file from an offset came to.
struct Upto {
    /// The offset after the last whole line read.
    to: u64,
    /// It stopped at its budget, before the end of what the file holds.
    full: bool,
}

/// Judges one whole line `bytes` (its newline left out) that begins at `begins` and took `len`
/// bytes on disk (its newline included).
fn judge_line(into: &mut Into, begins: u64, len: u64, bytes: &[u8]) -> Result<(), Stop> {
    into.batch.bytes += len;
    if into.window.is_some() {
        into.seq
            .begin(into.rules, into.run, &crate::sequences::facts(bytes));
    }
    let parsed = line(bytes).map_err(Stop::Schema)?;
    into.cross_run();
    match parsed {
        Line::Exec {
            seq,
            version: v,
            mut start,
        } => {
            let resolved = into.parents.start(begins, bytes, seq, &start);
            into.batch.parents.count(resolved.parent.found);
            start.parent_seen = Some(Box::new(resolved.parent));
            start.responsible_program = responsible(&start, resolved.responsible);
            start.kept |= given(into.connected.collected);
            let root = into.root;
            let judged = into
                .rules
                .judge_start(&mut start, |s| load_parent_args(root, s))
                .map_err(Stop::Io)?;
            let t = &mut into.batch.tally;
            let counts = (&mut t.lost, &mut t.unknown_gaps);
            count_seq(seq, into.last_seq, counts, (into.pending, START_AT));
            t.starts += 1;
            into.batch.version = v.or(into.batch.version);
            let kind = Kind::Process;
            into.keeps(kind, start.kept, filled_start(&start), &start.timestamp);
            // A finding's evidence keeps the parent's arguments, which no rule may have read: of
            // a start that matched a rule that raises, or that may complete a sequence that does.
            let raises = judged.matched.iter().any(|m| m.meta.raises())
                || into.rules.may_complete_raising(&judged.steps);
            if raises && crate::sigma::unknown::readable(&start) {
                load_parent_args(into.root, &mut start).map_err(Stop::Io)?;
            }
            into.add(
                judged,
                Subject::Start(&start),
                begins,
                bytes,
                resolved.named,
            )
        }
        Line::File { kind, seq, event } => {
            let t = &mut into.batch.file_tally;
            if let Some(seq) = seq {
                let last = &mut into.file_seq[kind];
                // The filter's markers stand for lines of eslogger's, never for a connection.
                let pending = match kind {
                    CONNECTION_AT => &mut Pending::default(),
                    _ => &mut *into.pending,
                };
                let counts = (&mut t.lost, &mut t.unknown_gaps);
                count_seq(seq, last, counts, (pending, kind));
            }
            match event {
                Some(mut e) => {
                    t.files += 1;
                    // A connection's line keeps nothing of `KEEPS`: its process comes of a start.
                    match e.connection {
                        // Its process is looked for only where a rule may ask of it.
                        Some(_) if !into.rules.asks(Kind::Connection, false) => into.writer_seen(),
                        Some(_) => {
                            into.writer_seen();
                            (into.parents.join(into.root, &mut e))
                                .map_err(|e| Stop::Io(std::io::Error::other(e)))?
                        }
                        None => {
                            let kind = Kind::File;
                            into.keeps(kind, e.kept, filled_file(&e), &e.timestamp);
                        }
                    }
                    e.kept |= given(into.connected.collected);
                    let judged = into.rules.judge(&*e);
                    into.add(judged, Subject::File(&e), begins, bytes, None)
                }
                None => {
                    t.unreadable += 1;
                    into.unread_line();
                }
            }
        }
        Line::Fork { seq, fork } => {
            let t = &mut into.batch.tally;
            if let Some(seq) = seq {
                // How many went when their number fell is not known: it counts as one lost, and
                // the restart itself is counted with the program starts.
                let mut fell = 0;
                let counts = (&mut t.forks_lost, &mut fell);
                count_seq(seq, into.fork_seq, counts, (into.pending, FORK_AT));
                t.forks_lost = t.forks_lost.saturating_add(fell);
            }
            match (seq, fork) {
                (Some(seq), Some(f)) => {
                    t.other += 1;
                    into.parents.fork(bytes, seq, &f)
                }
                // Who forked whom is not known, as of one that never came.
                _ => t.forks_lost = t.forks_lost.saturating_add(1),
            }
        }
        Line::Started { seq } => {
            // What passed while no writer ran was not seen, when one was read before.
            if into.file_seq[CONNECTION_AT].replace(seq).is_some() {
                into.batch.file_tally.unknown_gaps += 1;
                into.unread_line();
            }
        }
        Line::Attached(since) => {
            // What passes from when a writer went is not seen, also when another came at once.
            if since.is_none() || into.connected.collected {
                into.batch.file_tally.unknown_gaps += 1;
            }
            // Before one came no step of a sequence over connections was asked, so as at the start
            // of the log, one that began then may be missed.
            into.unread_line();
            *into.connected = KindCollected {
                collected: since.is_some(),
                why: Some(since.map_or(CONNECTIONS_ENDED.to_string(), |t| t.to_string())),
            }
        }
        Line::ConnectionsLost => into.batch.file_tally.unknown_gaps += 1,
        // What was lost by it is counted at the new run that follows (`cross_run`).
        Line::EndedAtBound => into.batch.tally.ended_at_bound += 1,
        Line::Other => into.batch.tally.other += 1,
        Line::Unreadable => {
            into.batch.tally.unreadable += 1;
            into.unread_line();
        }
        Line::Marker => {
            into.batch.tally.unreadable += 1;
            into.pending.count += 1;
        }
    }
    Ok(())
}

/// How many lines of a file are read between two marks of progress: a mark reads the clock, and
/// this many lines take far less than a stall even on a slow Mac.
pub(super) const MARK_EVERY: u64 = 4_096;

/// Marks progress at the first line of a file, `n` 0, and at every `MARK_EVERY`th after it.
fn mark_line(n: u64) {
    if n.is_multiple_of(MARK_EVERY) {
        crate::progress::mark(crate::progress::Place::Step);
    }
}

/// Reads the whole lines of `file` from `from` on, counts them, and evaluates each program
/// start and file event against the rules, until the end, a line still being written, or the
/// budget.
fn read_from(file: &std::fs::File, from: u64, into: &mut Into) -> Result<Upto, Stop> {
    let mut lines = BufReader::new(At { file, pos: from });
    let mut at = from;
    let mut buf = Vec::new();
    let mut lines_read = 0;
    loop {
        mark_line(lines_read);
        lines_read += 1;
        // At the budget, more is left only where a byte is.
        if into.batch.charge() >= into.budget {
            let left = lines.fill_buf().map_err(Stop::Io)?;
            return Ok(Upto {
                to: at,
                full: !left.is_empty(),
            });
        }
        let next = next_line(&mut lines, &mut buf).map_err(Stop::Io)?;
        if !matches!(next, Next::End) {
            into.placed(at, buf.strip_suffix(b"\n").unwrap_or(&buf))
                .map_err(Stop::Io)?;
        }
        let n = match next {
            Next::End => {
                return Ok(Upto {
                    to: at,
                    full: false,
                });
            }
            Next::Long(n) => {
                into.batch.tally.unreadable += 1;
                into.lost_line();
                at += n as u64;
                into.batch.bytes += n as u64;
                continue;
            }
            Next::Line(n) => n,
        };
        let begins = at;
        at += n as u64;
        judge_line(into, begins, n as u64, &buf[..n - 1])?;
    }
}

/// What a reading of one log file came to, and what it took from the next file when a line cut at
/// its end continued there.
pub(super) struct FileRead {
    pub(super) inode: u64,
    pub(super) mtime: i64,
    /// Its first bytes, at most `HEAD`, of those read.
    pub(super) head: Vec<u8>,
    /// Every byte before this was read.
    pub(super) to: u64,
    /// Its length as the reading saw it through its handle.
    pub(super) len: u64,
    /// It stopped at its budget with whole lines left.
    pub(super) more: bool,
    /// A cut line at its end still waits for the next file's first newline.
    pub(super) waiting: bool,
    /// Its hour is over and it was read to its length (`FileAt::ended`).
    pub(super) ended: bool,
    /// The next file, when a cut line at the end of this one took bytes from its start.
    pub(super) next: Option<NextRead>,
}

/// The prefix of the next file consumed by a cut line at the end of the previous file.
pub(super) struct NextRead {
    pub(super) name: String,
    pub(super) inode: u64,
    pub(super) mtime: i64,
    pub(super) head: Vec<u8>,
    pub(super) to: u64,
    /// Its length as the join saw it through its handle.
    pub(super) len: u64,
    pub(super) ended: bool,
}

/// Why the log file `name` was not read, as the system's error `e` says.
fn failed(name: &str, e: &std::io::Error) -> ReadFailed {
    let why = format!("{name} in the event level's log: {e}");
    ReadFailed::System(why, e.raw_os_error())
}

/// Reads one log file as the look listed it, through its handle (`LogFile::file`), on from where
/// `held` says it was read, when it is the same file (`FileAt::goes_on`), else from its start.
/// `next` is the immediately following file of the same run (`next_of`) with its stored place,
/// used to join a line cut at the end of an over file. `over` says that its hour is over
/// (`LogFile::over`).
pub(super) fn read_file(
    f: &LogFile,
    held: Option<&FileAt>,
    next: Option<(&LogFile, Option<&FileAt>)>,
    over: bool,
    into: &mut Into,
) -> Result<FileRead, ReadFailed> {
    let name = f.name.as_str();
    let file = f.handle().map_err(|e| failed(name, &e))?;
    let meta = file.metadata().map_err(|e| failed(name, &e))?;
    let head = head_of(file, meta.len()).map_err(|e| failed(name, &e))?;
    let goes_on = held.is_some_and(|h| h.goes_on(meta.ino(), &head, meta.len()));
    let from = held.filter(|_| goes_on).map_or(0, |h| h.offset);
    // Another file under the name: what was read of the one held and not written is not written
    // against this one, and what it held past its place counts as deleted unread unless it was
    // ended.
    if let Some(h) = held.filter(|_| !goes_on) {
        into.batch.lets_go(name, !h.ended, true);
    }
    into.file = name.into();
    into.inode = meta.ino();
    let stop = match read_from(file, from, into) {
        Ok(upto) => Ok(upto),
        Err(Stop::Io(e)) => Err(failed(name, &e)),
        Err(Stop::Schema(why)) => Err(ReadFailed::Line(why)),
    };
    // A reading that stops is not written.
    let upto = stop.inspect_err(|_| unwritten(into.parents, into.seq))?;
    let mut read = FileRead {
        inode: meta.ino(),
        mtime: meta.mtime(),
        head,
        to: upto.to,
        len: meta.len(),
        more: upto.full,
        waiting: false,
        ended: over && !upto.full,
        next: None,
    };
    // A file that is over is not written to again. rotatelogs moves to the next file at whatever
    // it read from the pipe, so a line can end in the old file without its newline and go on at
    // the start of the next file of the same run: join the two halves and judge them as one line.
    // Without a next file of the same run, or when the next file was already read past its start,
    // the trailing bytes are counted as one line that could not be read.
    if !read.more && read.to < read.len && over {
        let joined = match next {
            Some((g, held_next)) => join_next(f, file, g, held_next, &mut read, into)?,
            None => false,
        };
        if !joined {
            into.batch.tally.unreadable += 1;
            into.batch.bytes += read.len - read.to;
            read.to = read.len;
            // Always tell the state of sequences, even when no whole line was read in this file:
            // a reader already standing in a later file may reuse its table without walking here.
            into.lost_line();
        }
    }
    // The memory of processes stands where this reading left the file, as a scan of it would.
    if into.place.is_none() && read.next.is_none() {
        into.parents.reached(read.to, read.len, into.seq.clock());
    }
    read.head.truncate(read.to.min(HEAD as u64) as usize);
    Ok(read)
}

/// Joins the line cut at the end of the over file `f`, open as `file` and read to `read.to`, with
/// the start of the next file `g`, whose stored place is `held_next`. Reads the end of the one and
/// the start of the other; writes into `read` how far both were read, or that the line still waits
/// for its newline, and brings the memory of processes into `g`. True when the cut line is
/// accounted for, joined or still waiting; false when `g` was already read past its start, and
/// the trailing bytes are then the caller's to count as a line that could not be read.
fn join_next(
    f: &LogFile,
    file: &std::fs::File,
    g: &LogFile,
    held_next: Option<&FileAt>,
    read: &mut FileRead,
    into: &mut Into,
) -> Result<bool, ReadFailed> {
    let (next_file, next_meta, next_head) = open_next(g, into)?;
    let next_goes_on =
        held_next.is_some_and(|h| h.goes_on(next_meta.ino(), &next_head, next_meta.len()));
    let next_started = held_next
        .filter(|_| next_goes_on)
        .is_some_and(|h| h.offset > 0);
    if next_started {
        return Ok(false);
    }
    if let Some(h) = held_next.filter(|_| !next_goes_on) {
        into.batch.lets_go(&g.name, !h.ended, true);
    }
    let mut buf = Vec::new();
    let res = join_line(file, read.to, next_file, &mut buf).map_err(|e| {
        unwritten(into.parents, into.seq);
        failed(&f.name, &e)
    })?;
    let Some((hlen, tail)) = judge_joined(res, &buf, read.to, g.over, &f.name, into)? else {
        read.ended = false;
        read.waiting = true;
        return Ok(true);
    };
    read.to += hlen;
    if into.place.is_none() {
        into.parents.reached(read.to, read.len, into.seq.clock());
        into.parents
            .enter(g.key, &g.name, next_meta.ino(), next_head.clone());
        into.parents
            .reached(tail, next_meta.len(), into.seq.clock());
    }
    read.next = Some(NextRead {
        name: g.name.clone(),
        inode: next_meta.ino(),
        mtime: next_meta.mtime(),
        head: next_head,
        to: tail,
        len: next_meta.len(),
        ended: g.over && tail == next_meta.len(),
    });
    Ok(true)
}

/// Reads the metadata and the first bytes (`head_of`) of the next file `g` through its handle.
/// Writes nothing, but lets go of what `into` holds in memory when it cannot (`unwritten`).
fn open_next<'a>(
    g: &'a LogFile,
    into: &mut Into,
) -> Result<(&'a std::fs::File, std::fs::Metadata, Vec<u8>), ReadFailed> {
    let next_file = g.handle().map_err(|e| {
        unwritten(into.parents, into.seq);
        failed(&g.name, &e)
    })?;
    let next_meta = next_file.metadata().map_err(|e| {
        unwritten(into.parents, into.seq);
        failed(&g.name, &e)
    })?;
    let next_head = head_of(next_file, next_meta.len()).map_err(|e| {
        unwritten(into.parents, into.seq);
        failed(&g.name, &e)
    })?;
    Ok((next_file, next_meta, next_head))
}

/// Judges what `join_line` made of the line that begins at `to` in the file `name`, its bytes in
/// `buf`, or counts it as one that could not be read; `next_over` says the next file's hour is over
/// too. Writes into `into`. How many bytes it took of each file, or `None`, with nothing written,
/// while it still waits for its newline.
fn judge_joined(
    res: Joined,
    buf: &[u8],
    to: u64,
    next_over: bool,
    name: &str,
    into: &mut Into,
) -> Result<Option<(u64, u64)>, ReadFailed> {
    match res {
        Joined::Line { head: hlen, tail } => {
            let bytes = &buf[..buf.len() - 1];
            let judged = into
                .placed(to, bytes)
                .map_err(Stop::Io)
                .and_then(|()| judge_line(into, to, hlen + tail, bytes));
            if let Err(stop) = judged {
                unwritten(into.parents, into.seq);
                return Err(match stop {
                    Stop::Io(e) => failed(name, &e),
                    Stop::Schema(why) => ReadFailed::Line(why),
                });
            }
            Ok(Some((hlen, tail)))
        }
        Joined::Long { head: hlen, tail } => {
            into.placed(to, &[]).map_err(|e| {
                unwritten(into.parents, into.seq);
                failed(name, &e)
            })?;
            into.batch.tally.unreadable += 1;
            into.lost_line();
            into.batch.bytes += hlen + tail;
            Ok(Some((hlen, tail)))
        }
        Joined::Waiting { head: hlen, tail } if next_over => {
            into.batch.tally.unreadable += 1;
            into.batch.bytes += hlen + tail;
            into.lost_line();
            Ok(Some((hlen, tail)))
        }
        Joined::Waiting { .. } => Ok(None),
    }
}

/// Reads the whole lines of `files[i]` from `from` into the memory of processes, up to the line
/// that begins at `upto`, or to the end of its whole lines, joining a cut line at the end of an
/// over file with the start of `files[i + 1]` as `read_file` does: the lines before a reader's
/// place, which it does not evaluate and whose program starts the table needs
/// (`parents::Table::place`). Lines are taken as a reading takes them (`walk_file`), and only one
/// that may be a program start or is a fork is parsed (`parents::Table::scanned`), unless the
/// state of the sequences asks its steps (`Walk`). Each file is read as the look listed it, through its handle
/// (`LogFile::file`).
pub(crate) fn scan(
    files: &[LogFile],
    i: usize,
    from: u64,
    upto: Option<u64>,
    table: &mut crate::parents::Table,
    walk: &mut Walk,
) -> std::io::Result<()> {
    let f = &files[i];
    let file = f.handle()?;
    let meta = file.metadata()?;
    table.enter(f.key, &f.name, meta.ino(), head_of(file, meta.len())?);
    let mut lines = 0;
    let ended = walk_file(
        files,
        i,
        from,
        upto,
        || Ok(meta.len()),
        |at, line| {
            mark_line(lines);
            lines += 1;
            let read = match line {
                Some(bytes) => walk.line(table, f, meta.ino(), at, bytes),
                None => {
                    walk.lost_line();
                    Ok(())
                }
            };
            read.map_or_else(ControlFlow::Break, ControlFlow::Continue)
        },
    )?;
    let at = match ended {
        Ended::Stopped(e) => return Err(e),
        Ended::End(at) | Ended::Bound(at) => at,
        Ended::Cut => {
            walk.lost_line();
            meta.len()
        }
        Ended::Joined {
            at,
            next,
            meta: next_meta,
            joined,
        } => {
            let tail = match joined {
                Joined::Line { tail, .. } | Joined::Long { tail, .. } => tail,
                Joined::Waiting { tail, .. } if next.over => {
                    walk.lost_line();
                    tail
                }
                Joined::Waiting { .. } => {
                    table.reached(at, meta.len(), walk.state.clock());
                    return Ok(());
                }
            };
            table.reached(meta.len(), meta.len(), walk.state.clock());
            let head = head_of(next.handle()?, next_meta.len())?;
            table.enter(next.key, &next.name, next_meta.ino(), head);
            table.reached(tail, next_meta.len(), walk.state.clock());
            return Ok(());
        }
    };
    table.reached(at, meta.len(), walk.state.clock());
    Ok(())
}

/// The filter's markers read whose number no gap has taken in yet, and for each numbering how many of
/// them, the oldest, were read before its latest line: a gap after that line cannot hold their
/// numbers. A numbering stands at its kind's place in `FILE_KINDS`, or at one of the two below.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Pending {
    pub(super) count: u64,
    pub(super) passed: [u64; FILE_KINDS.len() + 2],
}

pub(super) const FORK_AT: usize = FILE_KINDS.len();
pub(super) const START_AT: usize = FORK_AT + 1;

impl Pending {
    /// A line of the numbering `at` is read `gap` numbers past the one before it: how many of
    /// those are markers', the oldest that can be, since fewer other numberings can still hold
    /// those.
    fn take(&mut self, at: usize, gap: u64) -> u64 {
        let before = self.passed[at];
        let taken = gap.min(self.count.saturating_sub(before));
        self.count -= taken;
        for p in &mut self.passed {
            *p -= p.saturating_sub(before).min(taken);
        }
        self.passed[at] = self.count;
        taken
    }
}

/// Counts what the sequence number says was lost since the last one of its kind: into `lost`
/// a gap, into `unknown` a number that fell back. A gap first takes in the numbers of the
/// filter's markers read since that last one (`Pending`), which are counted as lines that could not be
/// read and not again as lost. A marker does not say which kind its message was, so the gap
/// it is taken from may be another kind's: the two kinds' losses may then trade one, and the
/// sum is right. A number that fell back is a restart, a loss of unknown size, and takes in
/// every marker before it.
pub(super) fn count_seq(
    seq: u64,
    last: &mut Option<u64>,
    (lost, unknown): (&mut i64, &mut i64),
    (pending, at): (&mut Pending, usize),
) {
    if let Some(l) = *last {
        if seq > l {
            // None when the number is the next one. A gap the count cannot hold, which only a
            // line the collector did not write can make, is a loss of unknown size.
            let gap = seq - l - 1;
            let markers = pending.take(at, gap);
            let counted = i64::try_from(gap - markers).ok();
            match counted.and_then(|n| lost.checked_add(n)) {
                Some(sum) => *lost = sum,
                None => *unknown += 1,
            }
        } else {
            *unknown += 1;
            *pending = Pending::default();
        }
    } else {
        pending.take(at, 0);
    }
    *last = Some(seq);
}
