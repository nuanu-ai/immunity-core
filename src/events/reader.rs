//! One reading of the log: where each file was read up to, what it counted, and the batches
//! it is written in.

use super::arrivals::{Arrivals, Lacked};
use super::collector::{Awake, TidyJob, judge, last_write, put_awake, tidy_job};
use super::counts::{
    FileTally, Parents, Tally, begun, conclude_level, first_pass, give_gone, left, put_arrivals,
    put_cap, put_counts, put_failed, put_files, put_level, put_part,
};
use super::evaluate::{Into, Pending, Placing, ReadFailed, START_AT, read_file, unwritten};
use super::level::KindCollected;
#[cfg(test)]
use super::records::Judged;
use super::records::{AllTold, Matched, Write, finish, record};
use super::{BATCH_BUDGET, FAILED, NOT_INSTALLED, PAUSED};
#[cfg(test)]
use crate::event_log::files::open_hook;
use crate::event_log::files::{
    FileCollects, HEAD, Key, LOG, LogFile, Note, Presence, REMOVED, collects, head_of, list,
    listed_len, next_of, notes, presence, unread, writing,
};
#[cfg(test)]
pub(super) use crate::event_log::files::{OpenStep, with_open_hook};
use crate::event_log::{FILE_KINDS, FORK};
use crate::sigma::unknown::Why;
use crate::sigma::{Meta, Rules};
use rusqlite::{Connection, Transaction, params};
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// What the latest look at the source found.
#[derive(Debug, Default)]
pub(super) enum Found {
    /// No look has been made yet.
    #[default]
    NotLooked,
    /// Neither `eslogger`'s nor the cleanup job's property list is on disk.
    NotInstalled,
    /// The source is there and could not be read, with why and the system's error number when it
    /// gave one; nothing is taken as read.
    Failed(String, Option<i32>),
    /// The log folder was opened and listed; `Reader::installed_at` tells whether the launch
    /// daemon is present too.
    Read,
}

/// A log file as a reading left it: its generation, its inode, how many of its first bytes were
/// hashed and their SHA-256 (`HEAD`), the offset before which every byte is whole lines read,
/// whether it was read to its end once its hour was over (`ended`), and whether it left the folder
/// and was charged for it (`gone`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct FileAt {
    /// Its row in `event_file`, which a file of the name taken for another one never shares: 0
    /// from a read until the write that takes it in gives it one. Part of the frontier a writer compares, so a batch read from one
    /// generation is never written against a later one of the same name, inode and length.
    pub(super) id: i64,
    pub(super) inode: u64,
    pub(super) head_len: u64,
    pub(super) head: String,
    pub(super) offset: u64,
    /// Read to its length while it was over (`LogFile::over`): rotatelogs writes to it no more,
    /// so whatever becomes of it later, no line of it is left unread. A file not known to be
    /// ended that leaves, or becomes another file, counts as deleted unread (`relist`).
    pub(super) ended: bool,
    /// It left the folder at a look, which charged it as deleted unread unless it was ended: a
    /// note of the root side's that names it at the next look is not counted again (`removed`).
    pub(super) gone: bool,
}

impl FileAt {
    /// The file of `inode` whose first bytes are `first` (at most `HEAD`), read to `offset`; the
    /// write that takes it in gives its generation (`Reader::write`).
    fn of(inode: u64, first: &[u8], offset: u64, ended: bool) -> FileAt {
        let n = first.len().min(HEAD).min(offset as usize);
        FileAt {
            id: 0,
            inode,
            head_len: n as u64,
            head: crate::sha256::hex(&first[..n]),
            offset,
            ended,
            gone: false,
        }
    }

    /// Whether the file of `inode`, whose first bytes are `first` (at most `HEAD`) and whose
    /// length is `len`, is this file read on: the same inode, the same first bytes, and at least
    /// as long as it was read. Reading only goes forward.
    pub(super) fn goes_on(&self, inode: u64, first: &[u8], len: u64) -> bool {
        let n = self.head_len as usize;
        self.inode == inode
            && self.offset <= len
            && first.len() >= n
            && crate::sha256::hex(&first[..n]) == self.head
    }
}

/// Where the log's readers left off, as the store keeps it: each file's place, the last sequence
/// number of program starts, of each kind of file event and of forks, the run of the filter they were last
/// taken in, up to when the root side's notes of deletions were counted, what arrives, and the
/// filter's markers no gap has taken in yet. It is the frontier: a reader that finds it in the
/// store other than it left it does not write.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Left {
    pub(super) files: BTreeMap<String, FileAt>,
    pub(super) last_seq: Option<u64>,
    pub(super) file_seq: [Option<u64>; FILE_KINDS.len()],
    pub(super) fork_seq: Option<u64>,
    /// Whether connections are collected, by the last line of the run that a writer of them came
    /// or went: since when, or why not, as text; neither before such a line.
    pub(super) connected: KindCollected,
    /// The run of the filter (`Key::run`) that the held sequence numbers were last taken in;
    /// `None` before any line is read or after migrating from an earlier store format.
    pub(super) last_run: Option<u64>,
    /// The SHA-256 of the last note of a deletion counted (`removed`).
    pub(super) counted: Option<String>,
    pub(super) arrivals: Arrivals,
    pub(super) pending: Pending,
}

/// What a reader read since it last wrote to the store.
#[derive(Clone, Debug, Default)]
pub(super) struct Batch {
    pub(super) tally: Tally,
    pub(super) file_tally: FileTally,
    pub(super) matched: Matched,
    pub(super) lacked: Lacked,
    pub(super) parents: Parents,
    /// Events judged in a shadow of the sequences (`sequences::State::shadowed`).
    pub(super) shadowed: i64,
    pub(super) version: Option<u64>,
    /// The log files whose rows leave the store with the record on their lines: gone from the
    /// folder, or another file under their name now.
    gone: BTreeSet<String>,
    /// A file let go held lines no row of the record holds: matches read and not written, or
    /// lines it may have held past where it was read (`lets_go`).
    went: bool,
    /// Bytes of whole lines read.
    pub(super) bytes: u64,
    /// Read ahead of the store (`Reader::read_ahead`): charged for what it keeps alone.
    ahead: bool,
}

impl Batch {
    /// Bytes charged against `BATCH_BUDGET` since the last write: the whole lines read plus what
    /// each row in `matched.order` keeps. The lines bound the evidence kept beside the rows, which
    /// comes from them, so a batch read ahead, not charged for its lines, is charged for that.
    pub(super) fn charge(&self) -> u64 {
        let read = match self.ahead {
            true => self.matched.evidence,
            false => self.bytes,
        };
        read.saturating_add(self.matched.bytes)
    }

    /// Whether it holds anything the store does not: a line read, a file gone, a deletion noted.
    fn owed(&self) -> bool {
        self.bytes > 0
            || !self.gone.is_empty()
            || self.tally.removed_cap + self.tally.removed_unread > 0
    }

    /// The one way the reader lets go of a log file it held: the file leaves the store with the
    /// rows of the record on its lines, and the matches read in it and not yet written are not
    /// written (`Matched::drop_file`). When those matches, or lines past where it was read
    /// (`unread`), are lost to the record, the write raises its gone mark (`give_gone`), so a
    /// caller whose place is older is told `gone`; and when the cause is one that loses lines
    /// (`charge`), they count as a file deleted unread. Not installed is a cause that does not:
    /// the uninstall took the log with it, and the level says it was not installed.
    pub(super) fn lets_go(&mut self, name: &str, unread: bool, charge: bool) {
        self.gone.insert(name.to_string());
        let dropped = self.matched.drop_file(name);
        self.went |= dropped || unread;
        self.tally.removed_unread += i64::from(unread && charge);
    }
}

/// The one reader of the event log. It reads whole lines from where the store says the last
/// reading stopped, parses each once, evaluates every rule of its kind on it (`Into::judge`), and
/// writes what it read in one transaction (`write`): a row of the record for every match, the
/// counts, how far each file was read, and for a rule that raises a finding, the finding with
/// its evidence. A full check makes one before its transaction, reads with it what is there
/// (`read_ahead`), and records that and reads the rest in the transaction (`read_after`);
/// the watcher keeps one in its evaluator (`evaluator.rs`), reads as the log grows and writes as
/// matches come. Whoever reads, what it writes rests on the frontier it began from: a reader that
/// finds the store's frontier moved since writes nothing, takes the store's and reads again, so a
/// line is judged once whether a check and a watcher are both alive or not. It holds the memory of
/// processes (`parents`), which gives every program start it reads its parent.
pub struct Reader {
    root: std::path::PathBuf,
    rules: &'static Rules,
    /// The frontier as the store held it when this reader last loaded or wrote it.
    pub(super) base: Left,
    /// The frontier with what is read and not yet written.
    pub(super) left: Left,
    pub(super) batch: Batch,
    pub(super) found: Found,
    /// When the collector was installed (`None` when stopped with a kept log), whether it records
    /// file events, and when each log file was last written to, as the latest look found them.
    installed_at: Option<i64>,
    collects: FileCollects,
    /// Latest modification times in listing order. Keep the original times in `listed` for
    /// deciding which files can share a line across a rotation.
    times: Vec<i64>,
    /// The cleanup job's cap of the log and the limit in force (`tidy_job`), read before the store
    /// is taken: at each look of the evaluator (`relist`), and by a full check before its run lock
    /// (`read_after`).
    tidy: TidyJob,
    /// The file the collector writes now, as the latest look told it (`writing`).
    writing: Option<(Key, String)>,
    /// Whole lines were left that the budget of the latest read did not take.
    more: bool,
    /// A cut line at the end of an over file still waits for the next file's first newline.
    waiting: bool,
    /// While `found` is a failure: it was a line this version cannot read.
    unreadable_line: bool,
    /// The store holds the level's row: a conclusion, which a write that reads in part leaves
    /// standing, or a first pass under way (`put_part`), whose parts conclude nothing, so no
    /// conclusion rests on part of the log.
    begun: bool,
    /// The store's first pass was under way when this reader loaded it (`first_pass`), and this
    /// reader has not yet chosen which file the collector writes: its first look does, and
    /// `writing` keeps the choice.
    first_pass: bool,
    /// The evaluator this reader is, new at each start of its thread (`by_evaluator`): each of its
    /// writes records which one wrote, whether that pass reached the end of the log, and when, so
    /// `immunity matches` tells it from an earlier one and from one with lines left.
    evaluator: Option<i64>,
    /// The memory of processes, kept between reads and through a reload, and brought to each
    /// file's place before its first line is read (`Table::place`): built from the log, never
    /// from the store, at the first line this reader reads.
    parents: crate::parents::Table,
    /// The log files as the latest look listed them, which the memory of processes is placed by.
    listed: Vec<LogFile>,
    /// The index in `listed` of the next log file for `read_listed` to read.
    next_file: usize,
    /// The state of the sequences, which stands where the memory of processes stands and is
    /// placed with it (`Walk`).
    pub(super) sequences: crate::sequences::State,
}

/// What a reader wrote, for the caller: the state, the reason when it failed, whether that was a
/// line this version cannot read, how many program
/// starts and matches it took, how many findings the
/// rules opened, and whether it had read every whole line it listed.
#[derive(Debug, Default)]
pub struct Outcome {
    pub state: &'static str,
    pub failed: Option<String>,
    pub unreadable_line: bool,
    pub starts: i64,
    pub matches: usize,
    pub opened: usize,
    pub caught_up: bool,
}

impl Reader {
    /// A reader of the log under `root` from the frontier the store holds.
    pub fn load(conn: &Connection, root: &Path) -> rusqlite::Result<Reader> {
        let left = left(conn)?;
        Ok(Reader {
            begun: begun(conn)?,
            first_pass: first_pass(conn)?,
            ..Reader::at(root, left)
        })
    }

    pub(super) fn at(root: &Path, left: Left) -> Reader {
        Reader {
            root: root.to_path_buf(),
            rules: Rules::shipped(),
            base: left.clone(),
            left,
            batch: Batch::default(),
            found: Found::NotLooked,
            installed_at: None,
            collects: FileCollects::default(),
            times: Vec::new(),
            tidy: TidyJob::default(),
            writing: None,
            more: false,
            waiting: false,
            unreadable_line: false,
            begun: false,
            first_pass: false,
            evaluator: None,
            parents: crate::parents::Table::default(),
            listed: Vec::new(),
            next_file: 0,
            sequences: crate::sequences::State::default(),
        }
    }

    /// This reader is the evaluator `id` (`evaluator.rs`).
    pub fn by_evaluator(&mut self, id: i64) {
        self.evaluator = Some(id);
    }

    /// This reader's evaluator is leaving: a write from here on records what was read and leaves
    /// alone which evaluator wrote last, whether it had reached the end of the log, and when. An
    /// evaluator on its way out says nothing of how current it is; what the store says of it stays
    /// what its loop's last write said (`evaluator.rs`).
    pub fn leaving(&mut self) {
        self.evaluator = None;
    }

    /// Forgets what was read since the last write and takes the frontier the store holds. The
    /// memory of processes and the state of the sequences are kept, and brought to the new
    /// frontier by the next read as to any place (`Table::place`).
    pub fn reload(&mut self, conn: &Connection) -> rusqlite::Result<()> {
        let root = std::mem::take(&mut self.root);
        let writing = self.writing.take();
        let (evaluator, rules) = (self.evaluator, self.rules);
        let tidy = std::mem::take(&mut self.tidy);
        let parents = std::mem::take(&mut self.parents);
        let sequences = std::mem::take(&mut self.sequences);
        *self = Reader::load(conn, &root)?;
        (self.writing, self.evaluator, self.parents) = (writing, evaluator, parents);
        (self.sequences, self.rules, self.tidy) = (sequences, rules, tidy);
        Ok(())
    }

    /// This reader with these rules in place of the shipped ones, as the tests give invented ones.
    #[cfg(test)]
    pub(crate) fn with_rules(mut self, rules: &'static Rules) -> Reader {
        self.rules = rules;
        self
    }

    /// The memory of processes as this reader holds it.
    #[cfg(test)]
    pub(crate) fn parents(&self) -> &crate::parents::Table {
        &self.parents
    }

    /// Whether what was read since the last write reaches every whole line a look listed and no
    /// reading failed, with no cut line still waiting for the next file's first newline.
    fn caught_up(&self) -> bool {
        !self.more && !self.waiting && matches!(self.found, Found::Read | Found::NotInstalled)
    }

    /// Whether what was read since the last write is owed to the store, or a look failed and that
    /// is to be said. A look that found no collector is owed only for the files it let go.
    pub fn owed(&self) -> bool {
        self.batch.owed() || self.failed()
    }

    /// Whether the latest look or read failed and is not written yet.
    pub fn failed(&self) -> bool {
        matches!(self.found, Found::Failed(..))
    }

    /// The matches read since the last write.
    pub fn matched(&self) -> usize {
        self.batch.matched.order.len()
    }

    /// Whole lines were left that the budget of the latest read did not take.
    pub fn more(&self) -> bool {
        self.more
    }

    /// Whether a write of what was read would say nothing of the level's state: the log was found
    /// and read, and the store holds a conclusion or part of a first pass already. Such a write
    /// records what was read, moves the frontier and lets go of a file the look saw leave, as any
    /// write does; it makes no first conclusion, tells of no look that failed and of no collector
    /// not found. An evaluator asked to stop writes nothing else (`evaluator.rs`).
    pub fn silent_on_the_level(&self) -> bool {
        self.begun && matches!(self.found, Found::Read)
    }

    /// A look at the source: whether the collector is installed and records file events, the root
    /// side's notes of deletions since the last look, the files gone, and the log folder's listing
    /// with one open handle per file. Before any file is read, `watch` is told the log's folder
    /// and the file the collector writes now, so a line written after the look is a wake for
    /// whoever waits on them (`evaluator.rs`). A look that fails takes nothing as read until it is
    /// written (`write`).
    fn look(&mut self, watch: impl FnOnce(&Path, Option<&str>)) {
        if matches!(self.found, Found::Failed(..)) {
            return;
        }
        let opened = match open(&self.root, Some((&mut self.left, &mut self.batch))) {
            Ok(opened) => opened,
            Err(None) => {
                // Neither `eslogger`'s nor the cleanup job's property list is on disk (as after
                // `uninstall` without arguments): let go of every file held, never charged as
                // deleted unread.
                self.settle(&[], false);
                self.found = Found::NotInstalled;
                self.installed_at = None;
                self.writing = None;
                self.listed.clear();
                self.next_file = 0;
                self.more = false;
                self.waiting = false;
                return;
            }
            Err(Some((why, errno))) => return self.fail(why, errno),
        };
        self.settle(&opened.files, true);
        let Opened {
            installed_at,
            collects,
            dir,
            files,
            ..
        } = opened;
        self.installed_at = installed_at;
        self.collects = collects;
        self.times = files.iter().map(|f| f.mtime.0).collect();
        // A first pass is one reading, whoever goes on with it: a file an earlier reader of it read
        // to its end is still one the collector may be writing.
        let first_pass = std::mem::take(&mut self.first_pass);
        let left = (!first_pass).then_some(&self.left);
        let place = |f: &LogFile| left?.files.get(&f.name).map(|p| (p.inode, p.offset));
        let told = self.writing.as_ref().map(|(k, _)| *k);
        let now_written = installed_at.and_then(|_| writing(&files, place, told));
        self.writing = now_written.map(|i| (files[i].key, files[i].name.clone()));
        // Before the collector's file holds a line, the file written last is the one to wake on.
        let newest = (files.iter().enumerate()).max_by_key(|(i, f)| (f.mtime, *i));
        let watched = (self.writing.as_ref().map(|(_, n)| n.as_str()))
            .or(newest.map(|(_, f)| f.name.as_str()));
        watch(&dir, watched);
        self.listed = files;
        self.next_file = 0;
        self.found = Found::Read;
        self.waiting = false;
    }

    /// Reads on from the listing held (`self.listed`) through the handles the look opened, in the
    /// order files are written, until the batch charge since the last write reaches `budget`. Once
    /// the store holds the level's row, a batch ends at the end of a file so earlier files are
    /// written before a later file is read; one read ahead goes on into the next file.
    fn read_listed(&mut self, now: i64, budget: u64) {
        if !matches!(self.found, Found::Read) {
            return;
        }
        self.more = false;
        for k in self.next_file..self.listed.len() {
            // Skip files with nothing unread (including after a join from the previous file read
            // this one to its end) and any file whose previous file still waits for its first
            // newline.
            if !unread(&self.listed[k], self.place(&self.listed[k])) || self.waits_on_previous(k) {
                continue;
            }
            // End the batch at the allowance, or at the end of a file once the store holds the
            // level's row, so an earlier file's matches are written before a later file is tried.
            let file_ends = self.begun && !self.batch.ahead && self.batch.bytes > 0;
            if self.batch.charge() >= budget || file_ends {
                self.next_file = k;
                self.more = true;
                return;
            }
            let name = self.listed[k].name.clone();
            let over = self.listed[k].over;
            let arrivals = self.writing.as_ref().is_some_and(|(_, n)| *n == name);
            if let Err(unread) = self.read(&name, over, arrivals, now, budget) {
                return self.fail_read(unread);
            }
            if self.more {
                self.next_file = k;
                return;
            }
        }
        self.next_file = self.listed.len();
    }

    /// A look at the source (`look`) followed by one batch read from what it listed
    /// (`read_listed`), as the evaluator reads on each wake (`evaluator.rs`), outside any
    /// transaction, so the cleanup job's launch daemon is read here too (`tidy_job`).
    pub fn relist(&mut self, now: i64, budget: u64, watch: impl FnOnce(&Path, Option<&str>)) {
        self.tidy = tidy_job(&self.root);
        self.look(watch);
        self.read_listed(now, budget);
    }

    /// This reader once it took one look and read what that listed, in one batch that ends where
    /// what it keeps in memory reaches `budget`: what a full check reads before it takes the store,
    /// for `read_after` to record. `None` when the log was not found or not read: the reading under
    /// the store meets the same and records it. The files' handles are let go of, as that reading
    /// looks anew.
    pub fn read_ahead(mut self, now: i64, budget: u64) -> Option<Reader> {
        self.batch.ahead = true;
        self.look(|_, _| {});
        self.read_listed(now, budget);
        self.listed.clear();
        matches!(self.found, Found::Read).then_some(self)
    }

    fn place(&self, f: &LogFile) -> Option<(u64, u64)> {
        self.left.files.get(&f.name).map(|p| (p.inode, p.offset))
    }

    /// Whether the file before `self.listed[k]` belongs to the same run, is over before it, and
    /// still has unread bytes (waiting for `self.listed[k]`'s first newline).
    fn waits_on_previous(&self, k: usize) -> bool {
        k > 0
            && next_of(&self.listed, k - 1).is_some()
            && unread(&self.listed[k - 1], self.place(&self.listed[k - 1]))
    }

    /// Reads on in the file the collector writes now, as the latest look told it and through the
    /// handle that look opened, until the batch charge since the last write reaches `budget`.
    /// Returns whether a look is owed: before the first, or while the previous file of the same
    /// run still waits for this file's first newline.
    pub fn read_on(&mut self, now: i64, budget: u64) -> bool {
        let Some((_, name)) = self.writing.clone() else {
            return true;
        };
        if !matches!(self.found, Found::Read) {
            return true;
        }
        if self
            .listed
            .iter()
            .position(|f| f.name == name)
            .is_some_and(|k| self.waits_on_previous(k))
        {
            return true;
        }
        match self.read(&name, false, true, now, budget) {
            Ok(true) => false,
            Ok(false) => true,
            Err(unread) => {
                self.fail_read(unread);
                false
            }
        }
    }

    /// What became of each log file the store holds a place for, as a look lists the folder
    /// (`files`, none when the collector is not installed), once the root side's notes are counted
    /// (`removed`). A file that left, or is another file under its name (another inode, other first
    /// bytes, or shorter than where it was read to: `FileAt::goes_on`), is let go in this pass
    /// (`Batch::lets_go`): unless it was read to its end once its hour was over (`FileAt::ended`),
    /// its lines past its place are lost to the record, and with `charge` it counts as deleted
    /// unread, so no conclusion of the pass that saw it go says nothing was lost. When unsure, the
    /// loss is counted. A file that left stays marked gone until the next look, so the note the
    /// root side writes just after it deletes is not counted again; one that comes back is another
    /// file, read from its start. A file over and read to its length is ended.
    fn settle(&mut self, files: &[LogFile], charge: bool) {
        let listed: BTreeMap<&str, &LogFile> = files.iter().map(|f| (f.name.as_str(), f)).collect();
        let names: Vec<String> = self.left.files.keys().cloned().collect();
        for name in names {
            let at = self.left.files[&name].clone();
            let f = listed.get(name.as_str());
            // Only the file rotatelogs has open is emptied and written again, so the first bytes of
            // one that is over and was read to its end are not read at every look. One that cannot
            // be read fails the reading of what it holds past its place.
            let again = |f: &LogFile| {
                let first = f.handle().and_then(|h| head_of(h, f.len));
                first.is_ok_and(|first| !at.goes_on(f.inode, &first, f.len))
            };
            let other = f.is_some_and(|f| {
                let moved = at.gone || at.inode != f.inode || at.offset > f.len;
                moved || (!(at.ended && f.over) && again(f))
            });
            if f.is_none() || other {
                // One marked gone was let go when it was seen to go.
                self.batch.lets_go(&name, !at.gone && !at.ended, charge);
            }
            if at.gone || other {
                self.left.files.remove(&name);
            } else if f.is_none() {
                self.left.files.get_mut(&name).expect("listed above").gone = true;
            } else if f.is_some_and(|f| f.over && f.len == at.offset) {
                self.left.files.get_mut(&name).expect("listed above").ended = true;
            }
        }
    }

    /// Reads one log file the latest look listed from its place: `over` says its hour is over
    /// (`LogFile::over`), `arrivals` that its lines say what arrives (`writing`). Whether the
    /// file was there: one the latest look did not list is not, and a look is owed.
    fn read(
        &mut self,
        name: &str,
        over: bool,
        arrivals: bool,
        now: i64,
        budget: u64,
    ) -> Result<bool, ReadFailed> {
        let rules = self.rules;
        let Reader {
            root,
            left,
            batch,
            parents,
            listed,
            sequences,
            ..
        } = self;
        let Some(k) = listed.iter().position(|f| f.name == name) else {
            return Ok(false);
        };
        let run = listed[k].key.run;
        let mut into = Into {
            root,
            batch,
            seq: sequences,
            window: rules.window(),
            run,
            inode: 0,
            last_seq: &mut left.last_seq,
            file_seq: &mut left.file_seq,
            fork_seq: &mut left.fork_seq,
            connected: &mut left.connected,
            last_run: &mut left.last_run,
            arrivals: arrivals.then_some(&mut left.arrivals),
            pending: &mut left.pending,
            now,
            rules,
            file: name.into(),
            budget,
            parents,
            place: Some(Placing { files: listed, k }),
        };
        let next = next_of(listed, k).map(|g| (g, left.files.get(&g.name)));
        let read = read_file(&listed[k], left.files.get(name), next, over, &mut into)?;
        self.times[k] = read.mtime;
        self.left.files.insert(
            name.to_string(),
            FileAt::of(read.inode, &read.head, read.to, read.ended),
        );
        self.listed[k].len = listed_len(read.len, read.to, read.more);
        if let Some(n) = read.next {
            self.times[k + 1] = n.mtime;
            self.left
                .files
                .insert(n.name, FileAt::of(n.inode, &n.head, n.to, n.ended));
            self.listed[k + 1].len = n.len;
        }
        self.more = read.more;
        self.waiting |= read.waiting;
        Ok(true)
    }

    /// A look or a read failed: nothing read since the last write is taken.
    fn fail(&mut self, why: String, errno: Option<i32>) {
        self.found = Found::Failed(why, errno);
        self.unreadable_line = false;
        self.more = false;
    }

    /// `fail` for a read, which keeps whether a line was why.
    fn fail_read(&mut self, unread: ReadFailed) {
        match unread {
            ReadFailed::System(why, errno) => self.fail(why, errno),
            ReadFailed::Line(why) => {
                self.fail(why, None);
                self.unreadable_line = true;
            }
        }
    }

    /// What was read since the last write, written in `tx` as one: every log file gone with its
    /// rows, how far each file was read, the counts, a row of the record for every match, and
    /// for a rule that raises a finding, the finding with its evidence and its journal entry.
    /// With `conclude`, or when the store holds no reading of the level and no line is left, also
    /// the conclusion: the state, what the collector said, whether file events are collected, the
    /// cap, the coverage, and old counts deleted. `None`, with nothing written, when the store's
    /// frontier is not the one this reader began from: another reader read since, and this one
    /// reloads (`reload`) and reads again. The generation the store gave each file is taken into the
    /// frontier at once; a write the caller does not commit is let go with it (`forget`,
    /// `reload`). The caller commits and then calls `wrote`.
    pub fn write(
        &mut self,
        tx: &Transaction,
        run_id: &str,
        machine: &str,
        now: i64,
        conclude: bool,
    ) -> rusqlite::Result<Option<Outcome>> {
        self.write_as(tx, run_id, machine, now, WriteMode::One { conclude })
    }

    /// `write` in one of three modes: standalone (`One`), a non-final piece of a full check
    /// (`Piece`) that concludes nothing even on a fresh store and hands counts and hits to `Drain`,
    /// or the final piece of a full check (`Finish`) that concludes with the carried summary.
    fn write_as(
        &mut self,
        tx: &Transaction,
        run_id: &str,
        machine: &str,
        now: i64,
        mut mode: WriteMode<'_>,
    ) -> rusqlite::Result<Option<Outcome>> {
        if left(tx)? != self.base {
            return Ok(None);
        }
        let conclude = match &mode {
            WriteMode::One { conclude } => *conclude || !(self.more || begun(tx)?),
            WriteMode::Piece(_) => false,
            WriteMode::Finish(_) => true,
        };
        let awake = Awake::read(tx)?;
        let mut out = Outcome {
            caught_up: self.caught_up(),
            ..Outcome::default()
        };
        match &self.found {
            Found::NotLooked => return Ok(Some(out)),
            Found::NotInstalled => {
                out.state = NOT_INSTALLED;
                self.write_not_installed(tx, now)?;
            }
            // Nothing is taken as read; any earlier pieces of a full check stay written.
            Found::Failed(why, _) => {
                out.state = FAILED;
                out.failed = Some(why.clone());
                out.unreadable_line = self.unreadable_line;
                put_failed(tx, now, why)?;
                put_cap(tx, &self.tidy.cap)?;
            }
            Found::Read => {
                out.state = self.write_level(tx, now, conclude, &awake)?;
                self.write_kinds(tx, conclude)?;
                self.write_arrivals(tx, conclude)?;
                self.write_marks(tx)?;
            }
        }
        let root = self.root.clone();
        let at = Write {
            run_id,
            machine,
            now,
            root: &root,
        };
        // What was read, and the files let go, whether the look found the log or no collector.
        if matches!(self.found, Found::Read | Found::NotInstalled) {
            self.write_batch(tx, &at, &mut mode, &mut out)?;
        }
        if let WriteMode::Finish(d) = &mode {
            put_counts(
                tx,
                now,
                (
                    &d.tally,
                    &d.file_tally,
                    d.shadowed,
                    &d.lacked,
                    &d.parents,
                    &d.not_judged,
                ),
            )?;
            out.opened = finish(tx, &at, &d.told)?;
            out.starts = d.tally.starts;
            out.matches = d.matches;
        }
        tx.execute("UPDATE event_level SET evaluated_at = ?1", [now])?;
        if let Some(id) = self.evaluator {
            tx.execute(
                "UPDATE event_level SET evaluator = ?1, evaluator_at_end = ?2, evaluator_at = ?3",
                params![id, out.caught_up, now],
            )?;
        }
        if conclude {
            conclude_level(
                tx,
                machine,
                run_id,
                now,
                &self.found,
                self.collects.create_rename(),
                self.tidy.silent_after,
            )?;
        }
        Ok(Some(out))
    }

    /// Writes that no collector was found: the level's row, and the rows of what arrives, of the
    /// kinds, of the markers and of the cap deleted. Of the reader's frontier only the files are
    /// kept.
    fn write_not_installed(&mut self, tx: &Transaction, now: i64) -> rusqlite::Result<()> {
        put_awake(tx, None)?;
        put_level(
            tx,
            now,
            NOT_INSTALLED,
            None,
            (None, None),
            (None, None, None, None),
        )?;
        for table in ["event_files", "event_arrival", "event_marks", "event_cap"] {
            tx.execute(&format!("DELETE FROM {table}"), [])?;
        }
        // Nothing continues: an install after this starts its numbering anew. The files
        // held were let go by the look that found no collector (`settle`), and the
        // frontier is the store's as this write leaves it.
        self.left = Left {
            files: std::mem::take(&mut self.left.files),
            ..Left::default()
        };
        Ok(())
    }

    /// Judges the state of the collector from the listing held, what it said in the log's folder
    /// (`judge`) and `awake`, and writes the level's row: the conclusion with `conclude`, else part
    /// of a pass. The state.
    fn write_level(
        &self,
        tx: &Transaction,
        now: i64,
        conclude: bool,
        awake: &Awake,
    ) -> rusqlite::Result<&'static str> {
        let dir = self.root.join(LOG);
        let l = &self.left;
        let b = &self.batch;
        let (state, written, said, kept) = match self.installed_at {
            Some(installed_at) => {
                let last = last_write(
                    self.listed
                        .iter()
                        .map(|f| f.len)
                        .zip(self.times.iter().copied()),
                    now,
                );
                let (state, said, kept) =
                    judge(&dir, installed_at, last, now, awake, self.tidy.silent_after);
                (state, last, said, kept)
            }
            // Paused with `uninstall --keep-log`: the kept log is read, nothing records.
            None => (PAUSED, None, None, None),
        };
        let seqs = (
            l.last_seq.map(|s| s as i64),
            l.last_run.map(|r| r as i64),
            b.version.map(|v| v as i64),
            l.counted.as_deref(),
        );
        // The level's row is there before any row of the record, which keeps in it the
        // largest number that went (`remove_file`).
        if conclude {
            put_awake(tx, kept.as_ref())?;
            let said = said.as_ref().map(|(by, s)| (*by, s.as_str()));
            put_level(tx, now, state, written, said.unzip(), seqs)?;
        } else {
            put_part(tx, now, seqs)?;
        }
        Ok(state)
    }

    /// Writes the row of each kind of file event, of connections and of forks from the frontier
    /// and what the look found collected: its last number, the markers passed, and whether it is
    /// collected.
    fn write_kinds(&self, tx: &Transaction, conclude: bool) -> rusqlite::Result<()> {
        // Whether each kind of file event, and forks, are collected is part of the conclusion:
        // a write that concludes nothing leaves it as the last conclusion did.
        let l = &self.left;
        let kinds = (FILE_KINDS.iter().zip(&l.file_seq)).chain([(&FORK, &l.fork_seq)]);
        let collects = (self.collects.0.iter().map(Some)).chain([None, Some(&self.collects.1)]);
        let passed = &l.pending.passed;
        for (((kind, last_seq), collects), passed) in kinds.zip(collects).zip(passed) {
            let (collected, why) = match (collects, self.installed_at) {
                // Whether connections are is no part of it: the lines read say that.
                (None, _) => (l.connected.collected, l.connected.why.as_deref()),
                (Some(c), Some(_)) => (c.is_ok(), c.as_ref().err().map(|e| e.why)),
                (Some(_), None) => (false, None),
            };
            tx.execute(
                "INSERT INTO event_files (kind, collected, why, last_seq, passed)
                 VALUES (?1, ?2, ?3, ?4, ?6)
                 ON CONFLICT (kind) DO UPDATE SET
                     collected = CASE WHEN ?5 THEN excluded.collected ELSE collected END,
                     why = CASE WHEN ?5 THEN excluded.why ELSE why END,
                     last_seq = excluded.last_seq,
                     passed = excluded.passed",
                params![
                    kind,
                    collected,
                    why,
                    last_seq.map(|s| s as i64),
                    conclude || collects.is_none(),
                    *passed as i64,
                ],
            )?;
        }
        Ok(())
    }

    /// Writes what arrives, from the frontier, and with `conclude` the cap of the log; a paused
    /// collector's conclusion deletes both and what arrives leaves the frontier.
    fn write_arrivals(&mut self, tx: &Transaction, conclude: bool) -> rusqlite::Result<()> {
        if self.installed_at.is_some() {
            if conclude || self.left.arrivals != self.base.arrivals {
                put_arrivals(tx, &self.left.arrivals)?;
            }
            if conclude {
                put_cap(tx, &self.tidy.cap)?;
            }
        } else if conclude {
            tx.execute("DELETE FROM event_arrival", [])?;
            tx.execute("DELETE FROM event_cap", [])?;
            self.left.arrivals = Arrivals::default();
        }
        Ok(())
    }

    /// Writes the filter's markers no gap has taken in yet, from the frontier.
    fn write_marks(&self, tx: &Transaction) -> rusqlite::Result<()> {
        tx.execute(
            "INSERT INTO event_marks (id, pending, passed) VALUES (1, ?1, ?2)
             ON CONFLICT (id) DO UPDATE SET pending = excluded.pending,
                                            passed = excluded.passed",
            [self.left.pending.count, self.left.pending.passed[START_AT]].map(|n| n as i64),
        )?;
        Ok(())
    }

    /// Writes what was read, from the batch and the frontier: each file's place and the files gone,
    /// the gone mark, and a row of the record for every match. A standalone write also writes the
    /// counts and the findings, told in `out`; a piece of a full check hands its batch to `Drain`.
    /// Takes the generation the store gave each file into the frontier.
    fn write_batch(
        &mut self,
        tx: &Transaction,
        at: &Write,
        mode: &mut WriteMode<'_>,
        out: &mut Outcome,
    ) -> rusqlite::Result<()> {
        let files = put_files(tx, &self.base.files, &self.left.files, &self.batch.gone)?;
        self.batch.matched.grouped(tx, at.machine)?;
        match mode {
            WriteMode::One { .. } => {
                let b = &self.batch;
                // The gone mark is below every row this write records.
                if b.went {
                    give_gone(tx)?;
                }
                let mut told = AllTold::new();
                record(tx, at, &b.matched, &files, &mut told)?;
                put_counts(
                    tx,
                    at.now,
                    (
                        &b.tally,
                        &b.file_tally,
                        b.shadowed,
                        &b.lacked,
                        &b.parents,
                        &b.matched.reasons,
                    ),
                )?;
                out.opened = finish(tx, at, &told)?;
                out.starts = b.tally.starts;
                out.matches = b.matched.order.len();
            }
            WriteMode::Piece(d) | WriteMode::Finish(d) => {
                // The gone mark is below every row this write records.
                if self.batch.went {
                    give_gone(tx)?;
                }
                record(tx, at, &self.batch.matched, &files, &mut d.told)?;
                d.take(std::mem::take(&mut self.batch));
            }
        }
        for (name, id) in files {
            self.left.files.get_mut(&name).expect("written from it").id = id;
        }
        Ok(())
    }

    /// Lets go of what was read since the last write, which could not be written: it is read
    /// again from where the last write left the log, at the next look.
    pub fn forget(&mut self) {
        unwritten(&mut self.parents, &mut self.sequences);
        self.left = self.base.clone();
        self.batch = Batch::default();
        self.found = Found::NotLooked;
        self.more = false;
    }

    /// What was written by `write` is committed: it is the frontier now. A look that failed is
    /// forgotten with what it read, and the next look reads it again.
    pub fn wrote(&mut self) {
        match self.found {
            Found::Failed(..) => {
                unwritten(&mut self.parents, &mut self.sequences);
                self.left = self.base.clone();
                self.found = Found::NotLooked;
            }
            _ => self.base = self.left.clone(),
        }
        self.begun |= !matches!(self.found, Found::NotLooked);
        self.batch = Batch::default();
    }
}

/// How `Reader::write_as` writes a batch.
enum WriteMode<'a> {
    /// One standalone write, concluding when `conclude` is true, or when the store holds nothing of
    /// the level and no line is left.
    One { conclude: bool },
    /// A non-final piece of a full check: concludes nothing even on a fresh store and hands counts
    /// and rule hits to the running summary.
    Piece(&'a mut Drain),
    /// The final piece of a full check after earlier `Piece` writes: concludes with the running
    /// summary merged with this piece.
    Finish(&'a mut Drain),
}

/// Evaluates the rules over every line of the event log under `root` as it is now, from the
/// start of each file: what would have matched, for tuning before the findings are trusted.
/// Drains batches of `BATCH_BUDGET` so rows held in memory stay bounded regardless of log size.
pub fn replay(root: &Path, now: i64) -> Replay {
    replay_with_budget(root, now, Rules::shipped(), BATCH_BUDGET, |_| {})
}

/// `replay`, with these rules, this batch allowance, and a callback given each drained batch.
pub(super) fn replay_with_budget(
    root: &Path,
    now: i64,
    rules: &'static Rules,
    budget: u64,
    mut on_batch: impl FnMut(&Batch),
) -> Replay {
    let mut r = Reader::at(root, Left::default());
    r.rules = rules;
    r.begun = true;
    r.look(|_, _| {});
    // The look counted the notes of files deleted before the replay, which are not of the log it
    // reads. What is counted from here on is of files it lets go itself.
    r.batch = Batch::default();
    let mut tally = Tally::default();
    let mut file_tally = FileTally::default();
    let mut matched: BTreeMap<&'static str, (&'static Meta, i64)> = BTreeMap::new();
    let mut not_judged: BTreeMap<&'static str, (&'static Meta, NotJudged)> = BTreeMap::new();
    loop {
        r.read_listed(now, budget);
        match &r.found {
            Found::Failed(why, _) => return Replay::Failed(why.clone()),
            Found::Read => {}
            _ => return Replay::NotInstalled,
        }
        on_batch(&r.batch);
        let b = std::mem::take(&mut r.batch);
        add_tally(&mut tally, &b.tally);
        add_file_tally(&mut file_tally, &b.file_tally);
        for ((id, _), hits) in b.matched.rules {
            matched.entry(id).or_insert((hits.meta, 0)).1 += hits.count;
        }
        for (rule, (meta, n)) in b.matched.not_judged {
            let (_, sum) = (not_judged.entry(rule)).or_insert((meta, NotJudged::default()));
            sum.starts += n.starts;
            sum.file_events += n.file_events;
        }
        r.base = r.left.clone();
        if !r.more() {
            return Replay::Read {
                tally,
                file_tally,
                matched,
                not_judged,
            };
        }
    }
}

/// `replay_with_budget` with `BATCH_BUDGET`, for tests that pass invented rules.
#[cfg(test)]
pub(super) fn replay_with(root: &Path, now: i64, rules: &'static Rules) -> Replay {
    replay_with_budget(root, now, rules, BATCH_BUDGET, |_| {})
}

/// Every `Judged` row produced by replaying `root` with `rules`, for small test logs.
#[cfg(test)]
pub(crate) fn replay_rows(root: &Path, now: i64, rules: &'static Rules) -> Vec<Judged> {
    let mut rows = Vec::new();
    let Replay::Read { .. } = replay_with_budget(root, now, rules, BATCH_BUDGET, |b| {
        rows.extend(b.matched.order.iter().cloned());
    }) else {
        panic!("the log is read");
    };
    rows
}

/// Adds what a batch counted. A count a damaged log makes too large stays the largest, never none.
fn add_tally(dst: &mut Tally, src: &Tally) {
    dst.starts = dst.starts.saturating_add(src.starts);
    dst.lost = dst.lost.saturating_add(src.lost);
    dst.unknown_gaps = dst.unknown_gaps.saturating_add(src.unknown_gaps);
    dst.unreadable = dst.unreadable.saturating_add(src.unreadable);
    dst.other = dst.other.saturating_add(src.other);
    dst.removed_cap = dst.removed_cap.saturating_add(src.removed_cap);
    dst.removed_unread = dst.removed_unread.saturating_add(src.removed_unread);
    dst.forks_lost = dst.forks_lost.saturating_add(src.forks_lost);
    dst.ended_at_bound = dst.ended_at_bound.saturating_add(src.ended_at_bound);
}

fn add_file_tally(dst: &mut FileTally, src: &FileTally) {
    dst.files = dst.files.saturating_add(src.files);
    dst.lost = dst.lost.saturating_add(src.lost);
    dst.unknown_gaps = dst.unknown_gaps.saturating_add(src.unknown_gaps);
    dst.unreadable = dst.unreadable.saturating_add(src.unreadable);
}

/// Running summary of batches drained inside one full check (`read_with_budget`), kept small
/// regardless of log length: running counts, and for each rule and thing its count and the finding
/// it went to. No match and no event is held past its piece.
#[derive(Default)]
struct Drain {
    tally: Tally,
    file_tally: FileTally,
    lacked: Lacked,
    parents: Parents,
    shadowed: i64,
    not_judged: [i64; Why::ALL.len()],
    told: AllTold,
    matches: usize,
}

impl Drain {
    fn take(&mut self, b: Batch) {
        add_tally(&mut self.tally, &b.tally);
        add_file_tally(&mut self.file_tally, &b.file_tally);
        for (d, s) in self.lacked.0.iter_mut().zip(b.lacked.0) {
            *d |= s;
        }
        for (d, s) in self.parents.0.iter_mut().zip(b.parents.0) {
            *d += s;
        }
        self.shadowed += b.shadowed;
        for (d, s) in self.not_judged.iter_mut().zip(b.matched.reasons) {
            *d += s;
        }
        self.matches += b.matched.order.len();
    }
}

/// One reading of the event level under `root`, at `now`, recorded in `tx`, as a full check
/// reads it: everything from the store's frontier to the end of the log, drained in batches of
/// `BATCH_BUDGET` inside the open transaction, and the conclusion, with `tidy`, the cleanup job
/// the check read before it took the store (`tidy_job`). `ahead` is the reader that read the log
/// before that (`Reader::read_ahead`): it goes on from there. When the store's frontier is another
/// one since, what it read is dropped whole and it reads from the store's (`Reader::reload`). It
/// keeps its memory of processes, which rests on the log's files alone and is built again when
/// they or the place do not follow on from it (`Table::place`).
pub fn read_after(
    tx: &Transaction,
    run_id: &str,
    machine: &str,
    root: &Path,
    now: i64,
    tidy: TidyJob,
    ahead: Option<Reader>,
) -> rusqlite::Result<Outcome> {
    let mut r = match ahead {
        Some(mut r) => {
            if left(tx)? != r.base {
                r.reload(tx)?;
            }
            r
        }
        None => Reader::load(tx, root)?,
    };
    r.tidy = tidy;
    read_whole(tx, run_id, machine, r, now, BATCH_BUDGET, |_| {})
}

/// `read_after` with nothing read ahead.
#[cfg(test)]
pub fn read(
    tx: &Transaction,
    run_id: &str,
    machine: &str,
    root: &Path,
    now: i64,
    tidy: TidyJob,
) -> rusqlite::Result<Outcome> {
    read_after(tx, run_id, machine, root, now, tidy, None)
}

/// The error returned when a full check's frontier in the store moved between pieces, which should
/// not happen inside the check's open write transaction.
fn frontier_moved() -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure("the event log's frontier moved during a check".into())
}

/// `read_after` with nothing read ahead, explicit rules, batch allowance and a callback given each
/// batch's charge before it is flushed. Tests pass a smaller allowance to exercise multi-piece
/// draining or `u64::MAX` for one piece through the same code, with the cleanup job read as a check
/// reads it.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn read_with_budget(
    tx: &Transaction,
    run_id: &str,
    machine: &str,
    root: &Path,
    now: i64,
    rules: &'static Rules,
    budget: u64,
    observe: impl FnMut(u64),
) -> rusqlite::Result<Outcome> {
    let mut r = Reader::load(tx, root)?;
    r.rules = rules;
    r.tidy = tidy_job(root);
    read_whole(tx, run_id, machine, r, now, budget, observe)
}

/// Reads with `r` everything from the store's frontier to the end of the log and concludes, as
/// `read_after` describes. What `r` read ahead is written first, as a piece of its own, so nothing
/// that cannot be read here takes it along.
fn read_whole(
    tx: &Transaction,
    run_id: &str,
    machine: &str,
    mut r: Reader,
    now: i64,
    budget: u64,
    mut observe: impl FnMut(u64),
) -> rusqlite::Result<Outcome> {
    let mut drain: Option<Drain> = None;
    if r.batch.ahead {
        let d = drain.insert(Drain::default());
        r.write_as(tx, run_id, machine, now, WriteMode::Piece(d))?
            .ok_or_else(frontier_moved)?;
        r.wrote();
    }
    r.look(|_, _| {});
    loop {
        r.read_listed(now, budget);
        observe(r.batch.charge());
        if r.more() {
            let d = match &mut drain {
                Some(d) => d,
                None => drain.insert(Drain::default()),
            };
            r.write_as(tx, run_id, machine, now, WriteMode::Piece(d))?
                .ok_or_else(frontier_moved)?;
            r.wrote();
        } else {
            let mode = match &mut drain {
                Some(d) => WriteMode::Finish(d),
                None => WriteMode::One { conclude: true },
            };
            // The frontier was read in this transaction, which holds the write lock.
            return r
                .write_as(tx, run_id, machine, now, mode)?
                .ok_or_else(frontier_moved);
        }
    }
}

/// Counts what the root side's notes say it deleted since the last note counted: files deleted
/// to stay under the size cap, and files deleted before this reader read them to their end. The
/// notes after the last one counted are the new ones, found by the last one's hash: tidy.sh stamps
/// a note with the second its run began, so neither a time nor a clock set back tells which notes
/// are new, and it keeps the file short by keeping its end, so neither does a place in it. A note
/// names one deletion of a file whose name holds the second it was started, so no two notes are
/// the same line; when the last one counted is no longer there, every note is new. A file was read
/// to its end when the place this reader keeps for its name is the size the note gives; a name with
/// no place kept was never read, and counts unread if it held a byte. A file a note names leaves
/// with its rows; one marked gone was counted when it was seen to go (`settle`).
fn removed(notes: &[Note], left: &mut Left, batch: &mut Batch) {
    let counted = left.counted.as_deref();
    let new = counted.and_then(|c| notes.iter().rposition(|(hash, _)| hash == c));
    for (_, note) in &notes[new.map_or(0, |i| i + 1)..] {
        let Some((name, bytes, why)) = note else {
            continue;
        };
        if why == "cap" {
            batch.tally.removed_cap += 1;
        }
        match left.files.remove(name) {
            // Let go when it was seen to go.
            Some(at) if at.gone => {}
            Some(at) => batch.lets_go(name, at.offset != *bytes, true),
            None => batch.tally.removed_unread += i64::from(*bytes > 0),
        }
    }
    if let Some((hash, _)) = notes.last() {
        left.counted = Some(hash.clone());
    }
}

/// The log as a look at the source finds it: when the collector was installed (`None` when paused
/// — `eslogger`'s property list is absent and the cleanup job's is on disk), whether it is
/// established to record file events, the log folder and its files in the order of their hours.
pub(super) struct Opened {
    pub(super) installed_at: Option<i64>,
    pub(super) collects: FileCollects,
    pub(super) dir: std::path::PathBuf,
    pub(super) files: Vec<LogFile>,
    /// How many files in the folder are not the collector's.
    pub(super) foreign: u64,
}

/// Looks at the source without reading a line, taking in the root side's notes of deletions into
/// `taken`, a reader's frontier and batch, when given (`removed`). `Err(None)` is a collector
/// removed or being removed (neither recording property list nor the cleanup job's is on disk);
/// `Err` with a reason is a source that is installed or paused and cannot be read (including a
/// missing or unreadable `log` folder, a property list that cannot be looked at, or one of the
/// two recording lists without the other, `files::PARTWAY`).
pub(super) fn open(
    root: &Path,
    taken: Option<(&mut Left, &mut Batch)>,
) -> Result<Opened, Option<(String, Option<i32>)>> {
    let daemon = match presence(root) {
        Ok(Presence::Installed(m)) => Some(m),
        Ok(Presence::Paused) => None,
        Ok(Presence::Removed) => return Err(None),
        Err(e) => return Err(Some(e)),
    };
    #[cfg(test)]
    open_hook(OpenStep::BeforeList);
    let collects = match &daemon {
        Some(m) => collects(root, m),
        None => FileCollects::default(),
    };
    let dir = root.join(LOG);
    // The notes are read before the folder is listed: tidy.sh unlinks a file and then appends its
    // note (`remove()`), so a note read here names a file unlinked already, which the listing
    // cannot hold. Listed first, the file would be read again from its start once its note let
    // its place go. On success and error alike, the property lists are looked at again before any
    // note is applied or any file is charged, so a removal that began after the first look lets
    // everything go uncharged.
    let read = (|| {
        let read_notes = match &taken {
            Some(_) => Some(notes(&dir).map_err(|e| {
                (
                    format!("{REMOVED} in the event level's log: {e}"),
                    e.raw_os_error(),
                )
            })?),
            None => None,
        };
        let (files, foreign) =
            list(&dir).map_err(|e| (format!("the event level's log: {e}"), e.raw_os_error()))?;
        Ok((read_notes, files, foreign))
    })();
    // The second look: a removal that began meanwhile lets everything go uncharged. A look that
    // found the collector otherwise than the first did is taken once more; one that still does
    // fails the reading, since what was listed may be of either.
    let kind = |p: &Presence| match p {
        Presence::Installed(_) => "installed",
        Presence::Paused => "paused",
        Presence::Removed => "removed",
    };
    let first = if daemon.is_some() {
        "installed"
    } else {
        "paused"
    };
    for again in [false, true] {
        match presence(root) {
            Ok(Presence::Removed) => return Err(None),
            Ok(p) if kind(&p) == first => break,
            Ok(p) if again => {
                let why = format!(
                    "the event level's launch daemons changed while its log was opened: {first}, then {}",
                    kind(&p)
                );
                return Err(Some((why, None)));
            }
            Ok(_) => {}
            Err(e) => return Err(Some(e)),
        }
    }
    let (read_notes, files, foreign) = read.map_err(Some)?;
    if let (Some((left, batch)), Some(read_notes)) = (taken, read_notes) {
        removed(&read_notes, left, batch);
    }
    Ok(Opened {
        installed_at: daemon.map(|m| m.mtime()),
        collects,
        dir,
        files,
        foreign,
    })
}

/// What a replay of the log on disk found. Nothing is read from the store or written to it.
pub enum Replay {
    NotInstalled,
    Failed(String),
    Read {
        tally: Tally,
        file_tally: FileTally,
        matched: BTreeMap<&'static str, (&'static Meta, i64)>,
        not_judged: BTreeMap<&'static str, (&'static Meta, NotJudged)>,
    },
}

/// How many events of the log replayed a rule could not judge, by their kind.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct NotJudged {
    pub starts: u64,
    pub file_events: u64,
}

impl NotJudged {
    /// Every event of the count, a start or a file event.
    pub fn rows(&self) -> u64 {
        self.starts + self.file_events
    }
}
