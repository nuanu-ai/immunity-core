//! The parent of a program start: a memory of the processes the event log names, from which the
//! process that `parent_audit_token` names is found for every program start, with how it was
//! found, or why it was not.
//!
//! Who the parent is. It is the process `event.exec.target.parent_audit_token` names, its pid with
//! that process's pid version at the moment of the `exec`. That is what Elastic means by
//! `process.parent`. The image the same process ran before its `exec`, eslogger's `process`, is
//! Elastic's `process.previous`, not the parent: it stays the start's instigator. The parent
//! found here is put in the start (`ProcessStart::parent_seen`), read by the rules
//! (`events::ECS_FIELDS`, `sigma::unknown` where a field of it is not known), kept with each of
//! its matches in the record (`rule_line`) and handed over by `immunity matches`.
//!
//! How it is found, in this order, each said by `Found`:
//! 1. `OwnStart`: the parent's own `exec` line, joined by the token `(pid, pid version)` within
//!    the segment, read before the child's line. Its program, and where its line is, from which
//!    its arguments can be read.
//! 2. `Launchd`: a token that names pid 1 names launchd, `/sbin/launchd`, a path every Mac has.
//!    Its program only: launchd's own start is never in the log. The line's `ppid` is not asked:
//!    the parent is the process the token names.
//! 3. `ImageAtFork`: the image the child had when it was forked, which a fork copies from the
//!    parent, used only when the pid versions show that no `exec` of the parent and no loss can
//!    lie between that fork and the child's line. Its program only.
//! 4. `Nothing`, with a cause.
//!
//! The arguments can be known only by the first way, and an answer reads them again from the
//! parent's own line only while that line is its start (`arguments`); every other way, and a line
//! gone or another at its place, says why not (`Cause`).
//!
//! Where the memory lives. In memory, one entry per pid, the latest image of that pid, since a
//! later child can only name that one, and each program's path once, the entries naming it. No
//! store table holds it and no command line is held: an entry keeps where its line is. The one
//! reader of the log (`events::Reader`) holds it and brings it through one function,
//! `Table::place`, to the place just before the first line it reads in a file. The watcher's
//! evaluator keeps its reader, and so its table, between reads; a full check's reader builds it
//! only when it has a line to read; a reader that takes a frontier another reader moved brings it
//! there the same way. When oldest log files leave the front of the log while the remaining files
//! the table read stay intact in order, the table drops those front files and keeps its memory of
//! processes and the sequence state without re-reading the log, and lets go of the program paths
//! no entry names any more; an entry whose own start was in a dropped file keeps its program and
//! start time and reports `Cause::LineGone` for its arguments.
//! Rotation can turn a known parent or its arguments into not found or gone, never into another.
//!
//! A segment is the lines of one run of the collector's filter, named by its files, with unbroken
//! numbering of program starts. A run of the filter starting again, a number at or below the last
//! and the oldest line kept each start one: a pid with its version names one image only within a
//! boot, and a restart of the collector cannot be told from a boot, so nothing is joined across.
//!
//! Assumptions, each said again by the code that rests on it:
//! - macOS draws the pid version of a fork and of an `exec` from one counter, so pid versions
//!   order forks and `exec`s without a clock. This is how the published XNU sources,
//!   `bsd/kern/kern_fork.c` and `bsd/kern/kern_exec.c`, read; it is not verified here beyond them.
//! - A child whose parent token names a pid other than 1 was never reparented: macOS gives an
//!   orphan to launchd.
//! - A launch job is started by launchd through an `exec` in place (`xpcproxy`), so its program's
//!   parent token names pid 1.
//! - The program starts on either side of the oldest line kept, and of a loss, are written in the
//!   order of their pid versions. If a start with a lower pid version were written after such a
//!   cut while one with a higher pid version lay before it, the image a process had before its
//!   `exec` could be taken for its image at fork.
//! - For the responsible process, `event.exec.target.responsible_audit_token` carries the pid and
//!   pid version of the process macOS holds responsible for the start, and carries the start's own
//!   target token when the process is responsible for itself; a pid with its version names one
//!   program image within a boot. This follows Apple's Endpoint Security documentation for
//!   `es_process_t::responsible_audit_token` and is not verified beyond it. That macOS's
//!   responsible process stands in for Elastic's effective parent is not documented, so the
//!   evaluator uses it only where a wrong value cannot silence a rule (`sigma::unknown`).

use crate::events::{Key, Line, LogFile, ProcessStart};
use std::collections::HashMap;
use std::sync::Arc;

/// Where launchd's program is, on every Mac.
pub const LAUNCHD: &str = "/sbin/launchd";

/// How the parent of a program start was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    /// Its own `exec` line, joined by its token.
    OwnStart,
    /// Parent pid 1: launchd.
    Launchd,
    /// The image the child had when it was forked.
    ImageAtFork,
    /// None of these, for the cause the parent gives.
    Nothing,
}

impl Found {
    /// Every way, in the order the counts of the store keep them (`events::TOTAL_COLUMNS`).
    pub const ALL: [Found; 4] = [
        Found::OwnStart,
        Found::Launchd,
        Found::ImageAtFork,
        Found::Nothing,
    ];

    /// The store's word for it, which is also the contract's (`ParentFound`).
    pub fn word(self) -> &'static str {
        match self {
            Found::OwnStart => "own_start",
            Found::Launchd => "launchd",
            Found::ImageAtFork => "image_at_fork",
            Found::Nothing => "not_found",
        }
    }

    /// The way the store's word names; `None` for a word it does not have.
    pub fn of(word: &str) -> Option<Found> {
        Found::ALL.into_iter().find(|f| f.word() == word)
    }
}

/// Why the parent's arguments, and with `Found::Nothing` its program too, are not known. A
/// closed list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// Its own start is not in the log: it started before the oldest line kept, its line was
    /// deleted, or it only forked and never ran `exec`.
    ParentStartNotInLog,
    /// It is launchd, whose start is never in the log.
    ParentIsLaunchd,
    /// The collector started again, or the Mac booted, after the child was forked.
    Restart,
    /// A loss, a line the table could not order, or a line it could not read, after the child
    /// was forked.
    Lost,
    /// The line does not carry who the processes are: an earlier collector wrote it.
    CollectorDoesNotKeep,
    /// The two below are said only when the parent's arguments are read again from its own line
    /// (`arguments`): its file has left the log, or is another file under its name now.
    LineGone,
    /// The line at its place is not its start.
    NotItsStart,
}

impl Cause {
    const ALL: [Cause; 7] = [
        Cause::ParentStartNotInLog,
        Cause::ParentIsLaunchd,
        Cause::Restart,
        Cause::Lost,
        Cause::CollectorDoesNotKeep,
        Cause::LineGone,
        Cause::NotItsStart,
    ];

    /// The store's word for it, which is also the contract's (`ParentCause`).
    pub fn word(self) -> &'static str {
        match self {
            Cause::ParentStartNotInLog => "parent_start_not_in_log",
            Cause::ParentIsLaunchd => "parent_is_launchd",
            Cause::Restart => "restart",
            Cause::Lost => "lost",
            Cause::CollectorDoesNotKeep => "collector_does_not_keep",
            Cause::LineGone => "line_gone",
            Cause::NotItsStart => "not_its_start",
        }
    }

    /// The cause the store's word names; `None` for a word it does not have.
    pub fn of(word: &str) -> Option<Cause> {
        Cause::ALL.into_iter().find(|c| c.word() == word)
    }
}

/// Where a parent's own `exec` line is: its log file by name and inode, and the offset where the
/// line begins. The record keeps it with a match, and nothing of the line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinePlace {
    pub file: String,
    pub inode: u64,
    pub offset: u64,
}

/// The parent of one program start, as the table found it.
#[derive(Clone, Debug, PartialEq)]
pub struct Parent {
    pub found: Found,
    /// Its program; absent when not found.
    pub program: Option<Arc<str>>,
    /// Why its arguments are not known; absent when they are.
    pub cause: Option<Cause>,
    /// For `Found::OwnStart`, where its own line is, from which its arguments can be read.
    pub at: Option<LinePlace>,
    /// Its arguments, read again from its own line by the one reader of the log only when a rule
    /// asked about the child reads them (`arguments`), for that rule and a finding's evidence.
    /// Never set by the table, which keeps no command line, and never written to the record.
    pub args: Option<Vec<String>>,
}

impl Parent {
    fn nothing(cause: Cause) -> Parent {
        Parent {
            found: Found::Nothing,
            program: None,
            cause: Some(cause),
            at: None,
            args: None,
        }
    }
}

/// What the table found for one program start: its parent, the start time of the process that
/// drew the parent token's version when held (`sequences`), and the program of the responsible
/// process (`who.responsible`) when found.
pub(crate) struct Resolved {
    pub parent: Parent,
    pub named: Option<i64>,
    pub responsible: Option<Arc<str>>,
}

/// What the table keeps of one process: the latest image of its pid in the segment. No command
/// line: its arguments are read again from its line's place.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Clone, Debug)]
struct Entry {
    /// The pid version of this image, from the `exec` that made it.
    version: i64,
    /// Its program, by its index in `Table::paths`.
    program: u32,
    /// Its own `exec` line: the 1-based index of its file in `Table::files`, `None` once that
    /// file has left the front of the log, and the line's offset.
    file: Option<std::num::NonZeroU32>,
    offset: u64,
    /// The image it had when it was forked, by its index in `Table::paths`, and the pid version
    /// the fork drew, when known.
    fork: Option<(u32, i64)>,
    /// When the process started, as its line gives it, in nanoseconds since the epoch: a process
    /// keeps it from fork to exit, across every `exec`. What a sequence's key names a process by
    /// (`sequences::nanos`). No process starts at the epoch itself, so the entry stays as small as
    /// `the_table_holds_no_command_line` holds it.
    started: Option<std::num::NonZeroI64>,
    /// The lowest pid version known to be this process: its fork's, else the image's before the
    /// first `exec` read. A version from it to `version` names this process, by the one counter
    /// (see the module's assumptions).
    lowest: i64,
}

/// A log file the table has read, in the order of the log: the last is where it stands.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Clone, Debug)]
struct Consumed {
    key: Key,
    name: String,
    inode: u64,
    /// Every byte before this was read.
    to: u64,
    /// The file's length when the table last read in it.
    len: u64,
    /// The sequence matcher's clock (`sequences::State::clock`) when the table last read in this
    /// file, if sequence rules were active.
    clock: Option<i64>,
}

/// The pid version below which, and at which, a fork may have been followed by an `exec` of the
/// parent that the table did not read, with why. `at` never goes down within a segment.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Clone, Copy, Debug)]
struct Mark {
    at: i64,
    why: Cause,
}

impl Default for Mark {
    /// Before any line nothing is proven.
    fn default() -> Mark {
        Mark {
            at: i64::MAX,
            why: Cause::ParentStartNotInLog,
        }
    }
}

/// The memory of processes, at a place in the log. Built from the log files present by the one
/// reader of the log (`place`), which keeps it between its reads (`events::Reader`).
#[cfg_attr(test, derive(PartialEq))]
#[derive(Clone, Debug, Default)]
pub struct Table {
    entries: HashMap<i64, Entry>,
    /// Every program path the entries name, each once, and the paths read since the oldest file
    /// last left the log, which `expire` lets go of when no entry names them: at most the paths
    /// of the lines the log holds and two per entry, one entry per pid, so a few thousand.
    paths: Vec<Arc<str>>,
    path_of: HashMap<Arc<str>, u32>,
    files: Vec<Consumed>,
    /// The run of the filter, from the file's name, and the last `seq_num` of a program start,
    /// of the segment.
    run: Option<u64>,
    last_seq: Option<u64>,
    /// The highest pid version of a program start read in the segment.
    top: Option<i64>,
    mark: Mark,
}

/// The key every program start the collector's filter writes holds near its start, and no JSON
/// text can hold unescaped (`scripts/event-level/filter.jq` writes it fourth); a file event has
/// none. Only a line holding it is read into the table, whether the reading evaluates the line or
/// only reads it into the table (`scanned`), so both are taken by one test.
const KEY: &[u8] = b"\"global_seq_num\":";
/// How far into a line the key is looked for: past the three numbers before it.
const KEY_WITHIN: usize = 128;

fn keyed(bytes: &[u8]) -> bool {
    bytes[..bytes.len().min(KEY_WITHIN)]
        .windows(KEY.len())
        .any(|w| w == KEY)
}

impl Table {
    /// Brings the table to the place just before `from` in `files[k]`, reading into it every line
    /// between where it stands and there. When oldest files it read have left the front of `files`
    /// while the remaining files it read still begin `files` intact in order, those front files
    /// are dropped (`expire`) without re-reading the remaining log or resetting `walk.state`. When
    /// any other file it read was deleted, inserted, reordered, replaced or written to again, when
    /// all files it read are gone, or when the place is before where it stands, it is built again
    /// from the oldest line kept, so it equals a table built from nothing. `files` are listed in
    /// the order of the log, each read through the handle the look opened (`events::LogFile::file`).
    /// The state of the sequences stands where the table stands (`walk`): it is built again with
    /// it and moved by the same lines.
    pub(crate) fn place(
        &mut self,
        files: &[LogFile],
        k: usize,
        from: u64,
        walk: &mut crate::events::Walk,
    ) -> std::io::Result<()> {
        match self.holds(files, k, from, walk.window, walk.state.clock()) {
            Some(d) => self.expire(d, walk),
            None => {
                *self = Table::default();
                walk.state.reset();
            }
        }
        let start = self.files.len().saturating_sub(1);
        for (i, f) in files.iter().enumerate().take(k + 1).skip(start) {
            let resume = (i + 1 == self.files.len()).then(|| self.files[i].to);
            let upto = (i == k).then_some(from);
            crate::events::scan(f, resume.unwrap_or(0), upto, self, walk)?;
        }
        Ok(())
    }

    /// Drops the `d` oldest files that have left the front of the log, shifting surviving entries'
    /// file indices, clearing the file of entries whose own start was in a dropped file, and
    /// evicting expired pending sequences. Then lets go of every program path no entry names, as
    /// its program or its image at fork (`compact`), so the paths a table kept for weeks holds stay
    /// as few as those of its entries and of the log.
    fn expire(&mut self, d: usize, walk: &mut crate::events::Walk) {
        if d == 0 {
            return;
        }
        if let Some(w) = walk.window {
            walk.state.evict(w);
        }
        self.files.drain(..d);
        let d = d as u32;
        for e in self.entries.values_mut() {
            e.file = e
                .file
                .and_then(|f| f.get().checked_sub(d))
                .and_then(std::num::NonZeroU32::new);
        }
        self.compact();
    }

    /// Keeps in `paths` only the paths an entry names, in the order they were first read, so a
    /// compaction that drops nothing leaves the table as it was; rewrites every entry's indices to
    /// them and builds `path_of` again.
    fn compact(&mut self) {
        const UNNAMED: u32 = u32::MAX;
        let mut to = vec![UNNAMED; self.paths.len()];
        for e in self.entries.values() {
            to[e.program as usize] = 0;
            if let Some((image, _)) = e.fork {
                to[image as usize] = 0;
            }
        }
        for (i, p) in std::mem::take(&mut self.paths).into_iter().enumerate() {
            if to[i] != UNNAMED {
                to[i] = self.paths.len() as u32;
                self.paths.push(p);
            }
        }
        for e in self.entries.values_mut() {
            e.program = to[e.program as usize];
            if let Some((image, _)) = &mut e.fork {
                *image = to[*image as usize];
            }
        }
        self.path_of = (self.paths.iter().cloned()).zip(0..).collect();
    }

    /// The index of the program path `p` in `paths`, kept there once.
    fn path(&mut self, p: &str) -> u32 {
        if let Some(i) = self.path_of.get(p) {
            return *i;
        }
        let i = self.paths.len() as u32;
        let p: Arc<str> = Arc::from(p);
        self.paths.push(p.clone());
        self.path_of.insert(p, i);
        i
    }

    /// Whether the place, `from` in `files[k]`, is not before where the table stands, and the
    /// files the table read still begin `files`, up to `d` oldest files that have left the front
    /// of the log (`Some(d)`, `0 <= d < self.files.len()`, or `Some(0)` for an empty table):
    /// `files` holds each surviving file it read at its place in the order, by its name and inode,
    /// as long as it was for one it read whole and at least as long as it read for the one it
    /// stands in, its length now from its handle. Any other file deleted, inserted, reordered,
    /// replaced or written to again before the listing fails it (`None`); one deleted or replaced
    /// since is still read through the handle, as the look saw it. The file of the place is judged
    /// by its inode alone: the reader took the place within its length.
    fn holds(
        &self,
        files: &[LogFile],
        k: usize,
        from: u64,
        window: Option<i64>,
        clock: Option<i64>,
    ) -> Option<usize> {
        let Some(last) = self.files.last() else {
            return Some(0);
        };
        let first = files.first()?;
        let d = self.files.iter().position(|c| c.name == first.name)?;
        if d > 0
            && let Some(window) = window
        {
            let dropped = &self.files[d - 1];
            if dropped.key.run == last.key.run
                && clock
                    .zip(dropped.clock)
                    .is_none_or(|(now, at)| now.saturating_sub(at) <= window)
            {
                return None;
            }
        }
        let kept = self.files.len() - d;
        let ahead = k + 1 > kept || (k + 1 == kept && from >= last.to);
        // One that could not be opened is as long as the listing found it.
        let len = |f: &LogFile| {
            f.handle()
                .and_then(|h| h.metadata())
                .map_or(f.len, |m| m.len())
        };
        let same = ahead
            && self.files[d..].iter().enumerate().all(|(i, c)| {
                files.get(i).is_some_and(|f| {
                    f.name == c.name
                        && f.inode == c.inode
                        && match (i == k, i + 1 == kept) {
                            (true, _) => true,
                            (false, true) => len(f) >= c.to,
                            (false, false) => len(f) == c.len,
                        }
                })
            });
        same.then_some(d)
    }

    /// The table starts reading the log file `name`, of inode `inode`, or reads on in it.
    pub(crate) fn enter(&mut self, key: Key, name: &str, inode: u64) {
        if self.files.last().is_some_and(|c| c.key == key) {
            return;
        }
        self.files.push(Consumed {
            key,
            name: name.to_string(),
            inode,
            to: 0,
            len: 0,
            clock: None,
        });
    }

    /// The table has read the file it stands in up to `to`, and it was `len` long, or longer when
    /// it read past that, leaving the sequence matcher's clock at `clock`.
    pub(crate) fn reached(&mut self, to: u64, len: u64, clock: Option<i64>) {
        if let Some(c) = self.files.last_mut() {
            c.to = to;
            c.len = len.max(to);
            c.clock = clock;
        }
    }

    /// A whole line, at `offset` in the file the table stands in, that the reading does not
    /// evaluate here: read into the table as an evaluated one is (`start`).
    pub(crate) fn scanned(&mut self, offset: u64, bytes: &[u8]) {
        if keyed(bytes)
            && let Ok(Line::Exec { seq, start, .. }) = crate::events::line(bytes)
        {
            self.feed(offset, seq, &start);
        }
    }

    /// The parent and responsible process of the program start `s`, numbered `seq`, whose line
    /// `bytes` begins at `offset` in the file the table stands in; the line is then read into the
    /// table. A line without the key the table reads by (`KEY`) is not read into it, however it is
    /// read, and neither process is found. With them, when the table holds the process that drew
    /// the parent token's version, that process's start time (`Entry::started`), which a
    /// sequence's key names it by.
    pub(crate) fn start(
        &mut self,
        offset: u64,
        bytes: &[u8],
        seq: u64,
        s: &ProcessStart,
    ) -> Resolved {
        match keyed(bytes) {
            true => self.feed(offset, seq, s),
            false => Resolved {
                parent: Parent::nothing(Cause::CollectorDoesNotKeep),
                named: None,
                responsible: None,
            },
        }
    }

    fn feed(&mut self, offset: u64, seq: u64, s: &ProcessStart) -> Resolved {
        let run = self.files.last().map(|c| c.key.run);
        let first = self.last_seq.is_none();
        // A new run of the filter, or a number at or below the last, is a restart of the
        // collector or a boot, which cannot be told apart: a new segment, and nothing read before
        // it is joined.
        let cut = first || self.run != run || self.last_seq.is_some_and(|l| seq <= l);
        let mut why = None;
        if cut {
            self.entries.clear();
            self.paths.clear();
            self.path_of.clear();
            self.top = None;
            why = Some(match first {
                true => Cause::ParentStartNotInLog,
                false => Cause::Restart,
            });
        } else if self.last_seq.is_some_and(|l| seq > l + 1) {
            why = Some(Cause::Lost);
        }
        self.run = run;
        self.last_seq = Some(seq);
        let version = s.who.pid_version;
        let before = s.who.instigator.pid_version;
        // One counter (see the module's assumptions): every `exec` draws a version above every
        // version drawn before it, the image it replaces among them. A version out of that order
        // makes the table distrust what it read so far.
        let disorder = version
            .is_some_and(|v| self.top.is_some_and(|t| v <= t) || before.is_some_and(|b| b >= v));
        if disorder {
            why.get_or_insert(Cause::Lost);
        }
        self.top = self.top.max(version);
        if let Some(why) = why {
            // The highest version read, this line's included: a fork above it came after
            // whatever was missed.
            let at = self.top.unwrap_or(i64::MAX);
            let at = if cut { at } else { self.mark.at.max(at) };
            self.mark = Mark { at, why };
        }
        // A line that does not give its own pid version cannot be ordered, and an image the
        // table cannot name stands at its pid: nothing is proven for the rest of the segment.
        if version.is_none() {
            self.mark = Mark {
                at: i64::MAX,
                why: Cause::Lost,
            };
        }
        let fork = self.fork_of(s);
        let parent = self.resolve(s, fork.as_ref());
        let named = self.started_of(&s.who.parent);
        match version {
            Some(version) => {
                let program = self.path(&s.executable);
                // The image before this `exec` is this process, so its version is this process's
                // too; when the table holds that image, what it knew of the process stands.
                let held = (self.entries.get(&s.pid))
                    .filter(|e| before == Some(e.version))
                    .map(|e| e.lowest);
                let lowest = held.or(before).unwrap_or(version).min(version);
                let fork = fork.map(|(image, at)| (self.path(&image), at));
                let entry = Entry {
                    version,
                    program,
                    file: std::num::NonZeroU32::new(self.files.len() as u32),
                    offset,
                    fork,
                    started: (s.who.started.as_deref())
                        .and_then(crate::sequences::nanos)
                        .and_then(std::num::NonZeroI64::new),
                    lowest,
                };
                self.entries.insert(s.pid, entry);
            }
            None => {
                self.entries.remove(&s.pid);
            }
        }
        let responsible = self.responsible(s, &parent);
        Resolved {
            parent,
            named,
            responsible,
        }
    }

    /// The program of the process `s.who.responsible` names, from what the table holds now (which
    /// already includes `s` itself when `s` carries its pid version), or from `parent` when the
    /// token is the parent's. A pid with a version other than the remembered start's is never
    /// joined.
    ///
    /// Rests on Apple's Endpoint Security documentation for `responsible_audit_token`: the token
    /// names the responsible process by pid and pid version within a boot, and names the target's
    /// own token when the process is responsible for itself; not verified beyond that.
    fn responsible(&self, s: &ProcessStart, parent: &Parent) -> Option<Arc<str>> {
        let (pid, version) = (s.who.responsible.pid?, s.who.responsible.pid_version?);
        if let Some(e) = self.entries.get(&pid).filter(|e| e.version == version) {
            return Some(self.paths[e.program as usize].clone());
        }
        if s.who.parent.pid == Some(pid) && s.who.parent.pid_version == Some(version) {
            return parent.program.clone();
        }
        None
    }

    /// The start time of the process the token names, when the table holds the process that drew
    /// its version: a version from the lowest known to be the process at its pid to its latest
    /// names it, by the one counter, and any other names another process or one not known.
    fn started_of(&self, token: &crate::events::Identity) -> Option<i64> {
        let (pid, version) = (token.pid?, token.pid_version?);
        let e = self.entries.get(&pid)?;
        (e.lowest <= version && version <= e.version)
            .then_some(e.started)
            .flatten()
            .map(std::num::NonZeroI64::get)
    }

    /// The image the process of `s` had when it was forked, and the pid version the fork drew.
    /// When the image before this `exec` is the one the table holds at its pid, by its pid
    /// version, it is what the table holds for that image: a fork is a fork whatever `exec`s
    /// follow. Otherwise it is the image before this `exec`, eslogger's `process`, with its pid
    /// version, which is the fork's only when no `exec` of the process lies between: the table
    /// uses it only for a fork above its mark (`resolve`), and an `exec` that drew that version
    /// after the mark would have been read and would be the image the table holds. A pid reused
    /// by another process is never the image the table holds, since its pid version is new.
    fn fork_of(&self, s: &ProcessStart) -> Option<(Arc<str>, i64)> {
        let before = s.who.instigator.pid_version?;
        if let Some(e) = self.entries.get(&s.pid).filter(|e| e.version == before) {
            return e
                .fork
                .map(|(image, at)| (self.paths[image as usize].clone(), at));
        }
        Some((Arc::from(s.parent_executable.as_deref()?), before))
    }

    /// The parent of `s`, whose own image at fork is `fork`, from what the table holds now.
    fn resolve(&self, s: &ProcessStart, fork: Option<&(Arc<str>, i64)>) -> Parent {
        let (pid, version) = (s.who.parent.pid, s.who.parent.pid_version);
        // Joined by the whole token, within the segment, to a line read before this one: a pid
        // with its version names one image within a boot, and the table holds only the latest
        // image of each pid, so an older version at the same pid never joins.
        let joined = pid
            .zip(version)
            .and_then(|(p, v)| self.entries.get(&p).filter(|e| e.version == v));
        if let Some(e) = joined {
            let at = e.file.map(|f| {
                let c = &self.files[f.get() as usize - 1];
                LinePlace {
                    file: c.name.clone(),
                    inode: c.inode,
                    offset: e.offset,
                }
            });
            return Parent {
                found: Found::OwnStart,
                program: Some(self.paths[e.program as usize].clone()),
                cause: at.is_none().then_some(Cause::LineGone),
                at,
                args: None,
            };
        }
        // macOS gives an orphan to launchd, pid 1, and launchd starts a launch job through an
        // `exec` in place (`xpcproxy`): a token that names pid 1 names launchd either way. The
        // parent is the process the token names, so the line's `ppid` is not asked.
        if pid == Some(1) {
            return Parent {
                found: Found::Launchd,
                program: Some(Arc::from(LAUNCHD)),
                cause: Some(Cause::ParentIsLaunchd),
                at: None,
                args: None,
            };
        }
        let (Some(_), Some(version)) = (pid, version) else {
            return Parent::nothing(Cause::CollectorDoesNotKeep);
        };
        // The image at fork is the parent's image now when no `exec` of the parent came after the
        // fork. With one counter, such an `exec` would have drawn a version above the fork's, and
        // the token names the parent's version now: below the fork's, none came. A fork above the
        // mark is also one after which nothing was missed, so such an `exec` would have been read
        // and joined; this takes the starts on either side of the mark to be in the order of their
        // pid versions. A token naming a pid other than 1 means the child was never reparented, so
        // the forking process is the one the token names.
        match fork {
            Some((image, at)) if *at > self.mark.at && version < *at => Parent {
                found: Found::ImageAtFork,
                program: Some(image.clone()),
                cause: Some(Cause::ParentStartNotInLog),
                at: None,
                args: None,
            },
            Some((_, at)) if *at > self.mark.at => Parent::nothing(Cause::Lost),
            _ => Parent::nothing(self.mark.why),
        }
    }
}

/// The arguments of the parent the child's line names by `token`, its parent's audit token, read
/// again from the parent's own line at `at` in the log under `root`. Given only when that line is
/// shown to be the parent's start: a program start whose own pid and pid version are the token's.
/// Its file gone from the log, or another file under its name now, is `LineGone`; any other line
/// there, or none, is `NotItsStart`. So another process's arguments are never given. With them
/// comes the length of the line read, its newline counted, as `events::at_line` gives a match's,
/// so that an answer counts both against its budget. A failure to read is the reason, in the
/// program's words.
pub fn arguments(
    root: &std::path::Path,
    at: &LinePlace,
    token: &crate::events::Identity,
) -> Result<Result<(Vec<String>, usize), Cause>, String> {
    use crate::events::Held;
    let bytes = match crate::events::line_at(root, &at.file, at.inode, at.offset)? {
        Held::Gone => return Ok(Err(Cause::LineGone)),
        Held::NoLine => return Ok(Err(Cause::NotItsStart)),
        Held::Line(bytes) => bytes,
    };
    let n = bytes.len() + 1;
    Ok(match crate::events::line(&bytes) {
        Ok(Line::Exec { start, .. })
            if token.pid == Some(start.pid)
                && token.pid_version.is_some()
                && token.pid_version == start.who.pid_version =>
        {
            Ok((start.args, n))
        }
        _ => Err(Cause::NotItsStart),
    })
}

/// Reads the arguments of `p`, the parent the child's line names by `token`, again from its own
/// line under `root` (`arguments`), when it was found by its own start: into `p.args`, or, when
/// they cannot be given, why into `p.cause`, a start
/// whose place was not kept as `LineGone`. The length of the line read, its newline counted, or 0
/// when none was. A failure to read is the reason, in the program's words.
pub fn read_args(
    root: &std::path::Path,
    p: &mut Parent,
    token: &crate::events::Identity,
) -> Result<usize, String> {
    if p.found != Found::OwnStart {
        return Ok(0);
    }
    let read = match &p.at {
        Some(at) => arguments(root, at, token)?,
        None => Err(Cause::LineGone),
    };
    Ok(match read {
        Ok((args, n)) => {
            p.args = Some(args);
            n
        }
        Err(cause) => {
            p.cause = Some(cause);
            0
        }
    })
}

#[cfg(test)]
mod tests;
