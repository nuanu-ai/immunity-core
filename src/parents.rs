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
//!    parent, used only when the pid versions show that no `exec` of the parent lies between
//!    that fork and the child's, and that no earlier `exec` of the child was missed. Its program only.
//! 4. `Forked`: the parent only forked and ran no `exec` since. Its `fork` line, joined by the same
//!    token within the segment, names the process it was forked from, and it runs that process's
//!    program with its arguments, so what is known of that process's start is known of it. Through
//!    further forks it is the same start. When that start is not held, the program the `fork` line
//!    gives, and no arguments.
//! 5. `Nothing`, with a cause.
//!
//! A fork that was lost gives nothing: a start whose parent it made is found by the third way or not.
//!
//! The arguments and signer can be known only by the first way and the fourth, and an answer reads them
//! again from the line of that start only while the line there is that start (`own_start`): for a
//! parent that only forked, it must carry the token the table held for the process forked from, not
//! the parent's own. Every other way, and a line gone or another at its place, says why not
//! (`Cause`).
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
//! - A forked process runs the program its parent had at the fork, with its arguments, until an
//!   `exec` of its own, and the `fork` line's `process` carries the parent's pid version at the fork.
//! - A `fork` line may be read before or after lines of other processes, but one that comes after a
//!   start at the same pid with its version or a later one changes nothing (`Table::fork`).
//! - A child whose parent token names a pid other than 1 was never reparented: macOS gives an
//!   orphan to launchd.
//! - A launch job is started by launchd through an `exec` in place (`xpcproxy`), so its program's
//!   parent token names pid 1.
//! - A program start is numbered in the log after its pid version is drawn and before the program
//!   it starts runs, so the starts of one process are numbered in the order it made them. The
//!   starts of two processes may be numbered in the other order than their versions. The bound
//!   after a loss, and at the beginning of a segment, rests on this alone (`Order`).
//! - For the responsible process, `event.exec.target.responsible_audit_token` carries the pid and
//!   pid version of the process macOS holds responsible for the start, and carries the start's own
//!   target token when the process is responsible for itself; a pid with its version names one
//!   program image within a boot. This follows Apple's Endpoint Security documentation for
//!   `es_process_t::responsible_audit_token` and is not verified beyond it. That macOS's
//!   responsible process stands in for Elastic's effective parent is not documented, so the
//!   evaluator uses it only where a wrong value cannot silence a rule (`sigma::unknown`).

use crate::event_log::parent::Order;
pub use crate::event_log::parent::{Cause, Found, LinePlace, Parent};
// Only a line holding the key of a program start is read into the table, whether the reading
// evaluates the line or only reads it into the table (`scanned`), so both are taken by one test.
use crate::event_log::decode::{forked, keyed};
use crate::event_log::files::{HEAD, head_of};
use crate::event_log::types::Fork;
use crate::events::{FileEvent, Key, Line, LogFile, ProcessStart};
use std::collections::HashMap;
use std::sync::Arc;

/// Where launchd's program is, on every Mac.
pub const LAUNCHD: &str = "/sbin/launchd";

impl Parent {
    fn nothing(cause: Cause) -> Parent {
        Parent {
            found: Found::Nothing,
            program: None,
            cause: Some(cause),
            at: None,
            origin: None,
            args: None,
            signer: None,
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
    /// The pid version of this image, from the `exec` or the fork that made it.
    version: i64,
    /// Its program, by its index in `Table::paths`.
    program: u32,
    /// The `exec` line of `source`: the 1-based index of its file in `Table::files`, `None` once
    /// that file has left the front of the log, and the line's offset.
    file: Option<std::num::NonZeroU32>,
    offset: u64,
    source: Source,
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

/// Whose start a process's arguments come from.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Source {
    /// Its own.
    Own,
    /// That of the process it was forked from, by the pid and pid version its line carries.
    Forked(i64, i64),
    /// It was forked from a process whose start is not in the log.
    NotRead,
}

/// A log file the table has read, in the order of the log: the last is where it stands.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Clone, Debug)]
struct Consumed {
    key: Key,
    name: String,
    inode: u64,
    /// Its first bytes (`head_of`) when the table began to read it: one written again from its
    /// start on the same inode is another file.
    head: Vec<u8>,
    /// Every byte before this was read.
    to: u64,
    /// The file's length when the table last read in it.
    len: u64,
    /// The sequence matcher's clock (`sequences::State::clock`) when the table last read in this
    /// file, if sequence rules were active.
    clock: Option<i64>,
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
    /// Where the segment began and what its numbering and pid versions prove.
    order: Order,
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
        for i in start..=k {
            let resume = (i + 1 == self.files.len()).then(|| self.files[i].to);
            let upto = (i == k).then_some(from);
            crate::events::scan(files, i, resume.unwrap_or(0), upto, self, walk)?;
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
        if walk.window.is_some() {
            walk.state.evict(walk.rules);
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
    /// since is still read through the handle, as the look saw it. The length of the file of the
    /// place is not asked: the reader took the place within it. The one the table stands in also
    /// begins with the bytes it began with when the table read it, unless it cannot be opened now:
    /// only the file being written is written again from its start.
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
        let begins = |f: &LogFile, head: &[u8]| {
            let first = f.handle().and_then(|h| head_of(h, HEAD as u64));
            first.map_or(true, |first| first.starts_with(head))
        };
        let same = ahead
            && self.files[d..].iter().enumerate().all(|(i, c)| {
                files.get(i).is_some_and(|f| {
                    f.name == c.name
                        && f.inode == c.inode
                        && (i + 1 < kept || begins(f, &c.head))
                        && match (i == k, i + 1 == kept) {
                            (true, _) => true,
                            (false, true) => len(f) >= c.to,
                            (false, false) => len(f) == c.len,
                        }
                })
            });
        same.then_some(d)
    }

    /// The table starts reading the log file `name`, of inode `inode` and first bytes `head`, or
    /// reads on in it.
    pub(crate) fn enter(&mut self, key: Key, name: &str, inode: u64, head: Vec<u8>) {
        if self.files.last().is_some_and(|c| c.key == key) {
            return;
        }
        self.files.push(Consumed {
            key,
            name: name.to_string(),
            inode,
            head,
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
        if !keyed(bytes) && !forked(bytes) {
            return;
        }
        match crate::events::line(bytes) {
            Ok(Line::Exec { seq, start, .. }) => {
                self.start(offset, bytes, seq, &start);
            }
            Ok(Line::Fork {
                seq: Some(seq),
                fork: Some(f),
            }) => self.fork(bytes, seq, &f),
            _ => {}
        }
    }

    /// Reads the fork `f`, numbered `seq`, on the line `bytes` into the table: the process forked
    /// has the program and the start of the one that forked, as the table holds it at the version
    /// the line names, whatever that one runs later. A line the scan would pass over is not read
    /// (`forked`), nor a fork not of the segment (`Order::fork`), nor one that comes after a
    /// program started at the pid by that process or a later one.
    pub(crate) fn fork(&mut self, bytes: &[u8], seq: u64, f: &Fork) {
        let run = self.files.last().map(|c| c.key.run);
        if !forked(bytes) || !self.order.fork(run, seq) {
            return;
        }
        let ((pid, version), (by, by_version)) = (f.child, f.parent);
        if (self.entries.get(&pid)).is_some_and(|e| e.version >= version) {
            return;
        }
        let from = self.entries.get(&by).filter(|e| e.version == by_version);
        let (program, file, offset, source) = match from {
            Some(e) => {
                let source = match e.source {
                    Source::Own => Source::Forked(by, by_version),
                    other => other,
                };
                (e.program, e.file, e.offset, source)
            }
            None => (self.path(&f.program), None, 0, Source::NotRead),
        };
        let entry = Entry {
            version,
            program,
            file,
            offset,
            source,
            fork: Some((program, version)),
            started: started(&f.started),
            lowest: version,
        };
        self.entries.insert(pid, entry);
    }

    /// The parent and responsible process of the program start `s`, numbered `seq`, whose line
    /// `bytes` begins at `offset` in the file the table stands in; the line is then read into the
    /// table. A line without the key the table reads by (`keyed`) is not read into it, however it is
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
        let version = s.who.pid_version;
        let before = s.who.instigator.pid_version;
        // A new segment: nothing read before it is joined.
        if self.order.start(run, seq, s.pid, version, before).is_some() {
            self.entries.clear();
            self.paths.clear();
            self.path_of.clear();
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
                    source: Source::Own,
                    fork,
                    started: started(&s.who.started),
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
        // Joined by the whole token, within the segment, to a start or a fork read before this
        // one: a pid with its version names one image within a boot, and the table holds only the latest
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
            let gone = at.is_none().then_some(Cause::LineGone);
            let (found, cause, origin) = match e.source {
                Source::Own => (Found::OwnStart, gone, None),
                Source::Forked(pid, version) => (Found::Forked, gone, Some((pid, version))),
                Source::NotRead => (Found::Forked, Some(Cause::ParentStartNotInLog), None),
            };
            return Parent {
                found,
                program: Some(self.paths[e.program as usize].clone()),
                cause,
                at,
                origin,
                args: None,
                signer: None,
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
                origin: None,
                args: None,
                signer: None,
            };
        }
        let (Some(_), Some(version)) = (pid, version) else {
            return Parent::nothing(Cause::CollectorDoesNotKeep);
        };
        // The image at fork is the parent's image now when no `exec` of the parent came after the
        // fork. With one counter, such an `exec` would have drawn a version above the fork's, and
        // the token names the parent's version now: below the fork's, none came, whatever was missed
        // or read out of order. The mark answers for the image alone: above it, no missed `exec` of
        // the child drew the version taken for its fork's (`Order`). A token naming a pid other than 1 means the child was never reparented, so
        // the forking process is the one the token names.
        match fork {
            Some((image, at)) if *at > self.order.mark.at && version < *at => Parent {
                found: Found::ImageAtFork,
                program: Some(image.clone()),
                cause: Some(Cause::ParentStartNotInLog),
                at: None,
                origin: None,
                args: None,
                signer: None,
            },
            Some((_, at)) if *at > self.order.mark.at => Parent::nothing(Cause::Lost),
            _ => Parent::nothing(self.order.mark.why),
        }
    }
}

/// When a process started, as its line gives it, as an entry keeps it.
fn started(text: &Option<String>) -> Option<std::num::NonZeroI64> {
    (text.as_deref())
        .and_then(crate::sequences::nanos)
        .and_then(std::num::NonZeroI64::new)
}

impl Table {
    /// Where the line of the program start is that made the image of the process `pid` with this
    /// pid version, while the log holds it. No other image of the pid is given for it, and none for
    /// a process that only forked, which has no start of its own.
    fn start_of(&self, pid: i64, version: i64) -> Option<LinePlace> {
        let e =
            (self.entries.get(&pid)).filter(|e| e.version == version && e.source == Source::Own)?;
        let c = &self.files[e.file?.get() as usize - 1];
        // A run that has no start yet may be of another boot, which counts the versions anew.
        (c.key.run == self.files.last()?.key.run).then_some(())?;
        Some(LinePlace {
            file: c.name.clone(),
            inode: c.inode,
            offset: e.offset,
        })
    }

    /// Joins the connection `e` to the program start of its process, with the parent of that
    /// start as the table holds it now, when the log holds it.
    pub(crate) fn join(&self, root: &std::path::Path, e: &mut FileEvent) -> Result<(), String> {
        let (pid, version) = (e.instigator.pid, e.instigator.pid_version);
        let at = (pid.zip(version)).and_then(|(pid, version)| self.start_of(pid, version));
        let Some(at) = at else { return Ok(()) };
        if let Some((start, _)) = read_start(root, &at, e)? {
            let parent = self.resolve(&start, None).program;
            joined(e, *start, parent, at);
        }
        Ok(())
    }
}

/// Fills a connection read again from the log with the program start the record says it joined,
/// at `at`, and the parent's program recorded with it. The length of the start's line, 0 when it
/// is no longer there.
pub(crate) fn rejoin(
    root: &std::path::Path,
    e: &mut FileEvent,
    at: &LinePlace,
    parent: Option<Arc<str>>,
) -> Result<usize, String> {
    Ok(match read_start(root, at, e)? {
        Some((start, n)) => {
            joined(e, *start, parent, at.clone());
            n
        }
        None => 0,
    })
}

/// The start at `at` when it is the start of the connection's process and no later than it.
fn read_start(
    root: &std::path::Path,
    at: &LinePlace,
    e: &FileEvent,
) -> Result<Option<(Box<ProcessStart>, usize)>, String> {
    let read = own_start(root, at, &e.instigator)?.ok();
    // A time that is none is not known to be before the other.
    let instant = crate::events::instant;
    Ok(read.filter(|(s, _)| {
        (instant(&s.timestamp).zip(instant(&e.timestamp))).is_some_and(|(s, c)| s <= c)
    }))
}

fn joined(e: &mut FileEvent, s: ProcessStart, parent: Option<Arc<str>>, at: LinePlace) {
    e.instigator.started = s.who.started;
    (e.instigator.user_id, e.instigator.users) = (s.user_id, s.who.users);
    e.executable = s.executable;
    (e.signing_id, e.team_id, e.platform_binary) = (s.signing_id, s.team_id, s.platform_binary);
    e.codesigning_flags = s.who.codesigning_flags;
    if let Some(c) = &mut e.connection {
        (c.args, c.start) = (s.args, Some(at));
        c.parent = parent.map(|p| p.to_string());
    }
}

/// The start of the process `token` names by its pid and pid version, read again from its line at
/// `at` in the log under `root`. Given only when that line is shown to be its start: a
/// program start whose own pid and pid version are the token's.
/// Its file gone from the log, or another file under its name now, is `LineGone`; any other line
/// there, or none, is `NotItsStart`. So another process's arguments are never given. With them
/// comes the length of the line read, its newline counted, as `events::at_line` gives a match's,
/// so that an answer counts both against its budget. A failure to read is the reason, in the
/// program's words.
fn own_start(
    root: &std::path::Path,
    at: &LinePlace,
    token: &crate::events::Identity,
) -> Result<Result<(Box<ProcessStart>, usize), Cause>, String> {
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
            Ok((start, n))
        }
        _ => Err(Cause::NotItsStart),
    })
}

/// Reads the parent's arguments and signer from the one verified start: of the process `token`,
/// the child's parent token, names, or of the one a parent that only forked comes from.
/// Returns the length including the newline, or zero with the cause in `p` when the line cannot be
/// given. A failure to read is an error.
pub fn read_args(
    root: &std::path::Path,
    p: &mut Parent,
    token: &crate::events::Identity,
) -> Result<usize, String> {
    let origin = p.origin.map(|(pid, version)| crate::events::Identity {
        pid: Some(pid),
        pid_version: Some(version),
        ..Default::default()
    });
    let token = match (p.found, &origin) {
        (Found::OwnStart, _) => token,
        (Found::Forked, Some(origin)) => origin,
        _ => return Ok(0),
    };
    let read = match &p.at {
        Some(at) => own_start(root, at, token)?,
        None => Err(Cause::LineGone),
    };
    Ok(match read {
        Ok((start, n)) => {
            p.args = Some(start.args);
            p.signer = if start.kept & crate::event_log::SIGNATURE != 0 {
                Some(crate::event_log::parent::Signer {
                    signing_id: start.signing_id,
                    team_id: start.team_id,
                    platform_binary: start.platform_binary,
                    codesigning_flags: start.who.codesigning_flags,
                })
            } else {
                None
            };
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
