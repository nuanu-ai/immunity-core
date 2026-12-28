//! The parent of a program start as it is recorded: how it was found, why its arguments are
//! not known, and where its own line is. The table that finds it is `parents`, a layer above.
//! What the numbering and pid versions of program starts prove (`Order`) is read here, by that
//! table and by the reading of ancestors.

use std::collections::HashSet;
use std::sync::Arc;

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
    /// A loss, a line whose pid version the table could not order, or a line it could not read,
    /// which may hide an earlier `exec` of the child or one of the parent after the fork.
    Lost,
    /// The line does not carry who the processes are: an earlier collector wrote it.
    CollectorDoesNotKeep,
    /// The two below are said only when the parent's arguments are read again from its own line
    /// (`own_start`): its file has left the log, or is another file under its name now.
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

/// What the parent's own start line gives of its signer.
#[derive(Clone, Debug, PartialEq)]
pub struct Signer {
    pub signing_id: Option<String>,
    pub team_id: Option<String>,
    pub platform_binary: Option<bool>,
    pub codesigning_flags: Option<i64>,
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
    /// asked about the child needs its line (`own_start`), for that rule and a finding's evidence.
    /// Never set by the table, which keeps no command line, and never written to the record.
    pub args: Option<Vec<String>>,
    /// Read with the arguments, only from a line that keeps the signer. Never recorded.
    pub signer: Option<Signer>,
}

/// What the numbering of program starts and their pid versions prove in one segment of the log:
/// where it began, and the pid version at and below which an `exec` may have been missed, with
/// why (`mark`). Read by the table of parents (`parents`) and by the reading of ancestors
/// (`ancestors`), each start in the order of the log.
///
/// What the mark is for: the image a process had before its `exec` is its image at fork only when
/// no earlier `exec` of the same process was missed. macOS draws the pid version of a fork and of
/// an `exec` from one counter (`parents` says the assumption), so a version drawn after every
/// missed `exec` is above all of theirs.
///
/// Two processes that run `exec` side by side can reach the log in the other order than their
/// versions were drawn. With the numbering unbroken that misses nothing, since the lines of one
/// process keep their own order. Where lines were missed it matters: a missed one may have drawn a
/// version above every version read by then. So the bound is taken from a process and not from the
/// order of the lines: a process whose `exec` was read after the missed ones, and which then runs
/// another, drew the version of the second after the first was numbered, so after every missed one
/// was (`after`).
#[cfg_attr(test, derive(PartialEq))]
#[derive(Clone, Debug, Default)]
pub(crate) struct Order {
    /// The run of the filter, from the file's name, and the last `seq_num` of a program start,
    /// of the segment.
    run: Option<u64>,
    last_seq: Option<u64>,
    /// The highest pid version of a program start read in the segment.
    top: Option<i64>,
    /// The mark never stands below this in the segment.
    floor: i64,
    /// Whether what was missed last, a loss or what came before the segment, may have drawn a
    /// version above the highest read by then: at a loss always, at the beginning of a segment
    /// once a start is read out of the order of the versions.
    unordered: bool,
    /// A version drawn after everything missed, once one is proven.
    after: Option<i64>,
    /// The versions read since the last miss, while `after` is not known. A launch job alone, which
    /// runs `xpcproxy` and then its program, ends it, so it stays short.
    since: HashSet<i64>,
    pub(crate) mark: Mark,
}

/// The pid version at and below which an `exec` may have been missed, with why. `at` is
/// `i64::MAX` while nothing bounds what was missed (`Order`).
#[cfg_attr(test, derive(PartialEq))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct Mark {
    pub(crate) at: i64,
    pub(crate) why: Cause,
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

impl Order {
    /// Reads the program start numbered `seq` in the run `run`, whose pid version is `version`
    /// and whose image before its `exec` had `before`. Returns why a segment begins at it: the
    /// first start read (`ParentStartNotInLog`), or a new run of the filter or a number at or
    /// below the last (`Restart`), which is a restart of the collector or a boot and cannot be
    /// told apart, so nothing read before it is joined.
    pub(crate) fn start(
        &mut self,
        run: Option<u64>,
        seq: u64,
        version: Option<i64>,
        before: Option<i64>,
    ) -> Option<Cause> {
        let first = self.last_seq.is_none();
        let cut = first || self.run != run || self.last_seq.is_some_and(|l| seq <= l);
        let began = cut.then_some(match first {
            true => Cause::ParentStartNotInLog,
            false => Cause::Restart,
        });
        let gap = !cut && self.last_seq.is_some_and(|l| seq > l + 1);
        self.run = run;
        self.last_seq = Some(seq);
        if let Some(why) = began {
            // What came before the segment is taken to have drawn versions below its first
            // line's, until a start out of order shows otherwise.
            self.top = None;
            self.floor = version.unwrap_or(i64::MAX);
            self.mark.why = why;
        }
        if gap {
            self.mark.why = Cause::Lost;
        }
        if cut || gap {
            self.unordered = gap;
            self.after = None;
            self.since.clear();
        }
        self.unordered |= version.zip(self.top).is_some_and(|(v, top)| v <= top);
        self.top = self.top.max(version);
        match version {
            // A version not above the one it replaces is not the one counter's: what was read so
            // far is distrusted.
            Some(v) if before.is_some_and(|b| b >= v) => {
                self.floor = self.floor.max(self.top.unwrap_or(v));
                if !cut {
                    self.mark.why = Cause::Lost;
                }
            }
            Some(v) if self.after.is_none() => {
                if before.is_some_and(|b| self.since.contains(&b)) {
                    self.after = Some(v);
                    self.since = HashSet::new();
                } else {
                    self.since.insert(v);
                }
            }
            Some(_) => {}
            // A line that does not give its own pid version cannot be ordered, and an image that
            // cannot be named stands at its pid: nothing is proven for the rest of the segment.
            None => {
                self.floor = i64::MAX;
                self.mark.why = Cause::Lost;
            }
        }
        self.mark.at = match self.unordered {
            true => (self.floor).max(self.after.map_or(i64::MAX, |v| v - 1)),
            false => self.floor,
        };
        began
    }
}
