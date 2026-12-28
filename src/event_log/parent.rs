//! The parent of a program start as it is recorded: how it was found, why its arguments are
//! not known, and where its own line is. The table that finds it is `parents`, a layer above.
//! What the numbering and pid versions of program starts prove (`Order`) is read here, by that
//! table and by the reading of ancestors.

use std::collections::HashMap;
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
    /// It only forked: the start of the process it was forked from.
    Forked,
}

impl Found {
    /// Every way, in the order the counts of the store keep them (`events::TOTAL_COLUMNS`).
    pub const ALL: [Found; 5] = [
        Found::OwnStart,
        Found::Launchd,
        Found::ImageAtFork,
        Found::Nothing,
        Found::Forked,
    ];

    /// The store's word for it, which is also the contract's (`ParentFound`).
    pub fn word(self) -> &'static str {
        match self {
            Found::OwnStart => "own_start",
            Found::Launchd => "launchd",
            Found::ImageAtFork => "image_at_fork",
            Found::Nothing => "not_found",
            Found::Forked => "forked",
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
    /// The start its arguments come from is not in the log: it was before the oldest line kept, its
    /// line was deleted, or the parent only forked and that fork was not read.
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
    /// The two below are said only when the parent's arguments are read again from their line
    /// (`own_start`): its file has left the log, or is another file under its name now.
    LineGone,
    /// The line at its place is not that start.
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

/// Where the `exec` line is that a parent's arguments come from: its log file by name and inode,
/// and the offset where the line begins. The record keeps it with a match, and nothing of the line.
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
    /// Where the line is from which its arguments can be read: for `Found::OwnStart` its own, for
    /// `Found::Forked` the start's it was forked from.
    pub at: Option<LinePlace>,
    /// For `Found::Forked`, the pid and pid version the line at `at` must carry.
    pub origin: Option<(i64, i64)>,
    /// Its arguments, read again from that line by the one reader of the log only when a rule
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
/// process keep their own order. Where lines were missed, at a loss or before the segment, it
/// matters: a missed one may have drawn a version above every version read by then, and nothing
/// need show it. So the bound is taken from a process and not from the order of the lines: a
/// process whose `exec` was read after the missed ones, and which then runs another, drew the
/// version of the second after the first was numbered, so after every missed one was. Until one
/// does, nothing is bounded.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Clone, Debug, Default)]
pub(crate) struct Order {
    /// The run of the filter, from the file's name, and the last `seq_num` of a program start,
    /// of the segment.
    run: Option<u64>,
    last_seq: Option<u64>,
    /// The highest pid version of a program start read in the segment.
    top: Option<i64>,
    /// The version at and below which an `exec` may have been missed, once that is bounded.
    floor: i64,
    /// While nothing bounds what was missed last, the latest version read since then at each pid:
    /// one entry for a pid, however many starts are read, and macOS gives no pid above 99,999
    /// (`PID_MAX` in the published XNU sources). `None` once it is bounded.
    since: Option<HashMap<i64, i64>>,
    /// The number of the last fork taken in the segment, and whether one fell there.
    last_fork: Option<u64>,
    forks_fell: bool,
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
    /// Reads the program start numbered `seq` in the run `run`, of the process `pid`, whose pid
    /// version is `version` and whose image before its `exec` had `before`. Returns why a segment
    /// begins at it: the first start read (`ParentStartNotInLog`), or a new run of the filter or a
    /// number at or below the last (`Restart`), which is a restart of the collector or a boot and
    /// cannot be told apart, so nothing read before it is joined.
    pub(crate) fn start(
        &mut self,
        run: Option<u64>,
        seq: u64,
        pid: i64,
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
        if cut {
            self.top = None;
            self.floor = i64::MIN;
            (self.last_fork, self.forks_fell) = (None, false);
        }
        if cut || gap {
            self.since = Some(HashMap::new());
            self.mark.why = began.unwrap_or(Cause::Lost);
        }
        self.top = self.top.max(version);
        match version {
            // A version not above the one it replaces is not the one counter's: what was read so
            // far is distrusted.
            Some(v) if before.is_some_and(|b| b >= v) => {
                self.floor = self.floor.max(self.top.unwrap_or(v));
                self.mark.why = began.unwrap_or(Cause::Lost);
            }
            Some(v) => {
                let last = self.since.as_mut().and_then(|since| since.insert(pid, v));
                if last.is_some() && last == before {
                    self.floor = self.floor.max(v);
                    self.since = None;
                }
            }
            // A line that does not give its own pid version cannot be ordered, and an image that
            // cannot be named stands at its pid: nothing is proven for the rest of the segment.
            None => {
                self.floor = i64::MAX;
                self.mark.why = Cause::Lost;
            }
        }
        self.mark.at = match self.since {
            Some(_) => i64::MAX,
            None => self.floor,
        };
        began
    }

    /// Whether the fork numbered `seq` in the run `run` is of the segment, so that what is read
    /// after it may be joined to it. Forks have a numbering of their own. One before the segment's
    /// first start, or of another run, may be of another boot. A number that falls is a sensor
    /// started again, so nothing more is taken until a start begins the next segment. Forks prove
    /// nothing of missed `exec`s, and the mark stays as it is.
    pub(crate) fn fork(&mut self, run: Option<u64>, seq: u64) -> bool {
        if self.last_seq.is_none() || self.run != run {
            return false;
        }
        self.forks_fell |= self.last_fork.is_some_and(|l| seq <= l);
        self.last_fork = Some(seq);
        !self.forks_fell
    }
}
