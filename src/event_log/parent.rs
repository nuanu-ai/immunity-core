//! The parent of a program start as it is recorded: how it was found, why its arguments are
//! not known, and where its own line is. The table that finds it is `parents`, a layer above.
//! What the numbering and pid versions of program starts prove (`Order`) is read here, by that
//! table and by the reading of ancestors.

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
    /// A loss, a line the table could not order, or a line it could not read, after the child
    /// was forked.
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
/// macOS draws the pid version of a fork and of an `exec` from one counter (`parents` says the
/// assumption), so every `exec` draws a version above every version drawn before it, the image it
/// replaces among them. A version drawn above the mark was drawn after whatever was missed.
#[cfg_attr(test, derive(PartialEq))]
#[derive(Clone, Debug, Default)]
pub(crate) struct Order {
    /// The run of the filter, from the file's name, and the last `seq_num` of a program start,
    /// of the segment.
    run: Option<u64>,
    last_seq: Option<u64>,
    /// The highest pid version of a program start read in the segment.
    top: Option<i64>,
    pub(crate) mark: Mark,
}

/// The pid version below which, and at which, a fork may have been followed by an `exec` of the
/// parent that was not read, with why. `at` never goes down within a segment.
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
        let mut why = began;
        if cut {
            self.top = None;
        } else if self.last_seq.is_some_and(|l| seq > l + 1) {
            why = Some(Cause::Lost);
        }
        self.run = run;
        self.last_seq = Some(seq);
        // A version out of the one counter's order makes what was read so far distrusted.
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
        // A line that does not give its own pid version cannot be ordered, and an image that
        // cannot be named stands at its pid: nothing is proven for the rest of the segment.
        if version.is_none() {
            self.mark = Mark {
                at: i64::MAX,
                why: Cause::Lost,
            };
        }
        began
    }
}
