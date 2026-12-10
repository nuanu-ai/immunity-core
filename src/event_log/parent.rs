//! The parent of a program start as it is recorded: how it was found, why its arguments are
//! not known, and where its own line is. The table that finds it is `parents`, a layer above.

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
