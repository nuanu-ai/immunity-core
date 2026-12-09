//! The event level: every program start, every file created or renamed, every extended attribute
//! removed from a file and every Gatekeeper user override (where macOS gives them) on this Mac, as
//! Apple's `eslogger` records them. This is the level of access "Apple's `eslogger` as
//! administrator" in `docs/how-it-works.md`. The collecting side runs as root and is data in
//! `scripts/event-level/`: launchd runs `/usr/bin/eslogger exec create rename` (plus
//! `deleteextattr` and `gatekeeper_user_override` when `eslogger --list-events` names them) into a
//! FIFO,
//! Apple's `jq` keeps of each message only what this reader uses, under `eslogger`'s own
//! names, and Apple's `rotatelogs` writes that into a new file at each hour and at 128 MiB, in a
//! folder only root and the installing account can read; the root side deletes files older
//! than a day, and the oldest while the log is over its size cap, each time a file is started
//! and every ten minutes, and notes each deletion in `removed`. This
//! reader runs as the owner, without rights, on the collection path: no model and no network.
//! It reads the log honestly and counts, and evaluates every program start and file event it
//! reads against SigmaHQ's published rules for macOS (`src/sigma.rs`), loaded once per
//! process. The store keeps no event: only where each log file was read up to, the last
//! sequence numbers, counts per reading, the state, coverage, how many starts or file events
//! matched each rule, and for a rule that raises a finding the latest few it matched, as the
//! finding's evidence.
//!
//! A reader first finds out whether its source exists. The level is installed when its launch
//! daemon's property list is in `/Library/LaunchDaemons`; when it is not, that is "not
//! applicable", a limit the owner can lift, and not a failure. A log folder that is there and
//! cannot be read is a failed reading with its reason.
//!
//! Lines are read whole, from where the last reading stopped in each file, by the file's name
//! and inode; a line still being written is left for the next reading. A line `rotatelogs` cut
//! at the end of a file that is over is joined with the start of the next file of the same run
//! of the filter (`exec-<run>-<start>.jsonl`) up to its first newline and read as one line, at
//! the place where it begins. A file that is gone is forgotten, so a deleted file is never read
//! again and one with the same name and another inode is read from its start. A line that is
//! not a JSON object, such as an unfinished end of a file with no next file of the same run or
//! a joined pair that is not one object, is counted and skipped, and so is the marker the
//! filter writes for a message `jq` could not read, which is counted as such and not as a loss. A
//! message of a kind other than `exec`, `create`, `rename`, `deleteextattr` and
//! `gatekeeper_user_override` is counted and ignored. A message without a field this reader needs,
//! or
//! with an unknown `schema_version`, means the format changed: the reading fails with the
//! reason, never with a default, and nothing is taken as read, so a build that knows the new
//! format reads the same lines. The message `version` alone fails nothing: Apple raises it
//! with macOS releases as it adds fields (6 in 2023, 10 on macOS 26, 11 in the macOS 27
//! beta), and failing on it would turn the level off at every update until the program
//! follows; what the reader uses is checked field by field instead, and the latest version
//! read is served.
//!
//! Files the root side deleted are told from its notes: a file deleted to stay under the size
//! cap held lines younger than a day, and a file deleted before this reader read it to its end
//! held lines it never read. Both make the reading partial with their counts.
//!
//! Losses are counted from `seq_num`, not `global_seq_num`. `ESMessage.h` defines `seq_num` as
//! per client and per event type, incrementing by one for each message of that type, with the
//! number dropped equal to the difference from the last seen plus one; it exists from message
//! version 2, `global_seq_num` from 4. `global_seq_num` runs across every subscribed type, so
//! only `seq_num` counts lost program starts apart from lost file events. The numbers belong
//! to one run of `eslogger`: a number at or below the last one means it started again, and
//! what was lost across that is a gap of unknown size, counted as such and never as zero.
//! A gap also takes in starts that were deleted before any reading saw them, which the notes
//! of deletions count apart.
//!
//! The typed event names its fields after the Elastic Common Schema where it has one, as the
//! samples do.
//!
//! Every match of every rule evaluated is counted per rule, by the hour of the reading, for a
//! week. A match of a rule marked high or critical is also a finding: one per rule on this Mac, not one per
//! start, as SIEMs group alerts by rule. A start is matched where it is read, inside the
//! reading's transaction, so a reading that fails or is rolled back has matched nothing and a
//! start read again after it is matched once.
//!
//! File events. The same collector subscribes to `create` and `rename` (and `deleteextattr` and
//! `gatekeeper_user_override` where macOS names them) as well, and its filter
//! writes each as one line in the same files, `exec-…` though they hold more than
//! `exec` now: the name stays, so the files an older collector wrote are read and deleted as
//! before and nothing else changes. A file event is the file's path, a rename's source too,
//! and the program that did it; it is asked only of the rules for file events, a program start
//! only of the rules for program starts. A file event the filter could not make out is a line
//! of its kind with nothing in it, and a file event this reader cannot make out is the same:
//! counted as an unreadable file event, never a failed reading, since the reading goes on
//! serving program starts. Its losses are counted from `seq_num` per event type, as for
//! program starts.
//!
//! No false calm about files. A collector installed before this version records program
//! starts only, and its log never holds a file event, which reads the same as a Mac where no
//! file was created. So file events count as collected only when the installer's record of
//! what the collector records, `collects`, is there, names `create` and `rename`, and is not
//! older than the collector's launch daemon: an install that replaces the daemon without
//! writing it again leaves a record that says nothing. Until then the rules for file events
//! are said by name not to watch, with why, and coverage of file events is none.
//!
//! Who a process is. The collector keeps, beside a pid, the pid's version, users and groups from
//! the audit token and the process's start time, for the program started and the process that
//! acted; as pid and pid version, the parent and the responsible process; the process group of
//! the program started; and the script a start names and some code-signing details
//! (`KEEPS`). A collector installed before it did keeps none of them, and its lines are read as
//! before: what a line lacks is absent. Each line says by its own keys which of `KEEPS` its
//! collector kept, and a rule that reads a field one of them fills is not asked about a line
//! that lacks it. What arrives says the same of the Mac (`Arrival`): each of `KEEPS` is not
//! kept while the latest line of a kind that marks it lacks its key, kept and never filled
//! while lines carry the key and none a value, arriving from the first line that gave one, and
//! no longer arriving once as many lines in a row as its mark allows gave none (`MARKS`);
//! before any line, not yet known. Only the lines of the file the collector is writing now
//! speak of it (`writing`), so lines an earlier or later collector left in other files, read in
//! whatever order, never do. Only the core's reading tells it, since only it reads every file to
//! its end; `immunity matches` gives what the latest one stored. A rule that reads one watches
//! only while it arrives, and is otherwise named as not watching, with which.

use crate::sigma::{Judgement, Meta, Rules, Subject};
use crate::store::{Cause, Gap, Reading};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::de::{Deserialize, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Value, json};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Arc;

/// The reader's name in coverage.
pub const READER: &str = "events";
/// The coverage kind of a reading.
pub const KIND: &str = "program starts on this Mac, from Apple's eslogger";
/// The coverage kind of a reading's file events, written while the level runs.
pub const KIND_FILES: &str = "file events on this Mac, from Apple's eslogger";
/// The installer's record of what the collector records: the eslogger arguments of the
/// installed launch daemon, as Apple's `plutil` extracts them, a JSON array of strings.
pub const COLLECTS: &str =
    "Library/Application Support/ai.nuanu.immunity.core/event-level/collects";
/// The tidy job's launch daemon. Its fourth argument is the cap of the log in bytes, which only
/// the installer writes there.
pub const TIDY_PLIST: &str = "Library/LaunchDaemons/ai.nuanu.immunity.core.event-tidy.plist";
/// The filter's launch daemon, under the system root.
pub const FILTER_PLIST: &str = "Library/LaunchDaemons/ai.nuanu.immunity.core.event-filter.plist";
/// Journal note for a change to one of the collector's own launch daemons that leaves it equal to
/// what this build's `scripts/event-level/install` writes.
pub const OWN_DAEMON_NOTE: &str = "the collector's own launch daemon as this build installs it";
/// Why the cap of the log is not known while the collector is installed and its tidy job is not.
pub const NO_TIDY: &str = "the tidy job's launch daemon is not installed, so nothing keeps the log under a cap; installing the event level again puts it back";
/// The file events collected, as `eslogger` names them.
pub const FILE_KINDS: [&str; 4] = [
    "create",
    "rename",
    "deleteextattr",
    "gatekeeper_user_override",
];
/// A set of `FILE_KINDS`, one bit for each in their order.
pub type FileKinds = u8;
pub const FILE_CREATE: FileKinds = 1;
pub const FILE_RENAME: FileKinds = 1 << 1;
pub const FILE_DELETEEXTATTR: FileKinds = 1 << 2;
pub const FILE_GATEKEEPER_OVERRIDE: FileKinds = 1 << 3;
/// Files created and renamed: the pair `FileEvents.collected` and `FILES_NOT_COLLECTED` speak of.
pub const FILE_CREATE_RENAME: FileKinds = FILE_CREATE | FILE_RENAME;

/// The bit of `kind` in `FileKinds`, or 0 for a name not in `FILE_KINDS`.
pub fn file_kind_bit(kind: &str) -> FileKinds {
    FILE_KINDS
        .iter()
        .position(|k| *k == kind)
        .map_or(0, |i| 1 << i)
}

/// The names of `FILE_KINDS` set in `mask`, in their order.
pub fn file_kind_names(mask: FileKinds) -> Vec<&'static str> {
    FILE_KINDS
        .iter()
        .enumerate()
        .filter(|(i, _)| mask & (1 << i) != 0)
        .map(|(_, k)| *k)
        .collect()
}

/// Why file events are not counted as collected, in the program's words.
pub const STARTS_ONLY: &str = "the collector installed here records program starts only; installing the event level again adds files created and renamed";
pub const REPLACED: &str = "the collector's launch daemon was replaced after the record of what it collects was written, so file events are not counted as collected; installing the event level again settles it";
pub const KIND_NOT_COLLECTED: &str = "the collector installed here is an earlier one and installing the event level again adds it, or this macOS does not give it";
/// Why the record does not name a kind of `FILE_KINDS` at index `k`.
fn missing_kind_why(k: usize) -> &'static str {
    match k {
        0 | 1 => STARTS_ONLY,
        _ => KIND_NOT_COLLECTED,
    }
}
/// Why, when the record of what the collector records is there and could not be read: what the
/// system said follows apart (`NotCollected`). Not a JSON list is the program's words alone.
const UNREAD_RECORD: &str = "what the collector records could not be read";
const NOT_A_LIST: &str = "what the collector records could not be read: it is not a JSON list";
/// What a collector may keep beyond what the first one kept, by the names the status and the
/// contract give them, each with what it is in a person's words:
/// - `identity`: the pid version, start time, users and groups of a program started and of the
///   process that acted, in a program start and in a file event, the pid and pid version of the
///   parent and of the responsible process, and the process group of the program started. The
///   filter that keeps one keeps them all, so the start time marks them all (`MARKS`);
/// - `script`: the script a program start names;
/// - `signature`: the code-signing flags of a program started, and the signer of the process
///   that acted, in a program start and in a file event: its signing id, team id, whether it is
///   a platform binary and its code-signing flags.
pub const KEEPS: [(&str, &str); 3] = [
    ("identity", "who each process is"),
    ("script", "the script a program start runs"),
    ("signature", "code-signing details"),
];
/// A set of `KEEPS`, one bit for each in their order.
pub type Keeps = u8;
pub const IDENTITY: Keeps = 1;
pub const SCRIPT: Keeps = 2;
pub const SIGNATURE: Keeps = 4;
#[cfg(test)]
pub const ALL_KEPT: Keeps = IDENTITY | SCRIPT | SIGNATURE;
/// Where a line marks each of `KEEPS`, by the kind of event it is about: a program start carries
/// all three, a file event who the process that acted is and its signer. Each is marked by one
/// key, which the filter that keeps it writes on every line of the kind, null when eslogger gave
/// nothing: `event.exec.target.start_time`, `event.exec.script` and
/// `event.exec.target.codesigning_flags` in a program start; `process.start_time` and
/// `process.signing_id` in a file event. That last one is the field a rule reads
/// (`ECS_KEPT`), so whether it arrives is decided by the field itself.
///
/// Each mark also says how many lines of its kind in a row that carry the key and no value tell
/// that the collector no longer fills it (`Arrival::NoLonger`). The rule is how often eslogger
/// fills the field by nature. A start time, an audit token and code-signing flags belong to
/// every process, and a signing id to all code that runs natively on Apple silicon, which is
/// signed at least ad hoc: on the first install on a Mac each was filled on all 1,060 program
/// starts and 483 file events, so one line without a value is the collector not filling it. An
/// unsigned Intel program run by Rosetta has no signing id, and a file it creates makes the
/// signer of file events not arrive until the next file event that gives one. A script
/// belongs only to an interpreter started on a script file: 33 of those 1,060 starts, about one
/// in 32, gave one. A thousand starts in a row without one, about thirty times that gap, tell
/// that it stopped. A Mac that runs no script for longer is told the same: not watching, which
/// is never calm, until the next script arrives. The lines counted are those of the file the
/// collector is writing, as the core reads it (`writing`): a reading that finds new lines in two
/// files, across a new file, counts only the newer one's, so a run that crosses the turn of a
/// file is told up to that file's starts later.
pub const MARKS: [(crate::sigma::Kind, Keeps, u64); 5] = [
    (crate::sigma::Kind::Process, IDENTITY, 1),
    (crate::sigma::Kind::Process, SCRIPT, 1000),
    (crate::sigma::Kind::Process, SIGNATURE, 1),
    (crate::sigma::Kind::File, IDENTITY, 1),
    (crate::sigma::Kind::File, SIGNATURE, 1),
];
/// Why a rule that reads one of `KEEPS` does not watch, by what the lines say of it
/// (`Arrival`), in the program's words.
pub const NOT_KEPT: &str = "the lines the collector installed here writes do not carry it: it is an earlier collector, and installing the event level again adds it";
pub const NEVER_FILLED: &str =
    "the collector installed here keeps it, and no line read has carried a value for it yet";
pub const NO_LONGER: &str = "the collector installed here keeps it, and lines gave values for it and then stopped: the latest ones read carry none, as when a macOS update changed the field, or a Mac runs nothing that has it";
pub const NOT_YET_KNOWN: &str = "no line that would carry it has been read yet, so whether the collector installed here keeps it is not yet known";
/// Why a rule that reads one of `KEEPS` judged only some of the lines an answer of `immunity
/// matches` read, whatever the core's latest reading says arrives (`Lacked`).
pub const NOT_IN_LINES: &str = "some lines this answer read do not give it: they lack it, as an earlier collector writes them, or carry it with no value; the rule judged none of them by it";
/// The fields rules are given that only a collector that keeps one of `KEEPS` fills, by the
/// kind of event, the field's name under the Elastic Common Schema, and what fills it. A rule
/// that reads one is not asked about a line whose collector did not keep it, and watches only
/// while values of it arrive (`Arrival`); otherwise it is named as not watching, with which.
/// The parent's fields come from the parent's audit token, and the effective parent's from the
/// responsible process's audit token, both of which only a collector that keeps `IDENTITY` writes;
/// where a line that keeps it gives no token, the process is not found and its fields are not
/// known (`crate::sigma::unknown`).
pub const ECS_KEPT: [(crate::sigma::Kind, &str, Keeps); 8] = [
    (
        crate::sigma::Kind::File,
        "process.code_signature.signing_id",
        SIGNATURE,
    ),
    (
        crate::sigma::Kind::Process,
        "process.parent.executable",
        IDENTITY,
    ),
    (crate::sigma::Kind::Process, "process.parent.name", IDENTITY),
    (crate::sigma::Kind::Process, "process.parent.args", IDENTITY),
    (
        crate::sigma::Kind::Process,
        "process.parent.args_count",
        IDENTITY,
    ),
    (
        crate::sigma::Kind::Process,
        "process.parent.command_line",
        IDENTITY,
    ),
    (
        crate::sigma::Kind::Process,
        "process.Ext.effective_parent.executable",
        IDENTITY,
    ),
    (
        crate::sigma::Kind::Process,
        "process.Ext.effective_parent.name",
        IDENTITY,
    ),
];
/// The same for SigmaHQ's names.
pub const SIGMA_KEPT: [(crate::sigma::Kind, &str, Keeps); 1] =
    [(crate::sigma::Kind::Process, "ParentImage", IDENTITY)];
/// The level of access the events come from.
pub const LEVEL: &str = "Apple's eslogger as administrator";
/// How the run id of a watcher's reading begins.
pub const RUN_PREFIX: &str = "events-";
/// The launch daemon's property list, under the system root: there when the level is installed.
pub const PLIST: &str = "Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist";
/// The log folder, under the system root.
pub const LOG: &str = "Library/Application Support/ai.nuanu.immunity.core/event-level/log";
/// What `eslogger` prints, and what the root side's own scripts print, in the log folder.
pub const ESLOGGER_SAID: &str = "eslogger.err";
pub const SCRIPTS_SAID: &str = "scripts.err";
/// The root side's notes of what it deleted: `<when> <file> <bytes> age|cap`, one a line.
pub const REMOVED: &str = "removed";
/// The log files: `exec-<run>-<start>.jsonl`, or an earlier collector's `exec-YYYYMMDDTHH.jsonl`
/// (`Key`).
const PREFIX: &str = "exec-";
const SUFFIX: &str = ".jsonl";
/// No line written while the Mac was awake for this long means the level does not record. The
/// root side's tidy job runs every ten minutes, and the programs it starts are themselves
/// program starts `eslogger` records, so a level that runs on a Mac that is awake writes at
/// least that often. A Mac that is asleep or off writes nothing, so that time is not counted
/// (`quiet_awake`).
pub const SILENT_AFTER: i64 = 15 * 60;
/// The key in `meta` under which a reading keeps what the next one counts from (`Before`). It is
/// data in a table every store has, so the format stays.
const AWAKE: &str = "event_level_awake";
/// The span the log keeps, and the span over which counts are served and coverage is judged:
/// a loss in it is a gap in what the log holds.
const DAY: i64 = 24 * 60 * 60;
/// How long counts per reading are kept: a day is served, and the reading since the last
/// full check.
const KEEP: i64 = 2 * DAY;
/// How long counts of matches per rule are kept: a week of every match, enough to see which
/// rules match routine work before they are promoted or tuned. A row is a rule's id, an hour and a
/// number, so a week is at most 168 rows per rule.
const KEEP_MATCHES: i64 = 7 * DAY;
/// Counts of matches are kept by the hour of the reading, so the last day is served by the
/// hour: the hour that holds its start is counted whole.
const HOUR: i64 = 60 * 60;
/// The most program starts a finding from a published rule keeps as its evidence, the latest.
pub const EVIDENCE: usize = 5;
/// The allowance for one batch not yet written, in bytes: the bytes of the lines read plus what
/// each row of the record (`Judged`) keeps. It is the 4 MiB piece the evaluator already reads
/// between writes, shared by every reader of the event log so a full check and a replay bound
/// their memory the same way, including over a log where every line matches many rules.
pub const BATCH_BUDGET: u64 = 4 << 20;
/// The `schema_version`s this reader knows.
pub const SCHEMA_VERSIONS: [u64; 1] = [1];
/// What `eslogger` prints when macOS refuses it Full Disk Access: the result code of
/// `es_new_client`, as Mullvad's parser matches it.
const NOT_PERMITTED: &str = "ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED";
/// The most bytes read from the end of what `eslogger` or the scripts printed.
const SAID_TAIL: u64 = 4096;

/// The states of the level, as `event_level.state` serves them.
pub const NOT_INSTALLED: &str = "not_installed";
pub const RUNNING: &str = "running";
pub const REFUSED: &str = "refused";
pub const FAILING: &str = "failing";
pub const SILENT: &str = "silent";
pub const FAILED: &str = "failed";

/// What this level cannot see, in its own words; `cannot_see` adds what this Mac's collector
/// does not record.
pub const CANNOT_SEE: [&str; 6] = [
    "connections: eslogger gives no network event",
    "changes to files that already exist, and files removed: the only file events are files created and renamed, extended attributes removed and Gatekeeper overrides, each where the collector installed here records it",
    "program starts and file events while the level is not running",
    "program starts and file events dropped before they reached the log, by the system or by the collector when it fell behind: counted, not seen",
    "program starts and file events deleted to keep the log under its size cap before they were read: counted, not seen",
    "a program's environment: it is never written",
];
/// What it cannot see while the collector installed here does not record files created and renamed.
pub const FILES_NOT_SEEN: &str =
    "files created and renamed: the collector installed here does not record them";
/// What it cannot see while the collector installed here does not record extended attributes removed.
pub const EXTATTR_NOT_SEEN: &str =
    "extended attributes removed from files: the collector installed here does not record them";
/// What it cannot see while the collector installed here does not record Gatekeeper overrides.
pub const GATEKEEPER_NOT_SEEN: &str =
    "Gatekeeper overrides: the collector installed here does not record them";

/// The level's tables, part of the store's schema (`store::schema`). Empty until the first reading.
pub const SCHEMA: &str = "
CREATE TABLE event_level (
    id        INTEGER PRIMARY KEY CHECK (id = 1),
    read_at   INTEGER NOT NULL,  -- the latest reading, UTC seconds
    state     TEXT NOT NULL,     -- not_installed, running, refused, failing, silent, failed
    written   INTEGER,           -- when the log was last written to, UTC seconds
    said_by   TEXT,              -- eslogger or scripts, when refused or failing
    said      TEXT,              -- the last line it printed, text from a source
    reason    TEXT,              -- why the reading failed
    last_seq  INTEGER,           -- seq_num of the latest exec read, NULL before any
    version   INTEGER,           -- the message version of the latest exec read
    counted   TEXT,              -- the SHA-256 of the last note of a deletion counted
    evaluated_at INTEGER,        -- when how far the log was read was last committed
    evaluator INTEGER,           -- the evaluator that wrote last, new at each start of its thread
    evaluator_at_end INTEGER,    -- whether its last write reached the end of the log, nothing left
    evaluator_at INTEGER,        -- when it wrote last, UTC seconds
    removed_seq INTEGER NOT NULL DEFAULT 0,  -- the largest seq of rule_line ever removed
    last_run  INTEGER            -- run of the filter the held sequence numbers were taken in, NULL before any or after migration
);
-- Where each log file was read up to: every byte before `offset` is whole lines already read. A
-- file is its name, its inode and the hash of its first bytes, so a file made again under the name is
-- another row, a generation of the name; ids are never given twice, so a row of the record never
-- names a later file.
CREATE TABLE event_file (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    name   TEXT NOT NULL UNIQUE,
    inode  INTEGER NOT NULL,
    head_len INTEGER NOT NULL, -- how many of its first bytes were hashed, at most `HEAD`
    head   TEXT NOT NULL,     -- their SHA-256: nothing of a line is kept
    offset INTEGER NOT NULL,
    ended  INTEGER NOT NULL,  -- it was read to its end once its hour was over (`FileAt::ended`)
    gone   INTEGER NOT NULL   -- it left the folder and was charged then; a note for it is not counted
);
-- What the log's readers read, a row for each ten seconds (`COUNT_EVERY`) in which they read
-- anything, begun anew at the start of a full check, kept for two days, and from the latest
-- finished full check on whatever its time.
CREATE TABLE event_count (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    journal_seq  INTEGER NOT NULL,  -- the journal's largest seq when the row was begun
    at           INTEGER NOT NULL,  -- when it was begun
    starts       INTEGER NOT NULL,  -- program starts read
    lost         INTEGER NOT NULL,  -- program starts missing from the numbering
    unknown_gaps INTEGER NOT NULL,  -- times the numbering started again: losses of unknown size
    unreadable   INTEGER NOT NULL,  -- lines that could not be read or were longer than `LINE`
    other        INTEGER NOT NULL,  -- messages of a kind this reader does not read
    removed_cap  INTEGER NOT NULL,  -- log files deleted to stay under the size cap
    removed_unread INTEGER NOT NULL, -- log files deleted before they were read to their end
    files        INTEGER NOT NULL,  -- file events read
    files_lost   INTEGER NOT NULL,  -- file events missing from the numbering
    files_unknown_gaps INTEGER NOT NULL, -- times their numbering started again
    files_unreadable INTEGER NOT NULL, -- file events that could not be made out
    seq_shadowed INTEGER NOT NULL   -- events judged in a shadow, where a sequence may be cut (`sequences`)
);
-- Every count of `event_count` since the store was made, as running totals that only grow, raised
-- in the transaction that reads: a caller's place holds the totals its answer reached
-- (`immunity matches`). For each of `MARKS`, `lacked_<n>` counts the writes in which some judged
-- line did not give it. `parents_<way>` count the program starts whose parent the reader found
-- each way (`parents::Found`), so that together they are `starts`.
CREATE TABLE event_total (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    starts       INTEGER NOT NULL,
    lost         INTEGER NOT NULL,
    unknown_gaps INTEGER NOT NULL,
    unreadable   INTEGER NOT NULL,
    other        INTEGER NOT NULL,
    removed_cap  INTEGER NOT NULL,
    removed_unread INTEGER NOT NULL,
    files        INTEGER NOT NULL,
    files_lost   INTEGER NOT NULL,
    files_unknown_gaps INTEGER NOT NULL,
    files_unreadable INTEGER NOT NULL,
    seq_shadowed INTEGER NOT NULL,
    lacked_0     INTEGER NOT NULL,
    lacked_1     INTEGER NOT NULL,
    lacked_2     INTEGER NOT NULL,
    lacked_3     INTEGER NOT NULL,
    lacked_4     INTEGER NOT NULL,
    parents_own_start     INTEGER NOT NULL,
    parents_launchd       INTEGER NOT NULL,
    parents_image_at_fork INTEGER NOT NULL,
    parents_not_found     INTEGER NOT NULL
);
-- How many program starts matched each published rule, by the hour of the reading that read
-- them, kept a week. A rule's id and a number: nothing of the start.
CREATE TABLE rule_match (
    hour    INTEGER NOT NULL,  -- the reading's time, UTC seconds divided by 3600
    rule    TEXT NOT NULL,     -- the rule's id
    matches INTEGER NOT NULL,
    PRIMARY KEY (hour, rule)
);
-- How many program starts a finding from a published rule counts since it was raised.
CREATE TABLE rule_finding (
    finding TEXT PRIMARY KEY REFERENCES finding (id),
    matches INTEGER NOT NULL
);
-- The program starts a finding from a published rule rests on: of its occurrences, the first,
-- which raised it, and the latest five, each start with the parent the rule judged it by. An
-- occurrence is one event, or for a sequence rule one completion with every step's event read
-- again at its place, the last one included, and its earlier steps without a parent: a step whose
-- line left has no row. Arguments enter the store here, the start's and its parent's, cut, and in
-- the journal entry `sampled` of a detached interpreter (`processes.rs`); the environment never
-- does. Field names are the Elastic Common Schema's; `parent_executable` is the image before the
-- `exec`, the instigator.
CREATE TABLE rule_evidence (
    finding           TEXT NOT NULL REFERENCES finding (id),
    read_at           INTEGER NOT NULL,
    timestamp         TEXT NOT NULL,
    executable        TEXT NOT NULL,
    args              TEXT NOT NULL,  -- a JSON array of strings
    parent_executable TEXT,
    working_directory TEXT,
    pid               INTEGER NOT NULL,
    parent_pid        INTEGER,
    user_id           INTEGER,
    signing_id        TEXT,
    team_id           TEXT,
    platform_binary   INTEGER,
    who               TEXT NOT NULL,  -- the rest of who the processes are, `Who` as JSON
    parent_found      TEXT,           -- how the parent was found, a word of `parents::Found`
    parent_program    TEXT,           -- its program, when known
    parent_cause      TEXT,           -- why its arguments are not known, a word of `parents::Cause`
    parent_args       TEXT,           -- its arguments, cut, a JSON array of strings, when known
    occurrence        INTEGER,        -- a sequence's completion, its row of the record; NULL for one event
    step              INTEGER,        -- and the step, from 0, the last included; NULL for one event
    responsible_program TEXT          -- the stand-in the rule judged the start by, when found
);
-- File events, one row per kind in `FILE_KINDS`: whether the collector installed here is
-- established to record the kind, why not, and the latest sequence number of the kind read,
-- NULL before any.
CREATE TABLE event_files (
    kind      TEXT PRIMARY KEY,
    collected INTEGER NOT NULL,
    why       TEXT,              -- why it is not counted as collected, the program's words
    last_seq  INTEGER
);
-- The record: every match of every rule, of every level, in the order it was judged, by a
-- number never given twice, the place of its line (the generation of its log file it was read in
-- and the offset where the line begins), the hash of the line judged, the rule by its name, its
-- set and its id, and the finding it went to, for a rule that raises one. No copy of the event:
-- the line is read again at its place, and taken only when its hash is the one judged. For a
-- program start, the parent the reader found (`parents`): how, its program when known, why its
-- arguments are not known, and for its own start the place of its line, never the line. A rule
-- that could not judge a program start, as where the parent's arguments it reads are not known
-- (`crate::sigma::unknown`), has a row too, marked with why and with no finding: never a match.
-- A row goes with its file, and the largest number of a row that went is
-- `event_level.removed_seq`.
CREATE TABLE rule_line (
    seq     INTEGER PRIMARY KEY AUTOINCREMENT,
    file    INTEGER NOT NULL REFERENCES event_file (id),
    offset  INTEGER NOT NULL,
    line    TEXT NOT NULL,   -- the first `LINE_HASH` characters of the line's SHA-256
    rule    TEXT NOT NULL,
    finding TEXT REFERENCES finding (id),
    parent_found   TEXT,     -- own_start, launchd, image_at_fork or not_found; NULL for a file event
    parent_program TEXT,     -- the parent's program, when known
    parent_cause   TEXT,     -- why its arguments are not known, a word of `parents::Cause`
    parent_file    TEXT,     -- for own_start, its own line: the log file's name,
    parent_inode   INTEGER,  -- its inode
    parent_offset  INTEGER,  -- and where the line begins
    not_judged     TEXT,     -- NULL for a match; why the rule could not judge it: parent_not_known or effective_parent_not_known
    responsible_program TEXT, -- the responsible process's program, when found; NULL for a file event
    UNIQUE (file, offset, rule)
);
-- The earlier events of a sequence a row of the record completed (`sequences`), which is at its
-- last event: by step, from 0, each by its log file's name and inode, as a parent's place is kept,
-- and where its line begins, with the hash of the line. Nothing of the line. Written with its row,
-- and gone with it; a step whose file left is read as gone while its row stays.
CREATE TABLE rule_step (
    seq     INTEGER NOT NULL REFERENCES rule_line (seq),
    step    INTEGER NOT NULL,
    file    TEXT NOT NULL,
    inode   INTEGER NOT NULL,
    offset  INTEGER NOT NULL,
    line    TEXT NOT NULL,   -- the first `LINE_HASH` characters of the line's SHA-256
    PRIMARY KEY (seq, step)
);
-- The file events a finding from a published rule rests on, of its occurrences the first, which
-- raised it, and the latest five, as `rule_evidence` keeps them: the file, the program, who it is
-- and who signed it, as the line gave them.
CREATE TABLE rule_file_evidence (
    finding         TEXT NOT NULL REFERENCES finding (id),
    read_at         INTEGER NOT NULL,
    timestamp       TEXT NOT NULL,
    action          TEXT NOT NULL,  -- create, rename, deleteextattr or gatekeeper_user_override
    path            TEXT NOT NULL,  -- the file created, renamed to, whose attribute was removed or whose Gatekeeper check was overridden
    source          TEXT,           -- a rename's source
    executable      TEXT NOT NULL,  -- the program that did it
    signing_id      TEXT,
    team_id         TEXT,
    platform_binary INTEGER,
    codesigning_flags INTEGER,
    instigator      TEXT NOT NULL,  -- who the program is, `Identity` as JSON
    occurrence      INTEGER,        -- as in `rule_evidence`
    step            INTEGER,
    attribute       TEXT            -- the extended attribute removed, for deleteextattr
);
-- What the lines read say of each of `KEEPS`, by kind of event (`MARKS`): a row once a line of
-- the kind was read, none before.
CREATE TABLE event_arrival (
    kind   TEXT NOT NULL,     -- program_start or file_event
    keep   TEXT NOT NULL,     -- identity, script or signature
    kept   INTEGER NOT NULL,  -- whether the latest line of the kind holds its key
    filled INTEGER,           -- while it arrives, the time of the first line that gave it a value
    stopped INTEGER,          -- when it no longer arrives, since when
    quiet  INTEGER NOT NULL DEFAULT 0,  -- while it arrives, lines in a row since without a value
    quiet_from INTEGER NOT NULL,  -- and the time of the first of them, 0 while there are none
    PRIMARY KEY (kind, keep)
);
-- The filter's markers read whose number in eslogger's numbering no gap has taken in yet.
CREATE TABLE event_marks (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    pending INTEGER NOT NULL
);
-- The cap of the log, as the latest reading of an installed collector found it in the tidy
-- job's launch daemon: its bytes, or why it could not be read.
CREATE TABLE event_cap (
    id    INTEGER PRIMARY KEY CHECK (id = 1),
    bytes INTEGER,  -- NULL when it could not be read
    why   TEXT      -- the program's words, NULL when it was read
);
";

/// The coverage kinds of the event level, vocabulary applied on every open that may write.
pub const KINDS: &str = "
INSERT OR IGNORE INTO coverage_kind (name) VALUES
    ('program starts on this Mac, from Apple''s eslogger'),
    ('file events on this Mac, from Apple''s eslogger');
";

/// One program start, as the published rules (`src/sigma.rs`) read it and as a finding's
/// evidence keeps it. Built from an `exec` message, whose `event.exec.target` is the program
/// started. Each field is named after the Elastic Common Schema; the rules read some of them
/// under Sigma's names, and `SIGMA_FIELDS` below is the one place that says which. The parent's
/// program and arguments the rules read come from `parent_seen`.
///
/// | eslogger, as the filter projects it | here | ECS | Sigma |
/// |---|---|---|---|
/// | `time` | `timestamp` | `@timestamp` | |
/// | `event.exec.target.executable.path` | `executable` | `process.executable` | `Image` |
/// | `event.exec.args` | `args` | `process.args` | `CommandLine`, the non-empty ones joined by spaces |
/// | `process.executable.path` | `parent_executable` | `process.previous.executable` | |
/// | `event.exec.cwd.path` | `working_directory` | `process.working_directory` | |
/// | the pid of `event.exec.target.audit_token` | `pid` | `process.pid` | |
/// | `event.exec.target.ppid` | `parent_pid` | `process.parent.pid` | |
/// | the euid of `event.exec.target.audit_token` | `user_id` | `process.user.id` | |
/// | `event.exec.target.signing_id`, `.team_id` | `signing_id`, `team_id` | `process.code_signature.*` | |
/// | `event.exec.target.is_platform_binary` | `platform_binary` | none | |
///
/// What a collector that keeps `KEEPS` adds is in `who`, and no rule is given it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProcessStart {
    pub timestamp: String,
    pub executable: String,
    pub args: Vec<String>,
    /// The program the process ran before this `exec`, its instigator, which is its parent only
    /// after a fork: handed over, and read by no rule (`SIGMA_FIELDS`).
    pub parent_executable: Option<String>,
    pub working_directory: Option<String>,
    pub pid: i64,
    pub parent_pid: Option<i64>,
    pub user_id: Option<i64>,
    pub signing_id: Option<String>,
    pub team_id: Option<String>,
    pub platform_binary: Option<bool>,
    pub who: Box<Who>,
    /// Which of `KEEPS` the collector that wrote the line kept.
    pub kept: Keeps,
    /// The parent `who.parent` names, as the memory of processes found it where the line was
    /// read (`parents`); absent for a start read back from the log, which does not keep it. The
    /// rules read its program and its arguments; absent, both are not known
    /// (`crate::sigma::unknown`).
    pub parent_seen: Option<Box<crate::parents::Parent>>,
    /// The program of the process `who.responsible` names, as the memory of processes found it
    /// where the line was read (`parents`), used as a stand-in for Elastic's
    /// `process.Ext.effective_parent` (`crate::sigma::unknown`); absent when not found or for a
    /// start read back from the log.
    pub responsible_program: Option<Arc<str>>,
}

/// Who the processes of a program start are, the script and the code-signing flags: what a
/// collector that keeps `KEEPS` adds to a start, each absent where the line does not give it.
///
/// | eslogger | here |
/// |---|---|
/// | the pidversion of `event.exec.target.audit_token`, `.start_time` | `pid_version`, `started` |
/// | `event.exec.target.parent_audit_token` | `parent` |
/// | `process.audit_token`, `process.start_time` | `instigator` |
/// | `event.exec.script.path` | `script` |
/// | `event.exec.target.codesigning_flags`, `process.codesigning_flags` | `codesigning_flags`, `instigator_codesigning_flags` |
/// | `process.signing_id`, `.team_id`, `.is_platform_binary` | `instigator_signing_id`, `instigator_team_id`, `instigator_platform_binary` |
/// | the ruid, egid and rgid of `event.exec.target.audit_token` | `users` |
/// | `event.exec.target.responsible_audit_token` | `responsible` |
/// | `event.exec.target.group_id` | `process_group` |
///
/// The users and groups, the process group and the signer of the process before the `exec` are
/// handed to the response layer and given to no rule. The responsible process's program, when the
/// memory of processes finds it, is given to Elastic's rules as a stand-in for
/// `process.Ext.effective_parent` (`ECS_FIELDS`).
///
/// A finding's evidence keeps it whole as JSON (`rule_evidence.who`), so a start read back from
/// the store is the start the line gave, but for its arguments.
/// The names of its fields, and of `Identity`'s and `Users`', are what the store holds: a
/// renamed field is a change of the store's shape.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Who {
    pub pid_version: Option<i64>,
    /// When the process started, as eslogger writes it.
    pub started: Option<String>,
    pub parent: Identity,
    /// The same process before this `exec`.
    pub instigator: Identity,
    pub script: Option<String>,
    pub codesigning_flags: Option<i64>,
    pub instigator_codesigning_flags: Option<i64>,
    pub instigator_signing_id: Option<String>,
    pub instigator_team_id: Option<String>,
    pub instigator_platform_binary: Option<bool>,
    /// The users and groups of the process started beside its effective user id, which is
    /// `ProcessStart::user_id`.
    pub users: Users,
    /// The process macOS holds responsible for the one started: its pid and pid version.
    pub responsible: Identity,
    pub process_group: Option<i64>,
}

/// Who a process is, as far as a line of the log says: its pid and the pid's version, from an
/// audit token, when it started, and the users and groups of its audit token. Each is absent
/// where the line does not give it, or gives it in a shape this reader does not know.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Identity {
    pub pid: Option<i64>,
    pub pid_version: Option<i64>,
    pub started: Option<String>,
    /// The effective user id.
    pub user_id: Option<i64>,
    pub users: Users,
}

/// The real user id and the effective and real group ids of an audit token, `ruid`, `egid` and
/// `rgid`, each absent where the line does not give it as a whole number.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Users {
    pub real_user_id: Option<i64>,
    pub group_id: Option<i64>,
    pub real_group_id: Option<i64>,
}

/// How a Sigma field's value is taken from a program start; `None` leaves the field absent,
/// and an absent field matches nothing.
pub type Take = fn(&ProcessStart) -> Option<String>;

/// The Sigma fields a program start gives the published rules, and how each is taken. Sigma's
/// taxonomy names no macOS fields; these are the three of Windows' `process_creation` that
/// `eslogger` can fill, as `docs/event-level.md` maps them. A field a rule names that
/// is not here is one this level does not have, and `src/sigma.rs` names such rules.
pub const SIGMA_FIELDS: [(&str, Take); 3] = [
    ("Image", |s| Some(s.executable.clone())),
    // The arguments joined by single spaces, the first included: Sigma's command lines on
    // other systems hold the program too. An argument with no characters adds nothing. An
    // argument holding a space is not quoted, as `eslogger` gives the arguments apart and no
    // shell's quoting is the right one.
    ("CommandLine", command_line),
    // The program of the parent the memory of processes found (`parents`): the process
    // `parent_audit_token` names, Elastic's `process.parent`. Not the image the same process ran
    // before its `exec`, eslogger's `process`, which is the parent only after a fork: a wrapper
    // that replaces itself (`nohup`, `env`, `xcrun`) would be named there. Absent, and not known,
    // when the parent was not found (`crate::sigma::unknown`).
    ("ParentImage", parent_program),
];

/// The command line a rule reads, `CommandLine` and `process.command_line` alike: the arguments
/// joined by single spaces, the first included. An argument with no characters adds nothing,
/// so a program run with an empty argument has no space in its line that no argument holds.
/// An argument that ends in a space, or is only spaces, is kept as it is. This is Immunity
/// Core's own choice; `process.args` keeps every argument.
fn command_line(s: &ProcessStart) -> Option<String> {
    joined(&s.args)
}

/// Arguments joined as a command line is (`command_line`).
fn joined(args: &[String]) -> Option<String> {
    let given: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|a| !a.is_empty())
        .collect();
    Some(given.join(" "))
}

/// Elastic's `process.args` is an array, and a Sigma field holds one value. The arguments are one
/// text here, each preceded by NUL and the last followed by one, so that a translated rule finds
/// one argument whole between two NULs, or its start after one. Absent when there are none, as
/// Elasticsearch treats an empty array.
fn nul_joined(args: &[String]) -> Option<String> {
    (!args.is_empty()).then(|| {
        let mut text = String::from("\0");
        for a in args {
            text.push_str(a);
            text.push('\0');
        }
        text
    })
}

/// The program of the parent the memory of processes found, when it was found.
fn parent_program(s: &ProcessStart) -> Option<String> {
    s.parent_seen
        .as_deref()?
        .program
        .as_deref()
        .map(str::to_string)
}

/// The arguments of that parent, when they were read from its own line.
fn parent_args(s: &ProcessStart) -> Option<&[String]> {
    s.parent_seen.as_deref()?.args.as_deref()
}

/// The program of the responsible process the memory of processes found, when it was found.
fn responsible_program(s: &ProcessStart) -> Option<String> {
    s.responsible_program.as_deref().map(str::to_string)
}

/// The last component of a path, as Elastic's `process.name` and `file.name` give it.
fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// What follows the last dot of a file's name, as Elastic's `file.extension` gives it: none
/// when the name has no dot, begins with its only one, or ends with one.
fn extension(name: &str) -> Option<&str> {
    match name.rfind('.') {
        Some(i) if i > 0 && i + 1 < name.len() => Some(&name[i + 1..]),
        _ => None,
    }
}

/// The fields a program start gives the rules translated from Elastic's, under the Elastic
/// Common Schema's names, and how each is taken. The translation into Sigma was checked on
/// events built exactly this way (`rules/elastic/NOTICE`), so this is the mapping it rests on.
/// Each is filled from what the event level records, as far as Elastic's own rules for macOS
/// show how Elastic Defend fills it; how Elastic fills `process.name` and `process.command_line`
/// on macOS is not documented, and these are assumptions, said in `docs/event-level.md`. Every
/// text is also given folded (`crate::sigma::ECS`). `process.args_count` is a number.
pub const ECS_FIELDS: [(&str, Take); 17] = [
    // What Elastic Defend writes for every program start on macOS, as Elastic's rules ask for
    // it: `event.type == "start" and event.action == "exec"`.
    ("event.type", |_| Some("start".into())),
    ("event.action", |_| Some("exec".into())),
    ("process.executable", |s| Some(s.executable.clone())),
    ("process.name", |s| {
        Some(basename(&s.executable).to_string())
    }),
    ("process.args", |s| nul_joined(&s.args)),
    ("process.args_count", |s| Some(s.args.len().to_string())),
    // The arguments joined by single spaces, as `CommandLine` is.
    ("process.command_line", command_line),
    // The parent the memory of processes found, as `ParentImage` is: its program, and from its
    // own start line, read again only when a rule asked about the start reads one of them, its
    // arguments as `process.args`, `process.args_count` and `process.command_line` give the
    // start's own. Each is absent, and not known, where `crate::sigma::unknown` says.
    ("process.parent.executable", parent_program),
    ("process.parent.name", |s| {
        parent_program(s).map(|p| basename(&p).to_string())
    }),
    ("process.parent.args", |s| {
        parent_args(s).and_then(nul_joined)
    }),
    ("process.parent.args_count", |s| {
        parent_args(s).map(|a| a.len().to_string())
    }),
    ("process.parent.command_line", |s| {
        parent_args(s).and_then(joined)
    }),
    // The program of the process macOS holds responsible (`who.responsible`), as a stand-in for
    // Elastic's `process.Ext.effective_parent`: used only where a wrong value cannot silence a
    // rule (`crate::sigma::unknown`).
    (
        "process.Ext.effective_parent.executable",
        responsible_program,
    ),
    ("process.Ext.effective_parent.name", |s| {
        responsible_program(s).map(|p| basename(&p).to_string())
    }),
    ("process.working_directory", |s| s.working_directory.clone()),
    // The effective user id, as text, as Elastic gives it.
    ("user.id", |s| s.user_id.map(|u| u.to_string())),
    // The name of the same user, `user.id`'s, looked up when the line is read.
    ("user.name", |s| s.user_id.and_then(user_name)),
];

/// The short name of the account with user id `uid`, as Elastic's `user.name` gives it:
/// `pw_name` in the system's user database, looked up when the log is read, so an account
/// renamed since is given its new name. None for an id that is no account's, and for one that
/// is no user id at all, which is never taken for another by wrapping.
fn user_name(uid: i64) -> Option<String> {
    let name = crate::service::user_database(u32::try_from(uid).ok()?, |e| e.pw_name)?;
    String::from_utf8(name).ok()
}

/// One file created or renamed, as the published rules for file events read it and as a
/// finding's evidence keeps it: the file, and the program that did it.
///
/// | eslogger | the filter writes | here | ECS | Sigma |
/// |---|---|---|---|---|
/// | `time` | `time` | `timestamp` | `@timestamp` | |
/// | the event's name | `create` or `rename` | `action` | `event.action` | |
/// | `create.destination`: `existing_file.path`, or `new_path.dir.path` and `.filename` | `create.destination`, one path | `path` | `file.path` | `TargetFilename` |
/// | `rename.destination`, either form | `rename.destination` | `path` | `file.path` | `TargetFilename` |
/// | `rename.source.path` | `rename.source` | `source` | `file.Ext.original.path` | |
/// | `process.executable.path` | the same | `executable` | `process.executable` | `Image` |
/// | `process.team_id`, `.is_platform_binary`, `.codesigning_flags` | the same | `team_id`, `platform_binary`, `codesigning_flags` | none | |
///
/// For a rename, `TargetFilename` is where the file went: Sigma's own `file_rename` category
/// on Windows names the destination so and the source `SourceFilename`; ECS's `file.path` is
/// the destination in Elastic's rename events; pySigma's macOS pipeline for `eslogger` data
/// maps `file_event` to every file event, `TargetFilename` to `file.path`. Every shipped file
/// rule asks where a file appeared, which a rename into place is as much as a create.
///
/// A collector that keeps `KEEPS` also gives who the program that did it is, from
/// `process.audit_token` and `process.start_time` (`instigator`), and its signing id,
/// `process.signing_id` (`signing_id`), which Elastic's rules read as
/// `process.code_signature.signing_id`. The rest of its signer, its team id, whether it is a
/// platform binary and its code-signing flags, is handed to the response layer and given to no
/// rule.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FileEvent {
    pub timestamp: String,
    /// `create`, `rename`, `deleteextattr` or `gatekeeper_user_override`, one of `FILE_KINDS`.
    pub action: &'static str,
    pub path: String,
    pub source: Option<String>,
    /// The extended attribute removed, for `deleteextattr`.
    pub attribute: Option<String>,
    pub executable: String,
    pub instigator: Identity,
    pub signing_id: Option<String>,
    pub team_id: Option<String>,
    pub platform_binary: Option<bool>,
    pub codesigning_flags: Option<i64>,
    /// Which of `KEEPS` the collector that wrote the line kept.
    pub kept: Keeps,
}

/// The folders at the top of every Mac that are links into `/private`. Endpoint Security
/// gives the path it resolved, `/private/tmp/x`, while a rule's author writes `/tmp/x`, as a
/// person and a shell do.
const LINKED: [&str; 3] = ["/private/etc/", "/private/tmp/", "/private/var/"];

impl FileEvent {
    /// The names a rule may know the file by: its path as Endpoint Security gives it, and,
    /// under one of macOS's links into `/private`, the same path through the link. A rule
    /// matches the event when it matches either: "Axios NPM Compromise File Creation
    /// Indicators" asks for `/tmp/6202033`, which Endpoint Security reports as
    /// `/private/tmp/6202033`, and "MacOS Emond Launch Daemon" asks for `/private/var/db/…`.
    pub fn names(&self) -> Vec<&str> {
        let mut names = vec![self.path.as_str()];
        if LINKED.iter().any(|l| self.path.starts_with(l)) {
            names.push(&self.path["/private".len()..]);
        }
        names
    }
}

/// How a Sigma field's value is taken from a file event under one of its names.
pub type FileTake = fn(&FileEvent, &str) -> Option<String>;

/// The Sigma fields a file event gives the rules for file events, and how each is taken; the
/// table above `FileEvent` says why.
pub const FILE_SIGMA_FIELDS: [(&str, FileTake); 2] = [
    ("TargetFilename", |_, name| Some(name.to_string())),
    ("Image", |f, _| Some(f.executable.clone())),
];

/// The fields a file event gives the rules translated from Elastic's, as `ECS_FIELDS` does for
/// a program start. The path is given as Endpoint Security gives it, and only so: the translation
/// was checked without a second name through macOS's links into `/private`, and Elastic's rules
/// write `/private/...` where they mean it.
///
/// Where each constant comes from: Elastic's rules name the actions `extended_attributes_delete`
/// and `gatekeeper_override`; a rule of theirs takes `extended_attributes_delete` out of
/// `event.type:change`; and no rule shows an `event.type`, an outcome or a process for a
/// Gatekeeper override, so none is given. The removed attribute's name is not given to rules.
pub const FILE_ECS_FIELDS: [(&str, FileTake); 9] = [
    ("event.type", |f, _| match f.action {
        "create" => Some("creation".into()),
        "rename" | "deleteextattr" => Some("change".into()),
        _ => None,
    }),
    ("event.action", |f, _| match f.action {
        "create" => Some("creation".into()),
        "rename" => Some("rename".into()),
        "deleteextattr" => Some("extended_attributes_delete".into()),
        "gatekeeper_user_override" => Some("gatekeeper_override".into()),
        _ => None,
    }),
    // Endpoint Security reports a file created, renamed or with an attribute removed after it
    // happened, so each is one that succeeded.
    ("event.outcome", |f, _| match f.action {
        "create" | "rename" | "deleteextattr" => Some("success".into()),
        _ => None,
    }),
    ("file.path", |_, name| Some(name.to_string())),
    ("file.name", |_, name| Some(basename(name).to_string())),
    ("file.extension", |_, name| {
        extension(basename(name)).map(str::to_string)
    }),
    ("process.executable", |f, _| match f.action {
        "create" | "rename" | "deleteextattr" => Some(f.executable.clone()),
        _ => None,
    }),
    ("process.name", |f, _| match f.action {
        "create" | "rename" | "deleteextattr" => Some(basename(&f.executable).to_string()),
        _ => None,
    }),
    // The signing id of the program that did it, as Endpoint Security gives it: Elastic's
    // `process.code_signature.signing_id`, "the identifier used to sign the process", on a
    // file event. Only a collector that keeps `SIGNATURE` writes it (`ECS_KEPT`).
    ("process.code_signature.signing_id", |f, _| match f.action {
        "create" | "rename" | "deleteextattr" => f.signing_id.clone(),
        _ => None,
    }),
];

/// One line of the log, as read.
#[derive(Debug, PartialEq)]
pub enum Line {
    /// An `exec` message: its sequence number, its message version, and the start.
    Exec {
        seq: u64,
        version: Option<u64>,
        start: Box<ProcessStart>,
    },
    /// A file event: its kind by its place in `FILE_KINDS`, its sequence number when the line
    /// has one, and the event, or `None` when the filter or this reader could not make it out.
    File {
        kind: usize,
        seq: Option<u64>,
        event: Option<Box<FileEvent>>,
    },
    /// A message of another kind.
    Other,
    /// Not a JSON object.
    Unreadable,
    /// The filter's marker, `{"unreadable":true}`: a message of eslogger it could not read or
    /// shape (`scripts/event-level/filter.jq`). Counted as a line that could not be read, and
    /// the number it took in eslogger's numbering is not counted as lost by the kernel.
    Marker,
    /// The filter's line `{"let_go":true}`, and nothing else in it: the log fell behind and the
    /// filter began letting lines go from here, writing nothing for them. Counted as one loss of
    /// unknown size for program starts and one for file events, whatever numbers are held, as
    /// the lines let go before the first line of a kind written, or after the last, leave no jump
    /// in that kind's numbering. The numbers held are kept, so a jump that follows is counted.
    LetGo,
}

/// Reads one line. `Err` says the format changed: a message without a field this reader
/// needs, or with a `schema_version` it does not know. That fails the reading.
pub fn line(bytes: &[u8]) -> Result<Line, String> {
    let Ok(m) = serde_json::from_slice::<RawLine>(bytes) else {
        return Ok(Line::Unreadable);
    };
    if m.let_go == Some(true) && m.keys == 1 {
        return Ok(Line::LetGo);
    }
    if m.unreadable == Some(true) && m.event.is_none() {
        return Ok(Line::Marker);
    }
    let changed = |what: &str| {
        format!("a message without {what}: the format of eslogger or of its filter has changed")
    };
    let schema = m.schema_version.ok_or_else(|| changed("schema_version"))?;
    if !SCHEMA_VERSIONS.contains(&schema) {
        return Err(format!(
            "eslogger writes schema_version {schema}, which this version does not read"
        ));
    }
    let mut event = m.event.flatten().ok_or_else(|| changed("an event"))?;
    // A file event without its number is not made out: what was lost around it could not be
    // counted.
    if let Some(kind) = event.files.iter().position(Option::is_some) {
        let seq = m.seq_num;
        let raw = event.files[kind].take().flatten();
        return Ok(Line::File {
            kind,
            seq,
            event: seq
                .and_then(|_| file(m.time, m.process, raw?, FILE_KINDS[kind]))
                .map(Box::new),
        });
    }
    let Some(exec) = event.exec else {
        return Ok(Line::Other);
    };
    let seq = m.seq_num.ok_or_else(|| changed("seq_num"))?;
    let start = start(m.time, m.process, exec).map_err(changed)?;
    Ok(Line::Exec {
        seq,
        version: m.version,
        start: Box::new(start),
    })
}

/// The file event a `create`, `rename`, `deleteextattr` or `gatekeeper_user_override` line
/// describes, as the filter writes it, or `None` when a part it needs is missing or is not an
/// absolute path: the filter writes such a line for an event whose shape it did not know.
fn file(
    time: Option<String>,
    process: Option<RawProcess>,
    e: RawFile,
    action: &'static str,
) -> Option<FileEvent> {
    let path = |s: Option<String>| s.filter(|p| p.starts_with('/'));
    let process = process?;
    let (file_path, source, attribute) = match action {
        "create" => (path(e.destination)?, None, None),
        "rename" => (path(e.destination)?, Some(path(e.source)?), None),
        "deleteextattr" => (
            path(e.target)?,
            None,
            Some(e.extattr.filter(|a| !a.is_empty())?),
        ),
        "gatekeeper_user_override" => (path(e.file)?, None, None),
        _ => return None,
    };
    Some(FileEvent {
        timestamp: time?,
        action,
        path: file_path,
        source,
        attribute,
        executable: path(process.executable)?,
        instigator: process.audit_token.into_identity(process.start_time),
        signing_id: process.signing_id,
        team_id: process.team_id,
        platform_binary: process.is_platform_binary,
        codesigning_flags: process.codesigning_flags,
        kept: kept(&[
            (process.has_start_time, IDENTITY),
            (process.has_signing_id, SIGNATURE),
        ]),
    })
}

/// Which of `KEEPS` a line's collector kept, from the keys the line holds: the filter that keeps
/// one writes its key on every line, null when eslogger gave nothing, and an earlier filter
/// never writes it.
fn kept(marks: &[(bool, Keeps)]) -> Keeps {
    marks
        .iter()
        .filter(|(has, _)| *has)
        .fold(0, |kept, (_, k)| kept | k)
}

/// Which of `KEEPS` a program start gives a value for, by the keys that mark them (`MARKS`).
fn filled_start(s: &ProcessStart) -> Keeps {
    kept(&[
        (s.who.started.is_some(), IDENTITY),
        (s.who.script.is_some(), SCRIPT),
        (s.who.codesigning_flags.is_some(), SIGNATURE),
    ])
}

/// Which of `KEEPS` a file event gives a value for, by the keys that mark them (`MARKS`).
fn filled_file(f: &FileEvent) -> Keeps {
    kept(&[
        (f.instigator.started.is_some(), IDENTITY),
        (f.signing_id.is_some(), SIGNATURE),
    ])
}

/// When a line happened, in seconds, as its time gives it, or else `now`.
fn second_of(timestamp: &str, now: i64) -> i64 {
    instant(timestamp).map_or(now, |(secs, _)| secs)
}

/// The program start an `exec` message describes, or the name of a field it needs and lacks.
fn start(
    time: Option<String>,
    instigator: Option<RawProcess>,
    exec: Option<RawExec>,
) -> Result<ProcessStart, &'static str> {
    const ARGS: &str = "event.exec.args";
    const TOKEN: &str = "event.exec.target.audit_token";
    let exec = exec.ok_or("event.exec.target")?;
    let target = exec.target.ok_or("event.exec.target")?.ok_or(TOKEN)?;
    let pid = target.audit_token.pid.ok_or(TOKEN)?;
    let instigator = instigator.unwrap_or_default();
    let (user_id, users) = target.audit_token.users();
    Ok(ProcessStart {
        timestamp: time.ok_or("time")?,
        executable: target
            .executable
            .ok_or("event.exec.target.executable.path")?,
        args: exec.args.ok_or(ARGS)?,
        parent_executable: instigator.executable,
        working_directory: exec.cwd,
        pid,
        parent_pid: target.ppid,
        user_id,
        signing_id: target.signing_id,
        team_id: target.team_id,
        platform_binary: target.is_platform_binary,
        who: Box::new(Who {
            pid_version: target.audit_token.pid_version,
            started: target.start_time,
            parent: target.parent_audit_token.pid_identity(),
            instigator: instigator.audit_token.into_identity(instigator.start_time),
            script: exec.script,
            codesigning_flags: target.codesigning_flags,
            instigator_codesigning_flags: instigator.codesigning_flags,
            instigator_signing_id: instigator.signing_id,
            instigator_team_id: instigator.team_id,
            instigator_platform_binary: instigator.is_platform_binary,
            users,
            responsible: target.responsible_audit_token.pid_identity(),
            process_group: target.group_id,
        }),
        kept: kept(&[
            (target.has_start_time, IDENTITY),
            (exec.has_script, SCRIPT),
            (target.has_codesigning_flags, SIGNATURE),
        ]),
        parent_seen: None,
        responsible_program: None,
    })
}

/// A JSON object key, borrowed from the input slice whenever it contains no escape sequences.
struct JsonKey<'de>(Cow<'de, str>);

impl<'de> Deserialize<'de> for JsonKey<'de> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = JsonKey<'de>;
            #[allow(clippy::unit_arg)]
            fn expecting(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                Ok(Default::default())
            }
            fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(JsonKey(Cow::Borrowed(v)))
            }
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(JsonKey(Cow::Owned(v.to_owned())))
            }
        }
        d.deserialize_str(V)
    }
}

/// Reads one JSON kind into `Out`, skipping any other valid JSON value as `Out::default()` so a
/// mismatched type on a field leaves it absent instead of making the line `Line::Unreadable`.
trait JsonKind<'de>: Sized {
    type Out: Default;
    fn bool(self, _: bool) -> Self::Out {
        Default::default()
    }
    fn i64(self, _: i64) -> Self::Out {
        Default::default()
    }
    fn u64(self, _: u64) -> Self::Out {
        Default::default()
    }
    fn str(self, _: &str) -> Self::Out {
        Default::default()
    }
    fn seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Out, A::Error> {
        while seq.next_element::<SkipJson>()?.is_some() {}
        Ok(Default::default())
    }
    fn map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Out, A::Error> {
        while map.next_entry::<SkipJson, SkipJson>()?.is_some() {}
        Ok(Default::default())
    }
}

/// Validates and discards a JSON value through `deserialize_any` (rather than `IgnoredAny`'s raw
/// skip path) so lone UTF-16 surrogates, out-of-range floats and excess nesting return `Unreadable`
/// just as `serde_json::Value` did, with zero heap allocations.
#[derive(Default)]
struct SkipJson;
impl<'de> JsonKind<'de> for SkipJson {
    type Out = ();
}
impl<'de> Deserialize<'de> for SkipJson {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Forgiving(SkipJson).deserialize(d).map(|()| SkipJson)
    }
}

struct Forgiving<K>(K);

impl<'de, K: JsonKind<'de>> Visitor<'de> for Forgiving<K> {
    type Value = K::Out;
    #[allow(clippy::unit_arg)]
    fn expecting(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Ok(Default::default())
    }
    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(self.0.bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(self.0.i64(v))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(self.0.u64(v))
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(Default::default())
    }
    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(self.0.str(v))
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Default::default())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        self.0.seq(seq)
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        self.0.map(map)
    }
}

impl<'de, K: JsonKind<'de>> DeserializeSeed<'de> for Forgiving<K> {
    type Value = K::Out;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_any(self)
    }
}

struct OptStr;
impl<'de> JsonKind<'de> for OptStr {
    type Out = Option<String>;
    fn str(self, v: &str) -> Self::Out {
        Some(v.to_owned())
    }
}

struct OptBool;
impl<'de> JsonKind<'de> for OptBool {
    type Out = Option<bool>;
    fn bool(self, v: bool) -> Self::Out {
        Some(v)
    }
}

struct OptU64;
impl<'de> JsonKind<'de> for OptU64 {
    type Out = Option<u64>;
    fn u64(self, v: u64) -> Self::Out {
        Some(v)
    }
}

struct OptI64;
impl<'de> JsonKind<'de> for OptI64 {
    type Out = Option<i64>;
    fn i64(self, v: i64) -> Self::Out {
        Some(v)
    }
    fn u64(self, v: u64) -> Self::Out {
        i64::try_from(v).ok()
    }
}

/// An object carrying a string `"path"` field (such as `executable`, `cwd` or `script`).
struct PathField;
impl<'de> JsonKind<'de> for PathField {
    type Out = Option<String>;
    fn map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Out, A::Error> {
        let mut path = None;
        while let Some(k) = map.next_key::<JsonKey<'de>>()? {
            if k.0 == "path" {
                path = map.next_value_seed(Forgiving(OptStr))?;
            } else {
                map.next_value::<SkipJson>()?;
            }
        }
        Ok(path)
    }
}

/// An array of strings (`event.exec.args`); any non-string element makes the whole list absent.
struct OptArgs;
impl<'de> JsonKind<'de> for OptArgs {
    type Out = Option<Vec<String>>;
    fn seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Out, A::Error> {
        let mut args = Some(Vec::new());
        while let Some(a) = seq.next_element_seed(Forgiving(OptStr))? {
            match (&mut args, a) {
                (Some(list), Some(s)) => list.push(s),
                _ => args = None,
            }
        }
        Ok(args)
    }
}

/// The fields this reader takes from an audit token, parsed from either the named-field object or
/// the eight words of `audit_token_t` (auid, euid, egid, ruid, rgid, pid, asid, pidversion).
/// Mullvad's parser accepts both the same way.
#[derive(Clone, Copy, Default)]
struct RawToken {
    pid: Option<i64>,
    euid: Option<i64>,
    ruid: Option<i64>,
    egid: Option<i64>,
    rgid: Option<i64>,
    pid_version: Option<i64>,
}

impl RawToken {
    fn into_identity(self, started: Option<String>) -> Identity {
        let (user_id, users) = self.users();
        Identity {
            pid: self.pid,
            pid_version: self.pid_version,
            started,
            user_id,
            users,
        }
    }

    fn pid_identity(self) -> Identity {
        Identity {
            pid: self.pid,
            pid_version: self.pid_version,
            ..Identity::default()
        }
    }

    fn users(&self) -> (Option<i64>, Users) {
        (
            self.euid,
            Users {
                real_user_id: self.ruid,
                group_id: self.egid,
                real_group_id: self.rgid,
            },
        )
    }
}

struct OptToken;
impl<'de> JsonKind<'de> for OptToken {
    type Out = RawToken;
    fn map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Out, A::Error> {
        let mut t = RawToken::default();
        while let Some(k) = map.next_key::<JsonKey<'de>>()? {
            match k.0.as_ref() {
                "pid" => t.pid = map.next_value_seed(Forgiving(OptI64))?,
                "euid" => t.euid = map.next_value_seed(Forgiving(OptI64))?,
                "ruid" => t.ruid = map.next_value_seed(Forgiving(OptI64))?,
                "egid" => t.egid = map.next_value_seed(Forgiving(OptI64))?,
                "rgid" => t.rgid = map.next_value_seed(Forgiving(OptI64))?,
                "pidversion" => t.pid_version = map.next_value_seed(Forgiving(OptI64))?,
                _ => {
                    map.next_value::<SkipJson>()?;
                }
            }
        }
        Ok(t)
    }
    fn seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Out, A::Error> {
        let mut words = [None; 8];
        let mut len = 0usize;
        while let Some(v) = seq.next_element_seed(Forgiving(OptI64))? {
            if let Some(slot) = words.get_mut(len) {
                *slot = v;
            }
            len += 1;
        }
        if len != 8 {
            return Ok(RawToken::default());
        }
        Ok(RawToken {
            euid: words[1],
            egid: words[2],
            ruid: words[3],
            rgid: words[4],
            pid: words[5],
            pid_version: words[7],
        })
    }
}

#[derive(Default)]
struct RawFile {
    destination: Option<String>,
    source: Option<String>,
    target: Option<String>,
    extattr: Option<String>,
    file: Option<String>,
}

struct OptFile;
impl<'de> JsonKind<'de> for OptFile {
    type Out = Option<RawFile>;
    fn map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Out, A::Error> {
        let mut f = RawFile::default();
        while let Some(k) = map.next_key::<JsonKey<'de>>()? {
            match k.0.as_ref() {
                "destination" => f.destination = map.next_value_seed(Forgiving(OptStr))?,
                "source" => f.source = map.next_value_seed(Forgiving(OptStr))?,
                "target" => f.target = map.next_value_seed(Forgiving(OptStr))?,
                "extattr" => f.extattr = map.next_value_seed(Forgiving(OptStr))?,
                "file" => f.file = map.next_value_seed(Forgiving(OptStr))?,
                _ => {
                    map.next_value::<SkipJson>()?;
                }
            }
        }
        Ok(Some(f))
    }
}

#[derive(Default)]
struct RawProcess {
    executable: Option<String>,
    audit_token: RawToken,
    parent_audit_token: RawToken,
    responsible_audit_token: RawToken,
    ppid: Option<i64>,
    group_id: Option<i64>,
    signing_id: Option<String>,
    team_id: Option<String>,
    is_platform_binary: Option<bool>,
    codesigning_flags: Option<i64>,
    start_time: Option<String>,
    has_start_time: bool,
    has_signing_id: bool,
    has_codesigning_flags: bool,
}

struct OptProcess;
impl<'de> JsonKind<'de> for OptProcess {
    type Out = Option<RawProcess>;
    fn map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Out, A::Error> {
        let mut p = RawProcess::default();
        while let Some(k) = map.next_key::<JsonKey<'de>>()? {
            match k.0.as_ref() {
                "executable" => p.executable = map.next_value_seed(Forgiving(PathField))?,
                "audit_token" => p.audit_token = map.next_value_seed(Forgiving(OptToken))?,
                "parent_audit_token" => {
                    p.parent_audit_token = map.next_value_seed(Forgiving(OptToken))?;
                }
                "responsible_audit_token" => {
                    p.responsible_audit_token = map.next_value_seed(Forgiving(OptToken))?;
                }
                "ppid" => p.ppid = map.next_value_seed(Forgiving(OptI64))?,
                "group_id" => p.group_id = map.next_value_seed(Forgiving(OptI64))?,
                "signing_id" => {
                    p.has_signing_id = true;
                    p.signing_id = map.next_value_seed(Forgiving(OptStr))?;
                }
                "team_id" => p.team_id = map.next_value_seed(Forgiving(OptStr))?,
                "is_platform_binary" => {
                    p.is_platform_binary = map.next_value_seed(Forgiving(OptBool))?;
                }
                "codesigning_flags" => {
                    p.has_codesigning_flags = true;
                    p.codesigning_flags = map.next_value_seed(Forgiving(OptI64))?;
                }
                "start_time" => {
                    p.has_start_time = true;
                    p.start_time = map.next_value_seed(Forgiving(OptStr))?;
                }
                _ => {
                    map.next_value::<SkipJson>()?;
                }
            }
        }
        Ok(Some(p))
    }
}

#[derive(Default)]
struct RawExec {
    target: Option<Option<RawProcess>>,
    args: Option<Vec<String>>,
    cwd: Option<String>,
    has_script: bool,
    script: Option<String>,
}

struct OptExec;
impl<'de> JsonKind<'de> for OptExec {
    type Out = Option<RawExec>;
    fn map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Out, A::Error> {
        let mut e = RawExec::default();
        while let Some(k) = map.next_key::<JsonKey<'de>>()? {
            match k.0.as_ref() {
                "target" => e.target = Some(map.next_value_seed(Forgiving(OptProcess))?),
                "args" => e.args = map.next_value_seed(Forgiving(OptArgs))?,
                "cwd" => e.cwd = map.next_value_seed(Forgiving(PathField))?,
                "script" => {
                    e.has_script = true;
                    e.script = map.next_value_seed(Forgiving(PathField))?;
                }
                _ => {
                    map.next_value::<SkipJson>()?;
                }
            }
        }
        Ok(Some(e))
    }
}

#[derive(Default)]
struct RawEvent {
    files: [Option<Option<RawFile>>; FILE_KINDS.len()],
    exec: Option<Option<RawExec>>,
}

struct OptEvent;
impl<'de> JsonKind<'de> for OptEvent {
    type Out = Option<RawEvent>;
    fn map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Out, A::Error> {
        let mut e = RawEvent::default();
        while let Some(k) = map.next_key::<JsonKey<'de>>()? {
            match k.0.as_ref() {
                "create" => e.files[0] = Some(map.next_value_seed(Forgiving(OptFile))?),
                "rename" => e.files[1] = Some(map.next_value_seed(Forgiving(OptFile))?),
                "deleteextattr" => e.files[2] = Some(map.next_value_seed(Forgiving(OptFile))?),
                "gatekeeper_user_override" => {
                    e.files[3] = Some(map.next_value_seed(Forgiving(OptFile))?)
                }
                "exec" => e.exec = Some(map.next_value_seed(Forgiving(OptExec))?),
                _ => {
                    map.next_value::<SkipJson>()?;
                }
            }
        }
        Ok(Some(e))
    }
}

#[derive(Default)]
struct RawLine {
    /// How many keys the object has, each counted as often as it comes.
    keys: u64,
    unreadable: Option<bool>,
    let_go: Option<bool>,
    schema_version: Option<u64>,
    seq_num: Option<u64>,
    version: Option<u64>,
    time: Option<String>,
    event: Option<Option<RawEvent>>,
    process: Option<RawProcess>,
}

impl<'de> Deserialize<'de> for RawLine {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = RawLine;
            #[allow(clippy::unit_arg)]
            fn expecting(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                Ok(Default::default())
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut line = RawLine::default();
                while let Some(k) = map.next_key::<JsonKey<'de>>()? {
                    line.keys += 1;
                    match k.0.as_ref() {
                        "unreadable" => {
                            line.unreadable = map.next_value_seed(Forgiving(OptBool))?;
                        }
                        "let_go" => line.let_go = map.next_value_seed(Forgiving(OptBool))?,
                        "schema_version" => {
                            line.schema_version = map.next_value_seed(Forgiving(OptU64))?;
                        }
                        "seq_num" => line.seq_num = map.next_value_seed(Forgiving(OptU64))?,
                        "version" => line.version = map.next_value_seed(Forgiving(OptU64))?,
                        "time" => line.time = map.next_value_seed(Forgiving(OptStr))?,
                        "event" => line.event = Some(map.next_value_seed(Forgiving(OptEvent))?),
                        "process" => line.process = map.next_value_seed(Forgiving(OptProcess))?,
                        _ => {
                            map.next_value::<SkipJson>()?;
                        }
                    }
                }
                Ok(line)
            }
        }
        d.deserialize_map(V)
    }
}

/// What a reading read.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Tally {
    pub starts: i64,
    pub lost: i64,
    pub unknown_gaps: i64,
    pub unreadable: i64,
    pub other: i64,
    pub removed_cap: i64,
    pub removed_unread: i64,
}

impl Tally {
    /// Nothing the log held was lost, unreadable or deleted before it was read: every start
    /// it held was read, and so judged by the rules. The same test as full coverage.
    pub fn whole(&self) -> bool {
        self.gaps().is_empty()
    }

    /// What was lost, unreadable or deleted before it was read, each with its count, in
    /// coverage's words. A file the size cap deleted after this reader read it to its end lost
    /// nothing a rule judges: it shortens only what can be read again (`event_gone`), so
    /// `removed_cap` is not a gap. One the cap deleted before that is in `removed_unread`.
    fn gaps(&self) -> Vec<String> {
        let mut said = Vec::new();
        if self.lost > 0 {
            said.push(format!(
                "program starts missing from the numbering: {}",
                self.lost
            ));
        }
        if self.unknown_gaps > 0 {
            said.push(format!(
                "times eslogger started again or the collector fell behind, each a loss of unknown size: {}",
                self.unknown_gaps
            ));
        }
        if self.unreadable > 0 {
            said.push(format!("lines that could not be read: {}", self.unreadable));
        }
        if self.removed_unread > 0 {
            said.push(format!(
                "log files deleted before this reader read them to their end: {}",
                self.removed_unread
            ));
        }
        said
    }

    /// Nothing the log held was unreadable or deleted before it was read, whatever its kind:
    /// what file events share with program starts.
    fn shared_whole(&self) -> bool {
        self.unreadable + self.removed_unread == 0
    }
}

/// What a reading read of file events. Lines that could not be read at all, and hours deleted,
/// are counted once in `Tally` and judge both kinds.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FileTally {
    pub files: i64,
    pub lost: i64,
    pub unknown_gaps: i64,
    pub unreadable: i64,
}

impl FileTally {
    /// What was lost or could not be made out of file events, each with its count, in
    /// coverage's words.
    fn gaps(&self) -> Vec<String> {
        let mut said = Vec::new();
        if self.lost > 0 {
            said.push(format!(
                "file events missing from the numbering: {}",
                self.lost
            ));
        }
        if self.unknown_gaps > 0 {
            said.push(format!(
                "times the numbering of file events started again or the collector fell behind, each a loss of unknown size: {}",
                self.unknown_gaps
            ));
        }
        if self.unreadable > 0 {
            said.push(format!(
                "file events that could not be made out: {}",
                self.unreadable
            ));
        }
        said
    }
}

/// What the published rules matched in a reading: per rule, how many events, and for a rule
/// that raises a finding the first of them and the latest `EVIDENCE`; and every match, in the
/// order it was judged, by the place of its line, the hash of the line (`line_hash`) and for a
/// program start the parent its reader found, for the record (`rule_line`). Nothing else of an
/// event is kept.
#[derive(Clone, Debug, Default)]
pub struct Matched {
    pub rules: BTreeMap<&'static str, Hits>,
    /// Every match, line by line, and on one line in the order the rules are shipped.
    pub order: Vec<Judged>,
    /// Bytes kept by the rows in `order`, charged against `BATCH_BUDGET` beside the lines read.
    bytes: u64,
}

/// What a row of the record (`rule_line`) keeps of a program start's parent: how it was found,
/// its program, why its arguments are not known, and for `Found::OwnStart` where its own line is.
/// Arguments stay only in a finding's evidence (`Occurrence`), never on a row.
#[derive(Clone, Debug, PartialEq)]
pub struct RecordedParent {
    pub found: crate::parents::Found,
    pub program: Option<Arc<str>>,
    pub cause: Option<crate::parents::Cause>,
    pub at: Option<crate::parents::LinePlace>,
}

impl From<&crate::parents::Parent> for RecordedParent {
    fn from(p: &crate::parents::Parent) -> Self {
        RecordedParent {
            found: p.found,
            program: p.program.clone(),
            cause: p.cause,
            at: p.at.clone(),
        }
    }
}

/// One match, as the record keeps it: where its line is, the line's hash, the rule, and for a
/// program start the parent and responsible process the reader found.
#[derive(Clone, Debug)]
pub struct Judged {
    pub at: LineAt,
    pub line: String,
    pub meta: &'static Meta,
    pub parent: Option<RecordedParent>,
    pub responsible: Option<Arc<str>>,
    /// Why the rule could not judge the line (`unknown::Why`): kept beside the matches, and
    /// never counted or raised as one; `None` for a match.
    pub not_judged: Option<crate::sigma::unknown::Why>,
    /// For a sequence the line completed, where its earlier events are, oldest first (`rule_step`).
    pub steps: Vec<crate::sequences::Place>,
}

impl Judged {
    /// Bytes this row keeps, charged against the batch allowance beside the lines read: the row
    /// itself, its strings and its sequence steps, never a parent's arguments.
    pub(crate) fn charge(&self) -> u64 {
        let parent_file = self
            .parent
            .as_ref()
            .and_then(|p| p.at.as_ref())
            .map_or(0, |a| a.file.len());
        let steps = self.steps.len() * std::mem::size_of::<crate::sequences::Place>()
            + self.steps.iter().map(|p| p.line.len()).sum::<usize>();
        (std::mem::size_of::<Judged>() + self.at.file.len() + self.line.len() + parent_file + steps)
            as u64
    }
}

/// One rule's matches in a reading: for a sequence rule, its completions.
#[derive(Clone, Debug)]
pub struct Hits {
    pub meta: &'static Meta,
    pub count: i64,
    /// The first occurrence in the reading, which raises its finding when none stands.
    pub first: Option<Occurrence>,
    pub latest: VecDeque<Occurrence>,
}

impl Hits {
    /// Keeps one more occurrence of a rule that raises: the first, and the latest `EVIDENCE`.
    fn kept(&mut self, o: Occurrence) {
        if self.latest.len() == EVIDENCE {
            self.latest.pop_front();
        }
        self.first.get_or_insert_with(|| o.clone());
        self.latest.push_back(o);
    }
}

/// One occurrence of a rule a finding may keep: the event it matched, for a sequence its last,
/// where that event's line is, and for a sequence where its earlier events are, oldest first,
/// which are read again only if it is kept (`record`).
#[derive(Clone, Debug)]
pub struct Occurrence {
    pub event: Evidence,
    pub at: LineAt,
    pub steps: Vec<crate::sequences::Place>,
}

/// An event a finding rests on: a rule is about one kind, so its finding keeps one kind.
#[derive(Clone, Debug, PartialEq)]
pub enum Evidence {
    Start(ProcessStart),
    File(FileEvent),
}

impl Matched {
    /// Counts what one event, the line at `at` whose hash is `line`, matched, as `Into::judge`
    /// evaluated it, and what the steps of the sequence rules made of it
    /// (`sequences::State::steps`): a row for each rule it matched and each sequence it completed,
    /// with its earlier events, counted as a match of its rule and kept as an occurrence of one
    /// that raises; and a row for each rule, or rule a step of which, could not judge it, kept
    /// beside the matches, uncounted.
    fn add(
        &mut self,
        judged: &Judgement<'static>,
        taken: crate::sequences::Taken,
        rules: &'static Rules,
        (subject, at, line): (Subject, &LineAt, &str),
    ) {
        let (parent, responsible, sure) = match subject {
            Subject::Start(s) => (
                s.parent_seen.as_deref().map(RecordedParent::from),
                s.responsible_program.clone(),
                Some(crate::sigma::unknown::of(s).sure),
            ),
            Subject::File(_) => (None, None, None),
        };
        let why = |reads| match sure {
            Some(sure) => crate::sigma::unknown::why(reads, sure),
            None => crate::sigma::unknown::Why::ParentNotKnown,
        };
        let single = (judged.matched.iter().map(|m| (m.meta, None, Vec::new()))).chain(
            judged.not_judged.iter().map(|m| {
                let reads = rules
                    .by_name(&m.meta.name)
                    .expect("judged rule is in rules")
                    .reads();
                (m.meta, Some(why(reads)), Vec::new())
            }),
        );
        let sequences = (taken.completed.into_iter())
            .map(|(r, steps)| (r, None, steps))
            .chain(
                taken
                    .not_judged
                    .into_iter()
                    .map(|r| (r, Some(why(rules.rules[r].reads())), Vec::new())),
            )
            .filter_map(|(r, nj, steps)| Some((rules.rules[r].meta.as_ref()?, nj, steps)));
        for (meta, not_judged, steps) in single.chain(sequences) {
            let hits = not_judged.is_none().then(|| self.hits(meta));
            if let Some(hits) = hits.filter(|_| meta.raises()) {
                hits.kept(Occurrence {
                    event: match subject {
                        Subject::Start(s) => Evidence::Start(s.clone()),
                        Subject::File(f) => Evidence::File(f.clone()),
                    },
                    at: at.clone(),
                    steps: steps.clone(),
                });
            }
            let row = Judged {
                at: at.clone(),
                line: line.to_string(),
                meta,
                parent: parent.clone(),
                responsible: responsible.clone(),
                not_judged,
                steps,
            };
            self.bytes = self.bytes.saturating_add(row.charge());
            self.order.push(row);
        }
    }

    /// One more match of the rule `meta`, counted.
    fn hits(&mut self, meta: &'static Meta) -> &mut Hits {
        let hits = self.rules.entry(meta.id.as_str()).or_insert(Hits {
            meta,
            count: 0,
            first: None,
            latest: VecDeque::new(),
        });
        hits.count += 1;
        hits
    }

    /// The file `name` left, or is another file now: the matches read in it and not yet written
    /// are not written against any file. What they raise stays. Whether any was taken out.
    fn drop_file(&mut self, name: &str) -> bool {
        let before = self.order.len();
        self.order.retain(|j| {
            let keep = j.at.file != name;
            if !keep {
                self.bytes = self.bytes.saturating_sub(j.charge());
            }
            keep
        });
        self.order.len() < before
    }
}

/// How many hexadecimal characters of a line's SHA-256 a row of the record keeps: 128 bits. The
/// hash tells the line judged from another line found later at the same place, as after a file
/// was written again in place; 128 bits put a second line with the same prefix beyond any search
/// and beyond chance, at half the bytes of the whole hash. Nothing else of the line is kept.
const LINE_HASH: usize = 32;

/// The hash a row of the record keeps of a line, its newline left out.
pub(crate) fn line_hash(line: &[u8]) -> String {
    let mut h = crate::sha256::hex(line);
    h.truncate(LINE_HASH);
    h
}

/// What the latest look at the source found.
#[derive(Debug, Default)]
enum Found {
    /// No look has been made yet.
    #[default]
    NotLooked,
    NotInstalled,
    /// The source is there and could not be read, with why and the system's error number when it
    /// gave one; nothing is taken as read.
    Failed(String, Option<i32>),
    Read,
}

/// How many of a log file's first bytes tell it from another file under its name. A name and an
/// inode do not: macOS gives a freed inode to the next file made, and rotatelogs empties a file
/// and writes it again from its start after a failed write. The first line does, since it holds
/// eslogger's numbers and the time of its message, which the filter writes in its first 64 bytes,
/// before the program and any argument. Only their SHA-256 is kept, never the bytes: nothing of a
/// line reaches the store. A file whose first bytes are not those is another file, read from its
/// start, and the rows of the record on the one it replaced go with it.
const HEAD: usize = 64;

/// A log file as a reading left it: its generation, its inode, how many of its first bytes were
/// hashed and their SHA-256 (`HEAD`), the offset before which every byte is whole lines read,
/// whether it was read to its end once its hour was over (`ended`), and whether it left the folder
/// and was charged for it (`gone`).
#[derive(Clone, Debug, PartialEq, Eq)]
struct FileAt {
    /// Its row in `event_file`, which a file of the name taken for another one never shares: 0
    /// from a read until the write that takes it in gives it one. Part of the frontier a writer compares, so a batch read from one
    /// generation is never written against a later one of the same name, inode and length.
    id: i64,
    inode: u64,
    head_len: u64,
    head: String,
    offset: u64,
    /// Read to its length while it was over (`LogFile::over`): rotatelogs writes to it no more,
    /// so whatever becomes of it later, no line of it is left unread. A file not known to be
    /// ended that leaves, or becomes another file, counts as deleted unread (`relist`).
    ended: bool,
    /// It left the folder at a look, which charged it as deleted unread unless it was ended: a
    /// note of the root side's that names it at the next look is not counted again (`removed`).
    gone: bool,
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
    fn goes_on(&self, inode: u64, first: &[u8], len: u64) -> bool {
        let n = self.head_len as usize;
        self.inode == inode
            && self.offset <= len
            && first.len() >= n
            && crate::sha256::hex(&first[..n]) == self.head
    }
}

/// Where the log's readers left off, as the store keeps it: each file's place, the last sequence
/// number of program starts and of each kind of file event, the run of the filter they were last
/// taken in, up to when the root side's notes of deletions were counted, what arrives, and the
/// filter's markers no gap has taken in yet. It is the frontier: a reader that finds it in the
/// store other than it left it does not write.
#[derive(Clone, Debug, Default, PartialEq)]
struct Left {
    files: BTreeMap<String, FileAt>,
    last_seq: Option<u64>,
    file_seq: [Option<u64>; FILE_KINDS.len()],
    /// The run of the filter (`Key::run`) that the held sequence numbers were last taken in;
    /// `None` before any line is read or after migrating from an earlier store format.
    last_run: Option<u64>,
    /// The SHA-256 of the last note of a deletion counted (`removed`).
    counted: Option<String>,
    arrivals: Arrivals,
    pending: u64,
}

/// What a reader read since it last wrote to the store.
#[derive(Clone, Debug, Default)]
struct Batch {
    tally: Tally,
    file_tally: FileTally,
    matched: Matched,
    lacked: Lacked,
    parents: Parents,
    /// Events judged in a shadow of the sequences (`sequences::State::shadowed`).
    shadowed: i64,
    version: Option<u64>,
    /// The log files whose rows leave the store with the record on their lines: gone from the
    /// folder, or another file under their name now.
    gone: BTreeSet<String>,
    /// A file let go held lines no row of the record holds: matches read and not written, or
    /// lines it may have held past where it was read (`lets_go`).
    went: bool,
    /// Bytes of whole lines read.
    bytes: u64,
}

impl Batch {
    /// Bytes charged against `BATCH_BUDGET` since the last write: the whole lines read plus what
    /// each row in `matched.order` keeps.
    fn charge(&self) -> u64 {
        self.bytes.saturating_add(self.matched.bytes)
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
    fn lets_go(&mut self, name: &str, unread: bool, charge: bool) {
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
/// its evidence. A full check makes one and reads everything in its own transaction (`read`);
/// the watcher keeps one in its evaluator (`evaluator.rs`), reads as the log grows and writes as
/// matches come. Whoever reads, what it writes rests on the frontier it began from: a reader that
/// finds the store's frontier moved since writes nothing, takes the store's and reads again, so a
/// line is judged once whether a check and a watcher are both alive or not. It holds the memory of
/// processes (`parents`), which gives every program start it reads its parent.
pub struct Reader {
    root: std::path::PathBuf,
    rules: &'static Rules,
    /// The frontier as the store held it when this reader last loaded or wrote it.
    base: Left,
    /// The frontier with what is read and not yet written.
    left: Left,
    batch: Batch,
    found: Found,
    /// When the collector was installed, whether it records file events, and when each log file
    /// was last written to, as the latest look found them.
    installed_at: i64,
    collects: FileCollects,
    times: BTreeMap<String, i64>,
    /// The file the collector writes now, as the latest look told it (`writing`).
    writing: Option<(Key, String)>,
    /// Whole lines were left that the budget of the latest read did not take.
    more: bool,
    /// A cut line at the end of an over file still waits for the next file's first newline.
    waiting: bool,
    /// The store holds a conclusion on the level, which a write that reads in part leaves
    /// standing; without one, a reader writes only once it has read every whole line
    /// (`holds_back`), so no conclusion rests on part of the log.
    concluded: bool,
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
    sequences: crate::sequences::State,
}

/// What a reader wrote, for the caller: the state, the reason when it failed, how many program
/// starts and matches it took, how many findings the rules opened, and whether it had read every
/// whole line it listed.
#[derive(Debug, Default)]
pub struct Outcome {
    pub state: &'static str,
    pub failed: Option<String>,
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
            concluded: state(conn)?.is_some(),
            ..Reader::at(root, left)
        })
    }

    fn at(root: &Path, left: Left) -> Reader {
        Reader {
            root: root.to_path_buf(),
            rules: Rules::shipped(),
            base: left.clone(),
            left,
            batch: Batch::default(),
            found: Found::NotLooked,
            installed_at: 0,
            collects: FileCollects::default(),
            times: BTreeMap::new(),
            writing: None,
            more: false,
            waiting: false,
            concluded: false,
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

    /// Forgets what was read since the last write and takes the frontier the store holds. The
    /// memory of processes and the state of the sequences are kept, and brought to the new
    /// frontier by the next read as to any place (`Table::place`).
    pub fn reload(&mut self, conn: &Connection) -> rusqlite::Result<()> {
        let root = std::mem::take(&mut self.root);
        let writing = self.writing.take();
        let (evaluator, rules) = (self.evaluator, self.rules);
        let parents = std::mem::take(&mut self.parents);
        let sequences = std::mem::take(&mut self.sequences);
        *self = Reader::load(conn, &root)?;
        (self.writing, self.evaluator, self.parents) = (writing, evaluator, parents);
        (self.sequences, self.rules) = (sequences, rules);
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
        self.batch.owed() || matches!(self.found, Found::Failed(..))
    }

    /// The matches read since the last write.
    pub fn matched(&self) -> usize {
        self.batch.matched.order.len()
    }

    /// Whole lines were left that the budget of the latest read did not take.
    pub fn more(&self) -> bool {
        self.more
    }

    /// Whether what was read is held back from the store: lines are left and the store holds no
    /// conclusion yet, which a write of part of the log would make.
    pub fn holds_back(&self) -> bool {
        self.more && !self.concluded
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
            // Every file held leaves with the uninstall, never charged as deleted unread.
            Err(None) => {
                self.settle(&[], false);
                self.found = Found::NotInstalled;
                self.writing = None;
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
        self.times = files.iter().map(|f| (f.name.clone(), f.mtime.0)).collect();
        let left = &self.left;
        let place = |f: &LogFile| left.files.get(&f.name).map(|p| (p.inode, p.offset));
        let told = self.writing.as_ref().map(|(k, _)| *k);
        let now_written = writing(&files, place, told);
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
    /// order files are written, until the batch charge reaches `budget` (counted from the last
    /// write, or in chunks of `budget` while `holds_back` holds the batch). Once the store holds a
    /// conclusion, a batch ends at the end of a file so earlier files are written before a later
    /// file is read.
    fn read_listed(&mut self, now: i64, budget: u64) {
        if !matches!(self.found, Found::Read) {
            return;
        }
        let limit = if self.holds_back() {
            self.batch.charge().saturating_add(budget)
        } else {
            budget
        };
        self.more = false;
        for k in self.next_file..self.listed.len() {
            // Skip files with nothing unread (including after a join from the previous file read
            // this one to its end) and any file whose previous file still waits for its first
            // newline.
            if !unread(&self.listed[k], self.place(&self.listed[k])) || self.waits_on_previous(k) {
                continue;
            }
            // End the batch at the allowance, or at the end of a file once the store holds a
            // conclusion so an earlier file's matches are written before a later file is tried.
            if self.batch.charge() >= limit || (self.concluded && self.batch.bytes > 0) {
                self.next_file = k;
                self.more = true;
                return;
            }
            let name = self.listed[k].name.clone();
            let over = self.listed[k].over;
            let arrivals = self.writing.as_ref().is_some_and(|(_, n)| *n == name);
            if let Err((why, errno)) = self.read(&name, over, arrivals, now, limit) {
                return self.fail(why, errno);
            }
            if self.more {
                self.next_file = k;
                return;
            }
        }
        self.next_file = self.listed.len();
    }

    /// A look at the source (`look`) followed by one batch read from what it listed
    /// (`read_listed`), as the evaluator reads on each wake (`evaluator.rs`).
    pub fn relist(&mut self, now: i64, budget: u64, watch: impl FnOnce(&Path, Option<&str>)) {
        self.look(watch);
        self.read_listed(now, budget);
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
            Err((why, errno)) => {
                self.fail(why, errno);
                false
            }
        }
    }

    /// What became of each log file the store holds a place for, as a look lists the folder
    /// (`files`, none when the collector is not installed), once the root side's notes are counted
    /// (`removed`). A file that left, or is another file under its name (another inode, or shorter
    /// than where it was read to), is let go in this pass (`Batch::lets_go`): unless it was read to
    /// its end once its hour was over (`FileAt::ended`), its lines past its place are lost to the
    /// record, and with `charge` it counts as deleted unread, so no conclusion of the pass that saw
    /// it go says nothing was lost. When unsure, the loss is counted. A file that left stays marked
    /// gone until the next look, so the note the root side writes just after it deletes is not
    /// counted again; one that comes back is another file, read from its start. A file over and
    /// read to its length is ended.
    fn settle(&mut self, files: &[LogFile], charge: bool) {
        let listed: BTreeMap<&str, &LogFile> = files.iter().map(|f| (f.name.as_str(), f)).collect();
        let names: Vec<String> = self.left.files.keys().cloned().collect();
        for name in names {
            let at = self.left.files[&name].clone();
            let f = listed.get(name.as_str());
            let other = f.is_some_and(|f| at.gone || at.inode != f.inode || at.offset > f.len);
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
    ) -> Result<bool, (String, Option<i32>)> {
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
        self.times.insert(name.to_string(), read.mtime);
        self.left.files.insert(
            name.to_string(),
            FileAt::of(read.inode, &read.head, read.to, read.ended),
        );
        self.listed[k].len = listed_len(read.len, read.to, read.more);
        if let Some(n) = read.next {
            self.times.insert(n.name.clone(), n.mtime);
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
        self.more = false;
    }

    /// What was read since the last write, written in `tx` as one: every log file gone with its
    /// rows, how far each file was read, the counts, a row of the record for every match, and
    /// for a rule that raises a finding, the finding with its evidence and its journal entry.
    /// With `conclude`, or when the store holds no reading of the level, also the conclusion:
    /// the state, what the collector said, whether file events are collected, the cap, the
    /// coverage, and old counts deleted. `None`, with nothing written, when the store's frontier
    /// is not the one this reader began from: another reader read since, and this one reloads
    /// (`reload`) and reads again. The generation the store gave each file is taken into the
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
            WriteMode::One { conclude } => *conclude || state(tx)?.is_none(),
            WriteMode::Piece(_) => false,
            WriteMode::Finish(_) => true,
        };
        let awake = Awake::read(tx)?;
        let times: Vec<i64> = self.times.values().copied().collect();
        let dir = self.root.join(LOG);
        let mut out = Outcome {
            caught_up: self.caught_up(),
            ..Outcome::default()
        };
        match &self.found {
            Found::NotLooked => return Ok(Some(out)),
            Found::NotInstalled => {
                out.state = NOT_INSTALLED;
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
            }
            // Nothing is taken as read; any earlier pieces of a full check stay written.
            Found::Failed(why, _) => {
                out.state = FAILED;
                out.failed = Some(why.clone());
                put_failed(tx, now, why)?;
                if let WriteMode::Finish(d) = &mode {
                    tx.execute(
                        "UPDATE event_level SET last_seq = ?1, last_run = ?2,
                             version = COALESCE(?3, version), counted = ?4",
                        params![
                            d.last_seq.map(|s| s as i64),
                            d.last_run.map(|r| r as i64),
                            d.version.map(|v| v as i64),
                            d.counted.as_deref(),
                        ],
                    )?;
                }
                put_cap(tx, &log_cap(&self.root))?;
            }
            Found::Read => {
                let l = &self.left;
                let b = &self.batch;
                let version = match &mode {
                    WriteMode::Finish(d) => b.version.or(d.version),
                    _ => b.version,
                };
                let (state, said, kept) = judge(&dir, self.installed_at, &times, now, &awake);
                out.state = state;
                let seqs = (
                    l.last_seq.map(|s| s as i64),
                    l.last_run.map(|r| r as i64),
                    version.map(|v| v as i64),
                    l.counted.as_deref(),
                );
                // The level's row is there before any row of the record, which keeps in it the
                // largest number that went (`remove_file`).
                if conclude {
                    put_awake(tx, kept.as_ref())?;
                    let said = said.as_ref().map(|(by, s)| (*by, s.as_str()));
                    let written = times.iter().copied().max();
                    put_level(tx, now, state, written, said.unzip(), seqs)?;
                } else {
                    tx.execute(
                        "UPDATE event_level SET last_seq = ?1, last_run = ?2,
                             version = COALESCE(?3, version), counted = ?4",
                        params![seqs.0, seqs.1, seqs.2, seqs.3],
                    )?;
                }
                // Whether each kind of file event is collected is part of the conclusion: a write
                // that concludes nothing leaves it as the last conclusion did.
                for (k, kind) in FILE_KINDS.iter().enumerate() {
                    let c = &self.collects.0[k];
                    tx.execute(
                        "INSERT INTO event_files (kind, collected, why, last_seq)
                         VALUES (?1, ?2, ?3, ?4)
                         ON CONFLICT (kind) DO UPDATE SET
                             collected = CASE WHEN ?5 THEN excluded.collected ELSE collected END,
                             why = CASE WHEN ?5 THEN excluded.why ELSE why END,
                             last_seq = excluded.last_seq",
                        params![
                            kind,
                            c.is_ok(),
                            c.as_ref().err().map(|e| e.why),
                            l.file_seq[k].map(|s| s as i64),
                            conclude,
                        ],
                    )?;
                }
                if conclude || l.arrivals != self.base.arrivals {
                    put_arrivals(tx, &l.arrivals)?;
                }
                tx.execute(
                    "INSERT INTO event_marks (id, pending) VALUES (1, ?1)
                     ON CONFLICT (id) DO UPDATE SET pending = excluded.pending",
                    [l.pending as i64],
                )?;
                if conclude {
                    put_cap(tx, &log_cap(&self.root))?;
                }
            }
        }
        let at = Write {
            run_id,
            machine,
            now,
            root: &self.root,
        };
        // What was read, and the files let go, whether the look found the log or no collector.
        if matches!(self.found, Found::Read | Found::NotInstalled) {
            let (files, removed) =
                put_files(tx, &self.base.files, &self.left.files, &self.batch.gone)?;
            match &mut mode {
                WriteMode::One { .. } => {
                    let b = &self.batch;
                    put_counts(
                        tx,
                        now,
                        (&b.tally, &b.file_tally, b.shadowed, &b.lacked, &b.parents),
                    )?;
                    // The gone mark is below every row this write records.
                    if b.went {
                        give_gone(tx)?;
                    }
                    out.opened = record(tx, &at, &b.matched, &files)?;
                    out.starts = b.tally.starts;
                    // Every row of the record, the starts not judged among them: a change of the answer.
                    out.matches = b.matched.order.len();
                }
                WriteMode::Piece(d) | WriteMode::Finish(d) => {
                    d.removed_seq = d.removed_seq.max(removed);
                    // The gone mark is below every row this write records.
                    if self.batch.went {
                        d.removed_seq = d.removed_seq.max(give_gone(tx)?);
                    }
                    insert_order(tx, &self.batch.matched, &files, None, &mut d.seq_numbers)?;
                    d.take(&self.left, std::mem::take(&mut self.batch));
                }
            }
            for (name, id) in files {
                self.left.files.get_mut(&name).expect("written from it").id = id;
            }
        }
        if let WriteMode::Finish(d) = &mode {
            put_counts(
                tx,
                now,
                (&d.tally, &d.file_tally, d.shadowed, &d.lacked, &d.parents),
            )?;
            let (opened, went) = record_rules(tx, &at, &d.rules)?;
            for (rule, finding) in &went {
                tx.execute(
                    "UPDATE rule_line SET finding = ?1
                     WHERE seq > ?2 AND rule = ?3 AND not_judged IS NULL",
                    params![finding, d.start_seq, rule],
                )?;
            }
            record_evidence(tx, &at, &d.rules, &went, &d.seq_numbers)?;
            out.opened = opened;
            out.starts = d.tally.starts;
            out.matches = d.matches;
        }
        let removed_seq = match &mode {
            WriteMode::Finish(d) => d.removed_seq,
            _ => 0,
        };
        tx.execute(
            "UPDATE event_level SET evaluated_at = ?1, removed_seq = MAX(removed_seq, ?2)",
            params![now, removed_seq],
        )?;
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
            )?;
        }
        Ok(Some(out))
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
        self.concluded |= !matches!(self.found, Found::NotLooked);
        self.batch = Batch::default();
    }
}

/// How `Reader::write_as` writes a batch.
enum WriteMode<'a> {
    /// One standalone write, concluding when `conclude` is true or the store holds no conclusion.
    One { conclude: bool },
    /// A non-final piece of a full check: concludes nothing even on a fresh store and hands counts
    /// and rule hits to the running summary.
    Piece(&'a mut Drain),
    /// The final piece of a full check after earlier `Piece` writes: concludes with the running
    /// summary merged with this piece.
    Finish(&'a mut Drain),
}

/// Writes how far each log file was read, from `stored` to `now`: a file that left, or that is
/// another file under its name (`FileAt::goes_on`), goes with its rows (`remove_file`), and
/// each other file's place moves on. Returns the ids of the files read, by name, and the largest
/// `rule_line.seq` removed.
fn put_files(
    tx: &Transaction,
    stored: &BTreeMap<String, FileAt>,
    now: &BTreeMap<String, FileAt>,
    gone: &BTreeSet<String>,
) -> rusqlite::Result<(BTreeMap<String, i64>, i64)> {
    // Whether it is the same file was decided against the file itself, as it was listed and read
    // (`relist`, `FileAt::goes_on`): a file taken for another one is in `gone`.
    let mut removed = 0;
    for name in stored.keys() {
        if gone.contains(name) || !now.contains_key(name) {
            removed = removed.max(remove_file(tx, name)?);
        }
    }
    let mut ids = BTreeMap::new();
    for (name, at) in now {
        let updated = tx.execute(
            "UPDATE event_file SET head_len = ?2, head = ?3, offset = ?4, ended = ?5, gone = ?6
             WHERE name = ?1",
            params![
                name,
                at.head_len as i64,
                at.head,
                at.offset as i64,
                at.ended,
                at.gone
            ],
        )?;
        if updated == 0 {
            tx.execute(
                "INSERT INTO event_file (name, inode, head_len, head, offset, ended, gone)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    name,
                    at.inode as i64,
                    at.head_len as i64,
                    at.head,
                    at.offset as i64,
                    at.ended,
                    at.gone
                ],
            )?;
        }
        let id: i64 = tx.query_row("SELECT id FROM event_file WHERE name = ?1", [name], |r| {
            r.get(0)
        })?;
        ids.insert(name.clone(), id);
    }
    Ok((ids, removed))
}

/// Takes a log file's row out of the store, with every row of the record on its lines, and keeps
/// the largest number of a row of the record that ever went (`event_level.removed_seq`), so that
/// a caller of `immunity matches` whose place is before it is told rows are gone. The one way a
/// row of the record goes. Returns the largest `seq` removed, or 0.
fn remove_file(tx: &Transaction, name: &str) -> rusqlite::Result<i64> {
    let max_seq: i64 = tx.query_row(
        "SELECT COALESCE(MAX(r.seq), 0) FROM rule_line r JOIN event_file f ON f.id = r.file
         WHERE f.name = ?1",
        [name],
        |r| r.get(0),
    )?;
    tx.execute(
        "UPDATE event_level SET removed_seq = MAX(removed_seq, ?1)",
        [max_seq],
    )?;
    tx.execute(
        "DELETE FROM rule_step WHERE seq IN (SELECT r.seq FROM rule_line r JOIN event_file f
             ON f.id = r.file WHERE f.name = ?1)",
        [name],
    )?;
    tx.execute(
        "DELETE FROM rule_line WHERE file IN (SELECT id FROM event_file WHERE name = ?1)",
        [name],
    )?;
    tx.execute("DELETE FROM event_file WHERE name = ?1", [name])?;
    Ok(max_seq)
}

/// Matches read in a file that left, or became another file, before they were written
/// (`Matched::drop_file`): they are given a number of the record that no row holds, and it is kept
/// as the largest that went, so a caller of `immunity matches` whose place is before it is told
/// matches are gone. `sqlite_sequence` is SQLite's own count of `rule_line`'s numbers, which it
/// lets a program raise; a number raised there is never given to a row.
/// Returns that number.
fn give_gone(tx: &Transaction) -> rusqlite::Result<i64> {
    tx.execute(
        "INSERT INTO sqlite_sequence (name, seq) SELECT 'rule_line', 0
         WHERE NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'rule_line')",
        [],
    )?;
    tx.execute(
        "UPDATE sqlite_sequence SET seq = seq + 1 WHERE name = 'rule_line'",
        [],
    )?;
    tx.execute(
        "UPDATE event_level SET removed_seq =
             (SELECT seq FROM sqlite_sequence WHERE name = 'rule_line')",
        [],
    )?;
    tx.query_row(
        "SELECT seq FROM sqlite_sequence WHERE name = 'rule_line'",
        [],
        |r| r.get(0),
    )
}

/// The span of a row of `event_count`, in seconds: what one reader reads in ten seconds is added
/// to one row, so a day holds at most 8,640 rows and as many more as full checks started, where
/// the watcher before the evaluator wrote two rows every ten seconds. The status and the pages
/// read the rows by time (`Since`), and an answer of `immunity matches` reads `event_total`.
const COUNT_EVERY: i64 = 10;

/// The counts `event_total` keeps, in its order: each of `Tally`, of `FileTally` and the events
/// judged in a shadow of the sequences (the first `COUNTS`, which `event_count` keeps under the
/// same names), for each of `MARKS` the writes in which some judged line did not give it, and the
/// program starts whose parent was found each way (`parents::Found::ALL`).
pub const TOTALS: usize = 21;
const COUNTS: usize = 12;
const TOTAL_COLUMNS: [&str; TOTALS] = [
    "starts",
    "lost",
    "unknown_gaps",
    "unreadable",
    "other",
    "removed_cap",
    "removed_unread",
    "files",
    "files_lost",
    "files_unknown_gaps",
    "files_unreadable",
    "seq_shadowed",
    "lacked_0",
    "lacked_1",
    "lacked_2",
    "lacked_3",
    "lacked_4",
    "parents_own_start",
    "parents_launchd",
    "parents_image_at_fork",
    "parents_not_found",
];

/// Adds what one write read to the row of `event_count` of its ten seconds (`COUNT_EVERY`), the
/// latest row, unless a full check started since that row was begun: then a new row is begun,
/// which carries where the journal stood, so the check's start orders it whatever the clock
/// (`Since::Check`). The row bears the time of its latest write: a loss added to it is in every
/// window of time that holds the second it was read, and stays in one at most nine seconds longer
/// than it alone would, which says less is covered, never more (`Since::At`). And raises the
/// running totals (`event_total`). Nothing read writes nothing.
fn put_counts(
    tx: &Transaction,
    now: i64,
    (t, f, shadowed, lacked, parents): (&Tally, &FileTally, i64, &Lacked, &Parents),
) -> rusqlite::Result<()> {
    let n = [
        t.starts,
        t.lost,
        t.unknown_gaps,
        t.unreadable,
        t.other,
        t.removed_cap,
        t.removed_unread,
        f.files,
        f.lost,
        f.unknown_gaps,
        f.unreadable,
        shadowed,
    ];
    // A mark of `lacked` comes only with a judged line, which is a start or a file event counted.
    if n.iter().all(|c| *c == 0) {
        return Ok(());
    }
    // Each count is the parameter after `now`, in the order of `TOTAL_COLUMNS`.
    let columns = &TOTAL_COLUMNS[..COUNTS];
    let add: Vec<String> = (columns.iter().enumerate())
        .map(|(i, c)| format!("{c} = {c} + ?{}", i + 2))
        .collect();
    let every_at = COUNTS + 2;
    let added = tx.execute(
        &format!(
            "UPDATE event_count SET {}, at = MAX(at, ?1)
             WHERE id = (SELECT MAX(id) FROM event_count) AND at / ?{every_at} = ?1 / ?{every_at}
               AND NOT EXISTS (SELECT 1 FROM journal j
                               WHERE j.entry = 'run_started' AND j.seq > event_count.journal_seq)",
            add.join(", ")
        ),
        rusqlite::params_from_iter([now].into_iter().chain(n).chain([COUNT_EVERY])),
    )?;
    if added == 0 {
        let values: Vec<String> = (2..=COUNTS + 1).map(|i| format!("?{i}")).collect();
        tx.execute(
            &format!(
                "INSERT INTO event_count (journal_seq, at, {})
                 VALUES ((SELECT COALESCE(MAX(seq), 0) FROM journal), ?1, {})",
                columns.join(", "),
                values.join(", ")
            ),
            rusqlite::params_from_iter([now].into_iter().chain(n)),
        )?;
    }
    let raise: Vec<String> = TOTAL_COLUMNS
        .iter()
        .enumerate()
        .map(|(i, c)| format!("{c} = {c} + ?{}", i + 1))
        .collect();
    tx.execute(
        &format!(
            "INSERT INTO event_total VALUES (1{}) ON CONFLICT (id) DO NOTHING",
            ", 0".repeat(TOTALS)
        ),
        [],
    )?;
    let by = (n.into_iter())
        .chain(lacked.0.map(i64::from))
        .chain(parents.0);
    tx.execute(
        &format!("UPDATE event_total SET {}", raise.join(", ")),
        rusqlite::params_from_iter(by),
    )?;
    Ok(())
}

/// The first `COUNTS` of `TOTAL_COLUMNS`, in that order, as what they count.
fn tallies(n: &[i64]) -> (Tally, FileTally) {
    (
        Tally {
            starts: n[0],
            lost: n[1],
            unknown_gaps: n[2],
            unreadable: n[3],
            other: n[4],
            removed_cap: n[5],
            removed_unread: n[6],
        },
        FileTally {
            files: n[7],
            lost: n[8],
            unknown_gaps: n[9],
            unreadable: n[10],
        },
    )
}

/// The running totals of every count since the store was made (`event_total`), in the order of
/// `TOTAL_COLUMNS`: all 0 before any line was read.
pub fn totals(conn: &Connection) -> rusqlite::Result<[i64; TOTALS]> {
    let row = conn
        .query_row(
            &format!(
                "SELECT {} FROM event_total WHERE id = 1",
                TOTAL_COLUMNS.join(", ")
            ),
            [],
            |r| {
                let mut n = [0; TOTALS];
                for (i, v) in n.iter_mut().enumerate() {
                    *v = r.get(i)?;
                }
                Ok(n)
            },
        )
        .optional()?;
    Ok(row.unwrap_or([0; TOTALS]))
}

/// What the lines counted between two sets of totals held, the later less the earlier.
pub fn counted_between(earlier: &[i64; TOTALS], later: &[i64; TOTALS]) -> Counted {
    let d: Vec<i64> = later.iter().zip(earlier).map(|(l, e)| l - e).collect();
    let (tally, file_tally) = tallies(&d);
    Counted {
        tally,
        file_tally,
        shadowed: d[COUNTS - 1],
        lacked: Lacked(std::array::from_fn(|i| d[COUNTS + i] > 0)),
        parents: Parents(std::array::from_fn(|i| d[COUNTS + MARKS.len() + i])),
    }
}

/// What the lines counted between two places held: the counts, the events judged in a shadow of
/// the sequences, what some judged line did not give, and how the parents of the program starts
/// were found.
pub struct Counted {
    pub tally: Tally,
    pub file_tally: FileTally,
    pub shadowed: i64,
    pub lacked: Lacked,
    pub parents: Parents,
}

/// How many program starts had their parent found each way, in the order of
/// `parents::Found::ALL`: together, every start read.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Parents(pub [i64; 4]);

impl Parents {
    fn count(&mut self, found: crate::parents::Found) {
        let at = crate::parents::Found::ALL.iter().position(|f| *f == found);
        self.0[at.expect("every way is in ALL")] += 1;
    }
}

/// The conclusion of a reading: old counts deleted, and the coverage of program starts and of
/// file events, one row each in place of the one before, as samples keep theirs.
fn conclude_level(
    tx: &Transaction,
    machine: &str,
    run_id: &str,
    now: i64,
    found: &Found,
    collects: Result<(), &NotCollected>,
) -> rusqlite::Result<()> {
    // A count since the latest finished full check, or since the start of a check that has not
    // finished, stays, so a clock stepped forward never takes a loss out of `lost_since_check`;
    // with no check started, two days are kept.
    let spared = spared_from(tx)?.unwrap_or(i64::MAX);
    tx.execute(
        "DELETE FROM event_count WHERE at < ?1 AND journal_seq < ?2",
        [now - KEEP, spared],
    )?;
    tx.execute(
        "DELETE FROM rule_match WHERE hour < ?1",
        [(now - KEEP_MATCHES) / HOUR],
    )?;
    let state = state(tx)?.unwrap_or_default();
    let (completeness, reason, cause): (&str, Option<String>, Option<Cause>) = match found {
        Found::NotInstalled => (
            "none",
            Some("the event level is not installed".to_string()),
            Some(Cause::NotGiven),
        ),
        Found::Failed(why, _) => ("none", Some(why.clone()), Some(Cause::Failed)),
        _ => covered(&state, &tally_since(tx, Since::At(now - DAY))?.0),
    };
    let gap = match found {
        Found::Failed(_, errno) => Gap::failed(*errno),
        _ => Gap::when(cause),
    };
    tx.execute(
        "DELETE FROM coverage WHERE reader = ?1 AND scope = ?2 AND kind IN (?3, ?4)",
        params![READER, machine, KIND, KIND_FILES],
    )?;
    let reading = Reading {
        reader: READER,
        scope: machine,
        kind: KIND,
        run_id,
        at: now,
        observed_at: now,
    };
    crate::store::put_coverage(tx, &reading, completeness, reason.as_deref(), &gap)?;
    // File events have coverage of their own while the level runs; otherwise the level's
    // state says why nothing is recorded, once.
    if matches!(found, Found::Read) && state == RUNNING {
        let last_day = tally_since(tx, Since::At(now - DAY))?;
        let (completeness, reason, cause) = files_covered(collects, &last_day.0, &last_day.1);
        // What the collector records could not be read: as the system said, with its number.
        let gap = match collects {
            Err(n) if n.cause == Cause::Failed => Gap::failed(n.errno),
            _ => Gap::when(cause),
        };
        let files = Reading {
            kind: KIND_FILES,
            ..reading
        };
        crate::store::put_coverage(tx, &files, completeness, reason.as_deref(), &gap)?;
    }
    Ok(())
}

/// Evaluates the rules over every line of the event log under `root` as it is now, from the
/// start of each file: what would have matched, for tuning before the findings are trusted.
/// Drains batches of `BATCH_BUDGET` so rows held in memory stay bounded regardless of log size.
pub fn replay(root: &Path, now: i64) -> Replay {
    replay_with_budget(root, now, Rules::shipped(), BATCH_BUDGET, |_| {})
}

/// `replay`, with these rules, this batch allowance, and a callback given each drained batch.
fn replay_with_budget(
    root: &Path,
    now: i64,
    rules: &'static Rules,
    budget: u64,
    mut on_batch: impl FnMut(&Batch),
) -> Replay {
    let mut r = Reader::at(root, Left::default());
    r.rules = rules;
    r.concluded = true;
    r.look(|_, _| {});
    let mut tally = Tally::default();
    let mut file_tally = FileTally::default();
    let mut matched: BTreeMap<&'static str, (&'static Meta, i64)> = BTreeMap::new();
    let mut not_judged: BTreeMap<&'static str, (&'static Meta, u64)> = BTreeMap::new();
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
        for (id, hits) in b.matched.rules {
            matched.entry(id).or_insert((hits.meta, 0)).1 += hits.count;
        }
        for j in b.matched.order.iter().filter(|j| j.not_judged.is_some()) {
            not_judged
                .entry(j.meta.name.as_str())
                .or_insert((j.meta, 0))
                .1 += 1;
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
fn replay_with(root: &Path, now: i64, rules: &'static Rules) -> Replay {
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

fn add_tally(dst: &mut Tally, src: &Tally) {
    dst.starts += src.starts;
    dst.lost += src.lost;
    dst.unknown_gaps += src.unknown_gaps;
    dst.unreadable += src.unreadable;
    dst.other += src.other;
    dst.removed_cap += src.removed_cap;
    dst.removed_unread += src.removed_unread;
}

fn add_file_tally(dst: &mut FileTally, src: &FileTally) {
    dst.files += src.files;
    dst.lost += src.lost;
    dst.unknown_gaps += src.unknown_gaps;
    dst.unreadable += src.unreadable;
}

/// Running summary of batches drained inside one full check (`read_with_budget`), kept small
/// regardless of log length: running counts, `event_level` running columns from the last flushed
/// piece, per-rule match counts with at most the first and latest `EVIDENCE` occurrences of
/// raising rules, and the `rule_line.seq` numbers of those kept sequence occurrences.
#[derive(Default)]
struct Drain {
    start_seq: i64,
    tally: Tally,
    file_tally: FileTally,
    lacked: Lacked,
    parents: Parents,
    shadowed: i64,
    last_seq: Option<u64>,
    last_run: Option<u64>,
    version: Option<u64>,
    counted: Option<String>,
    rules: BTreeMap<&'static str, Hits>,
    seq_numbers: BTreeMap<(String, u64, &'static str), i64>,
    matches: usize,
    removed_seq: i64,
}

impl Drain {
    fn start(tx: &Transaction) -> rusqlite::Result<Drain> {
        let start_seq: i64 =
            tx.query_row("SELECT COALESCE(MAX(seq), 0) FROM rule_line", [], |row| {
                row.get(0)
            })?;
        Ok(Drain {
            start_seq,
            ..Drain::default()
        })
    }

    fn take(&mut self, left: &Left, b: Batch) {
        add_tally(&mut self.tally, &b.tally);
        add_file_tally(&mut self.file_tally, &b.file_tally);
        for (d, s) in self.lacked.0.iter_mut().zip(b.lacked.0) {
            *d |= s;
        }
        for (d, s) in self.parents.0.iter_mut().zip(b.parents.0) {
            *d += s;
        }
        self.shadowed += b.shadowed;
        self.last_seq = left.last_seq;
        self.last_run = left.last_run;
        self.version = b.version.or(self.version);
        self.counted.clone_from(&left.counted);
        self.matches += b.matched.order.len();
        for (id, hits) in b.matched.rules {
            let entry = self.rules.entry(id).or_insert(Hits {
                meta: hits.meta,
                count: 0,
                first: None,
                latest: VecDeque::new(),
            });
            entry.count += hits.count;
            if hits.meta.raises() {
                if let Some(first) = hits.first {
                    entry.first.get_or_insert(first);
                }
                for o in hits.latest {
                    if entry.latest.len() == EVIDENCE {
                        entry.latest.pop_front();
                    }
                    entry.latest.push_back(o);
                }
            }
        }
        let mut keep = BTreeSet::new();
        for hits in self.rules.values().filter(|h| h.meta.raises()) {
            for o in hits.first.iter().chain(&hits.latest) {
                if !o.steps.is_empty() {
                    keep.insert((o.at.file.as_str(), o.at.offset, hits.meta.name.as_str()));
                }
            }
        }
        self.seq_numbers
            .retain(|(f, off, r), _| keep.contains(&(f.as_str(), *off, *r)));
    }
}

/// One reading of the event level under `root`, at `now`, recorded in `tx`, as a full check
/// reads it: everything from the store's frontier to the end of the log, drained in batches of
/// `BATCH_BUDGET` inside the open transaction, and the conclusion.
pub fn read(
    tx: &Transaction,
    run_id: &str,
    machine: &str,
    root: &Path,
    now: i64,
) -> rusqlite::Result<Outcome> {
    read_with_budget(
        tx,
        run_id,
        machine,
        root,
        now,
        Rules::shipped(),
        BATCH_BUDGET,
        |_| {},
    )
}

/// The error returned when a full check's frontier in the store moved between pieces, which should
/// not happen inside the check's open write transaction.
fn frontier_moved() -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure("the event log's frontier moved during a check".into())
}

/// `read` with explicit rules, batch allowance and a callback given each batch's charge before it
/// is flushed. Tests pass a smaller allowance to exercise multi-piece draining or `u64::MAX` for
/// one piece through the same code.
#[allow(clippy::too_many_arguments)]
fn read_with_budget(
    tx: &Transaction,
    run_id: &str,
    machine: &str,
    root: &Path,
    now: i64,
    rules: &'static Rules,
    budget: u64,
    mut observe: impl FnMut(u64),
) -> rusqlite::Result<Outcome> {
    let mut r = Reader::load(tx, root)?;
    r.rules = rules;
    r.look(|_, _| {});
    let mut drain: Option<Drain> = None;
    loop {
        r.read_listed(now, budget);
        observe(r.batch.charge());
        if r.more() {
            let d = match &mut drain {
                Some(d) => d,
                None => drain.insert(Drain::start(tx)?),
            };
            r.write_as(tx, run_id, machine, now, WriteMode::Piece(d))?
                .ok_or_else(frontier_moved)?;
            r.wrote();
            if state(tx)?.is_none() {
                r.base.last_seq = None;
                r.base.last_run = None;
                r.base.counted = None;
            }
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

/// The cap of the log under `root`, in bytes, as the installed tidy job is given it: the fourth
/// argument of its launch daemon, read as `plist::texts_at` reads a file. A launch daemon that
/// is there and cannot be read, or whose argument is not a whole number of bytes, is a failed
/// reading with its reason, never a guess.
///
/// The cap is read only from that launch daemon, which belongs to root and which only the
/// installer writes. No file or setting a program running as the user can change sets it: a
/// cap such a program could shrink would let it empty the log, and that is quieting.
fn log_cap(root: &Path) -> Result<u64, String> {
    let failed = |e: &str| format!("the cap of the event level's log could not be read: {e}");
    let arguments = match crate::plist::texts_at(&root.join(TIDY_PLIST), &["ProgramArguments"]) {
        Ok(None) => return Err(NO_TIDY.to_string()),
        Err(why) => return Err(failed(&why.to_string())),
        Ok(Some(texts)) => texts,
    };
    match arguments.first() {
        Some((_, crate::plist::Text::List(list))) => list.get(3).cloned().flatten(),
        _ => None,
    }
    .as_deref()
    .and_then(bytes_of)
    .ok_or_else(|| {
        failed("its fourth argument is not a cap tidy.sh takes, a whole number of bytes of at least 1 GiB")
    })
}

/// A cap as tidy.sh takes one: digits only, so no sign, without a leading zero, at most 16 of
/// them, and at least 1 GiB, the smallest the installer writes. tidy.sh refuses anything else
/// and deletes nothing to keep the log under it.
fn bytes_of(text: &str) -> Option<u64> {
    let digits = !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let form = digits && text.len() <= 16 && !text.starts_with('0');
    form.then(|| text.parse().ok())
        .flatten()
        .filter(|n| *n >= 1 << 30)
}

const FILTER_TEMPLATE: &[u8] =
    include_bytes!("../scripts/event-level/ai.nuanu.immunity.core.event-filter.plist");
const ESLOGGER_TEMPLATE: &[u8] =
    include_bytes!("../scripts/event-level/ai.nuanu.immunity.core.eslogger.plist");
const TIDY_TEMPLATE: &[u8] =
    include_bytes!("../scripts/event-level/ai.nuanu.immunity.core.event-tidy.plist");
/// Required and optional event kinds `scripts/event-level/install` (`choose_events`) writes into
/// `ai.nuanu.immunity.core.eslogger.plist`, in the exact order the script writes them.
const REQUIRED_EVENTS: [&str; 3] = ["exec", FILE_KINDS[0], FILE_KINDS[1]];
const OPTIONAL_EVENTS: [&str; 2] = [FILE_KINDS[2], FILE_KINDS[3]];
/// The largest log cap in bytes `scripts/event-level/install` (`CEILING_GIB * GIB`) writes into
/// `ai.nuanu.immunity.core.event-tidy.plist`: 1,048,576 GiB (1 PiB).
const CAP_CEILING: u64 = 1_048_576 * (1 << 30);

/// Whether `entry` is one of this build's three event-level launch daemons in
/// `/Library/LaunchDaemons`, read as a regular file (never a link) whose parsed property list
/// equals what this build's `scripts/event-level/install` writes. Judged on the bytes the run
/// already read and hashed (`entry.bytes`), never on a second read.
pub fn own_collector_daemon(entry: &crate::watched::Entry) -> bool {
    if !entry.unit.part.is_empty()
        || entry.link.is_some()
        || !matches!(entry.content, crate::watched::Content::Hash(_))
    {
        return false;
    }
    let Some(rel) = entry.unit.path.strip_prefix('/') else {
        return false;
    };
    let Some(bytes) = entry.bytes.as_deref() else {
        return false;
    };
    own_collector_bytes(rel, bytes)
}

fn own_collector_bytes(rel: &str, bytes: &[u8]) -> bool {
    match rel {
        FILTER_PLIST => same_plist(bytes, FILTER_TEMPLATE, None),
        PLIST => {
            same_plist(bytes, ESLOGGER_TEMPLATE, Some("ProgramArguments"))
                && program_arguments(bytes).is_some_and(|args| valid_eslogger_args(&args))
        }
        TIDY_PLIST => {
            same_plist(bytes, TIDY_TEMPLATE, Some("ProgramArguments"))
                && program_arguments(bytes).is_some_and(|args| valid_tidy_args(&args))
        }
        _ => false,
    }
}

fn same_plist(bytes: &[u8], template: &[u8], skip: Option<&str>) -> bool {
    let want = crate::plist::canonical(template, skip).expect("shipped plist is valid");
    crate::plist::canonical(bytes, skip).is_ok_and(|got| got == want)
}

fn program_arguments(bytes: &[u8]) -> Option<Vec<String>> {
    let texts = crate::plist::texts(bytes, &["ProgramArguments"]).ok()?;
    match texts.into_iter().next() {
        Some((_, crate::plist::Text::List(items))) => items.into_iter().collect(),
        _ => None,
    }
}

fn valid_eslogger_args(args: &[String]) -> bool {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let Some(rest) = args.strip_prefix(&["/usr/bin/eslogger"]) else {
        return false;
    };
    let Some(rest) = rest.strip_prefix(&REQUIRED_EVENTS) else {
        return false;
    };
    let mut optional = OPTIONAL_EVENTS.iter().copied();
    rest.iter()
        .all(|&arg| optional.any(|candidate| candidate == arg))
}

fn valid_tidy_args(args: &[String]) -> bool {
    let shipped =
        program_arguments(TIDY_TEMPLATE).expect("shipped tidy plist has ProgramArguments");
    args.len() == shipped.len()
        && args[..3] == shipped[..3]
        && bytes_of(&args[3]).is_some_and(|n| n <= CAP_CEILING)
}

/// Whether the collector installed here is established to record each kind in `FILE_KINDS`,
/// decided from `collects` alone (`collects`).
#[derive(Clone, Debug)]
struct FileCollects([Result<(), NotCollected>; FILE_KINDS.len()]);

impl Default for FileCollects {
    fn default() -> Self {
        FileCollects(std::array::from_fn(|_| Ok(())))
    }
}

impl FileCollects {
    /// Whether `create` and `rename` are both collected, or why not.
    fn create_rename(&self) -> Result<(), &NotCollected> {
        for k in 0..2 {
            if let Err(e) = &self.0[k] {
                return Err(e);
            }
        }
        Ok(())
    }
}

/// Whether the collector installed here is established to record each kind in `FILE_KINDS`: the
/// installer's record of what it collects names the kind and was written no earlier than the
/// launch daemon now installed. Otherwise why not, per kind: not given, or a record that is there
/// and cannot be read, a failed reading with what failed.
fn collects(root: &Path, daemon: &std::fs::Metadata) -> FileCollects {
    let path = root.join(COLLECTS);
    let not = |cause, why, said| NotCollected {
        cause,
        why,
        said,
        errno: None,
    };
    let all_err = |n: NotCollected| FileCollects(std::array::from_fn(|_| Err(n.clone())));
    let unread = |e: std::io::Error| {
        all_err(NotCollected {
            errno: e.raw_os_error(),
            ..not(Cause::Failed, UNREAD_RECORD, Some(e.to_string()))
        })
    };
    let meta = match std::fs::metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return FileCollects(std::array::from_fn(|k| {
                Err(not(Cause::NotGiven, missing_kind_why(k), None))
            }));
        }
        Err(e) => return unread(e),
    };
    if (meta.mtime(), meta.mtime_nsec()) < (daemon.mtime(), daemon.mtime_nsec()) {
        return all_err(not(Cause::NotGiven, REPLACED, None));
    }
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => return unread(e),
    };
    let Ok(Value::Array(names)) = serde_json::from_slice::<Value>(&bytes) else {
        return all_err(not(Cause::Failed, NOT_A_LIST, None));
    };
    FileCollects(std::array::from_fn(|k| {
        if names.iter().any(|n| n.as_str() == Some(FILE_KINDS[k])) {
            Ok(())
        } else {
            Err(not(Cause::NotGiven, missing_kind_why(k), None))
        }
    }))
}

/// Why file events are not counted as collected: the cause, why in the program's words, and
/// apart what the system said, so that only the program's words reach `event_files.why` and
/// `FileEvents.not_collected_reason`.
#[derive(Clone, Debug)]
pub struct NotCollected {
    pub cause: Cause,
    pub why: &'static str,
    pub said: Option<String>,
    /// The system's error number, when it said why.
    pub errno: Option<i32>,
}

impl NotCollected {
    /// The reading's reason: why, then what the system said, cut where it is printed.
    pub fn reason(&self) -> String {
        match &self.said {
            Some(said) => format!("{}: {said}", self.why),
            None => self.why.to_string(),
        }
    }
}

/// What the lines read so far say of one of `KEEPS` in one kind of event (`MARKS`). Kept is
/// decided by what arrives, never by a record: a field counts only once a line carried a value
/// for it, and goes on counting only while lines go on giving values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Arrival {
    /// No line of the kind has been read.
    #[default]
    Unknown,
    /// The latest line of the kind lacks its key: the collector that wrote it does not keep it.
    NotKept,
    /// Lines carry its key; with the time of the first line that gave it a value since it last
    /// did not arrive, while it arrives. Without one, the collector keeps it and eslogger has
    /// filled it in no line since the key appeared.
    Kept(Option<i64>),
    /// Lines carry its key and gave it values, and then as many lines in a row as its mark
    /// allows (`MARKS`) gave none: it no longer arrives, since the time of the first of them.
    /// As when a macOS update renames the field or changes its shape, which the filter then
    /// writes as null.
    NoLonger(i64),
}

/// The lines of a kind read in a row that carry a key and no value under it, since the last
/// that gave one, and the time of the first of them: how far an arriving field is from being
/// told as no longer arriving.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Quiet {
    lines: u64,
    from: i64,
}

impl Arrival {
    /// What a line of the kind, at `t`, says after what was said before: whether it holds the
    /// key, and whether a value under it. A line without the key starts it again. `quiet` is
    /// the run of lines without a value so far, and `most` how long a run tells it stopped.
    fn after(self, quiet: &mut Quiet, most: u64, has: bool, filled: bool, t: i64) -> Arrival {
        let state = match (has, filled, self) {
            (false, _, _) => Arrival::NotKept,
            (true, true, Arrival::Kept(Some(since))) => Arrival::Kept(Some(since)),
            (true, true, _) => Arrival::Kept(Some(t)),
            (true, false, Arrival::Kept(Some(since))) => {
                if quiet.lines == 0 {
                    quiet.from = t;
                }
                quiet.lines = quiet.lines.saturating_add(1);
                if quiet.lines < most {
                    return Arrival::Kept(Some(since));
                }
                Arrival::NoLonger(quiet.from)
            }
            (true, false, Arrival::NoLonger(from)) => Arrival::NoLonger(from),
            (true, false, _) => Arrival::Kept(None),
        };
        *quiet = Quiet::default();
        state
    }

    /// How far it is from arriving: what a rule that reads it is named with when they differ.
    fn distance(self) -> u8 {
        match self {
            Arrival::NotKept => 4,
            Arrival::Unknown => 3,
            Arrival::Kept(None) => 2,
            Arrival::NoLonger(_) => 1,
            Arrival::Kept(Some(_)) => 0,
        }
    }

    /// Why a rule that reads it does not watch, in the program's words; `None` while it arrives.
    pub fn why(self) -> Option<&'static str> {
        match self {
            Arrival::NotKept => Some(NOT_KEPT),
            Arrival::Unknown => Some(NOT_YET_KNOWN),
            Arrival::Kept(None) => Some(NEVER_FILLED),
            Arrival::NoLonger(_) => Some(NO_LONGER),
            Arrival::Kept(Some(_)) => None,
        }
    }

    /// Its stable name in the status, beside a rule that does not watch.
    pub fn reason(self) -> Option<&'static str> {
        match self {
            Arrival::NotKept => Some("collector_does_not_keep"),
            Arrival::Unknown => Some("not_yet_known"),
            Arrival::Kept(None) => Some("kept_never_filled"),
            Arrival::NoLonger(_) => Some("no_longer_arriving"),
            Arrival::Kept(Some(_)) => None,
        }
    }
}

/// What the lines read so far say of each of `KEEPS` in each kind of event, in the order of
/// `MARKS`, and for each the run of lines without a value since the last that gave one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Arrivals(pub [Arrival; 5], [Quiet; 5]);

impl From<[Arrival; 5]> for Arrivals {
    fn from(states: [Arrival; 5]) -> Arrivals {
        Arrivals(states, Default::default())
    }
}

impl Arrivals {
    /// Takes in one line of `kind` at `t`: which of `KEEPS` it holds the key of, and which a
    /// value under.
    fn line(&mut self, kind: crate::sigma::Kind, kept: Keeps, filled: Keeps, t: i64) {
        for ((a, quiet), (k, keep, most)) in self.0.iter_mut().zip(&mut self.1).zip(MARKS) {
            if k == kind {
                *a = a.after(quiet, most, kept & keep != 0, filled & keep != 0, t);
            }
        }
    }

    /// What the lines say of one of `KEEPS`: of the kinds that mark it, the one furthest from
    /// arriving; arriving only when it arrives in each, since the latest of them began to; no
    /// longer arriving since the first of them stopped.
    pub fn of(&self, keep: Keeps) -> Arrival {
        self.0
            .iter()
            .zip(MARKS)
            .filter(|(_, (_, k, _))| *k == keep)
            .map(|(a, _)| *a)
            .reduce(|a, b| match (a, b) {
                (Arrival::Kept(Some(x)), Arrival::Kept(Some(y))) => Arrival::Kept(Some(x.max(y))),
                (Arrival::NoLonger(x), Arrival::NoLonger(y)) => Arrival::NoLonger(x.min(y)),
                _ if b.distance() > a.distance() => b,
                _ => a,
            })
            .unwrap_or_default()
    }

    /// Of a set of `KEEPS`, the one furthest from arriving, as a rule that reads them all is
    /// named with.
    pub fn worst(&self, keeps: Keeps) -> Arrival {
        (0..KEEPS.len())
            .map(|i| 1 << i)
            .filter(|keep| keeps & keep != 0)
            .map(|keep| self.of(keep))
            .max_by_key(|a| a.distance())
            .unwrap_or(Arrival::Kept(Some(0)))
    }

    /// The set of `KEEPS` the lines say this of.
    fn keeps(&self, state: impl Fn(Arrival) -> bool) -> Keeps {
        (0..KEEPS.len())
            .map(|i| 1 << i)
            .filter(|keep| state(self.of(*keep)))
            .fold(0, |set, keep| set | keep)
    }

    /// What of `KEEPS` does not arrive: a rule that reads it does not watch.
    pub fn not_arriving(&self) -> Keeps {
        self.keeps(|a| !matches!(a, Arrival::Kept(Some(_))))
    }

    /// The names of `KEEPS` the lines say `state` of, in their order, as the status and the
    /// contract list them.
    pub fn named(&self, state: Arrival) -> Vec<String> {
        let keeps = self.keeps(|a| a == state);
        names(keeps).into_iter().map(str::to_string).collect()
    }

    /// The names of `KEEPS` that arrive, each with the time since when.
    pub fn arriving(&self) -> Vec<crate::contract::v1::Arriving> {
        self.timed(|a| match a {
            Arrival::Kept(Some(since)) => Some(since),
            _ => None,
        })
        .map(|(name, since)| crate::contract::v1::Arriving { name, since })
        .collect()
    }

    /// The names of `KEEPS` that no longer arrive, each with the time since when.
    pub fn no_longer(&self) -> Vec<crate::contract::v1::NoLongerArriving> {
        self.timed(|a| match a {
            Arrival::NoLonger(since) => Some(since),
            _ => None,
        })
        .map(|(name, since)| crate::contract::v1::NoLongerArriving { name, since })
        .collect()
    }

    /// The names of `KEEPS` whose state gives a time, with it.
    fn timed(&self, time: impl Fn(Arrival) -> Option<i64>) -> impl Iterator<Item = (String, i64)> {
        (KEEPS.iter().enumerate())
            .filter_map(move |(i, (name, _))| Some((name.to_string(), time(self.of(1 << i))?)))
    }
}

/// Of each of `MARKS`, whether some line of its kind that a stretch judged did not give it: a
/// line without its key, whose collector did not keep it, so a rule that reads it was not asked
/// about the line; and for a mark whose bound is one line, a field every process has, a line
/// with the key and no value, which the rule was asked about without it. A script is given by a
/// few starts by nature, so a start without one counts only when it lacks the key. What a rule
/// judged is a fact of the lines read, whatever the store says arrives.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Lacked([bool; 5]);

impl Lacked {
    /// Takes in one judged line of `kind`: which of `KEEPS` it holds the key of, and which a
    /// value under.
    pub(crate) fn line(&mut self, kind: crate::sigma::Kind, kept: Keeps, filled: Keeps) {
        for (lacked, (k, keep, most)) in self.0.iter_mut().zip(MARKS) {
            if k == kind && (kept & keep == 0 || (most == 1 && filled & keep == 0)) {
                *lacked = true;
            }
        }
    }

    /// What of `KEEPS` some judged line of `kind` did not give.
    pub fn of(&self, kind: crate::sigma::Kind) -> Keeps {
        self.0
            .iter()
            .zip(MARKS)
            .filter(|(lacked, (k, _, _))| **lacked && *k == kind)
            .fold(0, |set, (_, (_, keep, _))| set | keep)
    }
}

/// The names of a set of `KEEPS`, in their order.
pub fn names(keeps: Keeps) -> Vec<&'static str> {
    of(keeps).map(|(name, _)| *name).collect()
}

/// The `KEEPS` in a set, in their order.
fn of(keeps: Keeps) -> impl Iterator<Item = &'static (&'static str, &'static str)> {
    KEEPS
        .iter()
        .enumerate()
        .filter(move |(i, _)| keeps & (1 << i) != 0)
        .map(|(_, k)| k)
}

/// A note of the root side's: its whole line's SHA-256, and the file, its size and why when the
/// note is in its form.
type Note = (String, Option<(String, u64, String)>);

/// The root side's notes of what it deleted, `<when> <file> <bytes> age|cap` a line. A line still
/// being written is not taken. Empty when it has deleted nothing.
fn notes(dir: &Path) -> std::io::Result<Vec<Note>> {
    let text = match std::fs::read_to_string(dir.join(REMOVED)) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    Ok(text
        .split_inclusive('\n')
        .filter_map(|note| note.strip_suffix('\n'))
        .map(|note| {
            let words: Vec<&str> = note.split(' ').collect();
            let said = match words[..] {
                [when, name, bytes, why] if when.parse::<i64>().is_ok() => bytes
                    .parse()
                    .ok()
                    .map(|b| (name.to_string(), b, why.to_string())),
                _ => None,
            };
            (crate::sha256::hex(note.as_bytes()), said)
        })
        .collect())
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
fn removed(dir: &Path, left: &mut Left, batch: &mut Batch) -> std::io::Result<()> {
    let notes = notes(dir)?;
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
    Ok(())
}

enum Stop {
    Io(std::io::Error),
    Schema(String),
}

/// A pass that is not written leaves nothing in memory: the memory of processes and the state of
/// the sequences it fed are let go, and built again from the log at the next reading's place
/// (`parents::Table::place`). Called wherever what was read is let go unwritten: a reading that
/// stops (`read_file`), a write not committed (`Reader::forget`) and a look that failed
/// (`Reader::wrote`).
fn unwritten(parents: &mut crate::parents::Table, sequences: &mut crate::sequences::State) {
    *parents = crate::parents::Table::default();
    sequences.reset();
}

/// Where a reading puts what it reads: the reader's batch, and the parts of its frontier the
/// lines move on.
struct Into<'a> {
    /// The system root the log is under, where a parent's own line is read again.
    root: &'a Path,
    batch: &'a mut Batch,
    /// The state of the sequences, the window it is built over (`Rules::window`), `None` without
    /// a sequence rule, and the run of the filter the file is of (`Key::run`).
    seq: &'a mut crate::sequences::State,
    window: Option<i64>,
    run: u64,
    /// The inode of the file being read, as opened.
    inode: u64,
    last_seq: &'a mut Option<u64>,
    file_seq: &'a mut [Option<u64>; FILE_KINDS.len()],
    /// The run of the filter that the held sequence numbers were last taken in (`Left::last_run`).
    last_run: &'a mut Option<u64>,
    /// What the lines say of each of `KEEPS`, taken on line by line, while the reading reads the
    /// file the collector is writing now (`writing`); `None` for any other file.
    arrivals: Option<&'a mut Arrivals>,
    /// Markers read whose number in eslogger's numbering no gap has taken in yet.
    pending: &'a mut u64,
    /// The time of the reading: a line whose time cannot be read is taken to be of it.
    now: i64,
    rules: &'static Rules,
    /// The log file being read, by its name: where each line evaluated is.
    file: Arc<str>,
    /// How many bytes of whole lines it reads (`Batch::bytes`) before it stops at a line's end
    /// and writes.
    budget: u64,
    /// The memory of processes, which gives each program start read its parent and takes it in.
    parents: &'a mut crate::parents::Table,
    /// Where the memory of processes is to be brought before the first whole line of the file
    /// is read; `None` once it was. A file with no whole line to read never moves it, so a reader
    /// with nothing to read never builds it.
    place: Option<Placing<'a>>,
}

/// The file a reading reads, as `Table::place` takes it: the files as the latest look listed them,
/// and this one's index among them.
struct Placing<'a> {
    files: &'a [LogFile],
    k: usize,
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
        };
        self.parents.place(p.files, p.k, from, &mut walk)
    }

    /// Before a line's number is counted: when the line's file is of a run other than the one
    /// the held numbers were taken in, counts one restart for program starts and one for file
    /// events, whatever numbers are held, and forgets every held number and pending marker; the
    /// held run is then this file's. A new run of the filter is a new `eslogger` numbered from its
    /// start, and what passed between the two was not seen, whatever the numbers say, of either
    /// group: a run that wrote only program starts still let file events pass unseen. When the
    /// held run is not known (the very first line, or a store migrated from an earlier format),
    /// only a group holding a last number counts one. A line lost before its head was read holds
    /// no number and does not cross: the next line that carries one does.
    fn cross_run(&mut self) {
        if *self.last_run == Some(self.run) {
            return;
        }
        let known = self.last_run.is_some();
        if self.last_seq.take().is_some() || known {
            self.batch.tally.unknown_gaps += 1;
        }
        let mut had_file = false;
        for s in self.file_seq.iter_mut() {
            had_file |= s.take().is_some();
        }
        if had_file || known {
            self.batch.file_tally.unknown_gaps += 1;
        }
        *self.pending = 0;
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

    /// Takes in which of `KEEPS` one event of `kind`, at `timestamp`, holds the key of (`kept`)
    /// and a value under (`filled`): into what arrives, when this file speaks of it, and into what
    /// the judged lines lacked.
    fn keeps(&mut self, kind: crate::sigma::Kind, kept: Keeps, filled: Keeps, timestamp: &str) {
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
        let none = judged.matched.is_empty() && judged.not_judged.is_empty();
        if none && taken == crate::sequences::Taken::default() {
            return;
        }
        let at = LineAt {
            file: self.file.to_string(),
            row: 0,
            offset: begins,
        };
        let hash = line_hash(line);
        (self.batch.matched).add(&judged, taken, self.rules, (subject, &at, &hash));
    }
}

/// Reads the arguments of the parent of `s` again from its own line under `root`
/// (`parents::read_args`). Nothing of them is kept past the line's judgement but in a finding's
/// evidence, cut.
fn load_parent_args(root: &Path, s: &mut ProcessStart) -> std::io::Result<()> {
    let token = s.who.parent.clone();
    if let Some(p) = s.parent_seen.as_deref_mut() {
        crate::parents::read_args(root, p, &token).map_err(std::io::Error::other)?;
    }
    Ok(())
}

/// The state of the sequences as a reading moves it over lines it does not evaluate: those
/// between where the memory of processes stands and a reader's place (`parents::Table::place`).
/// Every line is taken in as a reading takes it in (`sequences::State::begin`); the steps of a line
/// are asked only from the time `from` on, the window before the place, and what they complete was
/// recorded by the reading that evaluated the line.
pub(crate) struct Walk<'a> {
    pub(crate) state: &'a mut crate::sequences::State,
    rules: &'static Rules,
    root: &'a Path,
    /// The longest `maxspan` and τ (`Rules::window`); `None` without a sequence rule, and then
    /// nothing of the sequences is done.
    pub(crate) window: Option<i64>,
    /// The time from which the steps of a line are asked; `None` for every line.
    from: Option<i64>,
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
            .begin(w, f.key.run, &crate::sequences::facts(bytes));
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
                start.responsible_program = resolved.responsible;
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
            Ok(Line::File { event: Some(e), .. }) => {
                let steps = rules.judge_steps(&*e).steps;
                state.steps(w, rules, &steps, Subject::File(&e), None, &mut place);
            }
            Ok(Line::File { event: None, .. } | Line::Unreadable) => state.unreadable(w),
            _ => {}
        }
        Ok(())
    }
}

/// The longest line read. A program start's arguments and environment together are at most
/// `ARG_MAX`, 1 MiB on macOS (`sysctl kern.argmax`), the filter keeps no environment, and JSON
/// writes a byte in at most six (`\u0000`), so no whole line the filter writes is longer than
/// about 6 MiB, the rest of the message with it. A longer line is no message of the filter's: it
/// is counted as a line that could not be read, and so not judged, and passed over to its end
/// without being kept in memory whole.
const LINE: usize = 8 << 20;

/// What the next line of a log file is.
enum Next {
    /// A whole line, its newline included, of this many bytes, in the buffer.
    Line(usize),
    /// A whole line longer than `LINE`, of this many bytes, not kept.
    Long(usize),
    /// The end, or a line still being written.
    End,
}

/// Appends `chunk` to `buf` while the line stays within `LINE`; once longer, clears `buf` and
/// marks `long`.
fn append_chunk(buf: &mut Vec<u8>, chunk: &[u8], long: &mut bool) {
    *long |= buf.len() + chunk.len() > LINE;
    if *long {
        buf.clear();
    } else {
        buf.extend_from_slice(chunk);
    }
}

/// Reads the next line of `lines` into `buf`, keeping at most `LINE` bytes of it.
fn next_line(lines: &mut impl BufRead, buf: &mut Vec<u8>) -> std::io::Result<Next> {
    buf.clear();
    let (mut n, mut long) = (0, false);
    loop {
        let available = lines.fill_buf()?;
        if available.is_empty() {
            return Ok(Next::End);
        }
        let (take, ends) = match available.iter().position(|b| *b == b'\n') {
            Some(i) => (i + 1, true),
            None => (available.len(), false),
        };
        append_chunk(buf, &available[..take], &mut long);
        n += take;
        lines.consume(take);
        if ends {
            return Ok(if long { Next::Long(n) } else { Next::Line(n) });
        }
    }
}

/// What a line split across two log files of the same run came to.
enum Joined {
    /// A whole line, its newline included, of `head` bytes from the first file and `tail` bytes
    /// from the next, held in `buf` with its newline.
    Line { head: u64, tail: u64 },
    /// A whole line longer than `LINE`, not kept: `head` bytes from the first file and `tail`
    /// bytes from the next.
    Long { head: u64, tail: u64 },
    /// The next file holds no newline yet: `head` bytes from the first file and `tail` bytes from
    /// the next, not kept.
    Waiting { head: u64, tail: u64 },
}

/// Reads from `head_offset` to the end of `head_file` followed by the start of `tail_file` up to
/// its first newline, keeping at most `LINE` bytes in `buf`.
fn join_line(
    head_file: &std::fs::File,
    head_offset: u64,
    tail_file: &std::fs::File,
    buf: &mut Vec<u8>,
) -> std::io::Result<Joined> {
    buf.clear();
    let (mut head, mut long) = (0u64, false);
    let mut r = BufReader::new(At {
        file: head_file,
        pos: head_offset,
    });
    loop {
        let avail = r.fill_buf()?;
        if avail.is_empty() {
            break;
        }
        append_chunk(buf, avail, &mut long);
        let n = avail.len();
        head += n as u64;
        r.consume(n);
    }
    let mut tail = 0u64;
    let mut r = BufReader::new(At {
        file: tail_file,
        pos: 0,
    });
    loop {
        let avail = r.fill_buf()?;
        if avail.is_empty() {
            buf.clear();
            return Ok(Joined::Waiting { head, tail });
        }
        let (take, ends) = match avail.iter().position(|b| *b == b'\n') {
            Some(i) => (i + 1, true),
            None => (avail.len(), false),
        };
        append_chunk(buf, &avail[..take], &mut long);
        tail += take as u64;
        r.consume(take);
        if ends {
            return Ok(if long {
                Joined::Long { head, tail }
            } else {
                Joined::Line { head, tail }
            });
        }
    }
}

/// Whether two log files belong to the same run of the collector's filter: both carry a run id
/// (`exec-<run>-<start>.jsonl`) and it is the same. Earlier collector files (`run == 0`) carry no
/// run id and are never joined.
fn same_run(a: Key, b: Key) -> bool {
    a.run != 0 && a.run == b.run
}

/// The next log file in the order files are written when it belongs to the same run as `files[k]`
/// and was written at or after it (`next.mtime >= f.mtime`): a line cut at the end of `files[k]`
/// continues at the start of this file.
fn next_of(files: &[LogFile], k: usize) -> Option<&LogFile> {
    let f = files.get(k)?;
    let next = files.get(k + 1)?;
    (same_run(f.key, next.key) && next.mtime >= f.mtime).then_some(next)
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
    if let Some(w) = into.window {
        into.seq.begin(w, into.run, &crate::sequences::facts(bytes));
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
            start.responsible_program = resolved.responsible;
            let root = into.root;
            let judged = into
                .rules
                .judge_start(&mut start, |s| load_parent_args(root, s))
                .map_err(Stop::Io)?;
            let t = &mut into.batch.tally;
            let counts = (&mut t.lost, &mut t.unknown_gaps);
            count_seq(seq, into.last_seq, counts, into.pending);
            t.starts += 1;
            into.batch.version = v.or(into.batch.version);
            let kind = crate::sigma::Kind::Process;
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
                count_seq(seq, last, (&mut t.lost, &mut t.unknown_gaps), into.pending);
            }
            match event {
                Some(e) => {
                    t.files += 1;
                    let kind = crate::sigma::Kind::File;
                    into.keeps(kind, e.kept, filled_file(&e), &e.timestamp);
                    let judged = into.rules.judge(&*e);
                    into.add(judged, Subject::File(&e), begins, bytes, None)
                }
                None => {
                    t.unreadable += 1;
                    into.unread_line();
                }
            }
        }
        Line::Other => into.batch.tally.other += 1,
        Line::Unreadable => {
            into.batch.tally.unreadable += 1;
            into.unread_line();
        }
        Line::Marker => {
            into.batch.tally.unreadable += 1;
            *into.pending += 1;
        }
        Line::LetGo => {
            into.batch.tally.unknown_gaps += 1;
            into.batch.file_tally.unknown_gaps += 1;
        }
    }
    Ok(())
}

/// Reads the whole lines of `file` from `from` on, counts them, and evaluates each program
/// start and file event against the rules, until the end, a line still being written, or the
/// budget.
fn read_from(file: &std::fs::File, from: u64, into: &mut Into) -> Result<Upto, Stop> {
    let mut lines = BufReader::new(At { file, pos: from });
    let mut at = from;
    let mut buf = Vec::new();
    loop {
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
struct FileRead {
    inode: u64,
    mtime: i64,
    /// Its first bytes, at most `HEAD`, of those read.
    head: Vec<u8>,
    /// Every byte before this was read.
    to: u64,
    /// Its length as the reading saw it through its handle.
    len: u64,
    /// It stopped at its budget with whole lines left.
    more: bool,
    /// A cut line at its end still waits for the next file's first newline.
    waiting: bool,
    /// Its hour is over and it was read to its length (`FileAt::ended`).
    ended: bool,
    /// The next file, when a cut line at the end of this one took bytes from its start.
    next: Option<NextRead>,
}

/// The prefix of the next file consumed by a cut line at the end of the previous file.
struct NextRead {
    name: String,
    inode: u64,
    mtime: i64,
    head: Vec<u8>,
    to: u64,
    /// Its length as the join saw it through its handle.
    len: u64,
    ended: bool,
}

/// Reads one log file as the look listed it, through its handle (`LogFile::file`), on from where
/// `held` says it was read, when it is the same file (`FileAt::goes_on`), else from its start.
/// `next` is the immediately following file of the same run (`next_of`) with its stored place,
/// used to join a line cut at the end of an over file. `over` says that its hour is over
/// (`LogFile::over`). A failure is the reason, in the program's words.
fn read_file(
    f: &LogFile,
    held: Option<&FileAt>,
    next: Option<(&LogFile, Option<&FileAt>)>,
    over: bool,
    into: &mut Into,
) -> Result<FileRead, (String, Option<i32>)> {
    let name = f.name.as_str();
    let failed = |e: &std::io::Error| {
        let why = format!("{name} in the event level's log: {e}");
        (why, e.raw_os_error())
    };
    let file = f.handle().map_err(|e| failed(&e))?;
    let meta = file.metadata().map_err(|e| failed(&e))?;
    let mut head = head_of(file, meta.len()).map_err(|e| failed(&e))?;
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
        Err(Stop::Io(e)) => Err(failed(&e)),
        Err(Stop::Schema(why)) => Err((why, None)),
    };
    // A reading that stops is not written.
    let upto = stop.inspect_err(|_| unwritten(into.parents, into.seq))?;
    let mut to = upto.to;
    let mut ended = over && !upto.full;
    let mut waiting = false;
    let mut next_read = None;
    // A file that is over is not written to again. rotatelogs moves to the next file at whatever
    // it read from the pipe, so a line can end in the old file without its newline and go on at
    // the start of the next file of the same run: join the two halves and judge them as one line.
    // Without a next file of the same run, or when the next file was already read past its start,
    // the trailing bytes are counted as one line that could not be read.
    if !upto.full && to < meta.len() && over {
        let mut joined = false;
        if let Some((g, held_next)) = next {
            let g_failed = |e: &std::io::Error| {
                let why = format!("{} in the event level's log: {e}", g.name);
                (why, e.raw_os_error())
            };
            let next_file = g.handle().map_err(|e| {
                unwritten(into.parents, into.seq);
                g_failed(&e)
            })?;
            let next_meta = next_file.metadata().map_err(|e| {
                unwritten(into.parents, into.seq);
                g_failed(&e)
            })?;
            let next_head = head_of(next_file, next_meta.len()).map_err(|e| {
                unwritten(into.parents, into.seq);
                g_failed(&e)
            })?;
            let next_goes_on =
                held_next.is_some_and(|h| h.goes_on(next_meta.ino(), &next_head, next_meta.len()));
            let next_started = held_next
                .filter(|_| next_goes_on)
                .is_some_and(|h| h.offset > 0);
            if !next_started {
                if let Some(h) = held_next.filter(|_| !next_goes_on) {
                    into.batch.lets_go(&g.name, !h.ended, true);
                }
                joined = true;
                let mut buf = Vec::new();
                let res = join_line(file, to, next_file, &mut buf).map_err(|e| {
                    unwritten(into.parents, into.seq);
                    failed(&e)
                })?;
                let consumed = match res {
                    Joined::Line { head: hlen, tail } => {
                        let bytes = &buf[..buf.len() - 1];
                        let judged = into
                            .placed(to, bytes)
                            .map_err(Stop::Io)
                            .and_then(|()| judge_line(into, to, hlen + tail, bytes));
                        if let Err(stop) = judged {
                            unwritten(into.parents, into.seq);
                            return Err(match stop {
                                Stop::Io(e) => failed(&e),
                                Stop::Schema(why) => (why, None),
                            });
                        }
                        Some((hlen, tail))
                    }
                    Joined::Long { head: hlen, tail } => {
                        into.placed(to, &[]).map_err(|e| {
                            unwritten(into.parents, into.seq);
                            failed(&e)
                        })?;
                        into.batch.tally.unreadable += 1;
                        into.lost_line();
                        into.batch.bytes += hlen + tail;
                        Some((hlen, tail))
                    }
                    Joined::Waiting { head: hlen, tail } if g.over => {
                        into.batch.tally.unreadable += 1;
                        into.batch.bytes += hlen + tail;
                        into.lost_line();
                        Some((hlen, tail))
                    }
                    Joined::Waiting { .. } => {
                        ended = false;
                        waiting = true;
                        None
                    }
                };
                if let Some((hlen, tail)) = consumed {
                    to += hlen;
                    if into.place.is_none() {
                        into.parents.reached(to, meta.len(), into.seq.clock());
                        into.parents.enter(g.key, &g.name, next_meta.ino());
                        into.parents
                            .reached(tail, next_meta.len(), into.seq.clock());
                    }
                    next_read = Some(NextRead {
                        name: g.name.clone(),
                        inode: next_meta.ino(),
                        mtime: next_meta.mtime(),
                        head: next_head,
                        to: tail,
                        len: next_meta.len(),
                        ended: g.over && tail == next_meta.len(),
                    });
                }
            }
        }
        if !joined {
            into.batch.tally.unreadable += 1;
            into.batch.bytes += meta.len() - to;
            to = meta.len();
            // Always tell the state of sequences, even when no whole line was read in this file:
            // a reader already standing in a later file may reuse its table without walking here.
            into.lost_line();
        }
    }
    // The memory of processes stands where this reading left the file, as a scan of it would.
    if into.place.is_none() && next_read.is_none() {
        into.parents.reached(to, meta.len(), into.seq.clock());
    }
    head.truncate(to.min(HEAD as u64) as usize);
    Ok(FileRead {
        inode: meta.ino(),
        mtime: meta.mtime(),
        head,
        to,
        len: meta.len(),
        more: upto.full,
        waiting,
        ended,
        next: next_read,
    })
}

/// Reads the whole lines of `files[i]` from `from` into the memory of processes, up to the line
/// that begins at `upto`, or to the end of its whole lines, joining a cut line at the end of an
/// over file with the start of `files[i + 1]` as `read_file` does: the lines before a reader's
/// place, which it does not evaluate and whose program starts the table needs
/// (`parents::Table::place`). Lines are taken as a reading takes them (`next_line`), and only one
/// that may be a program start is parsed (`parents::Table::scanned`), unless the state of the
/// sequences asks its steps (`Walk`). Each file is read as the look listed it, through its handle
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
    table.enter(f.key, &f.name, meta.ino());
    let mut lines = BufReader::new(At { file, pos: from });
    let (mut at, mut buf) = (from, Vec::new());
    while upto.is_none_or(|u| at < u) {
        let (n, whole) = match next_line(&mut lines, &mut buf)? {
            Next::End => break,
            Next::Long(n) => (n as u64, false),
            Next::Line(n) => (n as u64, true),
        };
        if upto.is_some_and(|u| at + n > u) {
            break;
        }
        match whole {
            true => walk.line(table, f, meta.ino(), at, &buf[..n as usize - 1])?,
            false => walk.lost_line(),
        }
        at += n;
    }
    if upto.is_none() && f.over && at < meta.len() {
        if let Some(g) = next_of(files, i) {
            let next_file = g.handle()?;
            let next_meta = next_file.metadata()?;
            let tail = match join_line(file, at, next_file, &mut buf)? {
                Joined::Line { tail, .. } => {
                    walk.line(table, f, meta.ino(), at, &buf[..buf.len() - 1])?;
                    Some(tail)
                }
                Joined::Long { tail, .. } => {
                    walk.lost_line();
                    Some(tail)
                }
                Joined::Waiting { tail, .. } if g.over => {
                    walk.lost_line();
                    Some(tail)
                }
                Joined::Waiting { .. } => None,
            };
            if let Some(tail) = tail {
                table.reached(meta.len(), meta.len(), walk.state.clock());
                table.enter(g.key, &g.name, next_meta.ino());
                table.reached(tail, next_meta.len(), walk.state.clock());
                return Ok(());
            }
        } else {
            at = meta.len();
            walk.lost_line();
        }
    }
    table.reached(at, meta.len(), walk.state.clock());
    Ok(())
}

/// The log as a look at the source finds it: when the collector was installed, whether it is
/// established to record file events, the log folder and its files in the order of their
/// hours.
struct Opened {
    installed_at: i64,
    collects: FileCollects,
    dir: std::path::PathBuf,
    files: Vec<LogFile>,
    /// How many files in the folder are not the collector's.
    foreign: u64,
}

/// One of the collector's log files, as listed.
pub(crate) struct LogFile {
    pub(crate) name: String,
    /// The file, opened once where the look listed the folder, or what kept it from being
    /// opened. Everything the look does with the file goes through this handle and never through
    /// its name again, so one unlinked or replaced under its name since is read whole as it was
    /// listed. It lives as long as the listing, the look's.
    file: std::io::Result<std::fs::File>,
    /// Where its name puts it in the order files are written (`Key`).
    pub(crate) key: Key,
    /// When it was last written to: seconds, and nanoseconds within the second.
    mtime: (i64, i64),
    /// Its inode and length when it was listed, from its handle.
    pub(crate) inode: u64,
    pub(crate) len: u64,
    /// It is over: a file later in the order was written to at or after this one was last.
    /// rotatelogs moves to the next file and does not come back, so a line left without its
    /// newline at the end of this one is never finished. The last file is never over, nor one
    /// written after it, as when the clock was set back.
    pub(crate) over: bool,
}

impl LogFile {
    /// The file as the look opened it (`file`), or why it could not be opened.
    pub(crate) fn handle(&self) -> std::io::Result<&std::fs::File> {
        self.file.as_ref().map_err(|e| match e.raw_os_error() {
            Some(errno) => std::io::Error::from_raw_os_error(errno),
            None => std::io::Error::new(e.kind(), e.to_string()),
        })
    }

    /// When it was last written to, in seconds.
    pub(crate) fn written_at(&self) -> i64 {
        self.mtime.0
    }

    /// Every whole line of the file from its start, with its newline, as a reading takes them
    /// (`next_line`), until `each` says to stop: a line longer than `LINE` is passed over, and a
    /// line still being written is left.
    pub(crate) fn each_line(&self, mut each: impl FnMut(&[u8]) -> bool) -> std::io::Result<()> {
        let mut lines = BufReader::new(At {
            file: self.handle()?,
            pos: 0,
        });
        let mut buf = Vec::new();
        loop {
            match next_line(&mut lines, &mut buf)? {
                Next::End => return Ok(()),
                Next::Long(_) => {}
                Next::Line(n) if !each(&buf[..n]) => return Ok(()),
                Next::Line(_) => {}
            }
        }
    }
}

/// The collector's log files under the system root `root`, listed as a reading lists them
/// (`list`), for what reads file events outside a reading of the level (`integrity::written`):
/// `None` when the level is not installed, when its collector is not established to record file
/// events (`collects`), and when the launch daemon or the log cannot be looked at.
pub(crate) fn file_log(root: &Path) -> Option<Vec<LogFile>> {
    let daemon = std::fs::metadata(root.join(PLIST)).ok()?;
    collects(root, &daemon).create_rename().ok()?;
    list(&root.join(LOG)).ok().map(|(files, _)| files)
}

/// A reader of a log file by position, over the one handle a look opened (`LogFile::file`): each
/// read reads where this reader stands, whatever another use of the handle read before, so a
/// reading and the walk that builds the memory of processes in its midst share the handle.
struct At<'a> {
    file: &'a std::fs::File,
    pos: u64,
}

impl Read for At<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::os::unix::fs::FileExt;
        let n = self.file.read_at(buf, self.pos)?;
        self.pos += n as u64;
        Ok(n)
    }
}

/// Where a log file's name puts it in the order files are written. The collector names a file
/// `exec-<run>-<start>.jsonl`, when its run of the filter began and when the file was started,
/// each `YYYYMMDDTHHMMSS` in UTC (`scripts/event-level/collect.sh`); `run` and `at` are those as
/// numbers, `YYYYMMDDHHMMSS`. An earlier collector named a file by its hour alone,
/// `exec-YYYYMMDDTHH.jsonl`: `run` is 0 and `at` the hour, `YYYYMMDDHH`, so its files come
/// before any of a later collector's, as they were written before it was installed. Ordered by
/// run, then by start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Key {
    pub(crate) run: u64,
    at: u64,
}

impl Key {
    /// A key some log file's name can give: an hour of a date for an earlier collector's, a
    /// second of a date for both of a later one's numbers.
    fn real(&self) -> bool {
        match self.run {
            0 => real_hour(self.at),
            run => real_second(run) && real_second(self.at),
        }
    }
}

/// The files the root side writes in the log folder beside the log: what eslogger and the
/// scripts print, and the notes of deletions. tidy.sh shortens each through a copy named with
/// `.new` added.
const SIDE_FILES: [&str; 4] = [ESLOGGER_SAID, SCRIPTS_SAID, REMOVED, "tidy.lock"];

/// The number the digits of `b` write, for bytes that are digits but for a `T` at `t`; `None`
/// for any others.
fn stamp(b: &[u8], t: usize) -> Option<u64> {
    let form = b.iter().enumerate().all(|(i, c)| match i {
        _ if i == t => *c == b'T',
        _ => c.is_ascii_digit(),
    });
    form.then(|| {
        b.iter()
            .filter(|c| c.is_ascii_digit())
            .fold(0, |n, c| n * 10 + u64::from(c - b'0'))
    })
}

/// Where a log file's name puts it (`Key`), for a name in exactly a form a collector writes,
/// of a real date and time; `None` for any other name: such a file is not the collector's and
/// is never read.
fn key_of(name: &str) -> Option<Key> {
    let b = name.strip_prefix(PREFIX)?.strip_suffix(SUFFIX)?.as_bytes();
    let key = match b.len() {
        11 => Key {
            run: 0,
            at: stamp(b, 8)?,
        },
        31 if b[15] == b'-' => Key {
            run: stamp(&b[..15], 8)?,
            at: stamp(&b[16..], 8)?,
        },
        _ => return None,
    };
    key.real().then_some(key)
}

/// Whether `YYYYMMDDHH` is an hour of a date: a month from 1 to 12, a day from 1 to 31, an hour
/// from 0 to 23.
fn real_hour(hour: u64) -> bool {
    let (month, day, h) = (hour / 10_000 % 100, hour / 100 % 100, hour % 100);
    hour < 10_000_000_000 && (1..=12).contains(&month) && (1..=31).contains(&day) && h < 24
}

/// Whether `YYYYMMDDHHMMSS` is a second of a date: an hour of a date, a minute from 0 to 59 and
/// a second from 0 to 60, as `strftime(3)` writes a leap second.
fn real_second(second: u64) -> bool {
    real_hour(second / 10_000) && second / 100 % 100 < 60 && second % 100 <= 60
}

/// Which of `files` the collector is writing now, as far as a look can tell: of those holding
/// bytes past where a reading left them (`read`, by inode and offset; a file of another inode is
/// read from its start), the one written last, and of two written at once the later in the
/// order of names. Only its lines say what arrives (`Arrival`). After a downgrade the earlier
/// collector writes files whose names sort first, and the later collector's files, written
/// before, sort after them; names also sort out of the order of writing after a clock was set
/// back. A file nobody writes any more holds nothing new, so from the second reading on only the
/// file being written is a candidate, whatever its name and whatever the clock said. When a
/// reading finds several, at the first reading or across a new file, the time each was last
/// written decides, as `tidy.sh` keeps the one written last. The file the look before told
/// (`told`) stays a candidate when it holds nothing new, so a file it read is not passed over for
/// an older one, and a newer file, as after a rotation, takes over.
fn writing(
    files: &[LogFile],
    read: impl Fn(&LogFile) -> Option<(u64, u64)>,
    told: Option<Key>,
) -> Option<usize> {
    files
        .iter()
        .enumerate()
        .filter(|(_, f)| unread(f, read(f)) || Some(f.key) == told)
        .max_by_key(|(i, f)| (f.mtime, *i))
        .map(|(i, _)| i)
}

/// The length a file is listed at after a reading of it: at least where the reading stopped, and
/// past that place when the reading saw a byte there (`more`), whatever length the file had when
/// the reading began. The collector appends while a piece is read, and a file listed as read to
/// its end is passed over by the pieces that follow (`unread`).
fn listed_len(len: u64, to: u64, more: bool) -> u64 {
    len.max(to + u64::from(more))
}

/// Whether `f` holds bytes past `read`, where a reading left it, by inode and offset; a file of
/// another inode, or shorter than that, is read from its start.
fn unread(f: &LogFile, read: Option<(u64, u64)>) -> bool {
    match read {
        Some((inode, offset)) if inode == f.inode && offset <= f.len => f.len > offset,
        _ => f.len > 0,
    }
}

/// Looks at the source without reading a line, taking in the root side's notes of deletions into
/// `notes`, a reader's frontier and batch, when given (`removed`). `Err(None)` is a level not
/// installed, `Err` with a reason one that is there and cannot be read.
fn open(
    root: &Path,
    notes: Option<(&mut Left, &mut Batch)>,
) -> Result<Opened, Option<(String, Option<i32>)>> {
    let plist = root.join(PLIST);
    let daemon = match std::fs::metadata(&plist) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(None),
        Err(e) => {
            let why = format!("the event level's launch daemon: {e}");
            return Err(Some((why, e.raw_os_error())));
        }
    };
    let collects = collects(root, &daemon);
    let dir = root.join(LOG);
    // The notes are read before the folder is listed: tidy.sh unlinks a file and then appends its
    // note (`remove()`), so a note read here names a file unlinked already, which the listing
    // cannot hold. Listed first, the file would be read again from its start once its note let
    // its place go.
    if let Some((left, batch)) = notes {
        removed(&dir, left, batch).map_err(|e| {
            let why = format!("{REMOVED} in the event level's log: {e}");
            Some((why, e.raw_os_error()))
        })?;
    }
    let (files, foreign) =
        list(&dir).map_err(|e| Some((format!("the event level's log: {e}"), e.raw_os_error())))?;
    Ok(Opened {
        installed_at: daemon.mtime(),
        collects,
        dir,
        files,
        foreign,
    })
}

/// A look holds every log file it lists open, so that it has one view of the log
/// (`LogFile::file`), and launchd starts a job allowed 256 open files, fewer than a busy log with a
/// large cap holds. The soft limit of open files is raised toward the hard limit, once per process
/// (`list`), within `kern.maxfilesperproc`: setrlimit(2) on macOS refuses a soft limit above the
/// kernel's maximum for a process, and that sysctl is where the kernel gives it (the `OPEN_MAX`
/// the man page names is a constant of the headers that `libc` does not carry for macOS). It is
/// never lowered. When it cannot be raised, the listing goes on with the limit it has, and a file
/// that cannot be opened is listed with why.
fn raise_open_files() {
    let Some(most) = open_files_most() else {
        return;
    };
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a plain C structure that getrlimit fills, and it outlives the call.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return;
    }
    // Never lower than it is.
    limit.rlim_cur = limit.rlim_cur.max(limit.rlim_max.min(most));
    // SAFETY: as above; a refusal leaves the limit as it was.
    unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) };
}

/// The most files the kernel lets one process hold open, `kern.maxfilesperproc`; `None` when it
/// cannot be read.
fn open_files_most() -> Option<libc::rlim_t> {
    let mut most: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>();
    // SAFETY: the name ends in NUL, `most` holds `len` bytes, and nothing is set.
    let r = unsafe {
        libc::sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            (&raw mut most).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (r == 0).then_some(most as libc::rlim_t)
}

/// The collector's log files in the log folder `dir`, in the order of their names, each told
/// whether it is over (`LogFile::over`), and how many files there are not the collector's.
pub(crate) fn list(dir: &Path) -> std::io::Result<(Vec<LogFile>, u64)> {
    static RAISED: std::sync::Once = std::sync::Once::new();
    RAISED.call_once(raise_open_files);
    let mut files: Vec<LogFile> = Vec::new();
    let mut foreign = 0;
    for entry in std::fs::read_dir(dir)? {
        let name = entry?.file_name();
        // A log file's name is ASCII, so a name that is not text is another file.
        let name = name.to_string_lossy();
        let Some(key) = key_of(&name) else {
            let side = |s: &&str| name == *s || name.strip_suffix(".new") == Some(*s);
            if !SIDE_FILES.iter().any(side) {
                foreign += 1;
            }
            continue;
        };
        // Opened here, once (`LogFile::file`). One there that cannot be opened is listed as the
        // folder gives it, and its reading fails with why; one gone by now is not listed.
        let path = dir.join(&*name);
        let (file, meta) = match std::fs::File::open(&path) {
            Ok(file) => {
                let meta = file.metadata()?;
                (Ok(file), meta)
            }
            Err(e) => match std::fs::metadata(&path) {
                Ok(meta) => (Err(e), meta),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            },
        };
        files.push(LogFile {
            name: name.to_string(),
            file,
            key,
            mtime: (meta.mtime(), meta.mtime_nsec()),
            inode: meta.ino(),
            len: meta.len(),
            over: false,
        });
    }
    files.sort_by_key(|f| f.key);
    for i in 0..files.len() {
        files[i].over = files[i + 1..].iter().any(|g| g.mtime >= files[i].mtime);
    }
    Ok((files, foreign))
}

/// Counts what the sequence number says was lost since the last one of its kind: into `lost`
/// a gap, into `unknown` a number that fell back. A gap first takes in the numbers of the
/// filter's markers read before it (`pending`), which are counted as lines that could not be
/// read and not again as lost. A marker does not say which kind its message was, so the gap
/// it is taken from may be another kind's: the two kinds' losses may then trade one, and the
/// sum is right. A number that fell back is a restart, a loss of unknown size, and takes in
/// every marker before it.
fn count_seq(
    seq: u64,
    last: &mut Option<u64>,
    (lost, unknown): (&mut i64, &mut i64),
    pending: &mut u64,
) {
    if let Some(l) = *last {
        if seq > l {
            // None when the number is the next one. A gap the count cannot hold, which only a
            // line the collector did not write can make, is a loss of unknown size.
            let gap = seq - l - 1;
            let markers = gap.min(*pending);
            *pending -= markers;
            let counted = i64::try_from(gap - markers).ok();
            match counted.and_then(|n| lost.checked_add(n)) {
                Some(sum) => *lost = sum,
                None => *unknown += 1,
            }
        } else {
            *unknown += 1;
            *pending = 0;
        }
    }
    *last = Some(seq);
}

/// The state the root side's own evidence gives: refused or failing when `eslogger` or the
/// scripts printed something after the log was last written to, silent when the Mac has been
/// awake for more than `SILENT_AFTER` with nothing written since the last write or, before any,
/// the install (`quiet_awake`), else running. With it, what the next reading counts from, when
/// the clocks can be read and the time has an age.
/// `times` is when each log file was last written to. A time ahead of `now` by more than
/// the clock's allowance (`store::age`) is no sign of life: a file's time can be set ahead, and
/// a clock set back leaves the times written before ahead of it. A time ahead by less is the
/// collector writing while this reading went on, since `now` is when the reading began.
fn judge(
    dir: &Path,
    installed_at: i64,
    times: &[i64],
    now: i64,
    awake: &Awake,
) -> (&'static str, Option<(&'static str, String)>, Option<Before>) {
    let written = times
        .iter()
        .copied()
        .filter(|w| crate::store::age(*w, now).is_some())
        .max();
    let quiet = quiet_awake(
        written.unwrap_or(installed_at),
        written,
        awake.before.as_ref(),
        awake.clocks.as_ref(),
        now,
    );
    // The last write kept never goes down, so a line out of sight for one reading, as after a
    // clock set back, is not taken for a new one when it is seen again.
    let latest = written.max(awake.before.as_ref().and_then(|b| b.written));
    let kept = awake
        .clocks
        .clone()
        .zip(quiet)
        .map(|(clocks, quiet)| Before {
            clocks,
            written: latest,
            quiet,
        });
    for (by, name) in [("eslogger", ESLOGGER_SAID), ("scripts", SCRIPTS_SAID)] {
        let path = dir.join(name);
        let Ok(meta) = std::fs::metadata(&path) else {
            continue;
        };
        if meta.len() == 0 || written.is_some_and(|w| meta.mtime() <= w) {
            continue;
        }
        let tail = tail(&path).unwrap_or_default();
        let last = tail
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or_default()
            .trim()
            .to_string();
        let state = if by == "eslogger" && tail.contains(NOT_PERMITTED) {
            REFUSED
        } else {
            FAILING
        };
        return (state, Some((by, last)), kept);
    }
    match quiet.is_none_or(|q| q > SILENT_AFTER) {
        true => (SILENT, None, kept),
        false => (RUNNING, None, kept),
    }
}

/// What the clocks say at a reading: which boot this is, as `kern.bootsessionuuid` names it,
/// and how long the Mac has been awake since, in whole seconds, by `CLOCK_UPTIME_RAW`, which
/// does not go on while the system is asleep (`clock_gettime(3)`).
#[derive(Clone, Debug, PartialEq)]
struct Clocks {
    boot: String,
    up: i64,
}

impl Clocks {
    /// The clocks now, or `None` when one cannot be read.
    fn now() -> Option<Clocks> {
        let mut t = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `t` is a plain C structure that clock_gettime fills, and it outlives the call.
        if unsafe { libc::clock_gettime(libc::CLOCK_UPTIME_RAW, &mut t) } != 0 {
            return None;
        }
        let mut buf = [0u8; 64];
        let mut len = buf.len();
        // SAFETY: the name ends in NUL, `buf` holds `len` bytes, and nothing is set.
        let r = unsafe {
            libc::sysctlbyname(
                c"kern.bootsessionuuid".as_ptr(),
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        // sysctl(3) does not say what the buffer holds after a failure.
        if r != 0 {
            return None;
        }
        Some(Clocks {
            boot: boot_id(buf.get(..len)?)?,
            up: t.tv_sec,
        })
    }
}

/// The boot's id from the bytes `sysctlbyname` gave, with or without the NUL that ends a string:
/// a text that is not empty and holds no space or control character, or `None`.
fn boot_id(bytes: &[u8]) -> Option<String> {
    let id = std::str::from_utf8(bytes.strip_suffix(b"\0").unwrap_or(bytes)).ok()?;
    let fit = !id.is_empty() && !id.chars().any(|c| c == ' ' || c.is_control());
    fit.then(|| id.to_string())
}

/// What a reading keeps for the next: the clocks then, the log's last write as it saw it, and
/// how long the Mac had been awake with no new line.
#[derive(Debug, PartialEq)]
struct Before {
    clocks: Clocks,
    written: Option<i64>,
    quiet: i64,
}

/// What a reading counts the time the Mac was awake from: what the reading before kept, and
/// the clocks now. With either missing, the calendar decides.
#[derive(Default)]
pub struct Awake {
    before: Option<Before>,
    clocks: Option<Clocks>,
}

impl Awake {
    /// What the reading before kept in `conn`, and the clocks now.
    pub fn read(conn: &Connection) -> rusqlite::Result<Awake> {
        Ok(Awake {
            before: before(conn)?,
            clocks: Clocks::now(),
        })
    }
}

/// What the reading before kept, read from its row of `meta` alone: `<boot> <up> <written> <quiet>`,
/// with `-` for no write. A value of any other shape is no record, and the calendar decides: one
/// that is not text, not UTF-8 or longer than 128 bytes among them. What the value holds never
/// fails the reading.
fn before(conn: &Connection) -> rusqlite::Result<Option<Before>> {
    let value = conn
        .query_row("SELECT value FROM meta WHERE key = ?1", [AWAKE], |r| {
            Ok(match r.get_ref(0)? {
                rusqlite::types::ValueRef::Text(t) if t.len() <= 128 => {
                    std::str::from_utf8(t).ok().map(str::to_string)
                }
                _ => None,
            })
        })
        .optional()?
        .flatten();
    Ok(value.and_then(|v| {
        let [boot, up, written, quiet] = v.split(' ').collect::<Vec<_>>()[..] else {
            return None;
        };
        let written = match written {
            "-" => None,
            w => Some(w.parse().ok()?),
        };
        let clocks = Clocks {
            boot: boot.to_string(),
            up: up.parse().ok()?,
        };
        let quiet = quiet.parse().ok()?;
        Some(Before {
            clocks,
            written,
            quiet,
        })
    }))
}

/// Keeps what this reading counts the next from, or nothing when it is not known.
fn put_awake(tx: &Transaction, kept: Option<&Before>) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM meta WHERE key = ?1", [AWAKE])?;
    if let Some(b) = kept {
        let written = b.written.map_or("-".to_string(), |w| w.to_string());
        let value = format!("{} {} {written} {}", b.clocks.boot, b.clocks.up, b.quiet);
        tx.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)",
            params![AWAKE, value],
        )?;
    }
    Ok(())
}

/// How long the Mac has been awake with nothing written since `quiet_since`, at `now`; `None`
/// when that time has no age (`store::age`). The count is never more than the calendar's.
///
/// With no record, or clocks that cannot be read, the calendar decides. After a boot it is the
/// time awake since the boot: awake time before the shutdown is not known, so after a boot the
/// count starts again. In the same boot, `d` is the time awake since the reading before. When
/// the log's last write `written` is later than the one the record saw, the line came after that
/// reading, so the count is `d`, never less than the time awake since the line: it errs toward
/// silent by at most the time awake between that reading and the line. An older write or none,
/// as when the tidy job removed a file, is not a new line, and the count adds `d`.
///
/// Two limits are taken. When more than `SILENT_AFTER` of awake time with sleep among it passes
/// between two readings and a line was written early in it, a collector that runs can be told
/// silent once. A clock set back shortens the count at that reading.
///
/// The record is data a program could write. One row written once can delay silent by up to
/// `SILENT_AFTER` of awake time; holding it longer takes writing it again before the readings,
/// as rewriting the level's own row could already.
fn quiet_awake(
    quiet_since: i64,
    written: Option<i64>,
    before: Option<&Before>,
    clocks: Option<&Clocks>,
    now: i64,
) -> Option<i64> {
    let calendar = crate::store::age(quiet_since, now)?;
    let counted = || {
        let (b, c) = (before?, clocks?);
        if b.quiet < 0 || b.clocks.up < 0 {
            return None;
        }
        if b.clocks.boot != c.boot {
            return Some(c.up);
        }
        let d = Some(c.up - b.clocks.up).filter(|d| *d >= 0)?;
        Some(match written > b.written {
            true => d,
            false => b.quiet.saturating_add(d),
        })
    };
    Some(counted().map_or(calendar, |q| q.min(calendar)))
}

/// The last `SAID_TAIL` bytes of a file, as text.
fn tail(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    file.seek(SeekFrom::Start(len.saturating_sub(SAID_TAIL)))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// The level's state as the latest reading left it, without reading anything else; `None`
/// before any reading.
pub fn state(conn: &Connection) -> rusqlite::Result<Option<String>> {
    conn.query_row("SELECT state FROM event_level WHERE id = 1", [], |r| {
        r.get(0)
    })
    .optional()
}

/// What the pages show of the level that moves with every program start read, and nothing
/// that moves with the clock alone: the state, the latest start read, what the collector said,
/// why a reading failed, and whether file events are collected. File events alone, many a
/// second, do not move it: the pages say their count as made, and the live file says it now.
/// Readings that took nothing leave it as it was.
pub fn basis(conn: &Connection) -> rusqlite::Result<String> {
    // What the collector said, read cut as every reader reads it: this goes into a page's file.
    let level = conn
        .query_row(
            "SELECT state, last_seq, said_by, said, reason FROM event_level WHERE id = 1",
            [],
            |r| {
                Ok(format!(
                    "{:?}",
                    (
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<i64>>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<String>>(3)?
                            .map(|s| crate::secrets::Kept::Said.read(&s).store()),
                        r.get::<_, Option<String>>(4)?,
                    )
                ))
            },
        )
        .optional()?
        .unwrap_or_default();
    let kinds = collected(conn)?;
    let mask: FileKinds = kinds
        .iter()
        .enumerate()
        .filter(|(_, k)| k.collected)
        .fold(0, |m, (i, _)| m | (1 << i));
    Ok(match mask {
        0 => level,
        m => format!("{level} files:{m}"),
    })
}

/// Whether each kind in `FILE_KINDS` is counted as collected, and why not, as the latest reading
/// left it; read only once the level has been read, with the tables the reading made.
fn collected(conn: &Connection) -> rusqlite::Result<[KindCollected; FILE_KINDS.len()]> {
    let mut out: [KindCollected; FILE_KINDS.len()] = Default::default();
    let mut stmt = conn.prepare("SELECT kind, collected, why FROM event_files")?;
    for row in stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, bool>(1)?,
            r.get::<_, Option<String>>(2)?,
        ))
    })? {
        let (kind, collected, why) = row?;
        if let Some(k) = FILE_KINDS.iter().position(|f| *f == kind) {
            out[k] = KindCollected { collected, why };
        }
    }
    Ok(out)
}

/// Who writes a reading and when, and the system root the log is under, where the earlier events
/// of a kept occurrence of a sequence are read again.
struct Write<'a> {
    run_id: &'a str,
    machine: &'a str,
    now: i64,
    root: &'a Path,
}

/// Records what the rules matched in a reading: every rule's count by the hour; for a rule that
/// raises a finding, the finding, its count and its latest occurrences; and a row of the record
/// for every match, of every rule, in the order it was judged, with the finding it went to.
/// `files` gives each log file's row by its name. Returns how many findings were opened.
fn record(
    tx: &Transaction,
    w: &Write,
    matched: &Matched,
    files: &BTreeMap<String, i64>,
) -> rusqlite::Result<usize> {
    let (opened, went) = record_rules(tx, w, &matched.rules)?;
    let mut numbers = BTreeMap::new();
    insert_order(tx, matched, files, Some(&went), &mut numbers)?;
    record_evidence(tx, w, &matched.rules, &went, &numbers)?;
    Ok(opened)
}

/// Writes per-rule hourly counts, raises or updates findings for raising rules, and writes their
/// journal entries. Returns the number of findings opened and the finding id per raising rule.
fn record_rules(
    tx: &Transaction,
    w: &Write,
    rules: &BTreeMap<&'static str, Hits>,
) -> rusqlite::Result<(usize, BTreeMap<&'static str, String>)> {
    let (run_id, machine, now) = (w.run_id, w.machine, w.now);
    let mut opened = 0;
    let mut went = BTreeMap::new();
    for (id, hits) in rules {
        tx.execute(
            "INSERT INTO rule_match (hour, rule, matches) VALUES (?1, ?2, ?3)
             ON CONFLICT (hour, rule) DO UPDATE SET matches = matches + excluded.matches",
            params![now / HOUR, id, hits.count],
        )?;
        if !hits.meta.raises() {
            continue;
        }
        // One finding per rule on this Mac: a repeated match of a rule whose finding stands
        // adds to its count and its examples and raises nothing new.
        let rule = hits.meta.name.as_str();
        let (finding, raised) = crate::findings::occur(tx, rule, machine, "new", run_id, now)?;
        // A journal entry naming the rule and how many starts matched it, never what they were,
        // for every reading that matched it: an answer read before a match joined the finding is
        // refused by it (`findings::unchanged`). The finding rests on the one that raised it.
        tx.execute(
            "INSERT INTO journal (at, run_id, entry, reader, scope, kind, subject, text)
             VALUES (?1, ?2, 'matched', ?3, ?4, ?5, ?4, ?6)",
            params![
                now,
                run_id,
                READER,
                machine,
                rule,
                json!({ "rule_id": id, "matches": hits.count }).to_string()
            ],
        )?;
        if raised {
            tx.execute(
                "INSERT INTO finding_basis (finding, journal) VALUES (?1, ?2)",
                params![finding, tx.last_insert_rowid()],
            )?;
            opened += 1;
        }
        went.insert(rule, finding);
    }
    Ok((opened, went))
}

/// Inserts every row in `matched.order` into `rule_line` and `rule_step`, recording in `numbers`
/// the `rule_line.seq` (or a `give_gone` number for an occurrence whose file left before the
/// write) only for the kept sequence occurrences of raising rules that need one.
fn insert_order(
    tx: &Transaction,
    matched: &Matched,
    files: &BTreeMap<String, i64>,
    went: Option<&BTreeMap<&'static str, String>>,
    numbers: &mut BTreeMap<(String, u64, &'static str), i64>,
) -> rusqlite::Result<()> {
    // Only kept sequence occurrences of raising rules need a number: at most `EVIDENCE + 1` per
    // raising sequence rule, rather than every row of `matched.order`.
    let mut needed: BTreeSet<(&str, u64, &'static str)> = BTreeSet::new();
    for hits in matched.rules.values().filter(|h| h.meta.raises()) {
        for o in hits.first.iter().chain(&hits.latest) {
            if !o.steps.is_empty() {
                needed.insert((o.at.file.as_str(), o.at.offset, hits.meta.name.as_str()));
            }
        }
    }
    if !needed.is_empty() {
        let mut missing = needed.clone();
        for j in &matched.order {
            if !j.steps.is_empty() {
                missing.remove(&(j.at.file.as_str(), j.at.offset, j.meta.name.as_str()));
                if missing.is_empty() {
                    break;
                }
            }
        }
        if !missing.is_empty() {
            for hits in matched.rules.values().filter(|h| h.meta.raises()) {
                for o in hits.first.iter().chain(&hits.latest) {
                    let key = (o.at.file.as_str(), o.at.offset, hits.meta.name.as_str());
                    if missing.remove(&key) {
                        numbers.insert(
                            (o.at.file.clone(), o.at.offset, hits.meta.name.as_str()),
                            give_gone(tx)?,
                        );
                    }
                }
            }
        }
    }
    // A match judged twice would be a second row of the same line and rule, which the table
    // refuses: the write fails rather than count it again.
    let mut row = tx.prepare(
        "INSERT INTO rule_line (file, offset, line, rule, finding, parent_found, parent_program,
             parent_cause, parent_file, parent_inode, parent_offset, not_judged,
             responsible_program)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
    )?;
    for j in &matched.order {
        let Some(file) = files.get(&j.at.file) else {
            let why = format!("{} was read and has no row of its own", j.at.file);
            return Err(rusqlite::Error::ToSqlConversionFailure(why.into()));
        };
        // A rule that could not judge the line raised nothing by it.
        let finding = went
            .and_then(|w| w.get(j.meta.name.as_str()))
            .filter(|_| j.not_judged.is_none());
        let p = j.parent.as_ref();
        let own = p.and_then(|p| p.at.as_ref());
        row.execute(params![
            file,
            j.at.offset as i64,
            j.line,
            j.meta.name,
            finding,
            p.map(|p| p.found.word()),
            p.and_then(|p| p.program.as_deref()),
            p.and_then(|p| p.cause).map(|c| c.word()),
            own.map(|o| o.file.as_str()),
            own.map(|o| o.inode as i64),
            own.map(|o| o.offset as i64),
            j.not_judged.map(crate::sigma::unknown::Why::word),
            j.responsible.as_deref(),
        ])?;
        let seq = tx.last_insert_rowid();
        let key = (j.at.file.as_str(), j.at.offset, j.meta.name.as_str());
        if needed.contains(&key) {
            numbers.insert((j.at.file.clone(), j.at.offset, j.meta.name.as_str()), seq);
        }
        for (n, p) in j.steps.iter().enumerate() {
            tx.execute(
                "INSERT INTO rule_step (seq, step, file, inode, offset, line)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    seq,
                    n as i64,
                    &*p.file,
                    p.inode as i64,
                    p.offset as i64,
                    &*p.line
                ],
            )?;
        }
    }
    Ok(())
}

/// Writes `rule_finding` counts and kept `rule_evidence` / `rule_file_evidence` occurrences.
fn record_evidence(
    tx: &Transaction,
    w: &Write,
    rules: &BTreeMap<&'static str, Hits>,
    went: &BTreeMap<&'static str, String>,
    numbers: &BTreeMap<(String, u64, &'static str), i64>,
) -> rusqlite::Result<()> {
    for hits in rules.values() {
        let Some(finding) = went.get(hits.meta.name.as_str()) else {
            continue;
        };
        // The first is kept apart only when the latest no longer hold it.
        let first = hits
            .first
            .iter()
            .filter(|_| hits.count > hits.latest.len() as i64);
        let mut kept = Vec::new();
        for o in first.chain(&hits.latest) {
            let key = (o.at.file.clone(), o.at.offset, hits.meta.name.as_str());
            kept.push(match numbers.get(&key) {
                Some(n) => Kept {
                    occurrence: Some(*n),
                    events: in_step_order(w.root, o)?,
                },
                None => Kept::one(o.event.clone()),
            });
        }
        keep(tx, finding, w.now, hits.count, kept)?;
    }
    Ok(())
}

/// The events of a kept occurrence of a sequence by step, in step order: each earlier one read
/// again at its place and taken only when its line is the one judged (`at_line`), so a step whose
/// line left, or holds another line now, is left out; the last one is the event in hand. An event
/// read again was not judged again, and holds what its line gives and nothing the reader knew
/// then, as its parent.
fn in_step_order(root: &Path, o: &Occurrence) -> rusqlite::Result<Vec<(Option<i64>, Evidence)>> {
    let mut events = Vec::new();
    for (k, p) in o.steps.iter().enumerate() {
        let at = LineAt {
            file: p.file.to_string(),
            row: 0,
            offset: p.offset,
        };
        match at_line(root, &at, p.inode, &p.line) {
            Ok(AtLine::Event(e, _)) => events.push((Some(k as i64), *e)),
            Ok(AtLine::Gone | AtLine::NoLine) => {}
            // A log file there and unreadable fails the write with why, as it fails a reading.
            Err(why) => return Err(rusqlite::Error::ToSqlConversionFailure(why.into())),
        }
    }
    events.push((Some(o.steps.len() as i64), o.event.clone()));
    Ok(events)
}

/// What `keep` stores of one occurrence: its events, for a sequence each with its step and the
/// occurrence told by its completion's row of the record, a step whose line left absent.
pub struct Kept {
    pub occurrence: Option<i64>,
    pub events: Vec<(Option<i64>, Evidence)>,
}

impl Kept {
    /// An occurrence of one event.
    pub fn one(event: Evidence) -> Kept {
        Kept {
            occurrence: None,
            events: vec![(None, event)],
        }
    }
}

/// Keeps what occurrences of a rule found with its finding: how many matches, and `kept`, oldest
/// first. Of all the occurrences a finding was given, the first stays, the one that raised it,
/// and the latest `EVIDENCE` beside it, each whole. An occurrence is told by its row of the record
/// for a sequence, by its own row here for one event; for a rule over one event that is the rule
/// it always had. The core's reading keeps a published rule's here, and a verdict keeps the event
/// it is about (`verdict.rs`).
pub fn keep(
    tx: &Transaction,
    finding: &str,
    now: i64,
    count: i64,
    kept: impl IntoIterator<Item = Kept>,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO rule_finding (finding, matches) VALUES (?1, ?2)
         ON CONFLICT (finding) DO UPDATE SET matches = matches + excluded.matches",
        params![finding, count],
    )?;
    for o in kept {
        for (step, e) in &o.events {
            keep_event(tx, finding, now, (o.occurrence, *step), e)?;
        }
    }
    // An occurrence's key, for a sequence's the same in both tables.
    let keys = "SELECT IFNULL(occurrence, rowid) AS k FROM rule_evidence WHERE finding = ?1
                UNION SELECT IFNULL(occurrence, rowid) FROM rule_file_evidence WHERE finding = ?1";
    for table in ["rule_evidence", "rule_file_evidence"] {
        tx.execute(
            &format!(
                "DELETE FROM {table} WHERE finding = ?1 AND IFNULL(occurrence, rowid) NOT IN
                         (SELECT k FROM ({keys}) ORDER BY k DESC LIMIT ?2)
                     AND IFNULL(occurrence, rowid) > (SELECT MIN(k) FROM ({keys}))"
            ),
            params![finding, EVIDENCE as i64],
        )?;
    }
    Ok(())
}

/// Keeps one event of an occurrence, at `(occurrence, step)`.
fn keep_event(
    tx: &Transaction,
    finding: &str,
    now: i64,
    (occurrence, step): (Option<i64>, Option<i64>),
    e: &Evidence,
) -> rusqlite::Result<usize> {
    match e {
        Evidence::Start(s) => {
            // The parent the rule judged the start by.
            let p = s.parent_seen.as_deref();
            tx.execute(
                "INSERT INTO rule_evidence (finding, read_at, timestamp, executable, args,
                         parent_executable, working_directory, pid, parent_pid, user_id,
                         signing_id, team_id, platform_binary, who, parent_found,
                         parent_program, parent_cause, parent_args, occurrence, step,
                         responsible_program)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                         ?16, ?17, ?18, ?19, ?20, ?21)",
                params![
                    finding,
                    now,
                    s.timestamp,
                    s.executable,
                    // Kept cut: a secret on the command line never enters the store.
                    json!(crate::secrets::Args::raw(&s.args).store()).to_string(),
                    s.parent_executable,
                    s.working_directory,
                    s.pid,
                    s.parent_pid,
                    s.user_id,
                    s.signing_id,
                    s.team_id,
                    s.platform_binary,
                    json!(s.who).to_string(),
                    p.map(|p| p.found.word()),
                    p.and_then(|p| p.program.as_deref()),
                    p.and_then(|p| p.cause).map(|c| c.word()),
                    // Kept cut, as the start's own are.
                    (p.and_then(|p| p.args.as_deref()))
                        .map(|a| json!(crate::secrets::Args::raw(a).store()).to_string()),
                    occurrence,
                    step,
                    s.responsible_program.as_deref(),
                ],
            )
        }
        Evidence::File(f) => tx.execute(
            "INSERT INTO rule_file_evidence (finding, read_at, timestamp, action, path,
                         source, executable, signing_id, team_id, platform_binary,
                         codesigning_flags, instigator, occurrence, step, attribute)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                finding,
                now,
                f.timestamp,
                f.action,
                f.path,
                f.source,
                f.executable,
                f.signing_id,
                f.team_id,
                f.platform_binary,
                f.codesigning_flags,
                json!(f.instigator).to_string(),
                occurrence,
                step,
                f.attribute,
            ],
        ),
    }
}

/// A finding's kept events, read newest first, in the order a reader is given them: when more
/// than the latest `EVIDENCE` are kept, the oldest, the one that raised the finding, comes first.
pub fn raised_first<T>(mut newest_first: Vec<T>) -> Vec<T> {
    let raised = usize::from(newest_first.len() > EVIDENCE);
    newest_first.rotate_right(raised);
    newest_first
}

/// What a replay of the log on disk found. Nothing is read from the store or written to it.
pub enum Replay {
    NotInstalled,
    Failed(String),
    Read {
        tally: Tally,
        file_tally: FileTally,
        matched: BTreeMap<&'static str, (&'static Meta, i64)>,
        not_judged: BTreeMap<&'static str, (&'static Meta, u64)>,
    },
}

/// Where a line of the log is: its file's name, the generation of the name it was read in (the
/// file's row, `event_file.id`, never given twice; 0 before it is written), and the byte offset
/// where the line begins. A log file is only appended to, so a line keeps its place until its
/// file is deleted, and the generation tells the file from another of the same name made after it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineAt {
    pub file: String,
    pub row: i64,
    pub offset: u64,
}

/// A line's place as `immunity matches` gives it in `position`: its file's name without `exec-`
/// and `.jsonl`, the file's generation and the offset, such as
/// `20261004T000013-20261004T000000-17-4096`, or `20261004T00-17-4096` in a file an earlier
/// collector named by its hour. The core's own words, for a reader to keep and compare whole; a
/// verdict reads it back.
impl std::fmt::Display for LineAt {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let hour = self
            .file
            .strip_prefix(PREFIX)
            .and_then(|n| n.strip_suffix(SUFFIX))
            .unwrap_or(&self.file);
        write!(f, "{hour}-{}-{}", self.row, self.offset)
    }
}

impl LineAt {
    /// A position exactly as `immunity matches` printed it; `None` for any other text. The name
    /// must be one a collector gives a log file, and the text must be what this build prints for the
    /// place it reads, so a sign, a leading zero or anything left over is refused. A position
    /// names no path: the file is the log file of that hour, looked up in the log folder.
    pub fn parse(text: &str) -> Option<LineAt> {
        // The generation and the offset are the last two parts: a file's name may hold a dash.
        let (rest, offset) = text.rsplit_once('-')?;
        let (name, row) = rest.rsplit_once('-')?;
        let file = format!("{PREFIX}{name}{SUFFIX}");
        key_of(&file)?;
        // Each number is one the store can hold: SQLite's are signed 64 bits.
        let fits = |n: &str| n.parse::<u64>().ok().filter(|n| i64::try_from(*n).is_ok());
        let at = LineAt {
            file,
            row: fits(row)? as i64,
            offset: fits(offset)?,
        };
        (at.to_string() == text).then_some(at)
    }

    /// When its file was started, by its name, in UTC seconds: the later of the run and the start
    /// for a name of a later collector, the start of the hour for an earlier one's. `None` for a
    /// name that is no real time since 1970, such as 31 February or the year 1. A position that
    /// starts later than now, or at no real time, was never printed by `immunity matches`.
    pub fn start(&self) -> Option<i64> {
        let key = key_of(&self.file)?;
        utc_second(match key.run {
            0 => key.at * 10_000,
            run => run.max(key.at),
        })
    }

    /// The run of the collector's filter that wrote this line's log file (`YYYYMMDDHHMMSS` in
    /// UTC, from `exec-<run>-<start>.jsonl`), or `None` when the file's name carries none, as for
    /// an earlier collector's `exec-YYYYMMDDTHH.jsonl`.
    pub(crate) fn run(&self) -> Option<u64> {
        key_of(&self.file).map(|k| k.run).filter(|&r| r != 0)
    }
}

/// `YYYYMMDDHHMMSS` as UTC seconds, when it is a real time since 1970. The C library reads it
/// (`timegm(3)`, through `instant`), and it is taken only when `gmtime_r(3)` gives the same date
/// and time back, since `timegm` carries a 31 February into March.
fn utc_second(n: u64) -> Option<i64> {
    let fields = [
        n / 10_000_000_000,
        n / 100_000_000 % 100,
        n / 1_000_000 % 100,
        n / 10_000 % 100,
        n / 100 % 100,
        n % 100,
    ];
    let [year, month, day, hour, minute, second] = fields;
    let (secs, _) = instant(&format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))?;
    // SAFETY: `tm` is a plain C structure that gmtime_r fills; both pointers outlive the call.
    let back = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::gmtime_r(&secs, &mut tm).is_null() {
            return None;
        }
        tm
    };
    let given = [
        back.tm_year as i64 + 1900,
        back.tm_mon as i64 + 1,
        back.tm_mday as i64,
        back.tm_hour as i64,
        back.tm_min as i64,
        back.tm_sec as i64,
    ];
    (secs >= 0 && given.iter().zip(fields).all(|(g, f)| *g == f as i64)).then_some(secs)
}

/// What the log holds at a position, for an answer of `immunity matches` and a verdict about a
/// match.
pub enum AtLine {
    /// The log no longer holds the line judged: its file is gone, a file of that name now is
    /// another one, or the line there is not the one judged.
    Gone,
    /// Its file is there and no whole line of an event begins at it.
    NoLine,
    /// The event whose line begins at it, and the line's length.
    Event(Box<Evidence>, usize),
}

/// Reads the one line at `at` in the log under `root`, in the file of `inode`, and parses its
/// event, when the line is the one judged: its hash is `line` (`line_hash`). Nothing is
/// evaluated: what matched it is what the record says (`recorded`). Nothing is read from the
/// store or written to it. A failure is the reason, in the program's words.
pub fn at_line(root: &Path, at: &LineAt, inode: u64, line: &str) -> Result<AtLine, String> {
    let bytes = match line_at(root, &at.file, inode, at.offset)? {
        Held::Gone => return Ok(AtLine::Gone),
        Held::NoLine => return Ok(AtLine::NoLine),
        Held::Line(bytes) => bytes,
    };
    if line_hash(&bytes) != line {
        return Ok(AtLine::Gone);
    }
    let n = bytes.len() + 1;
    Ok(match self::line(&bytes)? {
        Line::Exec { start, .. } => AtLine::Event(Box::new(Evidence::Start(*start)), n),
        Line::File {
            event: Some(event), ..
        } => AtLine::Event(Box::new(Evidence::File(*event)), n),
        _ => AtLine::NoLine,
    })
}

/// What the log holds at a place.
pub enum Held {
    /// The file is gone, or a file of that name now is another one, by its inode.
    Gone,
    /// The file is there and no whole line begins at the place.
    NoLine,
    /// The whole line that begins there, its newline left out.
    Line(Vec<u8>),
}

/// Reads the one whole line that begins at `offset` in the log file `file` under `root`, when the
/// file is the one of `inode`: the one way a line is read again at its place, for a match's own
/// line (`at_line`), a sequence step (`in_step_order`, `matches`) and a parent's own start
/// (`parents::arguments`). When the line has no newline before the end of `file` and the next
/// file in the order belongs to the same run of the filter and was written at or after `file`,
/// returns the joined bytes up to its first newline. A failure is the reason, in the program's
/// words.
pub fn line_at(root: &Path, file: &str, inode: u64, offset: u64) -> Result<Held, String> {
    let failed = |e: &dyn std::fmt::Display| format!("{file} in the event level's log: {e}");
    let dir = root.join(LOG);
    let opened = match std::fs::File::open(dir.join(file)) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Held::Gone),
        Err(e) => return Err(failed(&e)),
    };
    let meta = opened.metadata().map_err(|e| failed(&e))?;
    if meta.ino() != inode {
        return Ok(Held::Gone);
    }
    // A log file is only appended to: a position past its end was never a line in it.
    if offset >= meta.len() {
        return Ok(Held::NoLine);
    }
    let mut lines = BufReader::new(At {
        file: &opened,
        pos: offset.saturating_sub(1),
    });
    // A line begins at the start of the file or right after a newline.
    if offset > 0 {
        let mut before = [0u8; 1];
        lines.read_exact(&mut before).map_err(|e| failed(&e))?;
        if before[0] != b'\n' {
            return Ok(Held::NoLine);
        }
    }
    let mut buf = Vec::new();
    match next_line(&mut lines, &mut buf).map_err(|e| failed(&e))? {
        Next::Line(n) => {
            buf.truncate(n - 1);
            Ok(Held::Line(buf))
        }
        Next::Long(_) => Ok(Held::NoLine),
        Next::End => {
            let Some((next_name, next_file)) =
                next_file_in(&dir, file, (meta.mtime(), meta.mtime_nsec()))
                    .map_err(|(n, e)| format!("{n} in the event level's log: {e}"))?
            else {
                return Ok(Held::NoLine);
            };
            let joined = join_line(&opened, offset, &next_file, &mut buf)
                .map_err(|e| format!("{next_name} in the event level's log: {e}"))?;
            match joined {
                Joined::Line { .. } => {
                    buf.pop();
                    Ok(Held::Line(buf))
                }
                Joined::Long { .. } | Joined::Waiting { .. } => Ok(Held::NoLine),
            }
        }
    }
}

/// The next log file in `dir` in the order files are written after `name`, when it belongs to the
/// same run of the filter and was written at or after `mtime`.
fn next_file_in(
    dir: &Path,
    name: &str,
    mtime: (i64, i64),
) -> Result<Option<(String, std::fs::File)>, (String, std::io::Error)> {
    let Some(key) = key_of(name).filter(|k| k.run != 0) else {
        return Ok(None);
    };
    let mut later = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| (name.to_string(), e))? {
        let entry = entry.map_err(|e| (name.to_string(), e))?;
        let entry_name = entry.file_name();
        let entry_name = entry_name.to_string_lossy();
        if let Some(k) = key_of(&entry_name).filter(|k| *k > key) {
            later.push((k, entry_name.into_owned()));
        }
    }
    let Some((next_key, next_name)) = later.into_iter().min_by_key(|(k, _)| *k) else {
        return Ok(None);
    };
    if !same_run(key, next_key) {
        return Ok(None);
    }
    let f = match std::fs::File::open(dir.join(&next_name)) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err((next_name, e)),
    };
    let meta = f.metadata().map_err(|e| (next_name.clone(), e))?;
    if (meta.mtime(), meta.mtime_nsec()) < mtime {
        return Ok(None);
    }
    Ok(Some((next_name, f)))
}

/// One row of the record, as `immunity matches` lists it and a verdict checks it: its number,
/// its line's place, the inode of its file, the hash of the line judged, and for a program start
/// the parent its reader found.
#[derive(Debug, PartialEq)]
pub struct Recorded {
    pub seq: i64,
    pub at: LineAt,
    pub inode: u64,
    pub line: String,
    /// The rule's name, its set and its id.
    pub rule: String,
    pub finding: Option<String>,
    pub parent: Option<crate::parents::Parent>,
    pub responsible: Option<Arc<str>>,
    /// Why the rule could not judge the line (`PARENT_NOT_KNOWN` or
    /// `EFFECTIVE_PARENT_NOT_KNOWN`); `None` for a match.
    pub not_judged: Option<String>,
}

/// The earlier events of the sequence the row `seq` of the record completed, oldest first
/// (`rule_step`): each at its place, named by its file's generation while the store holds a file
/// of that name and inode and by 0 once it left, with the inode and the hash of the line judged.
pub fn steps_of(conn: &Connection, seq: i64) -> rusqlite::Result<Vec<(LineAt, u64, String)>> {
    let mut q = conn.prepare(
        "SELECT s.file, COALESCE(f.id, 0), s.offset, s.inode, s.line FROM rule_step s
         LEFT JOIN event_file f ON f.name = s.file AND f.inode = s.inode
         WHERE s.seq = ?1 ORDER BY s.step",
    )?;
    q.query_map([seq], |r| {
        let at = LineAt {
            file: r.get(0)?,
            row: r.get(1)?,
            offset: r.get::<_, i64>(2)? as u64,
        };
        Ok((at, r.get::<_, i64>(3)? as u64, r.get(4)?))
    })?
    .collect()
}

/// Why a rule could not judge a program start: a field of its parent it reads is not known, and
/// what it reads of the rest does not settle it (`crate::sigma::unknown`).
pub const PARENT_NOT_KNOWN: &str = "parent_not_known";
/// Why a rule could not judge a program start: it reads Elastic's effective parent, and macOS's
/// responsible process standing in for it did not settle the rule (`crate::sigma::unknown`).
pub const EFFECTIVE_PARENT_NOT_KNOWN: &str = "effective_parent_not_known";

const RECORDED: &str = "SELECT r.seq, f.name, f.id, r.offset, f.inode, r.line, r.rule, r.finding,
         r.parent_found, r.parent_program, r.parent_cause, r.parent_file, r.parent_inode,
         r.parent_offset, r.not_judged, r.responsible_program
     FROM rule_line r JOIN event_file f ON f.id = r.file";

fn recorded_row(r: &rusqlite::Row) -> rusqlite::Result<Recorded> {
    // A word this build does not know was written by no build of this format; read as nothing
    // found, so that nothing is claimed of the parent.
    let found: Option<String> = r.get(8)?;
    let program: Option<String> = r.get(9)?;
    let cause: Option<String> = r.get(10)?;
    let own: (Option<String>, Option<i64>, Option<i64>) = (r.get(11)?, r.get(12)?, r.get(13)?);
    let parent = found.map(|found| crate::parents::Parent {
        found: crate::parents::Found::of(&found).unwrap_or(crate::parents::Found::Nothing),
        program: program.map(std::sync::Arc::from),
        cause: cause.as_deref().and_then(crate::parents::Cause::of),
        at: match own {
            (Some(file), Some(inode), Some(offset)) => Some(crate::parents::LinePlace {
                file,
                inode: inode as u64,
                offset: offset as u64,
            }),
            _ => None,
        },
        args: None,
    });
    Ok(Recorded {
        seq: r.get(0)?,
        at: LineAt {
            file: r.get(1)?,
            row: r.get(2)?,
            offset: r.get::<_, i64>(3)? as u64,
        },
        inode: r.get::<_, i64>(4)? as u64,
        line: r.get(5)?,
        rule: r.get(6)?,
        finding: r.get(7)?,
        parent,
        responsible: r.get::<_, Option<String>>(15)?.map(Arc::from),
        not_judged: r.get(14)?,
    })
}

/// The rows of the record after the number `after`, in the order they were written, at most
/// `limit`.
pub fn recorded_after(
    conn: &Connection,
    after: i64,
    limit: usize,
) -> rusqlite::Result<Vec<Recorded>> {
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    conn.prepare(&format!(
        "{RECORDED} WHERE r.seq > ?1 ORDER BY r.seq LIMIT ?2"
    ))?
    .query_map(params![after, limit], recorded_row)?
    .collect()
}

/// How many rows of the record after the number `after` each rule could not judge, by the rule's
/// name and reason (`rule_line.not_judged`): a count of rows, so over any stretch, and a row that
/// went with its file is not counted.
pub fn not_judged_after(
    conn: &Connection,
    after: i64,
) -> rusqlite::Result<BTreeMap<(String, String), i64>> {
    conn.prepare(
        "SELECT rule, not_judged, COUNT(*) FROM rule_line WHERE seq > ?1 AND not_judged IS NOT NULL
         GROUP BY rule, not_judged",
    )?
    .query_map([after], |r| Ok(((r.get(0)?, r.get(1)?), r.get(2)?)))?
    .collect()
}

/// The row of the record of the rule named `rule` on the line at `at`, in the generation of its
/// file `at` names, when the record holds one.
pub fn recorded(conn: &Connection, at: &LineAt, rule: &str) -> rusqlite::Result<Option<Recorded>> {
    conn.query_row(
        &format!("{RECORDED} WHERE f.id = ?1 AND f.name = ?2 AND r.offset = ?3 AND r.rule = ?4"),
        params![at.row, at.file, at.offset as i64, rule],
        recorded_row,
    )
    .optional()
}

/// What became of the generation of a log file a position names (`LineAt::row`).
#[derive(Debug, PartialEq)]
pub enum Generation {
    /// The store holds it: every match in it is a row of the record.
    Held,
    /// It was given and left the store, with the rows on its lines.
    Went,
    /// No file was ever given that number.
    Never,
}

pub fn generation(conn: &Connection, at: &LineAt) -> rusqlite::Result<Generation> {
    let held: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM event_file WHERE id = ?1)",
        [at.row],
        |r| r.get(0),
    )?;
    Ok(match held {
        true => Generation::Held,
        false if at.row > 0 && at.row <= given(conn, "event_file")? => Generation::Went,
        false => Generation::Never,
    })
}

/// The largest number SQLite has given a row of `table`, an AUTOINCREMENT table: 0 before any.
fn given(conn: &Connection, table: &str) -> rusqlite::Result<i64> {
    let n: Option<i64> = conn
        .query_row(
            "SELECT seq FROM sqlite_sequence WHERE name = ?1",
            [table],
            |r| r.get(0),
        )
        .optional()?;
    Ok(n.unwrap_or(0))
}

/// Where the record stands, for a caller's place: the largest number a row of the record was
/// ever given, and the largest number of a row that went (`remove_file`, `give_gone`).
pub fn marks(conn: &Connection) -> rusqlite::Result<(i64, i64)> {
    let removed: Option<i64> = conn
        .query_row(
            "SELECT removed_seq FROM event_level WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    Ok((given(conn, "rule_line")?, removed.unwrap_or(0)))
}

/// When any reader of the log last wrote how far it read; `None` before any reading.
pub fn evaluated_at(conn: &Connection) -> rusqlite::Result<Option<i64>> {
    Ok(conn
        .query_row(
            "SELECT evaluated_at FROM event_level WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .optional()?
        .flatten())
}

/// The evaluator that wrote last, as its own write recorded it (`Reader::by_evaluator`): which
/// one, whether that write's pass reached the end of the log with nothing left to read, and when
/// it wrote; `None` before any evaluator wrote.
pub fn evaluator(conn: &Connection) -> rusqlite::Result<Option<(i64, bool, i64)>> {
    let row: Option<(Option<i64>, Option<bool>, Option<i64>)> = conn
        .query_row(
            "SELECT evaluator, evaluator_at_end, evaluator_at FROM event_level WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    Ok(row.and_then(|(id, at_end, at)| Some((id?, at_end?, at?))))
}

/// The collector as its own files say at `now`, the way a reading judges it (`open`, `judge`),
/// beside what the store says was read of the log. Nothing is evaluated and nothing is written.
pub enum Source {
    NotInstalled,
    /// The launch daemon is there and the log folder, or a file in it, cannot be read: why, in the
    /// program's words. A folder that is not there is one of these.
    Failed(String),
    Read(Box<Looked>),
}

/// What a look at an installed collector's files found.
pub struct Looked {
    /// `running`, `silent`, `refused` or `failing`, by `judge`.
    pub state: &'static str,
    /// Who printed what, when the root side printed something after the log was last written.
    pub said: Option<(&'static str, crate::secrets::Text)>,
    /// When a log file was last written to.
    pub written: Option<i64>,
    pub collects: bool,
    /// Whether the collector's record as it is now establishes that each kind in `FILE_KINDS`
    /// is collected, and why not when it does not.
    pub kinds: [Result<(), String>; FILE_KINDS.len()],
    /// Whether a whole line waits past where the store says its file was read: a file the store
    /// holds no place for, or holds one for another generation of, from its start.
    pub waiting: bool,
    /// How many files in the log folder are not the collector's.
    pub foreign: u64,
}

/// Looks at the source at `now` for `immunity matches`, as a reading does before it reads.
pub fn source_now(conn: &Connection, root: &Path, now: i64) -> rusqlite::Result<Source> {
    let opened = match open(root, None) {
        Ok(opened) => opened,
        Err(None) => return Ok(Source::NotInstalled),
        Err(Some((why, _))) => return Ok(Source::Failed(why)),
    };
    let left = left(conn)?;
    let mut waiting = false;
    for f in &opened.files {
        // The file read on, as the reader takes it (`FileAt::goes_on`); any other from its start.
        let held = left.files.get(&f.name).filter(|p| !p.gone);
        let waits = f.handle().and_then(|file| {
            let from = match held {
                Some(p) if p.goes_on(f.inode, &head_of(file, f.len)?, f.len) => p.offset,
                _ => 0,
            };
            whole_line_from(file, from)
        });
        match waits {
            Ok(true) => {
                waiting = true;
                break;
            }
            Ok(false) => {}
            Err(e) => {
                let why = format!("{} in the event level's log: {e}", f.name);
                return Ok(Source::Failed(why));
            }
        }
    }
    let times: Vec<i64> = opened.files.iter().map(|f| f.mtime.0).collect();
    let (state, said, _) = judge(
        &opened.dir,
        opened.installed_at,
        &times,
        now,
        &Awake::read(conn)?,
    );
    let collects = opened.collects.create_rename().is_ok();
    let kinds = opened.collects.0.map(|r| r.map_err(|n| n.reason()));
    Ok(Source::Read(Box::new(Looked {
        state,
        said: said.map(|(by, text)| (by, crate::secrets::Text::source(&text))),
        written: times.iter().copied().max(),
        collects,
        kinds,
        waiting,
        foreign: opened.foreign,
    })))
}

/// The first bytes of `file`, of `len` bytes, as many as `FileAt::goes_on` compares.
fn head_of(file: &std::fs::File, len: u64) -> std::io::Result<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    let mut head = vec![0; HEAD.min(len as usize)];
    let got = file.read_at(&mut head, 0)?;
    head.truncate(got);
    Ok(head)
}

/// Whether `file` holds a newline at or after `from`: a whole line begins there.
fn whole_line_from(file: &std::fs::File, from: u64) -> std::io::Result<bool> {
    let mut bytes = BufReader::new(At { file, pos: from });
    loop {
        let buf = bytes.fill_buf()?;
        if buf.is_empty() {
            return Ok(false);
        }
        if buf.contains(&b'\n') {
            return Ok(true);
        }
        let n = buf.len();
        bytes.consume(n);
    }
}

/// The time eslogger gives an event, RFC 3339 in UTC as it writes it
/// (`2026-10-04T00:00:02.000002Z`), as seconds since the epoch and the nanoseconds within the
/// second; `None` for any other form. The date and time are read by the C library's
/// `strptime(3)` and `timegm(3)`, which macOS ships; the fraction, up to nine digits, is ours.
pub fn instant(text: &str) -> Option<(i64, u32)> {
    let (whole, rest) = text.split_at_checked(19)?;
    let nanos = match rest.strip_suffix('Z')? {
        "" => 0,
        fraction => {
            let digits = fraction.strip_prefix('.')?;
            if digits.is_empty() || digits.len() > 9 || !digits.bytes().all(|c| c.is_ascii_digit())
            {
                return None;
            }
            digits.parse::<u32>().ok()? * 10u32.pow(9 - digits.len() as u32)
        }
    };
    let key: [u8; 19] = whole.as_bytes().try_into().ok()?;
    thread_local! {
        static LAST: std::cell::Cell<Option<([u8; 19], i64)>> =
            const { std::cell::Cell::new(None) };
    }
    if let Some((prev, secs)) = LAST.get()
        && prev == key
    {
        return Some((secs, nanos));
    }
    let mut buf = [0u8; 20];
    buf[..19].copy_from_slice(&key);
    // SAFETY: `tm` is a plain C structure that strptime fills; `buf` ends in NUL at index 19 and
    // outlives the calls; strptime returns NULL or a pointer into `buf`.
    let secs = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        let start = buf.as_ptr().cast::<libc::c_char>();
        let end = libc::strptime(start, c"%Y-%m-%dT%H:%M:%S".as_ptr(), &mut tm);
        if end.cast_const() != start.add(19) {
            return None;
        }
        libc::timegm(&mut tm)
    };
    LAST.set(Some((key, secs)));
    Some((secs, nanos))
}

/// The coverage of file events while the level runs: none while the collector installed here
/// is not established to record them, with why; else full unless a file event was lost or
/// could not be made out, or a line could not be read or an hour was deleted before it was
/// read, over the last day, which is partial with the cause `covered` gives.
fn files_covered(
    collects: Result<(), &NotCollected>,
    t: &Tally,
    f: &FileTally,
) -> (&'static str, Option<String>, Option<Cause>) {
    if let Err(n) = collects {
        return ("none", Some(n.reason()), Some(n.cause));
    }
    let mut said = f.gaps();
    if !t.shared_whole() {
        said.extend(
            Tally {
                unreadable: t.unreadable,
                removed_unread: t.removed_unread,
                ..Tally::default()
            }
            .gaps(),
        );
    }
    over_the_day(said)
}

/// Full when nothing was lost over the last day, else partial with what was, `not_given`.
fn over_the_day(gaps: Vec<String>) -> (&'static str, Option<String>, Option<Cause>) {
    if gaps.is_empty() {
        return ("full", None, None);
    }
    (
        "partial",
        Some(format!("over the last day, {}", gaps.join("; "))),
        Some(Cause::NotGiven),
    )
}

/// The coverage of a log that was read. Running, it is full unless something was lost,
/// could not be read or was deleted before it was read over the last day `t`, the span the
/// log keeps, which makes it partial with the counts; refused, failing or silent, no program
/// start is being recorded, and the state says why.
///
/// A partial day names the cause `not_given`, a line that could not be read too: the log was
/// read, and what it holds there is no message. Never `failed`, which would hold this Mac in
/// part for the whole day the row speaks of; a loss of any kind holds it from when it was read
/// until a full check that began after it finishes (`Level::lost_since_check`).
fn covered(state: &str, t: &Tally) -> (&'static str, Option<String>, Option<Cause>) {
    match state {
        RUNNING => over_the_day(t.gaps()),
        REFUSED => (
            "none",
            Some("macOS refuses eslogger Full Disk Access, so no event is recorded".into()),
            Some(Cause::NotGiven),
        ),
        FAILING => (
            "none",
            Some(
                "the event level printed an error after its last line, so no event is recorded"
                    .into(),
            ),
            Some(Cause::NotGiven),
        ),
        _ => (
            "none",
            Some(format!(
                "nothing has been written to the event level's log while the Mac was awake for more than {} minutes",
                SILENT_AFTER / 60
            )),
            Some(Cause::NotGiven),
        ),
    }
}

/// The level's row: the state, when the log was last written to, who said what, the last
/// sequence number, filter run and message version read, and the last note of a deletion counted.
fn put_level(
    tx: &Transaction,
    now: i64,
    state: &str,
    written: Option<i64>,
    (said_by, said): (Option<&str>, Option<&str>),
    (last_seq, last_run, version, counted): (Option<i64>, Option<i64>, Option<i64>, Option<&str>),
) -> rusqlite::Result<()> {
    // What the collector printed is text from a source, which can quote a command line: kept cut.
    let said = said.map(|s| crate::secrets::Text::source(s).store());
    tx.execute(
        "INSERT INTO event_level (id, read_at, state, written, said_by, said, reason, last_seq,
                                  last_run, version, counted)
         VALUES (1, ?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7, ?8, ?9)
         ON CONFLICT (id) DO UPDATE SET read_at = excluded.read_at, state = excluded.state,
             written = excluded.written, said_by = excluded.said_by, said = excluded.said,
             reason = NULL, last_seq = excluded.last_seq, last_run = excluded.last_run,
             version = COALESCE(excluded.version, version), counted = excluded.counted",
        params![
            now, state, written, said_by, said, last_seq, last_run, version, counted
        ],
    )?;
    Ok(())
}

/// The level's row of a reading that failed at `now`, with why: nothing the collector said
/// stands beside it.
fn put_failed(tx: &Transaction, now: i64, why: &str) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO event_level (id, read_at, state, reason) VALUES (1, ?1, ?2, ?3)
         ON CONFLICT (id) DO UPDATE SET read_at = excluded.read_at, state = excluded.state,
             said_by = NULL, said = NULL, reason = excluded.reason",
        params![now, FAILED, why],
    )?;
    Ok(())
}

/// The cap of the log as this reading found it in the tidy job's launch daemon, whatever else the
/// reading came to.
fn put_cap(tx: &Transaction, cap: &Result<u64, String>) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO event_cap (id, bytes, why) VALUES (1, ?1, ?2)
         ON CONFLICT (id) DO UPDATE SET bytes = excluded.bytes, why = excluded.why",
        params![cap.as_ref().ok().map(|b| *b as i64), cap.as_ref().err()],
    )?;
    Ok(())
}

/// The names `event_arrival` gives a kind of event.
fn kind_name(kind: crate::sigma::Kind) -> &'static str {
    match kind {
        crate::sigma::Kind::Process => "program_start",
        crate::sigma::Kind::File => "file_event",
    }
}

/// What the lines read say of each of `KEEPS`, one row for each of `MARKS` that a line spoke of.
fn put_arrivals(tx: &Transaction, arrivals: &Arrivals) -> rusqlite::Result<()> {
    tx.execute("DELETE FROM event_arrival", [])?;
    for ((a, quiet), (kind, keep, _)) in arrivals.0.iter().zip(&arrivals.1).zip(MARKS) {
        let (kept, filled, stopped) = match a {
            Arrival::Unknown => continue,
            Arrival::NotKept => (false, None, None),
            Arrival::Kept(filled) => (true, *filled, None),
            Arrival::NoLonger(since) => (true, None, Some(*since)),
        };
        tx.execute(
            "INSERT INTO event_arrival (kind, keep, kept, filled, stopped, quiet, quiet_from)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                kind_name(kind),
                names(keep)[0],
                kept,
                filled,
                stopped,
                quiet.lines as i64,
                quiet.from
            ],
        )?;
    }
    Ok(())
}

/// What the lines read say of each of `KEEPS`, as the latest reading left it; nothing is known
/// before any reading. A run no build stores, as long as the bound of its mark or
/// longer, is told as no longer arriving, since its first line: a store is a file a program
/// running as the user can rewrite, and what it says never makes calm.
pub fn arrivals(conn: &Connection) -> rusqlite::Result<Arrivals> {
    let mut arrivals = Arrivals::default();
    let mut stmt = conn.prepare(
        "SELECT kind, keep, kept, filled, stopped, quiet, quiet_from FROM event_arrival",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            (r.get::<_, String>(0)?, r.get::<_, String>(1)?),
            r.get::<_, bool>(2)?,
            (r.get::<_, Option<i64>>(3)?, r.get::<_, Option<i64>>(4)?),
            r.get::<_, i64>(5)?.max(0) as u64,
            r.get::<_, i64>(6)?,
        ))
    })?;
    for row in rows {
        let ((kind, keep), kept, (filled, stopped), lines, from) = row?;
        let at = MARKS
            .iter()
            .position(|(k, m, _)| kind_name(*k) == kind && names(*m) == [keep.as_str()]);
        if let Some(i) = at {
            let quiet = Quiet { lines, from };
            arrivals.0[i] = match (kept, stopped, filled) {
                (false, _, _) => Arrival::NotKept,
                (true, Some(since), _) => Arrival::NoLonger(since),
                (true, None, Some(_)) if lines >= MARKS[i].2 => Arrival::NoLonger(quiet.from),
                (true, None, Some(since)) => {
                    arrivals.1[i] = quiet;
                    Arrival::Kept(Some(since))
                }
                (true, None, None) => Arrival::Kept(None),
            };
        }
    }
    Ok(arrivals)
}

/// Where the last reading left off, as the store holds it.
fn left(tx: &Connection) -> rusqlite::Result<Left> {
    let files = tx
        .prepare("SELECT name, id, inode, head_len, head, offset, ended, gone FROM event_file")?
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                FileAt {
                    id: r.get(1)?,
                    inode: r.get::<_, i64>(2)? as u64,
                    head_len: r.get::<_, i64>(3)? as u64,
                    head: r.get(4)?,
                    offset: r.get::<_, i64>(5)? as u64,
                    ended: r.get(6)?,
                    gone: r.get(7)?,
                },
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let row: Option<(Option<i64>, Option<i64>, Option<String>)> = tx
        .query_row(
            "SELECT last_seq, last_run, counted FROM event_level WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let mut file_seq = [None; FILE_KINDS.len()];
    let mut stmt = tx.prepare("SELECT kind, last_seq FROM event_files")?;
    for row in stmt.query_map([], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?))
    })? {
        let (kind, s) = row?;
        if let Some(k) = FILE_KINDS.iter().position(|f| *f == kind) {
            file_seq[k] = s.map(|s| s as u64);
        }
    }
    let pending: Option<i64> = tx
        .query_row("SELECT pending FROM event_marks WHERE id = 1", [], |r| {
            r.get(0)
        })
        .optional()?;
    Ok(Left {
        files,
        last_seq: row.as_ref().and_then(|r| r.0).map(|s| s as u64),
        file_seq,
        last_run: row.as_ref().and_then(|r| r.1).map(|r| r as u64),
        counted: row.and_then(|r| r.2),
        arrivals: arrivals(tx)?,
        pending: pending.map_or(0, |p| p as u64),
    })
}

/// The level as the latest reading left it, with its counts since the latest full check
/// and over the last day.
pub struct Level {
    pub state: String,
    pub read_at: i64,
    /// The state and the time of the latest reading as the store holds them, which `served`
    /// leaves as they are when it says the level failed.
    pub stored: (String, i64),
    pub written: Option<i64>,
    pub said_by: Option<String>,
    pub said: Option<crate::secrets::Text>,
    pub reason: Option<String>,
    /// The message version of the latest program start read.
    pub version: Option<i64>,
    pub since_check: Tally,
    pub last_day: Tally,
    /// How many program starts matched each rule, by its id, over the last day and the last
    /// week, by the hour of the reading.
    pub matches_last_day: BTreeMap<String, i64>,
    pub matches_last_week: BTreeMap<String, i64>,
    /// Program starts read over the last day, hour by hour.
    pub starts_by_hour: Series,
    /// Program starts read over the last hour, minute by minute.
    pub starts_by_minute: Series,
    /// Events read (program starts plus file events) over the last day, hour by hour.
    pub events_by_hour: Series,
    /// Events read (program starts plus file events) over the last hour, minute by minute.
    pub events_by_minute: Series,
    pub files: Files,
    /// What the lines read say of each of `KEEPS`, as the latest reading left it: nothing is
    /// known before any reading of a collector's lines, or while none is installed.
    pub arrivals: Arrivals,
    /// The cap of the log in bytes, or why it could not be read, as the latest reading of an
    /// installed collector found it; `None` before any such reading, or while none is installed.
    pub cap: Option<Result<u64, String>>,
}

/// Whether one kind of file event is counted as collected, and why not.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KindCollected {
    pub collected: bool,
    pub why: Option<String>,
}

/// File events, as the latest reading left them.
#[derive(Debug, Default)]
pub struct Files {
    /// The collector installed here is established to record files created and renamed.
    pub collected: bool,
    /// Why not, in the program's words; `None` when collected or before any reading of them.
    pub why: Option<String>,
    /// Whether each kind in `FILE_KINDS` is collected, and why not.
    pub kinds: [KindCollected; FILE_KINDS.len()],
    pub since_check: FileTally,
    pub last_day: FileTally,
}

impl Files {
    /// The bitmask of kinds in `FILE_KINDS` established as collected.
    pub fn collected_mask(&self) -> FileKinds {
        self.kinds
            .iter()
            .enumerate()
            .filter(|(_, k)| k.collected)
            .fold(0, |mask, (i, _)| mask | (1 << i))
    }

    /// A `Files` with every kind in `FILE_KINDS` collected (or none), for tests.
    #[cfg(test)]
    pub fn with_collected(collected: bool) -> Self {
        Self {
            collected,
            kinds: std::array::from_fn(|_| KindCollected {
                collected,
                why: None,
            }),
            ..Self::default()
        }
    }
}

impl Level {
    /// Since when file events are not seen while the store says the level runs: the collector
    /// installed records less than this build reads. Decided by the store's state, so a failed
    /// reading by the watcher (`served`) never hides it.
    pub fn files_not_collected(&self) -> Option<i64> {
        (self.stored.0 == RUNNING && !self.files.collected).then_some(self.stored.1)
    }

    /// The file event kinds beyond `create` and `rename` not recorded here while the collector
    /// runs, with why in the program's words, in their order.
    pub fn kinds_not_collected(&self) -> Vec<(&'static str, String)> {
        if self.state != RUNNING {
            return Vec::new();
        }
        FILE_KINDS
            .iter()
            .enumerate()
            .skip(2)
            .filter(|(i, _)| !self.files.kinds[*i].collected)
            .map(|(i, kind)| {
                let reason = self.files.kinds[i]
                    .why
                    .clone()
                    .unwrap_or_else(|| KIND_NOT_COLLECTED.to_string());
                (*kind, reason)
            })
            .collect()
    }

    /// The rules for file events watch: the level runs and its collector records file events.
    pub fn files_watched(&self) -> bool {
        self.state == RUNNING && self.files.collected
    }

    /// What of `KEEPS` does not arrive: a rule that reads it does not watch.
    pub fn not_arriving(&self) -> Keeps {
        self.arrivals.not_arriving()
    }

    /// Every file event the log held over the last day was read: none lost, none that could
    /// not be made out, no line unreadable and no file deleted before it was read.
    pub fn files_whole(&self) -> bool {
        self.files.last_day.gaps().is_empty() && self.last_day.shared_whole()
    }

    /// A program start, or a file event where they are collected, was lost, could not be read
    /// or was deleted before it was read, in a reading the store received since the latest
    /// finished full check, its own reading included, or in any reading kept when none has
    /// finished (`Since::Check`). That check read again everything installed and every place
    /// where something is set to run, so a loss read before it is behind it. While this holds
    /// of a running level, this Mac is watched in part, lines that could not be read included;
    /// `rules.judged` keeps its own span, the last day. A file the size cap deleted after it was
    /// read to its end is no loss (`Tally::gaps`).
    pub fn lost_since_check(&self) -> bool {
        !self.since_check.whole()
            || (self.files_watched() && !self.files.since_check.gaps().is_empty())
    }
}

/// Which events the level records now, and so which rules evaluated in full watch: those for
/// program starts while it runs, those for file events while it runs and its collector
/// records them, and of those only the ones that read nothing which does not arrive. The one
/// predicate of a rule watching now: the status counts and names by it
/// (`status::rules_now`), and the pages draw what the status names.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Watching {
    pub starts: bool,
    /// Which kinds in `FILE_KINDS` are collected while the level runs.
    pub files: FileKinds,
    /// What of `KEEPS` does not arrive while the level runs.
    pub missing: Keeps,
}

impl Watching {
    /// As the level's latest reading left it.
    pub fn of(level: Option<&Level>) -> Watching {
        let running = level.filter(|l| l.state == RUNNING);
        Watching {
            starts: running.is_some(),
            files: running.map_or(0, |l| l.files.collected_mask()),
            missing: running.map_or(0, Level::not_arriving),
        }
    }

    /// Whether this rule watches now: evaluated in full, about events the level records, and
    /// reading nothing that does not arrive.
    pub fn watches(self, l: &crate::sigma::Loaded) -> bool {
        l.placement == crate::sigma::Placement::Evaluated
            && !l.silenced_by(self.missing)
            && match l.kind {
                Some(crate::sigma::Kind::Process) => self.starts,
                Some(crate::sigma::Kind::File) => {
                    self.starts && l.file_kinds != 0 && (l.file_kinds & !self.files == 0)
                }
                None => false,
            }
    }
}

/// How many hours the series by hour counts: the last day.
pub const HOURS: usize = 24;
/// How many minutes the series by minute counts: the last hour.
pub const MINUTES: usize = 60;
const MINUTE: i64 = 60;

/// Program starts read over a span, step by step, for a drawing: counts oldest first, each
/// `step` seconds, the last ending at `ends_at`, the time it was asked at. A reading is
/// counted in the step it was made in; one stamped later than `ends_at`, by a clock set back,
/// is in the last step.
///
/// By the hour (`starts_by_hour`), the counts add up to `last_day.starts`: the first hour also
/// holds the readings at the very start of the day. By the minute (`starts_by_minute`), they
/// hold exactly the readings of the last hour by the hour, so the two series never disagree:
/// the minutes add up to the last hour.
#[derive(Debug, Default, PartialEq)]
pub struct Series {
    pub ends_at: i64,
    pub step: i64,
    pub counts: Vec<i64>,
}

/// Program starts and all events (program starts plus file events) read hour by hour over the day
/// before `now`, see `Series`.
fn by_hour(conn: &Connection, now: i64) -> rusqlite::Result<(Series, Series)> {
    series_pair(conn, now, HOUR, HOURS, now - DAY)
}

/// Program starts and all events (program starts plus file events) read minute by minute over the
/// hour before `now`, see `Series`: the readings less than an hour old, which are the last hour's
/// by the hour.
fn by_minute(conn: &Connection, now: i64) -> rusqlite::Result<(Series, Series)> {
    series_pair(conn, now, MINUTE, MINUTES, now - HOUR + 1)
}

/// Program starts and all events read since `from`, in `n` steps of `step` seconds ending at
/// `now`.
fn series_pair(
    conn: &Connection,
    now: i64,
    step: i64,
    n: usize,
    from: i64,
) -> rusqlite::Result<(Series, Series)> {
    let mut starts = vec![0; n];
    let mut events = vec![0; n];
    let last = n as i64 - 1;
    let mut stmt = conn.prepare(
        "SELECT MIN(MAX((?1 - at) / ?2, 0), ?3), SUM(starts), SUM(starts + files)
         FROM event_count WHERE at >= ?4 GROUP BY 1",
    )?;
    for row in stmt.query_map(params![now, step, last, from], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })? {
        let (ago, s, e) = row?;
        let at = (last - ago) as usize;
        starts[at] = s;
        events[at] = e;
    }
    Ok((
        Series {
            ends_at: now,
            step,
            counts: starts,
        },
        Series {
            ends_at: now,
            step,
            counts: events,
        },
    ))
}

/// The level, or `None` before any reading of it.
pub fn level(conn: &Connection, now: i64) -> rusqlite::Result<Option<Level>> {
    let row = conn
        .query_row(
            "SELECT state, read_at, written, said_by, said, reason, version
             FROM event_level WHERE id = 1",
            [],
            |r| {
                Ok((
                    (r.get::<_, String>(0)?, r.get::<_, i64>(1)?),
                    r.get::<_, Option<i64>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                ))
            },
        )
        .optional()?;
    let Some(((state, read_at), written, said_by, said, reason, version)) = row else {
        return Ok(None);
    };
    // Every reading written after the latest finished full check began counts as since it, its
    // own included; every one when none has finished.
    let check = check_seq(conn)?.unwrap_or(0);
    let kinds = collected(conn)?;
    let collected = kinds[0].collected && kinds[1].collected;
    let why = if collected {
        None
    } else if !kinds[0].collected {
        kinds[0].why.clone()
    } else {
        kinds[1].why.clone()
    };
    let since_check = tally_since(conn, Since::Check(check))?;
    let last_day = tally_since(conn, Since::At(now - DAY))?;
    let files = Files {
        collected,
        why,
        kinds,
        since_check: since_check.1,
        last_day: last_day.1,
    };
    let (starts_by_hour, events_by_hour) = by_hour(conn, now)?;
    let (starts_by_minute, events_by_minute) = by_minute(conn, now)?;
    Ok(Some(Level {
        files,
        arrivals: arrivals(conn)?,
        cap: cap(conn)?,
        stored: (state.clone(), read_at),
        state,
        read_at,
        written,
        said_by,
        said: said.map(|s| crate::secrets::Kept::Said.read(&s)),
        reason,
        version,
        since_check: since_check.0,
        last_day: last_day.0,
        matches_last_day: matches_since(conn, now - DAY)?,
        matches_last_week: matches_since(conn, now - KEEP_MATCHES)?,
        starts_by_hour,
        starts_by_minute,
        events_by_hour,
        events_by_minute,
    }))
}

/// The level as `immunity status` serves it at `now`: as its latest reading left it, and failed
/// while the store says it runs and the watcher's latest reading of it failed. `failed` is what
/// has failed in the watcher (`watch::failures`), of the answer's one reading of its lock file.
/// `None` before any reading of the level.
pub fn served(
    conn: &Connection,
    failed: &[crate::watch::Failure],
    now: i64,
) -> rusqlite::Result<Option<Level>> {
    let mut level = level(conn, now)?;
    if let Some(f) = failed.iter().find(|f| f.what == crate::watch::EVENTS)
        && let Some(l) = level.as_mut().filter(|l| l.state == RUNNING)
    {
        l.state = FAILED.into();
        l.read_at = f.at;
        l.reason = Some(f.detail.clone());
    }
    Ok(level)
}

/// The latest readings as `served` says them: while the level is served failed, that failed
/// reading stands for this Mac's reading of program starts, in place of the store's row, or
/// beside the rest when the store has none. So `covered::not_covered` names it once, among the
/// readings that failed. A stored row that failed already says it with its own reason and is
/// kept as it is. `this` is this Mac; before the store knows it, the row of program starts is
/// taken as its own, and with no row there is no scope to name the failure under, so the level
/// and the headline alone say it.
pub fn served_readings<'a>(
    level: Option<&Level>,
    latest: &'a [crate::store::Latest],
    this: Option<&str>,
) -> std::borrow::Cow<'a, [crate::store::Latest]> {
    let kept = std::borrow::Cow::Borrowed(latest);
    let Some(l) = level.filter(|l| l.state == FAILED) else {
        return kept;
    };
    let mine = |r: &&crate::store::Latest| {
        r.reader == READER && r.kind == KIND && this.is_none_or(|t| r.scope == t)
    };
    let stored = latest.iter().find(mine);
    let failed = Cause::Failed.literal();
    let Some(scope) = this.or(stored.map(|r| r.scope.as_str())) else {
        return kept;
    };
    if stored.is_some_and(|r| r.cause.as_deref() == Some(failed)) {
        return kept;
    }
    let said = crate::store::Latest {
        reader: READER.into(),
        scope: scope.into(),
        kind: KIND.into(),
        completeness: "none".into(),
        reason: l.reason.clone(),
        cause: Some(failed.into()),
        at: l.read_at,
        last_full: stored.and_then(|r| r.last_full),
        ..Default::default()
    };
    let others = latest.iter().filter(|r| !mine(r)).cloned();
    std::borrow::Cow::Owned(others.chain([said]).collect())
}

/// The cap of the log, as the latest reading left it.
fn cap(conn: &Connection) -> rusqlite::Result<Option<Result<u64, String>>> {
    let row: Option<(Option<i64>, Option<String>)> = conn
        .query_row("SELECT bytes, why FROM event_cap WHERE id = 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    Ok(row.map(|(bytes, why)| match bytes {
        Some(b) => Ok(b as u64),
        None => Err(why.unwrap_or_default()),
    }))
}

/// A cap in a person's words: whole GiB when it is, else bytes.
pub fn cap_words(bytes: u64) -> String {
    const GIB: u64 = 1 << 30;
    if bytes.is_multiple_of(GIB) {
        format!("{} GiB", bytes / GIB)
    } else {
        format!("{bytes} bytes")
    }
}

/// How many program starts matched each rule in readings from the hour that holds `from` on.
fn matches_since(conn: &Connection, from: i64) -> rusqlite::Result<BTreeMap<String, i64>> {
    conn.prepare("SELECT rule, SUM(matches) FROM rule_match WHERE hour >= ?1 GROUP BY rule")?
        .query_map([from / HOUR], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect()
}

/// Which readings a span counts.
#[derive(Clone, Copy)]
enum Since {
    /// Those stamped at or after a time: the last day.
    At(i64),
    /// Those begun at or after a journal sequence number, a full check's `run_started`
    /// (`check_seq`): the check commits it before it reads the log, every write of the store
    /// holds SQLite's write lock, and a row takes its `journal_seq` in the transaction that
    /// begins it and is added to only while no full check started after that (`put_counts`).
    /// So the check's own reading and every later one are in rows at or above it and every
    /// earlier one in rows below, whatever their stamps say.
    Check(i64),
}

impl Since {
    /// The condition on the rows, with its one parameter.
    fn rows(self) -> (&'static str, i64) {
        match self {
            Since::At(from) => ("at >= ?1", from),
            Since::Check(seq) => ("journal_seq >= ?1", seq),
        }
    }
}

/// The journal sequence number of the `run_started` of the latest finished full check, `None`
/// when none has finished. One that left no start is 0, so every reading counts as since it.
fn check_seq(conn: &Connection) -> rusqlite::Result<Option<i64>> {
    let Some(check) = crate::status::latest_check(conn)? else {
        return Ok(None);
    };
    conn.query_row(
        "SELECT COALESCE(MIN(seq), 0) FROM journal WHERE entry = 'run_started' AND run_id = ?1",
        [&check.id],
        |r| r.get(0),
    )
    .map(Some)
}

/// The journal sequence number from which counts are kept whatever their age: the start of the
/// latest finished full check, or of a check started after it that has not finished, whichever
/// is earlier, since such a check counts what came after its start once it finishes. `None`
/// when no check has started.
fn spared_from(conn: &Connection) -> rusqlite::Result<Option<i64>> {
    let finished = check_seq(conn)?;
    let open: Option<i64> = conn.query_row(
        "SELECT MIN(s.seq) FROM journal s
         WHERE s.entry = 'run_started' AND s.seq >= ?1
           AND NOT EXISTS (SELECT 1 FROM journal f
                           WHERE f.entry = 'run_finished' AND f.run_id = s.run_id)",
        [finished.unwrap_or(0)],
        |r| r.get(0),
    )?;
    Ok(finished.into_iter().chain(open).min())
}

/// The counts of every row of `event_count` `since` counts.
fn tally_since(conn: &Connection, since: Since) -> rusqlite::Result<(Tally, FileTally)> {
    let (rows, at) = since.rows();
    let sums: Vec<String> = (TOTAL_COLUMNS[..COUNTS].iter())
        .map(|c| format!("COALESCE(SUM({c}), 0)"))
        .collect();
    conn.query_row(
        &format!("SELECT {} FROM event_count WHERE {rows}", sums.join(", ")),
        [at],
        |r| {
            let mut n = [0; COUNTS];
            for (i, v) in n.iter_mut().enumerate() {
                *v = r.get(i)?;
            }
            Ok(tallies(&n))
        },
    )
}

/// What this level cannot see on this Mac: `CANNOT_SEE`, and any kind of file event the
/// collector installed here does not record.
pub fn cannot_see(l: &Level) -> Vec<&'static str> {
    let mut said = CANNOT_SEE.to_vec();
    if !l.files.collected {
        said.push(FILES_NOT_SEEN);
    }
    if !l.files.kinds[2].collected {
        said.push(EXTATTR_NOT_SEEN);
    }
    if !l.files.kinds[3].collected {
        said.push(GATEKEEPER_NOT_SEEN);
    }
    said
}

/// `event_level` of the contract's `Status`. What `eslogger` or the scripts printed, and why a
/// reading failed, are text from a source, each in its own field, whole.
pub fn message(l: &Level) -> crate::contract::v1::EventLevel {
    use crate::contract::{v1, value_of};
    let n = |x: i64| u64::try_from(x).unwrap_or(0);
    let span = |f: fn(&Tally) -> i64| v1::Span {
        since_check: n(f(&l.since_check)),
        last_day: n(f(&l.last_day)),
    };
    let files = |f: fn(&FileTally) -> i64| v1::Span {
        since_check: n(f(&l.files.since_check)),
        last_day: n(f(&l.files.last_day)),
    };
    let series = |s: &Series| v1::Series {
        ends_at: s.ends_at,
        step_seconds: n(s.step),
        counts: s.counts.iter().map(|c| n(*c)).collect(),
    };
    let said = words(l);
    v1::EventLevel {
        state: value_of::<v1::CollectorState>(&l.state),
        level: LEVEL.to_string(),
        read_at: l.read_at,
        written_at: l.written,
        program_starts: Some(span(|t| t.starts)),
        lost: Some(span(|t| t.lost)),
        unknown_losses: Some(span(|t| t.unknown_gaps)),
        unreadable_lines: Some(span(|t| t.unreadable)),
        other_messages: Some(span(|t| t.other)),
        files_removed_by_cap: Some(span(|t| t.removed_cap)),
        files_removed_unread: Some(span(|t| t.removed_unread)),
        message_version: l.version,
        said_by: l.said_by.clone(),
        // Read cut (`level`), as every reader of it reads it.
        said_text: l.said.as_ref().map(crate::secrets::Text::said),
        // Why the reading failed, which can repeat what the system said: cut, as `said_text`.
        reason_text: l.reason.as_deref().map(crate::secrets::said),
        silent_after_seconds: n(SILENT_AFTER),
        cannot_see: cannot_see(l).into_iter().map(str::to_string).collect(),
        not_kept: l.arrivals.named(Arrival::NotKept),
        kept_never_filled: l.arrivals.named(Arrival::Kept(None)),
        not_yet_known: l.arrivals.named(Arrival::Unknown),
        arriving: l.arrivals.arriving(),
        file_events: Some({
            let mut kinds = Vec::new();
            let mut kinds_not_collected = Vec::new();
            for (i, kind) in FILE_KINDS.iter().enumerate() {
                if l.files.kinds[i].collected {
                    kinds.push((*kind).to_string());
                } else {
                    let reason = if l.state == NOT_INSTALLED {
                        "the event level is not installed".to_string()
                    } else {
                        l.files.kinds[i]
                            .why
                            .clone()
                            .unwrap_or_else(|| missing_kind_why(i).to_string())
                    };
                    kinds_not_collected.push(v1::FileKindNotCollected {
                        kind: (*kind).to_string(),
                        reason,
                    });
                }
            }
            v1::FileEvents {
                collected: l.files.collected,
                not_collected_reason: l.files.why.clone().filter(|_| !l.files.collected),
                kinds,
                events: Some(files(|f| f.files)),
                lost: Some(files(|f| f.lost)),
                unknown_losses: Some(files(|f| f.unknown_gaps)),
                unreadable_events: Some(files(|f| f.unreadable)),
                kinds_not_collected,
            }
        }),
        program_starts_by_hour: Some(series(&l.starts_by_hour)),
        program_starts_by_minute: Some(series(&l.starts_by_minute)),
        events_by_hour: Some(series(&l.events_by_hour)),
        events_by_minute: Some(series(&l.events_by_minute)),
        in_words: Some(v1::EventLevelWords {
            state: said.state.to_string(),
            notes: said.notes.clone(),
            caveats: said
                .caveats
                .iter()
                .map(|c| v1::Caveat {
                    kind: c.kind.to_string(),
                    short: c.short.clone(),
                })
                .collect(),
        }),
        log_cap_bytes: l.cap.as_ref().and_then(|c| c.as_ref().ok().copied()),
        log_cap_reason_text: l
            .cap
            .as_ref()
            .and_then(|c| c.as_ref().err().map(|why| crate::secrets::said(why))),
        no_longer_arriving: l.arrivals.no_longer(),
        ..Default::default()
    }
}

/// `program_starts_by_minute`, in the status and in what a watcher says after a reading.
pub fn minutes(s: &Series) -> Value {
    json!({
        "ends_at": crate::view::iso(s.ends_at),
        "minute_seconds": MINUTE,
        "counts": s.counts,
        "last_hour": s.counts.iter().sum::<i64>(),
    })
}

/// `in_words`, see `Said`.
pub fn in_words(said: &Said) -> Value {
    json!({
        "state": said.state,
        "notes": said.notes,
        "caveats": said.caveats.iter().map(|c| json!({ "kind": c.kind, "short": c.short })).collect::<Vec<_>>(),
    })
}

/// The level for a person: a short state, the count of program starts while it records them,
/// and each caveat as a short sentence of its own, so that a surface shows the state at a
/// glance and the caveats under it, quieter, or folded. The page's row, `immunity status` and
/// anything else that tells the level take these words. None names `eslogger`: a person reads
/// "the collector".
pub struct Said {
    pub state: &'static str,
    pub notes: Vec<String>,
    /// The same caveats, one for each note while the level records program starts, each with
    /// a stable name and a few words: for a row that has room for a mark and not a sentence.
    pub caveats: Vec<Caveat>,
}

/// A caveat in a few words, "2 restarts", "12 lost"; `kind` is a stable name.
#[derive(Debug, PartialEq)]
pub struct Caveat {
    pub kind: &'static str,
    pub short: String,
}

/// How many times, as a person says it: once, twice, then a number.
fn how_often(n: i64) -> String {
    match n {
        1 => "once".to_string(),
        2 => "twice".to_string(),
        n => crate::view::counted(n, "time", "times"),
    }
}

/// The level in words, see `Said`. A restart of the collector is counted only after a start
/// it continued from (`count_seq`), so installing the level is never one; each restart after
/// that is a short moment in which program starts were not seen, and is said so, neither
/// hidden nor made more of.
pub fn words(l: &Level) -> Said {
    let mut said = state_words(l);
    // An earlier collector keeps less than this version reads, as its latest lines show: said
    // in every state it is installed in, and as a caveat while it records.
    let missing = l.arrivals.keeps(|a| a == Arrival::NotKept);
    if missing != 0 {
        let what: Vec<&str> = of(missing).map(|(_, words)| *words).collect();
        let list = match what.split_last() {
            Some((last, [])) => last.to_string(),
            Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
            None => String::new(),
        };
        said.notes.push(format!(
            "The collector installed here is an earlier one and does not keep {list}; installing the event level again adds {}.",
            if what.len() == 1 { "it" } else { "them" }
        ));
        if l.state == RUNNING {
            said.caveats.push(Caveat {
                kind: "earlier_collector",
                short: "reinstall needed".to_string(),
            });
        }
    }
    said
}

/// The level's state in words, before what its collector does not keep.
fn state_words(l: &Level) -> Said {
    let counted = crate::view::counted;
    let not_seen = |state: &'static str, why: String| Said {
        state,
        notes: vec![why],
        caveats: Vec::new(),
    };
    match l.state.as_str() {
        RUNNING => {
            let d = &l.last_day;
            let mut notes = Vec::new();
            let mut caveats = Vec::new();
            let mut short = |kind, n, one, many| {
                caveats.push(Caveat {
                    kind,
                    short: counted(n, one, many),
                })
            };
            if d.unknown_gaps > 0 {
                short("restarts", d.unknown_gaps, "restart", "restarts");
                notes.push(format!(
                    "The collector restarted or fell behind {}; program starts in {} were not seen.",
                    how_often(d.unknown_gaps),
                    if d.unknown_gaps == 1 {
                        "that moment"
                    } else {
                        "those moments"
                    }
                ));
            }
            if d.lost > 0 {
                short("lost", d.lost, "lost", "lost");
                notes.push(format!(
                    "{} missed because the collector fell behind.",
                    counted(d.lost, "program start was", "program starts were")
                ));
            }
            if d.unreadable > 0 {
                short(
                    "unreadable",
                    d.unreadable,
                    "unreadable line",
                    "unreadable lines",
                );
                notes.push(format!(
                    "{} of the log could not be read.",
                    counted(d.unreadable, "line", "lines")
                ));
            }
            if d.removed_cap > 0 {
                short(
                    "deleted_early",
                    d.removed_cap,
                    "file deleted early",
                    "files deleted early",
                );
                notes.push(format!(
                    "{} deleted early to keep the log under its size limit{}.",
                    counted(
                        d.removed_cap,
                        "file of the log was",
                        "files of the log were"
                    ),
                    match &l.cap {
                        Some(Ok(bytes)) => format!(" of {}", cap_words(*bytes)),
                        _ => String::new(),
                    }
                ));
            }
            if d.removed_unread > 0 {
                short(
                    "deleted_unread",
                    d.removed_unread,
                    "file deleted unread",
                    "files deleted unread",
                );
                notes.push(format!(
                    "{} deleted before they were read.",
                    counted(
                        d.removed_unread,
                        "file of the log was",
                        "files of the log were"
                    )
                ));
            }
            Said {
                state: "on",
                notes,
                caveats,
            }
        }
        NOT_INSTALLED => not_seen(
            "not installed",
            "Events are not seen until it is installed.".to_string(),
        ),
        REFUSED => not_seen(
            "refused by macOS",
            "macOS does not give the collector Full Disk Access, so events are not seen."
                .to_string(),
        ),
        FAILING => not_seen(
            "stopped by an error",
            "The collector reported an error, so events are not seen.".to_string(),
        ),
        SILENT => not_seen(
            "silent",
            format!(
                "Nothing has been recorded {}, so events are not seen.",
                l.written
                    .map_or("since it was installed".to_string(), |t| format!(
                        "since {}",
                        crate::view::utc(t)
                    ))
            ),
        ),
        _ => not_seen(
            "cannot be read",
            "Its log could not be read, so events are not seen.".to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    mod batch;
    mod evidence;
    mod join;
    mod let_go;
    mod own_daemons;
    mod run_boundary;
    mod sequences;
    mod steps;

    #[test]
    fn the_cap_reported_is_the_one_tidy_sh_takes_and_is_said_in_gib_or_in_bytes_never_rounded() {
        // tidy.sh takes its cap as at most 16 digits without a leading zero, of at least 1 GiB,
        // and refuses anything else, so the status reports a cap only where tidy.sh has one: no
        // zero, no sign, no leading zero, nothing its arithmetic would wrap.
        for (text, read) in [
            ("2147483648", Some(2147483648)),
            ("1073741824", Some(1073741824)),
            ("1073741823", None),
            ("01073741824", None),
            ("0", None),
            ("00", None),
            ("9999999999999999", Some(9999999999999999)),
            ("10000000000000000", None),
            ("+2147483648", None),
            ("-1", None),
            ("2G", None),
            ("", None),
            ("99999999999999999999", None),
        ] {
            assert_eq!(bytes_of(text), read, "{text}");
        }
        assert_eq!(cap_words(2147483648), "2 GiB");
        assert_eq!(cap_words(1073741825), "1073741825 bytes");
    }

    #[test]
    fn the_cap_is_read_from_the_tidy_job_s_launch_daemon_and_one_not_there_unparsed_or_without_a_fourth_argument_is_no_cap()
     {
        // The cap is the fourth argument of the installed daemon, in either form macOS writes a
        // property list in. A daemon not there is the tidy job not installed; one that is not a
        // property list, or holds no fourth argument tidy.sh takes, is a failed reading.
        let dir = crate::common::Scratch::new("events-cap");
        let plist = dir.join(TIDY_PLIST);
        std::fs::create_dir_all(plist.parent().unwrap()).unwrap();
        assert_eq!(log_cap(&dir), Err(NO_TIDY.to_string()));
        let shipped =
            include_str!("../scripts/event-level/ai.nuanu.immunity.core.event-tidy.plist");
        std::fs::write(&plist, shipped).unwrap();
        assert_eq!(log_cap(&dir), Ok(2147483648));
        let other = shipped.replace("2147483648", "5368709120");
        std::fs::write(&plist, crate::plist::binary_of(other.as_bytes())).unwrap();
        assert_eq!(log_cap(&dir), Ok(5368709120));
        let failed = "the cap of the event level's log could not be read: ";
        let fourth = format!(
            "{failed}its fourth argument is not a cap tidy.sh takes, a whole number of bytes of at least 1 GiB"
        );
        for (text, why) in [
            (
                "not a property list".to_string(),
                format!("{failed}{}", crate::plist::NOT_A_PLIST),
            ),
            (
                shipped.replace("<string>2147483648</string>", ""),
                fourth.clone(),
            ),
            (
                shipped.replace("ProgramArguments", "Arguments"),
                fourth.clone(),
            ),
            (shipped.replace("2147483648", "53687091x0"), fourth),
        ] {
            std::fs::write(&plist, &text).unwrap();
            assert_eq!(log_cap(&dir), Err(why), "{text}");
        }
    }

    #[test]
    fn only_a_file_named_as_a_collector_names_one_is_a_log_file_and_names_sort_as_written() {
        // A file in the log folder is the collector's only in an exact form a collector writes,
        // of a real date and time; any other is never read, and a place can name no other. An
        // earlier collector's files, named by the hour, come before a later one's, and a later
        // one's go by run, then by start.
        let old = key_of("exec-20261004T00.jsonl").unwrap();
        assert_eq!(
            old,
            Key {
                run: 0,
                at: 2026100400
            }
        );
        assert_eq!(
            key_of("exec-20261231T23.jsonl"),
            Some(Key {
                run: 0,
                at: 2026123123
            })
        );
        let new = "exec-20261004T093012-20261004T090000.jsonl";
        let k = key_of(new).unwrap();
        assert_eq!(
            k,
            Key {
                run: 20261004093012,
                at: 20261004090000
            }
        );
        let later_in_run = key_of("exec-20261004T093012-20261004T094511.jsonl").unwrap();
        let next_run = key_of("exec-20261004T100002-20261004T100000.jsonl").unwrap();
        let leap = key_of("exec-20261231T235960-20261231T235960.jsonl").unwrap();
        assert!(old < k && k < later_in_run && later_in_run < next_run && next_run < leap);
        for bad in [
            "exec-20261004T24.jsonl",
            "exec-20261304T00.jsonl",
            "exec-20260004T00.jsonl",
            "exec-20261000T00.jsonl",
            "exec-20261032T00.jsonl",
            "exec-2026100T00.jsonl",
            "exec-202610040T00.jsonl",
            "exec-20261004X00.jsonl",
            "exec-20261004T00.jsonl.bak",
            "exec-20261004T00.json",
            "Exec-20261004T00.jsonl",
            "exec-zz.jsonl",
            "exec-2026100\u{0663}T00.jsonl",
            "exec-../../x.jsonl",
            "exec-20261004T093012-20261004T096000.jsonl",
            "exec-20261004T093012-20261004T090061.jsonl",
            "exec-20261004T243012-20261004T090000.jsonl",
            "exec-20261004T093012_20261004T090000.jsonl",
            "exec-20261004T093012-20261004T09000.jsonl",
            "exec-20261004T093012-20261004X090000.jsonl",
            "exec-20261004T093012-20261004T090000-.jsonl",
            "exec-20261004T09301-220261004T090000.jsonl",
        ] {
            assert_eq!(key_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn an_event_s_time_is_read_to_the_nanosecond_as_eslogger_writes_it_and_no_other_form_is_guessed()
     {
        // The log gives RFC 3339 in UTC with a fraction of a second; a form it does not write
        // is left absent rather than read as some other time.
        assert_eq!(
            instant("2026-10-04T00:00:02.000002Z"),
            Some((1_791_072_002, 2_000))
        );
        assert_eq!(instant("2026-10-04T00:00:02Z"), Some((1_791_072_002, 0)));
        assert_eq!(
            instant("1970-01-01T00:00:00.123456789Z"),
            Some((0, 123_456_789))
        );
        assert_eq!(
            instant("2026-10-04T00:00:02.5Z"),
            Some((1_791_072_002, 500_000_000))
        );
        for bad in [
            "2026-10-04T00:00:02.0000000001Z",
            "2026-10-04T00:00:02.Z",
            "2026-10-04T00:00:02.00a002Z",
            "2026-10-04T00:00:02+03:00",
            "2026-10-04T00:00:02",
            "2026-10-04 00:00:02Z",
            "2026-10-04T00:00:2xZ",
            "2026-10-04T00:00:2\0Z",
            "2026-13-04T00:00:02Z",
            "",
        ] {
            assert_eq!(instant(bad), None, "{bad}");
        }
    }

    /// An `exec` message as the filter writes it from eslogger's message version 10, with
    /// invented content.
    fn exec(seq: u64, token: &str) -> String {
        format!(
            r#"{{"schema_version":1,"version":10,"seq_num":{seq},"global_seq_num":{seq},"time":"2026-10-04T00:00:02.000002Z","process":{{"executable":{{"path":"/bin/zsh"}}}},"event":{{"exec":{{"args":["git","status","--short"],"cwd":{{"path":"/Users/example/dev/site"}},"target":{{"executable":{{"path":"/usr/bin/git"}},"audit_token":{token},"ppid":401,"signing_id":"com.apple.git","team_id":null,"is_platform_binary":true}}}}}}}}"#
        )
    }

    const OBJECT: &str = r#"{"pid":402,"euid":501}"#;
    const LIST: &str = "[501,501,20,501,20,402,100001,9002]";

    #[test]
    fn an_audit_token_is_read_as_an_object_and_as_the_eight_words_of_audit_token_t() {
        // Between builds eslogger has written the same field in both forms; reading one alone
        // would fail every reading on a Mac that writes the other.
        for token in [OBJECT, LIST] {
            let Ok(Line::Exec {
                seq: 7,
                version: Some(10),
                start: s,
            }) = line(exec(7, token).as_bytes())
            else {
                panic!("{token}");
            };
            assert_eq!(s.pid, 402);
            assert_eq!(s.user_id, Some(501));
            assert_eq!(s.parent_pid, Some(401));
            assert_eq!(s.executable, "/usr/bin/git");
            assert_eq!(s.args, ["git", "status", "--short"]);
            assert_eq!(s.parent_executable.as_deref(), Some("/bin/zsh"));
            assert_eq!(
                s.working_directory.as_deref(),
                Some("/Users/example/dev/site")
            );
            assert_eq!(s.signing_id.as_deref(), Some("com.apple.git"));
            assert_eq!(s.team_id, None);
            assert_eq!(s.platform_binary, Some(true));
            assert_eq!(s.timestamp, "2026-10-04T00:00:02.000002Z");
        }
        // A list of another length is not a token: the format changed.
        let short = exec(7, "[501,501,20,501,20,402,100001]");
        let said = line(short.as_bytes()).unwrap_err();
        assert!(said.contains("event.exec.target.audit_token"), "{said}");
    }

    /// An `exec` line as the filter writes it now, which keeps who each process is: `before` is
    /// the process before the `exec`, `parent` the parent's audit token, `script` the script.
    fn kept_exec(before: &str, target: &str, parent: &str, script: &str) -> String {
        format!(
            r#"{{"schema_version":1,"version":10,"seq_num":7,"global_seq_num":7,"time":"2026-10-04T00:00:02.000002Z","process":{{"executable":{{"path":"/bin/zsh"}},{before},"codesigning_flags":570522385}},"event":{{"exec":{{"args":["sh","run.sh"],"cwd":{{"path":"/Users/example"}},"script":{script},"target":{{"executable":{{"path":"/bin/sh"}},"audit_token":{target},"start_time":"2026-10-04T00:00:01.900000Z","parent_audit_token":{parent},"ppid":401,"signing_id":"com.apple.sh","team_id":null,"is_platform_binary":true,"codesigning_flags":570522304}}}}}}}}"#
        )
    }

    fn start_of(text: &str) -> ProcessStart {
        match line(text.as_bytes()) {
            Ok(Line::Exec { start, .. }) => *start,
            other => panic!("{other:?}: {text}"),
        }
    }

    #[test]
    fn who_each_process_of_a_start_is_read_from_either_shape_and_a_shape_nobody_expects_is_absent()
    {
        // A pid is reused; with its version and start time it names one process. The reader
        // takes the audit token of the process before the `exec`, of the program started and of
        // the parent in both shapes eslogger has written, and the script. A shape it does not
        // know leaves that part absent and the start read: only the started program's pid is
        // needed, and it is the one part whose absence fails a reading.
        let before = r#""audit_token":{"pid":402,"pidversion":9401},"start_time":"2026-10-04T00:00:01.900000Z""#;
        let s = start_of(&kept_exec(
            before,
            r#"{"pid":402,"euid":501,"pidversion":9402}"#,
            r#"{"pid":401,"pidversion":9300}"#,
            r#"{"path":"/Users/example/run.sh"}"#,
        ));
        let at = Some("2026-10-04T00:00:01.900000Z".to_string());
        assert_eq!(
            (s.pid, s.who.pid_version, s.who.started.clone(), s.user_id),
            (402, Some(9402), at.clone(), Some(501))
        );
        assert_eq!(
            s.who.instigator,
            Identity {
                pid: Some(402),
                pid_version: Some(9401),
                started: at.clone(),
                ..Identity::default()
            }
        );
        assert_eq!(
            s.who.parent,
            Identity {
                pid: Some(401),
                pid_version: Some(9300),
                started: None,
                ..Identity::default()
            }
        );
        assert_eq!(s.who.script.as_deref(), Some("/Users/example/run.sh"));
        assert_eq!(
            (s.who.codesigning_flags, s.who.instigator_codesigning_flags),
            (Some(570522304), Some(570522385))
        );
        assert_eq!(s.kept, ALL_KEPT);
        // The eight words of audit_token_t, for each of the three.
        let s = start_of(&kept_exec(
            r#""audit_token":[501,501,20,501,20,402,100001,9401],"start_time":null"#,
            "[501,501,20,501,20,402,100001,9402]",
            "[501,501,20,501,20,401,100001,9300]",
            "null",
        ));
        assert_eq!(
            (s.pid, s.who.pid_version, s.user_id),
            (402, Some(9402), Some(501))
        );
        assert_eq!(
            (
                s.who.instigator.pid,
                s.who.instigator.pid_version,
                s.who.instigator.started
            ),
            (Some(402), Some(9401), None)
        );
        assert_eq!(
            (s.who.parent.pid, s.who.parent.pid_version),
            (Some(401), Some(9300))
        );
        assert_eq!(s.who.script, None);
        assert_eq!(s.kept, ALL_KEPT);
        // Shapes nobody expects: absent, and the start read whole.
        let s = start_of(&kept_exec(
            r#""audit_token":"402","start_time":{"tv_sec":1}"#,
            r#"{"pid":402,"euid":501,"pidversion":"9402"}"#,
            "[401,9300]",
            r#"{"path":["/Users/example/run.sh"]}"#,
        ));
        assert_eq!((s.pid, s.who.pid_version), (402, None));
        assert_eq!(s.who.instigator, Identity::default());
        assert_eq!(s.who.parent, Identity::default());
        assert_eq!(s.who.script, None);
        assert_eq!(s.args, ["sh", "run.sh"]);
        // A line of the collector before it kept them: as it was always read, keeping none.
        let s = start_of(&exec(7, OBJECT));
        assert_eq!(
            (
                s.who.pid_version,
                s.who.started.clone(),
                s.who.script.clone(),
                s.kept
            ),
            (None, None, None, 0)
        );
        assert_eq!(
            (s.who.instigator, s.who.parent, s.who.codesigning_flags),
            (Identity::default(), Identity::default(), None)
        );
        // What each mark stands for: a line that kept only some says so.
        let no_script = kept_exec(before, OBJECT, "null", "null").replace(r#""script":null,"#, "");
        assert_eq!(start_of(&no_script).kept, IDENTITY | SIGNATURE);
        let no_flags = kept_exec(before, OBJECT, "null", "null")
            .replace(r#","codesigning_flags":570522304"#, "");
        assert_eq!(start_of(&no_flags).kept, IDENTITY | SCRIPT);
        let no_start = kept_exec(before, OBJECT, "null", "null").replace(
            r#""start_time":"2026-10-04T00:00:01.900000Z","parent"#,
            r#""parent"#,
        );
        assert_eq!(start_of(&no_start).kept, SCRIPT | SIGNATURE);
    }

    #[test]
    fn the_users_groups_responsible_process_and_process_group_are_read_as_given_and_a_wrong_shape_is_absent()
     {
        // The response layer puts matches together by the process they belong to. The reader
        // takes the real user and the groups of the program started and of the process before
        // the `exec`, from either shape of audit token, the responsible process and the process
        // group. A value of another shape is absent, never guessed, and the start is read.
        let with = |before: &str, target: &str, responsible: &str, group: &str| {
            kept_exec(before, target, "null", "null").replace(
                r#""ppid":401"#,
                &format!(
                    r#""responsible_audit_token":{responsible},"group_id":{group},"ppid":401"#
                ),
            )
        };
        let users = |real_user_id, group_id, real_group_id| Users {
            real_user_id,
            group_id,
            real_group_id,
        };
        let told = |s: &ProcessStart| {
            (
                s.user_id,
                s.who.users.clone(),
                s.who.instigator.user_id,
                s.who.instigator.users.clone(),
                (s.who.responsible.pid, s.who.responsible.pid_version),
                s.who.process_group,
            )
        };
        let given = (
            Some(501),
            users(Some(502), Some(20), Some(21)),
            Some(503),
            users(Some(504), Some(22), Some(23)),
            (Some(300), Some(9200)),
            Some(400),
        );
        let object = with(
            r#""audit_token":{"pid":402,"pidversion":9401,"euid":503,"egid":22,"ruid":504,"rgid":23}"#,
            r#"{"pid":402,"pidversion":9402,"euid":501,"egid":20,"ruid":502,"rgid":21}"#,
            r#"{"pid":300,"pidversion":9200}"#,
            "400",
        );
        assert_eq!(told(&start_of(&object)), given);
        // The eight words of audit_token_t: auid, euid, egid, ruid, rgid, pid, asid, pidversion.
        let words = with(
            r#""audit_token":[0,503,22,504,23,402,100001,9401]"#,
            "[0,501,20,502,21,402,100001,9402]",
            "[0,501,20,501,20,300,100001,9200]",
            "400",
        );
        assert_eq!(told(&start_of(&words)), given);
        // Shapes nobody expects: each such value absent, the rest kept, the start read.
        let odd = with(
            r#""audit_token":[0,503,22,504,23,402,100001]"#,
            r#"{"pid":402,"pidversion":9402,"euid":501,"egid":"20","ruid":502.5,"rgid":[21]}"#,
            r#""300""#,
            r#""400""#,
        );
        let s = start_of(&odd);
        assert_eq!(
            told(&s),
            (
                Some(501),
                Users::default(),
                None,
                Users::default(),
                (None, None),
                None
            )
        );
        assert_eq!(s.args, ["sh", "run.sh"]);
        let one_word = with(
            r#""audit_token":null"#,
            r#"[0,501,"20",502,21,402,100001,9402]"#,
            "null",
            "null",
        );
        assert_eq!(
            start_of(&one_word).who.users,
            users(Some(502), None, Some(21))
        );
        // A line of the collector before it kept them: none of them, and nothing fails.
        let s = start_of(&exec(7, OBJECT));
        assert_eq!(
            told(&s),
            (
                Some(501),
                Users::default(),
                None,
                Users::default(),
                (None, None),
                None
            )
        );
    }

    #[test]
    fn who_did_a_file_event_is_read_where_its_line_gives_it_and_an_older_line_keeps_none() {
        // As for a start: the program that created or renamed a file, by its audit token in
        // either shape and its start time, and its signing id, which a rule of Elastic's reads.
        let kept = |token: &str, started: &str, signing: &str| {
            created(3, "/Users/example/a").replace(
                r#"{"executable":{"path":"/usr/bin/curl"}}"#,
                &format!(
                    r#"{{"executable":{{"path":"/usr/bin/curl"}},"audit_token":{token},"start_time":{started},"signing_id":{signing}}}"#
                ),
            )
        };
        let file_of = |text: &str| match line(text.as_bytes()) {
            Ok(Line::File { event: Some(f), .. }) => *f,
            other => panic!("{other:?}: {text}"),
        };
        let f = file_of(&kept(
            r#"{"pid":500,"pidversion":9500}"#,
            r#""2026-10-04T00:00:02.5Z""#,
            r#""com.apple.curl""#,
        ));
        assert_eq!(
            f.instigator,
            Identity {
                pid: Some(500),
                pid_version: Some(9500),
                started: Some("2026-10-04T00:00:02.5Z".into()),
                ..Identity::default()
            }
        );
        assert_eq!(
            (f.signing_id.as_deref(), f.kept),
            (Some("com.apple.curl"), IDENTITY | SIGNATURE)
        );
        let f = file_of(&kept("[501,501,20,501,20,500,100001,9500]", "null", "null"));
        assert_eq!(
            (
                f.instigator.pid,
                f.instigator.pid_version,
                f.signing_id,
                f.kept
            ),
            (Some(500), Some(9500), None, IDENTITY | SIGNATURE)
        );
        let f = file_of(&kept(
            r#""500""#,
            r#"{"tv_sec":1}"#,
            r#"["com.apple.curl"]"#,
        ));
        assert_eq!((f.instigator, f.signing_id), (Identity::default(), None));
        assert_eq!(f.path, "/Users/example/a");
        let f = file_of(&created(3, "/Users/example/a"));
        assert_eq!(
            (f.instigator, f.signing_id, f.kept),
            (Identity::default(), None, 0)
        );
        // What each mark stands for: a line that kept only one says so.
        let only_who = kept("null", "null", "null").replace(r#","signing_id":null"#, "");
        assert_eq!(file_of(&only_who).kept, IDENTITY);
        let only_signer = kept("null", "null", "null").replace(r#","start_time":null"#, "");
        assert_eq!(file_of(&only_signer).kept, SIGNATURE);
    }

    #[test]
    fn the_signer_of_the_process_that_acted_is_read_as_given_and_a_wrong_shape_is_absent() {
        // The process before an `exec` and the process behind a file event: its signing id,
        // team id, platform flag and code-signing flags, as the line gives them. A value of
        // another shape is absent and the line is read, a line without them reads as before,
        // and what marks the signature kept is the same keys as before.
        let signer = |signing: &str, team: &str, platform: &str, flags: &str| {
            format!(
                r#""signing_id":{signing},"team_id":{team},"is_platform_binary":{platform},"codesigning_flags":{flags}"#
            )
        };
        let given = signer(
            r#""com.example.tool""#,
            r#""EXAMPLE123""#,
            "false",
            "570522385",
        );
        let odd = signer("7", "{}", r#""true""#, "2.5");
        let start = |signer: &str| {
            start_of(&exec(7, OBJECT).replace(
                r#""process":{"executable":{"path":"/bin/zsh"}}"#,
                &format!(r#""process":{{"executable":{{"path":"/bin/zsh"}},{signer}}}"#),
            ))
        };
        let told = |s: &ProcessStart| {
            (
                s.who.instigator_signing_id.clone(),
                s.who.instigator_team_id.clone(),
                s.who.instigator_platform_binary,
                s.who.instigator_codesigning_flags,
            )
        };
        let s = start(&given);
        assert_eq!(
            told(&s),
            (
                Some("com.example.tool".into()),
                Some("EXAMPLE123".into()),
                Some(false),
                Some(570522385)
            )
        );
        // The program started keeps its own signer: none of the instigator's reaches it. Nor do
        // the instigator's keys mark anything kept: the marks of a start are the target's.
        assert_eq!(
            (s.signing_id.clone(), s.team_id.clone(), s.platform_binary),
            (Some("com.apple.git".into()), None, Some(true))
        );
        assert_eq!(s.kept, 0);
        let s = start(&odd);
        assert_eq!(told(&s), (None, None, None, None));
        assert_eq!(s.args, ["git", "status", "--short"]);
        assert_eq!(told(&start_of(&exec(7, OBJECT))), (None, None, None, None));
        let file = |signer: &str| {
            file_of_line(&created(3, "/Users/example/a").replace(
                r#"{"executable":{"path":"/usr/bin/curl"}}"#,
                &format!(r#"{{"executable":{{"path":"/usr/bin/curl"}},{signer}}}"#),
            ))
        };
        let told = |f: &FileEvent| {
            (
                f.signing_id.clone(),
                f.team_id.clone(),
                f.platform_binary,
                f.codesigning_flags,
            )
        };
        let f = file(&given);
        assert_eq!(
            (told(&f), f.kept),
            (
                (
                    Some("com.example.tool".into()),
                    Some("EXAMPLE123".into()),
                    Some(false),
                    Some(570522385)
                ),
                SIGNATURE
            )
        );
        let f = file(&odd);
        assert_eq!((told(&f), f.kept), ((None, None, None, None), SIGNATURE));
        assert_eq!(f.path, "/Users/example/a");
        let f = file_of_line(&created(3, "/Users/example/a"));
        assert_eq!((told(&f), f.kept), ((None, None, None, None), 0));
    }

    fn file_of_line(text: &str) -> FileEvent {
        match line(text.as_bytes()) {
            Ok(Line::File { event: Some(f), .. }) => *f,
            other => panic!("{other:?}: {text}"),
        }
    }

    /// A file event as the filter writes it, with invented content.
    fn created(seq: u64, path: &str) -> String {
        format!(
            r#"{{"schema_version":1,"seq_num":{seq},"time":"2026-10-04T00:00:03.000003Z","process":{{"executable":{{"path":"/usr/bin/curl"}}}},"event":{{"create":{{"destination":"{path}"}}}}}}"#
        )
    }

    #[test]
    fn a_file_event_is_read_and_one_it_cannot_make_out_is_counted_never_a_failed_reading() {
        // The reading goes on serving program starts whatever shape a file event comes in: a
        // file event this reader cannot make out is counted as such, its number still counted
        // for losses, and never fails the reading or passes as nothing. A file created is
        // never told as renamed, whatever else its line holds.
        let stray = created(7, "/private/tmp/6202033").replace(
            r#""destination":"#,
            r#""source":"/private/tmp/y","destination":"#,
        );
        let Ok(Line::File {
            kind: 0,
            seq: Some(7),
            event: Some(f),
        }) = line(stray.as_bytes())
        else {
            panic!("a create");
        };
        assert_eq!(
            *f,
            FileEvent {
                timestamp: "2026-10-04T00:00:03.000003Z".into(),
                action: "create",
                path: "/private/tmp/6202033".into(),
                source: None,
                executable: "/usr/bin/curl".into(),
                ..FileEvent::default()
            }
        );
        let renamed = r#"{"schema_version":1,"seq_num":2,"time":"t","process":{"executable":{"path":"/bin/mv"}},"event":{"rename":{"destination":"/Library/LaunchDaemons/b.plist","source":"/private/tmp/a.plist"}}}"#;
        let Ok(Line::File {
            kind: 1,
            event: Some(f),
            ..
        }) = line(renamed.as_bytes())
        else {
            panic!("a rename");
        };
        assert_eq!(
            (f.action, f.path.as_str(), f.source.as_deref()),
            (
                "rename",
                "/Library/LaunchDaemons/b.plist",
                Some("/private/tmp/a.plist")
            )
        );
        for (why, text) in [
            (
                "the filter's line for a shape it did not know",
                r#"{"schema_version":1,"seq_num":9,"time":"t","event":{"create":{}}}"#.to_string(),
            ),
            ("a path that is not absolute", created(9, "tmp/x")),
            (
                "no program",
                created(9, "/x")
                    .replace(r#""process":{"executable":{"path":"/usr/bin/curl"}},"#, ""),
            ),
            (
                "no time",
                created(9, "/x").replace(r#""time":"2026-10-04T00:00:03.000003Z","#, ""),
            ),
            (
                "a rename without its source",
                renamed
                    .replace(r#","source":"/private/tmp/a.plist""#, "")
                    .replace("2,", "9,"),
            ),
        ] {
            assert_eq!(
                line(text.as_bytes()),
                Ok(Line::File {
                    kind: FILE_KINDS
                        .iter()
                        .position(|k| text.contains(&format!("\"{k}\"")))
                        .unwrap(),
                    seq: Some(9),
                    event: None
                }),
                "{why}"
            );
        }
        // Without its number its losses cannot be counted: it is not made out either.
        let bare = created(1, "/x").replace(r#""seq_num":1,"#, "");
        assert_eq!(
            line(bare.as_bytes()),
            Ok(Line::File {
                kind: 0,
                seq: None,
                event: None
            })
        );
        // An unknown schema_version fails the reading whatever the event.
        let two = created(1, "/x").replace(r#""schema_version":1"#, r#""schema_version":2"#);
        assert!(line(two.as_bytes()).is_err());
    }

    #[test]
    fn an_unknown_schema_version_fails_the_reading_with_its_reason() {
        // Apple says new events may come without a new schema_version; a new one means the
        // format changed in a way this reader cannot vouch for.
        let two = exec(1, OBJECT).replace(r#""schema_version":1"#, r#""schema_version":2"#);
        let said = line(two.as_bytes()).unwrap_err();
        assert!(said.contains("schema_version 2"), "{said}");
    }

    #[test]
    fn a_missing_field_is_a_change_of_format_never_a_default_and_a_new_version_alone_is_not() {
        // A field read as missing would count starts with nothing in them as seen.
        for (field, without) in [
            ("seq_num", exec(1, OBJECT).replace(r#""seq_num":1,"#, "")),
            (
                "event.exec.args",
                exec(1, OBJECT).replace(r#"["git","status","--short"]"#, "null"),
            ),
            (
                "time",
                exec(1, OBJECT).replace(r#""time":"2026-10-04T00:00:02.000002Z","#, ""),
            ),
            (
                "event.exec.target.executable.path",
                exec(1, OBJECT).replace(r#"{"path":"/usr/bin/git"}"#, r#"{"path":null}"#),
            ),
            (
                "schema_version",
                exec(1, OBJECT).replace(r#""schema_version":1,"#, ""),
            ),
            (
                "an event",
                r#"{"schema_version":1,"seq_num":3}"#.to_string(),
            ),
        ] {
            let said = line(without.as_bytes()).unwrap_err();
            assert!(said.contains(field), "{field}: {said}");
        }
        // macOS raises the message version as it adds fields; what is read is still there.
        let eleven = exec(1, OBJECT).replace(r#""version":10"#, r#""version":11"#);
        assert!(matches!(
            line(eleven.as_bytes()),
            Ok(Line::Exec {
                version: Some(11),
                ..
            })
        ));
        // Half a line, split between two files, is counted and skipped; so is any JSON that is
        // not a message. A message of another kind is ignored.
        assert_eq!(line(b"{\"schema_version\":1,"), Ok(Line::Unreadable));
        assert_eq!(line(b"[1,2]"), Ok(Line::Unreadable));
        let fork = r#"{"schema_version":1,"version":10,"seq_num":1,"event":{"fork":{}}}"#;
        assert_eq!(line(fork.as_bytes()), Ok(Line::Other));
    }

    #[test]
    fn counts_older_than_two_days_are_deleted_so_the_store_does_not_grow_with_the_readings() {
        // The watcher reads for as long as the Mac runs. A reading that read nothing writes no
        // row of counts; each of these reads a program start.
        let dir = installed("keep");
        let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
        let now = 1_791_000_000;
        let mut text = String::new();
        let mut read = |conn: &mut rusqlite::Connection, at: i64, seq: u64| {
            text.push_str(&(exec(seq, OBJECT) + "\n"));
            std::fs::write(dir.join(LOG).join("exec-20261004T00.jsonl"), &text).unwrap();
            reading(conn, &dir, at);
        };
        read(&mut conn, now - KEEP - 1, 1);
        read(&mut conn, now - KEEP + 1, 2);
        read(&mut conn, now, 3);
        let kept: Vec<i64> = conn
            .prepare("SELECT at FROM event_count ORDER BY at")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(kept, [now - KEEP + 1, now]);
    }

    #[test]
    fn the_pages_basis_moves_with_a_start_read_or_a_new_state_and_not_with_a_reading_alone() {
        // A click after new program starts writes the pages that count them again; a reading
        // every ten seconds that took nothing writes nothing, or every click would.
        let dir = installed("basis");
        let (log, plist) = (dir.join(LOG), dir.join(PLIST));
        let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
        let read = |conn: &mut rusqlite::Connection, at: i64| {
            reading(conn, &dir, at);
            basis(conn).unwrap()
        };
        let now = crate::now_secs();
        let first = read(&mut conn, now);
        std::fs::write(log.join("exec-20261004T00.jsonl"), exec(1, OBJECT) + "\n").unwrap();
        let started = read(&mut conn, now + 10);
        assert_ne!(started, first);
        assert_eq!(read(&mut conn, now + 20), started);
        // The collector is established to record file events: the pages that said the rules
        // for files do not watch are written again.
        std::fs::write(
            dir.join(COLLECTS),
            r#"["/usr/bin/eslogger","exec","create","rename"]"#,
        )
        .unwrap();
        let collecting = read(&mut conn, now + 25);
        assert_ne!(collecting, started);
        std::fs::remove_file(&plist).unwrap();
        let removed = read(&mut conn, now + 30);
        let _ = std::fs::remove_dir_all(&dir);
        assert_ne!(removed, collecting);
    }

    #[test]
    fn matches_are_served_by_the_hour_for_the_last_day_and_the_week_and_deleted_after_a_week() {
        // The owner tunes the rules on a week of counts; the status serves the last day. Both
        // are kept by the hour of the reading, so the hour that holds the start of the span
        // counts whole, and an hour older than the week is deleted.
        let dir = installed("hours");
        let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
        // On the hour, so that each reading below is in an hour of its own.
        let now = 1_791_000_000;
        assert_eq!(now % HOUR, 0);
        let log = dir.join(LOG).join("exec-20261004T00.jsonl");
        let mut text = String::new();
        for (seq, at) in [
            (1, now - KEEP_MATCHES - HOUR),
            (2, now - KEEP_MATCHES),
            (3, now - DAY - HOUR),
            (4, now - DAY),
            (5, now),
        ] {
            text.push_str(
                &exec(seq, OBJECT)
                    .replace(
                        r#"["git","status","--short"]"#,
                        r#"["sw_vers","-productVersion"]"#,
                    )
                    .replace("/usr/bin/git", "/usr/bin/sw_vers"),
            );
            text.push('\n');
            std::fs::write(&log, &text).unwrap();
            reading(&mut conn, &dir, at);
        }
        let l = level(&conn, now).unwrap().unwrap();
        let hours: i64 = conn
            .query_row("SELECT COUNT(*) FROM rule_match", [], |r| r.get(0))
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let sw_vers = "5de06a6f-673a-4fc0-8d48-bcfe3837b033";
        assert_eq!(l.matches_last_day[sw_vers], 2);
        assert_eq!(l.matches_last_week[sw_vers], 4);
        assert_eq!(hours, 4);
    }

    #[test]
    fn a_loss_holds_this_mac_in_part_until_a_full_check_read_it_again_whatever_the_clock_says() {
        // No false calm, and no state a person cannot wait out. A loss stands while the store
        // received it from the latest finished full check's own reading on, or at any time when
        // none has finished: a check whose reading came after the loss read again what the
        // unseen moment could have left. The journal's sequence decides, never the stamps, so a
        // clock set back cannot put a later loss before the check. A check that runs, failed or
        // was killed clears nothing. The day still says the loss: `rules.judged` and the caveats
        // keep their span. A check's own reading is stamped with its start, as a run writes it.
        let dir = crate::common::Scratch::new("events-since-check");
        let conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
        let now = 1_791_000_000;
        let sql = |q: &str, p: &[i64]| {
            conn.execute(q, rusqlite::params_from_iter(p)).unwrap();
        };
        sql(
            "INSERT INTO event_level (id, read_at, state) VALUES (1, ?1, 'running')",
            &[now],
        );
        sql(
            "INSERT INTO event_files (kind, collected) VALUES ('create', 0), ('rename', 0)",
            &[],
        );
        let restart = |at: i64| counted(&conn, at, [1, 1, 0, 0]);
        let read = |at: i64, files_lost: i64| counted(&conn, at, [1, 0, 1, files_lost]);
        let note = |at: i64, run: &str, entry: &str| {
            crate::store::journal_note(&conn, at, run, entry, "").unwrap()
        };
        // Whether a loss stands since the check, whether `rules.judged` is `part`, and how many
        // caveats the day says.
        let state = || {
            let l = level(&conn, now).unwrap().unwrap();
            let part = crate::status::rules_now(Some(&l)).judged
                == crate::contract::v1::Judged::Part as i32;
            (l.lost_since_check(), part, words(&l).caveats.len())
        };
        // A restart read more than a day ago, and no full check has finished: the day is whole,
        // this Mac is not.
        restart(now - DAY - HOUR);
        assert_eq!(state(), (true, false, 0));
        // A check killed and one running, both begun after it, clear nothing, though a watcher
        // read the log in the second the running one began.
        note(now - 3 * HOUR, "killed", "run_started");
        note(now - 2 * HOUR, "running", "run_started");
        read(now - 2 * HOUR, 0);
        assert_eq!(state(), (true, false, 0));
        // A restart a watcher read in the second a check began, before the check's own reading:
        // it counts as since that check, as its stamp says.
        note(now - 90 * 60, "within", "run_started");
        restart(now - 90 * 60);
        read(now - 90 * 60, 0);
        note(now - 90 * 60 + 60, "within", "run_finished");
        assert_eq!(state(), (true, true, 1));
        // A finished check begun after the restarts clears this Mac's state; the day's judgement
        // and its caveat stay.
        note(now - HOUR, "after", "run_started");
        read(now - HOUR, 0);
        note(now - HOUR + 60, "after", "run_finished");
        assert_eq!(state(), (false, true, 1));
        // A restart read after it by a clock set back ten minutes, stamped before it began,
        // holds this Mac in part all the same, also after the store is vacuumed.
        sql("DELETE FROM event_count WHERE at = ?1", &[now - DAY - HOUR]);
        restart(now - HOUR - 600);
        conn.execute_batch("VACUUM").unwrap();
        assert_eq!(state(), (true, true, 1));
        note(now - HOUR + 100, "back", "run_started");
        read(now - HOUR + 100, 0);
        note(now - HOUR + 160, "back", "run_finished");
        assert_eq!(state(), (false, true, 1));
        // A file event lost after it counts only where file events are collected, and then
        // holds it again, also once a later check has started.
        read(now - HOUR + 200, 1);
        assert_eq!(state(), (false, true, 1));
        sql("UPDATE event_files SET collected = 1", &[]);
        note(now - HOUR + 300, "later", "run_started");
        assert_eq!(state(), (true, true, 1));
        // Once that check has read and finished, the file event lost before it is behind it;
        // one lost after it, stamped before it began, is not.
        read(now - HOUR + 300, 0);
        note(now - HOUR + 360, "later", "run_finished");
        assert_eq!(state(), (false, true, 1));
        read(now - HOUR + 250, 1);
        assert_eq!(state(), (true, true, 1));
    }

    #[test]
    fn a_loss_read_after_a_check_began_counts_since_it_and_one_read_before_does_not_whatever_the_clock()
     {
        // No false calm. A reading carries where the journal stood when it was written, so a
        // loss the store received after the latest finished full check began holds this Mac in
        // part whatever its stamp: of program starts or of file events, one followed by a
        // reading a clock set back stamped with the check's start, and one kept past two days by
        // a clock stepped forward. A loss received before the check is behind it, though a clock
        // ahead stamped it after the check's start. These checks' own readings of the log failed,
        // so no reading carries a check's stamp but the one a clock set back gave.
        let dir = installed("since-seq");
        let root = dir.to_path_buf();
        let collects = r#"["/usr/bin/eslogger","exec","create","rename"]"#;
        std::fs::write(root.join(COLLECTS), collects).unwrap();
        let log = root.join(LOG).join("exec-20261004T00.jsonl");
        let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
        let start = crate::now_secs();
        let mut lines = String::new();
        // Program starts by their numbers, and file events by theirs, negative.
        let mut read = |conn: &mut Connection, at: i64, seqs: &[i64]| {
            for &seq in seqs {
                let line = match seq {
                    s if s > 0 => exec(s as u64, OBJECT),
                    s => created(-s as u64, "/Users/example/a"),
                };
                lines.push_str(&(line + "\n"));
            }
            std::fs::write(&log, &lines).unwrap();
            reading(conn, &root, at);
        };
        let lost = |conn: &Connection| level(conn, start).unwrap().unwrap().lost_since_check();
        let check = |conn: &Connection, run: &str, at: i64| {
            crate::store::journal_note(conn, at, run, "run_started", "").unwrap();
            crate::store::journal_note(conn, at + 60, run, "run_finished", "").unwrap();
        };
        read(&mut conn, start + 500, &[1, 3]);
        check(&conn, "check", start);
        assert!(!lost(&conn));
        read(&mut conn, start + 100, &[4, -1, -3]);
        assert!(lost(&conn));
        check(&conn, "next", start + 200);
        assert!(!lost(&conn));
        read(&mut conn, start + 300, &[6]);
        read(&mut conn, start + 200, &[7]);
        assert!(lost(&conn));
        // A run told to read less than a full check reads is no check: the loss stays counted.
        crate::store::journal_note(&conn, start + 400, "given", "run_narrowed", "").unwrap();
        check(&conn, "given", start + 400);
        assert!(lost(&conn));
        read(&mut conn, start + 3 * DAY, &[8]);
        assert!(lost(&conn));
    }

    #[test]
    fn a_loss_read_while_a_check_downloads_is_kept_past_two_days_and_counted_once_it_finishes() {
        // No false calm. A check writes its start and lets the store go while it downloads; a
        // loss a watcher reads then is since that check. A clock stepped forward past two days
        // before the check finishes must not delete it, though no check has finished yet: once
        // the check finishes, the loss holds this Mac in part, as its own reading does not meet
        // it again.
        let dir = installed("spared-open");
        let root = dir.to_path_buf();
        let log = root.join(LOG).join("exec-20261004T00.jsonl");
        let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
        let start = crate::now_secs();
        let mut lines = String::new();
        let mut read = |conn: &mut Connection, at: i64, seqs: &[u64]| {
            for &seq in seqs {
                lines.push_str(&(exec(seq, OBJECT) + "\n"));
            }
            std::fs::write(&log, &lines).unwrap();
            reading(conn, &root, at);
        };
        crate::store::journal_note(&conn, start, "first", "run_started", "").unwrap();
        read(&mut conn, start + 100, &[1, 3]);
        read(&mut conn, start + 3 * DAY, &[4]);
        crate::store::journal_note(&conn, start + 3 * DAY, "first", "run_finished", "").unwrap();
        assert!(level(&conn, start).unwrap().unwrap().lost_since_check());
    }

    #[test]
    fn a_busy_mac_s_starts_are_each_read_and_matched_and_only_the_latest_evidence_kept() {
        // The watcher reads at every sample, every thirty seconds, and a full run reads what
        // accumulated since the last one, under the lock, each start evaluated against every
        // published rule. A busy Mac starts about 100 programs a second, so a sample adds
        // about 3,000 lines. One start in ten matches a high rule, so a finding's evidence is
        // taken too, and one in ten a medium rule. The speed is not pinned, since a clock on
        // a loaded machine measures the machine: it is measured and printed with
        // `--nocapture`, with the share of the time the rules take, measured over the same
        // starts apart from the reading.
        let dir = installed("speed");
        let git = r#"["git","status","--short"]"#;
        let n: u64 = 5_000;
        let mut text = String::new();
        for seq in 1..=n {
            let line = exec(seq, OBJECT);
            text.push_str(&match seq % 10 {
                0 => line
                    .replace(git, r#"["grep","-r","password","."]"#)
                    .replace("/usr/bin/git", "/usr/bin/grep"),
                5 => line
                    .replace(git, r#"["sw_vers","-productVersion"]"#)
                    .replace("/usr/bin/git", "/usr/bin/sw_vers"),
                _ => line,
            });
            text.push('\n');
        }
        std::fs::write(dir.join(LOG).join("exec-20261004T00.jsonl"), &text).unwrap();
        let rules = Rules::shipped();
        let t = std::time::Instant::now();
        let found = whole_log(&dir, &Left::default(), 1_791_000_000);
        let took = t.elapsed();
        let _ = std::fs::remove_dir_all(&dir);
        let log = found.batch;
        assert_eq!((log.tally.starts, log.tally.lost), (n as i64, 0));
        let counts: Vec<(&str, i64)> = log
            .matched
            .rules
            .iter()
            .map(|(id, h)| (*id, h.count))
            .collect();
        assert_eq!(
            counts,
            [
                ("53b1b378-9b06-4992-b972-dde6e423d2b4", n as i64 / 10),
                ("5de06a6f-673a-4fc0-8d48-bcfe3837b033", n as i64 / 10),
            ]
        );
        // However many starts a high rule matched, a reading holds only the latest few.
        let credentials = &log.matched.rules["53b1b378-9b06-4992-b972-dde6e423d2b4"];
        assert_eq!(credentials.latest.len(), EVIDENCE);
        assert_eq!(
            log.matched.rules["5de06a6f-673a-4fc0-8d48-bcfe3837b033"]
                .latest
                .len(),
            0
        );
        let starts: Vec<ProcessStart> = text
            .lines()
            .map(|l| match line(l.as_bytes()) {
                Ok(Line::Exec { start, .. }) => *start,
                other => panic!("{other:?}"),
            })
            .collect();
        let t = std::time::Instant::now();
        let matched: usize = starts.iter().map(|s| rules.evaluate(s).len()).sum();
        let evaluating = t.elapsed();
        assert_eq!(matched as u64, n / 5);
        let rate = n as f64 / took.as_secs_f64();
        println!(
            "read {n} lines of {} bytes each in {took:?}: {rate:.0} lines a second; evaluating {} rules over them alone took {evaluating:?}",
            text.len() as u64 / n,
            rules.groups().0.len() + rules.groups().1.len()
        );
    }

    #[test]
    fn after_more_matches_than_are_kept_a_finding_still_holds_the_event_that_raised_it_and_the_latest_five()
     {
        // A rule matches once from an unknown program, then again and again from the person's
        // own: the start and the file event that raised each finding stay beside the latest
        // five, whether they were pushed out within the reading that raised it or by a later one.
        let dir = installed("first");
        let log = dir.join(LOG);
        let grep = |seq: u64, pid: u64| {
            exec(seq, &format!(r#"{{"pid":{pid},"euid":501}}"#))
                .replace(
                    r#"["git","status","--short"]"#,
                    r#"["grep","-r","password","."]"#,
                )
                .replace("/usr/bin/git", "/usr/bin/grep")
        };
        let helper = |seq: u64, by: &str| {
            created(seq, "/Users/example/.helper").replace("/usr/bin/curl", by)
        };
        let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
        let mut text = format!("{}\n{}\n", grep(1, 777), helper(1, "/private/tmp/curl"));
        for seq in 2..=14 {
            text.push_str(&format!(
                "{}\n{}\n",
                grep(seq, 400 + seq),
                helper(seq, "/usr/bin/curl")
            ));
            if seq == 7 || seq == 14 {
                std::fs::write(log.join("exec-20261004T00.jsonl"), &text).unwrap();
                reading(&mut conn, &dir, 1_791_000_000);
            }
        }
        let column = |sql: &str| -> Vec<String> {
            conn.prepare(sql)
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<rusqlite::Result<_>>()
                .unwrap()
        };
        let starts = column("SELECT CAST(pid AS TEXT) FROM rule_evidence ORDER BY rowid");
        let files = column("SELECT executable FROM rule_file_evidence ORDER BY rowid");
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(starts, ["777", "410", "411", "412", "413", "414"]);
        assert_eq!(files[0], "/private/tmp/curl");
        assert_eq!(files.len(), EVIDENCE + 1, "{files:?}");
        assert!(files[1..].iter().all(|f| f == "/usr/bin/curl"), "{files:?}");
    }

    #[test]
    fn a_busy_mac_s_file_events_are_each_read_and_asked_only_of_the_rules_for_files() {
        // A Mac under agents' builds creates and renames about 200 files a second, measured on
        // a developer's Mac, so the watcher's reading every ten seconds takes about 2,000.
        // As for program starts, the speed is printed with `--nocapture` and not pinned.
        // One file event in ten matches a high rule for file events, so its
        // finding's evidence is taken, and only the latest few are kept. Each file event is
        // asked only of the rules for file events.
        let dir = installed("files");
        let n: u64 = 20_000;
        let mut text = String::new();
        for seq in 1..=n {
            let path = match seq % 10 {
                3 => "/Users/example/.helper".to_string(),
                _ => format!("/Users/example/dev/site/target/debug/build/obj-{seq}.o"),
            };
            text.push_str(&created(seq, &path));
            text.push('\n');
        }
        std::fs::write(dir.join(LOG).join("exec-20261004T00.jsonl"), &text).unwrap();
        let t = std::time::Instant::now();
        let found = whole_log(&dir, &Left::default(), 1_791_000_000);
        let took = t.elapsed();
        let _ = std::fs::remove_dir_all(&dir);
        let log = found.batch;
        assert_eq!(
            log.file_tally,
            FileTally {
                files: n as i64,
                ..FileTally::default()
            }
        );
        assert_eq!(log.tally.starts, 0);
        let amos = "e710a880-1f18-4417-b6a0-b5afdf7e3023";
        let counts: Vec<(&str, i64)> = log
            .matched
            .rules
            .iter()
            .map(|(id, h)| (*id, h.count))
            .collect();
        assert_eq!(counts, [(amos, n as i64 / 10)]);
        let latest = &log.matched.rules[amos].latest;
        assert_eq!(latest.len(), EVIDENCE);
        assert!(
            latest.iter().all(
                |o| matches!(&o.event, Evidence::File(f) if f.path == "/Users/example/.helper")
            )
        );
        let rate = n as f64 / took.as_secs_f64();
        println!(
            "read {n} file events of {} bytes each in {took:?}: {rate:.0} a second",
            text.len() as u64 / n
        );
    }

    #[test]
    fn the_level_is_told_as_a_short_state_then_each_caveat_on_its_own() {
        // Form before text: a surface shows the state and the count at a glance and folds the
        // caveats under it. Counts read as a person says them, thousands separated.
        let mut l = Level {
            state: RUNNING.to_string(),
            read_at: 0,
            stored: (RUNNING.to_string(), 0),
            written: None,
            said_by: None,
            said: None,
            reason: None,
            version: None,
            since_check: Tally::default(),
            last_day: Tally {
                starts: 49_842,
                unknown_gaps: 2,
                ..Tally::default()
            },
            matches_last_day: BTreeMap::new(),
            matches_last_week: BTreeMap::new(),
            starts_by_hour: Series::default(),
            starts_by_minute: Series::default(),
            events_by_hour: Series::default(),
            events_by_minute: Series::default(),
            files: Files::default(),
            arrivals: Default::default(),
            cap: None,
        };
        let said = words(&l);
        assert_eq!(said.state, "on");
        assert_eq!(
            said.notes,
            [
                "The collector restarted or fell behind twice; program starts in those moments were not seen."
            ]
        );
        assert_eq!(
            said.caveats,
            [Caveat {
                kind: "restarts",
                short: "2 restarts".to_string()
            }]
        );
        l.last_day.unknown_gaps = 1_200;
        assert!(
            words(&l).notes[0].starts_with("The collector restarted or fell behind 1,200 times;")
        );
        l.last_day = Tally::default();
        assert!(words(&l).notes.is_empty());
        l.state = NOT_INSTALLED.to_string();
        let off = words(&l);
        assert_eq!(off.state, "not installed");
    }

    #[test]
    fn the_status_serves_the_series_ending_when_asked_and_the_words_a_surface_shows() {
        // The app holds no logic: it draws the series Immunity Core gives, says where the day ends as
        // Immunity Core says, and takes "none lost" only from an empty list of caveats.
        let l = Level {
            state: RUNNING.to_string(),
            read_at: 1_000,
            stored: (RUNNING.to_string(), 1_000),
            written: None,
            said_by: None,
            said: None,
            reason: None,
            version: None,
            since_check: Tally::default(),
            last_day: Tally {
                starts: 7,
                unknown_gaps: 1,
                ..Tally::default()
            },
            matches_last_day: BTreeMap::new(),
            matches_last_week: BTreeMap::new(),
            starts_by_hour: Series {
                ends_at: 1_791_000_000,
                step: HOUR,
                counts: vec![7],
            },
            starts_by_minute: Series {
                ends_at: 1_791_000_000,
                step: MINUTE,
                counts: vec![2, 0, 3],
            },
            events_by_hour: Series {
                ends_at: 1_791_000_000,
                step: HOUR,
                counts: vec![19],
            },
            events_by_minute: Series {
                ends_at: 1_791_000_000,
                step: MINUTE,
                counts: vec![5, 1, 6],
            },
            files: Files::default(),
            arrivals: Default::default(),
            cap: None,
        };
        let v = serde_json::to_value(message(&l)).unwrap();
        assert_eq!(
            v["program_starts_by_hour"],
            json!({ "ends_at": 1_791_000_000, "step_seconds": 3600, "counts": [7] })
        );
        assert_eq!(
            v["program_starts_by_minute"],
            json!({ "ends_at": 1_791_000_000, "step_seconds": 60, "counts": [2, 0, 3] })
        );
        assert_eq!(
            v["events_by_hour"],
            json!({ "ends_at": 1_791_000_000, "step_seconds": 3600, "counts": [19] })
        );
        assert_eq!(
            v["events_by_minute"],
            json!({ "ends_at": 1_791_000_000, "step_seconds": 60, "counts": [5, 1, 6] })
        );
        assert_eq!(
            v["in_words"],
            json!({
                "state": "on",
                "notes": ["The collector restarted or fell behind once; program starts in that moment were not seen."],
                "caveats": [{ "kind": "restarts", "short": "1 restart" }],
            })
        );
    }

    #[test]
    fn every_caveat_has_a_few_words_under_a_stable_name_beside_its_sentence() {
        // A row has room for a mark, not a sentence: it shows the few words and leads to the
        // sentence. A caveat with a sentence and no mark would let the row read as calm.
        let l = Level {
            state: RUNNING.to_string(),
            read_at: 0,
            stored: (RUNNING.to_string(), 0),
            written: None,
            said_by: None,
            said: None,
            reason: None,
            version: None,
            since_check: Tally::default(),
            last_day: Tally {
                starts: 10,
                lost: 12,
                unknown_gaps: 1,
                unreadable: 3,
                removed_cap: 2,
                removed_unread: 1,
                ..Tally::default()
            },
            matches_last_day: BTreeMap::new(),
            matches_last_week: BTreeMap::new(),
            starts_by_hour: Series::default(),
            starts_by_minute: Series::default(),
            events_by_hour: Series::default(),
            events_by_minute: Series::default(),
            files: Files::default(),
            arrivals: Default::default(),
            cap: None,
        };
        let said = words(&l);
        let shorts: Vec<_> = said
            .caveats
            .iter()
            .map(|c| (c.kind, c.short.as_str()))
            .collect();
        assert_eq!(
            shorts,
            [
                ("restarts", "1 restart"),
                ("lost", "12 lost"),
                ("unreadable", "3 unreadable lines"),
                ("deleted_early", "2 files deleted early"),
                ("deleted_unread", "1 file deleted unread"),
            ]
        );
        assert_eq!(said.caveats.len(), said.notes.len());
    }

    /// A row of counts as a reading writes it, begun at `at` after the journal's latest entry:
    /// program starts, restarts of their numbering, file events and file events lost.
    fn counted(conn: &Connection, at: i64, [starts, unknown_gaps, files, files_lost]: [i64; 4]) {
        conn.execute(
            "INSERT INTO event_count (journal_seq, at, starts, lost, unknown_gaps, unreadable,
                 other, removed_cap, removed_unread, files, files_lost, files_unknown_gaps,
                 files_unreadable, seq_shadowed)
             VALUES ((SELECT COALESCE(MAX(seq), 0) FROM journal), ?1, ?2, 0, ?3, 0, 0, 0, 0, ?4,
                     ?5, 0, 0, 0)",
            params![at, starts, unknown_gaps, files, files_lost],
        )
        .unwrap();
    }

    #[test]
    fn the_series_by_hour_adds_up_to_the_count_of_the_day_and_puts_each_reading_in_its_hour() {
        // The panel and the page draw the day as 24 bars beside its count. A bar that loses a
        // reading at the edge of the day, or counts one twice, makes the drawing disagree
        // with the number next to it.
        let dir = crate::common::Scratch::new("events-series");
        let conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
        let now = 1_791_000_000;
        for (at, starts) in [
            (now - DAY - 1, 1_000),    // older than the day: in neither
            (now - DAY, 7),            // the very start of the day: the first hour
            (now - DAY + HOUR, 1),     // the end of the first hour: still the first
            (now - DAY + HOUR + 1, 3), // just after: the second
            (now - 2 * HOUR, 11),      // the end of the hour that ends two hours ago
            (now - HOUR + 1, 5),       // within the last hour
            (now, 2),                  // this reading: the last hour
            (now + 90, 4),             // a clock set back: the last hour, as the day counts it
        ] {
            counted(&conn, at, [starts, 0, 0, 0]);
        }
        let h = by_hour(&conn, now).unwrap().0;
        assert_eq!(h.ends_at, now);
        assert_eq!(h.counts.len(), HOURS);
        assert_eq!(
            h.counts.iter().sum::<i64>(),
            tally_since(&conn, Since::At(now - DAY)).unwrap().0.starts
        );
        assert_eq!((h.counts[0], h.counts[1]), (8, 3));
        assert_eq!((h.counts[21], h.counts[22], h.counts[23]), (11, 0, 11));
    }

    #[test]
    fn the_minutes_of_the_last_hour_add_up_to_the_last_hour_of_the_day() {
        // The panel draws the last hour by the minute and the page the day by the hour: the
        // two drawings must not disagree about the same hour.
        let dir = crate::common::Scratch::new("events-series");
        let conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
        let now = 1_791_000_000;
        for (at, starts) in [
            (now - HOUR, 1_000),  // an hour old: the hour before, in neither
            (now - HOUR + 1, 5),  // the first minute
            (now - HOUR + 61, 3), // the second
            (now - 61, 2),        // the minute before the last
            (now - 59, 7),        // the last minute
            (now + 90, 4),        // a clock set back: the last minute
        ] {
            counted(&conn, at, [starts, 0, 0, 0]);
        }
        let m = by_minute(&conn, now).unwrap().0;
        let h = by_hour(&conn, now).unwrap().0;
        assert_eq!((m.ends_at, m.step, m.counts.len()), (now, MINUTE, MINUTES));
        assert_eq!(m.counts.iter().sum::<i64>(), h.counts[HOURS - 1]);
        assert_eq!((m.counts[0], m.counts[1]), (5, 3));
        assert_eq!((m.counts[58], m.counts[59]), (2, 11));
    }

    #[test]
    fn the_status_s_event_series_add_program_starts_and_file_events_and_equal_starts_without_file_events()
     {
        // The status serves both program starts alone and all events (program starts plus file
        // events), hour by hour and minute by minute. Where no file event was read, the new
        // series equal the old ones; with file events, each step is their sum.
        let dir = crate::common::Scratch::new("events-series-all");
        let conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
        let now = 1_791_000_000;
        conn.execute(
            "INSERT INTO event_level (id, read_at, state) VALUES (1, ?1, 'running')",
            [now],
        )
        .unwrap();
        counted(&conn, now - DAY, [7, 0, 0, 0]);
        counted(&conn, now - 2 * HOUR, [11, 0, 0, 0]);
        counted(&conn, now - HOUR + 1, [5, 0, 0, 0]);
        counted(&conn, now - 59, [2, 0, 0, 0]);
        let no_files = message(&level(&conn, now).unwrap().unwrap());
        assert_eq!(no_files.events_by_hour, no_files.program_starts_by_hour);
        assert_eq!(no_files.events_by_minute, no_files.program_starts_by_minute);

        // Add file events in the same steps and in a step with no program starts.
        counted(&conn, now - DAY, [0, 0, 13, 0]);
        counted(&conn, now - 3 * HOUR, [0, 0, 19, 0]);
        counted(&conn, now - HOUR + 61, [3, 0, 29, 0]);
        counted(&conn, now - 59, [0, 0, 31, 0]);
        let both = message(&level(&conn, now).unwrap().unwrap());
        let sh = both.program_starts_by_hour.as_ref().unwrap();
        let eh = both.events_by_hour.as_ref().unwrap();
        let sm = both.program_starts_by_minute.as_ref().unwrap();
        let em = both.events_by_minute.as_ref().unwrap();
        assert_eq!(
            (eh.ends_at, eh.step_seconds, eh.counts.len()),
            (now, 3600, HOURS)
        );
        assert_eq!(
            (em.ends_at, em.step_seconds, em.counts.len()),
            (now, 60, MINUTES)
        );
        assert_eq!(
            (sh.counts[0], sh.counts[20], sh.counts[21], sh.counts[23]),
            (7, 0, 11, 10)
        );
        assert_eq!(
            (eh.counts[0], eh.counts[20], eh.counts[21], eh.counts[23]),
            (20, 19, 11, 70)
        );
        assert_eq!((sm.counts[0], sm.counts[1], sm.counts[59]), (5, 3, 2));
        assert_eq!((em.counts[0], em.counts[1], em.counts[59]), (5, 32, 33));
        assert_eq!(em.counts.iter().sum::<u64>(), eh.counts[HOURS - 1]);
        let day_total = both.program_starts.as_ref().unwrap().last_day
            + both
                .file_events
                .as_ref()
                .unwrap()
                .events
                .as_ref()
                .unwrap()
                .last_day;
        assert_eq!(eh.counts.iter().sum::<u64>(), day_total);
    }

    #[test]
    fn a_gap_in_the_numbering_is_counted_and_a_restart_is_a_loss_of_unknown_size() {
        let mut t = Tally::default();
        let mut last = None;
        let mut pending = 0;
        for seq in [1, 2, 5, 6, 1, 2] {
            count_seq(
                seq,
                &mut last,
                (&mut t.lost, &mut t.unknown_gaps),
                &mut pending,
            );
        }
        assert_eq!((t.lost, t.unknown_gaps), (2, 1));
        // The first number ever read says nothing about what came before.
        let (mut t, mut last) = (Tally::default(), None);
        count_seq(
            40,
            &mut last,
            (&mut t.lost, &mut t.unknown_gaps),
            &mut pending,
        );
        assert_eq!((t.lost, t.unknown_gaps, last), (0, 0, Some(40)));
        // A number so far past the last one that the count cannot hold the gap is a loss of
        // unknown size, never one below zero, and the largest number is read like any other.
        let (mut t, mut last) = (Tally::default(), Some(1));
        for seq in [u64::MAX, u64::MAX, 3, 9] {
            count_seq(
                seq,
                &mut last,
                (&mut t.lost, &mut t.unknown_gaps),
                &mut pending,
            );
        }
        assert_eq!((t.lost, t.unknown_gaps, last), (5, 3, Some(9)));
        // Nor does a gap that fits take a count already at its end past it.
        let (mut t, mut last) = (Tally::default(), Some(1));
        t.lost = i64::MAX;
        count_seq(
            4,
            &mut last,
            (&mut t.lost, &mut t.unknown_gaps),
            &mut pending,
        );
        assert_eq!((t.lost, t.unknown_gaps), (i64::MAX, 1));
    }

    #[test]
    fn a_message_the_filter_marked_unreadable_is_counted_once_and_never_again_as_lost() {
        // Two markers, then a gap of three: two of the numbers are the markers' messages, one
        // the kernel dropped. A marker no gap took in is still pending, and a restart takes in
        // every marker before it, since what was lost across it is of unknown size.
        let (mut t, mut last, mut pending) = (Tally::default(), Some(10), 2);
        count_seq(
            14,
            &mut last,
            (&mut t.lost, &mut t.unknown_gaps),
            &mut pending,
        );
        assert_eq!((t.lost, pending), (1, 0));
        let mut pending = 3;
        count_seq(
            16,
            &mut last,
            (&mut t.lost, &mut t.unknown_gaps),
            &mut pending,
        );
        assert_eq!((t.lost, pending), (1, 2));
        count_seq(
            17,
            &mut last,
            (&mut t.lost, &mut t.unknown_gaps),
            &mut pending,
        );
        assert_eq!((t.lost, pending), (1, 2));
        count_seq(
            3,
            &mut last,
            (&mut t.lost, &mut t.unknown_gaps),
            &mut pending,
        );
        assert_eq!((t.lost, t.unknown_gaps, pending), (1, 1, 0));
        // The filter's marker is told from a line that is not an object and from a message.
        assert_eq!(line(br#"{"unreadable":true}"#), Ok(Line::Marker));
        assert_eq!(line(br#""unreadable""#), Ok(Line::Unreadable));
        assert!(line(br#"{"unreadable":true,"event":{"exec":{}}}"#).is_err());
        assert!(line(br#"{"unreadable":false}"#).is_err());
    }

    /// What the lines say of each of `KEEPS`, by name: `-` not yet known, `x` not kept, `0`
    /// kept and never filled, `+<since>` arriving, `!<since>` no longer arriving.
    fn told(a: &Arrivals) -> Vec<String> {
        (0..KEEPS.len())
            .map(|i| match a.of(1 << i) {
                Arrival::Unknown => "-".to_string(),
                Arrival::NotKept => "x".to_string(),
                Arrival::Kept(None) => "0".to_string(),
                Arrival::Kept(Some(t)) => format!("+{t}"),
                Arrival::NoLonger(t) => format!("!{t}"),
            })
            .collect()
    }

    /// How many lines of its kind in a row without a value tell that `keep` stopped.
    fn most(keep: Keeps) -> u64 {
        MARKS.iter().find(|(_, k, _)| *k == keep).unwrap().2
    }

    #[test]
    fn a_field_the_collector_stops_filling_is_told_as_no_longer_arriving_and_since_when() {
        // No false calm after a macOS update renames a field or changes its shape, or after an
        // older filter is put back: the filter then writes the key with null, and the state
        // follows the lines read now. A field every process has (who it is, its code-signing
        // flags, its signer on a file event) no longer arrives from the first line without it;
        // the script, which few starts have, after `most(SCRIPT)` starts in a row without one.
        // Each says since the first line without a value, and arrives again from the next value.
        use crate::sigma::Kind::{File, Process};
        let mut a = Arrivals::default();
        a.line(Process, ALL_KEPT, ALL_KEPT, 10);
        a.line(File, IDENTITY | SIGNATURE, IDENTITY | SIGNATURE, 11);
        assert_eq!(told(&a), ["+11", "+10", "+11"]);
        // A start that gives no start time: who each process is no longer arrives.
        a.line(Process, ALL_KEPT, SIGNATURE, 20);
        assert_eq!(told(&a), ["!20", "+10", "+11"]);
        assert_eq!(a.not_arriving(), IDENTITY);
        assert_eq!(
            a.no_longer(),
            [crate::contract::v1::NoLongerArriving {
                name: "identity".into(),
                since: 20
            }]
        );
        a.line(Process, ALL_KEPT, SIGNATURE, 21);
        assert_eq!(told(&a), ["!20", "+10", "+11"]);
        // It arrives again from the next start that gives it.
        a.line(Process, ALL_KEPT, IDENTITY | SIGNATURE, 30);
        assert_eq!(told(&a), ["+30", "+10", "+11"]);
        // A file event whose program's signer is null: the signer no longer arrives.
        a.line(File, IDENTITY | SIGNATURE, IDENTITY, 31);
        assert_eq!(told(&a), ["+30", "+10", "!31"]);
        // Starts 20, 21 and 30 gave no script. The rest of a run of `most(SCRIPT)` keeps it
        // arriving until its last line, and then it no longer arrives, since the first of them.
        let run = most(SCRIPT);
        assert!(run > 4);
        for t in 0..run - 4 {
            a.line(Process, ALL_KEPT, IDENTITY | SIGNATURE, 100 + t as i64);
        }
        assert_eq!(told(&a)[1], "+10");
        a.line(Process, ALL_KEPT, IDENTITY | SIGNATURE, 5000);
        assert_eq!(told(&a)[1], "!20");
        a.line(Process, ALL_KEPT, IDENTITY | SIGNATURE, 5001);
        assert_eq!(told(&a)[1], "!20");
        // A line that lacks a key is an earlier collector's, whatever came before.
        a.line(Process, 0, 0, 5002);
        assert_eq!(told(&a), ["x", "x", "x"]);
        // And a key that is there with no value after it, kept and never filled.
        a.line(Process, ALL_KEPT, 0, 5003);
        assert_eq!(told(&a), ["0", "0", "0"]);
        assert_eq!(a.0[4], Arrival::NoLonger(31));
        // Both kinds that mark a group stopped: it stopped when the first of them did.
        let mut b = Arrivals::default();
        b.line(Process, ALL_KEPT, ALL_KEPT, 1);
        b.line(File, IDENTITY | SIGNATURE, IDENTITY | SIGNATURE, 2);
        b.line(File, IDENTITY | SIGNATURE, 0, 7);
        b.line(Process, ALL_KEPT, SCRIPT, 9);
        assert_eq!(told(&b), ["!7", "+1", "!7"]);
        // Each mark of a field every process has: one line of its kind without a value.
        for (kind, keep) in [
            (Process, IDENTITY),
            (Process, SIGNATURE),
            (File, IDENTITY),
            (File, SIGNATURE),
        ] {
            let mut c = Arrivals::default();
            c.line(Process, ALL_KEPT, ALL_KEPT, 1);
            c.line(File, IDENTITY | SIGNATURE, IDENTITY | SIGNATURE, 1);
            let kept = if kind == Process {
                ALL_KEPT
            } else {
                IDENTITY | SIGNATURE
            };
            c.line(kind, kept, kept & !keep, 5);
            assert_eq!(c.of(keep), Arrival::NoLonger(5), "{kind:?} {keep}");
        }
    }

    #[test]
    fn a_rarely_filled_field_is_not_told_as_stopped_by_starts_that_never_carry_it_by_nature() {
        // On the first install on a Mac one start in 32 named a script. Starts that are no
        // interpreter run on a script file carry its key with null, in runs as long as the work
        // of the moment makes them: up to one short of `most(SCRIPT)`, the script goes on
        // arriving since the first start that gave one, and who each process is and its
        // signer, which every start gives, go on arriving too.
        use crate::sigma::Kind::{File, Process};
        let mut a = Arrivals::default();
        a.line(File, IDENTITY | SIGNATURE, IDENTITY | SIGNATURE, 1_000);
        let mut t = 1_000;
        for run in [31, 0, 5, most(SCRIPT) - 1, 400, most(SCRIPT) - 1] {
            a.line(Process, ALL_KEPT, ALL_KEPT, t);
            for _ in 0..run {
                t += 1;
                a.line(Process, ALL_KEPT, IDENTITY | SIGNATURE, t);
            }
            assert_eq!(told(&a), ["+1000", "+1000", "+1000"], "a run of {run}");
            t += 1;
        }
        // A start without a value under a field every process has is no such run.
        a.line(Process, ALL_KEPT, SCRIPT | SIGNATURE, t);
        assert_eq!(told(&a), [format!("!{t}"), "+1000".into(), "+1000".into()]);
        // The run is 1,000 starts, the number docs/event-level.md states: changing one is
        // changing both.
        assert_eq!(most(SCRIPT), 1000);
    }

    /// A program start as the filter that keeps who each process is writes it, at `second`:
    /// the program's start time given or null, a script named or null.
    fn kept_start(seq: u64, second: i64, identity: bool, script: bool) -> String {
        let script = if script {
            r#"{"path":"/Users/example/run.sh"}"#
        } else {
            "null"
        };
        let line = kept_exec(
            r#""audit_token":{"pid":401,"pidversion":9401}"#,
            r#"{"pid":402,"euid":501,"pidversion":9402}"#,
            r#"{"pid":401,"pidversion":9300}"#,
            script,
        )
        .replace(
            r#""seq_num":7,"global_seq_num":7"#,
            &format!(r#""seq_num":{seq},"global_seq_num":{seq}"#),
        )
        .replace("2026-10-04T00:00:02.000002Z", &crate::view::iso(second));
        if identity {
            line + "\n"
        } else {
            line.replace(
                r#""start_time":"2026-10-04T00:00:01.900000Z""#,
                r#""start_time":null"#,
            ) + "\n"
        }
    }

    #[test]
    fn a_parent_s_arguments_are_read_only_for_a_rule_that_reads_them_or_a_finding_s_evidence() {
        // Reading a parent's line again costs a read of the log, and its arguments are kept
        // nowhere but a finding's evidence: no shipped rule reads them, so a medium match leaves
        // the parent's file unread, and only a high one, which raises a finding, reads it for its
        // evidence.
        use std::os::unix::fs::PermissionsExt;
        let dir = installed("parent-args");
        let line = |seq: u64,
                    image: &str,
                    args: &[&str],
                    (pid, version): (u64, u64),
                    parent: (u64, u64)| {
            let token = |(pid, version): (u64, u64)| {
                format!(r#"{{"pid":{pid},"euid":501,"pidversion":{version}}}"#)
            };
            format!(
                r#"{{"schema_version":1,"version":10,"seq_num":{seq},"global_seq_num":{seq},"time":"2026-10-04T00:00:02.000002Z","process":{{"executable":{{"path":"/bin/zsh"}},"audit_token":{},"start_time":"2026-10-04T00:00:01.900000Z"}},"event":{{"exec":{{"args":{},"cwd":{{"path":"/Users/example"}},"target":{{"executable":{{"path":"{image}"}},"audit_token":{},"start_time":"2026-10-04T00:00:01.900000Z","parent_audit_token":{},"ppid":{},"signing_id":"com.example.tool","team_id":null,"is_platform_binary":false}}}}}}}}"#,
                token((pid, version - 1)),
                serde_json::to_string(args).unwrap(),
                token((pid, version)),
                token(parent),
                parent.0,
            ) + "\n"
        };
        let now = 1_791_090_000;
        let f0 = "exec-20261004T00.jsonl";
        let f1 = "exec-20261004T01.jsonl";
        let parent = line(
            1,
            "/Users/example/bin/deploy",
            &["deploy", "--stage"],
            (401, 9401),
            (1, 1),
        );
        let medium = line(
            2,
            "/usr/bin/sw_vers",
            &["sw_vers", "-productVersion"],
            (402, 9403),
            (401, 9401),
        );
        let high = line(
            3,
            "/bin/dd",
            &["dd", "if=/dev/zero", "bs=1", "count=1"],
            (403, 9405),
            (401, 9401),
        );
        write_at(&dir, f0, &parent, now - 20);
        let mut r = Reader::at(&dir, Left::default());
        r.relist(now - 15, u64::MAX, |_, _| {});
        assert!(matches!(r.found, Found::Read));
        r.wrote();
        // Make the parent's file unreadable after listing and before reading: reading the medium
        // match in the next file succeeds only because its parent's arguments are not read again.
        let p0 = dir.join(LOG).join(f0);
        write_at(&dir, f1, &medium, now - 10);
        r.relist(now - 5, u64::MAX, |_, _| {
            std::fs::set_permissions(&p0, std::fs::Permissions::from_mode(0o000)).unwrap();
        });
        std::fs::set_permissions(&p0, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(r.found, Found::Read), "{:?}", r.found);
        let med = r
            .batch
            .matched
            .order
            .iter()
            .find(|j| j.meta.id == "5de06a6f-673a-4fc0-8d48-bcfe3837b033")
            .unwrap();
        assert_eq!(
            med.parent.as_ref().unwrap().found,
            crate::parents::Found::OwnStart
        );
        r.wrote();
        // The high match raises a finding and reads the parent's arguments for its evidence.
        write_at(&dir, f1, &high, now - 2);
        r.relist(now, u64::MAX, |_, _| {});
        assert!(matches!(r.found, Found::Read), "{:?}", r.found);
        let ev = r.batch.matched.rules["95361ce5-c891-4b0a-87ca-e24607884a96"]
            .first
            .as_ref()
            .unwrap();
        let Evidence::Start(s) = &ev.event else {
            panic!("expected start evidence");
        };
        let p = s.parent_seen.as_deref().unwrap();
        assert_eq!(p.found, crate::parents::Found::OwnStart);
        let deploy = ["deploy", "--stage"].map(String::from).to_vec();
        assert_eq!(p.args, Some(deploy));
    }

    /// A system root of its own for a test, with the collector installed and its log empty.
    fn installed(tag: &str) -> crate::common::Scratch {
        let dir = crate::common::Scratch::at(
            std::env::temp_dir().join(format!("immunity-events-{tag}-{}", std::process::id())),
        );
        std::fs::create_dir_all(dir.join(LOG)).unwrap();
        let plist = dir.join(PLIST);
        std::fs::create_dir_all(plist.parent().unwrap()).unwrap();
        std::fs::write(&plist, "<plist/>").unwrap();
        dir
    }

    /// One reading of every whole line of the log under `root` at `now`, committed, as a full
    /// check reads it.
    fn reading(conn: &mut Connection, root: &Path, now: i64) -> Outcome {
        read_in(conn, root, now, true)
    }

    /// The same reading, in a transaction left to roll back unless `commit`: one that met a busy
    /// store at its commit, or failed after it read.
    fn read_in(conn: &mut Connection, root: &Path, now: i64, commit: bool) -> Outcome {
        let tx = conn.transaction().unwrap();
        crate::store::put_entity(&tx, "machine:mac").unwrap();
        let out = read(&tx, "events-1", "machine:mac", root, now).unwrap();
        if commit {
            tx.commit().unwrap();
        }
        out
    }

    /// Appends `text` to the log file `name` under `root`, then gives it `at` as the time it was
    /// last written.
    fn write_at(root: &Path, name: &str, text: &str, at: i64) {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(root.join(LOG).join(name))
            .unwrap();
        f.write_all(text.as_bytes()).unwrap();
        f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(at as u64))
            .unwrap();
    }

    /// A reader of the log under `root` from `left`, which has read every whole line to the end.
    fn whole_log(root: &Path, left: &Left, now: i64) -> Reader {
        let mut r = Reader::at(root, left.clone());
        r.relist(now, u64::MAX, |_, _| {});
        assert!(
            matches!(r.found, Found::Read),
            "the log is read: {:?}",
            r.found
        );
        r
    }

    fn looked(root: &Path, left: &Left, now: i64) -> Left {
        whole_log(root, left, now).left
    }

    #[test]
    fn lines_of_an_earlier_collector_read_before_or_after_the_current_one_s_do_not_change_what_is_told()
     {
        // No false calm after a downgrade. An earlier collector names its files by the hour, and
        // they sort before a later collector's, so after a downgrade the files the later one
        // wrote before are read after what the earlier one writes now. What the core's reading
        // tells comes from the file being written now, however the names sort.
        let now = 1_791_090_000;
        let earlier = "exec-20261004T00.jsonl";
        let later = "exec-20261004T000013-20261004T000000.jsonl";
        let kept = kept_start(1, now - 100, true, false);
        let old = exec(2, OBJECT) + "\n";
        // A file event as each collector writes it: the later one keeps who acted and its
        // signer.
        let old_file = created(1, "/Users/example/a") + "\n";
        let kept_file = old_file.replace(
            r#"{"executable":{"path":"/usr/bin/curl"}}"#,
            r#"{"executable":{"path":"/usr/bin/curl"},"audit_token":{"pid":402,"pidversion":9402},"start_time":"2026-10-04T00:00:01.900000Z","signing_id":"com.example.tool","codesigning_flags":570522385}"#,
        );
        assert_ne!(kept_file, old_file);
        // An upgrade: the earlier collector's file written first, the later one's after. No
        // file event was read, so who acts on files is not yet known.
        let up = installed("arrival-upgrade");
        write_at(&up, earlier, &old, now - 200);
        write_at(&up, later, &kept, now - 100);
        assert_eq!(
            told(&looked(&up, &Left::default(), now).arrivals),
            ["-", "0", "-"]
        );
        // The earlier collector put back: its lines, written now, say what is kept, though its
        // file is read first and the later collector's after it. It has written a file event
        // and no program start yet, so what program starts carry is not yet known. A file the
        // later collector left empty, written last, holds nothing to tell.
        let down = installed("arrival-downgrade");
        write_at(&down, later, &(kept.clone() + &kept_file), now - 200);
        write_at(&down, earlier, &old_file, now - 100);
        write_at(&down, "exec-20261004T000013-20261004T060000.jsonl", "", now);
        let read = looked(&down, &Left::default(), now);
        assert_eq!(told(&read.arrivals), ["x", "-", "x"]);
        // Read on: the earlier collector goes on writing, and the later one's file holds
        // nothing new.
        write_at(&down, earlier, &(exec(3, OBJECT) + "\n"), now - 50);
        let read = looked(&down, &read, now);
        assert_eq!(told(&read.arrivals), ["x", "x", "x"]);
        // The later collector installed again: told from its first line.
        write_at(&down, later, &kept_start(4, now - 10, true, true), now - 10);
        assert_eq!(
            told(&looked(&down, &read, now).arrivals),
            ["x", "+1791089990", "x"]
        );
        // A clock set back: the file being written has the earlier name and the earlier time of
        // the two, and the other, written before with the clock ahead, held values its
        // collector no longer gives. Only the file that grows speaks.
        let back = installed("arrival-clock");
        let ahead_name = "exec-20261004T000013-20261004T050000.jsonl";
        let back_name = "exec-20261004T000013-20261004T010000.jsonl";
        write_at(&back, ahead_name, &kept, now);
        write_at(&back, back_name, &kept, now - 3600);
        let read = looked(&back, &Left::default(), now);
        write_at(
            &back,
            back_name,
            &kept_start(5, now - 3500, false, false),
            now - 3500,
        );
        // Who the program started is, in a program start: no file event was read.
        let stopped = Arrival::NoLonger(now - 3500);
        assert_eq!(looked(&back, &read, now).arrivals.0[0], stopped);
        for root in [up, down, back] {
            let _ = std::fs::remove_dir_all(root);
        }
    }

    #[test]
    fn a_run_of_lines_without_a_value_is_counted_across_readings() {
        // The core reads every ten seconds, so the run of starts without a script goes on from
        // where the last reading left it, in the store.
        let now = 1_791_090_000;
        let root = installed("arrival-run");
        let name = "exec-20261004T000013-20261004T000000.jsonl";
        let starts = |from: u64, n: u64| -> String {
            (from..from + n)
                .map(|seq| kept_start(seq, now - 5000 + seq as i64, true, seq == 1))
                .collect()
        };
        let run = most(SCRIPT);
        write_at(&root, name, &starts(1, run / 2), now - 2);
        let mut conn = crate::store::open_or_make(&root.join("store.db")).unwrap();
        let read = |conn: &mut rusqlite::Connection| {
            reading(conn, &root, now);
            told(&arrivals(conn).unwrap())
        };
        assert_eq!(read(&mut conn)[1], format!("+{}", now - 4999));
        write_at(
            &root,
            name,
            &starts(run / 2 + 1, run - run / 2 + 1),
            now - 1,
        );
        assert_eq!(read(&mut conn)[1], format!("!{}", now - 4998));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_bound_counts_the_starts_of_the_file_being_written_as_the_core_reads_them() {
        // The bound of a script's run is 1,000 starts of the file the collector is writing,
        // read by the core. A reading that finds new lines in two files, across a new file,
        // counts only the newer one's: 1,200 starts without a script over two files leave the
        // script arriving, and it no longer arrives once the newer file alone holds 1,000.
        let now = 1_791_090_000;
        let root = installed("arrival-bound");
        let older = "exec-20261004T000013-20261004T000000.jsonl";
        let newer = "exec-20261004T000013-20261004T010000.jsonl";
        let starts = |from: u64, to: u64| -> String {
            (from..to)
                .map(|seq| kept_start(seq, now - 5000 + seq as i64, true, seq == 1))
                .collect()
        };
        let first = kept_start(1, now - 4999, true, true);
        write_at(&root, older, &first, now - 3000);
        let read = looked(&root, &Left::default(), now);
        assert_eq!(told(&read.arrivals)[1], format!("+{}", now - 4999));
        write_at(&root, older, &starts(2, 602), now - 2000);
        write_at(&root, newer, &starts(602, 1202), now - 1000);
        let read = looked(&root, &read, now);
        assert_eq!(told(&read.arrivals)[1], format!("+{}", now - 4999));
        write_at(&root, newer, &starts(1202, 1602), now - 500);
        let read = looked(&root, &read, now);
        assert_eq!(told(&read.arrivals)[1], format!("!{}", now - 5000 + 602));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_stretch_names_what_its_lines_did_not_give_a_missing_key_or_an_empty_field_every_process_has()
     {
        // What `immunity matches` names beside the store's reading. A line of a kind without a
        // mark's key was not judged by a rule that reads it; a line with the key and no value
        // was judged without it when every process has the field. Most starts run no script,
        // so a start with the script's key and no value is not named. Each kind stands for its
        // own rules, and one line that did not give a field names it for the whole stretch.
        use crate::sigma::Kind::{File, Process};
        let after = |lines: &[(crate::sigma::Kind, Keeps, Keeps)]| {
            let mut lacked = Lacked::default();
            for (kind, kept, filled) in lines {
                lacked.line(*kind, *kept, *filled);
            }
            (lacked.of(Process), lacked.of(File))
        };
        let file = IDENTITY | SIGNATURE;
        assert_eq!(after(&[]), (0, 0));
        assert_eq!(
            after(&[(Process, ALL_KEPT, ALL_KEPT), (File, file, file)]),
            (0, 0)
        );
        assert_eq!(after(&[(Process, ALL_KEPT, IDENTITY | SIGNATURE)]), (0, 0));
        assert_eq!(
            after(&[(Process, IDENTITY | SIGNATURE, IDENTITY | SIGNATURE)]),
            (SCRIPT, 0)
        );
        assert_eq!(
            after(&[
                (Process, ALL_KEPT, SCRIPT | SIGNATURE),
                (Process, ALL_KEPT, ALL_KEPT)
            ]),
            (IDENTITY, 0)
        );
        assert_eq!(
            after(&[(Process, ALL_KEPT, IDENTITY | SCRIPT)]),
            (SIGNATURE, 0)
        );
        assert_eq!(after(&[(File, file, IDENTITY)]), (0, SIGNATURE));
        assert_eq!(after(&[(File, SIGNATURE, SIGNATURE)]), (0, IDENTITY));
        assert_eq!(after(&[(Process, 0, 0)]), (ALL_KEPT, 0));
    }

    #[test]
    fn every_kept_field_a_shipped_rule_reads_is_its_group_s_mark_and_filled_on_every_line() {
        // `immunity matches` names a rule whose group some line it read did not give (`Lacked`),
        // and that is whole only for a field that is its group's mark and that every line of
        // its kind fills: one line without it is then the collector not filling it. A group
        // filled only on some lines by nature, as the script is, is judged by the core's latest
        // reading alone, and an answer over starts that reading has not read stays quiet after
        // the collector stops filling it, until the reading has counted the bound, or for as
        // long as the core does not read. So no shipped rule may read one. Before one does, the
        // answer must say how many of the lines it judged the core's latest reading has not
        // read, and count that in what makes an answer quiet. A field that is not its group's
        // mark needs the same: what the mark says would not be what the rule reads.
        //
        // The kept fields known to be their group's mark, by kind, name and group. A field is
        // added here only when the key `MARKS` describes for it is the one its value comes from.
        // The parent's and effective parent's fields are not the mark either, and need no more: a
        // line that keeps who each process is and gives no parent or responsible token has that
        // process not found, and a field not known leaves a rule that reads it not judged, a row
        // told in `immunity matches`, never no match (`crate::sigma::unknown`).
        let marked_by_itself = [(
            crate::sigma::Kind::File,
            "process.code_signature.signing_id",
            SIGNATURE,
        )];
        let filled_on_every_line = |kind, keep| {
            MARKS
                .iter()
                .any(|(k, m, most)| *k == kind && *m == keep && *most == 1)
        };
        for source in crate::sigma::SOURCES {
            for &(kind, field, keep) in source.schema.kept {
                assert!(
                    marked_by_itself.contains(&(kind, field, keep))
                        || (crate::sigma::unknown::may_be_not_known(field) && keep == IDENTITY),
                    "{field} of {} is not its group's mark",
                    source.name
                );
                assert!(filled_on_every_line(kind, keep), "{field}");
            }
        }
        for rule in &Rules::shipped().rules {
            for keep in (0..KEEPS.len())
                .map(|i| 1 << i)
                .filter(|k| rule.needs & k != 0)
            {
                let kind = rule
                    .kind
                    .expect("a rule that needs a kept field has a kind");
                assert!(filled_on_every_line(kind, keep), "{}", rule.file);
            }
        }
    }

    #[test]
    fn a_run_no_build_stores_never_makes_calm_and_a_long_one_does_not_overflow() {
        // The store is a file a program running as the user can rewrite. A run of lines
        // without a value as long as its mark's bound, or longer, is told as no longer
        // arriving, since its first line; one shorter goes on. A run at the largest count
        // stays there instead of wrapping to none, in a debug build and a release one.
        let mut quiet = Quiet {
            lines: u64::MAX,
            from: 7,
        };
        let a = Arrival::Kept(Some(1)).after(&mut quiet, u64::MAX, true, false, 9);
        assert_eq!(a, Arrival::NoLonger(7));
        let dir = crate::common::Scratch::at(
            std::env::temp_dir().join(format!("immunity-events-forged-{}", std::process::id())),
        );
        std::fs::create_dir_all(&dir).unwrap();
        let conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
        conn.execute_batch(
            "INSERT INTO event_arrival VALUES ('program_start', 'script', 1, 5, NULL, 1000, 6);
             INSERT INTO event_arrival VALUES ('program_start', 'identity', 1, 5, NULL, 9, 6);
             INSERT INTO event_arrival VALUES ('file_event', 'identity', 1, 5, NULL, 1, 8);",
        )
        .unwrap();
        let a = arrivals(&conn).unwrap();
        assert_eq!(
            a.0,
            [
                Arrival::NoLonger(6),
                Arrival::NoLonger(6),
                Arrival::Unknown,
                Arrival::NoLonger(8),
                Arrival::Unknown,
            ]
        );
        conn.execute_batch("UPDATE event_arrival SET quiet = 999 WHERE keep = 'script';")
            .unwrap();
        let mut a = arrivals(&conn).unwrap();
        assert_eq!(a.0[1], Arrival::Kept(Some(5)));
        a.line(
            crate::sigma::Kind::Process,
            ALL_KEPT,
            IDENTITY | SIGNATURE,
            20,
        );
        assert_eq!(a.0[1], Arrival::NoLonger(6));
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }

    const BOOT: &str = "00000000-0000-4000-8000-000000000001";
    const T0: i64 = 1_790_000_000;
    const INSTALLED: i64 = T0 - 86_400;
    /// The time awake since the boot at `T0`.
    const U0: i64 = 50_000;

    fn up(up: i64) -> Option<Clocks> {
        Some(Clocks {
            boot: BOOT.to_string(),
            up,
        })
    }

    /// A Mac read again and again, which keeps its record from one reading to the next as
    /// `read` keeps it.
    #[derive(Default)]
    struct Mac(Awake);

    impl Mac {
        /// The state a reading at `now` tells of log files last written at `written`.
        fn read(&mut self, written: &[i64], clocks: Option<Clocks>, now: i64) -> &'static str {
            self.0.clocks = clocks;
            let (state, _, kept) = judge(Path::new("/invented"), INSTALLED, written, now, &self.0);
            self.0.before = kept;
            state
        }

        fn quiet(&self) -> Option<i64> {
            self.0.before.as_ref().map(|b| b.quiet)
        }
    }

    /// What today's calendar rule tells at `now` of log files last written at `written`.
    fn calendar(written: &[i64], now: i64) -> &'static str {
        Mac::default().read(written, None, now)
    }

    #[test]
    fn a_mac_that_slept_the_night_is_not_silent_on_waking_and_is_after_fifteen_awake_minutes() {
        // A line 5 minutes before a reading, the lid closed right after it for nine hours,
        // and a watcher that reads every ten seconds once the Mac wakes.
        let mut mac = Mac::default();
        let line = [T0 - 300];
        assert_eq!(mac.read(&line, up(U0), T0), RUNNING);
        let woke = T0 + 9 * 3600;
        assert_eq!(calendar(&line, woke + 10), SILENT);
        // An hour of readings at most, so that broken code fails here and does not spin.
        let first_silent = (1..360)
            .map(|k| woke + 10 * k)
            .find(|t| mac.read(&line, up(U0 + t - woke), *t) == SILENT);
        // 5 minutes before the night and 10 after it are not more than fifteen; ten seconds
        // more are.
        assert_eq!(first_silent, Some(woke + 610));
    }

    #[test]
    fn an_awake_mac_whose_collector_writes_nothing_is_told_silent_as_soon_as_the_calendar_says() {
        // A line just before the first reading and one a little later, then none.
        let line = |t: i64| [if t < T0 + 100 { T0 - 5 } else { T0 + 100 }];
        for every in [10, 3600] {
            let mut mac = Mac::default();
            let times: Vec<i64> = (0..10_000 / every).map(|k| T0 + k * every).collect();
            let told: Vec<_> = times
                .iter()
                .map(|t| mac.read(&line(*t), up(U0 + t - T0), *t))
                .collect();
            let calendar: Vec<_> = times.iter().map(|t| calendar(&line(*t), *t)).collect();
            assert_eq!(told, calendar, "a reading every {every} seconds");
            assert!(told.contains(&SILENT));
        }
    }

    #[test]
    fn a_new_line_starts_the_count_of_awake_time_again() {
        // Awake 890 seconds with no line at the reading before; a line 5 seconds after it,
        // then an hour asleep, and 30 seconds awake by the next reading.
        let mut mac = Mac(Awake {
            before: Some(Before {
                clocks: up(U0).unwrap(),
                written: Some(T0 - 890),
                quiet: 890,
            }),
            clocks: None,
        });
        assert_eq!(mac.read(&[T0 + 5], up(U0 + 30), T0 + 3630), RUNNING);
        assert_eq!(mac.quiet(), Some(30));
    }

    #[test]
    fn a_line_written_after_a_long_sleep_in_the_same_gap_counts_the_awake_time_since() {
        // Read at 2000, asleep from 2010 to 5610, a line at 5620, read at 6620.
        let mut mac = Mac::default();
        assert_eq!(mac.read(&[T0 + 1995], up(U0), T0 + 2000), RUNNING);
        assert_eq!(mac.read(&[T0 + 5620], up(U0 + 1020), T0 + 6620), SILENT);
        assert_eq!(mac.quiet(), Some(1000));
        // The line at 2005 instead, before the sleep: the time awake since the reading before,
        // less than the calendar's.
        let mut mac = Mac::default();
        mac.read(&[T0 + 1995], up(U0), T0 + 2000);
        assert_eq!(mac.read(&[T0 + 2005], up(U0 + 1020), T0 + 6620), SILENT);
        assert_eq!(mac.quiet(), Some(1020));
    }

    #[test]
    fn a_line_out_of_sight_for_one_reading_does_not_start_the_count_again_when_seen() {
        let mut mac = Mac::default();
        mac.read(&[T0 - 100], up(U0), T0);
        // The clock set back an hour: the line is dated ahead of it and has no age.
        mac.read(&[T0 - 100], up(U0 + 10), T0 + 10 - 3600);
        // The clock right again: the line is seen, and it is not a new one.
        mac.read(&[T0 - 100], up(U0 + 20), T0 + 20);
        assert_eq!(mac.quiet(), Some(120));
    }

    #[test]
    fn a_boot_id_is_taken_only_as_a_text_with_no_space_or_control_character() {
        let id = Some("AA16C49E-B983".to_string());
        assert_eq!(
            (boot_id(b"AA16C49E-B983\0"), boot_id(b"AA16C49E-B983")),
            (id.clone(), id)
        );
        for bad in [
            &b""[..],
            b"\0",
            b"AA16 B983\0",
            b"AA16\x01\0",
            b"AA\0B\0",
            b"\xff\xfe\0",
        ] {
            assert_eq!(boot_id(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_line_written_just_before_a_long_sleep_is_not_silence_at_the_first_reading_after() {
        let mut mac = Mac::default();
        assert_eq!(mac.read(&[T0 - 5], up(U0), T0), RUNNING);
        // A line 5 seconds later, asleep a second after it for nine hours.
        let read = T0 + 6 + 9 * 3600 + 10;
        assert_eq!(mac.read(&[T0 + 5], up(U0 + 16), read), RUNNING);
        assert_eq!(mac.quiet(), Some(16));
    }

    #[test]
    fn a_mac_that_was_off_is_not_silent_for_that_time_and_is_after_fifteen_awake_minutes() {
        let mut mac = Mac::default();
        let line = [T0 - 5];
        assert_eq!(mac.read(&line, up(U0), T0), RUNNING);
        // Shut down soon after, booted eight hours on; nothing written since.
        let booted = T0 + 8 * 3600;
        let after = |up| {
            Some(Clocks {
                boot: "00000000-0000-4000-8000-000000000002".to_string(),
                up,
            })
        };
        assert_eq!(calendar(&line, booted + 30), SILENT);
        let first_silent = (0..360)
            .map(|k| booted + 30 + 10 * k)
            .find(|t| mac.read(&line, after(t - booted), *t) == SILENT);
        assert_eq!(first_silent, Some(booted + 910));
    }

    #[test]
    fn a_log_file_removed_or_dated_ahead_is_not_taken_for_a_new_line() {
        let mut mac = Mac::default();
        assert_eq!(mac.read(&[T0 - 5, T0 - 2], up(U0), T0), RUNNING);
        // The tidy job removed the newest file: the count goes on.
        mac.read(&[T0 - 5], up(U0 + 10), T0 + 10);
        assert_eq!(mac.quiet(), Some(12));
        // It removed every file.
        mac.read(&[], up(U0 + 20), T0 + 20);
        assert_eq!(mac.quiet(), Some(22));
        // A file dated two hours ahead.
        mac.read(&[T0 + 7200], up(U0 + 30), T0 + 30);
        assert_eq!(mac.quiet(), Some(32));
    }

    #[test]
    fn a_clock_set_back_or_forward_moves_the_count_only_as_far_as_the_calendar_allows() {
        // Awake 100 seconds with no line at the reading before, 10 more by the next.
        let count = |now| {
            let before = Before {
                clocks: up(U0).unwrap(),
                written: Some(T0 - 100),
                quiet: 100,
            };
            quiet_awake(
                T0 - 100,
                Some(T0 - 100),
                Some(&before),
                up(U0 + 10).as_ref(),
                now,
            )
        };
        assert_eq!(count(T0 + 10), Some(110));
        assert_eq!(count(T0 + 10 + 3600), Some(110));
        assert_eq!(count(T0 + 10 - 120), Some(0));
        assert_eq!(count(T0 - 3600), None);
        // A time with no age is silent, as today.
        assert_eq!(calendar(&[], INSTALLED - 3600), SILENT);
    }

    #[test]
    fn with_no_record_or_one_that_does_not_hold_the_calendar_decides() {
        // Ten seconds awake since a record of 100 seconds with no line, a calendar of an hour.
        let now = T0 + 3600;
        let record = |up, quiet| Before {
            clocks: Clocks {
                boot: BOOT.to_string(),
                up,
            },
            written: Some(T0),
            quiet,
        };
        let held = record(U0, 100);
        let records = [None, Some(&record(U0 + 20, 100)), Some(&record(U0, -1))];
        for before in records {
            let quiet = quiet_awake(T0, Some(T0), before, up(U0 + 10).as_ref(), now);
            assert_eq!(quiet, Some(3600), "{before:?}");
        }
        let quiet = quiet_awake(T0, Some(T0), Some(&record(-1, 100)), up(10).as_ref(), now);
        assert_eq!(quiet, Some(3600));
        assert_eq!(
            quiet_awake(T0, Some(T0), Some(&held), None, now),
            Some(3600)
        );
        // A record made at the boot, one of no time without a line, and a reading in the same
        // second as the one before are records that hold.
        let at_boot = quiet_awake(T0, Some(T0), Some(&record(0, 100)), up(10).as_ref(), now);
        let none_yet = quiet_awake(
            T0,
            Some(T0),
            Some(&record(U0, 0)),
            up(U0 + 10).as_ref(),
            now,
        );
        let same_second = quiet_awake(T0, Some(T0), Some(&held), up(U0).as_ref(), now);
        assert_eq!(
            (at_boot, none_yet, same_second),
            (Some(110), Some(10), Some(100))
        );
        let quiet = quiet_awake(T0, Some(T0), Some(&held), up(U0 + 10).as_ref(), now);
        assert_eq!(quiet, Some(110));
    }

    #[test]
    fn a_reading_keeps_its_record_in_meta_and_the_store_still_opens_and_a_bad_record_is_none() {
        let dir = installed("awake");
        let path = dir.join("store.db");
        let now = crate::now_secs();
        write_at(
            &dir,
            "exec-20261004T00.jsonl",
            &(exec(1, OBJECT) + "\n"),
            now,
        );
        let read_at = |root: &Path| {
            let mut conn = crate::store::open_or_make(&path).unwrap();
            let tx = conn.transaction().unwrap();
            crate::store::put_entity(&tx, "machine:mac").unwrap();
            let state = read(&tx, "events-1", "machine:mac", root, now)
                .unwrap()
                .state;
            tx.commit().unwrap();
            state
        };
        read_at(&dir);
        let conn = crate::store::open(&path).unwrap();
        let b = before(&conn).unwrap().expect("the record is kept");
        assert_eq!((b.written, b.quiet), (Some(now), 0));
        assert_eq!(b.clocks.boot, Clocks::now().unwrap().boot);
        let set = |value: &dyn rusqlite::ToSql| {
            let sql = "UPDATE meta SET value = ?1 WHERE key = ?2";
            conn.execute(sql, params![value, AWAKE]).unwrap();
            before(&conn).unwrap()
        };
        for bad in [
            "",
            "b 1 2",
            "b 1 2 3 4",
            "b x 2 3",
            "b 1  2 3",
            "b 1 2 3.5",
            "b 1 none 3",
        ] {
            assert_eq!(set(&bad), None, "{bad:?}");
        }
        assert_eq!(set(&7), None);
        assert_eq!(set(&vec![0xffu8, 0xfe]), None);
        assert_eq!(set(&format!("{} 1 - 3", "b".repeat(123))), None);
        assert!(set(&format!("{} 1 - 3", "b".repeat(122))).is_some());
        assert_eq!(set(&"b 1 - 3").map(|b| b.written), Some(None));
        // Text that is not UTF-8: no record, and the reading judges and writes the row again.
        let sql = "UPDATE meta SET value = CAST(x'ff2031202d2033' AS TEXT) WHERE key = ?1";
        conn.execute(sql, [AWAKE]).unwrap();
        assert_eq!(before(&conn).unwrap(), None);
        drop(conn);
        assert_eq!(read_at(&dir), RUNNING);
        let conn = crate::store::open(&path).unwrap();
        assert!(before(&conn).unwrap().is_some());
        // After a sleep the line is five hours old; a reading that fails keeps the row, so the
        // next one counts the time awake and not the calendar's.
        let clocks = Clocks::now().unwrap();
        let line = now - 5 * 3600;
        let row = format!("{} {} {line} 0", clocks.boot, clocks.up);
        let set_row = "UPDATE meta SET value = ?1 WHERE key = ?2";
        conn.execute(set_row, params![row, AWAKE]).unwrap();
        drop(conn);
        write_at(&dir, "exec-20261004T00.jsonl", "", line);
        let (log, aside) = (dir.join(LOG), dir.join("log-aside"));
        std::fs::rename(&log, &aside).unwrap();
        std::fs::write(&log, "").unwrap();
        assert_eq!(read_at(&dir), FAILED);
        std::fs::remove_file(&log).unwrap();
        std::fs::rename(&aside, &log).unwrap();
        assert_eq!(read_at(&dir), RUNNING);
        // A reading that finds no level keeps nothing to count from.
        std::fs::remove_file(dir.join(PLIST)).unwrap();
        read_at(&dir);
        let left = before(&crate::store::open(&path).unwrap()).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(left, None);
    }

    #[test]
    fn line_reader_matches_json_semantics_for_duplicates_wrong_types_nulls_and_tokens() {
        // Non-objects, trailing garbage, and malformed syntax inside skipped/wrong-type values.
        for bad in [
            b"".as_slice(),
            b"123",
            b"[1,2]",
            b"\"text\"",
            b"true",
            b"null",
            b"{} trailing",
            b"{\"schema_version\":1,\"event\":{\"exec\":{\"target\":{\"signing_id\":[1,}}}}",
            b"{\"schema_version\":1,\"event\":{\"exec\":{\"target\":{\"signing_id\":{\"a\":}}}}}",
        ] {
            assert_eq!(
                line(bad),
                Ok(Line::Unreadable),
                "{:?}",
                std::str::from_utf8(bad)
            );
        }

        // Marker requires exact boolean true and absent `event` key (`"event": null` is present).
        assert_eq!(line(br#"{"unreadable":true}"#), Ok(Line::Marker));
        for non_marker in [
            br#"{"unreadable":true,"event":null}"#.as_slice(),
            br#"{"unreadable":"true"}"#,
            br#"{"unreadable":1}"#,
            br#"{"unreadable":true,"unreadable":false}"#,
        ] {
            let err = line(non_marker).unwrap_err();
            assert!(err.contains("schema_version"), "{err}");
        }
        assert!(
            line(br#"{"schema_version":1,"event":null}"#)
                .unwrap_err()
                .contains("an event")
        );

        // `"create": null` / `"rename": null` are still file lines with `event: None`;
        // `"exec": null` and `"exec": {}` lack `event.exec.target`, while `"target": null`
        // passes the target check and lacks `event.exec.target.audit_token`.
        assert_eq!(
            line(br#"{"schema_version":1,"seq_num":4,"event":{"create":null}}"#),
            Ok(Line::File {
                kind: 0,
                seq: Some(4),
                event: None,
            })
        );
        assert_eq!(
            line(br#"{"schema_version":1,"seq_num":5,"event":{"rename":null}}"#),
            Ok(Line::File {
                kind: 1,
                seq: Some(5),
                event: None,
            })
        );
        assert!(
            line(br#"{"schema_version":1,"seq_num":1,"event":{"exec":null}}"#)
                .unwrap_err()
                .contains("event.exec.target")
        );
        assert!(
            line(br#"{"schema_version":1,"seq_num":1,"event":{"exec":{}}}"#)
                .unwrap_err()
                .contains("event.exec.target")
        );
        assert!(
            line(br#"{"schema_version":1,"seq_num":1,"event":{"exec":{"target":null}}}"#)
                .unwrap_err()
                .contains("event.exec.target.audit_token")
        );

        // Duplicate keys (last-wins), escaped keys, `null` MARKS keys, and wrong-typed optional
        // fields parse cleanly without turning into `Line::Unreadable`.
        let dup_and_wrong = br#"{
            "a\"b": 1,
            "\u0073chema_version": 2,
            "schema_version": 1,
            "seq_num": 1,
            "seq_num": 9,
            "version": -1,
            "time": "2026-10-04T00:00:02Z",
            "process": 42,
            "event": {
                "exec": {
                    "args": [1],
                    "args": ["tool", "-v"],
                    "cwd": 7,
                    "script": null,
                    "target": {
                        "executable": {"ignored": 1, "path": "/old", "path": "/usr/bin/tool"},
                        "audit_token": {"\u0070id": 1, "pid": 77, "euid": 501, "ruid": 502, "egid": 20, "rgid": 21, "pidversion": 3, "extra": true},
                        "parent_audit_token": "bad",
                        "responsible_audit_token": [1, 2, 3, 4, 5, 6, 7],
                        "ppid": -5,
                        "group_id": 1.5,
                        "signing_id": [1, 2],
                        "team_id": {"k": 1},
                        "is_platform_binary": "yes",
                        "start_time": null,
                        "codesigning_flags": 9223372036854775808
                    }
                }
            }
        }"#;
        let Ok(Line::Exec {
            seq,
            version,
            start,
        }) = line(dup_and_wrong)
        else {
            panic!("expected Line::Exec");
        };
        assert_eq!(seq, 9);
        assert_eq!(version, None);
        assert_eq!(start.executable, "/usr/bin/tool");
        assert_eq!(start.args, vec!["tool", "-v"]);
        assert_eq!(start.pid, 77);
        assert_eq!(start.parent_pid, Some(-5));
        assert_eq!(start.user_id, Some(501));
        assert_eq!(start.who.pid_version, Some(3));
        assert_eq!(start.who.users.real_user_id, Some(502));
        assert_eq!(start.who.users.group_id, Some(20));
        assert_eq!(start.who.users.real_group_id, Some(21));
        assert_eq!(start.who.process_group, None);
        assert_eq!(start.signing_id, None);
        assert_eq!(start.team_id, None);
        assert_eq!(start.platform_binary, None);
        assert_eq!(start.working_directory, None);
        assert_eq!(start.who.codesigning_flags, None);
        assert_eq!(start.who.started, None);
        assert_eq!(start.who.script, None);
        assert_eq!(start.who.parent, Identity::default());
        assert_eq!(start.who.responsible, Identity::default());
        assert_eq!(start.kept, IDENTITY | SCRIPT | SIGNATURE);

        // 8-word array `audit_token` shape vs wrong lengths (7 and 9 words).
        let arr_token = br#"{
            "schema_version": 1,
            "seq_num": 2,
            "time": "2026-10-04T00:00:02Z",
            "event": {
                "exec": {
                    "args": ["tool"],
                    "target": {
                        "executable": {"path": "/usr/bin/tool"},
                        "audit_token": [0, 501, 20, 502, 21, 99, 100, 7],
                        "parent_audit_token": [0, 0, 0, 0, 0, 10, 0, 2],
                        "responsible_audit_token": [0, 0, 0, 0, 0, 11, 0, 3, 999]
                    }
                }
            }
        }"#;
        let Ok(Line::Exec { start, .. }) = line(arr_token) else {
            panic!("expected Line::Exec for 8-word audit_token");
        };
        assert_eq!(start.pid, 99);
        assert_eq!(start.user_id, Some(501));
        assert_eq!(start.who.pid_version, Some(7));
        assert_eq!(start.who.users.real_user_id, Some(502));
        assert_eq!(start.who.users.group_id, Some(20));
        assert_eq!(start.who.users.real_group_id, Some(21));
        assert_eq!(start.who.parent.pid, Some(10));
        assert_eq!(start.who.parent.pid_version, Some(2));
        assert_eq!(start.who.responsible, Identity::default());
        assert_eq!(start.kept, 0);

        // Wrong-typed required fields return the exact missing-field errors, never Unreadable.
        for (expected, raw) in [
            (
                "seq_num",
                r#"{"schema_version":1,"seq_num":-1,"time":"2026-10-04T00:00:02Z","event":{"exec":{"args":[],"target":{"executable":{"path":"/a"},"audit_token":{"pid":1}}}}}"#,
            ),
            (
                "seq_num",
                r#"{"schema_version":1,"seq_num":"1","time":"2026-10-04T00:00:02Z","event":{"exec":{"args":[],"target":{"executable":{"path":"/a"},"audit_token":{"pid":1}}}}}"#,
            ),
            (
                "time",
                r#"{"schema_version":1,"seq_num":1,"time":42,"event":{"exec":{"args":[],"target":{"executable":{"path":"/a"},"audit_token":{"pid":1}}}}}"#,
            ),
            (
                "event.exec.target.executable.path",
                r#"{"schema_version":1,"seq_num":1,"time":"2026-10-04T00:00:02Z","event":{"exec":{"args":[],"target":{"executable":7,"audit_token":{"pid":1}}}}}"#,
            ),
            (
                "event.exec.args",
                r#"{"schema_version":1,"seq_num":1,"time":"2026-10-04T00:00:02Z","event":{"exec":{"args":["ok",2],"target":{"executable":{"path":"/a"},"audit_token":{"pid":1}}}}}"#,
            ),
            (
                "event.exec.args",
                r#"{"schema_version":1,"seq_num":1,"time":"2026-10-04T00:00:02Z","event":{"exec":{"args":"nope","target":{"executable":{"path":"/a"},"audit_token":{"pid":1}}}}}"#,
            ),
            (
                "event.exec.target.audit_token",
                r#"{"schema_version":1,"seq_num":1,"time":"2026-10-04T00:00:02Z","event":{"exec":{"args":[],"target":{"executable":{"path":"/a"},"audit_token":[0,1,2,3,4,5,6]}}}}"#,
            ),
            (
                "event.exec.target.audit_token",
                r#"{"schema_version":1,"seq_num":1,"time":"2026-10-04T00:00:02Z","event":{"exec":{"args":[],"target":{"executable":{"path":"/a"},"audit_token":[0,1,2,3,4,"bad",6,7]}}}}"#,
            ),
        ] {
            let err = line(raw.as_bytes()).unwrap_err();
            assert!(err.contains(expected), "{expected}: {err}");
        }

        // File event duplicate keys and `null` MARKS keys (`start_time`, `signing_id`).
        let file_dup = br#"{
            "schema_version": 1,
            "seq_num": 3,
            "time": "2026-10-04T00:00:02Z",
            "process": {
                "executable": {"path": "/usr/bin/touch"},
                "start_time": null,
                "signing_id": "first",
                "signing_id": null
            },
            "event": {
                "create": {"ignored": 1, "destination": "/tmp/a", "destination": "/tmp/b"}
            }
        }"#;
        let Ok(Line::File {
            kind: 0,
            seq: Some(3),
            event: Some(ev),
        }) = line(file_dup)
        else {
            panic!("expected Line::File");
        };
        assert_eq!(ev.path, "/tmp/b");
        assert_eq!(ev.signing_id, None);
        assert_eq!(ev.instigator.started, None);
        assert_eq!(ev.kept, IDENTITY | SIGNATURE);

        // Duplicate `create` overwritten by `null` yields `event: None`.
        assert_eq!(
            line(br#"{"schema_version":1,"seq_num":3,"time":"2026-10-04T00:00:02Z","process":{"executable":{"path":"/usr/bin/touch"}},"event":{"create":{"destination":"/tmp/a"},"create":null}}"#),
            Ok(Line::File {
                kind: 0,
                seq: Some(3),
                event: None,
            })
        );

        // Ignored fields and wrong-typed containers still reject lone UTF-16 surrogates and
        // out-of-range floats as `Line::Unreadable`.
        for unreadable in [
            &br#"{"schema_version":1,"event":{"fork":{"note":"\uD800"}}}"#[..],
            br#"{"unreadable":true,"extra":1e309}"#,
            br#"{"schema_version":1,"seq_num":[1e309],"event":{"exec":{}}}"#,
        ] {
            assert_eq!(line(unreadable), Ok(Line::Unreadable));
        }
    }

    #[test]
    fn line_at_run_returns_the_collector_run_only_when_the_file_name_carries_one() {
        let at = |file: &str| LineAt {
            file: file.to_string(),
            row: 1,
            offset: 0,
        };
        assert_eq!(
            at("exec-20261004T000013-20261004T000000.jsonl").run(),
            Some(20261004000013)
        );
        // Rotated file in the same run gives the same run number.
        assert_eq!(
            at("exec-20261004T000013-20261004T010000.jsonl").run(),
            Some(20261004000013)
        );
        // A later run gives a different run number.
        assert_eq!(
            at("exec-20261004T010000-20261004T010000.jsonl").run(),
            Some(20261004010000)
        );
        // Earlier collector files name only the hour (run == 0): no run is known.
        assert_eq!(at("exec-20261004T00.jsonl").run(), None);
        // Non-collector names carry no run.
        assert_eq!(at("other.jsonl").run(), None);
    }

    #[test]
    fn rare_file_event_kinds_are_read_counted_and_unreadable_shapes_are_counted_never_dropped() {
        let dir = crate::common::Scratch::new("rare-kinds-reader");
        let root = dir.join("root");
        let plist = root.join(PLIST);
        let collects_path = root.join(COLLECTS);
        let log_dir = root.join(LOG);
        std::fs::create_dir_all(plist.parent().unwrap()).unwrap();
        std::fs::create_dir_all(collects_path.parent().unwrap()).unwrap();
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::write(&plist, b"<plist/>").unwrap();
        std::fs::write(
            &collects_path,
            br#"["/usr/bin/eslogger","exec","create","rename","deleteextattr","gatekeeper_user_override"]"#,
        )
        .unwrap();

        // Direct line parsing: valid deleteextattr and gatekeeper_user_override.
        let del_ok = br#"{"schema_version":1,"seq_num":10,"time":"2026-10-04T00:00:01Z","process":{"executable":{"path":"/usr/bin/xattr"},"audit_token":{"pid":501,"pidversion":2,"euid":501},"start_time":"2026-10-04T00:00:00Z","signing_id":"com.apple.xattr","team_id":null,"is_platform_binary":true,"codesigning_flags":570522385},"event":{"deleteextattr":{"target":"/Users/example/Downloads/tool.dmg","extattr":"com.apple.quarantine"}}}"#;
        let Ok(Line::File {
            kind: 2,
            seq: Some(10),
            event: Some(ev),
        }) = line(del_ok)
        else {
            panic!("expected valid deleteextattr");
        };
        assert_eq!(ev.action, "deleteextattr");
        assert_eq!(ev.path, "/Users/example/Downloads/tool.dmg");
        assert_eq!(ev.source, None);
        assert_eq!(ev.attribute.as_deref(), Some("com.apple.quarantine"));
        assert_eq!(ev.executable, "/usr/bin/xattr");
        assert_eq!(ev.signing_id.as_deref(), Some("com.apple.xattr"));

        let gk_ok = br#"{"schema_version":1,"seq_num":40,"time":"2026-10-04T00:00:02Z","process":{"executable":{"path":"/usr/sbin/spctl"},"audit_token":{"pid":502,"pidversion":3,"euid":0},"start_time":"2026-10-04T00:00:00Z","signing_id":"com.apple.spctl"},"event":{"gatekeeper_user_override":{"file":"/Applications/Invented.app","sha256":"deadbeef"}}}"#;
        let Ok(Line::File {
            kind: 3,
            seq: Some(40),
            event: Some(ev),
        }) = line(gk_ok)
        else {
            panic!("expected valid gatekeeper_user_override");
        };
        assert_eq!(ev.action, "gatekeeper_user_override");
        assert_eq!(ev.path, "/Applications/Invented.app");
        assert_eq!(ev.source, None);
        assert_eq!(ev.attribute, None);
        assert_eq!(ev.executable, "/usr/sbin/spctl");

        // Unreadable shapes of both kinds are counted as unreadable file events (`event: None`),
        // never dropped and never a failed reading.
        for (expected_kind, bad) in [
            (
                2usize,
                &br#"{"schema_version":1,"seq_num":11,"time":"2026-10-04T00:00:03Z","event":{"deleteextattr":{}}}"#[..],
            ),
            (
                2,
                br#"{"schema_version":1,"seq_num":12,"time":"2026-10-04T00:00:03Z","process":{"executable":{"path":"/usr/bin/xattr"}},"event":{"deleteextattr":{"target":"/Users/example/a","extattr":""}}}"#,
            ),
            (
                2,
                br#"{"schema_version":1,"seq_num":13,"time":"2026-10-04T00:00:03Z","process":{"executable":{"path":"/usr/bin/xattr"}},"event":{"deleteextattr":{"target":"relative/path","extattr":"com.apple.quarantine"}}}"#,
            ),
            (
                3,
                br#"{"schema_version":1,"seq_num":41,"time":"2026-10-04T00:00:03Z","event":{"gatekeeper_user_override":{}}}"#,
            ),
            (
                3,
                br#"{"schema_version":1,"seq_num":42,"time":"2026-10-04T00:00:03Z","process":{"executable":{"path":"/usr/sbin/spctl"}},"event":{"gatekeeper_user_override":{"file":"relative/app"}}}"#,
            ),
        ] {
            assert_eq!(
                line(bad),
                Ok(Line::File {
                    kind: expected_kind,
                    seq: Some(match expected_kind {
                        2 => match bad {
                            b if b.windows(2).any(|w| w == b"11") => 11,
                            b if b.windows(2).any(|w| w == b"12") => 12,
                            _ => 13,
                        },
                        _ => match bad {
                            b if b.windows(2).any(|w| w == b"41") => 41,
                            _ => 42,
                        },
                    }),
                    event: None,
                })
            );
        }

        // End-to-end reader pass:
        // - First sighting of deleteextattr (seq 10) and gatekeeper_user_override (seq 40) is NOT a loss.
        // - A filter marker between seq 10 and seq 12 of deleteextattr is absorbed into the gap (0 lost, 1 unreadable).
        // - A gap from seq 12 to seq 15 of deleteextattr counts 2 lost.
        // - An unreadable gatekeeper_user_override at seq 41 counts 1 files_unreadable.
        // - A restart (seq 1 <= 41) on gatekeeper_user_override counts 1 files_unknown_gaps.
        let del_12 = br#"{"schema_version":1,"seq_num":12,"time":"2026-10-04T00:00:04Z","process":{"executable":{"path":"/usr/bin/xattr"}},"event":{"deleteextattr":{"target":"/Users/example/b","extattr":"com.apple.quarantine"}}}"#;
        let del_15 = br#"{"schema_version":1,"seq_num":15,"time":"2026-10-04T00:00:05Z","process":{"executable":{"path":"/usr/bin/xattr"}},"event":{"deleteextattr":{"target":"/Users/example/c","extattr":"com.apple.quarantine"}}}"#;
        let gk_unreadable = br#"{"schema_version":1,"seq_num":41,"time":"2026-10-04T00:00:06Z","event":{"gatekeeper_user_override":{}}}"#;
        let gk_restart = br#"{"schema_version":1,"seq_num":1,"time":"2026-10-04T00:00:07Z","process":{"executable":{"path":"/usr/sbin/spctl"}},"event":{"gatekeeper_user_override":{"file":"/Applications/Other.app"}}}"#;
        let exec_1 = br#"{"schema_version":1,"version":8,"seq_num":1,"time":"2026-10-04T00:00:01Z","process":{"executable":{"path":"/bin/sh"}},"event":{"exec":{"target":{"executable":{"path":"/usr/bin/true"},"audit_token":{"pid":500,"euid":501}},"args":["true"]}}}"#;
        let marker = br#"{"unreadable":true}"#;
        let mut content = Vec::new();
        for l in [
            exec_1.as_slice(),
            del_ok,
            marker,
            del_12,
            del_15,
            gk_ok,
            gk_unreadable,
            gk_restart,
        ] {
            content.extend_from_slice(l);
            content.push(b'\n');
        }
        std::fs::write(
            log_dir.join("exec-20261004T000000-20261004T000000.jsonl"),
            &content,
        )
        .unwrap();

        let now = crate::now_secs();
        let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
        let tx = conn.transaction().unwrap();
        crate::store::put_entity(&tx, "machine:mac").unwrap();
        read(&tx, "run-1", "machine:mac", &root, now).unwrap();
        tx.commit().unwrap();

        let lvl = level(&conn, now).unwrap().unwrap();
        assert_eq!(lvl.state, RUNNING);
        assert_eq!(lvl.files.since_check.files, 5);
        assert_eq!(lvl.files.since_check.lost, 2);
        assert_eq!(lvl.files.since_check.unknown_gaps, 1);
        assert_eq!(lvl.files.since_check.unreadable, 1);
        assert_eq!(lvl.since_check.unreadable, 1);
        assert_eq!(
            lvl.files.collected_mask(),
            FILE_CREATE | FILE_RENAME | FILE_DELETEEXTATTR | FILE_GATEKEEPER_OVERRIDE
        );

        let stored_seqs: Vec<(String, Option<i64>)> = conn
            .prepare("SELECT kind, last_seq FROM event_files ORDER BY kind")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(
            stored_seqs,
            vec![
                ("create".into(), None),
                ("deleteextattr".into(), Some(15)),
                ("gatekeeper_user_override".into(), Some(1)),
                ("rename".into(), None),
            ]
        );
        assert_eq!(file_log(&root).unwrap().len(), 1);
        assert!(basis(&conn).unwrap().contains("files:15"));

        // `message()` and `cannot_see()` reflect recorded and unrecorded kinds accurately.
        let mut with_arriving = lvl;
        with_arriving.arrivals = Arrivals::from([Arrival::Kept(Some(now)); 5]);
        let full_msg = message(&with_arriving);
        assert!(!full_msg.arriving.is_empty());
        let fe = full_msg.file_events.as_ref().unwrap();
        assert_eq!(
            fe.kinds,
            vec![
                "create",
                "rename",
                "deleteextattr",
                "gatekeeper_user_override"
            ]
        );
        assert!(fe.kinds_not_collected.is_empty());
        assert!(!full_msg.cannot_see.iter().any(|s| s == EXTATTR_NOT_SEEN));
        assert!(!full_msg.cannot_see.iter().any(|s| s == GATEKEEPER_NOT_SEEN));

        // Partial `collects` without `gatekeeper_user_override` and without both rare kinds.
        let mut partial = with_arriving;
        partial.files.kinds[3] = KindCollected {
            collected: false,
            why: Some(KIND_NOT_COLLECTED.to_string()),
        };
        let msg_no_gk = message(&partial);
        let fe = msg_no_gk.file_events.as_ref().unwrap();
        assert_eq!(fe.kinds, vec!["create", "rename", "deleteextattr"]);
        assert_eq!(fe.kinds_not_collected.len(), 1);
        assert_eq!(fe.kinds_not_collected[0].kind, "gatekeeper_user_override");
        assert_eq!(fe.kinds_not_collected[0].reason, KIND_NOT_COLLECTED);
        assert!(!msg_no_gk.cannot_see.iter().any(|s| s == EXTATTR_NOT_SEEN));
        assert!(
            msg_no_gk
                .cannot_see
                .iter()
                .any(|s| s == GATEKEEPER_NOT_SEEN)
        );

        partial.files.kinds[2] = KindCollected {
            collected: false,
            why: Some(KIND_NOT_COLLECTED.to_string()),
        };
        let msg_earlier = message(&partial);
        assert!(msg_earlier.cannot_see.iter().any(|s| s == EXTATTR_NOT_SEEN));
        assert!(
            msg_earlier
                .cannot_see
                .iter()
                .any(|s| s == GATEKEEPER_NOT_SEEN)
        );

        // When `create` is collected and `rename` is not, `level()` reports `files.collected = false`
        // with `rename`'s reason, and `message()` exposes it in `not_collected_reason`.
        conn.execute(
            "UPDATE event_files SET collected = 0, why = ?1 WHERE kind = 'rename'",
            [STARTS_ONLY],
        )
        .unwrap();
        let half = level(&conn, now).unwrap().unwrap();
        assert!(!half.files.collected);
        assert_eq!(half.files.why.as_deref(), Some(STARTS_ONLY));
        let half_msg = message(&half);
        assert_eq!(
            half_msg
                .file_events
                .as_ref()
                .unwrap()
                .not_collected_reason
                .as_deref(),
            Some(STARTS_ONLY)
        );
    }

    #[test]
    fn collects_reports_each_file_kind_from_every_state_of_the_record() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::common::Scratch::new("collects-per-kind");
        let root = dir.join("root");
        let plist = root.join(PLIST);
        let rec = root.join(COLLECTS);
        std::fs::create_dir_all(plist.parent().unwrap()).unwrap();
        std::fs::create_dir_all(rec.parent().unwrap()).unwrap();
        std::fs::write(&plist, b"<plist/>").unwrap();
        let daemon = std::fs::metadata(&plist).unwrap();

        let whys = |c: &FileCollects| -> [Option<&'static str>; 4] {
            std::array::from_fn(|k| c.0[k].as_ref().err().map(|e| e.why))
        };

        // 1. Missing `collects` file.
        let c = collects(&root, &daemon);
        assert_eq!(
            whys(&c),
            [
                Some(STARTS_ONLY),
                Some(STARTS_ONLY),
                Some(KIND_NOT_COLLECTED),
                Some(KIND_NOT_COLLECTED)
            ]
        );
        assert!(c.create_rename().is_err());

        // 2. Earlier collector (`exec create rename`): create/rename Ok, rare kinds KIND_NOT_COLLECTED.
        std::fs::write(&rec, br#"["/usr/bin/eslogger","exec","create","rename"]"#).unwrap();
        let c = collects(&root, &daemon);
        assert_eq!(
            whys(&c),
            [
                None,
                None,
                Some(KIND_NOT_COLLECTED),
                Some(KIND_NOT_COLLECTED)
            ]
        );
        assert!(c.create_rename().is_ok());

        // 3. macOS without gatekeeper_user_override: first three Ok, override KIND_NOT_COLLECTED.
        std::fs::write(
            &rec,
            br#"["/usr/bin/eslogger","exec","create","rename","deleteextattr"]"#,
        )
        .unwrap();
        let c = collects(&root, &daemon);
        assert_eq!(whys(&c), [None, None, None, Some(KIND_NOT_COLLECTED)]);
        assert!(c.create_rename().is_ok());

        // 4. Full collector with exact same mtime as launch daemon: all four Ok.
        std::fs::write(
            &rec,
            br#"["/usr/bin/eslogger","exec","create","rename","deleteextattr","gatekeeper_user_override"]"#,
        )
        .unwrap();
        std::fs::File::options()
            .append(true)
            .open(&rec)
            .unwrap()
            .set_modified(daemon.modified().unwrap())
            .unwrap();
        let c = collects(&root, &daemon);
        assert_eq!(whys(&c), [None, None, None, None]);

        // 5. Record older than launch daemon: REPLACED for every kind.
        let older = daemon.modified().unwrap() - std::time::Duration::from_secs(2);
        std::fs::File::options()
            .append(true)
            .open(&rec)
            .unwrap()
            .set_modified(older)
            .unwrap();
        let c = collects(&root, &daemon);
        assert_eq!(whys(&c), [Some(REPLACED); 4]);

        // 6. Invalid JSON: NOT_A_LIST for every kind.
        std::fs::write(&rec, b"not json").unwrap();
        let c = collects(&root, &daemon);
        assert_eq!(whys(&c), [Some(NOT_A_LIST); 4]);

        // 7. Unreadable record (mode 000): UNREAD_RECORD with errno for every kind.
        std::fs::set_permissions(&rec, std::fs::Permissions::from_mode(0o000)).unwrap();
        let c = collects(&root, &daemon);
        std::fs::set_permissions(&rec, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(whys(&c), [Some(UNREAD_RECORD); 4]);
        assert!(c.0.iter().all(|r| r.as_ref().unwrap_err().errno.is_some()));

        // 8. Unreachable parent directory (metadata fails with EACCES, not ENOENT): UNREAD_RECORD.
        let parent = rec.parent().unwrap();
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o000)).unwrap();
        let c = collects(&root, &daemon);
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(whys(&c), [Some(UNREAD_RECORD); 4]);
        assert!(c.0.iter().all(|r| r.as_ref().unwrap_err().errno.is_some()));
    }

    #[test]
    fn gatekeeper_override_line_raises_a_high_finding_in_the_store() {
        let dir = crate::common::Scratch::new("gk-finding");
        let root = dir.join("root");
        let log_dir = root.join(LOG);
        let plist = root.join(PLIST);
        let rec = root.join(COLLECTS);
        std::fs::create_dir_all(&log_dir).unwrap();
        std::fs::create_dir_all(plist.parent().unwrap()).unwrap();
        std::fs::create_dir_all(rec.parent().unwrap()).unwrap();
        std::fs::write(&plist, b"<plist/>").unwrap();
        std::fs::write(
            &rec,
            br#"["/usr/bin/eslogger","exec","create","rename","deleteextattr","gatekeeper_user_override"]"#,
        )
        .unwrap();
        let gk_line = br#"{"schema_version":1,"seq_num":1,"time":"2026-10-04T00:00:02Z","process":{"executable":{"path":"/usr/sbin/spctl"}},"event":{"gatekeeper_user_override":{"file":"/Applications/Example.app/Contents/MacOS/Example"}}}"#;
        let mut content = Vec::from(gk_line.as_slice());
        content.push(b'\n');
        std::fs::write(
            log_dir.join("exec-20261004T000000-20261004T000000.jsonl"),
            &content,
        )
        .unwrap();

        let now = crate::now_secs();
        let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
        let tx = conn.transaction().unwrap();
        crate::store::put_entity(&tx, "machine:mac").unwrap();
        read(&tx, "run-1", "machine:mac", &root, now).unwrap();
        tx.commit().unwrap();

        let found: Vec<(String, Option<&'static str>)> = crate::findings::needs(&conn, now)
            .unwrap()
            .items
            .into_iter()
            .map(|i| (i.rule, i.severity))
            .collect();
        assert_eq!(
            found,
            vec![(
                "elastic:8154d01d-04d1-4695-bcbb-95a1bb606355".to_string(),
                Some("high")
            )]
        );
    }
}
