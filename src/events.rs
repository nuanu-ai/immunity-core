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

use crate::store::Cause;
use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

mod arrivals;
mod collector;
mod counts;
mod decode;
mod evaluate;
mod fields;
mod level;
mod reader;
mod records;
mod types;

pub use arrivals::{Arrival, Arrivals, Lacked, names};
#[cfg(test)]
pub use collector::Looked;
pub use collector::{Source, own_collector_daemon, source_now};
pub use counts::{Counted, FileTally, TOTALS, Tally, basis, counted_between, totals};
pub use decode::{Line, instant, line};
pub(crate) use evaluate::{Walk, scan};
pub use fields::{
    ECS_FIELDS, ECS_KEPT, FILE_ECS_FIELDS, FILE_SIGMA_FIELDS, FileTake, SIGMA_FIELDS, SIGMA_KEPT,
    Take,
};
#[cfg(test)]
pub use level::{Files, HOURS, KindCollected, MINUTES};
pub use level::{
    Level, Series, Watching, in_words, level, message, minutes, served, served_readings, words,
};
#[cfg(test)]
pub(crate) use reader::replay_rows;
pub use reader::{Outcome, Reader, Replay, read, replay};
pub(crate) use records::line_hash;
pub use records::{
    AtLine, EFFECTIVE_PARENT_NOT_KNOWN, Evidence, Generation, Kept, LineAt, PARENT_NOT_KNOWN,
    at_line, evaluated_at, evaluator, generation, keep, marks, not_judged_after, raised_first,
    recorded, recorded_after, steps_of,
};
#[cfg(test)]
pub use types::Who;
pub use types::{FileEvent, Identity, ProcessStart};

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
    "program starts and file events while the level is not running, and those eslogger still held when the collector fell behind and started it anew",
    "program starts and file events the kernel dropped: counted, not seen",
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

// The tables are defined in `store/schema.rs` (`EVENTS`), and the kinds are seeded from `EVENT_KINDS`.

/// How many of a log file's first bytes tell it from another file under its name. A name and an
/// inode do not: macOS gives a freed inode to the next file made, and rotatelogs empties a file
/// and writes it again from its start after a failed write. The first line does, since it holds
/// eslogger's numbers and the time of its message, which the filter writes in its first 64 bytes,
/// before the program and any argument. Only their SHA-256 is kept, never the bytes: nothing of a
/// line reaches the store. A file whose first bytes are not those is another file, read from its
/// start, and the rows of the record on the one it replaced go with it.
const HEAD: usize = 64;

const FILTER_TEMPLATE: &[u8] =
    include_bytes!("../scripts/event-level/ai.nuanu.immunity.core.event-filter.plist");
const ESLOGGER_TEMPLATE: &[u8] =
    include_bytes!("../scripts/event-level/ai.nuanu.immunity.core.eslogger.plist");
const TIDY_TEMPLATE: &[u8] =
    include_bytes!("../scripts/event-level/ai.nuanu.immunity.core.event-tidy.plist");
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

/// The last `SAID_TAIL` bytes of a file, as text.
fn tail(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    file.seek(SeekFrom::Start(len.saturating_sub(SAID_TAIL)))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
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

#[cfg(test)]
mod tests {
    use super::*;
    use super::{
        arrivals::*, collector::*, counts::*, decode::*, evaluate::*, fields::*, level::*,
        reader::*, records::*, types::*,
    };
    use crate::sigma::{Meta, Rules, Subject};
    use rusqlite::{Connection, OptionalExtension, params};
    use serde_json::json;
    use std::collections::BTreeMap;

    mod arriving;
    mod batch;
    mod evidence;
    mod join;
    mod lines;
    mod own_daemons;
    mod run_boundary;
    mod sequences;
    mod served;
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

    /// An `exec` message as the filter writes it from eslogger's message version 10, with
    /// invented content.
    fn exec(seq: u64, token: &str) -> String {
        format!(
            r#"{{"schema_version":1,"version":10,"seq_num":{seq},"global_seq_num":{seq},"time":"2026-10-04T00:00:02.000002Z","process":{{"executable":{{"path":"/bin/zsh"}}}},"event":{{"exec":{{"args":["git","status","--short"],"cwd":{{"path":"/Users/example/dev/site"}},"target":{{"executable":{{"path":"/usr/bin/git"}},"audit_token":{token},"ppid":401,"signing_id":"com.apple.git","team_id":null,"is_platform_binary":true}}}}}}}}"#
        )
    }

    const OBJECT: &str = r#"{"pid":402,"euid":501}"#;
    const LIST: &str = "[501,501,20,501,20,402,100001,9002]";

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
        .replace("2026-10-04T00:00:02.000002Z", &crate::figures::iso(second));
        if identity {
            line + "\n"
        } else {
            line.replace(
                r#""start_time":"2026-10-04T00:00:01.900000Z""#,
                r#""start_time":null"#,
            ) + "\n"
        }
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
}
