//! The event level: every program start, every file created or renamed, every extended attribute
//! removed from a file, every Gatekeeper user override and every item added to what starts by
//! itself (where macOS gives them) on this Mac, as Apple's `eslogger` records them. This is the
//! level of access "Apple's `eslogger` as
//! administrator" in `docs/how-it-works.md`. The root daemon `immunity-collector` starts the sensor,
//! filters its output and writes the log. With the earlier jobs in `scripts/event-level/`, launchd runs
//! `/usr/bin/eslogger exec create rename` (plus `deleteextattr` and `gatekeeper_user_override`
//! when `eslogger --list-events` names them) into a FIFO, `immunity-filter` keeps of each message
//! only what this reader uses, under `eslogger`'s own names, and Apple's `rotatelogs` writes that
//! into a new file at each hour and at 128 MiB, in a folder only root and the installing account
//! can read; the root side deletes files older than a day, and the oldest while the log is over
//! its size cap, each time a file is started and at each run of the cleanup job, every minute,
//! and notes each deletion in `removed`. This reader runs as the owner, without rights, on the collection path: no model
//! and no network. It reads the log honestly and counts, and evaluates every program start and
//! file event it reads against SigmaHQ's published rules for macOS (`src/sigma.rs`), loaded once
//! per process. The store keeps no event: only where each log file was read up to, the last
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
//! filter writes for a message it could not read, which is counted as such and not as a loss. A
//! message of a kind other than `exec` and those of `FILE_KINDS` is counted and ignored. A message without a field this reader needs,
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
//! week. A match of a rule marked high or critical is also a finding: one per rule, and for
//! program starts per responsible program and project, not one per start, as SIEMs group alerts by a rule and fields of the event. A start is matched where it is read, inside the
//! reading's transaction, so a reading that fails or is rolled back has matched nothing and a
//! start read again after it is matched once.
//!
//! File events. The same collector subscribes to `FILE_KINDS` (those after `create` and `rename`
//! where macOS names them) as well, and its filter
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
//! file was created. So file events count as collected only when the collector's record of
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

mod arrivals;
mod collector;
mod counts;
mod evaluate;
mod fields;
mod level;
mod reader;
mod records;

pub use crate::event_log::decode::{Line, instant, line};
#[cfg(test)]
use crate::event_log::files::LINE;
#[cfg(test)]
pub(crate) use crate::event_log::files::list;
#[cfg(test)]
pub use crate::event_log::files::{
    COLLECTS, ESLOGGER_SAID, KIND_NOT_COLLECTED, LOG, PLIST, REPLACED, STARTS_ONLY,
};
pub use crate::event_log::files::{FILTER_PLIST, Held, SWITCH_PLIST, TIDY_PLIST, line_at};
pub(crate) use crate::event_log::files::{Key, LogFile};
#[cfg(test)]
pub use crate::event_log::types::Who;
pub use crate::event_log::types::{FileEvent, Identity, ProcessStart};
pub use crate::event_log::{CONNECTION_AT, FILE_KINDS, IDENTITY, Keeps};
#[cfg(test)]
pub use crate::event_log::{SCRIPT, SIGNATURE};
pub use arrivals::{Arrival, Arrivals, Lacked, names};
#[cfg(test)]
pub use collector::Looked;
pub use collector::{Source, TidyJob, collector_job, own_collector_daemon, source_now, tidy_job};
#[cfg(test)]
pub(crate) use counts::not_judged;
pub use counts::{Counted, FileTally, TOTALS, Tally, basis, counted_between, totals};
pub(crate) use evaluate::{Walk, scan};
pub use fields::{
    CONNECTION_ECS_FIELDS, ECS_FIELDS, ECS_KEPT, FILE_ECS_FIELDS, FILE_SIGMA_FIELDS, FileTake,
    SIGMA_FIELDS, SIGMA_KEPT, Signature, Take,
};
pub(crate) use fields::{LINKED, user_name};
#[cfg(test)]
pub use level::{Files, HOURS, KindCollected, MINUTES};
pub use level::{
    Level, Series, Watching, in_words, level, message, minutes, serve, served_readings, words,
};
#[cfg(test)]
pub use reader::read;
#[cfg(test)]
pub(crate) use reader::replay_rows;
pub use reader::{Outcome, Reader, Replay, read_after, replay};
pub(crate) use records::line_hash;
pub use records::{
    AtLine, Evidence, Generation, LineAt, Thing, at_line, evaluated_at, evaluator, generation,
    group, in_home, keep, marks, raised_first, recorded, recorded_after, steps_of,
};

/// The reader's name in coverage.
pub const READER: &str = "events";
/// The coverage kind of a reading.
pub const KIND: &str = "program starts on this Mac, from Apple's eslogger";
/// The coverage kind of a reading's file events, written while the level runs.
pub const KIND_FILES: &str = "file events on this Mac, from Apple's eslogger";
/// Journal note for a change to one of the collector's own launch daemons that leaves it equal to
/// what this build's installer writes.
pub const OWN_DAEMON_NOTE: &str = "the collector's own launch daemon as this build installs it";
/// Why the cap of the log is not known while the collector is installed and its tidy job is not.
pub const NO_TIDY: &str = "the tidy job's launch daemon is not installed, so nothing keeps the log under a cap; installing the event level again puts it back";
/// A set of `FILE_KINDS`, one bit for each in their order.
pub type FileKinds = u8;
pub const FILE_CREATE: FileKinds = 1;
pub const FILE_RENAME: FileKinds = 1 << 1;
pub const FILE_DELETEEXTATTR: FileKinds = 1 << 2;
pub const FILE_GATEKEEPER_OVERRIDE: FileKinds = 1 << 3;
pub const FILE_LAUNCH_ITEM: FileKinds = 1 << 4;
pub const FILE_SSH_SIGN_IN: FileKinds = 1 << 5;
pub const CONNECTION: FileKinds = 1 << CONNECTION_AT;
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
#[cfg(test)]
pub const ALL_KEPT: Keeps = IDENTITY | SCRIPT | SIGNATURE;
/// Beside `KEEPS`, and none of them: an event read while a writer gives connections
/// (`evaluate`). The steps of a sequence with a step over a connection need it, so none of them is
/// asked where that step can never come.
pub(crate) const CONNECTIONS_GIVEN: Keeps = 1 << KEEPS.len();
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
/// No line written while the Mac was awake for this long means the level does not record: the
/// most the limit in force ever is, and the limit when the cleanup job's launch daemon gives none
/// (`collector::tidy_job`). The programs the cleanup job starts are themselves program starts
/// `eslogger` records, so a level that runs on a Mac that is awake writes at least as often as
/// the job runs. A Mac that is asleep or off writes nothing, so that time is not counted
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
/// What `eslogger` prints when macOS refuses it Full Disk Access: the result code of
/// `es_new_client`, as Mullvad's parser matches it.
const NOT_PERMITTED: &str = "ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED";
/// The states of the level, as `event_level.state` serves them.
pub const NOT_INSTALLED: &str = "not_installed";
/// Stopped with `uninstall --keep-log`: the cleanup job and the log are kept, nothing records.
pub const PAUSED: &str = "paused";
pub const RUNNING: &str = "running";
pub const REFUSED: &str = "refused";
pub const FAILING: &str = "failing";
pub const SILENT: &str = "silent";
pub const FAILED: &str = "failed";
/// The word `event_level.state` holds while the store's first pass over the log is written part by
/// part and has not reached its end (`counts::put_part`). It is no state of the level and is never
/// served: the row then keeps only where the reading stands, and whoever asks for the level is
/// told there is none yet (`state`, `level`, `basis`).
const BEGUN: &str = "begun";

/// What this level cannot see, in its own words; `cannot_see` adds what this Mac's collector
/// does not record.
pub const CANNOT_SEE: [&str; 6] = [
    "connections: eslogger gives no network event",
    "changes to files that already exist, and files removed: the only file events are files created and renamed, extended attributes removed, Gatekeeper overrides, items added to what starts by itself and sign-ins over SSH, each where the collector installed here records it",
    "program starts and file events while the level is not running, and those eslogger still held when the collector fell behind and started it anew",
    "program starts and file events the kernel dropped: counted, not seen",
    "program starts and file events deleted to keep the log under its size cap before they were read: counted, not seen",
    "a program's environment: it is never written",
];
/// Why connections are not collected: no line of the run says a writer came, and one went.
pub const CONNECTIONS_NEVER: &str = "no program on this Mac gives connections as events";
pub const CONNECTIONS_ENDED: &str = "the program that gave connections as events has stopped";
/// What it cannot see of connections where they are collected as events, in place of the first of
/// `CANNOT_SEE`.
pub const CONNECTIONS_NOT_SEEN: &str = "connections of the kernel, connections made before their writer started, the program of a connection whose start has left the log, and the names of connections not made through the system's own networking interfaces";
/// What it cannot see while the collector installed here does not record files created and renamed.
pub const FILES_NOT_SEEN: &str =
    "files created and renamed: the collector installed here does not record them";
/// What it cannot see while the collector installed here does not record extended attributes removed.
pub const EXTATTR_NOT_SEEN: &str =
    "extended attributes removed from files: the collector installed here does not record them";
/// What it cannot see while the collector installed here does not record Gatekeeper overrides.
pub const GATEKEEPER_NOT_SEEN: &str =
    "Gatekeeper overrides: the collector installed here does not record them";
/// What it cannot see while the collector installed here does not record items added to what
/// starts by itself.
pub const LAUNCH_ITEMS_NOT_SEEN: &str = "apps and background helpers added to what starts by itself: the collector installed here does not record them";
/// What it cannot see while the collector installed here does not record sign-ins over SSH.
pub const SSH_SIGN_INS_NOT_SEEN: &str =
    "sign-ins to this Mac over SSH: the collector installed here does not record them";
/// What it cannot see while the collector installed here does not record forks.
pub const FORKS_NOT_SEEN: &str = "forks of processes, so the arguments of a parent that only forked are not known: the collector installed here does not record them";

// The tables are defined in `store/schema.rs` (`EVENTS`), and the kinds are seeded from `EVENT_KINDS`.

const FILTER_TEMPLATE: &[u8] =
    include_bytes!("../scripts/event-level/ai.nuanu.immunity.core.event-filter.plist");
const ESLOGGER_TEMPLATE: &[u8] =
    include_bytes!("../scripts/event-level/ai.nuanu.immunity.core.eslogger.plist");
const TIDY_TEMPLATE: &[u8] =
    include_bytes!("../scripts/event-level/ai.nuanu.immunity.core.event-tidy.plist");
const SWITCH_TEMPLATE: &[u8] =
    include_bytes!("../scripts/event-level/ai.nuanu.immunity.core.event-switch.plist");

/// Lays out under `root` the launch daemons' lists and the log folder of a collector installed
/// at `now`, which a look at `now` judges running, so that a test of a level stored as running
/// is served that level and not one a look at an empty root would say.
#[cfg(test)]
pub(crate) fn installed_lists(root: &std::path::Path, now: i64) {
    for list in [PLIST, FILTER_PLIST, TIDY_PLIST] {
        let at = root.join(list);
        std::fs::create_dir_all(at.parent().unwrap()).unwrap();
        std::fs::write(&at, "").unwrap();
        let when = std::time::UNIX_EPOCH + std::time::Duration::from_secs(now as u64);
        let file = std::fs::File::options().write(true).open(&at).unwrap();
        file.set_modified(when).unwrap();
    }
    std::fs::create_dir_all(root.join(LOG)).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::{
        arrivals::*, collector::*, counts::*, evaluate::*, fields::*, level::*, reader::*,
        records::*,
    };
    use crate::event_log::{decode::*, files::*, types::*};
    use crate::sigma::{Meta, Rules, Subject};
    use rusqlite::{Connection, OptionalExtension, params};
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    mod arriving;
    mod batch;
    mod connections;
    mod evidence;
    mod join;
    mod lines;
    mod own_daemons;
    mod run_boundary;
    mod sequences;
    mod served;
    mod signer;
    mod steps;

    /// Run a test that changes RLIMIT_NOFILE in its own process. A stale filter
    /// runs zero tests successfully, so require a receipt from the body itself.
    fn in_file_limit_child() -> bool {
        const CHILD: &str = "IMMUNITY_TEST_FD_CHILD";
        if std::env::var_os(CHILD).is_some() {
            println!("{CHILD}");
            return true;
        }
        let thread = std::thread::current();
        let name = thread.name().unwrap();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains(CHILD),
            "{name}: {stdout}{}",
            String::from_utf8_lossy(&out.stderr)
        );
        false
    }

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
        assert_eq!(tidy_job(&dir).cap, Err(NO_TIDY.to_string()));
        let shipped =
            include_str!("../scripts/event-level/ai.nuanu.immunity.core.event-tidy.plist");
        std::fs::write(&plist, shipped).unwrap();
        assert_eq!(tidy_job(&dir).cap, Ok(2147483648));
        let other = shipped.replace("2147483648", "5368709120");
        std::fs::write(&plist, crate::plist::binary_of(other.as_bytes())).unwrap();
        assert_eq!(tidy_job(&dir).cap, Ok(5368709120));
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
            assert_eq!(tidy_job(&dir).cap, Err(why), "{text}");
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
        std::fs::write(
            plist.with_file_name("ai.nuanu.immunity.core.event-filter.plist"),
            "<plist/>",
        )
        .unwrap();
        dir
    }

    /// Pauses an installed collector under `root` as `uninstall --keep-log` leaves it: the cleanup
    /// job's property list in place and `eslogger`'s removed.
    fn pause(root: &Path) {
        let tidy = root.join(TIDY_PLIST);
        std::fs::create_dir_all(tidy.parent().unwrap()).unwrap();
        std::fs::write(&tidy, TIDY_TEMPLATE).unwrap();
        std::fs::remove_file(root.join(PLIST)).unwrap();
        let _ = std::fs::remove_file(
            root.join(PLIST)
                .with_file_name("ai.nuanu.immunity.core.event-filter.plist"),
        );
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
        // As a full check reads the cleanup job before it takes the store.
        let out = read(&tx, "events-1", "machine:mac", root, now, tidy_job(root)).unwrap();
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
        // told in `immunity matches`, never no match (`crate::sigma::unknown`). Whether the process
        // is signed and trusted is the same on a line that keeps its code-signing details: its
        // flags not given leave both not known.
        // The process's team and signing ids are each given by their own key.
        let marked_by_itself = [
            (
                crate::sigma::Kind::File,
                "process.code_signature.signing_id",
                SIGNATURE,
            ),
            (
                crate::sigma::Kind::File,
                "process.code_signature.team_id",
                SIGNATURE,
            ),
            (
                crate::sigma::Kind::Process,
                "process.code_signature.signing_id",
                SIGNATURE,
            ),
            (
                crate::sigma::Kind::Process,
                "process.code_signature.team_id",
                SIGNATURE,
            ),
        ];
        let filled_on_every_line = |kind, keep| {
            MARKS
                .iter()
                .any(|(k, m, most)| *k == kind && *m == keep && *most == 1)
        };
        for source in crate::sigma::SOURCES {
            for &(kind, field, keep) in source.schema.kept {
                assert!(
                    marked_by_itself.contains(&(kind, field, keep))
                        || crate::sigma::unknown::kept_by(field) == Some(keep),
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
                // Of a sequence, on the lines of one of its steps' kinds: a connection's own
                // line keeps no group, and what it gives of its process is that start's.
                let kinds = rule.kinds(Rules::shipped());
                let filled = kinds.iter().any(|k| filled_on_every_line(*k, keep));
                assert!(filled, "{}", rule.file);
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
    /// `read` keeps it, judged by a limit in force.
    struct Mac(Awake, i64);

    impl Default for Mac {
        fn default() -> Mac {
            Mac(Awake::default(), SILENT_AFTER)
        }
    }

    impl Mac {
        /// The state a reading at `now` tells of log files last written at `written`.
        fn read(&mut self, written: &[i64], clocks: Option<Clocks>, now: i64) -> &'static str {
            self.0.clocks = clocks;
            let dir = Path::new("/invented");
            let last = super::collector::last_write(written.iter().map(|&t| (1, t)), now);
            let (state, _, kept) = judge(dir, INSTALLED, last, now, &self.0, self.1);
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
