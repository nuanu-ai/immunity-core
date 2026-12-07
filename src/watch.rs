//! `immunity watch`: learns within seconds that a watched place changed and records it, so that a
//! change does not wait for the next full run. It runs until it is told to stop, as a child of
//! its caller, or independently with `--standalone`, and installs nothing.
//!
//! The mechanism is FSEvents (`fsevents.rs`). An event is not trusted: it only says that
//! something under the watched paths changed, and where. After a quiet period the watcher runs
//! the watched-places reading of `immunity run` and its rules, through the same code
//! (`watch_places`), as a small run of that reader alone, under the same run lock, in one
//! transaction. The lifecycle makes the events and the rules the findings, as in a full run;
//! the reading opens nothing that is not a regular file and keeps no content. A small run
//! writes no `run_started` or `run_finished`: those mark full runs, which `immunity status`
//! reports on.
//!
//! What is read again. Each watched place belongs to one reading of `immunity run`, a scope and a
//! kind, which writes its own coverage. A reading after events reads again only the readings
//! whose places the events' paths are in (`touched`), each whole, so no row of coverage says
//! a place was read when it was not, and every other reading keeps its own time. Every place
//! is read when that cannot be told: the watcher's first reading, a reading after one that
//! failed, a look at what to watch that found something new, a new way to a place or recovered,
//! events FSEvents says it dropped or coalesced, and a path in no watched place. The paths only
//! decide what is read first: whether a path is in a place is told by its spelling, and a file
//! reached by a link spelled in another case or Unicode form, or by a hard link, is not told by
//! it. So after any reading of some places every place is read at the next look at what to
//! watch, a minute later at most, unless one was read since: the place a change names is read
//! within seconds, every other within about a minute, while nothing else holds the store.
//!
//! Every start reads every place at once, whatever the store holds: what changed while no
//! watcher ran, and whatever one that stopped still owed, is read then, and nothing a watcher
//! knew only in memory is lost when it stops. A reading of every place on a Mac where nothing
//! changed records no change and opens nothing. The start closes the gap by its order: the
//! stream is running before that reading begins (`watch`), so a change made meanwhile is
//! either seen by the reading or brings an event and a reading after it. No event id is kept.
//!
//! Threads. The main thread owns the store, the stream and stdout. FSEvents calls back on its
//! own queue, attributes each batch against the watched places into a bounded pending set, and
//! sends at most one wake into the channel until the main loop drains it; a signal handler only
//! writes one byte into a pipe, and a thread waiting on that pipe sends `Stop`. Nothing else is
//! shared.
//!
//! Output: one JSON object per line on stdout, flushed at once, and nothing else there. Every
//! line has `format`, `event` and `at`, and its fields flat beside them:
//! `watching` (`places`, `cannot_see`), `read` (`new`, `changed`, `gone`, `opened`,
//! `needs_a_look_total`, open findings only), `sample` (`opened`, `needs_a_look_total`),
//! `program_starts` (`state`, `starts`, `read_at`, `program_starts_last_day`,
//! `program_starts_by_minute`, `in_words` with `state` and `caveats`: numbers and fixed words
//! only), `alive`, and `problem` (`code`, `detail_text`).
//!
//! Samples. Every `SAMPLE` the watcher takes a sample of this user's running programs and
//! their connections (`processes.rs`), under the run lock like a reading, in one transaction.
//! A `sample` line is printed only when a sample opened a finding, or is the first to succeed
//! after one that failed; another quiet sample prints nothing. A sample that failed is a
//! `problem` line, `sample_failed`, and the next is taken at its time.
//!
//! Program starts. The watcher's evaluator (`evaluator.rs`), a thread of its own with its own
//! connection to the store, reads the event level's log as it grows and evaluates every rule on
//! each line once; a match is in the store within milliseconds of its line. It writes under
//! the run lock, as every writer does, for milliseconds at a time. Every `EVENTS_EVERY` (`--events-every`) it concludes:
//! the level's state, the coverage. A conclusion that took program starts or changed the level's
//! state prints a `program_starts` line, so that the app shows it without asking for the status,
//! and writes the numbers of "As it happens" to `view/live.js` for a summary page that is open
//! (`happens::live`). A reading that failed is a `problem` line, `events_failed`, and the failure
//! of the kind `events`, recorded under the run lock by the watcher's loop. An evaluator that
//! stops advancing (`Evaluator::stalled`) is a `problem` line, `events_stalled`, and the same
//! failure until it advances; one whose thread ended is started again. The watcher is not ready
//! until the evaluator has read the log to its end once, or failed to.
//!
//! Failures. A reading, a sample or a look at what to watch that failed is a `problem` line,
//! and is recorded in the `watcher_failed` table with what it said, under the run lock, where
//! the store can hold it; the next success of the same kind clears it. Places a look at what to
//! watch leaves unwatched are a `problem` line each, printed when they change, and a failure
//! of the kind `places`. The watcher's lock file says it at once and for as long as the latest
//! look leaves any, and the status goes by that; the store's row, written at the run lock after
//! each such look, says which places. A place whose folder is not there yet is watched from
//! the folder that is. One that cannot be there now (a file or a link that leads nowhere or in
//! a loop on the way, a name longer than a file's name can be) is no failure and gives nothing
//! to watch: it is looked at again at every look and read at the full check. A failure the
//! store did not take is said in the watcher's lock file instead, and reads as a failure of the
//! kind `store`. While one stands, `immunity status` does not say this Mac is watched live. A
//! look at what to watch that succeeds after one that failed prints `watching` again and reads
//! the watched places at once.
//!
//! While it waits for the run lock, which a full run holds for as long as it runs, it says it
//! is alive at its usual interval, so that a long run does not get it taken for dead.
//! It writes no page of the view, only that small file: a change can come every few seconds and the pages cost
//! seconds of processor time, mostly for pages nobody has open. A page is brought up to date
//! when it is asked for, by `immunity view --if-stale`, which writes only when something the pages
//! rest on moved since they were made (`view_basis` in main.rs). The watcher stops,
//! with exit 0, when stdout is closed or its parent process is gone. `--standalone` keeps it
//! running after its parent exits and permits launchd to supervise it directly.
//!
//! A new core. The watcher the login job runs, `--background`, looks at every turn of
//! `--alive-every` whether the path it was started from still holds the file it started from, by
//! device and inode. When an update put another file there, the watcher leaves by itself
//! with exit 0, between readings and never inside a write transaction: it says why on stderr and
//! in its lock file, and launchd, which keeps the job alive, starts it again from the new file.
//! The status reads that line once the lock is free and says the watcher is restarting on a new
//! core, for `RESTARTING_FOR` at most. A file removed with nothing in its place leaves the
//! watcher running: nothing could start again. A watcher started without `--background` is left
//! running on the file it opened.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

use crate::fsevents::{self, Where};
use crate::look::Absent;
use crate::outcome::{Code, Outcome};
use crate::secrets::Text;
use crate::{autorun, checkouts, status, store, watched};

/// How long the watcher waits after the last event before it reads: a burst of writes, such
/// as an installer's or an editor's safe save, becomes one reading.
pub const QUIET: Duration = Duration::from_secs(1);
/// How long a reading may be put off by events that keep coming.
const MOST_WAIT: Duration = Duration::from_secs(5);
/// How long FSEvents gathers events into one batch, in seconds.
const LATENCY: f64 = 0.2;
/// How often the watcher says it is alive, and looks again at which checkouts the store holds.
const ALIVE: Duration = Duration::from_secs(60);
/// How long a watcher may go without making progress on its loop.
const STALLED: Duration = Duration::from_secs(180);
const HEARTBEAT: &str = "heartbeat";
const READY: &str = "ready";
const UNRECORDED: &str = "unrecorded";
/// The lock file's third line, with the time after it, while places are left unwatched.
const UNWATCHED: &str = "unwatched";
/// The lock file's third line, with when the wait began after it, while the watcher has waited
/// for the run lock past the time a check may take (`background::LIMIT`).
const WAITING: &str = "waiting";
/// The lock file's third line, with the time after it, of a watcher that left because the file it
/// was started from was replaced.
const CORE_REPLACED: &str = "core-replaced";
/// How long after a watcher left for a new core the status says it is restarting, in seconds.
/// launchd starts a job that ran longer than its `ThrottleInterval`, 30 seconds, again at once, and
/// one that ran shorter once the 30 seconds are over; past this, no watcher came back.
const RESTARTING_FOR: i64 = 120;
/// How much of what the store's error said the lock file keeps, in characters.
const UNRECORDED_CAP: usize = 300;
/// How long after a reading that failed it is tried again, unless an event comes first.
const RETRY: Duration = Duration::from_secs(30);
/// How often the watcher looks whether the process that started it is still there.
const PARENT: Duration = Duration::from_secs(1);
/// How often the watcher takes a sample of running programs. The rule over them wants two
/// samples a minute apart, so three samples at this cadence; a sample costs 10 to 20 ms.
pub const SAMPLE: Duration = Duration::from_secs(30);
/// How often the watcher's evaluator concludes on the event level, see `--events-every`: the
/// level's state, whether the collector fell silent, the coverage. What reads those, the
/// freshness of the reading among them, goes by this period.
pub const EVENTS_EVERY: Duration = Duration::from_secs(10);
/// Another watcher holds the store.
pub const EXIT_WATCHING: u8 = 5;
/// How the run id of a watcher's reading begins; it writes no `run_started` or `run_finished`.
pub const RUN_PREFIX: &str = "watch-";
/// What the watcher cannot see, in its own words; in its first line and in the status.
pub const CANNOT_SEE: [&str; 3] = [
    "who made a change: it sees that a watched place changed, not who changed it",
    "a change undone within the quiet period of one second: the reading after it finds the place as it was and records no change",
    "a symbolic link among the watched places pointed elsewhere, within seconds: FSEvents watches where a link leads, so the new target is seen at the watcher's next look at what to watch, within a minute. A place whose folder cannot be there now, with a file or a broken link on the way or behind a link that leads nowhere, is noticed at that look and at the full check, not within seconds",
];

/// The watcher's tables, part of the store's schema (`store::schema`).
pub const SCHEMA: &str = "
-- The watcher's state: one row, written by its first reading, in the reading's transaction.
-- When the watcher started is not here but in its lock file, which it writes as it takes the
-- lock, so that nothing is written to the store outside the run lock.
CREATE TABLE watcher (
    id        INTEGER PRIMARY KEY CHECK (id = 1),
    last_read INTEGER NOT NULL   -- when a watcher last read every watched place, UTC seconds
);
-- What failed in a watcher and has not succeeded since: one row per kind, written by its first
-- failure, under the run lock, as `watcher` is. A row older than the watcher that holds the
-- lock now is a past watcher's and is not read.
CREATE TABLE watcher_failed (
    what   TEXT PRIMARY KEY,  -- `read`, `sample`, `resubscribe`, `places`, `events` or `full_check`
    at     INTEGER NOT NULL,  -- when it failed, UTC seconds
    detail TEXT NOT NULL      -- what the failure said
);
";

/// The kinds of failure kept in `watcher_failed`: a reading of the watched places, a sample of
/// running programs, a look at what to watch, a look that left some watched places unwatched,
/// a reading of the event level. A failed reading of the event level stands for that kind
/// alone: program starts are not claimed as seen, and what is watched live otherwise still is.
pub const READ: &str = "read";
pub const SAMPLED: &str = "sample";
pub const RESUBSCRIBE: &str = "resubscribe";
pub const PLACES: &str = "places";
pub const EVENTS: &str = "events";
pub const FULL_CHECK: &str = "full_check";
/// A failure of another kind that the store did not take: it is not in `watcher_failed` but in
/// the watcher's lock file, with what the store's error said.
pub const STORE: &str = "store";
/// How many of the places a look left unwatched the failure `PLACES` names.
const NAMED: usize = 3;
/// What the lock file says of places a look left unwatched until the store holds them.
/// The detail of `PLACES` while the lock file says it and the store holds no row of it yet.
const UNWATCHED_SAID: &str = "the watcher's latest look left watched places unwatched; which ones is said once the store holds them";

/// A kind of failure in words, for a person.
pub fn failed_words(what: &str) -> &'static str {
    match what {
        READ => "reading of the watched places",
        SAMPLED => "sample of running programs",
        PLACES => "subscription to some watched places",
        EVENTS => "reading of program starts",
        FULL_CHECK => "full check",
        STORE => "write to the store",
        _ => "look at what to watch",
    }
}

pub struct WatchArgs {
    pub store: PathBuf,
    pub system_root: PathBuf,
    pub home: PathBuf,
    /// A reading made of invented processes, read again at every sample, instead of the
    /// system's: for tests, which set the clock in it.
    pub sample_input: Option<PathBuf>,
    pub sample_every: Duration,
    /// How often its evaluator concludes on the event level: `EVENTS_EVERY`.
    pub events_every: Duration,
    /// How often it says it is alive and looks again at what to watch: `ALIVE`, shorter in
    /// tests.
    pub alive_every: Duration,
    /// Run under a supervisor, independently of the process that started it.
    pub standalone: bool,
    /// Own the initial and hourly full checks, independently of any UI.
    pub background: bool,
}

/// Parses what follows `immunity watch`.
pub fn parse(mut it: impl Iterator<Item = String>) -> Result<WatchArgs, String> {
    let (mut store, mut system_root) = (None, None);
    let (mut sample_input, mut sample_every, mut alive_every) = (None, SAMPLE, ALIVE);
    let mut events_every = EVENTS_EVERY;
    let mut standalone = false;
    let mut background = false;
    fn seconds(it: &mut impl Iterator<Item = String>, arg: &str) -> Result<Duration, String> {
        crate::value(it, arg)?
            .parse::<u64>()
            .ok()
            .filter(|s| (1..=3600).contains(s))
            .map(Duration::from_secs)
            .ok_or(format!("{arg} takes a number of seconds from 1 to 3600"))
    }
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--store" => store = Some(crate::value(&mut it, &arg)?.into()),
            "--system-root" => system_root = Some(crate::value(&mut it, &arg)?.into()),
            "--sample-input" => sample_input = Some(crate::value(&mut it, &arg)?.into()),
            "--sample-every" => sample_every = seconds(&mut it, &arg)?,
            "--events-every" => events_every = seconds(&mut it, &arg)?,
            "--alive-every" => alive_every = seconds(&mut it, &arg)?,
            "--standalone" => standalone = true,
            "--background" => {
                background = true;
                standalone = true;
            }
            _ => return Err(format!("unexpected argument: {arg}")),
        }
    }
    Ok(WatchArgs {
        store: store.map_or_else(crate::default_store, Ok)?,
        system_root: system_root.unwrap_or_else(|| PathBuf::from("/")),
        home: crate::user_home()?,
        sample_input,
        sample_every,
        events_every,
        alive_every,
        standalone,
        background,
    })
}

enum Msg {
    Events,
    Evaluated(crate::evaluator::Said),
    Stop,
}

/// What watched readings have pending file-system changes: none yet, a set of readings attributed
/// from `targets` (so never more entries than there are watched places), or every place (an
/// unattributable report, dropped or coalesced events, or a full reading).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
enum Changed {
    #[default]
    None,
    Readings(BTreeSet<Reading>),
    EveryPlace,
}

impl Changed {
    fn and(self, other: Changed) -> Changed {
        match (self, other) {
            (Changed::None, x) | (x, Changed::None) => x,
            (Changed::Readings(mut a), Changed::Readings(b)) => {
                a.extend(b);
                Changed::Readings(a)
            }
            _ => Changed::EveryPlace,
        }
    }
}

struct PendingState {
    targets: Vec<(PathBuf, Reading)>,
    changed: Changed,
    times: Option<(Instant, Instant)>,
    notified: bool,
}

/// Bounded accumulator of file-system reports, updated on FSEvents' callback thread. Every batch
/// is attributed to watched readings where it is produced, so memory is bounded by the number of
/// distinct watched readings (at most the number of watched places) and at most one `Msg::Events`
/// wake sits in the channel while the watcher is busy.
struct Pending {
    state: Mutex<PendingState>,
    tx: Sender<Msg>,
}

impl Pending {
    fn new(tx: Sender<Msg>) -> Pending {
        Pending {
            state: Mutex::new(PendingState {
                targets: Vec::new(),
                changed: Changed::None,
                times: None,
                notified: false,
            }),
            tx,
        }
    }

    /// Replaces the watched targets used for attribution. Any pending partial set was attributed
    /// under the previous targets and is promoted to `EveryPlace` so nothing can be missed.
    fn set_targets(&self, targets: Vec<(PathBuf, Reading)>) {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if s.targets != targets {
            s.targets = targets;
            if matches!(s.changed, Changed::Readings(_)) {
                s.changed = Changed::EveryPlace;
            }
        }
    }

    fn record(&self, batch: fsevents::Batch) {
        self.record_at(batch, Instant::now());
    }

    fn record_at(&self, batch: fsevents::Batch, now: Instant) {
        if batch.events == 0 {
            return;
        }
        let notify = {
            let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            s.times = Some(match s.times {
                Some((first, last)) => (first, now.max(last)),
                None => (now, now),
            });
            if s.changed != Changed::EveryPlace {
                let next = attribute(&s.targets, &batch.at);
                s.changed = std::mem::take(&mut s.changed).and(next);
            }
            let notify = !s.notified;
            s.notified = true;
            notify
        };
        if notify {
            let _ = self.tx.send(Msg::Events);
        }
    }

    fn take(&self) -> Option<(Changed, Instant, Instant)> {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.notified = false;
        let (first, last) = s.times.take()?;
        let changed = std::mem::take(&mut s.changed);
        Some((changed, first, last))
    }
}

/// Set once SIGTERM or SIGINT arrives; a reading waiting for the run lock gives up on it.
static STOP: AtomicBool = AtomicBool::new(false);
/// The write end of the pipe the signal handler writes to; -1 until it exists.
static SIGNAL_FD: AtomicI32 = AtomicI32::new(-1);

/// Runs the watcher until it is stopped. Exit 0 on SIGTERM or SIGINT; the error envelope of
/// `immunity status --json` and a non-zero exit when it cannot watch at all.
pub fn watch(args: &WatchArgs) -> ExitCode {
    // The parent is taken before anything else: taken later, a parent that died meanwhile
    // would leave launchd recorded as the parent, and a parent-bound watcher would never stop.
    // Only an explicitly standalone watcher accepts launchd as its parent.
    // SAFETY: getppid(2) takes nothing and cannot fail.
    let parent = unsafe { libc::getppid() };
    if parent == 1 && !args.standalone {
        return ExitCode::SUCCESS;
    }
    // The file the job's watcher was started from, taken as early as the parent, so that a file
    // replaced after this is seen as replaced.
    let core = args.background.then(Core::started_from).flatten();
    // Next, so that a stop asked for at any moment after this is a clean one.
    let (tx, rx) = mpsc::channel();
    if let Err(e) = on_signals(tx.clone()) {
        return failed(&format!("the signal handlers could not be set: {e}"));
    }
    let folder = crate::home(&args.store);
    // Why it does not start, as the one mapping of outcomes words it and with its exit code.
    let stopped = |o: Outcome, example: &str| {
        let e = o.error("watch", example);
        crate::print_json(&status::failure_of(Some("watch"), &e));
        ExitCode::from(o.exit())
    };
    let unreadable = |o: Outcome| stopped(o, "immunity status --json --store <file>");
    // A store it cannot read is refused before anything is made beside it.
    match store::exists(&args.store) {
        Ok(true) => {
            if let Err(o) = store::open_read_only(&args.store) {
                return unreadable(o);
            }
        }
        Ok(false) => {}
        Err(o) => return unreadable(o),
    }
    if let Err(e) = std::fs::create_dir_all(&folder) {
        return unreadable(Outcome::of_io(Code::Folder, &e, e.to_string()));
    }
    let started = crate::now_secs();
    let watch_lock = match store::lock_watch(&folder) {
        Ok(Some(lock)) => lock,
        Ok(None) => {
            return stopped(
                Outcome::new(Code::WatchRunning, ""),
                "immunity status --json",
            );
        }
        Err(e) => return unreadable(crate::outcome::of(&e)),
    };
    // Every watcher, however started, says in its lock file since when it holds it and that it
    // is alive, and stops when it stalls; status reads the file.
    let mut heartbeat = match Heartbeat::start(&watch_lock, started, &args.system_root, STALLED) {
        Ok(heartbeat) => heartbeat,
        Err(e) => return failed(&format!("the watcher could not be supervised: {e}")),
    };
    if let Err(e) = heartbeat.write() {
        return unreadable(crate::outcome::of(&e));
    }
    // The watcher makes the store where there is none, at its start only: a store that goes or
    // is emptied while it runs is a problem it reports, never one it makes again.
    if let Err(e) = store::make_if_absent(&args.store) {
        return unreadable(crate::outcome::of(&*e));
    }
    let store_id = match store::read(&args.store, |c| Ok(store::id(c)?)) {
        Ok(id) => id,
        Err(o) => return unreadable(o),
    };
    let checks = if args.background {
        let binary = match std::env::current_exe() {
            Ok(binary) => binary,
            Err(e) => return failed(&format!("the core binary could not be located: {e}")),
        };
        let mut command = crate::background::command(&binary);
        command
            .arg("--store")
            .arg(&args.store)
            .arg("--system-root")
            .arg(&args.system_root);
        Some(crate::background::Checks::new(command))
    } else {
        None
    };
    let pending = Arc::new(Pending::new(tx.clone()));
    let mut w = Watcher {
        args,
        folder,
        tx,
        pending,
        streams: Vec::new(),
        wanted: Vec::new(),
        targets: Vec::new(),
        read_everything: false,
        owed: false,
        paths: Vec::new(),
        parent,
        signers: crate::processes::Signers::default(),
        standing: BTreeSet::new(),
        checks,
        check_result: None,
        left_out: BTreeMap::new(),
        unwatched: None,
        heartbeat,
        core,
        store_id,
        left: false,
        parsed: Default::default(),
        evaluator: None,
        evaluated: None,
        stall_said: false,
        held_said: false,
    };
    // The stream is started here, and the reading of every place only in `run`, after it: a
    // change made in between is seen by that reading or brings an event.
    let problems = match w.subscribe() {
        Ok(found) => found,
        Err(e) => return failed(&e),
    };
    let watching = json!({
        "format": status::FORMAT,
        "event": "watching",
        "places": w.paths.len(),
        "at": crate::view::iso(started),
        "cannot_see": CANNOT_SEE,
    });
    if !emit(&watching) || problems.iter().any(|p| !emit(p)) {
        return ExitCode::SUCCESS;
    }
    w.run(rx);
    ExitCode::SUCCESS
}

/// The watcher could not watch at all.
fn failed(detail: &str) -> ExitCode {
    crate::print_json(&status::failure(
        Some("watch"),
        "watch_failed",
        "the watcher could not subscribe to file-system events; nothing is watched",
        "immunity watch",
        detail,
    ));
    ExitCode::FAILURE
}

/// One line on stdout, flushed. `false` when stdout is gone, which means whoever started the
/// watcher is gone too, and the watcher stops.
fn emit(line: &Value) -> bool {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{line}").and_then(|()| out.flush()).is_ok()
}

fn line(event: &str, mut fields: Value) -> Value {
    fields["format"] = json!(status::FORMAT);
    fields["event"] = json!(event);
    fields["at"] = json!(crate::view::iso(crate::now_secs()));
    fields
}

/// The `program_starts` line's fields: the level's state as a fixed word and in the words a
/// surface shows, the program starts this reading took, those of the last hour by the minute
/// and of the last day, and each caveat in a few words. Numbers and fixed words only: nothing
/// read from an event, and not what the collector said.
fn starts_line(read: &crate::evaluator::Read) -> Value {
    let Some(l) = &read.level else {
        return json!({ "state": crate::happens::known(None), "starts": read.starts });
    };
    let said = crate::events::words(l);
    let words = crate::events::in_words(&said);
    json!({
        "state": crate::happens::known(Some(l)),
        "starts": read.starts,
        "read_at": crate::view::iso(l.read_at),
        "program_starts_last_day": l.last_day.starts,
        "program_starts_by_minute": crate::events::minutes(&l.starts_by_minute),
        "in_words": { "state": words["state"], "caveats": words["caveats"] },
    })
}

fn problem(code: &str, detail: &str) -> Value {
    problem_of(code, Text::source(detail))
}

/// A problem whose detail is put together from what sources said, each piece cut on its own
/// (`secrets::Text::then`), and at most `TEXT_CAP` characters with no mark broken.
fn problem_of(code: &str, detail: Text) -> Value {
    line(
        "problem",
        json!({
            "code": code,
            "detail_text": detail.said_within(status::TEXT_CAP),
        }),
    )
}

struct Watcher<'a> {
    args: &'a WatchArgs,
    folder: PathBuf,
    tx: Sender<Msg>,
    pending: Arc<Pending>,
    streams: Vec<fsevents::Stream>,
    /// The paths asked for, FSEvents refusing some or not.
    wanted: Vec<PathBuf>,
    /// Each path asked for with the reading its place belongs to.
    targets: Vec<(PathBuf, Reading)>,
    /// Whether this watcher has read every watched place: until it has, every reading does.
    read_everything: bool,
    /// Whether a reading of every place is owed: a reading of some places was made since the
    /// last one of every place, or what a change in a watched path reads changed. The next look
    /// at what to watch makes it. Only memory holds it: a watcher started again reads every
    /// place at its start, so what this one owed is read then.
    owed: bool,
    /// The paths the stream watches.
    paths: Vec<PathBuf>,
    /// The process that started the watcher; its exit stops a parent-bound watcher.
    parent: libc::pid_t,
    /// Who signed what the samples track, kept across samples.
    signers: crate::processes::Signers,
    /// The kinds whose latest attempt failed, or whose failure may still stand in the store
    /// because clearing it failed: `READ`, `SAMPLED`, `RESUBSCRIBE`, `PLACES`, `EVENTS`,
    /// `FULL_CHECK`.
    standing: BTreeSet<&'static str>,
    checks: Option<crate::background::Checks>,
    /// Applied under the next run lock, so a failed full check is visible in status too.
    check_result: Option<Result<(), String>>,
    /// The places the latest look left unwatched, each with why.
    left_out: BTreeMap<PathBuf, String>,
    /// What the latest look left unwatched, as the detail of `PLACES`, or `None` inside when it
    /// left nothing: recorded under the next run lock.
    unwatched: Option<Option<String>>,
    heartbeat: Heartbeat<'a>,
    /// The file the job's watcher was started from; `None` for any other watcher, and when it
    /// could not be looked at.
    core: Option<Core>,
    /// The id of the store this watcher started with.
    store_id: String,
    /// Whether the watcher is leaving because its core or its store was replaced.
    left: bool,
    /// What Git parsed of the configuration files in the last pass that read them.
    parsed: crate::git_hooks::Parsed,
    /// The evaluator of the event level's log, from the start of `run` until it ends.
    evaluator: Option<crate::evaluator::Evaluator>,
    /// What the evaluator said of its latest reading, `None` when it succeeded, and whether the
    /// loop said it stalled.
    evaluated: Option<String>,
    stall_said: bool,
    /// The evaluator finds the store held by another writer, as said in the lock file.
    held_said: bool,
}

/// The file a watcher was started from: its path, its device and inode then, and when it is
/// looked at next.
struct Core {
    path: PathBuf,
    identity: (u64, u64),
    next: Instant,
}

impl Core {
    fn started_from() -> Option<Core> {
        let path = std::env::current_exe().ok()?;
        let identity = identity(&std::fs::metadata(&path).ok()?);
        Some(Core {
            path,
            identity,
            next: Instant::now(),
        })
    }
}

fn identity(m: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (m.dev(), m.ino())
}

/// Whether the path a watcher was started from holds another file than the one it started from,
/// given what `stat` says of the path now. Nothing there, or a path that cannot be looked at, is
/// not a new core: launchd would have nothing to start again.
fn replaced(started: (u64, u64), now: std::io::Result<std::fs::Metadata>) -> bool {
    now.is_ok_and(|m| identity(&m) != started)
}

/// Whether the store's path holds another store than the one this watcher started with, by its
/// `store_id`. Nothing there, or a store that cannot be read, is not another store.
fn store_id_changed(started: &str, now: Option<String>) -> bool {
    now.is_some_and(|id| id != started)
}

/// What a watcher's lock file says of it: it has not completed its first reading; it has, its
/// latest look left nothing unwatched and every failure since is in the store; its latest look
/// left places unwatched, since when; a failure is not in the store, with when the store
/// refused it and what the store's error said; or it has waited for the run lock past the time a
/// check may take, since when.
#[derive(Debug, PartialEq)]
enum LockState {
    Starting,
    Ready,
    Unwatched { at: i64 },
    Unrecorded { at: i64, said: String },
    Waiting { at: i64 },
}

/// The lock file's whole content: the start time, `heartbeat` with the evaluator the watcher
/// runs now once one is started (`evaluator.rs`) and its system root when it is not `/` (omitted
/// for `/` so the file stays readable by an earlier build's status), and the state on a third
/// line, absent while starting, with what the store said on a fourth for `unrecorded`.
fn lock_text(since: i64, evaluator: Option<i64>, root: &Path, state: &LockState) -> String {
    let custom = (root != Path::new("/")).then(|| root.to_string_lossy());
    let beat = match (evaluator, custom) {
        (None, None) => format!("{since}\n{HEARTBEAT}"),
        (Some(e), None) => format!("{since}\n{HEARTBEAT} {e}"),
        (None, Some(r)) => format!("{since}\n{HEARTBEAT} - {r}"),
        (Some(e), Some(r)) => format!("{since}\n{HEARTBEAT} {e} {r}"),
    };
    match state {
        LockState::Starting => beat,
        LockState::Ready => format!("{beat}\n{READY}"),
        LockState::Unwatched { at } => format!("{beat}\n{UNWATCHED} {at}"),
        LockState::Unrecorded { at, said } => format!("{beat}\n{UNRECORDED} {at}\n{said}"),
        LockState::Waiting { at } => format!("{beat}\n{WAITING} {at}"),
    }
}

/// Parses a lock file's second line: `heartbeat`, optionally followed by an evaluator id (or `-`
/// before one has started) and a system root. A line without a root, as an earlier build wrote it,
/// means `/`.
fn lock_beat(line: &str) -> Option<(Option<i64>, PathBuf)> {
    let rest = line.strip_prefix(HEARTBEAT)?;
    if rest.is_empty() {
        return Some((None, PathBuf::from("/")));
    }
    let rest = rest.strip_prefix(' ')?;
    match rest.split_once(' ') {
        None => Some((Some(rest.parse().ok()?), PathBuf::from("/"))),
        Some((eval, root)) if !root.is_empty() => {
            let evaluator = match eval {
                "-" => None,
                _ => Some(eval.parse().ok()?),
            };
            Some((evaluator, PathBuf::from(root)))
        }
        Some(_) => None,
    }
}

/// What a valid heartbeat lock file carries: when the watcher took the lock, its state, the
/// evaluator it runs now (when started), and the system root it reads (`/` when the file names
/// none, as an earlier build wrote it).
#[derive(Debug, PartialEq)]
struct LockFile {
    since: i64,
    state: LockState,
    evaluator: Option<i64>,
    system_root: PathBuf,
}

/// Reads a lock file's content back. `None` unless it is a heartbeat lock: the start time on
/// the first line and `heartbeat`, with or without an evaluator and system root, on the second. A
/// file met while the watcher rewrites it can hold the start of the new content over the rest of
/// the old: only a whole `ready` line with nothing after it is ready, and anything else on the
/// third line is read as starting.
fn read_lock(text: &str) -> Option<LockFile> {
    let lines: Vec<&str> = text.lines().collect();
    let since = lines.first()?.parse().ok()?;
    let (evaluator, system_root) = lock_beat(lines.get(1)?)?;
    let stamped = |line: &str, word: &str| -> Option<i64> {
        line.strip_prefix(word)?.strip_prefix(' ')?.parse().ok()
    };
    let state = match lines[2..] {
        [READY] => LockState::Ready,
        // An error that said nothing leaves no fourth line.
        [third, ref said @ ..] if said.len() <= 1 => {
            let stamp = |word| stamped(third, word);
            match (stamp(UNWATCHED), stamp(UNRECORDED), stamp(WAITING)) {
                (Some(at), ..) if said.is_empty() => LockState::Unwatched { at },
                (_, Some(at), _) => LockState::Unrecorded {
                    at,
                    said: said.first().copied().unwrap_or_default().to_string(),
                },
                (.., Some(at)) => LockState::Waiting { at },
                _ => LockState::Starting,
            }
        }
        _ => LockState::Starting,
    };
    Some(LockFile {
        since,
        state,
        evaluator,
        system_root,
    })
}

/// The watcher's lock file and the thread that stops a watcher that stalls. It owns the file's
/// whole content and rewrites it as one piece.
struct Heartbeat<'a> {
    lock: &'a std::fs::File,
    since: i64,
    /// The evaluator the watcher runs now, once one is started.
    evaluator: Option<i64>,
    /// The system root the watcher reads.
    system_root: PathBuf,
    tx: Sender<()>,
    /// When the file was last touched, on the calendar the status judges it by.
    touched: SystemTime,
    /// Whether a first reading has completed, and whether the evaluator has read the event
    /// level's log to its end once, or failed to.
    read: bool,
    caught_up: bool,
    /// The kinds whose latest failure the store did not take, each with when and what the
    /// store's error said.
    unrecorded: BTreeMap<&'static str, (i64, String)>,
    /// The kinds whose latest reading met a busy store.
    skipped: BTreeSet<&'static str>,
    /// Since when the latest looks at what to watch have left places unwatched.
    unwatched: Option<i64>,
    /// Since when it has waited for the run lock, once past the time a check may take.
    waiting: Option<i64>,
    /// Why a rewrite failed; the watcher stops at its next turn.
    broken: Option<String>,
}

impl<'a> Heartbeat<'a> {
    fn start(
        lock: &'a std::fs::File,
        since: i64,
        system_root: &Path,
        timeout: Duration,
    ) -> std::io::Result<Self> {
        // What the watcher before this one left is not this one's word: its `ready` under a
        // new start time would read as this watcher's. An empty file is no watcher.
        lock.set_len(0)?;
        let (tx, rx) = mpsc::channel();
        std::thread::Builder::new().spawn(move || {
            if stalled(rx, timeout) {
                // A stall can hold the run lock. Exiting releases it, and a supervisor starts
                // the watcher again.
                // SAFETY: _exit does not wait for user-space locks held by a stalled thread.
                unsafe { libc::_exit(1) };
            }
        })?;
        Ok(Self {
            lock,
            since,
            evaluator: None,
            system_root: system_root.to_path_buf(),
            tx,
            touched: SystemTime::UNIX_EPOCH,
            read: false,
            caught_up: false,
            unrecorded: BTreeMap::new(),
            skipped: BTreeSet::new(),
            unwatched: None,
            waiting: None,
            broken: None,
        })
    }

    /// What the file should say now: a failure the store did not take, a wait for the run lock
    /// past the time a check may take, and places left unwatched, each withdraw `ready`.
    fn state(&self) -> LockState {
        match self.unrecorded.values().max_by_key(|(at, _)| *at) {
            Some((at, said)) => LockState::Unrecorded {
                at: *at,
                said: said.clone(),
            },
            None if let Some(at) = self.waiting => LockState::Waiting { at },
            None if !self.read || !self.caught_up => LockState::Starting,
            None => match self.unwatched {
                Some(at) => LockState::Unwatched { at },
                None => LockState::Ready,
            },
        }
    }

    /// Whether the latest look left places unwatched: said at once when that changes, and kept
    /// in the file for as long as it is true.
    fn left(&mut self, any: bool) {
        if any != self.unwatched.is_some() {
            self.unwatched = any.then(crate::now_secs);
            let _ = self.write();
        }
    }

    /// Whether it has waited for the run lock past the time a check may take, since when:
    /// said at once when that changes.
    fn waiting(&mut self, since: Option<i64>) {
        if since != self.waiting {
            self.waiting = since;
            let _ = self.write();
        }
    }

    /// Rewrites the file: one write at its start, then its length. A reader meeting it between
    /// the two sees the new start over the old rest, which `read_lock` never reads as ready.
    fn write(&mut self) -> std::io::Result<()> {
        let text = lock_text(self.since, self.evaluator, &self.system_root, &self.state());
        let wrote = self
            .lock
            .write_all_at(text.as_bytes(), 0)
            .and_then(|()| self.lock.set_len(text.len() as u64));
        if let Err(e) = &wrote {
            self.broken = Some(e.to_string());
        }
        wrote
    }

    fn progress(&mut self) -> std::io::Result<()> {
        // It stays broken: a turn that takes this as a stop asked for must meet it again.
        if let Some(why) = &self.broken {
            return Err(std::io::Error::other(why.clone()));
        }
        let now = SystemTime::now();
        if touch_due(self.touched, now) {
            self.lock.set_modified(now)?;
            self.tx.send(()).map_err(std::io::Error::other)?;
            self.touched = now;
        }
        Ok(())
    }

    /// The watcher leaves at `at` because the file it was started from was replaced: the last
    /// thing written to the file, which the status reads once the lock is free.
    fn left_for_new_core(&mut self, at: i64) -> std::io::Result<()> {
        let text = format!("{}\n{HEARTBEAT}\n{CORE_REPLACED} {at}", self.since);
        self.lock
            .write_all_at(text.as_bytes(), 0)
            .and_then(|()| self.lock.set_len(text.len() as u64))
    }

    /// The evaluator `id` was started: the file says it from now on, so an answer tells its
    /// writes from an earlier evaluator's.
    fn evaluator(&mut self, id: i64) {
        self.evaluator = Some(id);
        let _ = self.write();
    }

    /// A first reading has completed.
    fn read(&mut self) -> std::io::Result<()> {
        self.read = true;
        self.write()
    }

    /// The evaluator has read the event level's log to its end once, or failed to.
    fn caught_up(&mut self) -> std::io::Result<()> {
        if self.caught_up {
            return Ok(());
        }
        self.caught_up = true;
        self.write()
    }

    /// The store did not take a failure of `what`; `why` is what its error said.
    fn unrecorded(&mut self, what: &'static str, why: &str) {
        self.skipped.remove(what);
        self.say(what, why);
    }

    /// A reading of `what` met a busy store and did nothing. One alone is silent; the second in
    /// a row of the same kind is said as a failure the store did not take, with `why`, until a
    /// reading of the kind does not skip: a store held for good is then not watched live.
    fn skipped(&mut self, what: &'static str, why: &str) {
        if !self.skipped.insert(what) {
            self.say(what, why);
        }
    }

    fn say(&mut self, what: &'static str, why: &str) {
        let said: String = why
            .chars()
            .map(|c| if matches!(c, '\n' | '\r') { ' ' } else { c })
            .take(UNRECORDED_CAP)
            .collect();
        self.unrecorded.insert(what, (crate::now_secs(), said));
        let _ = self.write();
    }

    /// A failure of `what` is in the store, or `what` succeeded.
    fn recorded(&mut self, what: &'static str) {
        self.skipped.remove(what);
        if self.unrecorded.remove(what).is_some() {
            let _ = self.write();
        }
    }
}

/// Whether the lock file is due a touch. The status judges the file's time on the calendar, so
/// the touch is counted on it too: the first turn after a sleep, or after the calendar went
/// back, touches the file.
fn touch_due(last: SystemTime, now: SystemTime) -> bool {
    now.duration_since(last)
        .map_or(true, |since| since >= ALIVE)
}

fn stalled(rx: mpsc::Receiver<()>, timeout: Duration) -> bool {
    loop {
        if let Err(stopped) = rx.recv_timeout(timeout) {
            return stopped == RecvTimeoutError::Timeout;
        }
    }
}

/// A reading that is due: when, since which event it was first due, and where the changes it
/// reads are.
struct Due {
    first: Instant,
    at: Instant,
    changed: Changed,
}

impl Watcher<'_> {
    /// Subscribes to the watched places: the stream is running when it returns. Returns the
    /// problem lines.
    fn subscribe(&mut self) -> Result<Vec<Value>, String> {
        let (wanted, targets, left) = self.derive().map_err(|e| e.to_string())?;
        self.pending.set_targets(targets.clone());
        self.targets = targets;
        self.start(wanted)?;
        Ok(self.left_unwatched(left))
    }

    /// What a look left unwatched, each place with why. The lock file says whether any is, at
    /// once and for as long as it is true, and that is what the status goes by. The store keeps
    /// which ones, the failure `PLACES`, recorded at the next run lock. When it changed, the
    /// problem lines of every place it left are returned, else none.
    fn left_unwatched(&mut self, left: BTreeMap<PathBuf, String>) -> Vec<Value> {
        self.heartbeat.left(!left.is_empty());
        // Every look is an attempt, recorded at the next lock as one of any other kind is: a
        // store made anew holds which places again, and an end is written until the store
        // takes it (`standing`). A look that leaves nothing takes back what is still pending.
        self.unwatched =
            (!left.is_empty() || self.standing.contains(PLACES)).then(|| unwatched(&left));
        if left == self.left_out {
            return Vec::new();
        }
        let problems = left
            .iter()
            .map(|(place, why)| place_problem(place, why))
            .collect();
        self.left_out = left;
        problems
    }

    /// Starts a stream on `wanted` in place of the one running, if any. The paths FSEvents
    /// refuses are not watched; a look tells them by `fsevents::refuses`.
    fn start(&mut self, wanted: Vec<PathBuf>) -> Result<(), String> {
        let pending = self.pending.clone();
        let deliver = move || -> fsevents::Deliver {
            let pending = pending.clone();
            Box::new(move |b: fsevents::Batch| pending.record(b))
        };
        let refs: Vec<&Path> = wanted.iter().map(PathBuf::as_path).collect();
        let (streams, refused) = fsevents::Stream::start_all(&refs, LATENCY, &deliver)?;
        let refused: BTreeSet<usize> = refused.into_iter().map(|(i, _)| i).collect();
        // The new streams run before the old ones stop, so no change falls between them.
        self.streams = streams;
        self.wanted = wanted.clone();
        self.paths = wanted
            .into_iter()
            .enumerate()
            .filter(|(i, _)| !refused.contains(i))
            .map(|(_, p)| p)
            .collect();
        Ok(())
    }

    /// The paths to watch now, from the table of places and the checkouts the store holds,
    /// each path with the reading its place belongs to, and each place that cannot be watched,
    /// or path FSEvents does not take, with why.
    fn derive(&mut self) -> Result<Derived, Box<dyn Error>> {
        let (machine, found) = holds(self.args)?;
        let homes = watched::homes(&self.args.home);
        let homes = [homes[0].as_path(), homes[1].as_path()];
        let mut wanted = BTreeSet::new();
        let mut targets = Vec::new();
        let mut left = BTreeMap::new();
        for p in places(
            &self.args.home,
            &self.args.system_root,
            &machine,
            &found,
            &homes,
            &mut self.parsed,
        ) {
            match subscribed(&p.path, p.folder, &homes) {
                Ok(paths) => {
                    for path in &paths {
                        if let Some(why) = fsevents::refuses(path) {
                            left.insert(path.clone(), why.to_string());
                        }
                    }
                    targets.extend(paths.iter().map(|path| (path.clone(), p.reading.clone())));
                    wanted.extend(paths);
                }
                Err(why) => {
                    left.insert(p.path, why);
                }
            }
        }
        Ok((wanted.into_iter().collect(), targets, left))
    }

    /// Runs until stopped, starting with a reading of every place, due at once, and the
    /// evaluator of the event level's log. The stream is running already (`subscribe`). The
    /// evaluator is stopped, between two of its transactions, before the watcher leaves, for
    /// good or for a new core.
    fn run(&mut self, rx: mpsc::Receiver<Msg>) {
        self.evaluate();
        self.turns(rx);
        if let Some(mut evaluator) = self.evaluator.take() {
            evaluator.stop();
        }
    }

    fn turns(&mut self, rx: mpsc::Receiver<Msg>) {
        let mut due = Some(every_place(Instant::now()));
        let mut alive = Instant::now() + self.args.alive_every;
        // The first sample is taken at start, after the reading due then.
        let mut sample = Instant::now();
        loop {
            if !self.progress() || !self.evaluator_alive() {
                return;
            }
            let next = due.as_ref().map_or(alive, |d| d.at.min(alive)).min(sample);
            let next = next.min(Instant::now() + PARENT);
            match rx.recv_timeout(next.saturating_duration_since(Instant::now())) {
                Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => return,
                Ok(Msg::Evaluated(said)) => {
                    if !self.evaluated(said) {
                        return;
                    }
                }
                Ok(Msg::Events) => {
                    if let Some((changed, first, last)) = self.pending.take() {
                        due = Some(merge_due(due, changed, first, last));
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
            if self.orphaned() {
                return;
            }
            let now = Instant::now();
            if let Some(d) = due.take_if(|d| d.at <= now) {
                match self.read(&d.changed) {
                    Ok(Some(counts)) => {
                        if let Err(why) = self.heartbeat.read() {
                            emit(&problem("heartbeat_failed", &why.to_string()));
                            return;
                        }
                        if !emit(&line("read", counts)) {
                            return;
                        }
                    }
                    // Stopped while it waited for a full run to finish.
                    Ok(None) => return,
                    // Tried again with every place: what the failed reading would have read is
                    // not all that may have changed since.
                    Err(e) => {
                        if !is_skip(&*e) && !emit(&problem("read_failed", &e.to_string())) {
                            return;
                        }
                        due = Some(Due {
                            first: now,
                            at: now + RETRY,
                            changed: Changed::EveryPlace,
                        });
                    }
                }
            }
            if sample <= Instant::now() {
                sample = Instant::now() + self.args.sample_every;
                let recovered = self.standing.contains(SAMPLED);
                match self.sample() {
                    // A sample that opened a finding, or the first to succeed after one that
                    // failed, which the app takes as the end of that failure.
                    Ok(Some((opened, needs))) if opened > 0 || recovered => {
                        let said = json!({ "opened": opened, "needs_a_look_total": needs });
                        if !emit(&line("sample", said)) {
                            return;
                        }
                    }
                    // Quiet, or stopped while it waited: the loop ends at its next turn.
                    Ok(_) => {}
                    Err(e) => {
                        if !is_skip(&*e) && !emit(&problem("sample_failed", &e.to_string())) {
                            return;
                        }
                    }
                }
            }
            if alive <= now {
                alive = now + self.args.alive_every;
                if self.check_store_replaced() {
                    return;
                }
                if !emit(&line("alive", json!({}))) {
                    return;
                }
                let again = self.again();
                // A look that failed counts as not watching what it would have watched: it is
                // recorded until a look succeeds.
                let recovered = self.standing.contains(RESUBSCRIBE);
                if again.is_err() || recovered {
                    match self.lock() {
                        Ok(Some(_lock)) => {
                            self.mark_held(
                                RESUBSCRIBE,
                                again.as_ref().err().map(|e| e.to_string()),
                            );
                        }
                        Ok(None) => {}
                        // A failed look that cannot be recorded; a look that succeeded has
                        // nothing left unrecorded, whatever the store still holds.
                        Err(e) if again.is_err() => self.unrecorded(RESUBSCRIBE, &e),
                        Err(_) => self.heartbeat.recorded(RESUBSCRIBE),
                    }
                }
                match again {
                    Ok((moved, problems)) => {
                        if problems.iter().any(|p| !emit(p)) {
                            return;
                        }
                        // After a look that failed, the watcher says it watches again.
                        if recovered && !emit(&self.watching_line()) {
                            return;
                        }
                        // What changed in a place newly watched, or in one not watched while
                        // looks failed, is read now.
                        if moved || recovered {
                            due = Some(every_place(now));
                        }
                    }
                    Err(e) => {
                        self.standing.insert(RESUBSCRIBE);
                        if !emit(&problem("resubscribe_failed", &e.to_string())) {
                            return;
                        }
                    }
                }
                // What a change names decides only what is read first: after a reading of
                // some places, every place is read at this look, so that a place the change
                // was not mapped to is read within a minute, and a burst of changes costs one
                // reading of every place a minute.
                if self.owed {
                    due = Some(every_place(now));
                }
            }
        }
    }

    fn orphaned(&self) -> bool {
        // SAFETY: getppid(2) takes nothing and cannot fail.
        !self.args.standalone && unsafe { libc::getppid() != self.parent }
    }

    /// Looks again at what should be watched, after a full run may have changed the
    /// checkouts. Returns whether the paths changed, and the problem lines when what is left
    /// unwatched changed, which this look tells whether or not the stream is started again. What
    /// a change in each path reads is taken anew every time, and when that changed, a reading of
    /// every place is owed (`owed`).
    fn again(&mut self) -> Result<(bool, Vec<Value>), Box<dyn Error>> {
        let (wanted, targets, left) = self.derive()?;
        // Where a watched path now leads to the place of another reading, as when a link on
        // the way to it, outside every watched place, was turned, nothing watched need have
        // been written: every place is owed, and read at this look.
        self.owed |= targets != self.targets;
        self.pending.set_targets(targets.clone());
        self.targets = targets;
        let moved = wanted != self.wanted;
        if moved {
            self.start(wanted)?;
        }
        Ok((moved, self.left_unwatched(left)))
    }

    /// One reading of the watched places, as a small run of that reader alone: of the readings
    /// the changes are in, or of every place where that cannot be told. `None` when the watcher
    /// was stopped, or orphaned, while it waited for the run lock. The counts are of this
    /// reading, the baseline counting as nothing new.
    fn read(&mut self, changed: &Changed) -> Result<Option<Value>, Box<dyn Error>> {
        let only = to_read(changed, self.read_everything);
        let Some(_lock) = self.lock_for(READ)? else {
            return Ok(None);
        };
        let read = self.read_locked(only);
        // A reading cut short, stdout gone while it said what is left unwatched, did not read:
        // it clears no failure.
        if !matches!(read, Ok(None)) {
            self.mark_reading(READ, to_mark(&read, |_| None));
        }
        read
    }

    /// The reading of `read` under its run lock, from the look at what to watch to the reading
    /// itself. Whatever ends it is the reading's own end, marked once by `read`.
    fn read_locked(
        &mut self,
        mut only: Option<BTreeSet<Reading>>,
    ) -> Result<Option<Value>, Box<dyn Error>> {
        // A config change can activate a new folder. Start watching it before the read
        // so a write between re-reading the config and hashing the hooks is seen too.
        // The startup read uses the subscriptions just opened by `subscribe`. Checkouts
        // a concurrent full run discovers are then picked up by the next scheduled look.
        if self.read_everything
            && only
                .as_ref()
                .is_none_or(|readings| readings.iter().any(|(_, kind)| kind == watched::HOOK_KIND))
        {
            let (moved, problems) = self.again()?;
            for p in problems {
                if !emit(&p) {
                    return Ok(None);
                }
            }
            if moved {
                only = None;
            }
            self.mark_pending();
            if self.left {
                return Ok(None);
            }
        }
        let read = read_held(
            self.args,
            &self.store_id,
            &self.folder,
            only.as_ref(),
            &mut self.parsed,
        );
        if matches!(read, Ok(None)) {
            self.leave_for_new_store();
            return Ok(None);
        }
        // The first reading is of every place (`to_read`), and one that failed is tried again as
        // one of every place (`run`): after any reading, every place was read or is read next,
        // and after one of some places, every place is owed.
        self.read_everything = true;
        self.owed = only.is_some();
        read
    }

    /// The run lock, waited for; `None` when the watcher was stopped, or orphaned, meanwhile,
    /// or stdout is gone. A full run holds the lock for as long as it runs, minutes at times:
    /// meanwhile the watcher refreshes its heartbeat and says it is alive at its usual interval.
    /// Past the time a check may take, its lock file says it waits, and it is not live.
    fn lock(&mut self) -> Result<Option<std::fs::File>, Outcome> {
        self.lock_from(Instant::now())
    }

    /// The run lock, for a wait that began at `waiting`, in awake time.
    fn lock_from(&mut self, waiting: Instant) -> Result<Option<std::fs::File>, Outcome> {
        let mut alive = Instant::now() + self.args.alive_every;
        let since = crate::now_secs();
        loop {
            if STOP.load(Ordering::SeqCst) || self.orphaned() {
                return Ok(None);
            }
            // The full check may hold this lock: its timeout must still be enforced here.
            if !self.progress() {
                return Ok(None);
            }
            // Held past the time a check may take, by a check that does not end: no reading
            // takes place, and the watcher is not live while it waits.
            if crate::background::expired(waiting, Instant::now()) {
                self.heartbeat.waiting(Some(since));
            }
            // Waits a little each time.
            if let Some(lock) = store::lock_run(&self.args.store)? {
                if self.check_store_replaced() {
                    return Ok(None);
                }
                self.heartbeat.waiting(None);
                self.mark_pending();
                if self.left {
                    return Ok(None);
                }
                return Ok(Some(lock));
            }
            if alive <= Instant::now() {
                alive = Instant::now() + self.args.alive_every;
                if self.check_store_replaced() {
                    return Ok(None);
                }
                if !emit(&line("alive", json!({}))) {
                    return Ok(None);
                }
            }
        }
    }

    /// The run lock for a reading of the kind `what`. When it cannot be taken, the failure
    /// cannot be recorded either, and the lock file says so.
    fn lock_for(&mut self, what: &'static str) -> Result<Option<std::fs::File>, Outcome> {
        let lock = self.lock();
        if let Err(e) = &lock {
            self.unrecorded(what, e);
        }
        lock
    }

    fn progress(&mut self) -> bool {
        if self.core_replaced() {
            return false;
        }
        if let Err(why) = self.heartbeat.progress() {
            emit(&problem("heartbeat_failed", &why.to_string()));
            return false;
        }
        let Some(checks) = &mut self.checks else {
            return true;
        };
        if let Some(result) = checks.tick(crate::now_secs(), Instant::now()) {
            if let Err(why) = &result
                && !emit(&problem("full_check_failed", why))
            {
                return false;
            }
            self.check_result = Some(result);
        }
        // The reason of a failure said already, come after it: its row is written again with
        // it, or cleared when the check said it committed, and no second problem line is said.
        if let Some(late) = checks.late_reason(Instant::now()) {
            self.check_result = Some(late);
        }
        true
    }

    /// Whether the file the job's watcher was started from was replaced, looked at every
    /// `--alive-every`. Once it was, the watcher says so on stderr and in its lock file, and every
    /// later turn and every wait for the run lock ends, so the watcher leaves between readings.
    fn core_replaced(&mut self) -> bool {
        if self.left {
            return true;
        }
        let Some(core) = &mut self.core else {
            return false;
        };
        if Instant::now() < core.next {
            return false;
        }
        core.next = Instant::now() + self.args.alive_every;
        if !replaced(core.identity, std::fs::metadata(&core.path)) {
            return false;
        }
        self.left = true;
        eprintln!(
            "immunity watch: the core this watcher was started from was replaced: {}; it leaves, and launchd starts it again from the new file",
            core.path.display()
        );
        if let Err(e) = self.heartbeat.left_for_new_core(crate::now_secs()) {
            eprintln!("immunity watch: its lock file could not say so: {e}");
        }
        true
    }

    /// Checks whether the store's path holds another store than the one this watcher started
    /// with, by `store_id`. Once it does, the watcher leaves with a line on stderr and the login
    /// job starts it again on the new store.
    fn check_store_replaced(&mut self) -> bool {
        if self.left {
            return true;
        }
        if store_id_changed(&self.store_id, store::id_if_current(&self.args.store)) {
            self.leave_for_new_store();
            return true;
        }
        false
    }

    fn leave_for_new_store(&mut self) {
        self.left = true;
        eprintln!(
            "immunity watch: the store at {} was replaced by another store; it leaves",
            self.args.store.display()
        );
    }

    /// One sample under the run lock: how many findings it opened and how many things need a
    /// look after it. `None` when the watcher was stopped while it waited for the lock.
    fn sample(&mut self) -> Result<Option<(usize, usize)>, Box<dyn Error>> {
        let Some(_lock) = self.lock_for(SAMPLED)? else {
            return Ok(None);
        };
        let (store, input) = (&self.args.store, self.args.sample_input.as_deref());
        let sampled = store::write_held(store, |tx| {
            sample_if_same(tx, &self.store_id, store, input, &mut self.signers)
        });
        let sampled = match sampled {
            Ok(None) => {
                self.leave_for_new_store();
                return Ok(None);
            }
            Ok(Some(done)) => Ok(done),
            Err(e) => Err(e),
        };
        self.mark_reading(SAMPLED, to_mark(&sampled, |_| None));
        let (report, needs) = sampled?;
        Ok(Some((report.findings_opened, needs)))
    }

    /// Starts the evaluator of the event level's log (`evaluator.rs`), which tells this loop
    /// what it read through the loop's channel. One that cannot be started is a failure of the
    /// kind `events`, tried again at the next turn.
    fn evaluate(&mut self) {
        let tx = self.tx.clone();
        let started = crate::evaluator::Evaluator::start(
            self.args.store.clone(),
            self.store_id.clone(),
            self.args.system_root.clone(),
            self.args.events_every,
            move |said| tx.send(Msg::Evaluated(said)).is_ok(),
        );
        match started {
            Ok(evaluator) => {
                self.heartbeat.evaluator(evaluator.id());
                self.evaluator = Some(evaluator);
            }
            Err(e) => {
                let why = format!("the evaluator of program starts could not be started: {e}");
                self.evaluated(crate::evaluator::Said::Marked(Some(why)));
            }
        }
    }

    /// Whether the evaluator advances, said when that changes: one that stalled
    /// (`Evaluator::stalled`) is a `problem` line, `events_stalled`, and a failure of the kind
    /// `events` until it advances again; one whose thread ended is started again. `false` when
    /// stdout is gone.
    fn evaluator_alive(&mut self) -> bool {
        if self
            .evaluator
            .as_ref()
            .is_some_and(crate::evaluator::Evaluator::store_replaced)
        {
            self.leave_for_new_store();
            return false;
        }
        if self.evaluator.as_ref().is_none_or(|e| e.finished()) {
            self.evaluator = None;
            self.evaluate();
        }
        // A store held by a writer outside Immunity Core for two conclusions is a failure the
        // store did not take, in the lock file, until the evaluator writes again.
        let held = (self.evaluator.as_ref()).is_some_and(|e| e.held(self.args.events_every));
        if held != self.held_said {
            self.held_said = held;
            match held {
                true => self.heartbeat.say(EVENTS, "database is locked"),
                false => self.heartbeat.recorded(EVENTS),
            }
        }
        let stalled = (self.evaluator.as_ref()).is_none_or(|e| e.stalled(self.args.events_every));
        if stalled == self.stall_said {
            return true;
        }
        self.stall_said = stalled;
        if !stalled {
            let failed = self.evaluated.clone();
            self.mark_events(failed);
            return true;
        }
        let why = "the evaluator of program starts has not advanced: lines of the event level's log may be left unread";
        self.mark_events(Some(why.to_string()));
        emit(&problem("events_stalled", why))
    }

    /// What the evaluator said: a reading that failed, or the first to succeed after one,
    /// recorded as the kind `events` and a failure printed; that it read the log to its end once;
    /// a conclusion, whose numbers are written to `view/live.js` for a page that is open
    /// (`happens::live`) and printed as a `program_starts` line when it took program starts or
    /// changed the level's state. `false` when stdout is gone.
    fn evaluated(&mut self, said: crate::evaluator::Said) -> bool {
        use crate::evaluator::Said;
        match said {
            Said::Marked(failed) => {
                // A reading that fails stands in for reading the log to its end: the failure is
                // recorded, and the watcher is not held back from saying it is ready.
                if failed.is_some() && self.heartbeat.caught_up().is_err() {
                    return false;
                }
                self.evaluated = failed.clone();
                // While it stalls, the stall is what stands.
                if !self.stall_said {
                    self.mark_events(failed.clone());
                }
                failed.is_none_or(|why| emit(&problem("events_failed", &why)))
            }
            Said::CaughtUp => self.heartbeat.caught_up().is_ok(),
            Said::Concluded(read) => {
                // What was learned outside the run lock, as places a look left unwatched, is
                // recorded at least once a conclusion, as the lock is taken (`lock_from`).
                if self.unwatched.is_some() || self.check_result.is_some() {
                    let _ = self.lock();
                }
                // A page that is open shows these numbers; one that could not be written is a
                // page that says it is not updating, not a failed reading.
                let behind = read.behind.then_some(crate::happens::CATCHING_UP);
                let _ =
                    crate::happens::write_live(&self.folder, read.level.as_ref(), read.at, behind);
                !(read.starts > 0 || read.changed)
                    || emit(&line("program_starts", starts_line(&read)))
            }
        }
    }

    /// Records the evaluator's latest reading under the run lock (`mark_held`).
    fn mark_events(&mut self, failed: Option<String>) {
        if let Ok(Some(_lock)) = self.lock_for(EVENTS) {
            self.mark_held(EVENTS, failed);
        }
    }

    /// Under the run lock the caller holds: records a reading of `what` (`to_mark`). A skip is
    /// told only as the second in a row of its kind (`Heartbeat::skipped`).
    fn mark_reading(&mut self, what: &'static str, marked: Result<Option<String>, Outcome>) {
        match marked {
            Ok(failed) => self.mark_held(what, failed),
            Err(skip) => self.heartbeat.skipped(what, skip.code.words()),
        }
    }

    /// Under the run lock the caller holds: records that `what` failed, with what the failure
    /// said, or that it succeeded, which clears a failure recorded before. A failure the store
    /// does not take is said in the lock file until the kind succeeds or its failure is
    /// recorded.
    fn mark_held(&mut self, what: &'static str, failed: Option<String>) {
        if self.left {
            return;
        }
        match failed {
            Some(detail) => {
                self.standing.insert(what);
                match mark(
                    &self.args.store,
                    &self.store_id,
                    what,
                    Some(&detail),
                    self.heartbeat.since,
                ) {
                    Ok(true) => self.heartbeat.recorded(what),
                    Ok(false) => self.leave_for_new_store(),
                    Err(e) => self.heartbeat.unrecorded(what, &e.to_string()),
                }
            }
            None => {
                self.heartbeat.recorded(what);
                if self.standing.contains(what) {
                    match mark(
                        &self.args.store,
                        &self.store_id,
                        what,
                        None,
                        self.heartbeat.since,
                    ) {
                        Ok(true) => {
                            self.standing.remove(what);
                        }
                        Ok(false) => self.leave_for_new_store(),
                        Err(_) => {}
                    }
                }
            }
        }
    }

    /// Under the run lock the caller holds: records what was learned outside it, the result of
    /// a full check and what the latest look left unwatched.
    fn mark_pending(&mut self) {
        if let Some(result) = self.check_result.take() {
            self.mark_held(FULL_CHECK, result.err());
        }
        if let Some(left) = self.unwatched.take() {
            self.mark_held(PLACES, left);
        }
    }

    /// A failure of `what` that cannot be recorded: the run lock could not be taken.
    fn unrecorded(&mut self, what: &'static str, why: &Outcome) {
        self.standing.insert(what);
        self.heartbeat.unrecorded(what, &why.to_string());
    }

    /// The `watching` line: how many places are watched, and what the watcher cannot see.
    fn watching_line(&self) -> Value {
        line(
            "watching",
            json!({ "places": self.paths.len(), "cannot_see": CANNOT_SEE }),
        )
    }
}

/// Whether a reading under the run lock met only a store another process held
/// (`outcome::Kind::Skip`). Nothing was done and nothing failed, so it is neither said nor
/// recorded, no earlier failure is cleared, and the next reading reads on from where the last
/// one that committed left off.
fn is_skip(e: &(dyn Error + 'static)) -> bool {
    crate::outcome::of(e).kind == crate::outcome::Kind::Skip
}

/// What a reading under the run lock leaves for `mark_held`: its error, or the failure `own`
/// finds in what it read; or the skip (`is_skip`), which is no failure.
fn to_mark<T>(
    read: &Result<T, Box<dyn Error>>,
    own: impl FnOnce(&T) -> Option<String>,
) -> Result<Option<String>, Outcome> {
    match read {
        Ok(r) => Ok(own(r)),
        Err(e) if is_skip(&**e) => Err(crate::outcome::of(&**e)),
        Err(e) => Ok(Some(e.to_string())),
    }
}

/// Takes one sample in `tx` only when the store holds `store_id`; returns `Ok(None)` and writes
/// nothing when another store sits at the path.
fn sample_if_same(
    tx: &rusqlite::Transaction,
    store_id: &str,
    path: &Path,
    input: Option<&Path>,
    signers: &mut crate::processes::Signers,
) -> Result<Option<(crate::processes::Report, usize)>, Box<dyn Error>> {
    if store::id(tx)? != store_id {
        return Ok(None);
    }
    crate::sample_held(tx, path, input, signers).map(Some)
}

/// Records a failure of `what` with what it said, or with `None` clears it. The caller holds
/// the run lock. It is recorded now, and never before `since`, when the watcher started: the
/// status reads no failure older than that, and a clock set back must not hide one. Returns
/// `Ok(false)` and writes nothing when the store at `store` no longer holds `store_id`.
fn mark(
    store: &Path,
    store_id: &str,
    what: &str,
    failed: Option<&str>,
    since: i64,
) -> Result<bool, Box<dyn Error>> {
    store::write_held(store, |tx| {
        if store::id(tx)? != store_id {
            return Ok(false);
        }
        match failed {
            Some(detail) => tx.execute(
                "INSERT INTO watcher_failed (what, at, detail) VALUES (?1, ?2, ?3)
                 ON CONFLICT (what) DO UPDATE SET at = excluded.at, detail = excluded.detail",
                params![what, crate::now_secs().max(since), detail],
            )?,
            None => tx.execute("DELETE FROM watcher_failed WHERE what = ?1", [what])?,
        };
        Ok(true)
    })
}

/// One reading of the watched places under the run lock the caller holds, as a small run of
/// that reader alone: of `only` these readings, or of every place, which records when every
/// place was last read. The counts are of this reading, the baseline counting as nothing new.
/// Returns `Ok(None)` and writes nothing when the store no longer holds `store_id`.
fn read_held(
    args: &WatchArgs,
    store_id: &str,
    folder: &Path,
    only: Option<&BTreeSet<Reading>>,
    parsed: &mut crate::git_hooks::Parsed,
) -> Result<Option<Value>, Box<dyn Error>> {
    let (machine, found) = holds(args)?;
    let (at, run_id) = crate::covered::stamped_run(RUN_PREFIX);
    let mut conn = store::open(&args.store)?;
    let tx = conn.transaction()?;
    if store::id(&tx)? != store_id {
        return Ok(None);
    }
    store::put_entity(&tx, &machine)?;
    let mut run = crate::Run {
        tx: &tx,
        home: folder,
        run_id: &run_id,
        at,
        machine: &machine,
        notes: Vec::new(),
        readers: 0,
        settle: Default::default(),
    };
    // The reading and the rules of `immunity run`: a change seen here is a finding at once. It
    // settles what it read alone.
    let (mut rows, mut opened) =
        crate::watch_places(&mut run, &reader_args(args), &found, only, None, parsed)?;
    opened += crate::settled(&mut run, &mut rows)?;
    // What needs a look after it, counted by the code `immunity status --json` counts it with.
    let needs = status::needs(&tx, at)?.items.len();
    // The row says when every place was last read: only a reading of every place moves it.
    if only.is_none() {
        tx.execute(
            "INSERT INTO watcher (id, last_read) VALUES (1, ?1)
             ON CONFLICT (id) DO UPDATE SET last_read = excluded.last_read",
            [at],
        )?;
    }
    // The job's watcher is what knows Immunity Core is on: its reading says so in the journal, once for
    // each turning on (`service::note_on`). Not being able to say it fails nothing.
    if args.background {
        let _ = crate::service::note_on(&tx, at);
    }
    tx.commit()?;
    let count = |change: &str| rows.iter().filter(|r| r[0] == change).count();
    Ok(Some(json!({
        "needs_a_look_total": needs,
        "opened": opened,
        "new": count("new"),
        "changed": count("changed"),
        "gone": count("gone"),
    })))
}

/// This machine's id and the checkouts the store holds on it.
fn holds(args: &WatchArgs) -> Result<(String, Vec<checkouts::Checkout>), Box<dyn Error>> {
    if !store::exists(&args.store)? {
        return Ok((this_machine(None)?, Vec::new()));
    }
    let conn = store::open_read_only(&args.store)?;
    let machine = this_machine(Some(&conn))?;
    let found = held_checkouts(&conn, &machine, &args.home)?;
    Ok((machine, found))
}

/// What `watch_places` takes from the run's arguments: the home folder and the system root.
fn reader_args(args: &WatchArgs) -> crate::Args {
    crate::Args {
        store: args.store.clone(),
        machine: String::new(),
        brew: None,
        brew_input: None,
        servers_input: None,
        home: args.home.clone(),
        checkouts_root: None,
        sessions_root: None,
        tailscale: None,
        threats_input: None,
        osv_crates_input: None,
        osv_npm_input: None,
        osv_pypi_input: None,
        curl: None,
        system_root: args.system_root.clone(),
        indicators: None,
        form: crate::answer::Form::Text,
    }
}

/// The machine the store's readings of this Mac are scoped to (`covered::this_machine`), so the
/// watcher reads the same one as the full runs; this Mac's own name when they never were.
fn this_machine(conn: Option<&Connection>) -> rusqlite::Result<String> {
    let last = match conn {
        Some(conn) => crate::covered::this_machine(conn)?,
        None => None,
    };
    Ok(last.unwrap_or_else(|| format!("machine:{}", crate::machine_name())))
}

/// The checkouts the store holds live on this machine, with their paths: relative to the home
/// folder unless the id gives a full path.
fn held_checkouts(
    conn: &Connection,
    machine: &str,
    home: &Path,
) -> rusqlite::Result<Vec<checkouts::Checkout>> {
    let prefix = format!("checkout:{machine}/");
    let mut stmt = conn.prepare(
        "SELECT DISTINCT subject FROM assertion
         WHERE layer = 'live' AND predicate = 'located_on'
           AND substr(subject, 1, length(?1)) = ?1
         ORDER BY subject",
    )?;
    let ids: Vec<String> = stmt
        .query_map([&prefix], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let homes = watched::homes(home);
    let homes = [homes[0].as_path(), homes[1].as_path()];
    Ok(ids
        .into_iter()
        .map(|id| {
            let rel = id[prefix.len()..].to_string();
            let path = if rel.starts_with('/') {
                PathBuf::from(&rel)
            } else {
                home.join(&rel)
            };
            checkouts::Checkout { rel, path }
        })
        // A watcher started by the app never looks into a folder macOS asks permission for,
        // whatever name leads there: a checkout may have been moved there and linked back
        // since the run that found it. What is held about it is kept as it was.
        .filter(|c| {
            !matches!(
                crate::guarded::real(&c.path, &homes),
                crate::guarded::Real::Guarded(_)
            )
        })
        .collect())
}

/// A reading of the watched places as `immunity run` writes its coverage: its scope and kind.
pub type Reading = (String, String);

/// The paths to watch, each path with the reading its place belongs to, and each place that
/// cannot be watched with why.
type Derived = (
    Vec<PathBuf>,
    Vec<(PathBuf, Reading)>,
    BTreeMap<PathBuf, String>,
);

/// One watched place: its path, whether it is a folder whose entries are watched, and the
/// reading it belongs to.
struct Place {
    path: PathBuf,
    folder: bool,
    reading: Reading,
}

/// Every watched place on this machine: the table of places, the hooks folder of each
/// checkout, and the files of each checkout through which something runs by itself
/// (`autorun::files`), and the places of the home folder through which a tool's own settings
/// do (`autorun::home_places`).
fn places(
    home: &Path,
    system: &Path,
    machine: &str,
    found: &[checkouts::Checkout],
    homes: &[&Path],
    parsed: &mut crate::git_hooks::Parsed,
) -> Vec<Place> {
    let mut out = Vec::new();
    let mut add = |path: PathBuf, folder: bool, scope: &str, kind: &str| {
        out.push(Place {
            path,
            folder,
            reading: (scope.to_string(), kind.to_string()),
        })
    };
    for (p, (_, kind)) in autorun::places() {
        let folder = p.part == autorun::Part::Entries;
        for path in p.paths {
            match p.scope {
                autorun::Scope::Home => add(home.join(path), folder, machine, kind),
                autorun::Scope::System => add(system.join(path), folder, machine, kind),
                _ => {
                    for c in found {
                        let scope = format!("checkout:{machine}/{}", c.rel);
                        add(c.path.join(path), folder, &scope, kind);
                    }
                }
            }
        }
    }
    let git = (!found.is_empty())
        .then(|| crate::git_hooks::Config::new(home, system, homes, std::mem::take(parsed)));
    for c in found {
        use crate::git_hooks::{Folder, Unread};
        let git = git.as_ref().unwrap();
        let scope = format!("checkout:{machine}/{}", c.rel);
        let kind = watched::HOOK_KIND;
        // `.git/hooks` is watched above; the configuration adds the folder it names.
        for config in git.sources() {
            add(config.clone(), false, &scope, kind);
        }
        for path in [".git/config", ".git/config.worktree", ".git/commondir"] {
            add(c.path.join(path), false, &scope, kind);
        }
        let folder = git.folder(&c.path, home, homes, &[]);
        for (path, names) in folder.configured() {
            for name in names {
                add(path.join(name), false, &scope, kind);
            }
        }
        if let Folder::Unknown(Unread::GitFile) = folder {
            add(c.path.join(".git"), false, &scope, kind)
        }
        for (file, kind) in autorun::files() {
            add(c.path.join(file), false, machine, &kind);
        }
    }
    for (place, folder, kind) in autorun::home_places() {
        add(home.join(place), folder, machine, &kind);
    }
    // The look decides what is kept, and one with no checkout keeps nothing: a reading only adds.
    *parsed = git.map(|git| git.parsed()).unwrap_or_default();
    out
}

/// Attributes a file-system report to the readings its paths are in, or `Changed::EveryPlace`
/// when FSEvents cannot say where changes are, no path was named, or any path is in no reading's
/// place.
fn attribute(targets: &[(PathBuf, Reading)], changed: &Where) -> Changed {
    match changed {
        // No path is no place named: every place is read, never none.
        Where::Paths(paths) if !paths.is_empty() => match touched(targets, paths) {
            Some(readings) => Changed::Readings(readings),
            None => Changed::EveryPlace,
        },
        _ => Changed::EveryPlace,
    }
}

/// What a reading of changes `changed` reads: the readings they are in, or every place
/// (`None`) until this watcher has read every place once, when FSEvents cannot say where they
/// are, and when one of their paths is in no reading's place.
fn to_read(changed: &Changed, read_everything: bool) -> Option<BTreeSet<Reading>> {
    match changed {
        Changed::Readings(readings) if read_everything && !readings.is_empty() => {
            Some(readings.clone())
        }
        _ => None,
    }
}

/// Combines newly drained changes into the pending reading deadline, keeping the quiet period
/// and the ceiling `MOST_WAIT` from when the first change arrived.
fn merge_due(due: Option<Due>, changed: Changed, first: Instant, last: Instant) -> Due {
    match due {
        None => Due {
            first,
            at: (last + QUIET).min(first + MOST_WAIT),
            changed,
        },
        Some(d) => Due {
            at: (last.max(d.first) + QUIET).min(d.first + MOST_WAIT),
            first: d.first,
            changed: d.changed.and(changed),
        },
    }
}

/// A reading of every place, due now.
fn every_place(now: Instant) -> Due {
    Due {
        first: now,
        at: now,
        changed: Changed::EveryPlace,
    }
}

/// The readings the changes at `paths` are in: each reading one of whose watched paths is the
/// path, holds it, or lies under it, as a folder made or moved on the way to a place.
/// `None` when a path is in no reading's place: what changed cannot be told, and every place
/// is read.
fn touched(targets: &[(PathBuf, Reading)], paths: &BTreeSet<PathBuf>) -> Option<BTreeSet<Reading>> {
    let mut out = BTreeSet::new();
    for path in paths {
        let mut placed = false;
        for (watched, reading) in targets {
            if path.starts_with(watched) || watched.starts_with(path) {
                out.insert(reading.clone());
                placed = true;
            }
        }
        if !placed {
            return None;
        }
    }
    Some(out)
}

/// The paths FSEvents is given for one place: the place by the real path of its folder, and
/// where symbolic links among it lead, the place itself when it is a link and each link in a
/// watched folder; a change at a target is reported under the target. Nothing that leads
/// into a folder macOS asks permission for: FSEvents resolves the paths it is given, and the
/// reading of the place says it was not looked into. Made real without entering one.
fn subscribed(place: &Path, folder: bool, homes: &[&Path]) -> Result<Vec<PathBuf>, String> {
    let Some(at) = real(place, homes)? else {
        return Ok(Vec::new());
    };
    let target = |link: &Path| -> Result<Option<PathBuf>, ()> {
        if !std::fs::symlink_metadata(link).is_ok_and(|m| m.file_type().is_symlink()) {
            return Ok(None);
        }
        match crate::guarded::real(link, homes) {
            crate::guarded::Real::At(t) => Ok(Some(t)),
            crate::guarded::Real::Guarded(_) => Err(()),
            crate::guarded::Real::Failed(_) => Ok(None),
        }
    };
    let Ok(own) = target(&at) else {
        return Ok(Vec::new());
    };
    let mut out = vec![at.clone()];
    if folder && let Ok(entries) = std::fs::read_dir(own.as_ref().unwrap_or(&at)) {
        for entry in entries.flatten() {
            out.extend(target(&at.join(entry.file_name())).ok().flatten());
        }
    }
    out.extend(own);
    Ok(out)
}

/// The path as FSEvents names it: the real path of its folder, which need not exist yet, and
/// its own name. FSEvents reports real paths, and `/etc` is a link to `/private/etc`. `None`
/// when its folder leads into a folder macOS asks permission for, which is not entered, or
/// cannot be there now. `Err` only when it could not be looked at.
fn real(path: &Path, homes: &[&Path]) -> Result<Option<PathBuf>, String> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Ok(Some(path.to_path_buf()));
    };
    // Nothing can be there now: no path, and no failure. Such a place is looked at again at every
    // look, so it is subscribed at the first one after it can be, and the full check reads it.
    // What is not there is told as the reader tells it (`look::Absent`), so that a place the
    // reader could not look at, as through a link in a loop or a folder whose name is longer
    // than a file's can be, is never taken for one where nothing is.
    let mut missing = Vec::new();
    let mut existing = parent.to_path_buf();
    let mut out = loop {
        match crate::guarded::real(&existing, homes) {
            crate::guarded::Real::At(real) => break real,
            crate::guarded::Real::Guarded(_) => return Ok(None),
            // Could not look, such as a folder that cannot be searched, a link in a loop, a path
            // longer than the system takes that may be there, or an i/o error.
            crate::guarded::Real::Failed(e) if Absent::on_the_way(&e).is_none() => {
                return Err(e.to_string());
            }
            // A folder that is not there yet: its own folder is watched. Looking at it without
            // following it fails only where making it real failed.
            crate::guarded::Real::Failed(e)
                if Absent::of(&e).is_some()
                    && matches!(std::fs::symlink_metadata(&existing),
                                Err(e) if Absent::of(&e).is_some()) =>
            {
                // A walk that cannot stand on a name, as after a `..`, is nothing there.
                let Some(last) = existing.file_name() else {
                    return Ok(None);
                };
                missing.push(last.to_os_string());
                existing.pop();
            }
            // A link that leads nowhere, a file on the way.
            crate::guarded::Real::Failed(_) => return Ok(None),
        }
    };
    // Its own name in a folder that is there is looked at as the reader looks at it: one the
    // system cannot take fails there too. A place in a folder that cannot be searched stays
    // watched, since FSEvents watches it by its path, and a path FSEvents does not take is said
    // with FSEvents's own reason (`derive`).
    let place = out.join(name);
    if missing.is_empty()
        && fsevents::refuses(&place).is_none()
        && let Err(e) = std::fs::symlink_metadata(&place)
        && e.raw_os_error() == Some(libc::ENAMETOOLONG)
    {
        return Err(e.to_string());
    }
    out.extend(missing.iter().rev());
    out.push(name);
    Ok(Some(out))
}

fn place_problem(place: &Path, why: &str) -> Value {
    line(
        "problem",
        json!({ "code": "place_not_watched", "detail_text": place_said(place, why) }),
    )
}

/// A place that is not watched and why, within `TEXT_CAP` characters. The place is a name: it
/// is never searched for secrets, and is shortened when long. Why is cut on its own, so it never
/// takes the name with it, and keeps room of its own, so it is always shown: what the name
/// leaves, and at least half when both are long. Both are written with a source's backslash as
/// `\u{5c}`.
fn place_said(place: &Path, why: &str) -> String {
    let (name, why) = (Text::ours(&place.display().to_string()), Text::source(why));
    let room = status::TEXT_CAP - ": ".len();
    let length = |t: &Text| t.said().chars().count();
    let for_why = length(&why).min(room.saturating_sub(length(&name)).max(room / 2));
    format!(
        "{}: {}",
        name.said_within(room - for_why),
        why.said_within(for_why)
    )
}

/// The detail of the failure `PLACES` as the store keeps it, raw as every detail is: how many
/// places a look left unwatched, and the first `NAMED` of them, each with why, as JSON. `None`
/// when it left none.
fn unwatched(left: &BTreeMap<PathBuf, String>) -> Option<String> {
    if left.is_empty() {
        return None;
    }
    let named: Vec<[String; 2]> = left
        .iter()
        .take(NAMED)
        .map(|(place, why)| [place.display().to_string(), why.clone()])
        .collect();
    Some(json!({ "count": left.len(), "named": named }).to_string())
}

/// The detail of `PLACES` as every output shows it, put together as a problem line is: the
/// count and the rest are the core's words, and each place is said as its problem line says it
/// (`place_said`). `None` when the detail is not that JSON.
fn unwatched_said(detail: &str) -> Option<String> {
    let kept: Value = serde_json::from_str(detail).ok()?;
    let count = usize::try_from(kept["count"].as_u64()?).ok()?;
    let named = kept["named"]
        .as_array()?
        .iter()
        .map(|p| {
            let (place, why) = (p[0].as_str()?, p[1].as_str()?);
            Some(place_said(Path::new(place), why))
        })
        .collect::<Option<Vec<String>>>()?;
    let more = match count.saturating_sub(named.len()) {
        0 => String::new(),
        n => format!("; and {n} more"),
    };
    Some(format!(
        "{} not watched live: {}{more}",
        crate::view::plural(count, "place", "places"),
        named.join("; ")
    ))
}

/// SIGTERM and SIGINT stop the watcher: the handler writes one byte to a pipe, which is all it
/// may safely do, and a thread waiting on the pipe sets `STOP` and tells the main loop.
fn on_signals(tx: Sender<Msg>) -> std::io::Result<()> {
    let mut fds = [0; 2];
    // SAFETY: `fds` has room for the two descriptors pipe(2) writes.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    for fd in fds {
        // SAFETY: `fd` is open; neither end is inherited by a program the reading starts.
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    // SAFETY: the write end never blocks the handler.
    unsafe { libc::fcntl(fds[1], libc::F_SETFL, libc::O_NONBLOCK) };
    SIGNAL_FD.store(fds[1], Ordering::SeqCst);
    // SAFETY: the read end is open and owned by this file alone from here on.
    let mut read_end = unsafe { std::fs::File::from_raw_fd(fds[0]) };
    std::thread::spawn(move || {
        let mut byte = [0u8; 1];
        let _ = read_end.read(&mut byte);
        STOP.store(true, Ordering::SeqCst);
        let _ = tx.send(Msg::Stop);
    });
    for signal in [libc::SIGTERM, libc::SIGINT] {
        // SAFETY: a zeroed sigaction is a valid empty one; the handler is async-signal-safe.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        action.sa_flags = libc::SA_RESTART;
        // SAFETY: `action` is valid for the call; the old action is not asked for.
        if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// The signal handler: only write(2), which is async-signal-safe, and errno kept as it was.
extern "C" fn on_signal(_: libc::c_int) {
    // SAFETY: `__error` returns this thread's errno; write(2) on a descriptor that is open
    // for as long as the process runs, from a valid one-byte buffer.
    unsafe {
        let saved = *libc::__error();
        let fd = SIGNAL_FD.load(Ordering::SeqCst);
        if fd >= 0 {
            libc::write(fd, [1u8].as_ptr().cast(), 1);
        }
        *libc::__error() = saved;
    }
}

/// `watching` of the contract's `Status`: absent unless a watcher holds its lock on this store
/// by `lock`, the status's one reading of its lock file, so a watcher that died never shows as
/// watching. What a failure said is whole. `conn` is the status's read of the store, `None`
/// without a store.
pub fn watcher(
    lock: &Lock,
    conn: Option<&Connection>,
) -> rusqlite::Result<Option<crate::contract::v1::Watcher>> {
    use crate::contract::v1;
    let Some((since, _)) = lock.responsive() else {
        return Ok(None);
    };
    let (last, failed) = match conn {
        Some(conn) => (
            last_read(conn)?.filter(|last| since.is_some_and(|since| *last >= since)),
            failures(conn, lock)?,
        ),
        None => (None, Vec::new()),
    };
    Ok(Some(v1::Watcher {
        since_at: since,
        last_read_at: last,
        failed: failed
            .iter()
            .map(|f| v1::WatcherFailure {
                what: f.what.clone(),
                at: f.at,
                // What the failure said, which can repeat what the system or a tool said. The
                // places left unwatched are said each as its problem line says it.
                detail_text: match f.what.as_str() {
                    PLACES => unwatched_said(&f.detail),
                    _ => None,
                }
                .unwrap_or_else(|| crate::secrets::said(&f.detail)),
            })
            .collect(),
        cannot_see: CANNOT_SEE.iter().map(|s| s.to_string()).collect(),
    }))
}

/// What the pages of the view rest on about the watcher, by one reading of its lock file: when
/// the one that holds the store started, and what has failed in it and not succeeded since;
/// `none` while none holds it.
pub fn basis(conn: &Connection, folder: &Path) -> rusqlite::Result<String> {
    let lock = Lock::read(folder);
    let Some((since, state)) = lock.responsive() else {
        return Ok("none".into());
    };
    let state = match state {
        LockState::Starting => "starting",
        LockState::Ready => "ready",
        LockState::Unwatched { .. } => "unwatched",
        LockState::Unrecorded { .. } => "unrecorded",
        LockState::Waiting { .. } => "waiting",
    };
    let failed: Vec<String> = failures(conn, &lock)?.into_iter().map(|f| f.what).collect();
    Ok(format!("{since:?} {state} {}", failed.join(",")))
}

/// One reading of the watcher's lock file: whether a watcher holds the store, and what the file
/// says. An answer about the watcher reads it once and passes it to every part that needs it, so
/// that whether it is live, what failed in it and whether it is restarting are of one moment.
pub struct Lock(Held);

struct Heard {
    since: Option<i64>,
    state: LockState,
    evaluator: Option<i64>,
    system_root: Option<PathBuf>,
}

enum Held {
    /// Whether a watcher holds the store could not be told.
    Unknown,
    /// None holds it; when the latest left for a new core, as its file says (`left_at`).
    No(Option<i64>),
    /// One holds it: what its file says (`heard`), `None` when it has not touched the file
    /// within `STALLED`.
    Yes(Option<Heard>),
}

impl Lock {
    /// Reads the lock file of the store in `folder`, once.
    pub fn read(folder: &Path) -> Lock {
        #[cfg(test)]
        tests::READS.with(|n| n.set(n.get() + 1));
        let path = folder.join(store::WATCH_LOCK);
        let text = || {
            let bytes = crate::open::read(&path, crate::open::Reach::Own, crate::open::UNCAPPED);
            Some(String::from_utf8_lossy(&bytes.ok()?).into_owned())
        };
        Lock(match store::watch_in_progress(folder) {
            Err(_) => Held::Unknown,
            Ok(false) => Held::No(text().as_deref().and_then(left_at)),
            Ok(true) => Held::Yes(heard(&path)),
        })
    }

    /// When the watcher that holds the lock took it, where its file says, and what the file says
    /// of it (`Held::Yes`).
    fn responsive(&self) -> Option<(Option<i64>, &LockState)> {
        match &self.0 {
            Held::Yes(Some(h)) => Some((h.since, &h.state)),
            _ => None,
        }
    }

    /// Whether a watcher holds the store and is alive: it has touched its file within `STALLED`.
    pub fn watcher_alive(&self) -> bool {
        self.responsive().is_some()
    }

    /// The evaluator the live watcher that holds the store runs now, as its file says it.
    pub fn evaluator(&self) -> Option<i64> {
        match &self.0 {
            Held::Yes(Some(h)) => h.evaluator,
            _ => None,
        }
    }

    /// The system root the live watcher that holds the store reads, as its file says it (`/`
    /// when its file carries none, as an earlier build wrote it). `None` while no live watcher
    /// holds the store or its file has not been written as a heartbeat lock yet.
    pub fn system_root(&self) -> Option<&Path> {
        match &self.0 {
            Held::Yes(Some(h)) => h.system_root.as_deref(),
            _ => None,
        }
    }

    /// Whether a watcher watches live with these failures standing: it is ready, and a failed
    /// reading of program starts or full check does not stop it, any other failure does.
    pub fn live(&self, failed: &[Failure]) -> bool {
        matches!(self.responsive(), Some((_, LockState::Ready)))
            && failed
                .iter()
                .all(|f| matches!(f.what.as_str(), EVENTS | FULL_CHECK))
    }

    /// When the latest watcher left because the file it was started from was replaced, while no
    /// watcher holds the store and for `RESTARTING_FOR` after it left, at `now`.
    pub fn restarting_since(&self, now: i64) -> Option<i64> {
        match self.0 {
            Held::No(Some(at)) if (now - at).abs() <= RESTARTING_FOR => Some(at),
            _ => None,
        }
    }
}

/// What the lock file a watcher holds says of it: when it took the lock, its state, its
/// evaluator and its system root; `None` when it has not touched the file within `STALLED`. The
/// time is taken from the open file before its bytes are read, so a write between the two pairs
/// newer bytes with an older time: the pair errs towards a stall, never towards bytes fresher
/// than their time. A lock that is held is a watcher that runs, so a file that cannot be read, or
/// that holds no heartbeat lock (empty, as a new watcher leaves it before its first write, or half
/// written), is a watcher starting, with no start time, no evaluator and no system root.
fn heard(path: &Path) -> Option<Heard> {
    let starting = || {
        Some(Heard {
            since: None,
            state: LockState::Starting,
            evaluator: None,
            system_root: None,
        })
    };
    let Ok((mut file, meta)) =
        crate::open::open(path, crate::open::Reach::Own, crate::open::UNCAPPED)
    else {
        return starting();
    };
    let Ok(modified) = meta.modified() else {
        return starting();
    };
    if modified.elapsed().map_or(true, |e| e >= STALLED) {
        return None;
    }
    let mut bytes = Vec::new();
    if file.read_to_end(&mut bytes).is_err() {
        return starting();
    }
    let text = String::from_utf8_lossy(&bytes);
    match read_lock(&text) {
        Some(f) => Some(Heard {
            since: Some(f.since),
            state: f.state,
            evaluator: f.evaluator,
            system_root: Some(f.system_root),
        }),
        None => starting(),
    }
}

/// What the status says of the watcher on a store, as `seen` tells it.
#[derive(Clone, Debug, PartialEq)]
pub enum Seen {
    /// A watcher watches the store live.
    Live,
    /// A watcher holds the store and has not completed its first reading.
    Starting,
    /// A watcher holds the store and these kinds of what it does failed.
    Failing(Vec<String>),
    /// The latest watcher left for a new core, within `RESTARTING_FOR`, and none holds the store.
    Restarting,
    /// No watcher holds the store.
    Absent,
}

/// A watcher that has not completed its first reading, in the status's words.
pub const STARTING_WORDS: &str = "a watcher runs and has not completed its first reading";
/// A watcher that left for a new core, in the status's words.
pub const RESTARTING_WORDS: &str = "the watcher is restarting on a new core";

/// A watcher whose latest attempts of these kinds failed, in the status's words.
pub fn failing_words(failed: &[&str]) -> String {
    format!(
        "a watcher runs, but its latest {} failed, so it does not watch live",
        failed.join(" and ")
    )
}

impl Seen {
    /// Whether a watcher is there and working: it holds the store and its heartbeat is fresh
    /// (`responsive`), whether or not its first check is done or something failed since.
    pub fn started(&self) -> bool {
        matches!(self, Seen::Live | Seen::Starting | Seen::Failing(_))
    }

    /// What the status says of it, in the core's words.
    pub fn words(&self) -> String {
        match self {
            Seen::Live => "live".to_string(),
            Seen::Starting => STARTING_WORDS.to_string(),
            Seen::Failing(failed) => {
                let words: Vec<&str> = failed.iter().map(|f| failed_words(f)).collect();
                failing_words(&words)
            }
            Seen::Restarting => RESTARTING_WORDS.to_string(),
            Seen::Absent => "no watcher runs on the store now".to_string(),
        }
    }
}

/// The watcher's case as a status message says it, which the terminal and the pages each put in
/// their own words (`case`).
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Case {
    /// A watcher watches live and nothing failed in it.
    Live,
    /// A watcher watches live, and its reading of program starts or a full check failed.
    LiveFailed,
    /// A watcher runs and something failed in it, so it does not watch live.
    Failing,
    /// A watcher runs and has not completed its first reading.
    Starting,
    /// The latest watcher left for a new core a moment ago.
    Restarting,
    /// Off, and `immunity off` did not turn it off: turned on at this time, the latest of the
    /// two, with whether the login job's property list is in place.
    OffNotByCommand { on: i64, job: Option<bool> },
    /// Off, turned off at this time with `immunity off`, and its job gone.
    OffByCommand { off: i64 },
    /// No watcher runs; the login job is in place.
    JobInPlace,
    /// No watcher runs; the login job is not installed.
    NotInstalled,
    /// No watcher runs, and whether the login job is in place is not said.
    NoWatcher,
}

/// The watcher's case, from the message alone, in one order: a watcher that watches live (a
/// live `this_mac` and a watcher on the store), then what failed in it, a watcher that starts,
/// one restarting. With none of them the journal's latest of `turned_on` and `turned_off`
/// decides: after `immunity on` it is off and not by `immunity off`, whatever the property list
/// says; after `immunity off`, with the job gone, off by it. Else the login job says.
pub fn case(s: &crate::contract::v1::Status) -> Case {
    let failed = s.watching.as_ref().is_some_and(|w| !w.failed.is_empty());
    let live = s.this_mac.as_ref().is_some_and(|m| m.live) && s.watching.is_some();
    match (s.turned_on_latest, s.turned_on_at, s.turned_off_at) {
        _ if live => match failed {
            true => Case::LiveFailed,
            false => Case::Live,
        },
        _ if failed => Case::Failing,
        _ if s.watching.is_some() => Case::Starting,
        _ if s.watcher_restarting_since_at.is_some() => Case::Restarting,
        (Some(true), Some(on), _) => Case::OffNotByCommand {
            on,
            job: s.login_job_installed,
        },
        (_, _, Some(off)) if s.login_job_installed == Some(false) => Case::OffByCommand { off },
        _ => match s.login_job_installed {
            Some(true) => Case::JobInPlace,
            Some(false) => Case::NotInstalled,
            None => Case::NoWatcher,
        },
    }
}

/// What the status would say now of the watcher on `store`, by the liveness it uses
/// (`ThisMac.live`). `None` when that cannot be told: the store's folder or, for a watcher that is
/// ready, the store cannot be read.
pub fn seen(store: &Path) -> Option<Seen> {
    let lock = Lock::read(&crate::home(store));
    Some(match &lock.0 {
        Held::Unknown => return None,
        Held::No(_) => match lock.restarting_since(crate::now_secs()) {
            Some(_) => Seen::Restarting,
            None => Seen::Absent,
        },
        // A watcher that stalled, or whose lock file is not a heartbeat lock, is no watcher.
        Held::Yes(None) => Seen::Absent,
        Held::Yes(Some(Heard {
            state: LockState::Starting,
            ..
        })) => Seen::Starting,
        // Ready, places left unwatched or a failure the store did not take, which `failures`
        // gives as one of `PLACES` or `STORE`.
        Held::Yes(Some(_)) => {
            let conn = store::open_read_only(store).ok()?;
            let failed = failures(&conn, &lock).ok()?;
            match lock.live(&failed) {
                true => Seen::Live,
                false => Seen::Failing(failed.into_iter().map(|f| f.what).collect()),
            }
        }
    })
}

/// When a lock file says its watcher left for a new core: the start time, `heartbeat`, and the
/// line `core-replaced <at>`, with nothing after it.
fn left_at(text: &str) -> Option<i64> {
    let lines: Vec<&str> = text.lines().collect();
    let [since, HEARTBEAT, left] = lines[..] else {
        return None;
    };
    since.parse::<i64>().ok()?;
    left.strip_prefix(CORE_REPLACED)?
        .strip_prefix(' ')?
        .parse()
        .ok()
}

/// A failure of the watcher that stands: what failed (`READ`, `SAMPLED`, `RESUBSCRIBE`,
/// `PLACES`, `EVENTS`, `FULL_CHECK`, or `STORE` for one the store did not take), when, and what
/// the failure said.
pub struct Failure {
    pub what: String,
    pub at: i64,
    pub detail: String,
}

/// What has failed in the watcher that holds its lock on this store by `lock` and not succeeded
/// since. Empty while no watcher runs; a failure recorded before this one started is a past
/// watcher's and is left out. A failure the store did not take, which the lock file says, is
/// one of the kind `STORE`; places the lock file says are left unwatched are one of `PLACES`.
/// A failed full check is over once any full check has finished after it, by hand or not.
pub fn failures(conn: &Connection, lock: &Lock) -> rusqlite::Result<Vec<Failure>> {
    // A watcher whose file says no start time is starting, and nothing of its own has failed.
    let Some((Some(since), state)) = lock.responsive() else {
        return Ok(Vec::new());
    };
    let mut failed = conn
        .prepare(&format!(
            "SELECT what, at, detail FROM watcher_failed AS f WHERE at >= ?1
             AND NOT (what = ?2 AND EXISTS (SELECT 1 FROM ({}) c WHERE c.at > f.at))
             ORDER BY what",
            crate::status::FULL_CHECKS
        ))?
        .query_map(params![since, FULL_CHECK], |r| {
            Ok(Failure {
                what: r.get(0)?,
                at: r.get(1)?,
                detail: r.get(2)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let said = match state {
        LockState::Unrecorded { at, said } => Some((STORE, *at, said.clone())),
        // Places left unwatched are the lock file's word, whatever the store holds; its row,
        // when there is one, says which.
        LockState::Unwatched { at } if !failed.iter().any(|f| f.what == PLACES) => {
            Some((PLACES, *at, UNWATCHED_SAID.to_string()))
        }
        // The reading it waits to make has not taken place, whatever the store holds.
        LockState::Waiting { at } => Some((
            READ,
            *at,
            format!(
                "the watcher has waited for the run lock since {}, longer than a full check may take ({} minutes), so no reading has taken place since",
                crate::view::utc(*at),
                crate::background::LIMIT.as_secs() / 60
            ),
        )),
        _ => None,
    };
    if let Some((what, at, detail)) = said {
        failed.push(Failure {
            what: what.into(),
            at,
            detail,
        });
        failed.sort_by(|a, b| a.what.cmp(&b.what));
    }
    Ok(failed)
}

/// When a watcher last read every watched place of this store, whichever watcher it was;
/// `None` when none ever did.
pub fn last_read(conn: &Connection) -> rusqlite::Result<Option<i64>> {
    conn.query_row("SELECT last_read FROM watcher WHERE id = 1", [], |r| {
        r.get(0)
    })
    .optional()
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        /// How many times this thread read a lock file (`Lock::read`).
        pub(super) static READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    /// A folder whose watcher's lock is held by the returned handle, as a watcher holds it.
    fn held(tag: &str) -> (crate::common::Scratch, std::fs::File) {
        let dir = crate::common::Scratch::new(tag);
        let lock = store::lock_watch(&dir).unwrap().unwrap();
        (dir, lock)
    }

    fn put_lock(lock: &std::fs::File, text: &str) {
        lock.write_all_at(text.as_bytes(), 0).unwrap();
        lock.set_len(text.len() as u64).unwrap();
    }

    /// Whether one reading of the lock file in `dir` says its watcher is ready.
    fn watching_live(dir: &Path) -> bool {
        Lock::read(dir).live(&[])
    }

    /// The status judges the lock file's time on the calendar, so after a sleep the first turn
    /// of the watcher's loop touches it, though no awake time passed.
    #[test]
    fn the_heartbeat_is_due_after_a_minute_of_the_calendar_or_when_the_calendar_went_back() {
        let last = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        assert!(!touch_due(last, last));
        assert!(!touch_due(last, last + ALIVE - Duration::from_millis(1)));
        assert!(touch_due(last, last + ALIVE));
        assert!(touch_due(last, last + Duration::from_secs(3 * 3600)));
        assert!(touch_due(last, last - Duration::from_secs(1)));
    }

    /// The job's watcher leaves when the path it was started from holds another file, as after
    /// an update that renamed a new core into place; nothing there, or a path it cannot look
    /// at, does not make it leave.
    #[test]
    fn a_watcher_s_file_is_replaced_only_when_its_path_holds_another_file() {
        let dir = crate::common::Scratch::new("watch-core-replaced");
        let core = dir.join("immunity");
        std::fs::write(&core, "invented core").unwrap();
        let started = identity(&std::fs::metadata(&core).unwrap());
        assert!(!replaced(started, std::fs::metadata(&core)));
        let new = dir.join("immunity.new");
        std::fs::write(&new, "invented new core").unwrap();
        std::fs::rename(&new, &core).unwrap();
        assert!(replaced(started, std::fs::metadata(&core)));
        std::fs::remove_file(&core).unwrap();
        assert!(!replaced(started, std::fs::metadata(&core)));
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        assert!(!replaced(started, Err(denied)));
    }

    #[test]
    fn a_watcher_s_store_is_replaced_only_when_the_path_holds_another_store_id() {
        assert!(!store_id_changed("aaa", Some("aaa".to_string())));
        assert!(store_id_changed("aaa", Some("bbb".to_string())));
        assert!(!store_id_changed("aaa", None));
    }

    /// The status says a watcher is restarting on a new core only from the line a watcher that
    /// left for one wrote, while no watcher holds the store, and not for long.
    #[test]
    fn a_watcher_that_left_for_a_new_core_is_restarting_only_while_none_holds_the_store() {
        let dir = crate::common::Scratch::new("watch-restarting");
        let path = dir.join(store::WATCH_LOCK);
        let left = 1_800_000_100;
        std::fs::write(
            &path,
            format!("1800000000\nheartbeat\ncore-replaced {left}"),
        )
        .unwrap();
        assert_eq!(Lock::read(&dir).restarting_since(left + 5), Some(left));
        assert_eq!(
            Lock::read(&dir).restarting_since(left + RESTARTING_FOR),
            Some(left)
        );
        assert_eq!(
            Lock::read(&dir).restarting_since(left + RESTARTING_FOR + 1),
            None
        );
        // A time far ahead of the clock is not a watcher that left a moment ago.
        assert_eq!(
            Lock::read(&dir).restarting_since(left - RESTARTING_FOR - 1),
            None
        );
        let held = store::lock_watch(&dir).unwrap().unwrap();
        assert_eq!(Lock::read(&dir).restarting_since(left + 5), None);
        crate::common::release(held);
        for text in [
            "1800000000\nheartbeat\nready",
            "1800000000\nheartbeat\ncore-replaced 1800000100\nmore",
            "1800000000\nheartbeat\ncore-replaced",
            "1800000000\nheartbeat\ncore-replaced1800000100",
            "18OO000000\nheartbeat\ncore-replaced 1800000100",
            "1800000000\nheartbeet\ncore-replaced 1800000100",
        ] {
            std::fs::write(&path, text).unwrap();
            assert_eq!(
                Lock::read(&dir).restarting_since(left + 5),
                None,
                "{text:?}"
            );
        }
    }

    /// Install takes what `seen` says for whether Immunity Core is watching: live only for a watcher
    /// that is ready on a store with nothing failed but program starts or a full check, and
    /// unknown, never no, when the store cannot be read.
    #[test]
    fn a_watcher_is_seen_live_only_when_ready_with_nothing_failed_and_unknown_is_none() {
        let (dir, lock) = held("watch-seen");
        let store_path = dir.join("store.db");
        let since = crate::now_secs() - 10;
        put_lock(&lock, &format!("{since}\nheartbeat"));
        assert_eq!(seen(&store_path), Some(Seen::Starting));
        put_lock(&lock, &format!("{since}\nheartbeat\nready"));
        assert_eq!(seen(&store_path), None);
        let conn = store::open_or_make(&store_path).unwrap();
        let store_id = store::id(&conn).unwrap();
        drop(conn);
        assert_eq!(seen(&store_path), Some(Seen::Live));
        assert!(mark(&store_path, &store_id, EVENTS, Some("invented"), 0).unwrap());
        assert_eq!(seen(&store_path), Some(Seen::Live));
        assert!(mark(&store_path, &store_id, READ, Some("invented"), 0).unwrap());
        assert_eq!(
            seen(&store_path),
            Some(Seen::Failing(vec![EVENTS.into(), READ.into()]))
        );
        assert!(mark(&store_path, &store_id, READ, None, 0).unwrap());
        put_lock(
            &lock,
            &format!("{since}\nheartbeat\nunrecorded {since}\ninvented"),
        );
        assert_eq!(
            seen(&store_path),
            Some(Seen::Failing(vec![EVENTS.into(), STORE.into()]))
        );
        // A lock held with no heartbeat in it is no watcher.
        // A lock held with no heartbeat lock in it is a watcher starting.
        put_lock(&lock, "damaged");
        assert_eq!(seen(&store_path), Some(Seen::Starting));
        // One that left for a new core a moment ago is restarting, until the time is over.
        let left = format!("{since}\nheartbeat\ncore-replaced {}", crate::now_secs());
        put_lock(&lock, &left);
        crate::common::release(lock);
        assert_eq!(seen(&store_path), Some(Seen::Restarting));
        let path = dir.join(store::WATCH_LOCK);
        std::fs::write(&path, format!("{since}\nheartbeat\nready")).unwrap();
        assert_eq!(seen(&store_path), Some(Seen::Absent));
    }

    /// One status reads the watcher's lock file once: `live`, `watching`, the failures and
    /// whether a watcher is restarting are all of the reading `status::state` made, however the
    /// file and the lock change before `status::message` is built from it.
    #[test]
    fn one_status_reads_the_watchers_lock_file_once() {
        let (dir, lock, conn) = watcher_of("watch-one-reading");
        let now = crate::now_secs();
        let since = now - 10;
        put_lock(&lock, &format!("{since}\nheartbeat\nready"));
        // Counted through `READS`: the answer's state reads the file once and its message none.
        READS.with(|n| n.set(0));
        let st = status::state(&conn, &dir, now).unwrap();
        assert_eq!(READS.with(|n| n.get()), 1);
        // The watcher says the store did not take a failure, then leaves for a new core.
        put_lock(
            &lock,
            &format!("{since}\nheartbeat\nunrecorded {now}\ninvented"),
        );
        put_lock(&lock, &format!("{since}\nheartbeat\ncore-replaced {now}"));
        crate::common::release(lock);
        let m = status::message(Some(&conn), Some(&st), false, &dir.join("store.db"), now);
        let m = m.unwrap();
        assert_eq!(READS.with(|n| n.get()), 1);
        let w = m.watching.unwrap();
        assert!(m.this_mac.unwrap().live);
        assert_eq!((w.since_at, w.failed.len()), (Some(since), 0));
        assert_eq!(m.watcher_restarting_since_at, None);
        // Without a store, the message reads it once itself.
        READS.with(|n| n.set(0));
        status::message(None, None, false, &dir.join("none.db"), now).unwrap();
        assert_eq!(READS.with(|n| n.get()), 1);
    }

    /// Which of `turned_on` and `turned_off` came last is the journal's order, never the clock,
    /// either way round, and is said as soon as either is there.
    #[test]
    fn turned_on_latest_is_the_journal_s_order_and_said_with_either_entry() {
        let (dir, _lock, conn) = watcher_of("watch-turned-on-latest");
        let latest = |conn: &Connection| {
            let st = status::state(conn, &dir, 100).unwrap();
            let m = status::message(Some(conn), Some(&st), false, &dir.join("store.db"), 100);
            m.unwrap().turned_on_latest
        };
        assert_eq!(latest(&conn), None);
        let run = crate::service::JOURNAL_RUN;
        store::journal_note(&conn, 50, run, "turned_off", "").unwrap();
        assert_eq!(latest(&conn), Some(false));
        store::journal_note(&conn, 40, run, "turned_on", "").unwrap();
        assert_eq!(latest(&conn), Some(true));
        store::journal_note(&conn, 30, run, "turned_off", "").unwrap();
        assert_eq!(latest(&conn), Some(false));
    }

    /// A lock that is held is a watcher that runs: with no heartbeat lock in its file, empty or
    /// half written, it is starting, with no start time, and never live.
    #[test]
    fn a_held_lock_with_no_heartbeat_lock_in_its_file_is_a_watcher_starting_and_never_live() {
        let (dir, lock) = held("watch-lock-damaged");
        for text in [
            "1800000000",
            "1800000000\n",
            "1800000000\nheart",
            "1800000000\nheartbeet\nready",
            "18OO000000\nheartbeat\nready",
            "",
        ] {
            put_lock(&lock, text);
            let starting = Some((None, &LockState::Starting));
            assert_eq!(Lock::read(&dir).responsive(), starting, "{text:?}");
            assert!(!watching_live(&dir), "{text:?}");
        }
        put_lock(&lock, "1800000000\nheartbeat\nready");
        assert!(watching_live(&dir));
    }

    /// After `immunity on`, a new watcher that holds the lock and has not written its file yet is
    /// starting on the terminal and on the page, never off and never calm.
    #[test]
    fn a_watcher_holding_an_empty_lock_after_immunity_on_is_starting_and_never_calm() {
        let (dir, lock, conn) = watcher_of("watch-empty-lock");
        let now = crate::now_secs();
        store::journal_note(
            &conn,
            now - 60,
            crate::service::JOURNAL_RUN,
            "turned_on",
            "",
        )
        .unwrap();
        put_lock(&lock, "");
        let st = status::state(&conn, &dir, now).unwrap();
        let m = status::message(Some(&conn), Some(&st), false, &dir.join("store.db"), now);
        let m = m.unwrap();
        assert_eq!(m.watching.as_ref().map(|w| w.since_at), Some(None));
        assert_eq!(case(&m), Case::Starting);
        assert_ne!(m.headline, crate::contract::v1::Headline::Calm as i32);
        let terminal = crate::overview::watching(&m, &crate::screen::Screen::pipe()).0;
        let band = crate::pages::band(&m);
        let page = format!(
            "{} {} {}",
            band.state.unwrap_or_default(),
            band.faults.join(" "),
            band.unread.unwrap_or_default()
        );
        for said in [terminal, page] {
            // Its first letter aside, which a sentence makes a capital.
            assert!(
                said.contains(&STARTING_WORDS[1..]) && !said.contains("off"),
                "{said}"
            );
        }
    }

    #[test]
    fn a_new_watcher_is_not_ready_on_the_word_of_the_one_before_it() {
        // The watcher before it left `ready` in the file; start times are of one length, so a
        // new one written over the first two lines would keep that third line.
        let (dir, lock) = held("watch-lock-inherited");
        put_lock(&lock, "1800000000\nheartbeat\nready");
        assert!(watching_live(&dir));
        let mut heartbeat = Heartbeat::start(
            &lock,
            1_800_000_001,
            Path::new("/"),
            Duration::from_secs(3600),
        )
        .unwrap();
        // Emptied: starting, with no start time.
        let starting = Some((None, &LockState::Starting));
        assert_eq!(Lock::read(&dir).responsive(), starting);
        heartbeat.write().unwrap();
        assert_eq!(
            Lock::read(&dir).responsive(),
            Some((Some(1_800_000_001), &LockState::Starting))
        );
        drop(heartbeat);
    }

    #[test]
    fn a_lock_read_mid_rewrite_is_never_ready() {
        // The start of the new content over the rest of the old, or a part of the new.
        for text in [
            "17\nheartbeat\nreadycorded 18\nthe disk is full",
            "17\nheartbeat\nready\nthe disk is full",
            "17\nheartbeat\nrea",
            "17\nheartbeat\nunrec",
            "17\nheartbeat\nunwatched",
            "17\nheartbeat\nunwatched 18\nthe disk is full",
            "17\nheartbeat\nwatched by another word",
        ] {
            let file = read_lock(text).unwrap();
            assert_ne!(file.state, LockState::Ready, "{text:?}");
        }
        for state in [
            LockState::Starting,
            LockState::Ready,
            LockState::Unwatched { at: 18 },
            LockState::Unrecorded {
                at: 18,
                said: "the disk is full".into(),
            },
            LockState::Unrecorded {
                at: 18,
                said: String::new(),
            },
            LockState::Waiting { at: 18 },
        ] {
            let read = read_lock(&lock_text(17, None, Path::new("/"), &state)).unwrap();
            assert_eq!((read.since, read.state), (17, state));
        }
    }

    /// A lock file without a root, as an earlier build's watcher writes it, is read as `/`; a
    /// watcher on `/` writes no root so earlier builds still read it; and a watcher on another
    /// root writes and reads that root back, including paths with spaces. Nothing under `/Library`
    /// is read.
    #[test]
    fn a_lock_file_without_a_root_is_read_as_slash_and_a_custom_root_is_kept() {
        let (dir, lock) = held("watch-lock-root");
        for (text, evaluator) in [
            ("17\nheartbeat\nready", None),
            ("17\nheartbeat 7\nready", Some(7)),
        ] {
            let parsed = read_lock(text).unwrap();
            assert_eq!(
                (parsed.since, parsed.evaluator, parsed.system_root.as_path()),
                (17, evaluator, Path::new("/")),
                "{text:?}"
            );
            assert_eq!(
                lock_text(17, evaluator, Path::new("/"), &LockState::Ready),
                text
            );
            put_lock(&lock, text);
            let read = Lock::read(&dir);
            assert_eq!(read.evaluator(), evaluator);
            assert_eq!(read.system_root(), Some(Path::new("/")));
        }
        let custom = Path::new("/Users/example/my root");
        let mut heartbeat = Heartbeat::start(&lock, 17, custom, Duration::from_secs(3600)).unwrap();
        heartbeat.read().unwrap();
        heartbeat.caught_up().unwrap();
        let read = Lock::read(&dir);
        assert_eq!(read.evaluator(), None);
        assert_eq!(read.system_root(), Some(custom));
        heartbeat.evaluator(9);
        let read = Lock::read(&dir);
        assert_eq!(read.evaluator(), Some(9));
        assert_eq!(read.system_root(), Some(custom));
        drop(heartbeat);
        for bad in [
            "17\nheartbeat \nready",
            "17\nheartbeat -\nready",
            "17\nheartbeat - \nready",
            "17\nheartbeat 7 \nready",
            "17\nheartbeat abc /Users/example/root\nready",
            "17\nheartbeat /Users/example/root\nready",
        ] {
            assert_eq!(read_lock(bad), None, "{bad:?}");
        }
        // An empty held lock or a released lock names no system root.
        put_lock(&lock, "");
        assert_eq!(Lock::read(&dir).system_root(), None);
        crate::common::release(lock);
        assert_eq!(Lock::read(&dir).system_root(), None);
    }

    #[test]
    fn a_failure_the_store_did_not_take_withdraws_ready_until_the_kind_succeeds_or_is_recorded() {
        let (dir, lock) = held("watch-lock-unrecorded");
        let mut heartbeat =
            Heartbeat::start(&lock, 17, Path::new("/"), Duration::from_secs(3600)).unwrap();
        let said = || {
            read_lock(&std::fs::read_to_string(dir.join(store::WATCH_LOCK)).unwrap())
                .map(|f| (f.since, f.state))
        };
        heartbeat.write().unwrap();
        assert_eq!(said(), Some((17, LockState::Starting)));
        // Ready only once the watched places were read and the evaluator has read the event
        // level's log to its end once, in either order.
        heartbeat.read().unwrap();
        assert_eq!(said(), Some((17, LockState::Starting)));
        heartbeat.caught_up().unwrap();
        assert_eq!(said(), Some((17, LockState::Ready)));
        // What the store said is one line, and at most `UNRECORDED_CAP` characters.
        let long = format!("disk\nfull\r{}", "é".repeat(400));
        heartbeat.unrecorded(READ, &long);
        heartbeat.unrecorded(SAMPLED, "read-only");
        let Some((17, LockState::Unrecorded { said: first, .. })) = said() else {
            panic!("{:?}", said());
        };
        assert!(
            first == "read-only" || first.starts_with("disk full é"),
            "{first}"
        );
        heartbeat.recorded(SAMPLED);
        let Some((17, LockState::Unrecorded { said: left, .. })) = said() else {
            panic!("{:?}", said());
        };
        assert!(left.starts_with("disk full é"), "{left}");
        assert_eq!(left.chars().count(), UNRECORDED_CAP);
        // Ready comes back only when every kind left, and the old, longer content is gone.
        heartbeat.recorded(READ);
        assert_eq!(said(), Some((17, LockState::Ready)));
        assert_eq!(
            std::fs::read_to_string(dir.join(store::WATCH_LOCK)).unwrap(),
            "17\nheartbeat\nready"
        );
        drop(heartbeat);
    }

    /// A watcher with a store, past its first reading, and what the status reads of its failures.
    fn watcher_of(tag: &str) -> (crate::common::Scratch, std::fs::File, Connection) {
        let (dir, lock) = held(tag);
        let conn = store::open_or_make(&dir.join("store.db")).unwrap();
        (dir, lock, conn)
    }

    fn told(conn: &Connection, dir: &Path) -> Vec<(String, String)> {
        let failed = failures(conn, &Lock::read(dir)).unwrap().into_iter();
        failed.map(|f| (f.what, f.detail)).collect()
    }

    /// The arguments of a watcher of an empty Mac with a store in `dir`.
    fn args_in(dir: &Path) -> WatchArgs {
        let (home, sys) = (dir.join("home"), dir.join("sys"));
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&sys).unwrap();
        let store = dir.join("store.db");
        drop(store::open_or_make(&store).unwrap());
        WatchArgs {
            store,
            system_root: sys,
            home,
            sample_input: None,
            sample_every: SAMPLE,
            events_every: EVENTS_EVERY,
            alive_every: ALIVE,
            standalone: false,
            background: false,
        }
    }

    /// A watcher past its first reading, ready, watching what it would watch now, whose next
    /// reading of watched places looks again at what to watch first.
    fn ready<'a>(args: &'a WatchArgs, lock: &'a std::fs::File) -> Watcher<'a> {
        let mut heartbeat =
            Heartbeat::start(lock, crate::now_secs(), &args.system_root, STALLED).unwrap();
        heartbeat.read().unwrap();
        heartbeat.caught_up().unwrap();
        let (tx, _rx) = mpsc::channel();
        let pending = Arc::new(Pending::new(tx.clone()));
        let mut w = Watcher {
            args,
            folder: crate::home(&args.store),
            tx,
            pending,
            streams: Vec::new(),
            wanted: Vec::new(),
            targets: Vec::new(),
            read_everything: true,
            owed: false,
            paths: Vec::new(),
            // SAFETY: getppid(2) takes nothing and cannot fail.
            parent: unsafe { libc::getppid() },
            signers: crate::processes::Signers::default(),
            standing: BTreeSet::new(),
            checks: None,
            check_result: None,
            left_out: BTreeMap::new(),
            unwatched: None,
            heartbeat,
            core: None,
            store_id: store::id_if_current(&args.store).unwrap_or_default(),
            left: false,
            parsed: Default::default(),
            evaluator: None,
            evaluated: None,
            stall_said: false,
            held_said: false,
        };
        (w.wanted, w.targets, _) = w.derive().unwrap();
        w.pending.set_targets(w.targets.clone());
        w
    }

    /// What `watching.failed` holds once a full check that printed the failure `error` and
    /// exited 1 has ended and what it printed was read, each as what failed and what it said.
    fn after_check(tag: &str, error: crate::contract::v1::Error) -> Vec<(String, String)> {
        let (dir, lock) = held(tag);
        let args = args_in(&dir);
        let mut w = ready(&args, &lock);
        let failure = crate::contract::v1::Failure {
            operation: "run".into(),
            ok: false,
            errors: vec![error],
        };
        let mut check = std::process::Command::new("/bin/sh");
        check
            .args(["-c", "printf '%s\\n' \"$1\"; exit 1", "check"])
            .arg(serde_json::to_string(&failure).unwrap());
        w.checks = Some(crate::background::Checks::new(check));
        // The failure said at once, before what the check printed is read.
        let ended = Err("the full check ended with exit status: 1".to_string());
        let end = Instant::now() + Duration::from_secs(10);
        loop {
            assert!(w.progress());
            let read = w.check_result.as_ref().is_some_and(|r| *r != ended);
            w.mark_pending();
            if read {
                break;
            }
            assert!(
                Instant::now() < end,
                "what the check printed was never read"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let told = store::read(&args.store, |c| {
            Ok(watcher(&Lock::read(&crate::home(&args.store)), Some(c))?.unwrap())
        });
        let failed = told.unwrap().failed.into_iter();
        failed.map(|f| (f.what, f.detail_text)).collect()
    }

    #[test]
    fn a_watcher_waiting_for_the_run_lock_longer_than_a_check_may_take_is_not_live_until_it_has_it()
    {
        // A check that does not end holds the run lock, and no reading takes place. A wait as
        // long as an ordinary check is no fault, and a wait past `background::LIMIT` is.
        let (dir, lock) = held("watch-waits-for-the-run-lock");
        let args = args_in(&dir);
        let mut w = ready(&args, &lock);
        let file = || std::fs::read_to_string(dir.join(store::WATCH_LOCK)).unwrap();
        let limit = crate::background::LIMIT;
        for waited in [limit - Duration::from_secs(60), limit] {
            let check = store::lock_run(&args.store).unwrap().unwrap();
            let began = Instant::now().checked_sub(waited).unwrap();
            let seen = std::thread::scope(|s| {
                let seen = s.spawn(|| {
                    // Long enough to see a wait past the limit said, short for one that is not.
                    let end = Instant::now() + Duration::from_secs(2);
                    let mut seen = None;
                    while seen.is_none() && Instant::now() < end {
                        if file().contains("\nwaiting ") {
                            let conn = store::open_read_only(&args.store).unwrap();
                            seen = Some((watching_live(&dir), told(&conn, &dir)));
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    crate::common::release(check);
                    seen
                });
                assert!(w.lock_from(began).unwrap().is_some());
                seen.join().unwrap()
            });
            match waited < limit {
                true => assert_eq!(seen, None),
                false => {
                    let (live, told) = seen.unwrap();
                    assert!(!live);
                    assert_eq!(told.len(), 1, "{told:?}");
                    assert_eq!(told[0].0, READ);
                    assert!(told[0].1.contains("waited for the run lock"), "{told:?}");
                }
            }
            // Once it has the lock, the wait is over.
            assert!(
                file().ends_with("\nready") && watching_live(&dir),
                "{}",
                file()
            );
        }
    }

    #[test]
    fn a_full_check_that_failed_stands_in_the_status_with_the_reason_it_printed() {
        let error = crate::answer::error("run_failed", "the run failed", "", "held");
        let why = "the full check failed (exit status: 1): run_failed: held";
        assert_eq!(
            after_check("watch-check-reason", error),
            [(FULL_CHECK.to_string(), why.to_string())]
        );
    }

    #[test]
    fn a_full_check_that_committed_and_could_not_read_its_answer_back_is_no_failed_check() {
        let (error, exit) = crate::unread(&Outcome::new(Code::StoreBusy, "database is locked"));
        assert_eq!(exit, 1);
        let failed = after_check("watch-check-committed", error);
        assert!(failed.is_empty(), "{failed:?}");
    }

    #[test]
    fn a_reading_cut_short_by_a_closed_stdout_clears_no_failure_of_the_reading() {
        const CHILD: &str = "IMMUNITY_TEST_CUT_SHORT";
        if std::env::var_os(CHILD).is_none() {
            // In a process of its own, so that stdout is closed under this test alone.
            let name = "watch::tests::a_reading_cut_short_by_a_closed_stdout_clears_no_failure_of_the_reading";
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success() && said.contains("1 passed"), "{said}");
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        let (dir, lock) = held("watch-cut-short");
        let args = args_in(&dir);
        // A place left unwatched, which the reading's look says first: there stdout is closed.
        let etc = args.system_root.join("etc");
        std::fs::create_dir_all(etc.join("ssh")).unwrap();
        let mode = |m| std::fs::set_permissions(&etc, std::fs::Permissions::from_mode(m));
        mode(0).unwrap();
        let mut w = ready(&args, &lock);
        w.mark_held(READ, Some("invented".into()));
        // SAFETY: descriptors this test opens and closes; fd 1 is put back as it was.
        let read = unsafe {
            let (saved, mut ends) = (libc::dup(1), [0; 2]);
            assert_eq!(libc::pipe(ends.as_mut_ptr()), 0);
            libc::close(ends[0]);
            libc::dup2(ends[1], 1);
            libc::close(ends[1]);
            let read = w.read(&Changed::EveryPlace);
            libc::dup2(saved, 1);
            libc::close(saved);
            read
        };
        mode(0o755).unwrap();
        assert!(matches!(read, Ok(None)), "{read:?}");
        let conn = store::open_read_only(&args.store).unwrap();
        let told = told(&conn, &dir);
        assert!(told.contains(&(READ.into(), "invented".into())), "{told:?}");
    }

    #[test]
    fn two_readings_of_watched_places_in_a_row_whose_look_met_a_busy_store_say_it_was_busy_and_not_live()
     {
        let (dir, lock) = held("watch-look-busy");
        let args = args_in(&dir);
        let mut w = ready(&args, &lock);
        let conn = Connection::open(&args.store).unwrap();
        assert!(watching_live(&dir));
        conn.execute_batch("BEGIN EXCLUSIVE").unwrap();
        // The look at what to watch reads the store: each waits out the five seconds.
        for _ in 0..2 {
            assert!(is_skip(&*w.read(&Changed::EveryPlace).unwrap_err()));
        }
        conn.execute_batch("ROLLBACK").unwrap();
        assert!(!watching_live(&dir));
        let busy = Code::StoreBusy.words().to_string();
        assert_eq!(told(&conn, &dir), [(STORE.to_string(), busy)]);
        drop(w);
    }

    #[test]
    fn a_look_that_failed_otherwise_is_the_failure_of_the_reading_of_watched_places_until_one_reads()
     {
        let (dir, lock) = held("watch-look-failed");
        let args = args_in(&dir);
        let mut w = ready(&args, &lock);
        // A file that is not a store in place of the store: the look refuses it, and the
        // store cannot take the failure either, so the lock file says it.
        let kept = dir.join("kept.db");
        std::fs::rename(&args.store, &kept).unwrap();
        std::fs::write(&args.store, "invented notes, not a store\n").unwrap();
        assert!(!is_skip(&*w.read(&Changed::EveryPlace).unwrap_err()));
        assert!(w.standing.contains(READ) && w.heartbeat.unrecorded.contains_key(READ));
        assert!(!watching_live(&dir));
        std::fs::rename(&kept, &args.store).unwrap();
        assert!(w.read(&Changed::EveryPlace).unwrap().is_some());
        assert!(!w.standing.contains(READ));
        assert!(watching_live(&dir));
        drop(w);
    }

    #[test]
    fn a_second_skip_in_a_row_of_one_kind_says_the_store_was_busy_and_one_alone_or_of_another_kind_does_not()
     {
        let (dir, lock, conn) = watcher_of("watch-skips");
        let mut heartbeat =
            Heartbeat::start(&lock, 17, Path::new("/"), Duration::from_secs(3600)).unwrap();
        heartbeat.read().unwrap();
        heartbeat.caught_up().unwrap();
        let busy = Code::StoreBusy.words();
        for what in [EVENTS, SAMPLED, READ] {
            heartbeat.skipped(what, busy);
        }
        assert!(watching_live(&dir));
        assert_eq!(told(&conn, &dir), []);
        heartbeat.skipped(EVENTS, busy);
        assert!(!watching_live(&dir));
        assert_eq!(told(&conn, &dir), [(STORE.to_string(), busy.to_string())]);
        drop(heartbeat);
    }

    #[test]
    fn a_reading_of_the_kind_that_does_not_skip_ends_what_its_skips_said_and_counts_again() {
        let (dir, lock, conn) = watcher_of("watch-skips-end");
        let mut heartbeat =
            Heartbeat::start(&lock, 17, Path::new("/"), Duration::from_secs(3600)).unwrap();
        heartbeat.read().unwrap();
        heartbeat.caught_up().unwrap();
        let busy = Code::StoreBusy.words();
        heartbeat.skipped(EVENTS, busy);
        heartbeat.skipped(EVENTS, busy);
        heartbeat.recorded(EVENTS);
        assert!(watching_live(&dir));
        heartbeat.skipped(EVENTS, busy);
        assert!(watching_live(&dir));
        // A failure the store did not take is no skip either: it is said as it is, and the
        // skip after it is a first one.
        heartbeat.unrecorded(EVENTS, "refused");
        heartbeat.skipped(EVENTS, busy);
        assert_eq!(
            told(&conn, &dir),
            [(STORE.to_string(), "refused".to_string())]
        );
        drop(heartbeat);
    }

    #[test]
    fn a_watcher_whose_lock_file_cannot_say_an_unrecorded_failure_stops() {
        // A file it cannot rewrite would go on saying `ready`: the watcher stops instead, and
        // its lock goes with it.
        let (dir, lock) = held("watch-lock-unwritable");
        let read_only = std::fs::File::open(dir.join(store::WATCH_LOCK)).unwrap();
        let mut heartbeat =
            Heartbeat::start(&lock, 17, Path::new("/"), Duration::from_secs(3600)).unwrap();
        heartbeat.read().unwrap();
        heartbeat.caught_up().unwrap();
        assert!(watching_live(&dir));
        heartbeat.lock = &read_only;
        heartbeat.progress().unwrap();
        heartbeat.unrecorded(READ, "attempt to write a readonly database");
        // At every turn after it, not at the next one alone.
        assert!(heartbeat.progress().is_err());
        assert!(heartbeat.progress().is_err());
        drop(heartbeat);
    }

    #[test]
    fn a_failure_the_lock_file_says_is_a_store_failure_of_the_watcher_and_not_live() {
        let (dir, lock) = held("watch-lock-store-failure");
        let conn = store::open_or_make(&dir.join("store.db")).unwrap();
        conn.execute(
            "INSERT INTO watcher_failed (what, at, detail) VALUES ('events', 18, 'refused')",
            [],
        )
        .unwrap();
        put_lock(
            &lock,
            "17\nheartbeat\nunrecorded 19\nattempt to write a readonly database",
        );
        assert!(!watching_live(&dir));
        let failed = failures(&conn, &Lock::read(&dir)).unwrap();
        let failed: Vec<_> = failed
            .iter()
            .map(|f| (f.what.as_str(), f.at, f.detail.as_str()))
            .collect();
        assert_eq!(
            failed,
            [
                (EVENTS, 18, "refused"),
                (STORE, 19, "attempt to write a readonly database")
            ]
        );
        put_lock(&lock, "17\nheartbeat\nready");
        assert!(watching_live(&dir));
        assert_eq!(failures(&conn, &Lock::read(&dir)).unwrap().len(), 1);
    }

    #[test]
    fn a_background_stall_is_distinct_from_a_regular_shutdown_even_after_progress() {
        let (tx, rx) = mpsc::channel();
        tx.send(()).unwrap();
        assert!(stalled(rx, Duration::ZERO));
        let (tx, rx) = mpsc::channel();
        tx.send(()).unwrap();
        drop(tx);
        assert!(!stalled(rx, Duration::ZERO));
    }

    // A store that has watched for months. The watcher reads at every change for as long as
    // the Mac runs, every reading adds to the history of what was looked through, and the app
    // asks for the status after each. What reads the store must not do more work as that history
    // grows. The work is counted in SQLite's steps (`store::steps`), not timed: a time on a
    // loaded machine grows for nothing, while a statement that looks through the history takes
    // a step for each of its rows, and the history added here is a reading's rows ten thousand
    // times over. Less than one more step for each reading added says that nothing looked
    // through them.

    /// The readings of the watcher added for a Mac open for months.
    const READINGS: u64 = 10_000;

    /// A Mac with a few projects, after its first full run and its watcher's first reading,
    /// with what a reading takes: the watcher's arguments and the store's folder.
    fn watched_for_a_while(dir: &Path) -> (WatchArgs, PathBuf) {
        let (home, sys) = (dir.join("home"), dir.join("sys"));
        let put = |p: PathBuf, s: &str| {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, s).unwrap();
        };
        put(home.join(".zshrc"), "export EDITOR=vi\n");
        put(
            home.join("Library/LaunchAgents/org.example.sync.plist"),
            "<plist/>\n",
        );
        put(sys.join("etc/zshrc"), "setopt nobeep\n");
        for c in ["api", "site", "shop"] {
            put(
                home.join(format!("dev/{c}/.git/HEAD")),
                "ref: refs/heads/main\n",
            );
            put(
                home.join(format!("dev/{c}/.git/hooks/pre-commit")),
                "#!/bin/sh\n",
            );
            put(
                home.join(format!("dev/{c}/.vscode/tasks.json")),
                r#"{"tasks": [{"label": "dev", "runOptions": {"runOn": "folderOpen"}}]}"#,
            );
        }
        // A working folder whose hooks git keeps elsewhere, which a reading names as not read.
        put(
            home.join("dev/shop-fix/.git"),
            "gitdir: ../shop/.git/worktrees/shop-fix\n",
        );
        // A server the owner's check has read.
        put(
            dir.join("servers/web-1.txt"),
            "##os_release\n##kernel_package\n##package_managers\ndpkg\n##dpkg_with_source\n##docker_access\n##end\n",
        );
        put(dir.join("brew.json"), r#"{"formulae": [], "casks": []}"#);
        let (store, absent) = (dir.join("store/store.db"), dir.join("absent"));
        crate::run(&crate::Args {
            store: store.clone(),
            machine: "mac".into(),
            brew: None,
            brew_input: Some(dir.join("brew.json")),
            servers_input: Some(dir.join("servers")),
            home: home.clone(),
            checkouts_root: Some(home.clone()),
            sessions_root: Some(absent.clone()),
            tailscale: Some(absent.clone()),
            threats_input: Some(absent.clone()),
            osv_crates_input: Some(absent.clone()),
            osv_npm_input: Some(absent.clone()),
            osv_pypi_input: Some(absent),
            curl: None,
            system_root: sys.clone(),
            indicators: None,
            form: crate::answer::Form::Text,
        })
        .unwrap();
        let w = WatchArgs {
            store: store.clone(),
            system_root: sys,
            home,
            sample_input: None,
            sample_every: SAMPLE,
            events_every: EVENTS_EVERY,
            alive_every: ALIVE,
            standalone: false,
            background: false,
        };
        let folder = crate::home(&store);
        read_now(&w, &folder, None, &mut Default::default());
        (w, folder)
    }

    fn read_now(
        w: &WatchArgs,
        folder: &Path,
        only: Option<&BTreeSet<Reading>>,
        parsed: &mut crate::git_hooks::Parsed,
    ) -> Value {
        let id = store::id_if_current(&w.store).unwrap();
        read_held(w, &id, folder, only, parsed).unwrap().unwrap()
    }

    /// The history `READINGS` readings of the watcher leave, made in two statements: the rows
    /// of its latest reading again, each time under a run id of its own, with what each names
    /// as not read.
    fn add_watcher_history(store: &Path) {
        let conn = Connection::open(store).unwrap();
        let run: String = conn
            .query_row(
                "SELECT run_id FROM coverage WHERE run_id LIKE 'watch-%' ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let rows = conn
            .execute(
                "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
                 INSERT INTO coverage (reader, run_id, observed_at, scope, kind, completeness,
                                       reason, cause)
                 SELECT reader, run_id || '-' || i, observed_at, scope, kind, completeness,
                        reason, cause
                 FROM n, coverage WHERE run_id = ?2",
                params![READINGS as i64, run],
            )
            .unwrap();
        assert!(rows as u64 >= READINGS, "{rows}");
        let lacks = conn
            .execute(
                "INSERT INTO coverage_lack (coverage, what, name)
                 SELECT copy.id, l.what, l.name
                 FROM coverage c JOIN coverage_lack l ON l.coverage = c.id
                 JOIN coverage copy ON copy.run_id >= ?1 || '-' AND copy.run_id < ?1 || '.'
                  AND copy.reader = c.reader AND copy.scope = c.scope AND copy.kind = c.kind
                 WHERE c.run_id = ?1",
                [&run],
            )
            .unwrap();
        assert!(lacks as u64 >= READINGS, "{lacks}");
    }

    /// The steps SQLite takes for `work` on a Mac watched for a while, on its first day and
    /// after `READINGS` readings of its watcher.
    fn first_day_and_later<T>(tag: &str, work: impl Fn(&WatchArgs, &Path) -> T) -> (u64, u64) {
        let dir = crate::common::Scratch::new(tag);
        let (w, folder) = watched_for_a_while(&dir);
        let (_, first) = store::steps::counted(|| work(&w, &folder));
        add_watcher_history(&w.store);
        let (_, later) = store::steps::counted(|| work(&w, &folder));
        assert!(first > 0, "nothing was counted");
        (first, later)
    }

    #[test]
    fn a_watchers_reading_settles_its_own_removals_and_never_those_of_places_it_did_not_read() {
        let dir = crate::common::Scratch::new("watch-settles");
        let (w, folder) = watched_for_a_while(&dir);
        std::fs::remove_file(w.home.join("Library/LaunchAgents/org.example.sync.plist")).unwrap();
        std::fs::remove_file(w.home.join("dev/api/.git/hooks/pre-commit")).unwrap();
        let live = |subject: &str| -> i64 {
            let conn = Connection::open(&w.store).unwrap();
            conn.query_row(
                "SELECT COUNT(*) FROM assertion WHERE layer = 'live' AND subject = ?1",
                [subject],
                |r| r.get(0),
            )
            .unwrap()
        };
        let (agent, hook) = (
            "file:machine:mac/Library/LaunchAgents/org.example.sync.plist",
            "file:machine:mac/dev/api/.git/hooks/pre-commit",
        );
        let (agents, hooks) = (
            reading("machine:mac", watched::AUTOSTART_KIND),
            reading("checkout:machine:mac/dev/api", watched::HOOK_KIND),
        );
        // The agent goes with its content; the hook, whose reading this was not, stays whole.
        let read = read_now(&w, &folder, Some(&[agents].into()), &mut Default::default());
        assert_eq!(
            (read["gone"].as_u64(), live(agent), live(hook)),
            (Some(1), 0, 3)
        );
        let read = read_now(&w, &folder, Some(&[hooks].into()), &mut Default::default());
        assert_eq!((read["gone"].as_u64(), live(hook)), (Some(1), 0));
    }

    #[test]
    fn a_hook_every_checkout_stops_using_in_one_reading_is_counted_gone_once() {
        let dir = crate::common::Scratch::new("watch-gone-once");
        let (w, folder) = watched_for_a_while(&dir);
        let shared = w.home.join(".shared-hooks");
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::write(shared.join("pre-push"), "#!/bin/sh\n").unwrap();
        let configs = ["api", "site"].map(|c| w.home.join(format!("dev/{c}/.git/config")));
        let set = |text: &str| {
            configs
                .iter()
                .for_each(|c| std::fs::write(c, text).unwrap())
        };
        set(&format!("[core]\n hooksPath = {}\n", shared.display()));
        read_now(&w, &folder, None, &mut Default::default());
        set("[core]\n hooksPath = /dev/null\n");
        let read = read_now(&w, &folder, None, &mut Default::default());
        assert_eq!(read["gone"].as_u64(), Some(1));
    }

    /// The keys of what Git parsed: the SHA-256 of each configuration's text.
    fn parsed_keys(parsed: &crate::git_hooks::Parsed) -> BTreeSet<String> {
        parsed.records.keys().cloned().collect()
    }

    fn keys(texts: &[&str]) -> BTreeSet<String> {
        texts
            .iter()
            .map(|t| crate::sha256::hex(t.as_bytes()))
            .collect()
    }

    /// The checkouts `names` under `dev/` of `home`, as the store holds them.
    fn found(home: &Path, names: &[&str]) -> Vec<checkouts::Checkout> {
        let checkout = |c: &&str| checkouts::Checkout {
            rel: format!("dev/{c}"),
            path: home.join(format!("dev/{c}")),
        };
        names.iter().map(checkout).collect()
    }

    #[test]
    fn the_look_at_what_to_watch_and_the_reading_each_keep_what_git_parsed_for_the_next() {
        let dir = crate::common::Scratch::new("watch-keeps-parsed");
        let (w, folder) = watched_for_a_while(&dir);
        let config = w.home.join("dev/api/.git/config");
        let (before, after) = (
            "[core]\n hooksPath = /dev/null\n",
            "[core]\n hooksPath = x\n",
        );
        let look = |parsed: &mut _| {
            let found = found(&w.home, &["api"]);
            places(&w.home, &w.system_root, "mac", &found, &[&w.home], parsed);
        };
        // One cache through a look, a reading of every place and the next look.
        let mut parsed = crate::git_hooks::Parsed::default();
        std::fs::write(&config, before).unwrap();
        look(&mut parsed);
        assert_eq!(parsed_keys(&parsed), keys(&[before]));
        std::fs::write(&config, after).unwrap();
        read_now(&w, &folder, None, &mut parsed);
        assert_eq!(parsed_keys(&parsed), keys(&[before, after]));
        look(&mut parsed);
        assert_eq!(parsed_keys(&parsed), keys(&[after]));
    }

    #[test]
    fn a_reading_of_some_places_keeps_what_git_parsed_for_the_others() {
        let dir = crate::common::Scratch::new("watch-reading-keeps-parsed");
        let (w, folder) = watched_for_a_while(&dir);
        let config = |c: &str, text: &str| {
            std::fs::write(w.home.join(format!("dev/{c}/.git/config")), text).unwrap();
        };
        let (api, site, api_now) = (
            "[core]\n hooksPath = /dev/null\n",
            "[core]\n hooksPath = hooks\n",
            "[core]\n hooksPath = other\n",
        );
        config("api", api);
        config("site", site);
        let found = found(&w.home, &["api", "site"]);
        let mut parsed = crate::git_hooks::Parsed::default();
        places(
            &w.home,
            &w.system_root,
            "mac",
            &found,
            &[&w.home],
            &mut parsed,
        );
        assert_eq!(parsed_keys(&parsed), keys(&[api, site]));
        // A reading of api's hooks alone adds what it parsed and keeps site's.
        config("api", api_now);
        let reading = reading("checkout:machine:mac/dev/api", watched::HOOK_KIND);
        read_now(&w, &folder, Some(&[reading].into()), &mut parsed);
        assert_eq!(parsed_keys(&parsed), keys(&[api, site, api_now]));
    }

    #[test]
    fn a_finding_about_a_file_of_a_project_that_is_gone_keeps_its_own_words_and_is_not_reworded_as_not_read()
     {
        let dir = crate::common::Scratch::new("watch-project-gone-words");
        let (w, folder) = watched_for_a_while(&dir);
        // Add a new project after the first check with files that each raise an open finding:
        // a git hook, a Husky script, a package install script, an editor task and an agent hook.
        let put = |rel: &str, text: &str| {
            let p = w.home.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        };
        put("dev/vanished/.git/HEAD", "ref: refs/heads/main\n");
        put("dev/vanished/.git/hooks/pre-commit", "#!/bin/sh\necho hi\n");
        put("dev/vanished/.husky/pre-push", "#!/bin/sh\necho push\n");
        put(
            "dev/vanished/package.json",
            r#"{"name":"vanished","scripts":{"postinstall":"node setup.js"}}"#,
        );
        put(
            "dev/vanished/.vscode/tasks.json",
            r#"{"tasks":[{"label":"dev","runOptions":{"runOn":"folderOpen"}}]}"#,
        );
        put(
            "dev/vanished/.claude/settings.json",
            r#"{"hooks":{"PreToolUse":[{"command":"echo hi"}]}}"#,
        );
        // A full check discovers `dev/vanished` as a new checkout and opens a finding for each file.
        let absent = dir.join("absent");
        crate::run(&crate::Args {
            store: w.store.clone(),
            machine: "mac".into(),
            brew: None,
            brew_input: Some(dir.join("brew.json")),
            servers_input: Some(dir.join("servers")),
            home: w.home.clone(),
            checkouts_root: Some(w.home.clone()),
            sessions_root: Some(absent.clone()),
            tailscale: Some(absent.clone()),
            threats_input: Some(absent.clone()),
            osv_crates_input: Some(absent.clone()),
            osv_npm_input: Some(absent.clone()),
            osv_pypi_input: Some(absent),
            curl: None,
            system_root: w.system_root.clone(),
            indicators: None,
            form: crate::answer::Form::Text,
        })
        .unwrap();
        let snapshot = || -> Vec<(String, String, String, String, Option<i32>)> {
            let conn = Connection::open(&w.store).unwrap();
            let list = crate::finding_answer::list(&conn, crate::now_secs()).unwrap();
            let mut mine: Vec<_> = list
                .findings
                .into_iter()
                .filter(|f| f.project_text.as_deref() == Some("checkout:machine:mac/dev/vanished"))
                .map(|f| {
                    let r = f.finding.unwrap();
                    (
                        r.id,
                        r.rule.unwrap_or_default(),
                        f.title,
                        f.short_title,
                        f.change,
                    )
                })
                .collect();
            mine.sort_by(|a, b| a.0.cmp(&b.0));
            mine
        };
        let before = snapshot();
        assert_eq!(before.len(), 5, "{before:?}");

        // Delete the project folder before the next full check, then run a watcher's reading:
        // first targeted to its hooks, then of every place.
        std::fs::remove_dir_all(w.home.join("dev/vanished")).unwrap();
        let hooks = reading("checkout:machine:mac/dev/vanished", watched::HOOK_KIND);
        read_now(&w, &folder, Some(&[hooks].into()), &mut Default::default());
        read_now(&w, &folder, None, &mut Default::default());

        let after = snapshot();
        assert_eq!(after.len(), before.len(), "{after:?}");
        for (was, now) in before.iter().zip(&after) {
            assert_eq!(was.0, now.0);
            assert_eq!(was.1, now.1);
            assert_eq!(was.2, now.2, "title changed for {}", now.1);
            assert_eq!(was.3, now.3, "short_title changed for {}", now.1);
            assert_ne!(
                now.4,
                Some(crate::contract::v1::Change::NotRead as i32),
                "finding {} was marked not_read",
                now.1
            );
        }
    }

    #[test]
    fn a_look_that_meets_no_checkout_drops_what_was_kept() {
        let dir = crate::common::Scratch::new("watch-look-meets-none");
        let (home, system) = (dir.join("home"), dir.join("system"));
        let text = "[core]\n hooksPath = hooks\n";
        std::fs::create_dir_all(home.join("dev/api/.git")).unwrap();
        std::fs::create_dir_all(&system).unwrap();
        std::fs::write(home.join("dev/api/.git/config"), text).unwrap();
        let mut parsed = crate::git_hooks::Parsed::default();
        let found = found(&home, &["api"]);
        places(&home, &system, "mac", &found, &[&home], &mut parsed);
        assert_eq!(parsed_keys(&parsed), keys(&[text]));
        places(&home, &system, "mac", &[], &[&home], &mut parsed);
        assert!(parsed.records.is_empty());
    }

    #[test]
    fn a_watchers_reading_after_ten_thousand_readings_does_no_more_work_than_the_first() {
        // A reading that grew with the history would after months take longer than the quiet
        // second it waits, and hold the store from a full run and from the status as long.
        let (first, later) = first_day_and_later("watch-flat", |w, folder| {
            read_now(w, folder, None, &mut Default::default())
        });
        assert!(
            later < first + READINGS,
            "a reading took {first} steps, one after {READINGS} readings {later}"
        );
    }

    #[test]
    fn the_status_after_ten_thousand_readings_does_no_more_work_than_on_the_first_day() {
        // The app asks for the status after every reading of its watcher and every sample. One
        // that grew with what the watcher has read would, after months of an open app, make the
        // panel slow and hold the store while the next reading waits.
        let (first, later) = first_day_and_later("status-flat", |w, _| {
            crate::status_answer(&w.store, 1_800_000_000).unwrap()
        });
        assert!(
            later < first + READINGS,
            "the status took {first} steps on the first day, {later} after {READINGS} readings"
        );
    }

    #[test]
    fn the_view_after_ten_thousand_readings_is_made_with_no_more_work_than_on_the_first_day() {
        // The owner's pages are written when asked for after a change; they must not take
        // longer the longer the app has been open.
        let (first, later) = first_day_and_later("view-flat", |w, _| {
            crate::write_view(&w.store, false).unwrap()
        });
        assert!(
            later < first + READINGS,
            "the view took {first} steps on the first day, {later} after {READINGS} readings"
        );
    }

    fn reading(scope: &str, kind: &str) -> Reading {
        (scope.to_string(), kind.to_string())
    }

    /// Places of three readings: a watched folder, a profile with a link elsewhere, and a
    /// checkout's hooks.
    fn targets() -> Vec<(PathBuf, Reading)> {
        let (mac, hooks) = ("machine:mac", "checkout:machine:mac/dev/app");
        vec![
            (
                "/h/Library/LaunchAgents".into(),
                reading(mac, watched::AUTOSTART_KIND),
            ),
            ("/h/.zshrc".into(), reading(mac, watched::PROFILE_KIND)),
            ("/h/.zprofile".into(), reading(mac, watched::PROFILE_KIND)),
            (
                "/dotfiles/zprofile".into(),
                reading(mac, watched::PROFILE_KIND),
            ),
            (
                "/h/dev/app/.git/hooks".into(),
                reading(hooks, watched::HOOK_KIND),
            ),
        ]
    }

    fn at(paths: &[&str]) -> Where {
        Where::Paths(paths.iter().map(PathBuf::from).collect())
    }

    #[test]
    fn a_change_reads_again_only_the_readings_its_path_is_in() {
        let t = targets();
        let read = |paths: &[&str]| to_read(&attribute(&t, &at(paths)), true);
        let autostart = reading("machine:mac", watched::AUTOSTART_KIND);
        let profiles = reading("machine:mac", watched::PROFILE_KIND);
        let hooks = reading("checkout:machine:mac/dev/app", watched::HOOK_KIND);
        // An entry of a watched folder, a watched file, a link's target, a hook.
        assert_eq!(
            read(&["/h/Library/LaunchAgents/org.example.plist"]),
            Some([autostart.clone()].into())
        );
        assert_eq!(read(&["/h/.zshrc"]), Some([profiles.clone()].into()));
        assert_eq!(
            read(&["/dotfiles/zprofile"]),
            Some([profiles.clone()].into())
        );
        assert_eq!(
            read(&["/h/dev/app/.git/hooks/pre-commit", "/h/.zshrc"]),
            Some([profiles.clone(), hooks.clone()].into())
        );
        // A folder made or moved on the way to places is every reading under it.
        assert_eq!(read(&["/h/Library"]), Some([autostart.clone()].into()));
        assert_eq!(read(&["/h/dev"]), Some([hooks].into()));
    }

    #[test]
    fn every_place_is_read_where_the_change_cannot_be_placed_and_until_every_place_was_read_once() {
        let t = targets();
        // A path in no reading's place, alone or among others: a name only like one, as an
        // editor's swap file, is not the place.
        for paths in [
            &["/elsewhere/file"][..],
            &["/h/.zshrc.swp"],
            &["/h/.zshrc", "/h/Documents/x"],
        ] {
            assert_eq!(to_read(&attribute(&t, &at(paths)), true), None, "{paths:?}");
        }
        // Events FSEvents dropped or coalesced.
        assert_eq!(to_read(&attribute(&t, &Where::Anywhere), true), None);
        // No path at all: never a reading of nothing, and marks every place even after a partial one.
        assert_eq!(attribute(&t, &Where::default()), Changed::EveryPlace);
        assert_eq!(to_read(&attribute(&t, &Where::default()), true), None);
        // The watcher's first reading, and every one until a reading of every place succeeds.
        assert_eq!(to_read(&attribute(&t, &at(&["/h/.zshrc"])), false), None);
    }

    #[test]
    fn pending_last_time_never_moves_back() {
        let (tx, _rx) = mpsc::channel();
        let pending = Pending::new(tx);
        let earlier = Instant::now();
        let later = earlier + Duration::from_secs(2);
        let batch = || fsevents::Batch {
            events: 1,
            at: Where::Anywhere,
        };
        pending.record_at(batch(), later);
        pending.record_at(batch(), earlier);
        let (_, first, last) = pending.take().unwrap();
        assert_eq!((first, last), (later, later));
    }

    #[test]
    fn more_reports_than_watched_places_stay_bounded_and_every_changed_place_is_read_again() {
        let (dir, lock) = held("watch-bounded-reports");
        let args = args_in(&dir);
        let mut w = ready(&args, &lock);
        let (tx, rx) = mpsc::channel();
        w.pending = Arc::new(Pending::new(tx));
        w.pending.set_targets(w.targets.clone());

        // Establish a baseline for every watched place.
        assert!(w.read(&Changed::EveryPlace).unwrap().is_some());
        let zshrc = args.home.join(".zshrc");
        let agents = args.home.join("Library/LaunchAgents");
        std::fs::create_dir_all(&agents).unwrap();
        let zshrc_real = std::fs::canonicalize(&args.home).unwrap().join(".zshrc");
        let agents_real = std::fs::canonicalize(&agents).unwrap();

        // Hold the run lock so the watcher cannot read while a flood of reports arrives.
        let held_lock = store::lock_run(&args.store).unwrap().unwrap();
        std::fs::write(&zshrc, "export A=1\n").unwrap();
        std::fs::write(agents.join("org.example.plist"), "<plist/>").unwrap();

        let place_count = w.targets.len();
        let report_count = place_count * 10 + 50;
        let t0 = Instant::now();
        // An empty batch sends no wake and records nothing.
        w.pending.record_at(
            fsevents::Batch {
                events: 0,
                at: Where::Anywhere,
            },
            t0,
        );
        assert!(rx.try_recv().is_err());

        for i in 0..report_count {
            let path = if i % 2 == 0 {
                zshrc_real.clone()
            } else {
                agents_real.join(format!("item-{i}.plist"))
            };
            w.pending.record_at(
                fsevents::Batch {
                    events: 1,
                    at: Where::Paths([path].into()),
                },
                t0 + Duration::from_millis(i as u64),
            );
        }

        // The channel holds at most one wake, and the pending set holds only the two changed
        // readings (never more entries than there are watched places).
        assert!(matches!(rx.try_recv(), Ok(Msg::Events)));
        assert!(rx.try_recv().is_err());
        let (changed, first, last) = w.pending.take().unwrap();
        assert!(w.pending.take().is_none());
        assert_eq!(first, t0);
        assert_eq!(last, t0 + Duration::from_millis((report_count - 1) as u64));
        let expected: BTreeSet<Reading> = [
            reading(&this_machine(None).unwrap(), watched::PROFILE_KIND),
            reading(&this_machine(None).unwrap(), watched::AUTOSTART_KIND),
        ]
        .into();
        match &changed {
            Changed::Readings(set) => {
                assert!(set.len() <= place_count);
                assert_eq!(set, &expected);
            }
            other => panic!("expected Readings, got {other:?}"),
        }

        // Once the watcher can read again, both changed places are read and recorded.
        drop(held_lock);
        let counts = w.read(&changed).unwrap().unwrap();
        assert_eq!(counts["new"], 2, "{counts}");

        // A report that cannot be attributed (or dropped events) marks every place to be read
        // again, even when followed by attributable reports, and a fresh wake is sent after take.
        let zprofile = args.home.join(".zprofile");
        std::fs::write(&zprofile, "export B=2\n").unwrap();
        w.pending.record(fsevents::Batch {
            events: 1,
            at: Where::Paths([PathBuf::from("/elsewhere/unattributed")].into()),
        });
        w.pending.record(fsevents::Batch {
            events: 1,
            at: Where::Paths([zshrc_real.clone()].into()),
        });
        assert!(matches!(rx.try_recv(), Ok(Msg::Events)));
        assert!(rx.try_recv().is_err());
        let (changed, _, _) = w.pending.take().unwrap();
        assert_eq!(changed, Changed::EveryPlace);
        assert_eq!(to_read(&changed, true), None);
        let counts = w.read(&changed).unwrap().unwrap();
        assert_eq!(counts["new"], 1, "{counts}");

        // Updating targets while partial readings are pending promotes them to EveryPlace;
        // keeping the same targets leaves partial readings intact.
        w.pending.record(fsevents::Batch {
            events: 1,
            at: Where::Paths([zshrc_real.clone()].into()),
        });
        w.pending.set_targets(w.targets.clone());
        let (unchanged, _, _) = w.pending.take().unwrap();
        assert!(matches!(unchanged, Changed::Readings(_)));

        w.pending.record(fsevents::Batch {
            events: 1,
            at: Where::Paths([zshrc_real].into()),
        });
        let mut updated = w.targets.clone();
        updated.push((
            PathBuf::from("/extra/place"),
            reading("machine:mac", watched::SSH_KIND),
        ));
        w.pending.set_targets(updated.clone());
        let (changed, _, _) = w.pending.take().unwrap();
        assert_eq!(changed, Changed::EveryPlace);
        // Changing targets when nothing is pending leaves nothing pending.
        w.pending.set_targets(w.targets.clone());
        assert!(w.pending.take().is_none());

        // Merging drained changes preserves QUIET, caps at MOST_WAIT, and unions changed sets.
        let r1 = reading("machine:mac", watched::PROFILE_KIND);
        let r2 = reading("machine:mac", watched::AUTOSTART_KIND);
        let d1 = merge_due(
            None,
            Changed::Readings([r1.clone()].into()),
            t0,
            t0 + Duration::from_millis(200),
        );
        assert_eq!(
            (d1.first, d1.at),
            (t0, t0 + Duration::from_millis(200) + QUIET)
        );
        let d2 = merge_due(
            Some(d1),
            Changed::Readings([r2.clone()].into()),
            t0 + Duration::from_secs(6),
            t0 + Duration::from_secs(6),
        );
        assert_eq!(
            (d2.first, d2.at, d2.changed),
            (t0, t0 + MOST_WAIT, Changed::Readings([r1, r2].into()))
        );
        // A late-drained event from before a retry's start still waits QUIET after the retry's start.
        let retry = Due {
            first: t0 + Duration::from_secs(10),
            at: t0 + Duration::from_secs(40),
            changed: Changed::EveryPlace,
        };
        let d3 = merge_due(
            Some(retry),
            Changed::None,
            t0 + Duration::from_secs(5),
            t0 + Duration::from_secs(5),
        );
        assert_eq!(
            (d3.first, d3.at, d3.changed),
            (
                t0 + Duration::from_secs(10),
                t0 + Duration::from_secs(10) + QUIET,
                Changed::EveryPlace
            )
        );
        drop(w);
    }

    #[test]
    fn a_place_is_named_by_the_real_path_of_its_folder_before_it_exists_and_one_not_looked_at_fails()
     {
        let dir = crate::common::temp().join(format!("immunity-watch-real-{}", std::process::id()));
        let _removed = crate::common::Scratch::at(dir.clone());
        std::fs::create_dir_all(dir.join("real")).unwrap();
        let _ = std::fs::remove_file(dir.join("link"));
        std::os::unix::fs::symlink(dir.join("real"), dir.join("link")).unwrap();
        let base = std::fs::canonicalize(&dir).unwrap();
        let homes = [base.as_path()];
        assert_eq!(
            real(&dir.join("link/not/yet/there"), &homes).unwrap(),
            Some(base.join("real/not/yet/there"))
        );
        // The place itself is not resolved: a link there is watched as a link.
        assert_eq!(
            real(&dir.join("link"), &homes).unwrap(),
            Some(base.join("link"))
        );
        // A folder whose whole path is longer than the system takes, every name in it short,
        // may be there: not being able to look at it is a failure. Made from inside.
        let name = "d".repeat(200);
        let made = std::process::Command::new("/bin/sh")
            .args([
                "-c",
                &format!(
                    "cd \"$1\" && {}",
                    vec![format!("mkdir {name} && cd {name}"); 6].join(" && ")
                ),
                "sh",
            ])
            .arg(&dir)
            .status()
            .unwrap();
        assert!(made.success());
        let deep = dir.join(vec![name; 6].join("/")).join("hooks/pre-commit");
        assert!(real(&deep, &homes).is_err());
        // A place whose own name is longer than a file's name can be, in a folder that is
        // there, could not be looked at either.
        assert!(real(&dir.join("real").join("l".repeat(256)), &homes).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_hooks_subscription_excludes_aliases_of_guarded_folders() {
        let dir = crate::common::Scratch::new("hook-watch-guarded");
        let home = dir.0.join("invented-home");
        let target = home.join("Documents/pre-commit");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, "# fixture\n").unwrap();
        let homes = watched::homes(&home);
        let aliases = [
            home.with_file_name("INVENTED-HOME")
                .join("Documents/pre-commit"),
            Path::new("/System/Volumes/Data")
                .join(homes[1].strip_prefix("/").unwrap())
                .join("Documents/pre-commit"),
        ];
        for path in aliases {
            assert!(
                subscribed(&path, false, &[&homes[0], &homes[1]])
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[test]
    fn a_problem_the_watcher_prints_holds_no_secret_what_failed_said_and_marks_the_cut() {
        // What failed can repeat what the system or a tool said: a token in it is cut, marked as
        // in a failure's detail.
        let token = format!(
            "{}{}",
            ["gh", "p_"].concat(),
            "Q7mZ2xK9pL4vR8nT3wY6bH1cJ5dF0gS2aE7u"
        );
        let line = problem(
            "events_failed",
            &format!("the log said ?t={token} and stopped"),
        );
        let detail = line["detail_text"].as_str().unwrap();
        assert!(
            !detail.contains(&token)
                && detail.contains(&crate::secrets::mark("gitleaks:github-pat", 40)),
            "{detail}"
        );
    }

    #[test]
    fn a_problem_s_detail_keeps_the_place_s_name_breaks_no_mark_and_holds_none_a_source_wrote() {
        // The place and why are cut each on its own, so why, however long, never takes the name
        // with it; the cap never breaks a mark; and a mark a source wrote is its text.
        let place = Path::new("/Users/example/Library/LaunchAgents");
        let long = "x".repeat(crate::secrets::LINE_CAP + 1);
        let detail = |v: Value| v["detail_text"].as_str().unwrap().to_string();
        assert_eq!(
            detail(place_problem(place, &long)),
            format!(
                "{}: {}",
                place.display(),
                crate::secrets::mark(crate::secrets::TOO_LONG, long.len())
            )
        );
        let token = format!(
            "{}{}",
            ["gh", "p_"].concat(),
            "Q7mZ2xK9pL4vR8nT3wY6bH1cJ5dF0gS2aE7u"
        );
        assert_eq!(
            detail(problem(
                "read_failed",
                &format!("{} ?t={token}", "y".repeat(240))
            )),
            format!("{} ?t=…", "y".repeat(240))
        );
        assert_eq!(
            detail(problem("read_failed", "x \\cut{gitleaks:github-pat 40}")),
            "x \\u{5c}cut{gitleaks:github-pat 40}"
        );
        // The name stays when nothing can be cut, and a failure's detail has the same cap.
        assert_eq!(
            crate::secrets::without_patterns(|| detail(place_problem(place, "denied"))),
            format!(
                "{}: {}",
                place.display(),
                crate::secrets::mark(crate::secrets::NO_PATTERNS, 6)
            )
        );
        let failure = status::failure(Some("watch"), "usage", "m", "e", &long);
        assert_eq!(
            failure["errors"][0]["detail_text"],
            crate::secrets::mark(crate::secrets::TOO_LONG, long.len())
        );
        let near = format!("{} ?t={token}", "y".repeat(240));
        let failure = status::failure(Some("watch"), "usage", "m", "e", &near);
        assert_eq!(
            failure["errors"][0]["detail_text"],
            format!("{} ?t=…", "y".repeat(240))
        );
    }

    #[test]
    fn a_failed_full_check_is_no_longer_said_once_a_check_has_finished_after_it_and_is_while_none_has()
     {
        let (dir, lock) = held("watch-check-after");
        let store_path = dir.join("store.db");
        let conn = store::open_or_make(&store_path).unwrap();
        let store_id = store::id(&conn).unwrap();
        drop(conn);
        let since = crate::now_secs() - 10;
        put_lock(&lock, &format!("{since}\nheartbeat\nready"));
        assert!(
            mark(
                &store_path,
                &store_id,
                FULL_CHECK,
                Some("exit status: 1"),
                since
            )
            .unwrap()
        );
        assert!(mark(&store_path, &store_id, EVENTS, Some("invented"), since).unwrap());
        let at: i64 = store::open_read_only(&store_path)
            .unwrap()
            .query_row(
                "SELECT at FROM watcher_failed WHERE what = ?1",
                [FULL_CHECK],
                |r| r.get(0),
            )
            .unwrap();
        let standing = || -> Vec<String> {
            let conn = store::open_read_only(&store_path).unwrap();
            failures(&conn, &Lock::read(&dir))
                .unwrap()
                .into_iter()
                .map(|f| f.what)
                .collect()
        };
        let finished = |t: i64, id: &str| {
            let conn = store::open(&store_path).unwrap();
            store::journal_note(&conn, t, id, "run_finished", "").unwrap();
        };
        // A check that finished before it, or in the same second, does not end it, nor does a
        // run after it told to read less than a full check reads.
        finished(at - 100, "before");
        finished(at, "same-second");
        let conn = store::open(&store_path).unwrap();
        store::journal_note(&conn, at + 1, "narrowed", "run_narrowed", "").unwrap();
        drop(conn);
        finished(at + 1, "narrowed");
        assert_eq!(standing(), [EVENTS, FULL_CHECK]);
        // A check by hand finished after it: the failure is over, and only that one.
        finished(at + 1, "by-hand");
        assert_eq!(standing(), [EVENTS]);
    }

    #[test]
    fn only_a_busy_store_is_a_reading_skipped_and_every_other_error_is_recorded() {
        let busy = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
            None,
        );
        let locked = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_LOCKED),
            None,
        );
        let full = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_FULL),
            None,
        );
        let io: Box<dyn Error> = std::io::Error::other("invented").into();
        let words: Box<dyn Error> = "database is locked".into();
        let skip = to_mark::<()>(&Err(busy.into()), |_| None).unwrap_err();
        assert_eq!(skip.code, Code::StoreBusy);
        for e in [locked.into(), full.into(), io, words] {
            let said = e.to_string();
            assert_eq!(to_mark::<()>(&Err(e), |_| None).unwrap(), Some(said));
        }
        // A reading that read records its own failure, or clears one.
        let own = |failed: &Option<String>| failed.clone();
        for failed in [None, Some("invented".to_string())] {
            assert_eq!(to_mark(&Ok(failed.clone()), own).unwrap(), failed);
        }
    }

    #[test]
    fn a_failure_recorded_while_the_clock_is_behind_the_watcher_s_start_is_still_read() {
        let (dir, lock) = held("watch-clock-behind");
        let store_path = dir.join("store.db");
        let conn = store::open_or_make(&store_path).unwrap();
        let store_id = store::id(&conn).unwrap();
        drop(conn);
        let since = crate::now_secs() + 600;
        put_lock(&lock, &format!("{since}\nheartbeat\nready"));
        assert!(mark(&store_path, &store_id, PLACES, Some("invented"), since).unwrap());
        let conn = store::open_read_only(&store_path).unwrap();
        let failed: Vec<_> = failures(&conn, &Lock::read(&dir))
            .unwrap()
            .into_iter()
            .map(|f| (f.what, f.at))
            .collect();
        assert_eq!(failed, [(PLACES.to_string(), since)]);
    }

    #[test]
    fn the_status_names_three_unwatched_places_as_their_problem_lines_do_and_counts_the_rest() {
        // Each named place is said as its problem line says it: the name whole, whatever it
        // looks like, and why cut on its own, so neither takes the other places or the count
        // with it. What a source wrote breaks no line and carries no secret.
        let (dir, lock) = held("watch-unwatched");
        let store_path = dir.join("store.db");
        let conn = store::open_or_make(&store_path).unwrap();
        let store_id = store::id(&conn).unwrap();
        drop(conn);
        put_lock(
            &lock,
            &format!("{}\nheartbeat\nready", crate::now_secs() - 10),
        );
        let token = format!(
            "{}{}",
            ["gh", "p_"].concat(),
            "Q7mZ2xK9pL4vR8nT3wY6bH1cJ5dF0gS2aE7u"
        );
        let shown = |left: &BTreeMap<PathBuf, String>| {
            assert!(
                mark(
                    &store_path,
                    &store_id,
                    PLACES,
                    unwatched(left).as_deref(),
                    0
                )
                .unwrap()
            );
            store::read(&store_path, |c| {
                Ok(watcher(&Lock::read(&crate::home(&store_path)), Some(c))?.unwrap())
            })
            .unwrap()
            .failed[0]
                .detail_text
                .clone()
        };
        let lines = |left: &BTreeMap<PathBuf, String>| -> Vec<String> {
            left.iter()
                .take(3)
                .map(|(place, why)| {
                    place_problem(place, why)["detail_text"]
                        .as_str()
                        .unwrap()
                        .to_string()
                })
                .collect()
        };
        let denied = |first: String| -> BTreeMap<PathBuf, String> {
            [
                first,
                "/Users/example/b".into(),
                "/Users/example/c".into(),
                "/Users/example/d".into(),
            ]
            .into_iter()
            .map(|p| (PathBuf::from(p), "denied".to_string()))
            .collect()
        };
        for first in [
            "/Users/example/a`b --secret x/pre-commit".to_string(),
            "/Users/example/a/x?token=/pre-commit".to_string(),
            format!("/Users/example/a/{token}/hooks"),
        ] {
            let left = denied(first.clone());
            let shown = shown(&left);
            assert_eq!(
                shown,
                format!(
                    "4 places not watched live: {}; and 1 more",
                    lines(&left).join("; ")
                )
            );
            assert!(shown.starts_with(&format!("4 places not watched live: {first}: denied; ")));
        }
        let mut left = denied("/Users/example/a'b".into());
        left.insert(
            "/Users/example/a'c --password x/pre-commit".into(),
            "denied".into(),
        );
        assert_eq!(
            shown(&left),
            "5 places not watched live: /Users/example/a'b: denied; \
             /Users/example/a'c --password x/pre-commit: denied; /Users/example/b: denied; \
             and 2 more"
        );

        let left: BTreeMap<PathBuf, String> = [
            (
                "/Users/example/a\nodd",
                "denied \\cut{gitleaks:github-pat 40}".to_string(),
            ),
            ("/Users/example/b", format!("refused ?t={token}")),
            ("/Users/example/c", "x".repeat(300)),
            ("/Users/example/d", "denied".to_string()),
            ("/Users/example/e", "denied".to_string()),
        ]
        .into_iter()
        .map(|(p, why)| (PathBuf::from(p), why))
        .collect();
        let said = lines(&left);
        let all = shown(&left);
        assert_eq!(
            all,
            format!("5 places not watched live: {}; and 2 more", said.join("; "))
        );
        assert!(
            !all.contains('\n')
                && !all.contains(&token)
                && all.contains("/Users/example/a\\u{a}odd: denied \\u{5c}cut{")
                && all.contains(&crate::secrets::mark("gitleaks:github-pat", 40))
                && said[2].ends_with('…')
                && said[2].chars().count() == status::TEXT_CAP,
            "{all}"
        );
        let one: BTreeMap<PathBuf, String> = [("/Users/example/d".into(), "denied".into())]
            .into_iter()
            .collect();
        assert_eq!(
            shown(&one),
            "1 place not watched live: /Users/example/d: denied"
        );
        assert_eq!(unwatched(&BTreeMap::new()), None);
        // A long name is shortened, and the reason always keeps room: all it needs, or half
        // when both are long.
        let name = format!("/Users/example/{}", "l".repeat(300));
        let said = place_said(Path::new(&name), "denied");
        assert!(said.ends_with("l…: denied") && said.starts_with("/Users/example/lll"));
        assert_eq!(said.chars().count(), status::TEXT_CAP);
        let said = place_said(Path::new(&name), &"x".repeat(300));
        let (name_part, why) = said.split_once(": ").unwrap();
        assert_eq!(
            (name_part.chars().count(), why.chars().count()),
            (127, 127),
            "{said}"
        );
        // A detail that is not what this build keeps is a source's text, cut whole.
        let odd = format!("not kept by this build ?t={token}");
        assert!(mark(&store_path, &store_id, PLACES, Some(&odd), 0).unwrap());
        let shown = store::read(&store_path, |c| {
            Ok(watcher(&Lock::read(&crate::home(&store_path)), Some(c))?.unwrap())
        })
        .unwrap()
        .failed[0]
            .detail_text
            .clone();
        assert_eq!(shown, crate::secrets::said(&odd));
        assert!(!shown.contains(&token));
    }

    #[test]
    fn this_machine_reads_held_mac_from_meta_before_coverage() {
        let dir = crate::common::Scratch::new("watch-this-machine");
        let conn = store::open_or_make(&dir.join("store.db")).unwrap();
        store::this_mac(&conn, "held-mac").unwrap();
        assert_eq!(this_machine(Some(&conn)).unwrap(), "machine:held-mac");
        assert!(this_machine(None).unwrap().starts_with("machine:"));
    }

    #[test]
    fn watcher_writes_do_nothing_inside_their_transaction_when_the_store_id_changed() {
        let (dir, lock) = held("watch-tx-store-id");
        let args = args_in(&dir);
        let mut w = ready(&args, &lock);
        let old_id = w.store_id.clone();

        // Replace `args.store` with a brand-new store (different `store_id`) holding one
        // existing `watcher_failed` row so clearing against the old id is tested too.
        for end in ["", "-wal", "-shm"] {
            let mut p = args.store.as_os_str().to_os_string();
            p.push(end);
            let _ = std::fs::remove_file(PathBuf::from(p));
        }
        let new_conn = store::open_or_make(&args.store).unwrap();
        let new_id = store::id(&new_conn).unwrap();
        assert_ne!(new_id, old_id);
        drop(new_conn);
        assert!(mark(&args.store, &new_id, READ, Some("existing"), 0).unwrap());

        // Pending full-check and unwatched-places marks write nothing into the new store and
        // signal the watcher to leave.
        w.check_result = Some(Err("invented full check failure".into()));
        w.unwatched = Some(Some("invented unwatched place".into()));
        w.mark_pending();
        assert!(w.left);
        let rows = || -> Vec<String> {
            let conn = store::open_read_only(&args.store).unwrap();
            conn.prepare("SELECT what FROM watcher_failed ORDER BY what")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        };
        assert_eq!(rows(), [READ]);

        // Clearing a failure against the old store id does not delete the new store's row.
        assert!(!mark(&args.store, &old_id, READ, None, 0).unwrap());
        assert_eq!(rows(), [READ]);
        w.left = false;
        w.standing.insert(READ);
        w.mark_held(READ, None);
        assert!(w.left);
        assert_eq!(rows(), [READ]);

        // A watched-places reading under the old store id writes nothing into the new store.
        let read = read_held(
            &args,
            &old_id,
            &crate::home(&args.store),
            None,
            &mut Default::default(),
        )
        .unwrap();
        assert!(read.is_none());
        let conn = store::open_read_only(&args.store).unwrap();
        let watcher_rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM watcher", [], |r| r.get(0))
            .unwrap();
        let cov_rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM coverage", [], |r| r.get(0))
            .unwrap();
        assert_eq!((watcher_rows, cov_rows), (0, 0));
        drop(conn);

        // A sample inside its transaction against the old store id writes nothing; against the
        // new store id it proceeds.
        let sample_file = dir.join("sample.json");
        std::fs::write(
            &sample_file,
            r#"{"at":1795000000,"processes":[],"connections":[]}"#,
        )
        .unwrap();
        let mut conn = store::open(&args.store).unwrap();
        {
            let tx = conn.transaction().unwrap();
            let skipped = sample_if_same(
                &tx,
                &old_id,
                &args.store,
                Some(&sample_file),
                &mut Default::default(),
            )
            .unwrap();
            assert!(skipped.is_none());
            let ran = sample_if_same(
                &tx,
                &new_id,
                &args.store,
                Some(&sample_file),
                &mut Default::default(),
            )
            .unwrap();
            assert!(ran.is_some());
        }
    }
}
