//! `immunity watch`: learns within seconds that a watched place changed and records it, so that a
//! change does not wait for the next full run. It runs until it is told to stop, as a child of
//! its caller, or independently with `--standalone`, and installs nothing. How the rest of
//! the core reads back what a watcher left of itself (its lock file, its failures, its case in a
//! status and the words for them) is in `watcher.rs`.
//!
//! The mechanism is FSEvents (`fsevents.rs`), watching a few existing root folders whole with
//! folder-level events and a 1-second latency (`roots.rs`), and filtering events in the process
//! against a table from watched folders to their readings. For exact-matched folders (a file's
//! folder or the nearest existing folder when its own is missing), each watched name keeps its
//! `lstat` signature in memory so a write to another file in the same folder is dropped without
//! starting a reading. An event is not trusted: it only says that something under a watched root
//! changed, and in which folder. After a quiet period the watcher runs the watched-places reading
//! of `immunity run` and its rules, through the same code (`watch_places`), as a small run of
//! that reader alone, under the same run lock, in one transaction. The lifecycle makes the events
//! and the rules the findings, as in a full run; the reading opens nothing that is not a regular
//! file and keeps no content. A small run writes no `run_started` or `run_finished`: those mark
//! full runs, which `immunity status` reports on.
//!
//! What is read again. Each watched place belongs to one reading of `immunity run`, a scope and
//! a kind, which writes its own coverage. A reading after events reads again only the readings
//! whose watched places changed (`roots::Table`), each whole, so no row of coverage says a
//! place was read when it was not, and every other reading keeps its own time. A folder in no
//! entry of the table, or an exact-matched folder where no watched name's `lstat` signature
//! changed, is dropped. Every place is read when that cannot be told: the watcher's first
//! reading, a reading after one that failed, a look at what to watch that found something new, a
//! new way to a place or recovered, and events FSEvents marks as dropped, coalesced, to be
//! scanned below or with no path. The events only decide what is read first: whether a folder
//! is in the table is told by its spelling, and a file reached by a link spelled in another case
//! or Unicode form, by a hard link, or below a folder that was renamed, is not told by it. So
//! the look at what to watch, every minute, takes the signature of every watched name and the
//! listing of every folder watched by its entries again, whatever the events said, and reads at
//! once the readings of each that differs from the one kept; after any reading of some places it
//! reads every place. A signature taken less than a second after the change time it holds is not
//! trusted as equal (git's "racily clean"), and is taken again at the next comparison. The place
//! a change names is read within about two seconds, every other within about a minute, while
//! nothing else holds the store.
//!
//! Every start reads every place at once, whatever the store holds: what changed while no
//! watcher ran, and whatever one that stopped still owed, is read then, and nothing a watcher
//! knew only in memory is lost when it stops. A reading of every place on a Mac where nothing
//! changed records no change and opens nothing. The start closes the gap by its order: the table
//! and its signatures are built, then the stream starts (`watch`), and only then does that
//! reading begin, so a change made meanwhile is either seen by the reading or brings an event
//! and a reading after it. No event id is kept. Streams are started again only when the root
//! folders change, never when a checkout under a watched root comes or goes; the filter table is
//! rebuilt in the process at every look.
//!
//! Threads. The main thread owns the store, the stream, stdout and the filter table with its
//! signatures. FSEvents calls back on its own queue, looks the folders of each batch up in
//! `Pending.index` with no call to the file system, records what they name in a bounded pending
//! set, and sends at most one wake into the channel until the main loop drains it; the main
//! loop then probes the exact-matched folders named and decides what is due. A signal
//! handler only writes one byte into a pipe, and a thread waiting on that pipe sends `Stop`. No
//! lock is held across a reading. Nothing else is shared.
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
//! core, for `watcher::RESTARTING_FOR` at most. A file removed with nothing in its place leaves the
//! watcher running: nothing could start again. A watcher started without `--background` is left
//! running on the file it opened.

mod due;
mod held;
mod roots;
#[cfg(test)]
mod tests;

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

use rusqlite::params;
use serde_json::{Value, json};

use crate::fsevents;
use crate::outcome::{Code, Outcome};
use crate::progress::Turn;
use crate::secrets::Text;
use crate::watcher::{
    self, ALIVE, CANNOT_SEE, EVENTS, FULL_CHECK, Lock, LockState, PLACES, READ, RESUBSCRIBE,
    SAMPLE, SAMPLED, STALLED, UNRECORDED_CAP,
};
use crate::{findings, status, store, watched, watched::Reading};
use due::{Due, due_now, every_place, look_every, merge_due, to_read};
use held::{holds, holds_raw};
use roots::{Changed, Derived, Index, Table};

/// How long the watcher waits after the last event before it reads: a burst of writes, such
/// as an installer's or an editor's safe save, becomes one reading.
pub const QUIET: Duration = Duration::from_secs(1);
/// How long a reading may be put off by events that keep coming.
const MOST_WAIT: Duration = Duration::from_secs(5);
/// How long FSEvents gathers folder events into one batch, in seconds. Together with
/// folder-level events (no `kFSEventStreamCreateFlagFileEvents`), this is the measured shape
/// that adds no measurable load to `fseventsd`.
const LATENCY: f64 = 1.0;
/// How long after a reading that failed it is tried again, unless an event comes first.
const RETRY: Duration = Duration::from_secs(30);
/// How often the watcher looks whether the process that started it is still there.
const PARENT: Duration = Duration::from_secs(1);
pub use crate::watcher::EVENTS_EVERY;

// The tables are defined in `store/schema.rs` (`WATCH`).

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
    /// tests. A longer one leaves the look at `ALIVE` (`look_every`).
    pub alive_every: Duration,
    /// How long without a mark of progress it takes itself as stalled and leaves: `STALLED`.
    /// The stand gives two seconds, ninety times less, so that a step of the start or of a
    /// reading that marks nothing is met on a large store at rest and not on a slow Mac. A turn
    /// of the loop waits a second (`PARENT`) and marks once, so one second would end it at rest.
    pub stall_limit: Duration,
    /// Run under a supervisor, independently of the process that started it.
    pub standalone: bool,
    /// Own the initial and hourly full checks, independently of any UI.
    pub background: bool,
}

/// Parses what follows `immunity watch`.
pub fn parse(mut it: impl Iterator<Item = String>) -> Result<WatchArgs, String> {
    let (mut store, mut system_root) = (None, None);
    let (mut sample_input, mut sample_every, mut alive_every) = (None, SAMPLE, ALIVE);
    let (mut events_every, mut stall_limit) = (EVENTS_EVERY, STALLED);
    let mut standalone = false;
    let mut background = false;
    fn seconds(it: &mut impl Iterator<Item = String>, arg: &str) -> Result<Duration, String> {
        crate::answer::value(it, arg)?
            .parse::<u64>()
            .ok()
            .filter(|s| (1..=3600).contains(s))
            .map(Duration::from_secs)
            .ok_or(format!("{arg} takes a number of seconds from 1 to 3600"))
    }
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--store" => store = Some(crate::answer::value(&mut it, &arg)?.into()),
            "--system-root" => system_root = Some(crate::answer::value(&mut it, &arg)?.into()),
            "--sample-input" => sample_input = Some(crate::answer::value(&mut it, &arg)?.into()),
            "--sample-every" => sample_every = seconds(&mut it, &arg)?,
            "--events-every" => events_every = seconds(&mut it, &arg)?,
            "--alive-every" => alive_every = seconds(&mut it, &arg)?,
            "--stall-limit" => stall_limit = seconds(&mut it, &arg)?,
            "--standalone" => standalone = true,
            "--background" => {
                background = true;
                standalone = true;
            }
            _ => return Err(format!("unexpected argument: {arg}")),
        }
    }
    Ok(WatchArgs {
        store: store.map_or_else(store::default_store, Ok)?,
        system_root: system_root.unwrap_or_else(|| PathBuf::from("/")),
        home: store::user_home()?,
        sample_input,
        sample_every,
        events_every,
        alive_every,
        stall_limit,
        standalone,
        background,
    })
}

enum Msg {
    Events,
    Evaluated(crate::evaluator::Said),
    Stop,
}

struct PendingState {
    /// The readings of folders watched by their entries that events named, or every place.
    changed: Changed,
    /// The exact-matched folders events named, to be probed by the watcher's own thread: never
    /// more than the table has.
    folders: BTreeSet<PathBuf>,
    times: Option<(Instant, Instant)>,
    notified: bool,
}

/// What events named since the watcher last took it: the readings of folders watched by their
/// entries (or every place), the exact-matched folders to probe, and when the first and the
/// last event came.
struct Taken {
    changed: Changed,
    folders: BTreeSet<PathBuf>,
    first: Instant,
    last: Instant,
}

/// Bounded accumulator of file-system reports, updated on FSEvents' callback thread. The
/// callback makes no call to the file system: it looks each folder up in `index` and records
/// what it names in `state`. The two sit behind their own `Mutex`, never held together and
/// never held across a reading, so memory is bounded by the table's folders and readings, and at
/// most one `Msg::Events` wake sits in the channel while the watcher is busy.
struct Pending {
    index: Mutex<Index>,
    state: Mutex<PendingState>,
    tx: Sender<Msg>,
}

impl Pending {
    fn new(tx: Sender<Msg>) -> Pending {
        Pending {
            index: Mutex::new(Index::default()),
            state: Mutex::new(PendingState {
                changed: Changed::None,
                folders: BTreeSet::new(),
                times: None,
                notified: false,
            }),
            tx,
        }
    }

    /// Replaces what the callback looks folders up in. When what is watched changed (`moved`),
    /// what is pending was named under the previous table and is promoted to every place, so
    /// nothing can be missed.
    fn set_index(&self, index: Index, moved: bool) {
        let old = std::mem::replace(
            &mut *self.index.lock().unwrap_or_else(PoisonError::into_inner),
            index,
        );
        drop(old);
        if moved {
            let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if matches!(s.changed, Changed::Readings(_)) || !s.folders.is_empty() {
                s.changed = Changed::EveryPlace;
                s.folders.clear();
            }
        }
    }

    fn record(&self, batch: fsevents::Batch<'_>) {
        self.record_at(batch, Instant::now());
    }

    fn record_at(&self, batch: fsevents::Batch<'_>, now: Instant) {
        let named = self
            .index
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .attribute(batch);
        if named.changed == Changed::None && named.folders.is_empty() {
            return;
        }
        let notify = {
            let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            s.times = Some(match s.times {
                Some((first, last)) => (first, now.max(last)),
                None => (now, now),
            });
            s.changed = std::mem::take(&mut s.changed).and(named.changed);
            for folder in named.folders {
                if !s.folders.contains(folder) {
                    s.folders.insert(folder.to_path_buf());
                }
            }
            let notify = !s.notified;
            s.notified = true;
            notify
        };
        if notify {
            let _ = self.tx.send(Msg::Events);
        }
    }

    fn take(&self) -> Option<Taken> {
        let mut s = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        s.notified = false;
        let (first, last) = s.times.take()?;
        Some(Taken {
            changed: std::mem::take(&mut s.changed),
            folders: std::mem::take(&mut s.folders),
            first,
            last,
        })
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
    let folder = store::home(&args.store);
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
    let started = crate::figures::now_secs();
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
    let (mut w, problems) = match begin(
        args,
        &watch_lock,
        (started, args.stall_limit),
        tx,
        (parent, core),
    ) {
        Ok(begun) => begun,
        Err(code) => return code,
    };
    let watching = json!({
        "format": status::FORMAT,
        "event": "watching",
        "places": w.places,
        "at": crate::figures::iso(started),
        "cannot_see": CANNOT_SEE,
    });
    if !emit(&watching) || problems.iter().any(|p| !emit(p)) {
        return ExitCode::SUCCESS;
    }
    w.run(rx);
    ExitCode::SUCCESS
}

/// The start, from the lock file's first word to the stream, with the problem lines of what it
/// left unwatched. The watcher's lock file says it is starting, and every step of the start
/// marks its progress (`crate::progress`): `STALLED` bounds one step, never the whole start,
/// which reads the store and every checkout it holds and can take minutes on a loaded Mac.
fn begin<'a>(
    args: &'a WatchArgs,
    watch_lock: &'a std::fs::File,
    (started, limit): (i64, Duration),
    tx: Sender<Msg>,
    (parent, core): (libc::pid_t, Option<Core>),
) -> Result<(Watcher<'a>, Vec<Value>), ExitCode> {
    // Every watcher, however started, says in its lock file since when it holds it and that it
    // is alive, and stops when it stalls; status reads the file.
    let mut heartbeat = Heartbeat::start(watch_lock, started, &args.system_root, limit)
        .map_err(|e| failed(&format!("the watcher could not be supervised: {e}")))?;
    heartbeat.recovering = true;
    heartbeat
        .write()
        .map_err(|e| unreadable(crate::outcome::of(&e)))?;
    // The watcher makes the store where there is none, at its start only: a store that goes or
    // is emptied while it runs is a problem it reports, never one it makes again.
    store::make_if_absent(&args.store).map_err(|e| unreadable(crate::outcome::of(&*e)))?;
    let (store_id, previous_failures) = held::at_start(&args.store, started).map_err(unreadable)?;
    if !previous_failures {
        heartbeat.recovering = false;
        heartbeat
            .write()
            .map_err(|e| unreadable(crate::outcome::of(&e)))?;
    }
    crate::progress::mark(crate::progress::Place::Start);
    let checks = if args.background {
        let binary = std::env::current_exe()
            .map_err(|e| failed(&format!("the core binary could not be located: {e}")))?;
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
        folder: store::home(&args.store),
        tx,
        pending,
        streams: Vec::new(),
        roots: Vec::new(),
        places: 0,
        #[cfg(test)]
        stream_starts: 0,
        read_everything: false,
        owed: false,
        table: Table::default(),
        found: Changed::None,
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
    let problems = w.subscribe().map_err(|e| failed(&e))?;
    Ok((w, problems))
}

/// Why it does not start, as the one mapping of outcomes words it and with its exit code.
fn stopped(o: Outcome, example: &str) -> ExitCode {
    let e = o.error("watch", example);
    crate::print_json(&status::failure_of(Some("watch"), &e));
    ExitCode::from(o.exit())
}

fn unreadable(o: Outcome) -> ExitCode {
    stopped(o, "immunity status --json --store <file>")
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
    fields["at"] = json!(crate::figures::iso(crate::figures::now_secs()));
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
        "read_at": crate::figures::iso(l.read_at),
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
    /// The existing real-path root folders the streams watch now. Streams restart only when
    /// this list changes, never when a checkout under an existing root comes or goes.
    roots: Vec<PathBuf>,
    /// Count of distinct watched paths covered by the latest look (for the `watching` line).
    places: usize,
    #[cfg(test)]
    stream_starts: usize,
    /// Whether this watcher has read every watched place: until it has, every reading does.
    read_everything: bool,
    /// Whether a reading of every place is owed: a reading of some places was made since the
    /// last one of every place, or what a change in a watched path reads changed. The next look
    /// at what to watch makes it. Only memory holds it: a watcher started again reads every
    /// place at its start, so what this one owed is read then.
    owed: bool,
    /// The folder filter table with the signatures and listings kept. Only this thread reads
    /// or writes it; FSEvents' callback sees its `Index` (`Pending`).
    table: Table,
    /// What the latest look found differing from what was kept, due at once.
    found: Changed,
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

/// The watcher's lock file and the thread that stops a watcher that stalls. It owns the file's
/// whole content and rewrites it as one piece.
struct Heartbeat<'a> {
    lock: &'a std::fs::File,
    since: i64,
    /// Ignore rows from a previous watcher until the first run lock clears them.
    recovering: bool,
    /// The evaluator the watcher runs now, once one is started.
    evaluator: Option<i64>,
    /// The system root the watcher reads.
    system_root: PathBuf,
    /// The watcher's marks of progress, set for its thread (`crate::progress`): the thread that
    /// stops a watcher that stalls reads them and touches the file (`watch_stalls`).
    marks: crate::progress::Handle,
    /// Held only to be dropped: that thread learns the watcher is gone when it is.
    _alive: Sender<()>,
    /// Why touching the file failed, said by that thread; the watcher stops at its next turn.
    untouched: Arc<Mutex<Option<String>>>,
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
    /// Since when it has waited for the run lock, once past the reporting limit.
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
        let (alive, gone) = mpsc::channel();
        let (file, untouched) = (lock.try_clone()?, Arc::new(Mutex::new(None)));
        let (said, marks) = (untouched.clone(), crate::progress::Handle::new());
        let read = marks.clone();
        std::thread::Builder::new().spawn(move || {
            if watch_stalls(gone, timeout, &read, &file, &said) {
                say_stalled(timeout, read.place());
                // A stall can hold the run lock. Exiting releases it, and a supervisor starts
                // the watcher again.
                // SAFETY: _exit does not wait for user-space locks held by a stalled thread.
                unsafe { libc::_exit(1) };
            }
        })?;
        // Every mark on this thread, a statement SQLite runs included, is the watcher's.
        crate::progress::set(&marks);
        Ok(Self {
            lock,
            since,
            recovering: false,
            evaluator: None,
            system_root: system_root.to_path_buf(),
            marks,
            _alive: alive,
            untouched,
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
    /// past the reporting limit, and places left unwatched, each withdraw `ready`.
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
            self.unwatched = any.then(crate::figures::now_secs);
            let _ = self.write();
        }
    }

    /// Whether it has waited for the run lock past the reporting limit, since when:
    /// said at once when that changes.
    fn waiting(&mut self, since: Option<i64>) {
        if since != self.waiting {
            self.waiting = since;
            let _ = self.write();
        }
    }

    /// Rewrites the file: one write at its start, then its length. A reader meeting it between
    /// the two sees the new start over the old rest, which `watcher::read_lock` never reads as
    /// ready.
    fn write(&mut self) -> std::io::Result<()> {
        let text = watcher::lock_text(
            self.since,
            self.evaluator,
            &self.system_root,
            &self.state(),
            self.recovering,
        );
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
        let untouched = self
            .untouched
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(why) = untouched.as_ref() {
            return Err(std::io::Error::other(why.clone()));
        }
        // Every mark puts off the stall, so `STALLED` is the time since the last one.
        self.marks.mark(crate::progress::Place::Turn);
        Ok(())
    }

    /// The watcher leaves at `at` because the file it was started from was replaced: the last
    /// thing written to the file, which the status reads once the lock is free.
    fn left_for_new_core(&mut self, at: i64) -> std::io::Result<()> {
        let text = watcher::core_replaced_text(self.since, at);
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
        self.unrecorded
            .insert(what, (crate::figures::now_secs(), said));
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

/// The watcher is gone: its thread and its statements mark nothing more, and the thread that
/// watches for a stall ends as at a regular shutdown.
impl Drop for Heartbeat<'_> {
    fn drop(&mut self) {
        crate::progress::clear(&self.marks);
    }
}

/// Says on standard error, in one line, that the watcher leaves because nothing moved for
/// `limit`, and where its latest mark of progress was made, so that whoever has only its exit
/// code and its log knows where it stalled. Written with `write(2)`, past the stream's lock,
/// which the stalled thread may hold, and only when the descriptor takes a write now: a pipe
/// nobody reads is one way to stall, and the line must not keep the watcher from leaving.
fn say_stalled(limit: Duration, place: crate::progress::Place) {
    let line = format!(
        "immunity watch: stopped, nothing moved for {} s; the latest mark of progress was at {}\n",
        limit.as_secs(),
        place.words()
    );
    let mut fd = libc::pollfd {
        fd: 2,
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: one descriptor of this process is asked about and written to; both calls only
    // read what they are given.
    unsafe {
        if libc::poll(&mut fd, 1, 0) == 1 && fd.revents & libc::POLLOUT != 0 {
            libc::write(2, line.as_ptr().cast(), line.len());
        }
    }
}

/// How long until the lock file, touched at `last`, is due a touch at `now`: a minute of the
/// calendar after, and at once when the calendar went back.
fn until_touch(last: SystemTime, now: SystemTime) -> Duration {
    (now.duration_since(last)).map_or(Duration::ZERO, |since| ALIVE.saturating_sub(since))
}

/// Whether the watcher stalled: no mark for `limit` (`progress::turn`). It touches the lock file
/// for a mark newer than the latest touch, about once a minute while marks come, from the
/// watcher's steps and from its statements alike. The status judges the file's time on the
/// calendar, so a touch is due by it too (`until_touch`), and it looks every `PARENT`: its wait
/// counts awake time, and after the Mac slept a touch is due at once. A touch that failed is said in `untouched`. `false` when the watcher is gone.
fn watch_stalls(
    gone: mpsc::Receiver<()>,
    limit: Duration,
    marks: &crate::progress::Handle,
    file: &std::fs::File,
    untouched: &Mutex<Option<String>>,
) -> bool {
    let (mut touched, mut touched_at) = (None, SystemTime::UNIX_EPOCH);
    loop {
        let calendar = SystemTime::now();
        let until = until_touch(touched_at, calendar);
        let last = marks.last();
        let now = crate::progress::now();
        let sleep = match crate::progress::turn((last, now), limit, touched, (until, ALIVE)) {
            Turn::Stalled => return true,
            Turn::Wait { touch, sleep } => {
                if touch {
                    match file.set_modified(calendar) {
                        Ok(()) => (touched, touched_at) = (Some(last), calendar),
                        Err(e) => {
                            *untouched.lock().unwrap_or_else(PoisonError::into_inner) =
                                Some(e.to_string())
                        }
                    }
                }
                sleep
            }
        };
        if gone.recv_timeout(sleep.min(PARENT)) == Err(RecvTimeoutError::Disconnected) {
            return false;
        }
    }
}

impl Watcher<'_> {
    /// Subscribes to the watched roots: builds the table with its signatures, then starts the
    /// stream so it is running when it returns. Returns the problem lines.
    fn subscribe(&mut self) -> Result<Vec<Value>, String> {
        let derived = self.derive().map_err(|e| e.to_string())?;
        self.table = derived.table;
        self.pending.set_index(self.table.index(), false);
        self.places = derived.places;
        self.start(derived.roots)?;
        crate::progress::mark(crate::progress::Place::Start);
        Ok(self.left_unwatched(derived.left))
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
            (!left.is_empty() || self.standing.contains(PLACES)).then(|| watcher::unwatched(&left));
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

    /// Starts a stream on `roots` in place of the one running, if any.
    fn start(&mut self, roots: Vec<PathBuf>) -> Result<(), String> {
        let for_deliver = self.pending.clone();
        let deliver = move || -> fsevents::Deliver {
            let pending = for_deliver.clone();
            Box::new(move |b: fsevents::Batch<'_>| pending.record(b))
        };
        let refs: Vec<&Path> = roots.iter().map(PathBuf::as_path).collect();
        let streams = fsevents::Stream::start_all(&refs, LATENCY, &deliver)?;
        // The new streams run before the old ones stop, so no change falls between them.
        self.streams = streams;
        self.roots = roots;
        #[cfg(test)]
        {
            self.stream_starts += 1;
        }
        Ok(())
    }

    /// The roots and folder filter table now, from the table of places and the checkouts the
    /// store holds, and each place that cannot be watched with why.
    fn derive(&mut self) -> Result<Derived, Box<dyn Error>> {
        let (machine, found) = holds_raw(self.args)?;
        crate::progress::mark(crate::progress::Place::Step);
        let homes = watched::homes(&self.args.home);
        let homes = [homes[0].as_path(), homes[1].as_path()];
        let derived = roots::derive_unguarded(
            &self.args.home,
            &self.args.system_root,
            &machine,
            &found,
            &homes,
            &mut self.parsed,
            roots::settled_before(SystemTime::now()),
        );
        crate::progress::mark(crate::progress::Place::Step);
        Ok(derived)
    }

    /// Runs until stopped, starting with a reading of every place, due at once, and the
    /// evaluator of the event level's log. The stream is running already (`subscribe`). Before
    /// the watcher leaves, for good or for a new core, the evaluator is stopped between two
    /// transactions: it tries one last write of what it had read and not yet written, taking its
    /// next wake and the wait of a write already under way, then at most one wait for the run
    /// lock and one open of the store (`Evaluator::stop`).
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
        let mut looks = Instant::now() + look_every(self.args.alive_every);
        // The first sample is taken at start, after the reading due then.
        let mut sample = Instant::now();
        loop {
            if !self.progress() || !self.evaluator_alive() {
                return;
            }
            // What a look under a reading's run lock found differing.
            self.found_due(&mut due, Instant::now());
            let next = due.as_ref().map_or(alive, |d| d.at.min(alive));
            let next = next.min(looks).min(sample);
            let next = next.min(Instant::now() + PARENT);
            match rx.recv_timeout(next.saturating_duration_since(Instant::now())) {
                Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => return,
                Ok(Msg::Evaluated(said)) => {
                    if !self.evaluated(said) {
                        return;
                    }
                }
                Ok(Msg::Events) => {
                    if let Some((changed, first, last)) =
                        self.pending.take().and_then(|t| self.probe(t))
                    {
                        due = Some(merge_due(due, changed, first, last, Instant::now()));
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
            let (says_alive, looks_now) = (alive <= now, looks <= now);
            if (says_alive || looks_now) && self.check_store_replaced() {
                return;
            }
            if says_alive {
                alive = now + self.args.alive_every;
                if !emit(&line("alive", json!({}))) {
                    return;
                }
            }
            if looks_now {
                looks = now + look_every(self.args.alive_every);
                if !self.look(now, &mut due) {
                    return;
                }
            }
        }
    }

    /// The look at what to watch, every `look_every`: derives the roots and the table again
    /// (`again`), records a look that failed or the first that succeeded after one, and makes a
    /// reading of every place due when what is watched changed or one is owed. `false` when
    /// stdout is gone.
    fn look(&mut self, now: Instant, due: &mut Option<Due>) -> bool {
        let again = self.again();
        // A look that failed counts as not watching what it would have watched: it is
        // recorded until a look succeeds.
        let recovered = self.standing.contains(RESUBSCRIBE);
        if again.is_err() || recovered {
            match self.lock() {
                Ok(Some(_lock)) => {
                    self.mark_held(RESUBSCRIBE, again.as_ref().err().map(|e| e.to_string()));
                }
                Ok(None) => {}
                // A failed look that cannot be recorded; a look that succeeded has
                // nothing left unrecorded, whatever the store still holds.
                Err(e) if again.is_err() => self.unrecorded(RESUBSCRIBE, &e),
                Err(_) => self.heartbeat.recorded(RESUBSCRIBE),
            }
        }
        // After a reading of some places, every place is owed: that reads what a change
        // in a folder watched by its entries changed below its direct entries, which no
        // listing shows. A change whose event named another place, or that brought no
        // event, is read at this look by the comparison of signatures
        // (`Watcher::set_table`).
        let mut every = self.owed;
        match again {
            Ok((moved, problems)) => {
                if problems.iter().any(|p| !emit(p)) {
                    return false;
                }
                // After a look that failed, the watcher says it watches again.
                if recovered && !emit(&self.watching_line()) {
                    return false;
                }
                // What changed in a place newly watched, or in one not watched while
                // looks failed, is read now.
                every |= moved || recovered;
            }
            Err(e) => {
                self.standing.insert(RESUBSCRIBE);
                if !emit(&problem("resubscribe_failed", &e.to_string())) {
                    return false;
                }
            }
        }
        // What is pending, the differences of this look included, is part of that
        // reading.
        if every {
            let _ = self.pending.take();
            self.found = Changed::None;
            *due = Some(every_place(now));
        }
        self.found_due(due, now);
        true
    }

    /// Makes what a look found differing due at once, with no quiet second.
    fn found_due(&mut self, due: &mut Option<Due>, now: Instant) {
        let found = std::mem::take(&mut self.found);
        if found != Changed::None {
            *due = Some(due_now(due.take(), found, now));
        }
    }

    /// Probes the exact-matched folders events named, on this thread. What is due: the
    /// readings of every watched name whose signature differs and of the folders watched by
    /// their entries that were named, or every place; `None` when nothing differs.
    fn probe(&mut self, taken: Taken) -> Option<(Changed, Instant, Instant)> {
        let settled = roots::settled_before(SystemTime::now());
        let probed = self.table.probe(&taken.folders, settled);
        let changed = taken.changed.and(Changed::of(probed));
        (changed != Changed::None).then_some((changed, taken.first, taken.last))
    }

    fn orphaned(&self) -> bool {
        // SAFETY: getppid(2) takes nothing and cannot fail.
        !self.args.standalone && unsafe { libc::getppid() != self.parent }
    }

    /// Replaces the folder filter table with one just derived at a look, and updates the index
    /// the callback looks folders up in only when what is watched changed (folders, watched names
    /// or their readings). Returns whether what is watched changed.
    ///
    /// Every kept signature and listing is compared with the one the new table took
    /// (`Table::compare`), and the readings of each that differs are due at once
    /// (`found`), so a change is read within about a minute whatever FSEvents said of it. The
    /// new one is kept: one that differs makes its readings due after its taking, and one equal
    /// to the kept one says nothing changed between the two takings, since a change moves the
    /// change time and a signature taken too soon after one is not trusted as equal.
    fn set_table(&mut self, table: Table) -> bool {
        let diff = table.compare(&self.table);
        let moved = !diff.same_structure;
        self.table = table;
        if moved {
            self.pending.set_index(self.table.index(), true);
        }
        self.found = std::mem::take(&mut self.found).and(Changed::of(diff.changed));
        moved
    }

    /// Looks again at what should be watched, after a full run may have changed the
    /// checkouts. Rebuilds the folder filter table in the process, and makes due the readings
    /// of every watched name and listing that differs from the one kept (`set_table`);
    /// restarts FSEvents streams only when the root folders change. Returns
    /// whether the watched roots or places changed, and the problem lines when what is left
    /// unwatched changed.
    fn again(&mut self) -> Result<(bool, Vec<Value>), Box<dyn Error>> {
        let derived = self.derive()?;
        let roots_changed = derived.roots != self.roots;
        if roots_changed {
            self.start(derived.roots)?;
        }
        // Where what is watched changed (checkouts came or went, a link was turned, or a
        // missing folder appeared), every place is read at this look, covering any new path
        // whose signature was taken during `derive`.
        let places_changed = self.set_table(derived.table);
        let moved = roots_changed || places_changed;
        self.places = derived.places;
        Ok((moved, self.left_unwatched(derived.left)))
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
        let settled = roots::settled_before(SystemTime::now());
        self.table.refresh(only.as_ref(), settled);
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
    /// After a long wait its lock file says it waits, and it is not live.
    fn lock(&mut self) -> Result<Option<std::fs::File>, Outcome> {
        self.lock_from(Instant::now())
    }

    /// The run lock, for a wait that began at `waiting`, in awake time.
    fn lock_from(&mut self, waiting: Instant) -> Result<Option<std::fs::File>, Outcome> {
        let mut alive = Instant::now() + self.args.alive_every;
        let since = crate::figures::now_secs();
        loop {
            if STOP.load(Ordering::SeqCst) || self.orphaned() {
                return Ok(None);
            }
            // Keep the watcher responsive while the check holds this lock.
            if !self.progress() {
                return Ok(None);
            }
            // A check may still be advancing, but the watcher has not been able to read.
            if crate::background::expired(waiting, Instant::now()) {
                self.heartbeat.waiting(Some(since));
            }
            // Waits a little each time.
            if let Some(lock) = store::lock_run(&self.args.store)? {
                if self.check_store_replaced() {
                    return Ok(None);
                }
                // Both generations can share a second, or the clock can have moved back.
                // Discard the colliding rows before writing any of this watcher's own.
                if self.heartbeat.recovering {
                    if !mark(
                        &self.args.store,
                        &self.store_id,
                        Mark::Restart,
                        self.heartbeat.since,
                    )? {
                        self.leave_for_new_store();
                        return Ok(None);
                    }
                    self.heartbeat.recovering = false;
                    self.heartbeat.write().map_err(|e| crate::outcome::of(&e))?;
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
        if let Some(why) = checks.update(
            crate::figures::now_secs(),
            Instant::now(),
            &mut self.check_result,
        ) {
            return emit(&problem("full_check_failed", why));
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
        if let Err(e) = self.heartbeat.left_for_new_core(crate::figures::now_secs()) {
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
                let why = format!("the evaluator of events could not be started: {e}");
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
        let why = "the evaluator of events has not advanced: lines of the event level's log may be left unread";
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
                if let Some(checks) = &mut self.checks {
                    let lost = (read.level.as_ref())
                        .filter(|l| l.state == crate::events::RUNNING)
                        .map(|l| l.lost_since_check());
                    checks.soon(lost, crate::figures::now_secs(), Instant::now());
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
                    Mark::Report(what, Some(&detail)),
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
                        Mark::Report(what, None),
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
            json!({ "places": self.places, "cannot_see": CANNOT_SEE }),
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
    let report = crate::sample_held(tx, path, input, signers)?;
    // The sample's `detect` was the last write of this transaction.
    Ok(Some((report, findings::open_count(tx)?)))
}

enum Mark<'a> {
    Restart,
    Report(&'a str, Option<&'a str>),
}

/// Under the run lock, discard failures of an earlier watcher, or record the latest result
/// for one kind of work. A failure is dated no earlier than this watcher started, even after
/// a clock change. A replacement store is left untouched.
fn mark(store: &Path, store_id: &str, change: Mark<'_>, since: i64) -> Result<bool, Outcome> {
    store::write_held(store, |tx| {
        if store::id(tx)? != store_id {
            return Ok(false);
        }
        match change {
            Mark::Restart => tx.execute("DELETE FROM watcher_failed WHERE at >= ?1", [since])?,
            Mark::Report(what, Some(detail)) => tx.execute(
                "INSERT INTO watcher_failed (what, at, detail) VALUES (?1, ?2, ?3)
                 ON CONFLICT (what) DO UPDATE SET at = excluded.at, detail = excluded.detail",
                params![what, crate::figures::now_secs().max(since), detail],
            )?,
            Mark::Report(what, None) => {
                tx.execute("DELETE FROM watcher_failed WHERE what = ?1", [what])?
            }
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
    crate::progress::mark(crate::progress::Place::Step);
    let (at, run_id) = crate::covered::stamped_run(store::WATCH_RUN);
    let mut conn = store::open(&args.store)?;
    let tx = conn.transaction()?;
    if store::id(&tx)? != store_id {
        return Ok(None);
    }
    store::put_entity(&tx, &machine)?;
    let mut run = crate::check::Run {
        tx: &tx,
        home: folder,
        run_id: &run_id,
        at,
        machine: &machine,
        settle: Default::default(),
    };
    // Settle only the places read here. Cron and trust settings wait for full checks.
    let places = reader_args(args);
    let (mut rows, mut opened) =
        crate::check::watch_places(&mut run, &places, &found, only, None, parsed, None)?;
    crate::progress::mark(crate::progress::Place::Step);
    opened += crate::check::settled(&mut run, &mut rows)?;
    crate::progress::mark(crate::progress::Place::Step);
    // What needs a look after it: `settled` ended with the reading's last `detect`.
    let needs = findings::open_count(&tx)?;
    crate::progress::mark(crate::progress::Place::Step);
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
    // Nothing can mark inside the commit: SQLite moves the log into the store there and waits
    // for the disk once, 3.7 s for a store of 1 GiB in a guest of 4 processors under load.
    crate::progress::mark(crate::progress::Place::Commit);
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

/// What `watch_places` takes from the run's arguments: the home folder and the system root.
fn reader_args(args: &WatchArgs) -> crate::check::Args {
    crate::check::Args {
        store: args.store.clone(),
        machine: String::new(),
        brew: None,
        brew_input: None,
        servers_input: None,
        home: args.home.clone(),
        checkouts_root: None,
        sessions_root: None,
        tailscale: None,
        dscl: None,
        crontab: None,
        security: None,
        threats_input: None,
        osv_crates_input: None,
        osv_npm_input: None,
        osv_pypi_input: None,
        osv_go_input: None,
        curl: None,
        system_root: args.system_root.clone(),
        indicators: None,
        form: crate::answer::Form::Text,
        #[cfg(debug_assertions)]
        test_gate: None,
    }
}

fn place_problem(place: &Path, why: &str) -> Value {
    line(
        "problem",
        json!({ "code": "place_not_watched", "detail_text": watcher::place_said(place, why) }),
    )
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

/// What the status says of the watcher on a store, as `seen` tells it.
#[derive(Clone, Debug, PartialEq)]
pub enum Seen {
    /// A watcher watches the store live.
    Live,
    /// A watcher holds the store and has not completed its first reading.
    Starting,
    /// A watcher holds the store and these kinds of what it does failed.
    Failing(Vec<String>),
    /// The latest watcher left for a new core, within `watcher::RESTARTING_FOR`, and none holds
    /// the store.
    Restarting,
    /// No watcher holds the store.
    Absent,
}

impl Seen {
    /// Whether a watcher is there and working: it holds the store and its heartbeat is fresh
    /// (`Lock::responsive`), whether or not its first check is done or something failed since.
    pub fn started(&self) -> bool {
        matches!(self, Seen::Live | Seen::Starting | Seen::Failing(_))
    }

    /// What the status says of it, in the core's words.
    pub fn words(&self) -> String {
        match self {
            Seen::Live => "live".to_string(),
            Seen::Starting => watcher::STARTING_WORDS.to_string(),
            Seen::Failing(failed) => {
                let words: Vec<&str> = failed.iter().map(|f| watcher::failed_words(f)).collect();
                watcher::failing_words(&words)
            }
            Seen::Restarting => watcher::RESTARTING_WORDS.to_string(),
            Seen::Absent => "no watcher runs on the store now".to_string(),
        }
    }
}

/// What the status would say now of the watcher on `store`, by the liveness it uses
/// (`ThisMac.live`). `None` when that cannot be told: the store's folder or, for a watcher that is
/// ready, the store cannot be read.
pub fn seen(store: &Path) -> Option<Seen> {
    let lock = Lock::read(&store::home(store));
    if !lock.known() {
        return None;
    }
    Some(match lock.responsive() {
        None => match lock.restarting_since(crate::figures::now_secs()) {
            Some(_) => Seen::Restarting,
            None => Seen::Absent,
        },
        Some((_, LockState::Starting)) => Seen::Starting,
        // Ready, places left unwatched or a failure the store did not take, which
        // `watcher::failures` gives as one of `PLACES` or `STORE`.
        Some(_) => {
            let conn = store::open_read_only(store).ok()?;
            let failed = watcher::failures(&conn, &lock).ok()?;
            match lock.live(&failed) {
                true => Seen::Live,
                false => Seen::Failing(failed.into_iter().map(|f| f.what).collect()),
            }
        }
    })
}
