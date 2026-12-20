//! The evaluator: the watcher's reader of the event log, a thread of its own with its own
//! connection to the store, so that a reading of watched places or a sample of processes never
//! stands between a line of the log and its evaluation.
//!
//! It is woken by `kqueue` (`EVFILT_VNODE`, through `libc`) on the log's folder, for a file made
//! or deleted, and on the file the collector writes now, for a line written, and by a recovery
//! tick (`TICK`) behind them. It registers for a file before it reads that file to its end, so a
//! line written between its read and its wait wakes it. On a wake of the file it reads on in
//! that file; on a wake of the folder, a file gone or the tick, it looks at the whole log again.
//! Each whole line is parsed once and every rule of its kind evaluated on it (`events::Reader`).
//!
//! What it read is written in one transaction (`events::Reader::write`): a row of the record for
//! every match and every start a rule could not judge, how far the log was read, the counts, and
//! for a rule that raises a finding, the finding with its evidence and journal entry. A match is
//! written at once, and under matches that keep coming, writes are grouped by `GROUP` (50 ms). A
//! start a rule could not judge does not trigger that write: it goes with the next write and at
//! the latest about once a second (`IDLE`), with how far the log was read when nothing matched,
//! and nothing is written while nothing is read. Every `--events-every` the write also
//! concludes: the level's state, what the collector said, whether file events are collected, and
//! the coverage. When asked to stop while it still holds what it read, it makes one last write,
//! tried once under the run lock, so what it read is not dropped if the log is removed before the
//! next reading. It is the write the loop owed, with the stamp of the turn that read. It says
//! nothing of the level's state (it is not made while the store holds no conclusion of the level,
//! after a look that failed, or after one that found no collector, each of which is the next
//! reader's to say), and nothing of how current the evaluator is: which evaluator wrote last,
//! whether it was at the end of the log and when stay as the loop's last write left them.
//!
//! Each write takes the run lock, as every writer of the store does, and opens the store under
//! it, so nothing is written outside the run lock and a store put in place of another under it
//! is the one written to, checked as every open checks it. A full check holds the store in one
//! transaction for its whole length, so waiting for its run lock costs nothing more than waiting
//! for SQLite's write lock would. While it waits it does not advance, and the watcher's loop,
//! which asks `stalled`, says so. A transaction that finds the store's frontier moved since it
//! read, by a full check's reading, writes nothing, takes the store's frontier and reads again,
//! so no line is judged twice or skipped.
//!
//! Each start of the thread is a new evaluator, by a random number (`Evaluator::id`), which every
//! write records with whether it has read every whole line it listed since that start and when it
//! wrote, and which the watcher's lock file names: `immunity matches` says the evaluator is
//! current only from these, never from the times of the log's files.
//!
//! What the watcher prints and records stays in its main thread: the evaluator tells it, through
//! a channel, a reading that failed or succeeded after one that did, that it has caught up with
//! the log once after its start, and what each conclusion took.

use crate::events::{self, BATCH_BUDGET};
use crate::store;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How often the evaluator looks at the log with no wake: it bounds how late a line is known when
/// a wake is lost, as a file made in the moment between a look and a registration, and the
/// promise for an event is one to two seconds. A look at a log that did not grow is a listing of
/// its folder.
pub const TICK: Duration = Duration::from_secs(1);
/// The longest wait between retries when opening or writing the store keeps failing: doubles
/// from `TICK` (1 s, 2 s, 4 s, 8 s, 16 s, 32 s) up to one minute. Once a minute keeps a full or
/// broken Mac quiet instead of retrying on every arriving event, matches the watcher's own minute
/// cadence (`watcher::ALIVE`), and recovers within a minute once space or write access returns. The
/// event log is trimmed by size as well as age (by a job that runs every minute), so a line
/// can be trimmed before a waiting evaluator reads it; the core counts that as a loss.
const RETRY_MAX: Duration = Duration::from_secs(60);
/// How long matches that keep coming are gathered before they are written. The first match of a
/// quiet spell is written at once. A match that follows another within 50 ms is known up to 50 ms
/// later, in return for at most about 20 writes a second while matches keep coming. Measured on
/// the stand, a write costs about 2 ms (two opens of the store with their checks, the commit and
/// the close); at 5 ms, 500 matches a second made the evaluator commit about 100 times a second.
const GROUP: Duration = Duration::from_millis(50);
/// How long lines that matched nothing, or rows a rule could not judge, wait before they are
/// written: an idle Mac is not made to write at every line.
const IDLE: Duration = Duration::from_secs(1);
/// How long a write waits for SQLite's write lock under the run lock, before it lets go of the
/// run lock for as long again and tries anew. No writer of Immunity Core holds the store without
/// the run lock, only a tool outside it can, for as long as it likes: a command meanwhile gets
/// the run lock between two tries, and the evaluator is behind, and says so, until it writes.
const BUSY: Duration = Duration::from_millis(100);

/// What the evaluator tells the watcher's loop.
pub enum Said {
    /// A reading failed, with why; `None` when one succeeded.
    Marked(Option<String>),
    /// It has read every whole line it listed, the first time since it started.
    CaughtUp,
    /// A conclusion, every `--events-every`, boxed: the level it carries is large.
    Concluded(Box<Read>),
}

/// What one conclusion of the evaluator came to: the program starts read since the conclusion
/// before, whether it changed the level's state, the level as it left it, when, and whether
/// whole lines of the log were left that it has not read yet.
pub struct Read {
    pub starts: i64,
    pub changed: bool,
    pub level: Option<events::Level>,
    pub at: i64,
    pub behind: bool,
}

/// What the evaluator and the watcher's loop share: whether it is to stop, when it last
/// advanced (it wrote, or found nothing left to write), since when it waits for the run lock and
/// since when it finds the store held, `0` when it does not, each in milliseconds since it started, plus one.
struct Shared {
    stop: AtomicBool,
    stopping: Mutex<bool>,
    wake: Condvar,
    store_replaced: AtomicBool,
    advanced: AtomicU64,
    waiting: AtomicU64,
    /// Since when, under the run lock, it finds the store held by a writer outside Immunity Core.
    held: AtomicU64,
    started: Instant,
    #[cfg(test)]
    attempts: AtomicU64,
    #[cfg(test)]
    turns: AtomicU64,
    /// Writes attempted while a match waited and its group had ended, for the tests. A write
    /// with this false is the idle one or a conclusion.
    #[cfg(test)]
    for_a_match: AtomicU64,
    /// When set by a test, asks for a stop as soon as the evaluator holds back its first pass.
    #[cfg(test)]
    stop_on_hold_back: AtomicBool,
}

impl Shared {
    fn new() -> Arc<Shared> {
        Arc::new(Shared {
            stop: AtomicBool::new(false),
            stopping: Mutex::new(false),
            wake: Condvar::new(),
            store_replaced: AtomicBool::new(false),
            advanced: AtomicU64::new(1),
            waiting: AtomicU64::new(0),
            held: AtomicU64::new(0),
            started: Instant::now(),
            #[cfg(test)]
            attempts: AtomicU64::new(0),
            #[cfg(test)]
            turns: AtomicU64::new(0),
            #[cfg(test)]
            for_a_match: AtomicU64::new(0),
            #[cfg(test)]
            stop_on_hold_back: AtomicBool::new(false),
        })
    }
    fn now(&self) -> u64 {
        self.started.elapsed().as_millis() as u64 + 1
    }

    fn advance(&self) {
        self.advanced.store(self.now(), Ordering::SeqCst);
    }

    fn since(&self, at: &AtomicU64) -> Option<Duration> {
        let at = at.load(Ordering::SeqCst);
        (at > 0).then(|| Duration::from_millis(self.now().saturating_sub(at)))
    }

    fn request_stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let mut stopped = self.stopping.lock().unwrap_or_else(PoisonError::into_inner);
        *stopped = true;
        self.wake.notify_all();
    }

    /// Waits for `delay` without letting file-system events cut it short; a stop ends it at once.
    /// Returns `true` when stopped.
    fn sleep_or_stop(&self, delay: Duration) -> bool {
        let deadline = Instant::now() + delay;
        let mut stopped = self.stopping.lock().unwrap_or_else(PoisonError::into_inner);
        while !*stopped {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            let (guard, _) = self
                .wake
                .wait_timeout(stopped, left)
                .unwrap_or_else(PoisonError::into_inner);
            stopped = guard;
        }
        true
    }
}

/// Retry delay after `failures` consecutive failures (0 for the first): doubles from `base` up
/// to `max`.
fn retry_delay(failures: u32, base: Duration, max: Duration) -> Duration {
    let mut delay = base.min(max);
    for _ in 0..failures {
        if delay >= max {
            return max;
        }
        delay = delay.saturating_mul(2).min(max);
    }
    delay
}

/// The evaluator's thread, for the watcher's loop.
pub struct Evaluator {
    handle: Option<JoinHandle<()>>,
    shared: Arc<Shared>,
    id: i64,
}

impl Evaluator {
    /// Starts the evaluator of the log under `root` into the store at `store`, concluding every
    /// `every`. `tell` is how it tells the watcher's loop.
    pub fn start(
        store: PathBuf,
        store_id: String,
        root: PathBuf,
        every: Duration,
        tell: impl Fn(Said) -> bool + Send + 'static,
    ) -> std::io::Result<Evaluator> {
        Evaluator::start_with(store, store_id, root, every, GROUP, tell)
    }

    fn start_with(
        store: PathBuf,
        store_id: String,
        root: PathBuf,
        every: Duration,
        group: Duration,
        tell: impl Fn(Said) -> bool + Send + 'static,
    ) -> std::io::Result<Evaluator> {
        Evaluator::spawn(store, store_id, root, every, group, Shared::new(), tell)
    }

    fn spawn(
        store: PathBuf,
        store_id: String,
        root: PathBuf,
        every: Duration,
        group: Duration,
        shared: Arc<Shared>,
        tell: impl Fn(Said) -> bool + Send + 'static,
    ) -> std::io::Result<Evaluator> {
        let theirs = shared.clone();
        let mut bytes = [0u8; 8];
        // SAFETY: arc4random_buf(3) fills exactly the bytes it is given and cannot fail.
        unsafe { libc::arc4random_buf(bytes.as_mut_ptr().cast(), bytes.len()) };
        // A number the store keeps as an integer: 63 bits, never negative.
        let id = (u64::from_ne_bytes(bytes) >> 1) as i64;
        let handle = std::thread::Builder::new()
            .name("evaluator".into())
            .spawn(move || run(&store, &store_id, &root, every, group, id, &theirs, &tell))?;
        Ok(Evaluator {
            handle: Some(handle),
            shared,
            id,
        })
    }

    /// Whether the evaluator saw another store's id at the store's path and stopped without
    /// writing into it.
    pub fn store_replaced(&self) -> bool {
        self.shared.store_replaced.load(Ordering::SeqCst)
    }

    /// Which evaluator it is: random, new at each start, and recorded by each of its writes.
    pub fn id(&self) -> i64 {
        self.id
    }

    /// Whether it stalled: it has not advanced for three conclusions (`every`), or while it
    /// waits for the run lock, for longer than a full check may take (`watcher::CHECK_LIMIT`),
    /// which holds that lock for as long as it runs.
    pub fn stalled(&self, every: Duration) -> bool {
        let s = &self.shared;
        match s.since(&s.waiting) {
            Some(waited) => waited >= crate::watcher::CHECK_LIMIT,
            None => s
                .since(&s.advanced)
                .is_some_and(|d| d > every * crate::watcher::STALLED_AFTER),
        }
    }

    /// Whether a writer outside Immunity Core has held the store for two conclusions (`every`):
    /// the store does not take what it reads, as two readings in a row that met a busy store.
    pub fn held(&self, every: Duration) -> bool {
        let s = &self.shared;
        s.since(&s.held).is_some_and(|d| d >= every * 2)
    }

    /// Whether its thread has ended.
    pub fn finished(&self) -> bool {
        self.handle.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Asks it to stop and waits for it: it stops between two transactions, at its next wake
    /// (within `TICK`), after at most one last write of what it had read and not yet written,
    /// which says nothing of the level's state (`events::Reader::silent_on_the_level`) and is tried once.
    /// That try waits once for the run lock (`store::LOCK_WAIT`) and opens the store once. A stop that
    /// comes while a write of the loop waits for the run lock ends that wait first, so two such
    /// waits are the most, and a store held by a tool outside Immunity Core can make the open
    /// wait as it can for any write.
    pub fn stop(&mut self) {
        self.shared.request_stop();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for Evaluator {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The evaluator's loop, until it is asked to stop or `tell` says nobody listens.
#[allow(clippy::too_many_arguments)]
fn run(
    store: &Path,
    store_id: &str,
    root: &Path,
    every: Duration,
    group: Duration,
    id: i64,
    shared: &Shared,
    tell: &dyn Fn(Said) -> bool,
) {
    let mut failing: Option<String> = None;
    let mut say = |failed: Option<String>| -> bool {
        let changed = failed != failing;
        failing = failed.clone();
        !changed || tell(Said::Marked(failed))
    };
    let Ok(kq) = Kqueue::new() else {
        say(Some("the evaluator could not make a kqueue".into()));
        return;
    };
    // A store that cannot be opened is a failed reading, retried on a growing delay.
    let mut failures = 0u32;
    let mut reader = loop {
        if shared.stop.load(Ordering::SeqCst) {
            return;
        }
        match open(store, root) {
            Ok(opened) => break opened,
            Err(why) => {
                if !say(Some(why)) {
                    return;
                }
                let delay = retry_delay(failures, TICK, RETRY_MAX);
                failures = failures.saturating_add(1);
                if shared.sleep_or_stop(delay) {
                    return;
                }
            }
        }
    };
    failures = 0;
    reader.by_evaluator(id);
    let mut watch = Watched::default();
    let mut look = true;
    let mut caught_up = false;
    let mut last_write = Instant::now();
    let mut last_match: Option<Instant> = None;
    let mut last_conclusion: Option<Instant> = None;
    let (mut starts, mut state) = (0, None);
    // The time and the run of the loop's last turn: what a write of that turn is stamped with,
    // the last write at a stop too.
    let mut stamp = crate::covered::stamped_run(events::RUN_PREFIX);
    while !shared.stop.load(Ordering::SeqCst) {
        stamp = crate::covered::stamped_run(events::RUN_PREFIX);
        let (now, run_id) = (stamp.0, stamp.1.clone());
        let due = last_conclusion.is_none_or(|t| t.elapsed() >= every);
        // A conclusion rests on a look at the whole log, and lines left by a budget are read on
        // in the order of the files, from a look.
        if look || due || reader.more() {
            reader.relist(now, BATCH_BUDGET, |dir, file| {
                watch.register(&kq, dir, file)
            });
            look = false;
        } else if reader.read_on(now, BATCH_BUDGET) {
            look = true;
            continue;
        }
        // A pass concludes once it reached the end of the log: one that stopped at its budget
        // writes what it read and reads on, and concludes when it is through.
        let conclude = due && !reader.more();
        let matched = reader.matched() > 0 && last_match.is_none_or(|t| t.elapsed() >= group);
        let idle = reader.owed() && (last_write.elapsed() >= IDLE || reader.more());
        if (matched || idle || conclude) && !reader.holds_back() {
            #[cfg(test)]
            {
                shared.attempts.fetch_add(1, Ordering::SeqCst);
                if matched {
                    shared.for_a_match.fetch_add(1, Ordering::SeqCst);
                }
            }
            let wrote = write(store, store_id, &mut reader, now, &run_id, conclude, shared);
            let (out, level) = match wrote {
                Ok(Some(written)) => {
                    failures = 0;
                    written
                }
                // Another reader read since: the store's frontier is taken and read on from.
                Ok(None) => {
                    failures = 0;
                    look = true;
                    continue;
                }
                // What was read is read again from the store's frontier once it can be written.
                Err(why) => {
                    if !say(Some(why)) {
                        return;
                    }
                    reader.forget();
                    let delay = retry_delay(failures, TICK, RETRY_MAX);
                    failures = failures.saturating_add(1);
                    if shared.sleep_or_stop(delay) {
                        return;
                    }
                    look = true;
                    continue;
                }
            };
            last_write = Instant::now();
            if out.matches > 0 {
                last_match = Some(last_write);
            }
            if !say(out.failed.clone()) {
                return;
            }
            if out.caught_up && !caught_up && out.failed.is_none() {
                caught_up = true;
                if !tell(Said::CaughtUp) {
                    return;
                }
            }
            starts += out.starts;
            if conclude {
                last_conclusion = Some(last_write);
                let changed = state != Some(out.state);
                state = Some(out.state);
                let read = Read {
                    starts,
                    changed,
                    level,
                    at: now,
                    behind: !out.caught_up,
                };
                if !tell(Said::Concluded(Box::new(read))) {
                    return;
                }
                starts = 0;
            }
        }
        if !reader.owed() || last_write.elapsed() < IDLE {
            shared.advance();
        }
        if reader.more() {
            #[cfg(test)]
            if reader.holds_back() && shared.stop_on_hold_back.load(Ordering::SeqCst) {
                shared.request_stop();
            }
            continue;
        }
        // Wake for the group of matches, the idle write or the conclusion, whichever is first.
        let mut wait = TICK;
        if reader.matched() > 0 {
            wait = wait.min(group.saturating_sub(last_match.map_or(group, |t| t.elapsed())));
        }
        if reader.owed() {
            wait = wait.min(IDLE.saturating_sub(last_write.elapsed()));
        }
        if let Some(t) = last_conclusion {
            wait = wait.min(every.saturating_sub(t.elapsed()));
        }
        #[cfg(test)]
        shared.turns.fetch_add(1, Ordering::SeqCst);
        match kq.wait(wait) {
            Woken::Nothing => look |= reader.matched() == 0 && !reader.owed(),
            Woken::File => {}
            Woken::Folder => look = true,
        }
    }
    // The last write is the write the loop owed for what it read, made one turn early: it
    // records the matches and the rows not judged, moves the frontier, and lets go of a file a
    // look saw leave, as any write does. It says nothing of the level's state. A first
    // conclusion, a look that failed and a collector not found are left to the next reader, which
    // looks again: a collector missing for the moment of an upgrade is not written as removed by
    // a watcher on its way out.
    if !shared.store_replaced.load(Ordering::SeqCst)
        && reader.owed()
        && reader.silent_on_the_level()
    {
        #[cfg(test)]
        shared.attempts.fetch_add(1, Ordering::SeqCst);
        // Stamped as the turn that read it was, and with the evaluator's own state left as the
        // loop's last write put it (`Reader::leaving`): an evaluator on its way out does not say
        // it is at the end of the log, so `immunity status` and `immunity matches` answer of it
        // what they would have with no last write.
        reader.leaving();
        write_once(store, store_id, &mut reader, stamp.0, &stamp.1, shared);
    }
}

/// A reader of the log under `root` from where the store's frontier stands.
fn open(store: &Path, root: &Path) -> Result<events::Reader, String> {
    let conn = connect(store).map_err(|o| o.to_string())?;
    events::Reader::load(&conn, root).map_err(|e| e.to_string())
}

/// The store opened and checked against its schema, as every open of it is (`store::open`): a
/// store removed, put in place of another or emptied of its schema is refused and never made.
fn connect(store: &Path) -> Result<rusqlite::Connection, crate::outcome::Outcome> {
    let conn = store::open(store)?;
    conn.busy_timeout(BUSY)
        .map_err(crate::outcome::Outcome::from)?;
    Ok(conn)
}

type Wrote = Result<Option<(events::Outcome, Option<events::Level>)>, String>;

/// Result of one attempt to write under the run lock.
enum Attempt {
    /// Committed, frontier moved, store replaced, or failed; boxed: `events::Level` is large.
    Done(Box<Wrote>),
    /// The run lock was held for `store::LOCK_WAIT`.
    LockHeld,
    /// Under the run lock, the store was busy or skipped.
    StoreBusy,
}

/// One attempt to write what `reader` read, in one transaction under the run lock: one wait for
/// `store::LOCK_WAIT`, one open of the store, one check of `store_id`, then `written`.
fn try_write(
    store: &Path,
    store_id: &str,
    reader: &mut events::Reader,
    now: i64,
    run_id: &str,
    conclude: bool,
    shared: &Shared,
) -> Attempt {
    let _lock = match store::lock_run(store) {
        Ok(Some(lock)) => lock,
        Ok(None) => return Attempt::LockHeld,
        Err(e) => return Attempt::Done(Box::new(Err(format!("the run lock: {e}")))),
    };
    // Held by a tool outside Immunity Core, at the open, which seeds the vocabulary, or at
    // the transaction: the run lock is let go of for a while.
    match connect(store) {
        Ok(mut conn) => match conn.transaction() {
            Ok(tx) => {
                // The wait is over and that is progress: without the mark, a write that waited
                // behind a full check for longer than three conclusions would read as stalled
                // from here until its turn ends.
                shared.advance();
                shared.waiting.store(0, Ordering::SeqCst);
                shared.held.store(0, Ordering::SeqCst);
                match store::id(&tx) {
                    Ok(id) if id != store_id => {
                        shared.store_replaced.store(true, Ordering::SeqCst);
                        shared.stop.store(true, Ordering::SeqCst);
                        return Attempt::Done(Box::new(Ok(None)));
                    }
                    Ok(_) => {}
                    Err(e) => return Attempt::Done(Box::new(Err(e.to_string()))),
                }
                Attempt::Done(Box::new(
                    written(tx, reader, now, run_id, conclude).map_err(|e| e.to_string()),
                ))
            }
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::DatabaseBusy =>
            {
                Attempt::StoreBusy
            }
            Err(e) => Attempt::Done(Box::new(Err(e.to_string()))),
        },
        Err(o) if o.kind == crate::outcome::Kind::Skip => Attempt::StoreBusy,
        Err(o) => Attempt::Done(Box::new(Err(o.to_string()))),
    }
}

/// Writes what `reader` read, in one transaction under the run lock, waited for in turns of
/// `store::LOCK_WAIT` for as long as it takes: a full check holds it, and the store, for its
/// whole length. The store is opened again for each write, under the lock, so a store put in
/// place of the one it read is the one it writes to, and checked. `None` when the store's
/// frontier moved since the reader began from it, which it then takes, or when the evaluator is
/// to stop. With `conclude`, also the level as the write left it.
fn write(
    store: &Path,
    store_id: &str,
    reader: &mut events::Reader,
    now: i64,
    run_id: &str,
    conclude: bool,
    shared: &Shared,
) -> Wrote {
    let _ = shared
        .waiting
        .compare_exchange(0, shared.now(), Ordering::SeqCst, Ordering::SeqCst);
    let wrote = loop {
        if shared.stop.load(Ordering::SeqCst) {
            break Ok(None);
        }
        match try_write(store, store_id, reader, now, run_id, conclude, shared) {
            Attempt::Done(res) => break *res,
            Attempt::LockHeld => continue,
            Attempt::StoreBusy => {
                let _ = shared.held.compare_exchange(
                    0,
                    shared.now(),
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                );
                std::thread::sleep(BUSY);
            }
        }
    };
    shared.waiting.store(0, Ordering::SeqCst);
    if wrote.is_err() {
        shared.held.store(0, Ordering::SeqCst);
    }
    wrote
}

/// The last write of an evaluator that is stopping, of a reader whose write says nothing of the
/// level's state: one wait for the run lock (`store::LOCK_WAIT`), one open of the store, one transaction
/// checked against `store_id`, never retried. Leaves `waiting` and `held` at 0.
fn write_once(
    store: &Path,
    store_id: &str,
    reader: &mut events::Reader,
    now: i64,
    run_id: &str,
    shared: &Shared,
) {
    let _ = try_write(store, store_id, reader, now, run_id, false, shared);
    shared.waiting.store(0, Ordering::SeqCst);
    shared.held.store(0, Ordering::SeqCst);
}

/// `write` in `tx`, under the run lock: committed and taken as the frontier, or, when the
/// store's frontier moved, rolled back and the store's frontier taken. The Mac it writes about is
/// the one the store in hand names, read in the transaction, so a store put in place of another
/// is written about its own Mac.
fn written(
    tx: rusqlite::Transaction,
    reader: &mut events::Reader,
    now: i64,
    run_id: &str,
    conclude: bool,
) -> rusqlite::Result<Option<(events::Outcome, Option<events::Level>)>> {
    let machine = &crate::this_machine_or_named(&tx)?;
    store::put_entity(&tx, machine)?;
    let Some(out) = reader.write(&tx, run_id, machine, now, conclude)? else {
        reader.reload(&tx)?;
        return Ok(None);
    };
    let level = match conclude {
        true => events::level(&tx, now)?,
        false => None,
    };
    tx.commit()?;
    reader.wrote();
    Ok(Some((out, level)))
}

/// What woke the evaluator.
enum Woken {
    Nothing,
    File,
    Folder,
}

/// A kqueue, closed when dropped.
struct Kqueue(OwnedFd);

impl Kqueue {
    fn new() -> std::io::Result<Kqueue> {
        // SAFETY: kqueue(2) takes nothing; a descriptor it returns is ours to own.
        let fd = unsafe { libc::kqueue() };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is a descriptor just made and owned by nothing else.
        Ok(Kqueue(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// Asks to be woken when `fd` changes as `fflags` says, until it is closed. A file's
    /// registration is `marked`, so a wake tells it from the folder's (`wait`).
    fn add(&self, fd: &OwnedFd, fflags: u32, marked: bool) -> std::io::Result<()> {
        let change = libc::kevent {
            ident: fd.as_raw_fd() as usize,
            filter: libc::EVFILT_VNODE,
            flags: libc::EV_ADD | libc::EV_CLEAR,
            fflags,
            data: 0,
            udata: match marked {
                true => std::ptr::NonNull::<libc::c_void>::dangling().as_ptr(),
                false => std::ptr::null_mut(),
            },
        };
        // SAFETY: one change from a live structure, no events asked back; the mark is never read
        // through.
        let r = unsafe {
            libc::kevent(
                self.0.as_raw_fd(),
                &change,
                1,
                std::ptr::null_mut(),
                0,
                std::ptr::null(),
            )
        };
        if r < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Waits up to `timeout` for a wake.
    fn wait(&self, timeout: Duration) -> Woken {
        let ts = libc::timespec {
            tv_sec: timeout.as_secs() as libc::time_t,
            tv_nsec: timeout.subsec_nanos() as libc::c_long,
        };
        // SAFETY: a zeroed kevent is a valid value of a plain C structure.
        let mut events: [libc::kevent; 4] = unsafe { std::mem::zeroed() };
        // SAFETY: the buffer holds as many events as it says, and both outlive the call.
        let n = unsafe {
            libc::kevent(
                self.0.as_raw_fd(),
                std::ptr::null(),
                0,
                events.as_mut_ptr(),
                events.len() as libc::c_int,
                &ts,
            )
        };
        let fired = &events[..n.max(0) as usize];
        let gone = libc::NOTE_DELETE | libc::NOTE_RENAME;
        if fired
            .iter()
            .any(|e| e.udata.is_null() || e.fflags & gone != 0)
        {
            // The folder, or the file written now gone: a look at the whole log.
            return Woken::Folder;
        }
        match fired.is_empty() {
            true => Woken::Nothing,
            false => Woken::File,
        }
    }
}

/// What the evaluator is registered for: the log's folder and the file the collector writes
/// now, each by a descriptor opened only for events (`O_EVTONLY`), which keeps no volume busy.
#[derive(Default)]
struct Watched {
    folder: Option<OwnedFd>,
    file: Option<(String, OwnedFd)>,
}

impl Watched {
    /// Registers for the folder `dir` and for `file` in it, the file the collector writes now,
    /// as a look found them, before it reads them. A file that cannot be registered for is read
    /// at the tick.
    fn register(&mut self, kq: &Kqueue, dir: &Path, file: Option<&str>) {
        if self.folder.is_none()
            && let Some(fd) = evtonly(dir)
            && kq.add(&fd, libc::NOTE_WRITE, false).is_ok()
        {
            self.folder = Some(fd);
        }
        let same = matches!((&self.file, file), (Some((was, _)), Some(now)) if was == now);
        if same {
            return;
        }
        self.file = file.and_then(|name| {
            let fd = evtonly(&dir.join(name))?;
            let wanted =
                libc::NOTE_WRITE | libc::NOTE_EXTEND | libc::NOTE_DELETE | libc::NOTE_RENAME;
            kq.add(&fd, wanted, true).ok()?;
            Some((name.to_string(), fd))
        });
    }
}

/// A descriptor of `path` opened only to be told of its changes.
fn evtonly(path: &Path) -> Option<OwnedFd> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: the path ends in NUL and outlives the call; a descriptor returned is ours.
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_EVTONLY) };
    // SAFETY: `fd` is a descriptor just opened and owned by nothing else.
    (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    /// A program start the rule of high level that a search for passwords matches. Its parent is
    /// launchd, by its token: a start without a parent token leaves a sequence keyed by the parent
    /// not judged, which would be a row of its own.
    const HIGH: &str = r#"{"schema_version":1,"version":7,"seq_num":1,"global_seq_num":1,"time":"2026-10-04T00:00:02.000002Z","process":{"executable":{"path":"/bin/zsh"}},"event":{"exec":{"args":["grep","-r","password","."],"cwd":{"path":"/Users/example"},"target":{"executable":{"path":"/usr/bin/grep"},"audit_token":{"pid":402,"euid":501},"parent_audit_token":{"pid":1,"pidversion":1},"ppid":1,"signing_id":"com.apple.grep","team_id":null,"is_platform_binary":true}}}}"#;
    /// A program start whose parent is not in the log: rules that read the parent cannot judge it,
    /// leaving rows with `not_judged` set and matching no rule.
    const NOT_JUDGED: &str = r#"{"schema_version":1,"version":10,"seq_num":1,"global_seq_num":1,"time":"2026-10-04T00:00:02.000002Z","process":{"executable":{"path":"/bin/zsh"},"audit_token":{"pid":402,"euid":501,"pidversion":9402},"start_time":"2026-10-04T00:00:01.900000Z"},"event":{"exec":{"args":["true"],"cwd":{"path":"/Users/example"},"target":{"executable":{"path":"/usr/bin/true"},"audit_token":{"pid":402,"euid":501,"pidversion":9403},"start_time":"2026-10-04T00:00:01.900000Z","parent_audit_token":{"pid":300,"euid":501,"pidversion":9000},"ppid":300,"signing_id":"com.apple.true","team_id":null,"is_platform_binary":true,"codesigning_flags":570522385}}}}"#;
    const NAME: &str = "exec-20261004T000013-20261004T000000.jsonl";

    /// A store that knows its Mac, and a system root with the collector and an empty log file.
    fn scene(tag: &str) -> (crate::common::Scratch, PathBuf, PathBuf) {
        let dir = crate::common::Scratch::new(tag);
        let root = dir.join("root");
        std::fs::create_dir_all(root.join(events::LOG)).unwrap();
        std::fs::create_dir_all(root.join(events::PLIST).parent().unwrap()).unwrap();
        for list in [events::PLIST, events::FILTER_PLIST] {
            std::fs::write(root.join(list), "<plist/>").unwrap();
        }
        std::fs::write(root.join(events::LOG).join(NAME), "").unwrap();
        let store = dir.join("store.db");
        let conn = store::open_or_make(&store).unwrap();
        let mac = "INSERT INTO meta (key, value) VALUES ('machine', 'machine:mac'), ('machine_name', 'mac')";
        conn.execute_batch(mac).unwrap();
        (dir, root, store)
    }

    fn append(root: &Path, line: &str) {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(root.join(events::LOG).join(NAME))
            .unwrap();
        writeln!(f, "{line}").unwrap();
    }

    fn rows(store: &Path) -> i64 {
        let conn = store::open_read_only(store).unwrap();
        conn.query_row("SELECT COUNT(*) FROM rule_line", [], |r| r.get(0))
            .unwrap()
    }

    fn match_rows(store: &Path) -> i64 {
        let conn = store::open_read_only(store).unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM rule_line WHERE not_judged IS NULL",
            [],
            |r| r.get(0),
        )
        .unwrap()
    }

    fn not_judged_rows(store: &Path) -> i64 {
        let conn = store::open_read_only(store).unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM rule_line WHERE not_judged IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .unwrap()
    }

    fn with_seq(line: &str, seq: u64) -> String {
        line.replace("_num\":1,", &format!("_num\":{seq},"))
    }

    fn wait_turn(e: &Evaluator, after: u64) {
        let t = Instant::now();
        while e.shared.turns.load(Ordering::SeqCst) <= after {
            assert!(
                t.elapsed() < TICK / 2,
                "evaluator did not finish a turn after {:?}",
                t.elapsed()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn store_id_of(store: &Path) -> String {
        store::id(&store::open_read_only(store).unwrap()).unwrap()
    }

    /// Starts an evaluator and waits for it to say it caught up.
    fn started(store: &Path, root: &Path) -> (Evaluator, mpsc::Receiver<Said>) {
        started_with_group(store, root, GROUP)
    }

    /// Starts an evaluator with a chosen match-grouping window and waits for it to catch up.
    fn started_with_group(
        store: &Path,
        root: &Path,
        group: Duration,
    ) -> (Evaluator, mpsc::Receiver<Said>) {
        let (tx, rx) = mpsc::channel();
        let e = Evaluator::start_with(
            store.to_path_buf(),
            store_id_of(store),
            root.to_path_buf(),
            Duration::from_secs(10),
            group,
            move |said| tx.send(said).is_ok(),
        )
        .unwrap();
        loop {
            match rx.recv_timeout(Duration::from_secs(10)).unwrap() {
                Said::CaughtUp => return (e, rx),
                Said::Marked(Some(why)) => panic!("{why}"),
                _ => {}
            }
        }
    }

    #[test]
    fn a_backlog_past_the_budget_is_concluded_once_it_was_read_to_its_end_and_never_part_way() {
        // A conclusion says the log was read whole: a pass that stopped at its budget writes what
        // it read and reads on, and the conclusion that follows counts every line of the backlog.
        let (dir, root, store) = scene("evaluator-backlog");
        let mut conn = store::open(&store).unwrap();
        let tx = conn.transaction().unwrap();
        store::put_entity(&tx, "machine:mac").unwrap();
        let (now, tidy) = (crate::figures::now_secs(), events::tidy_job(&root));
        events::read(&tx, "events-1", "machine:mac", &root, now, tidy).unwrap();
        tx.commit().unwrap();
        let line = HIGH.replace("password", "nothing");
        let n = events::BATCH_BUDGET as usize / line.len() + 100;
        let backlog: String = (1..=n)
            .map(|i| line.replace("_num\":1,", &format!("_num\":{i},")) + "\n")
            .collect();
        std::fs::write(root.join(events::LOG).join(NAME), backlog).unwrap();
        let (tx, rx) = mpsc::channel();
        let every = Duration::from_secs(10);
        let mut e = Evaluator::start(
            store.clone(),
            store_id_of(&store),
            root.clone(),
            every,
            move |said| tx.send(said).is_ok(),
        )
        .unwrap();
        let read = loop {
            if let Said::Concluded(read) = rx.recv_timeout(Duration::from_secs(10)).unwrap() {
                break read;
            }
        };
        assert_eq!((read.starts, read.behind), (n as i64, false));
        e.stop();
        drop(dir);
    }

    #[test]
    fn a_fresh_store_holds_back_part_way_backlog_writes_until_the_log_ends() {
        // Without a prior conclusion in the store, writing part way through a backlog past the
        // budget would record a partial conclusion before the log was read whole.
        let (dir, root, store) = scene("evaluator-holds-back");
        let quiet = HIGH.replace("password", "nothing");
        let n = events::BATCH_BUDGET as usize / quiet.len() + 100;
        let mut backlog = format!("{HIGH}\n");
        for i in 2..=n + 1 {
            backlog.push_str(&quiet.replace("_num\":1,", &format!("_num\":{i},")));
            backlog.push('\n');
        }
        backlog.push_str(&HIGH.replace("_num\":1,", &format!("_num\":{},", n + 2)));
        backlog.push('\n');
        std::fs::write(root.join(events::LOG).join(NAME), backlog).unwrap();
        let (tx, rx) = mpsc::channel();
        let every = Duration::from_secs(10);
        let mut e = Evaluator::start(
            store.clone(),
            store_id_of(&store),
            root.clone(),
            every,
            move |said| tx.send(said).is_ok(),
        )
        .unwrap();
        let read = loop {
            if let Said::Concluded(read) = rx.recv_timeout(Duration::from_secs(10)).unwrap() {
                break read;
            }
        };
        assert_eq!((read.starts, read.behind), ((n + 2) as i64, false));
        let conn = store::open_read_only(&store).unwrap();
        let writes: i64 = conn
            .query_row(
                "SELECT COUNT(DISTINCT run_id) FROM journal WHERE entry = 'matched'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(writes, 1);
        e.stop();
        drop(dir);
    }

    #[test]
    fn a_registration_made_before_a_read_is_woken_by_a_line_written_after_it() {
        // The evaluator registers for the file the collector writes, then reads it to its end,
        // then waits: a line written between the read and the wait wakes it at once, never only
        // at the tick. A file made in the folder wakes it as the folder.
        let (dir, root, _) = scene("evaluator-wake");
        let kq = Kqueue::new().unwrap();
        let mut watch = Watched::default();
        let folder = root.join(events::LOG);
        watch.register(&kq, &folder, Some(NAME));
        append(&root, HIGH);
        let t = Instant::now();
        assert!(matches!(kq.wait(Duration::from_secs(5)), Woken::File));
        assert!(t.elapsed() < Duration::from_secs(4));
        std::fs::write(
            folder.join("exec-20261004T000013-20261004T010000.jsonl"),
            "",
        )
        .unwrap();
        assert!(matches!(kq.wait(Duration::from_secs(5)), Woken::Folder));
        // Nothing written: the wait lasts its time and says so.
        assert!(matches!(kq.wait(Duration::from_millis(50)), Woken::Nothing));
        drop(dir);
    }

    #[test]
    fn a_match_is_in_the_store_within_the_promise_of_its_line_and_the_evaluator_stops_when_asked() {
        // A line is known within the tick at most; with the wake, in milliseconds, even in a log
        // whose file the collector has not written a line to yet. Asked
        // to stop, the thread ends between two transactions and is joined.
        let (dir, root, store) = scene("evaluator-match");
        let (mut e, _rx) = started(&store, &root);
        assert_eq!(rows(&store), 0);
        let t = Instant::now();
        append(&root, HIGH);
        // Half the tick: a row that waited for the tick, and not for the wake, is late.
        while rows(&store) == 0 {
            assert!(t.elapsed() < TICK / 2, "no row after {:?}", t.elapsed());
            std::thread::sleep(Duration::from_millis(5));
        }
        println!("a match recorded {:?} after its line", t.elapsed());
        let t = Instant::now();
        e.stop();
        assert!(e.finished());
        assert!(
            t.elapsed() < TICK + Duration::from_secs(1),
            "{:?}",
            t.elapsed()
        );
        drop(dir);
    }

    #[test]
    fn lines_that_match_nothing_are_written_as_read_within_about_a_second_not_at_the_conclusion() {
        // How far it read is written about once a second (`IDLE`) while lines come that match
        // nothing, so an answer does not take the evaluator for one that stalled.
        let (dir, root, store) = scene("evaluator-idle");
        let (mut e, _rx) = started(&store, &root);
        let offset = || -> i64 {
            let conn = store::open_read_only(&store).unwrap();
            conn.query_row("SELECT COALESCE(MAX(offset), 0) FROM event_file", [], |r| {
                r.get(0)
            })
            .unwrap()
        };
        let before = offset();
        append(&root, &HIGH.replace("password", "nothing"));
        let t = Instant::now();
        while offset() == before {
            assert!(
                t.elapsed() < IDLE * 3,
                "not written after {:?}",
                t.elapsed()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(rows(&store), 0);
        e.stop();
        drop(dir);
    }

    #[test]
    fn a_command_under_the_run_lock_is_never_refused_while_the_evaluator_writes() {
        // The evaluator holds the run lock for one write at a time, milliseconds each, so a
        // command waiting for it, `LOCK_WAIT` at most, is never refused while lines come.
        let (dir, root, store) = scene("evaluator-run-lock");
        let (mut e, _rx) = started(&store, &root);
        // Hold the SQLite writer until we see the evaluator take the run lock.
        // Otherwise every command could finish before the evaluator even starts.
        let writer = rusqlite::Connection::open(&store).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        append(&root, HIGH);
        let start = Instant::now();
        loop {
            let folder = std::fs::File::open(store::home(&store)).unwrap();
            match folder.try_lock_shared() {
                Err(std::fs::TryLockError::WouldBlock) => break,
                Err(err) => panic!("{err}"),
                Ok(()) => drop(folder),
            }
            assert!(
                start.elapsed() < TICK * 5,
                "the evaluator never took the run lock"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(writer);
        for n in 0..200u32 {
            append(&root, &with_seq(HIGH, u64::from(n + 2)));
            let wrote = store::write::<_, Box<dyn std::error::Error>>(
                &store,
                store::LOCK_WAIT,
                store::open,
                |tx| {
                    tx.execute(
                        "INSERT OR REPLACE INTO meta (key, value) VALUES ('example', ?1)",
                        [n],
                    )?;
                    Ok(())
                },
            );
            assert!(wrote.is_ok(), "{n}: {:?}", wrote.err());
        }
        e.stop();
        assert!(rows(&store) > 0);
        drop(dir);
    }

    #[test]
    fn the_evaluator_writes_nothing_while_another_holds_the_run_lock_and_writes_once_it_is_let_go()
    {
        // Nothing is written to the store outside the run lock: a full check, which holds it for
        // its whole length, never has a write of the evaluator inside it, so the rows a check
        // keeps are those of its own run (`store::kept_from`). Meanwhile the evaluator waits,
        // and says so.
        let (dir, root, store) = scene("evaluator-held");
        let (mut e, _rx) = started(&store, &root);
        let held = store::lock_run(&store).unwrap().unwrap();
        append(&root, HIGH);
        let t = Instant::now();
        while e.shared.since(&e.shared.waiting).is_none() {
            assert!(t.elapsed() < Duration::from_secs(5), "it never waited");
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(rows(&store), 0);
        drop(held);
        let t = Instant::now();
        while rows(&store) == 0 {
            assert!(
                t.elapsed() < store::LOCK_WAIT * 2,
                "no row after the lock was let go"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        e.stop();
        drop(dir);
    }

    #[test]
    fn a_finding_is_about_the_mac_of_the_store_written_to_also_a_store_put_in_place_of_another() {
        // The Mac a finding is about is read in the transaction that writes it: a store put in
        // place of the one the evaluator started on, of another Mac, is written about its own.
        let (dir, root, store) = scene("evaluator-swap");
        let (mut e, _rx) = started(&store, &root);
        let held = store::lock_run(&store).unwrap().unwrap();
        let fresh = dir.join("fresh.db");
        let old = rusqlite::Connection::open(&store).unwrap();
        old.execute("VACUUM INTO ?1", [fresh.to_str().unwrap()])
            .unwrap();
        let new = rusqlite::Connection::open(&fresh).unwrap();
        // `VACUUM INTO` writes a file in the rollback journal's mode.
        new.pragma_update(None, "journal_mode", "wal").unwrap();
        new.execute(
            "UPDATE meta SET value = 'machine:willow' WHERE key = 'machine'",
            [],
        )
        .unwrap();
        drop(new);
        old.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .unwrap();
        drop(old);
        std::fs::rename(&fresh, &store).unwrap();
        drop(held);
        append(&root, HIGH);
        let t = Instant::now();
        let about = || -> Option<String> {
            let conn = store::open_read_only(&store).ok()?;
            conn.query_row("SELECT about FROM finding", [], |r| r.get(0))
                .ok()
        };
        while about().is_none() {
            assert!(t.elapsed() < Duration::from_secs(5), "no finding");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(about().as_deref(), Some("machine:willow"));
        e.stop();
        drop(dir);
    }

    fn ago(d: Duration) -> Instant {
        Instant::now().checked_sub(d).unwrap()
    }

    /// An evaluator with no thread, started at `started`, that advanced `advanced` after that
    /// and has waited for the run lock since `waiting` after it, if it waits.
    fn of(started: Instant, advanced: Duration, waiting: Option<Duration>) -> Evaluator {
        let shared = Arc::new(Shared {
            stop: AtomicBool::new(false),
            stopping: Mutex::new(false),
            wake: Condvar::new(),
            store_replaced: AtomicBool::new(false),
            advanced: AtomicU64::new(advanced.as_millis() as u64 + 1),
            waiting: AtomicU64::new(waiting.map_or(0, |w| w.as_millis() as u64 + 1)),
            held: AtomicU64::new(0),
            started,
            attempts: AtomicU64::new(0),
            turns: AtomicU64::new(0),
            for_a_match: AtomicU64::new(0),
            stop_on_hold_back: AtomicBool::new(false),
        });
        Evaluator {
            handle: None,
            shared,
            id: 1,
        }
    }

    #[test]
    fn a_write_that_got_the_run_lock_after_a_long_wait_is_not_stalled() {
        // Behind a full check the evaluator waits for longer than three conclusions. Once it
        // holds the lock it has moved: the watcher, which asks every second, must not say
        // `events_stalled` while that write is under way.
        let (dir, root, store) = scene("evaluator-lock-got");
        let every = Duration::from_secs(10);
        // It last advanced 100 seconds ago and has waited for the lock since.
        let e = of(
            ago(Duration::from_secs(4000)),
            Duration::from_secs(3900),
            Some(Duration::from_secs(3900)),
        );
        let mut reader = open(&store, &root).unwrap();
        let attempt = try_write(
            &store,
            &store_id_of(&store),
            &mut reader,
            crate::figures::now_secs(),
            "events-1",
            false,
            &e.shared,
        );
        assert!(matches!(attempt, Attempt::Done(_)));
        assert!(!e.stalled(every));
        drop(dir);
    }

    #[test]
    fn an_evaluator_that_has_not_advanced_for_three_conclusions_or_waited_past_a_check_is_stalled()
    {
        let every = Duration::from_secs(10);
        let start = ago(Duration::from_secs(4000));
        // It advanced 29 seconds ago, then 31.
        assert!(!of(start, Duration::from_secs(3971), None).stalled(every));
        assert!(of(start, Duration::from_secs(3969), None).stalled(every));
        // It waits for the run lock: stalled only past the time a check may take.
        let limit = crate::watcher::CHECK_LIMIT.as_secs();
        let waiting = |s: u64| Some(Duration::from_secs(4000 - s));
        assert!(!of(start, Duration::ZERO, waiting(limit - 60)).stalled(every));
        assert!(of(start, Duration::ZERO, waiting(limit + 60)).stalled(every));
    }

    #[test]
    fn an_evaluator_stops_without_writing_when_the_store_id_changes() {
        let (dir, root, store) = scene("evaluator-new-store-id");
        let (mut e, _rx) = started(&store, &root);
        wait_turn(&e, 0);
        let attempts_before = e.shared.attempts.load(Ordering::SeqCst);
        let held = store::lock_run(&store).unwrap().unwrap();
        // Replace the store with a brand-new store that has a different store_id.
        let replacement = dir.join("replacement.db");
        let new_conn = store::open_or_make(&replacement).unwrap();
        let new_id = store::id(&new_conn).unwrap();
        drop(new_conn);
        for end in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{end}", store.display()));
            let src = format!("{}{end}", replacement.display());
            if std::path::Path::new(&src).exists() {
                std::fs::rename(&src, format!("{}{end}", store.display())).unwrap();
            }
        }
        drop(held);
        append(&root, HIGH);
        let t = Instant::now();
        while !e.store_replaced() {
            assert!(
                t.elapsed() < Duration::from_secs(5),
                "evaluator did not notice new store_id"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        e.stop();
        // Nothing was written into the new store, and the stop did not try a second write.
        assert_eq!(
            e.shared.attempts.load(Ordering::SeqCst),
            attempts_before + 1
        );
        let conn = store::open_read_only(&store).unwrap();
        assert_eq!(store::id(&conn).unwrap(), new_id);
        let findings: i64 = conn
            .query_row("SELECT COUNT(*) FROM finding", [], |r| r.get(0))
            .unwrap();
        assert_eq!(findings, 0);
        assert_eq!(rows(&store), 0);
        let files: i64 = conn
            .query_row("SELECT COUNT(*) FROM event_file", [], |r| r.get(0))
            .unwrap();
        assert_eq!(files, 0);
        drop(dir);
    }

    #[test]
    fn retry_delay_doubles_with_each_failure_up_to_the_ceiling() {
        let got: Vec<Duration> = (0..9).map(|n| retry_delay(n, TICK, RETRY_MAX)).collect();
        assert_eq!(
            got,
            [1, 2, 4, 8, 16, 32, 60, 60, 60].map(Duration::from_secs)
        );
        assert_eq!(retry_delay(u32::MAX, TICK, RETRY_MAX), RETRY_MAX);
    }

    #[test]
    fn a_failing_store_retries_on_a_growing_delay_despite_arriving_lines_stops_at_once_and_writes_once_on_recovery()
     {
        use crate::contract::v1;
        use std::os::unix::fs::PermissionsExt;

        let (dir, root, store) = scene("evaluator-backoff");
        // Seed a finished check and current feeds so `immunity status` starts calm and any change
        // to `InPart` / `Evaluator` comes solely from the evaluator falling behind.
        {
            let now = crate::figures::now_secs();
            let modified = crate::figures::iso(now);
            let mut conn = store::open(&store).unwrap();
            let tx = conn.transaction().unwrap();
            store::put_entity(&tx, "machine:mac").unwrap();
            for feed in crate::osv::FEEDS {
                tx.execute(
                    "INSERT INTO feed_reading (source, run_id, at, outcome, entries)
                     VALUES (?1, 'run-1', ?2, 'read', 1)",
                    rusqlite::params![feed.source, now],
                )
                .unwrap();
                tx.execute(
                    "INSERT INTO advisory (source, id, modified, kind, summary, severity, cvss,
                         aliases, cwe_ids, first_run, first_seen_at, written_run, written_at)
                     VALUES (?1, 'GHSA-0000-0000-0001', ?2, 'vulnerability', 'invented', 'LOW',
                         '[]', '[]', '[]', 'run-1', ?3, 'run-1', ?3)",
                    rusqlite::params![feed.source, modified, now],
                )
                .unwrap();
            }
            store::journal_note(&tx, now, "run-1", "run_started", "").unwrap();
            store::journal_note(&tx, now, "run-1", "run_finished", "").unwrap();
            tx.commit().unwrap();
        }
        let (mut e, rx) = started(&store, &root);

        // Hold a live watcher lock naming this evaluator and system root, as a running watcher
        // does, so `immunity status` and `immunity matches` judge this evaluator directly.
        let _watch_lock = store::lock_watch(&dir).unwrap().unwrap();
        std::fs::write(
            dir.join(store::WATCH_LOCK),
            format!(
                "{}\nheartbeat {} {}\nready",
                crate::figures::now_secs(),
                e.id(),
                root.display()
            ),
        )
        .unwrap();

        let base_attempts = e.shared.attempts.load(Ordering::SeqCst);

        // Make the store refuse writes while keeping read-only queries possible.
        let set_mode = |m| {
            std::fs::set_permissions(&store, std::fs::Permissions::from_mode(m)).unwrap();
        };
        set_mode(0o444);

        // Append one matching line, then keep appending quiet lines steadily while the store
        // refuses writes: arriving lines must not cut the growing retry delay short.
        let quiet = HIGH.replace("password", "nothing");
        append(&root, HIGH);
        // Wait for the first failing attempt to be reported (bounded).
        let t_fail = Instant::now();
        loop {
            assert!(
                t_fail.elapsed() < Duration::from_secs(5),
                "evaluator never reported write failure"
            );
            if matches!(
                rx.recv_timeout(Duration::from_millis(50)),
                Ok(Said::Marked(Some(_)))
            ) {
                break;
            }
        }

        let start = Instant::now();
        let mut seq = 2u64;
        while start.elapsed() < Duration::from_millis(2200) {
            append(
                &root,
                &quiet.replace("_num\":1,", &format!("_num\":{seq},")),
            );
            seq += 1;
            std::thread::sleep(Duration::from_millis(25));
        }
        // In ~2.2 s with delays of 1 s then 2 s, at most 2 (or 3 with scheduling jitter) attempts
        // can have run, even though ~80+ lines arrived in that time.
        let during_failure = e.shared.attempts.load(Ordering::SeqCst) - base_attempts;
        assert!(
            (2..=3).contains(&during_failure),
            "expected 2..=3 attempts during 2.2 s backoff, got {during_failure} with {seq} lines"
        );
        assert_eq!(rows(&store), 0);

        // While it waits on the backoff delay with unread lines, both `immunity status` and
        // `immunity matches` report the evaluator as behind (`not_advancing`), never current.
        let late = crate::figures::now_secs() + 10;
        let status = crate::status_answer(&store, &root, late).unwrap();
        let level = status.event_level.as_ref().unwrap();
        assert_eq!(
            (level.evaluator_state, level.evaluator_behind),
            (
                Some(v1::EvaluatorState::Behind as i32),
                Some(v1::BehindReason::NotAdvancing as i32)
            )
        );
        assert_eq!(status.headline, v1::Headline::InPart as i32);
        assert!(
            status
                .headline_because
                .contains(&(v1::HeadlineBecause::Evaluator as i32))
        );
        let matched = crate::matches::read_with(
            crate::sigma::Rules::shipped(),
            &crate::matches::MatchesArgs {
                store: store.clone(),
                form: crate::answer::Form::Json,
                after: None,
                limit: crate::matches::LIMIT,
                single: false,
                system_root: root.clone(),
            },
            late,
        )
        .ok()
        .unwrap();
        let evaluated = matched.evaluated.as_ref().unwrap();
        assert_eq!(
            (evaluated.state, evaluated.behind),
            (
                v1::EvaluatorState::Behind as i32,
                v1::BehindReason::NotAdvancing as i32
            )
        );

        // Restore write access: the next retry commits the pending match exactly once and resets
        // the backoff delay.
        set_mode(0o644);
        let t_recover = Instant::now();
        while rows(&store) == 0 {
            assert!(
                t_recover.elapsed() < Duration::from_secs(5),
                "match was not written after writes returned"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        // Give any in-flight work a moment and confirm the match was recorded once, not repeated.
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(rows(&store), 1);

        // After recovery, the delay is back to `TICK` (1 s): a new failure retries after ~1 s
        // rather than ~4 s, and asking the evaluator to stop during the subsequent 2 s wait ends
        // the wait at once.
        let after_recover = e.shared.attempts.load(Ordering::SeqCst);
        set_mode(0o444);
        append(&root, &HIGH.replace("_num\":1,", &format!("_num\":{seq},")));
        let t_second = Instant::now();
        while e.shared.attempts.load(Ordering::SeqCst) < after_recover + 2 {
            assert!(
                t_second.elapsed() < Duration::from_millis(2500),
                "delay did not reset to TICK after success (elapsed {:?})",
                t_second.elapsed()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        // Now it is sleeping in its 2 s wait after the second consecutive failure: stop must end
        // the wait at once, far faster than the 2 s delay.
        let t_stop = Instant::now();
        e.stop();
        assert!(e.finished());
        assert!(
            t_stop.elapsed() < Duration::from_millis(500),
            "stop waited for backoff: {:?}",
            t_stop.elapsed()
        );
        set_mode(0o644);
        drop(dir);
    }

    #[test]
    fn stopping_while_waiting_to_open_a_refused_store_ends_the_wait_at_once() {
        let dir = crate::common::Scratch::new("evaluator-open-stop");
        let root = dir.join("root");
        std::fs::create_dir_all(root.join(events::LOG)).unwrap();
        let missing = dir.join("missing.db");
        let (tx, rx) = mpsc::channel();
        let mut e = Evaluator::start(
            missing,
            "00000000000000000000000000000000".into(),
            root,
            Duration::from_secs(10),
            move |said| tx.send(said).is_ok(),
        )
        .unwrap();
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(5)),
            Ok(Said::Marked(Some(_)))
        ));
        let t = Instant::now();
        e.stop();
        assert!(e.finished());
        assert!(
            t.elapsed() < Duration::from_millis(500),
            "stop waited for retry delay: {:?}",
            t.elapsed()
        );
        drop(dir);
    }

    #[test]
    fn a_start_a_rule_could_not_judge_is_written_without_a_write_of_its_own() {
        // A row for a start a rule could not judge is not a match: it reaches the store with the
        // idle write, and no write is taken for it as for a match. Counted by the path the write
        // took: the clock only bounds how long the test waits for the row.
        let (dir, root, store) = scene("evaluator-not-judged-idle");
        let (mut e, _rx) = started(&store, &root);
        let t = Instant::now();
        append(&root, NOT_JUDGED);
        while not_judged_rows(&store) == 0 {
            assert!(
                t.elapsed() < IDLE * 10,
                "the row not judged was not written after {:?}",
                t.elapsed()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(match_rows(&store), 0);
        assert_eq!(e.shared.for_a_match.load(Ordering::SeqCst), 0);
        e.stop();
        drop(dir);
    }

    #[test]
    fn a_match_is_written_at_once_and_rows_not_judged_that_waited_are_in_the_store_with_it() {
        // After a quiet spell a match is written at once, whether or not rows not judged wait in
        // the batch, and once it is in the store so are they.
        let (dir, root, store) = scene("evaluator-match-with-not-judged");
        let (mut e, _rx) = started(&store, &root);
        let base_turns = e.shared.turns.load(Ordering::SeqCst);
        append(&root, NOT_JUDGED);
        wait_turn(&e, base_turns);
        assert_eq!(e.shared.for_a_match.load(Ordering::SeqCst), 0);
        let t = Instant::now();
        append(&root, &with_seq(HIGH, 2));
        while match_rows(&store) == 0 {
            assert!(
                t.elapsed() < TICK / 2,
                "match was not written at once: {:?}",
                t.elapsed()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(not_judged_rows(&store) > 0);
        assert_eq!(e.shared.for_a_match.load(Ordering::SeqCst), 1);
        e.stop();
        drop(dir);
    }

    #[test]
    fn a_stream_of_starts_not_judged_does_not_put_off_a_match() {
        // Writing a batch of rows not judged must not set `last_match`: a match arriving right
        // after that write is written at once instead of waiting for `GROUP`.
        let (dir, root, store) = scene("evaluator-not-judged-no-delay");
        let (mut e, _rx) = started_with_group(&store, &root, IDLE * 2);
        for seq in 1..=5 {
            append(&root, &with_seq(NOT_JUDGED, seq));
        }
        // The match is appended as soon as the rows are in the store: the evaluator reads it only
        // after that write, and well within the idle time, so only the group can hold it.
        let t_idle = Instant::now();
        while not_judged_rows(&store) == 0 {
            assert!(
                t_idle.elapsed() < IDLE * 10,
                "not_judged batch was not written after {:?}",
                t_idle.elapsed()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(match_rows(&store), 0);
        assert_eq!(e.shared.for_a_match.load(Ordering::SeqCst), 0);
        // The idle write of rows not judged just finished; a match arriving now must write at once.
        let t_match = Instant::now();
        append(&root, &with_seq(HIGH, 6));
        while match_rows(&store) == 0 {
            assert!(
                t_match.elapsed() < TICK / 2,
                "match was put off after rows not judged were written: {:?}",
                t_match.elapsed()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(match_rows(&store), 1);
        e.stop();
        drop(dir);
    }

    #[test]
    fn a_match_that_follows_another_inside_the_group_is_written_when_the_group_ends() {
        // The evaluator wakes for the end of the group: a match read inside it does not wait for
        // the idle write, a second after the last one.
        let (dir, root, store) = scene("evaluator-group-end");
        let group = Duration::from_millis(200);
        let (mut e, _rx) = started_with_group(&store, &root, group);
        let before_first = Instant::now();
        append(&root, &with_seq(HIGH, 1));
        let t = Instant::now();
        while match_rows(&store) == 0 {
            assert!(t.elapsed() < TICK / 2, "the first match was not written");
            std::thread::sleep(Duration::from_millis(5));
        }
        let t = Instant::now();
        append(&root, &with_seq(HIGH, 2));
        while match_rows(&store) < 2 {
            assert!(
                t.elapsed() < Duration::from_millis(700),
                "the match inside the group waited for the idle write: {:?}",
                t.elapsed()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        // The first commit cannot precede the first append. Measuring from
        // its observation instead could shorten the interval by a poll.
        assert!(
            before_first.elapsed() >= group,
            "second match written too early"
        );
        e.stop();
        drop(dir);
    }

    #[test]
    fn an_evaluator_with_nothing_to_read_sleeps_until_it_is_woken() {
        // With nothing read and nothing owed it waits for the log or the tick, and does not go
        // round: an idle Mac spends nothing on it.
        let (dir, root, store) = scene("evaluator-sleeps");
        let (mut e, _rx) = started(&store, &root);
        wait_turn(&e, 0);
        let before = e.shared.turns.load(Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(300));
        let went = e.shared.turns.load(Ordering::SeqCst) - before;
        assert!(went < 10, "the evaluator went round {went} times in 300 ms");
        e.stop();
        drop(dir);
    }

    #[test]
    fn matches_that_keep_coming_are_grouped_and_written_no_more_often_than_group() {
        // Under sustained matches, writes happen at most once per `GROUP` (50 ms), gathering
        // arriving matches into each transaction while losing none.
        let (dir, root, store) = scene("evaluator-group");
        let (mut e, _rx) = started(&store, &root);
        wait_turn(&e, 0);
        let base = e.shared.attempts.load(Ordering::SeqCst);
        // First match of a quiet spell writes at once and sets `last_match`.
        append(&root, &with_seq(HIGH, 1));
        let t_first = Instant::now();
        while match_rows(&store) == 0 {
            assert!(
                t_first.elapsed() < TICK / 2,
                "first match was not written at once: {:?}",
                t_first.elapsed()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let after_first = e.shared.attempts.load(Ordering::SeqCst);
        let burst = Instant::now();
        let mut seq = 2u64;
        while burst.elapsed() < Duration::from_millis(350) {
            append(&root, &with_seq(HIGH, seq));
            append(&root, &with_seq(HIGH, seq + 1));
            seq += 2;
            std::thread::sleep(Duration::from_millis(5));
        }
        let elapsed = burst.elapsed();
        let writes_during = e.shared.attempts.load(Ordering::SeqCst) - after_first;
        // At 50 ms per group, at most one write per 50 ms of the burst (plus slack for boundaries).
        let max_at_50ms = elapsed.as_millis() as u64 / 50 + 2;
        assert!(
            writes_during <= max_at_50ms,
            "expected at most {max_at_50ms} writes in {elapsed:?} at 50 ms grouping, got {writes_during}"
        );
        let sent = (seq - 1) as i64;
        let t_flush = Instant::now();
        while match_rows(&store) < sent {
            assert!(
                t_flush.elapsed() < Duration::from_secs(5),
                "only {}/{sent} matches written after {:?}",
                match_rows(&store),
                t_flush.elapsed()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let total_writes = e.shared.attempts.load(Ordering::SeqCst) - base;
        assert!(
            (total_writes as i64) < sent,
            "expected grouping across {sent} matches, got {total_writes} writes"
        );
        assert_eq!(match_rows(&store), sent);
        e.stop();
        drop(dir);
    }

    #[test]
    fn a_start_a_rule_could_not_judge_that_was_read_is_written_when_the_evaluator_stops() {
        // A start a rule could not judge waits for the idle write; stopping before that write
        // flushes it once without concluding, so removing the log meanwhile leaves a record.
        let (dir, root, store) = scene("evaluator-stop-not-judged");
        let (mut e, rx) = started(&store, &root);
        wait_turn(&e, 0);
        // Drain the startup conclusion so we can confirm the stop write does not conclude.
        while rx.try_recv().is_ok() {}
        let base_turns = e.shared.turns.load(Ordering::SeqCst);
        append(&root, NOT_JUDGED);
        wait_turn(&e, base_turns);
        assert_eq!(not_judged_rows(&store), 0);
        assert_eq!(e.shared.for_a_match.load(Ordering::SeqCst), 0);
        e.stop();
        assert!(not_judged_rows(&store) > 0);
        assert_eq!(match_rows(&store), 0);
        assert_eq!(e.shared.waiting.load(Ordering::SeqCst), 0);
        assert_eq!(e.shared.held.load(Ordering::SeqCst), 0);
        assert!(
            rx.try_recv().is_err(),
            "stop write should not tell or conclude"
        );
        drop(dir);
    }

    #[test]
    fn a_match_that_waited_in_its_group_is_written_when_the_evaluator_stops() {
        // A match read inside a match-grouping window is written at stop with its record row,
        // offset, finding count, evidence and journal entry.
        let (dir, root, store) = scene("evaluator-stop-group");
        let (mut e, _rx) = started_with_group(&store, &root, IDLE * 10);
        wait_turn(&e, 0);
        let t1 = e.shared.turns.load(Ordering::SeqCst);
        append(&root, &with_seq(HIGH, 1));
        wait_turn(&e, t1);
        assert_eq!(match_rows(&store), 1);
        let offset = || -> i64 {
            let conn = store::open_read_only(&store).unwrap();
            conn.query_row("SELECT COALESCE(MAX(offset), 0) FROM event_file", [], |r| {
                r.get(0)
            })
            .unwrap()
        };
        let offset_after_first = offset();
        let t2 = e.shared.turns.load(Ordering::SeqCst);
        append(&root, &with_seq(HIGH, 2));
        wait_turn(&e, t2);
        assert_eq!(match_rows(&store), 1);
        e.stop();
        assert_eq!(match_rows(&store), 2);
        assert!(offset() > offset_after_first);
        let conn = store::open_read_only(&store).unwrap();
        let finding_matches: i64 = conn
            .query_row("SELECT matches FROM rule_finding", [], |r| r.get(0))
            .unwrap();
        let evidence: i64 = conn
            .query_row("SELECT COUNT(*) FROM rule_evidence", [], |r| r.get(0))
            .unwrap();
        let journal: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM journal WHERE entry = 'matched'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!((finding_matches, evidence, journal), (2, 2, 2));
        assert_eq!(e.shared.waiting.load(Ordering::SeqCst), 0);
        assert_eq!(e.shared.held.load(Ordering::SeqCst), 0);
        drop(dir);
    }

    #[test]
    fn the_last_write_at_a_stop_is_stamped_as_the_turn_that_read_and_says_nothing_of_the_evaluator()
    {
        // A write waits for the run lock for seconds, then the watcher is stopped and the lock is
        // let go. What the last try writes carries the time of the turn that owed it, and leaves
        // the evaluator's own state alone: an old read is not made to look fresh, which would let
        // `immunity status` and `immunity matches` say current with lines unread.
        let (dir, root, store) = scene("evaluator-stop-stamp");
        let (mut e, _rx) = started_with_group(&store, &root, IDLE * 10);
        wait_turn(&e, 0);
        append(&root, &with_seq(HIGH, 1));
        let until = |what: &str, done: &dyn Fn() -> bool| {
            let t = Instant::now();
            while !done() {
                assert!(t.elapsed() < Duration::from_secs(10), "{what}");
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        // Waited for by its row: a turn that a wake before the line began ends without it.
        until("the first match was not written", &|| {
            match_rows(&store) == 1
        });

        let (locked_tx, locked_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let store_for_lock = store.clone();
        let holder = std::thread::spawn(move || {
            let _held = store::lock_run(&store_for_lock).unwrap().unwrap();
            locked_tx.send(()).unwrap();
            let _ = release_rx.recv_timeout(Duration::from_secs(30));
        });
        locked_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let before = events::evaluator(&store::open_read_only(&store).unwrap()).unwrap();
        assert!(before.is_some());
        append(&root, &with_seq(HIGH, 2));
        until("the loop's write did not wait for the run lock", &|| {
            e.shared.waiting.load(Ordering::SeqCst) != 0
        });
        let waited_from = crate::covered::stamped_run(events::RUN_PREFIX).0;
        std::thread::sleep(Duration::from_secs(2));
        let attempts = e.shared.attempts.load(Ordering::SeqCst);
        e.shared.request_stop();
        until("the last try did not begin", &|| {
            e.shared.attempts.load(Ordering::SeqCst) > attempts
        });
        release_tx.send(()).unwrap();
        holder.join().unwrap();
        e.stop();

        assert_eq!(match_rows(&store), 2, "the last try wrote the match");
        let conn = store::open_read_only(&store).unwrap();
        let evaluated_at: i64 = conn
            .query_row("SELECT evaluated_at FROM event_level", [], |r| r.get(0))
            .unwrap();
        assert!(
            evaluated_at <= waited_from,
            "stamped {evaluated_at}, the write waited from {waited_from}"
        );
        assert_eq!(
            events::evaluator(&conn).unwrap(),
            before,
            "the evaluator's own state is as its loop's last write left it"
        );
        drop(dir);
    }

    #[test]
    fn a_stop_while_the_run_lock_is_held_ends_within_one_lock_wait_and_the_next_evaluator_writes_once()
     {
        // When another holds the run lock, a stopping evaluator tries once (one `LOCK_WAIT`),
        // writes nothing and leaves the next evaluator to record those rows once, not twice.
        let (dir, root, store) = scene("evaluator-stop-lock-held");
        let (mut e, _rx) = started_with_group(&store, &root, IDLE * 10);
        wait_turn(&e, 0);
        let t1 = e.shared.turns.load(Ordering::SeqCst);
        append(&root, &with_seq(HIGH, 1));
        wait_turn(&e, t1);
        assert_eq!(match_rows(&store), 1);
        let t2 = e.shared.turns.load(Ordering::SeqCst);
        append(
            &root,
            &format!("{}\n{}", with_seq(HIGH, 2), with_seq(NOT_JUDGED, 3)),
        );
        wait_turn(&e, t2);
        assert_eq!(match_rows(&store), 1);
        assert_eq!(not_judged_rows(&store), 0);

        let (locked_tx, locked_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let store_for_lock = store.clone();
        let holder = std::thread::spawn(move || {
            let _held = store::lock_run(&store_for_lock).unwrap().unwrap();
            locked_tx.send(()).unwrap();
            let _ = release_rx.recv_timeout(store::LOCK_WAIT * 3);
        });
        locked_rx.recv_timeout(Duration::from_secs(5)).unwrap();

        let t_stop = Instant::now();
        e.stop();
        let elapsed = t_stop.elapsed();
        let _ = release_tx.send(());
        holder.join().unwrap();

        assert!(
            elapsed < store::LOCK_WAIT * 2 + Duration::from_millis(500),
            "stop waited longer than wake + one LOCK_WAIT: {elapsed:?}"
        );
        assert_eq!(match_rows(&store), 1);
        assert_eq!(not_judged_rows(&store), 0);
        assert_eq!(e.shared.waiting.load(Ordering::SeqCst), 0);
        assert_eq!(e.shared.held.load(Ordering::SeqCst), 0);

        let (mut e2, _rx2) = started(&store, &root);
        e2.stop();
        assert_eq!(match_rows(&store), 2);
        let nj = not_judged_rows(&store);
        assert!(nj > 0);
        let conn = store::open_read_only(&store).unwrap();
        let distinct_rules: i64 = conn
            .query_row(
                "SELECT COUNT(DISTINCT rule) FROM rule_line WHERE not_judged IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(nj, distinct_rules);
        drop(dir);
    }

    #[test]
    fn a_stop_with_nothing_read_makes_no_write() {
        let (dir, root, store) = scene("evaluator-stop-nothing-read");
        let (mut e, _rx) = started(&store, &root);
        wait_turn(&e, 0);
        let attempts_before = e.shared.attempts.load(Ordering::SeqCst);
        e.stop();
        assert_eq!(e.shared.attempts.load(Ordering::SeqCst), attempts_before);
        assert_eq!(e.shared.waiting.load(Ordering::SeqCst), 0);
        assert_eq!(e.shared.held.load(Ordering::SeqCst), 0);
        drop(dir);
    }

    #[test]
    fn a_stop_whose_last_write_meets_another_store_writes_nothing_into_it() {
        // Even when the store is replaced only after a line was read and before the stop write,
        // the last write checks `store_id` and writes nothing into the new store.
        let (dir, root, store) = scene("evaluator-stop-new-store-id");
        let (mut e, _rx) = started(&store, &root);
        wait_turn(&e, 0);
        let base_turns = e.shared.turns.load(Ordering::SeqCst);
        append(&root, NOT_JUDGED);
        wait_turn(&e, base_turns);
        assert_eq!(not_judged_rows(&store), 0);

        let held = store::lock_run(&store).unwrap().unwrap();
        let replacement = dir.join("replacement.db");
        let new_conn = store::open_or_make(&replacement).unwrap();
        let new_id = store::id(&new_conn).unwrap();
        drop(new_conn);
        for end in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{end}", store.display()));
            let src = format!("{}{end}", replacement.display());
            if std::path::Path::new(&src).exists() {
                std::fs::rename(&src, format!("{}{end}", store.display())).unwrap();
            }
        }
        drop(held);

        e.stop();
        assert!(e.store_replaced());
        let conn = store::open_read_only(&store).unwrap();
        assert_eq!(store::id(&conn).unwrap(), new_id);
        assert_eq!(rows(&store), 0);
        let files: i64 = conn
            .query_row("SELECT COUNT(*) FROM event_file", [], |r| r.get(0))
            .unwrap();
        assert_eq!(files, 0);
        drop(dir);
    }

    #[test]
    fn an_evaluator_holding_back_its_first_pass_writes_no_part_of_it_at_a_stop() {
        // On a fresh store with a backlog past the budget, stopping while holding back writes no
        // partial pass into the store.
        let (dir, root, store) = scene("evaluator-stop-holds-back");
        let quiet = HIGH.replace("password", "nothing");
        let n = events::BATCH_BUDGET as usize / quiet.len() + 100;
        let mut backlog = format!("{HIGH}\n");
        for i in 2..=n + 1 {
            backlog.push_str(&quiet.replace("_num\":1,", &format!("_num\":{i},")));
            backlog.push('\n');
        }
        backlog.push_str(&HIGH.replace("_num\":1,", &format!("_num\":{},", n + 2)));
        backlog.push('\n');
        std::fs::write(root.join(events::LOG).join(NAME), backlog).unwrap();

        let (tx, _rx) = mpsc::channel();
        let shared = Shared::new();
        shared.stop_on_hold_back.store(true, Ordering::SeqCst);
        let mut e = Evaluator::spawn(
            store.clone(),
            store_id_of(&store),
            root.clone(),
            Duration::from_secs(10),
            GROUP,
            shared,
            move |said| tx.send(said).is_ok(),
        )
        .unwrap();
        let t = Instant::now();
        while !e.shared.stop.load(Ordering::SeqCst) {
            assert!(
                t.elapsed() < Duration::from_secs(10),
                "evaluator did not reach hold-back"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        e.stop();
        assert_eq!(e.shared.attempts.load(Ordering::SeqCst), 0);
        assert_eq!(rows(&store), 0);
        let conn = store::open_read_only(&store).unwrap();
        let files: i64 = conn
            .query_row("SELECT COUNT(*) FROM event_file", [], |r| r.get(0))
            .unwrap();
        assert_eq!(files, 0);
        drop(dir);
    }
}
