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
//! and nothing is written while nothing is read. Every `--events-every`, and at the first reading
//! after one that failed, the write also concludes: the level's state, what the collector said,
//! whether file events are collected, and the coverage. When asked to stop while it still holds what it read, it makes one last write,
//! tried once under the run lock, so what it read is not dropped if the log is removed before the
//! next reading. It is the write the loop owed, with the stamp of the turn that read. It says
//! nothing of the level's state (it is not made while the store holds nothing of the level,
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
/// The longest wait between retries when a line of the log cannot be read, or opening or writing
/// the store keeps failing: doubles from `TICK` (1 s, 2 s, 4 s, 8 s, 16 s, 32 s) up to one minute. Once a minute keeps a full or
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
/// advanced (it wrote, found nothing left to write, or waits to read again a log with a line it
/// cannot read), since when it waits for the run lock and since when
/// it finds the store held, `0` when it does not, each in milliseconds since it started, plus one.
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

/// What the loop keeps from one turn to the next of what its writes came to.
struct Kept {
    /// Whether it told that it caught up with the log.
    caught_up: bool,
    last_write: Instant,
    last_match: Option<Instant>,
    last_conclusion: Option<Instant>,
    /// The program starts written since the last conclusion, and the state that one left.
    starts: i64,
    state: Option<&'static str>,
    /// Why the last reading that failed did, while the level's state in the store is still that
    /// reading's: until a write that concludes, whatever a pass wrote part way.
    failed: Option<String>,
    /// How many readings in a row met a line this version cannot read, and when the next is made:
    /// each walks the log from its oldest line for the memory of processes, and the line stays as
    /// it is. A log that could not be opened is tried again at the next turn: it costs little, and
    /// the person who gave the access back waits for it.
    unread: u32,
    again_at: Option<Instant>,
}

impl Kept {
    /// Takes in what the write of the turn at `now` came to, `out` and `level`, and tells the
    /// watcher's loop what it is told of it, through `say` and `tell`: whether somebody listens.
    fn wrote(
        &mut self,
        (out, level): (events::Outcome, Option<events::Level>),
        conclude: bool,
        now: i64,
        say: &mut impl FnMut(Option<String>) -> bool,
        tell: &dyn Fn(Said) -> bool,
    ) -> bool {
        self.last_write = Instant::now();
        if out.matches > 0 {
            self.last_match = Some(self.last_write);
        }
        if conclude || out.failed.is_some() {
            self.failed = out.failed.clone();
        }
        if !say(self.failed.clone()) {
            return false;
        }
        if out.caught_up && !self.caught_up && out.failed.is_none() {
            self.caught_up = true;
            if !tell(Said::CaughtUp) {
                return false;
            }
        }
        self.starts += out.starts;
        if out.unreadable_line {
            self.again_at = Some(self.last_write + retry_delay(self.unread, TICK, RETRY_MAX));
            self.unread = self.unread.saturating_add(1);
        } else {
            self.unread = 0;
        }
        if conclude {
            self.last_conclusion = Some(self.last_write);
            let changed = self.state != Some(out.state);
            self.state = Some(out.state);
            let read = Read {
                starts: self.starts,
                changed,
                level,
                at: now,
                behind: !out.caught_up,
            };
            if !tell(Said::Concluded(Box::new(read))) {
                return false;
            }
            self.starts = 0;
        }
        true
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
    let mut kept = Kept {
        caught_up: false,
        last_write: Instant::now(),
        last_match: None,
        last_conclusion: None,
        starts: 0,
        state: None,
        failed: None,
        unread: 0,
        again_at: None,
    };
    // The time and the run of the loop's last turn: what a write of that turn is stamped with,
    // the last write at a stop too.
    let mut stamp = crate::covered::stamped_run(events::RUN_PREFIX);
    while !shared.stop.load(Ordering::SeqCst) {
        if let Some(at) = kept.again_at {
            let left = at.saturating_duration_since(Instant::now());
            if !left.is_zero() {
                // It waits by design: the failure is what stands, and no stall beside it.
                shared.advance();
                shared.sleep_or_stop(left.min(TICK));
                continue;
            }
            (kept.again_at, look) = (None, true);
        }
        stamp = crate::covered::stamped_run(events::RUN_PREFIX);
        let (now, run_id) = (stamp.0, stamp.1.clone());
        let due = kept.last_conclusion.is_none_or(|t| t.elapsed() >= every);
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
        // writes what it read and reads on, and concludes when it is through. The first that reads
        // the log after one that failed concludes at once, so the failure stands no longer.
        let again = kept.failed.is_some() && !reader.failed();
        let conclude = (due || again) && !reader.more();
        let matched = reader.matched() > 0 && kept.last_match.is_none_or(|t| t.elapsed() >= group);
        let idle = reader.owed() && (kept.last_write.elapsed() >= IDLE || reader.more());
        if matched || idle || conclude {
            #[cfg(test)]
            {
                shared.attempts.fetch_add(1, Ordering::SeqCst);
                if matched {
                    shared.for_a_match.fetch_add(1, Ordering::SeqCst);
                }
            }
            let wrote = write(store, store_id, &mut reader, now, &run_id, conclude, shared);
            let written = match wrote {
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
            if !kept.wrote(written, conclude, now, &mut say, tell) {
                return;
            }
        }
        // Every turn that comes here advanced: it wrote, owes nothing, or owes what it read less
        // than `IDLE` ago. A turn whose write failed does not come here.
        shared.advance();
        if reader.more() {
            continue;
        }
        // Wake for the group of matches, the idle write or the conclusion, whichever is first.
        let mut wait = TICK;
        if reader.matched() > 0 {
            wait = wait.min(group.saturating_sub(kept.last_match.map_or(group, |t| t.elapsed())));
        }
        if reader.owed() {
            wait = wait.min(IDLE.saturating_sub(kept.last_write.elapsed()));
        }
        if let Some(t) = kept.last_conclusion {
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
mod tests;
