//! Marks of progress. A thread that is watched for a stall sets a handle (`set`), and from then
//! on any code that runs on that thread says it is moving with `mark(place)`: once per item of a
//! loop, and SQLite's statements as they run (`store`). A mark is one read of the monotonic
//! clock and two atomic stores, its time and its place; nothing is sent, nothing queues and
//! nothing is allocated. The thread that watches for a stall reads the time of the latest mark
//! (`Handle::last`), and its place to say where the watcher stalled (`Handle::place`). On a
//! thread that set nothing, `mark` does nothing.

use std::cell::RefCell;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// The time on the monotonic clock all marks are counted from, the same for every thread.
static ANCHOR: OnceLock<Instant> = OnceLock::new();

/// Now, as nanoseconds since `ANCHOR`; a `u64` of them lasts five centuries.
pub fn now() -> u64 {
    u64::try_from(ANCHOR.get_or_init(Instant::now).elapsed().as_nanos()).unwrap_or(u64::MAX)
}

/// What a mark was made at: the kind of loop or step, in a few plain words, for the line a
/// watcher that stalls leaves (`Place::words`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Place {
    Start,
    Turn,
    Step,
    Statement,
    Checkout,
    Watched,
    Folder,
    Entry,
    Recorded,
    Held,
    Process,
    Wait,
    Row,
    Commit,
}

impl Place {
    const ALL: [Place; 14] = [
        Place::Start,
        Place::Turn,
        Place::Step,
        Place::Statement,
        Place::Checkout,
        Place::Watched,
        Place::Folder,
        Place::Entry,
        Place::Recorded,
        Place::Held,
        Place::Process,
        Place::Wait,
        Place::Row,
        Place::Commit,
    ];

    pub fn words(self) -> &'static str {
        match self {
            Place::Start => "the start",
            Place::Turn => "a turn of the loop",
            Place::Step => "a step of a look or a reading",
            Place::Statement => "a statement of the store",
            Place::Checkout => "a checkout",
            Place::Watched => "a watched place",
            Place::Folder => "a watched folder",
            Place::Entry => "an entry of a folder",
            Place::Recorded => "an entry read, as it is recorded",
            Place::Held => "a fact the store holds",
            Place::Process => "a process sampled",
            Place::Wait => "a wait for the store's lock",
            Place::Row => "a row of a reading, as it is written",
            Place::Commit => "the commit, which waits for the disk",
        }
    }
}

/// The latest mark of one thread, shared with the thread that watches it.
#[derive(Clone, Default)]
pub struct Handle(Arc<Marks>);

#[derive(Default)]
struct Marks {
    last: AtomicU64,
    /// The latest mark's `Place`, as its number.
    place: AtomicU8,
    /// How many marks were made, for tests that count them.
    #[cfg(test)]
    count: AtomicU64,
}

impl Handle {
    /// A handle whose first mark is now, at the start.
    pub fn new() -> Handle {
        let handle = Handle::default();
        handle.mark(Place::Start);
        handle
    }

    pub fn mark(&self, place: Place) {
        let now = now();
        self.0.place.store(place as u8, Ordering::Relaxed);
        self.0.last.store(now, Ordering::Relaxed);
        #[cfg(test)]
        self.0.count.fetch_add(1, Ordering::Relaxed);
    }

    /// When the latest mark was made, by `now()`.
    pub fn last(&self) -> u64 {
        self.0.last.load(Ordering::Relaxed)
    }

    /// Where the latest mark was made.
    pub fn place(&self) -> Place {
        let n = self.0.place.load(Ordering::Relaxed);
        Place::ALL
            .get(usize::from(n))
            .copied()
            .unwrap_or(Place::Start)
    }

    #[cfg(test)]
    pub fn count(&self) -> u64 {
        self.0.count.load(Ordering::Relaxed)
    }

    fn is(&self, other: &Handle) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

thread_local! {
    static HANDLE: RefCell<Option<Handle>> = const { RefCell::new(None) };
}

/// From now on, marks made on this thread go to `handle`.
pub fn set(handle: &Handle) {
    HANDLE.with(|h| *h.borrow_mut() = Some(handle.clone()));
}

/// Marks made on this thread go nowhere from now on, if they went to `handle`.
pub fn clear(handle: &Handle) {
    HANDLE.with(|h| {
        let mut h = h.borrow_mut();
        if h.as_ref().is_some_and(|set| set.is(handle)) {
            *h = None;
        }
    });
}

/// Whether marks made on this thread go anywhere.
pub fn here() -> bool {
    HANDLE.with(|h| h.borrow().is_some())
}

/// The handle this thread's marks go to, also used by workers it waits for.
pub fn handle() -> Option<Handle> {
    HANDLE.with(|h| h.borrow().clone())
}

/// This thread is moving, at `place`.
pub fn mark(place: Place) {
    HANDLE.with(|h| {
        if let Some(h) = h.borrow().as_ref() {
            h.mark(place);
        }
    });
}

/// What the thread that watches for a stall does at one of its wakes.
#[derive(Debug, PartialEq)]
pub enum Turn {
    /// No mark came for `limit`.
    Stalled,
    /// Not stalled: whether to say so by touching the lock file, and how long to sleep.
    Wait { touch: bool, sleep: Duration },
}

/// Time left for a worker to make another mark. A mark can come between the two clock reads.
pub fn until_stall(last: u64, now: u64, limit: Duration) -> Option<Duration> {
    let since = Duration::from_nanos(now.saturating_sub(last));
    limit.checked_sub(since).filter(|left| !left.is_zero())
}

/// The turn at `now`, with the latest mark at `last`, the mark the latest touch stood for at
/// `touched`, `until_touch` before a touch is due by the calendar (zero when it is due), and a
/// touch due `every` after the one before. A stall is `limit` since the latest mark, however
/// long ago anything else began. The file is touched only for a mark newer than its latest
/// touch, so a thread that stopped marking is not said to be alive. The sleep ends at the
/// earlier of the stall and a touch that could be due; with no new mark to touch for, only the
/// stall ends it, and a mark made meanwhile is touched for then, at most `limit` after the
/// latest touch.
pub fn turn(
    (last, now): (u64, u64),
    limit: Duration,
    touched: Option<u64>,
    (until_touch, every): (Duration, Duration),
) -> Turn {
    let Some(left) = until_stall(last, now, limit) else {
        return Turn::Stalled;
    };
    let new = touched.is_none_or(|t| last > t);
    let touch = new && until_touch.is_zero();
    let sleep = match (touch, new) {
        (true, _) => left.min(every),
        (false, true) => left.min(until_touch),
        (false, false) => left,
    };
    Turn::Wait { touch, sleep }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: Duration = Duration::from_secs(180);
    const EVERY: Duration = Duration::from_secs(60);
    const S: u64 = 1_000_000_000;

    fn at(last: u64, now: u64, touched: Option<u64>, until_touch: Duration) -> Turn {
        turn((last, now), LIMIT, touched, (until_touch, EVERY))
    }

    #[test]
    fn a_stall_is_the_limit_since_the_latest_mark_never_since_the_start() {
        // A start that began an hour ago and marked a moment ago is not stalled.
        let (start, now) = (0, 3_600 * S);
        let last = now - 179 * S;
        assert_ne!(at(last, now, Some(start), Duration::ZERO), Turn::Stalled);
        assert_eq!(
            at(now - 180 * S, now, Some(start), Duration::ZERO),
            Turn::Stalled
        );
        assert_eq!(
            at(now - 181 * S, now, Some(start), Duration::ZERO),
            Turn::Stalled
        );
        // Just under the limit, it wakes at the limit to look again.
        assert_eq!(
            at(now - (180 * S - 1), now, Some(now), Duration::from_secs(60)),
            Turn::Wait {
                touch: false,
                sleep: Duration::from_nanos(1)
            }
        );
    }

    #[test]
    fn the_file_is_touched_only_for_a_mark_newer_than_its_latest_touch_and_when_one_is_due() {
        let now = 1_000 * S;
        let due = Duration::ZERO;
        let not_due = Duration::from_secs(20);
        // A new mark, due: touched, and the next look is when the next touch is due.
        assert_eq!(
            at(now - 10 * S, now, Some(now - 70 * S), due),
            Turn::Wait {
                touch: true,
                sleep: EVERY
            }
        );
        // The first mark of all is new.
        assert!(matches!(
            at(now, now, None, due),
            Turn::Wait { touch: true, .. }
        ));
        // A new mark, not yet due: not touched, and it wakes when it is due.
        assert_eq!(
            at(now - 10 * S, now, Some(now - 30 * S), not_due),
            Turn::Wait {
                touch: false,
                sleep: not_due
            }
        );
        // No mark since the latest touch, though one is due: not touched, and only the stall
        // wakes it, so it never spins.
        assert_eq!(
            at(now - 100 * S, now, Some(now - 100 * S), due),
            Turn::Wait {
                touch: false,
                sleep: Duration::from_secs(80)
            }
        );
    }

    #[test]
    fn a_mark_moves_only_the_handle_its_own_thread_set() {
        let mine = Handle::new();
        let before = (mine.last(), mine.count());
        set(&mine);
        std::thread::spawn(|| mark(Place::Step)).join().unwrap();
        assert_eq!((mine.last(), mine.count()), before);
        mark(Place::Held);
        assert_eq!(mine.count(), before.1 + 1);
        assert!(mine.last() >= before.0);
        // The latest mark says where it was made, for the line a watcher that stalls leaves.
        assert_eq!(mine.place(), Place::Held);
        // Cleared, or cleared by another handle, as one heartbeat's end after another's start.
        clear(&Handle::new());
        mark(Place::Step);
        assert_eq!(mine.count(), before.1 + 2);
        clear(&mine);
        mark(Place::Step);
        assert_eq!(mine.count(), before.1 + 2);
        assert!(handle().is_none());
    }
}
