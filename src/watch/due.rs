//! When a reading is due: the quiet period after a change, the most it waits, and how often the
//! watcher looks at what to watch.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use super::roots::Changed;
use super::{ALIVE, MOST_WAIT, QUIET};
use crate::watched::Reading;

/// A reading that is due: when, since which event it was first due, and where the changes it
/// reads are.
pub(super) struct Due {
    pub first: Instant,
    pub at: Instant,
    pub changed: Changed,
}

/// What a reading of changes `changed` reads: the readings they are in, or every place
/// (`None`) until this watcher has read every place once and when FSEvents cannot say where
/// changes are.
pub(super) fn to_read(changed: &Changed, read_everything: bool) -> Option<BTreeSet<Reading>> {
    match changed {
        Changed::Readings(readings) if read_everything && !readings.is_empty() => {
            Some(readings.clone())
        }
        _ => None,
    }
}

/// Combines newly drained changes into the pending reading deadline, keeping the quiet period
/// and the ceiling `MOST_WAIT` from when the first change arrived. A deadline that has come by
/// `now`, as one a look made due at once, stays.
pub(super) fn merge_due(
    due: Option<Due>,
    changed: Changed,
    first: Instant,
    last: Instant,
    now: Instant,
) -> Due {
    match due {
        None => Due {
            first,
            at: (last + QUIET).min(first + MOST_WAIT),
            changed,
        },
        Some(d) => Due {
            at: if d.at <= now {
                d.at
            } else {
                (last.max(d.first) + QUIET).min(d.first + MOST_WAIT)
            },
            first: d.first,
            changed: d.changed.and(changed),
        },
    }
}

/// `due` with `changed` added and due at `now`, keeping when its first change came.
pub(super) fn due_now(due: Option<Due>, changed: Changed, now: Instant) -> Due {
    match due {
        None => Due {
            first: now,
            at: now,
            changed,
        },
        Some(d) => Due {
            first: d.first,
            at: d.at.min(now),
            changed: d.changed.and(changed),
        },
    }
}

/// How often the watcher looks at what to watch: as often as it says it is alive, and never
/// less often than `ALIVE`, since that look is what reads a change no event named.
pub(super) fn look_every(alive_every: Duration) -> Duration {
    alive_every.min(ALIVE)
}

/// A reading of every place, due now.
pub(super) fn every_place(now: Instant) -> Due {
    Due {
        first: now,
        at: now,
        changed: Changed::EveryPlace,
    }
}
