//! Which fields the collector's lines still carry, and since when one stopped arriving.

use super::fields::MARKS;
use super::{KEEPS, NEVER_FILLED, NO_LONGER, NOT_KEPT, NOT_YET_KNOWN};
use crate::event_log::Keeps;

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
pub(super) struct Quiet {
    pub(super) lines: u64,
    pub(super) from: i64,
}

impl Arrival {
    /// What a line of the kind, at `t`, says after what was said before: whether it holds the
    /// key, and whether a value under it. A line without the key starts it again. `quiet` is
    /// the run of lines without a value so far, and `most` how long a run tells it stopped.
    pub(super) fn after(
        self,
        quiet: &mut Quiet,
        most: u64,
        has: bool,
        filled: bool,
        t: i64,
    ) -> Arrival {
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
pub struct Arrivals(pub [Arrival; 5], pub(super) [Quiet; 5]);

impl From<[Arrival; 5]> for Arrivals {
    fn from(states: [Arrival; 5]) -> Arrivals {
        Arrivals(states, Default::default())
    }
}

impl Arrivals {
    /// Takes in one line of `kind` at `t`: which of `KEEPS` it holds the key of, and which a
    /// value under.
    pub(super) fn line(&mut self, kind: crate::sigma::Kind, kept: Keeps, filled: Keeps, t: i64) {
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
    pub(super) fn keeps(&self, state: impl Fn(Arrival) -> bool) -> Keeps {
        (0..KEEPS.len())
            .map(|i| 1 << i)
            .filter(|keep| state(self.of(*keep)))
            .fold(0, |set, keep| set | keep)
    }

    /// What of `KEEPS` does not arrive: a rule that reads it does not watch.
    pub fn not_arriving(&self) -> Keeps {
        self.keeps(|a| !matches!(a, Arrival::Kept(Some(_))))
    }

    /// What of `KEEPS` no line said anything of yet.
    pub fn not_yet_known(&self) -> Keeps {
        self.keeps(|a| a == Arrival::Unknown)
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
pub struct Lacked(pub(super) [bool; 5]);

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
pub(super) fn of(keeps: Keeps) -> impl Iterator<Item = &'static (&'static str, &'static str)> {
    KEEPS
        .iter()
        .enumerate()
        .filter(move |(i, _)| keeps & (1 << i) != 0)
        .map(|(_, k)| k)
}
