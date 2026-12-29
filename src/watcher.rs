//! The watcher as the rest of the core sees it. The lock file's format, written and read in one
//! place; one reading of that file; what failed in the watcher and has not succeeded since; the
//! watcher's case in a status; the words for them. `watch.rs` runs the watcher and writes; this
//! module reads back and runs nothing.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

use crate::secrets::Text;
use crate::{answer, store};

/// How long a background check may go without progress in awake time. A watcher blocked on
/// the run lock for this long reports `Waiting`, even while the check still makes progress.
pub const CHECK_LIMIT: Duration = Duration::from_secs(30 * 60);
/// How often the watcher's evaluator concludes on the event level, see `--events-every`: the
/// level's state, whether the collector fell silent, the coverage. What reads those, the
/// freshness of the reading among them, goes by this period.
pub const EVENTS_EVERY: Duration = Duration::from_secs(10);
/// How many conclusions the watcher lets its evaluator go without advancing before it takes it
/// as stalled and records it (`evaluator::Evaluator::stalled`). What a command says of a
/// silent evaluator goes by the same count, so that it calls none stalled that the watcher would
/// let work.
pub const STALLED_AFTER: u32 = 3;
/// How long a watcher may go without a mark of progress, from a step of its own or a statement
/// SQLite runs for it; then it stops itself.
pub const STALLED: Duration = Duration::from_secs(180);
/// How often the watcher says it is alive, looks again at which checkouts the store holds, and,
/// at most, touches its lock file: for a mark of progress newer than the last touch, once this
/// much has passed since it.
pub const ALIVE: Duration = Duration::from_secs(60);
/// How long a lock file may go untouched while its watcher is still within `STALLED`. With no
/// mark since the last touch the file is not touched again until the stall would be seen, so a
/// watcher within `STALLED` leaves it at most that old; `ALIVE` more is margin for a loaded Mac.
/// Older than this, the watcher that holds the lock is taken as stalled.
pub const UNTOUCHED: Duration = Duration::from_secs(STALLED.as_secs() + ALIVE.as_secs());
const HEARTBEAT: &str = "heartbeat";
const READY: &str = "ready";
const UNRECORDED: &str = "unrecorded";
/// The lock file's third line, with the time after it, while places are left unwatched.
const UNWATCHED: &str = "unwatched";
/// The lock file's third line, with when the wait began after it, while the watcher has waited
/// for the run lock past the reporting limit (`CHECK_LIMIT`).
const WAITING: &str = "waiting";
/// The lock file's third line, with the time after it, of a watcher that left because the file it
/// was started from was replaced.
const CORE_REPLACED: &str = "core-replaced";
/// How long after a watcher left for a new core the status says it is restarting, in seconds.
/// launchd starts a job that ran longer than its `ThrottleInterval`, 30 seconds, again at once, and
/// one that ran shorter once the 30 seconds are over; past this, no watcher came back.
const RESTARTING_FOR: i64 = 120;
/// How much of what the store's error said the lock file keeps, in characters.
pub const UNRECORDED_CAP: usize = 300;
/// How often the watcher takes a sample of running programs. The rule over them wants two
/// samples a minute apart, so three samples at this cadence; a sample costs 10 to 20 ms.
pub const SAMPLE: Duration = Duration::from_secs(30);
/// What the watcher cannot see, in its own words; in its first line and in the status.
pub const CANNOT_SEE: [&str; 3] = [
    "who made a change: it sees that a watched place changed, not who changed it",
    "a change undone within the quiet period of one second: the reading after it finds the place as it was and records no change",
    "a symbolic link among the watched places pointed elsewhere, within seconds: FSEvents watches where a link leads, so the new target is seen at the watcher's next look at what to watch, within a minute. A place whose folder cannot be there now, with a file or a broken link on the way or behind a link that leads nowhere, is noticed at that look and at the full check, not within seconds",
];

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
        EVENTS => "reading of events",
        FULL_CHECK => "full check",
        STORE => "write to the store",
        _ => "look at what to watch",
    }
}

/// What a watcher's lock file says of it: it has not completed its first reading; it has, its
/// latest look left nothing unwatched and every failure since is in the store; its latest look
/// left places unwatched, since when; a failure is not in the store, with when the store
/// refused it and what the store's error said; or it has waited for the run lock past the time a
/// check may take, since when.
#[derive(Debug, PartialEq)]
pub enum LockState {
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
/// While recovering, a line before the state tells readers that the store still carries
/// failures of the last watcher. Older readers see a watcher starting.
pub fn lock_text(
    since: i64,
    evaluator: Option<i64>,
    root: &Path,
    state: &LockState,
    recovering: bool,
) -> String {
    let custom = (root != Path::new("/")).then(|| root.to_string_lossy());
    let mut beat = match (evaluator, custom) {
        (None, None) => format!("{since}\n{HEARTBEAT}"),
        (Some(e), None) => format!("{since}\n{HEARTBEAT} {e}"),
        (None, Some(r)) => format!("{since}\n{HEARTBEAT} - {r}"),
        (Some(e), Some(r)) => format!("{since}\n{HEARTBEAT} {e} {r}"),
    };
    if recovering {
        beat.push_str("\nrecovering");
    }
    match state {
        LockState::Starting => beat,
        LockState::Ready => format!("{beat}\n{READY}"),
        LockState::Unwatched { at } => format!("{beat}\n{UNWATCHED} {at}"),
        LockState::Unrecorded { at, said } => format!("{beat}\n{UNRECORDED} {at}\n{said}"),
        LockState::Waiting { at } => format!("{beat}\n{WAITING} {at}"),
    }
}

/// The lock file's whole content when a watcher leaves at `at` because the file it was started
/// from was replaced: the start time, `heartbeat`, and `core-replaced <at>`.
pub fn core_replaced_text(since: i64, at: i64) -> String {
    format!("{since}\n{HEARTBEAT}\n{CORE_REPLACED} {at}")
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
pub struct LockFile {
    recovering: bool,
    pub since: i64,
    pub state: LockState,
    pub evaluator: Option<i64>,
    pub system_root: PathBuf,
}

/// Reads a lock file's content back. `None` unless it is a heartbeat lock: the start time on
/// the first line and `heartbeat`, with or without an evaluator and system root, on the second. A
/// file met while the watcher rewrites it can hold the start of the new content over the rest of
/// the old: only a whole `ready` line with nothing after it is ready, and anything else on the
/// third line is read as starting.
pub fn read_lock(text: &str) -> Option<LockFile> {
    let lines: Vec<&str> = text.lines().collect();
    let since = lines.first()?.parse().ok()?;
    let (evaluator, system_root) = lock_beat(lines.get(1)?)?;
    let stamped = |line: &str, word: &str| -> Option<i64> {
        line.strip_prefix(word)?.strip_prefix(' ')?.parse().ok()
    };
    let recovering = lines.get(2) == Some(&"recovering");
    let state = match lines[2 + usize::from(recovering)..] {
        [READY] if !recovering => LockState::Ready,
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
        recovering,
        since,
        state,
        evaluator,
        system_root,
    })
}

/// A place that is not watched and why, within `TEXT_CAP` characters. The place is a name: it
/// is never searched for secrets, and is shortened when long. Why is cut on its own, so it never
/// takes the name with it, and keeps room of its own, so it is always shown: what the name
/// leaves, and at least half when both are long. Both are written with a source's backslash as
/// `\u{5c}`.
pub fn place_said(place: &Path, why: &str) -> String {
    let (name, why) = (Text::ours(&place.display().to_string()), Text::source(why));
    let room = answer::TEXT_CAP - ": ".len();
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
pub fn unwatched(left: &BTreeMap<PathBuf, String>) -> Option<String> {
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
        crate::figures::plural(count, "place", "places"),
        named.join("; ")
    ))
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
    recovering: bool,
    since: Option<i64>,
    state: LockState,
    evaluator: Option<i64>,
}

enum Held {
    /// Whether a watcher holds the store could not be told.
    Unknown,
    /// None holds it; when the latest left for a new core, as its file says (`left_at`).
    No(Option<i64>),
    /// One holds it: what its file says (`heard`), `None` when it has not touched the file
    /// within `UNTOUCHED`.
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

    /// Whether it could be told if a watcher holds the store.
    pub fn known(&self) -> bool {
        !matches!(self.0, Held::Unknown)
    }

    /// When the watcher that holds the lock took it, where its file says, and what the file says
    /// of it (`Held::Yes`).
    pub fn responsive(&self) -> Option<(Option<i64>, &LockState)> {
        match &self.0 {
            Held::Yes(Some(h)) => Some((h.since, &h.state)),
            _ => None,
        }
    }

    /// Whether a watcher holds the store and is alive: it has touched its file within `UNTOUCHED`.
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
/// evaluator and its system root; `None` when it has not touched the file within `UNTOUCHED`. The
/// time is taken from the open file before its bytes are read, so a write between the two pairs
/// newer bytes with an older time: the pair errs towards a stall, never towards bytes fresher
/// than their time. A lock that is held is a watcher that runs, so a file that cannot be read, or
/// that holds no heartbeat lock (empty, as a new watcher leaves it before its first write, or half
/// written), is a watcher starting, with no start time, no evaluator and no system root.
fn heard(path: &Path) -> Option<Heard> {
    let starting = || {
        Some(Heard {
            recovering: true,
            since: None,
            state: LockState::Starting,
            evaluator: None,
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
    if modified.elapsed().map_or(true, |e| e >= UNTOUCHED) {
        return None;
    }
    let mut bytes = Vec::new();
    if file.read_to_end(&mut bytes).is_err() {
        return starting();
    }
    let text = String::from_utf8_lossy(&bytes);
    match read_lock(&text) {
        Some(f) => Some(Heard {
            recovering: f.recovering,
            since: Some(f.since),
            state: f.state,
            evaluator: f.evaluator,
        }),
        None => starting(),
    }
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

impl Case {
    /// Whether a watcher runs, or starts again in a moment.
    pub fn runs(self) -> bool {
        matches!(
            self,
            Case::Live | Case::LiveFailed | Case::Failing | Case::Starting | Case::Restarting
        )
    }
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

/// The time the watcher's latest reading of events failed and what the failure said, `None` when
/// it has not failed.
pub fn events_failed(failed: &[Failure]) -> Option<(i64, &str)> {
    failed
        .iter()
        .find(|f| f.what == EVENTS)
        .map(|f| (f.at, f.detail.as_str()))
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
    let recovering = matches!(&lock.0, Held::Yes(Some(h)) if h.recovering);
    let mut failed = conn
        .prepare(&format!(
            "SELECT what, at, detail FROM watcher_failed AS f WHERE NOT ?3 AND at >= ?1
             AND NOT (what = ?2 AND EXISTS (SELECT 1 FROM ({}) c WHERE c.at > f.at))
             ORDER BY what",
            crate::store::FULL_CHECKS
        ))?
        .query_map(params![since, FULL_CHECK, recovering], |r| {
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
                "the watcher has waited for the run lock since {}, at least {} minutes, so no reading has taken place since",
                crate::figures::utc(*at),
                CHECK_LIMIT.as_secs() / 60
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
    use std::os::unix::fs::FileExt;

    use super::*;
    use crate::status;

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

    /// A watcher with a store, past its first reading, and what the status reads of its failures.
    fn watcher_of(tag: &str) -> (crate::common::Scratch, std::fs::File, Connection) {
        let (dir, lock) = held(tag);
        let conn = store::open_or_make(&dir.join("store.db")).unwrap();
        (dir, lock, conn)
    }

    /// A watcher within its limit may have marked progress just before a touch of its file was
    /// due and then gone `STALLED` without a mark: its file is that much older, and it still
    /// runs. Only a file older than both together is a watcher that stalled.
    #[test]
    fn a_watcher_is_taken_as_gone_only_past_its_limit_and_the_time_between_two_touches() {
        let (dir, lock) = held("watcher-untouched");
        put_lock(&lock, "17\nheartbeat\nready");
        let ago = |d: Duration| lock.set_modified(std::time::SystemTime::now() - d).unwrap();
        // Three minutes of the limit and a minute between two touches.
        ago(Duration::from_secs(185));
        assert!(Lock::read(&dir).watcher_alive());
        ago(Duration::from_secs(245));
        assert!(!Lock::read(&dir).watcher_alive());
        crate::common::release(lock);
    }

    /// The status says a watcher is restarting on a new core only from the line a watcher that
    /// left for one wrote, while no watcher holds the store, and not for long.
    #[test]
    fn what_a_watcher_writes_as_it_leaves_for_a_new_core_is_read_back_as_when_it_left() {
        let text = core_replaced_text(1_800_000_000, 1_800_000_100);
        assert_eq!(text, "1800000000\nheartbeat\ncore-replaced 1800000100");
        assert_eq!(left_at(&text), Some(1_800_000_100));
    }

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

    /// One status reads the watcher's lock file once: `live`, `watching`, the failures and
    /// whether a watcher is restarting are all of the reading `status::state` made, however the
    /// file and the lock change before `status::message` is built from it.
    #[test]
    fn one_status_reads_the_watchers_lock_file_once() {
        let (dir, lock, conn) = watcher_of("watch-one-reading");
        let now = crate::figures::now_secs();
        let since = now - 10;
        put_lock(&lock, &format!("{since}\nheartbeat\nready"));
        // Counted through `READS`: the answer's state reads the file once and its message none.
        READS.with(|n| n.set(0));
        let st = status::state(&conn, &dir, &dir, now).unwrap();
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
            let st = status::state(conn, &dir, &dir, 100).unwrap();
            let m = status::message(Some(conn), Some(&st), false, &dir.join("store.db"), 100);
            m.unwrap().turned_on_latest
        };
        assert_eq!(latest(&conn), None);
        let run = crate::status::JOURNAL_RUN;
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
        // A partial rewrite may leave the old readiness line after the new header.
        put_lock(&lock, "1800000000\nheartbeat\nrecovering\nready");
        assert!(!watching_live(&dir));
        put_lock(&lock, "1800000000\nheartbeat\nready");
        assert!(watching_live(&dir));
    }

    /// After `immunity on`, a new watcher that holds the lock and has not written its file yet is
    /// starting on the terminal and on the page, never off and never calm.
    #[test]
    fn a_watcher_holding_an_empty_lock_after_immunity_on_is_starting_and_never_calm() {
        let (dir, lock, conn) = watcher_of("watch-empty-lock");
        let now = crate::figures::now_secs();
        store::journal_note(&conn, now - 60, crate::status::JOURNAL_RUN, "turned_on", "").unwrap();
        put_lock(&lock, "");
        let st = status::state(&conn, &dir, &dir, now).unwrap();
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
            let read = read_lock(&lock_text(17, None, Path::new("/"), &state, false)).unwrap();
            assert_eq!((read.since, read.state), (17, state));
        }
    }

    #[test]
    fn a_wait_for_a_running_check_withdraws_live_coverage_without_asking_to_restart_it() {
        use crate::headline::{headed, reason, tests::calm};
        let (dir, lock, conn) = watcher_of("watch-wait-advice");
        put_lock(&lock, "17\nheartbeat\nwaiting 18");
        let seen = Lock::read(&dir);
        let mut status = calm();
        status.watching = watcher(&seen, Some(&conn)).unwrap();
        status.this_mac.as_mut().unwrap().live = seen.live(&failures(&conn, &seen).unwrap());
        for running in [true, false] {
            status.running = running;
            let msg = headed(status.clone());
            assert!(!msg.this_mac.unwrap().live);
            let failure = msg
                .conditions
                .iter()
                .find(|c| c.reason == reason::WATCHER_FAILED)
                .unwrap();
            assert_eq!(failure.recovery.as_deref(), (!running).then_some("turn_on"));
        }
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
}
