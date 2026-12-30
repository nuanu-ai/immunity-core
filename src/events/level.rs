//! The event level as the status serves it: its state, its series and its words.

use super::arrivals::{Arrival, Arrivals, of};
use super::counts::{COUNTS, FileTally, TOTAL_COLUMNS, Tally, arrivals, collected, tallies};
use super::{
    BEGUN, CANNOT_SEE, CONNECTIONS_NEVER, CONNECTIONS_NOT_SEEN, DAY, EXTATTR_NOT_SEEN, FAILED,
    FAILING, FILES_NOT_SEEN, FORKS_NOT_SEEN, FileKinds, GATEKEEPER_NOT_SEEN, HOUR, KEEP_MATCHES,
    KIND, LAUNCH_ITEMS_NOT_SEEN, LEVEL, NOT_INSTALLED, PAUSED, READER, REFUSED, RUNNING, SILENT,
    SILENT_AFTER, SSH_SIGN_INS_NOT_SEEN,
};
use crate::event_log::files::{KIND_NOT_COLLECTED, NotCollected, missing_kind_why};
use crate::event_log::{CONNECTION_AT, FILE_KINDS, Keeps};
use crate::store::Cause;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use std::collections::BTreeMap;

/// The level as the latest reading left it, with its counts since the latest full check
/// and over the last day.
pub struct Level {
    pub state: String,
    pub read_at: i64,
    /// The state and the time of the latest reading as the store holds them, or of the look that
    /// took its claim away (`serve`). A failure the watcher recorded leaves them as they are.
    pub stored: (String, i64),
    pub written: Option<i64>,
    pub said_by: Option<String>,
    pub said: Option<crate::secrets::Text>,
    pub reason: Option<String>,
    /// The message version of the latest program start read.
    pub version: Option<i64>,
    pub since_check: Tally,
    pub last_day: Tally,
    /// How many program starts matched each rule, by its id, over the last day and the last
    /// week, by the hour of the reading.
    pub matches_last_day: BTreeMap<String, i64>,
    pub matches_last_week: BTreeMap<String, i64>,
    /// Program starts read over the last day, hour by hour.
    pub starts_by_hour: Series,
    /// Program starts read over the last hour, minute by minute.
    pub starts_by_minute: Series,
    /// Events read (program starts plus file events) over the last day, hour by hour.
    pub events_by_hour: Series,
    /// Events read (program starts plus file events) over the last hour, minute by minute.
    pub events_by_minute: Series,
    pub files: Files,
    /// Whether forks are collected, and why not.
    pub forks: KindCollected,
    /// What the lines read say of each of `KEEPS`, as the latest reading left it: nothing is
    /// known before any reading of a collector's lines, or while none is installed.
    pub arrivals: Arrivals,
    /// The cap of the log in bytes, or why it could not be read, as the latest reading of an
    /// installed collector found it; `None` before any such reading, or while none is installed.
    pub cap: Option<Result<u64, String>>,
    /// After how many seconds of awake time with no line the level is silent: the limit in force
    /// as a look at the collector's files took it (`events::tidy_job`), and `SILENT_AFTER`
    /// with no such look, or one that found no collector to judge.
    pub silent_after: i64,
}

/// Whether one kind of file event is counted as collected, and why not.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KindCollected {
    pub collected: bool,
    pub why: Option<String>,
}

impl KindCollected {
    /// A look can take the claim away and never gives one.
    fn withdraw(&mut self, live: &Result<(), NotCollected>) {
        if let Err(not_collected) = live {
            self.collected = false;
            self.why = Some(not_collected.why.to_string());
        }
    }
}

/// File event counts and collection as the latest reading left them, with collection claims
/// withdrawn when a look can no longer establish them.
#[derive(Debug, Default)]
pub struct Files {
    /// The collector installed here is established to record files created and renamed.
    pub collected: bool,
    /// Why not, in the program's words; `None` when collected or before any reading of them.
    pub why: Option<String>,
    /// Whether each kind in `FILE_KINDS` is collected, and why not.
    pub kinds: [KindCollected; FILE_KINDS.len()],
    /// When a look could no longer establish collection of both create and rename, after
    /// the reading established it. It does not change what was collected at that reading.
    pub(crate) required_revoked_at: Option<i64>,
    pub since_check: FileTally,
    pub last_day: FileTally,
}

impl Files {
    /// A look can withdraw a claim for a kind. Only a reading can establish a new one.
    fn withdraw_unconfirmed(
        &mut self,
        kinds: &[Result<(), NotCollected>; CONNECTION_AT],
        now: i64,
    ) {
        for (kind, live) in self.kinds.iter_mut().zip(kinds) {
            kind.withdraw(live);
        }
        if let Some(reason) = self.kinds[..2].iter().find(|kind| !kind.collected) {
            self.required_revoked_at = self.collected.then_some(now);
            self.collected = false;
            self.why.clone_from(&reason.why);
        }
    }

    /// The bitmask of kinds in `FILE_KINDS` established as collected.
    pub fn collected_mask(&self) -> FileKinds {
        self.kinds
            .iter()
            .enumerate()
            .filter(|(_, k)| k.collected)
            .fold(0, |mask, (i, _)| mask | (1 << i))
    }

    /// A `Files` with every kind in `FILE_KINDS` collected (or none), for tests.
    #[cfg(test)]
    pub fn with_collected(collected: bool) -> Self {
        Self {
            collected,
            kinds: std::array::from_fn(|_| KindCollected {
                collected,
                why: None,
            }),
            ..Self::default()
        }
    }
}

impl Level {
    /// Since when file events are not seen while the store says the level runs: the collector
    /// installed records less than this build reads. A failed reading by the watcher (`serve`)
    /// never hides this. If the latest reading held the claim, the time is that of the look
    /// that withdrew it.
    pub fn files_not_collected(&self) -> Option<i64> {
        (self.stored.0 == RUNNING && !self.files.collected)
            .then_some(self.files.required_revoked_at.unwrap_or(self.stored.1))
    }

    /// The file event kinds beyond `create` and `rename` not recorded here while the collector
    /// runs, with why in the program's words, in their order.
    pub fn kinds_not_collected(&self) -> Vec<(&'static str, String)> {
        if self.state != RUNNING {
            return Vec::new();
        }
        FILE_KINDS
            .iter()
            .enumerate()
            .take(CONNECTION_AT)
            .skip(2)
            .filter(|(i, _)| !self.files.kinds[*i].collected)
            .map(|(i, kind)| {
                let reason = self.files.kinds[i]
                    .why
                    .clone()
                    .unwrap_or_else(|| KIND_NOT_COLLECTED.to_string());
                (*kind, reason)
            })
            .collect()
    }

    /// Why forks are not recorded here while the collector runs, in the program's words; `None` when
    /// they are, or while it does not run.
    pub fn forks_not_collected(&self) -> Option<&str> {
        (self.state == RUNNING && !self.forks.collected)
            .then(|| self.forks.why.as_deref().unwrap_or(KIND_NOT_COLLECTED))
    }

    /// Why connections are not collected, `None` when they are: a kind of `FILE_KINDS` that is
    /// not the collector's, and so none of `kinds_not_collected`.
    pub fn connections_not_collected(&self) -> Option<&str> {
        let k = &self.files.kinds[CONNECTION_AT];
        match self.state == RUNNING {
            false => Some("the event level does not run"),
            true if k.collected => None,
            true => Some(k.why.as_deref().unwrap_or(CONNECTIONS_NEVER)),
        }
    }

    /// The rules for file events watch: the level runs and its collector records file events.
    pub fn files_watched(&self) -> bool {
        self.state == RUNNING && self.files.collected
    }

    /// What of `KEEPS` does not arrive: a rule that reads it does not watch.
    pub fn not_arriving(&self) -> Keeps {
        self.arrivals.not_arriving()
    }

    /// Every file event the log held over the last day was read: none lost, none that could
    /// not be made out, no line unreadable and no file deleted before it was read.
    pub fn files_whole(&self) -> bool {
        self.files.last_day.gaps().is_empty()
            && (!self.files.collected || self.last_day.shared_whole())
    }

    /// A program start, or a file event where they are collected, was lost, could not be read
    /// or was deleted before it was read, in a reading the store received since the latest
    /// finished full check, its own reading included, or in any reading kept when none has
    /// finished (`Since::Check`). That check read again everything installed and every place
    /// where something is set to run, so a loss read before it is behind it. While this holds
    /// of a running level, this Mac is watched in part, lines that could not be read included;
    /// `rules.judged` keeps its own span, the last day. A file the size cap deleted after it was
    /// read to its end is no loss (`Tally::gaps`).
    pub fn lost_since_check(&self) -> bool {
        !self.since_check.whole()
            || (self.state == RUNNING && !self.files.since_check.gaps().is_empty())
    }
}

/// Which events the level records now, and so which rules are given what they read: those for
/// program starts while it runs, those for file events and connections while every kind they need
/// is collected, and of those only the ones that read nothing which does not arrive. The one
/// predicate of a rule watching now: the status counts and names by it
/// (`status::rules_now`), and the pages draw what the status names.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Watching {
    pub starts: bool,
    /// Which kinds in `FILE_KINDS` are collected while the level runs.
    pub files: FileKinds,
    /// What of `KEEPS` does not arrive while the level runs.
    pub missing: Keeps,
}

impl Watching {
    /// As the level's latest reading left it: none of a level whose log nobody reads.
    pub fn of(level: Option<&Level>) -> Watching {
        let running = level.filter(|l| l.state == RUNNING);
        Watching {
            starts: running.is_some(),
            files: running.map_or(0, |l| l.files.collected_mask()),
            missing: running.map_or(0, Level::not_arriving),
        }
    }

    /// Whether this rule watches now: evaluated in full, and given what it reads.
    pub fn watches(self, l: &crate::sigma::Loaded) -> bool {
        l.placement == crate::sigma::Placement::Evaluated && self.gives(l)
    }

    /// Whether a rule, evaluated in full or in part, is about events the level records and reads
    /// nothing that does not arrive.
    pub fn gives(self, l: &crate::sigma::Loaded) -> bool {
        !l.silenced_by(self.missing)
            && match l.kind {
                Some(crate::sigma::Kind::Process) => self.starts,
                Some(crate::sigma::Kind::File | crate::sigma::Kind::Connection) => {
                    self.starts && l.file_kinds != 0 && (l.file_kinds & !self.files == 0)
                }
                None => false,
            }
    }
}

/// How many hours the series by hour counts: the last day.
pub const HOURS: usize = 24;
/// How many minutes the series by minute counts: the last hour.
pub const MINUTES: usize = 60;
pub(super) const MINUTE: i64 = 60;

/// Program starts read over a span, step by step, for a drawing: counts oldest first, each
/// `step` seconds, the last ending at `ends_at`, the time it was asked at. A reading is
/// counted in the step it was made in; one stamped later than `ends_at`, by a clock set back,
/// is in the last step.
///
/// By the hour (`starts_by_hour`), the counts add up to `last_day.starts`: the first hour also
/// holds the readings at the very start of the day. By the minute (`starts_by_minute`), they
/// hold exactly the readings of the last hour by the hour, so the two series never disagree:
/// the minutes add up to the last hour.
#[derive(Debug, Default, PartialEq)]
pub struct Series {
    pub ends_at: i64,
    pub step: i64,
    pub counts: Vec<i64>,
}

/// Program starts and all events (program starts plus file events) read hour by hour over the day
/// before `now`, see `Series`.
pub(super) fn by_hour(conn: &Connection, now: i64) -> rusqlite::Result<(Series, Series)> {
    series_pair(conn, now, HOUR, HOURS, now - DAY)
}

/// Program starts and all events (program starts plus file events) read minute by minute over the
/// hour before `now`, see `Series`: the readings less than an hour old, which are the last hour's
/// by the hour.
pub(super) fn by_minute(conn: &Connection, now: i64) -> rusqlite::Result<(Series, Series)> {
    series_pair(conn, now, MINUTE, MINUTES, now - HOUR + 1)
}

/// Program starts and all events read since `from`, in `n` steps of `step` seconds ending at
/// `now`.
fn series_pair(
    conn: &Connection,
    now: i64,
    step: i64,
    n: usize,
    from: i64,
) -> rusqlite::Result<(Series, Series)> {
    let mut starts = vec![0; n];
    let mut events = vec![0; n];
    let last = n as i64 - 1;
    let mut stmt = conn.prepare(
        "SELECT MIN(MAX((?1 - at) / ?2, 0), ?3), SUM(starts), SUM(starts + files)
         FROM event_count WHERE at >= ?4 GROUP BY 1",
    )?;
    for row in stmt.query_map(params![now, step, last, from], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, i64>(2)?,
        ))
    })? {
        let (ago, s, e) = row?;
        let at = (last - ago) as usize;
        starts[at] = s;
        events[at] = e;
    }
    Ok((
        Series {
            ends_at: now,
            step,
            counts: starts,
        },
        Series {
            ends_at: now,
            step,
            counts: events,
        },
    ))
}

/// The level, or `None` before any conclusion on it.
pub fn level(conn: &Connection, now: i64) -> rusqlite::Result<Option<Level>> {
    let row = conn
        .query_row(
            "SELECT state, read_at, written, said_by, said, reason, version
             FROM event_level WHERE id = 1 AND state <> ?1",
            [BEGUN],
            |r| {
                Ok((
                    (r.get::<_, String>(0)?, r.get::<_, i64>(1)?),
                    r.get::<_, Option<i64>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                ))
            },
        )
        .optional()?;
    let Some(((state, read_at), written, said_by, said, reason, version)) = row else {
        return Ok(None);
    };
    // Every reading written after the latest finished full check began counts as since it, its
    // own included; every one when none has finished.
    let check = check_seq(conn)?.unwrap_or(0);
    let (kinds, forks) = collected(conn)?;
    let collected = kinds[0].collected && kinds[1].collected;
    let why = if collected {
        None
    } else if !kinds[0].collected {
        kinds[0].why.clone()
    } else {
        kinds[1].why.clone()
    };
    let since_check = tally_since(conn, Since::Check(check))?;
    let last_day = tally_since(conn, Since::At(now - DAY))?;
    let files = Files {
        collected,
        why,
        kinds,
        required_revoked_at: None,
        since_check: since_check.1,
        last_day: last_day.1,
    };
    let (starts_by_hour, events_by_hour) = by_hour(conn, now)?;
    let (starts_by_minute, events_by_minute) = by_minute(conn, now)?;
    Ok(Some(Level {
        files,
        forks,
        arrivals: arrivals(conn)?,
        cap: cap(conn)?,
        silent_after: SILENT_AFTER,
        stored: (state.clone(), read_at),
        state,
        read_at,
        written,
        said_by,
        said: said.map(|s| crate::secrets::Kept::Said.read(&s)),
        reason,
        version,
        since_check: since_check.0,
        last_day: last_day.0,
        matches_last_day: matches_since(conn, now - DAY)?,
        matches_last_week: matches_since(conn, now - KEEP_MATCHES)?,
        starts_by_hour,
        starts_by_minute,
        events_by_hour,
        events_by_minute,
    }))
}

/// The level as served at `now`, from `level` as its latest reading left it and `live`, a look
/// at the collector's files taken now (`source_now`). The look can take a claim away and never
/// gives one; a reading gives it.
/// - The look found the collector paused or not installed: that state (`stopped`).
/// - The look failed: `failed` at `now` with the look's reason (`failed_look`).
/// - A running collector over a level stored paused or not installed awaits its first reading.
/// - A fault over a running, paused or absent collector gives the look's state at
///   `now` with what the collector said (`judged`).
/// - A kind the look could no longer establish as collected is withdrawn from the level.
/// - Otherwise the level as stored; with no look, too, and none before any reading of it.
///
/// Then a level served running whose latest reading by the watcher failed is served failed, with
/// when and what that failure said (`failed`). Counts and history are always kept. A look that
/// read the collector gives the limit in force it judged by (`Level::silent_after`).
pub fn serve(
    level: Option<Level>,
    failed: Option<(i64, &str)>,
    live: Option<&super::Source>,
    now: i64,
) -> Option<Level> {
    let mut level = level?;
    let stopped_stored = [PAUSED, NOT_INSTALLED].contains(&level.stored.0.as_str());
    match live {
        Some(super::Source::Paused { .. }) => return Some(stopped(level, PAUSED, now)),
        Some(super::Source::NotInstalled) => return Some(stopped(level, NOT_INSTALLED, now)),
        Some(super::Source::Failed(why)) => level = failed_look(level, why, now),
        Some(super::Source::Read(l)) if stopped_stored && l.state == RUNNING => return None,
        Some(super::Source::Read(l)) => {
            level.silent_after = l.silent_after;
            level.files.withdraw_unconfirmed(&l.kinds, now);
            level.forks.withdraw(&l.forks);
            if l.new_run {
                level.files.kinds[CONNECTION_AT] = KindCollected::default();
            }
            // What a look found of the recorder is newer than a reading that failed before it,
            // and it is the one with a way out for the person.
            if l.state != RUNNING
                && (level.state == RUNNING || level.state == FAILED || stopped_stored)
            {
                level = judged(level, l, now);
            }
        }
        _ => {}
    }
    if let Some((at, detail)) = failed
        && level.state == RUNNING
    {
        level.state = FAILED.into();
        level.read_at = at;
        level.reason = Some(detail.to_string());
    }
    Some(level)
}

/// `level` as a reading at `at` that failed with `why` leaves it (`counts::put_failed`), its
/// counts and history as they were.
fn failed_look(mut level: Level, why: &str, at: i64) -> Level {
    level.state = FAILED.into();
    level.stored = (FAILED.into(), at);
    level.read_at = at;
    level.said_by = None;
    level.said = None;
    level.reason = Some(why.to_string());
    level
}

/// `level` as a reading at `at` that judged the collector as `look` did, other than running,
/// leaves it (`counts::put_level`): its state, when the log was last written and what the
/// collector said, its counts and history as they were.
fn judged(mut level: Level, look: &super::collector::Looked, at: i64) -> Level {
    level.state = look.state.into();
    level.stored = (look.state.into(), at);
    level.read_at = at;
    level.written = look.written;
    level.said_by = look.said.as_ref().map(|(by, _)| by.to_string());
    level.said = look.said.as_ref().map(|(_, said)| said.clone());
    level.reason = None;
    level
}

/// `level` as a reading at `at` that found the collector `state` (paused or not installed) leaves
/// it: nothing said of a collector that records, its kinds, marks and cap not known, and its
/// counts and history as they were. A level stored in that state already is left as stored.
fn stopped(mut level: Level, state: &str, at: i64) -> Level {
    if level.stored.0 == state {
        return level;
    }
    level.state = state.into();
    level.stored = (state.into(), at);
    level.read_at = at;
    level.written = None;
    level.said_by = None;
    level.said = None;
    level.reason = None;
    level.files.collected = false;
    level.files.why = None;
    level.files.kinds = Default::default();
    level.forks = Default::default();
    level.arrivals = Default::default();
    level.cap = None;
    level
}

/// The latest readings as `serve` says them: while the level is served failed, that failed
/// reading stands for this Mac's reading of program starts, in place of the store's row, or
/// beside the rest when the store has none. So `covered::not_covered` names it once, among the
/// readings that failed. A stored row that failed already says it with its own reason and is
/// kept as it is. `this` is this Mac; before the store knows it, the row of program starts is
/// taken as its own, and with no row there is no scope to name the failure under, so the level
/// and the headline alone say it.
pub fn served_readings<'a>(
    level: Option<&Level>,
    latest: &'a [crate::store::Latest],
    this: Option<&str>,
) -> std::borrow::Cow<'a, [crate::store::Latest]> {
    let kept = std::borrow::Cow::Borrowed(latest);
    let Some(l) = level.filter(|l| l.state == FAILED) else {
        return kept;
    };
    let mine = |r: &&crate::store::Latest| {
        r.reader == READER && r.kind == KIND && this.is_none_or(|t| r.scope == t)
    };
    let stored = latest.iter().find(mine);
    let failed = Cause::Failed.literal();
    let Some(scope) = this.or(stored.map(|r| r.scope.as_str())) else {
        return kept;
    };
    if stored.is_some_and(|r| r.cause.as_deref() == Some(failed)) {
        return kept;
    }
    let said = crate::store::Latest {
        reader: READER.into(),
        scope: scope.into(),
        kind: KIND.into(),
        completeness: "none".into(),
        reason: l.reason.clone(),
        cause: Some(failed.into()),
        at: l.read_at,
        last_full: stored.and_then(|r| r.last_full),
        ..Default::default()
    };
    let others = latest.iter().filter(|r| !mine(r)).cloned();
    std::borrow::Cow::Owned(others.chain([said]).collect())
}

/// The cap of the log, as the latest reading left it.
fn cap(conn: &Connection) -> rusqlite::Result<Option<Result<u64, String>>> {
    let row: Option<(Option<i64>, Option<String>)> = conn
        .query_row("SELECT bytes, why FROM event_cap WHERE id = 1", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    Ok(row.map(|(bytes, why)| match bytes {
        Some(b) => Ok(b as u64),
        None => Err(why.unwrap_or_default()),
    }))
}

/// A cap in a person's words: whole GiB when it is, else bytes.
pub fn cap_words(bytes: u64) -> String {
    const GIB: u64 = 1 << 30;
    if bytes.is_multiple_of(GIB) {
        format!("{} GiB", bytes / GIB)
    } else {
        format!("{bytes} bytes")
    }
}

/// How many program starts matched each rule in readings from the hour that holds `from` on.
fn matches_since(conn: &Connection, from: i64) -> rusqlite::Result<BTreeMap<String, i64>> {
    conn.prepare("SELECT rule, SUM(matches) FROM rule_match WHERE hour >= ?1 GROUP BY rule")?
        .query_map([from / HOUR], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect()
}

/// Which readings a span counts.
#[derive(Clone, Copy)]
pub(super) enum Since {
    /// Those stamped at or after a time: the last day.
    At(i64),
    /// Those begun at or after a journal sequence number, a full check's `run_started`
    /// (`check_seq`): the check commits it before it reads the log, every write of the store
    /// holds SQLite's write lock, and a row takes its `journal_seq` in the transaction that
    /// begins it and is added to only while no full check started after that (`put_counts`).
    /// So the check's own reading and every later one are in rows at or above it and every
    /// earlier one in rows below, whatever their stamps say.
    Check(i64),
}

impl Since {
    /// The condition on the rows, with its one parameter.
    fn rows(self) -> (&'static str, i64) {
        match self {
            Since::At(from) => ("at >= ?1", from),
            Since::Check(seq) => ("journal_seq >= ?1", seq),
        }
    }
}

/// The journal sequence number of the `run_started` of the latest finished full check, `None`
/// when none has finished. One that left no start is 0, so every reading counts as since it.
fn check_seq(conn: &Connection) -> rusqlite::Result<Option<i64>> {
    let Some(check) = crate::store::latest_check(conn)? else {
        return Ok(None);
    };
    conn.query_row(
        "SELECT COALESCE(MIN(seq), 0) FROM journal WHERE entry = 'run_started' AND run_id = ?1",
        [&check.id],
        |r| r.get(0),
    )
    .map(Some)
}

/// The journal sequence number from which counts are kept whatever their age: the start of the
/// latest finished full check, or of a check started after it that has not finished, whichever
/// is earlier, since such a check counts what came after its start once it finishes. `None`
/// when no check has started.
pub(super) fn spared_from(conn: &Connection) -> rusqlite::Result<Option<i64>> {
    let finished = check_seq(conn)?;
    let open: Option<i64> = conn.query_row(
        "SELECT MIN(s.seq) FROM journal s
         WHERE s.entry = 'run_started' AND s.seq >= ?1
           AND NOT EXISTS (SELECT 1 FROM journal f
                           WHERE f.entry = 'run_finished' AND f.run_id = s.run_id)",
        [finished.unwrap_or(0)],
        |r| r.get(0),
    )?;
    Ok(finished.into_iter().chain(open).min())
}

/// The counts of every row of `event_count` `since` counts.
pub(super) fn tally_since(conn: &Connection, since: Since) -> rusqlite::Result<(Tally, FileTally)> {
    let (rows, at) = since.rows();
    let sums: Vec<String> = (TOTAL_COLUMNS[..COUNTS].iter())
        .map(|c| format!("COALESCE(SUM({c}), 0)"))
        .collect();
    conn.query_row(
        &format!("SELECT {} FROM event_count WHERE {rows}", sums.join(", ")),
        [at],
        |r| {
            let mut n = [0; COUNTS];
            for (i, v) in n.iter_mut().enumerate() {
                *v = r.get(i)?;
            }
            Ok(tallies(&n))
        },
    )
}

/// What this level cannot see on this Mac: `CANNOT_SEE`, any kind of file event the collector
/// installed here does not record, and forks when it does not record them.
pub fn cannot_see(l: &Level) -> Vec<&'static str> {
    let mut said = CANNOT_SEE.to_vec();
    if l.connections_not_collected().is_none() {
        said[0] = CONNECTIONS_NOT_SEEN;
    }
    if !l.files.collected {
        said.push(FILES_NOT_SEEN);
    }
    if !l.files.kinds[2].collected {
        said.push(EXTATTR_NOT_SEEN);
    }
    if !l.files.kinds[3].collected {
        said.push(GATEKEEPER_NOT_SEEN);
    }
    if !l.files.kinds[4].collected {
        said.push(LAUNCH_ITEMS_NOT_SEEN);
    }
    if !l.files.kinds[5].collected {
        said.push(SSH_SIGN_INS_NOT_SEEN);
    }
    if !l.forks.collected {
        said.push(FORKS_NOT_SEEN);
    }
    said
}

/// `event_level` of the contract's `Status`. What `eslogger` or the scripts printed, and why a
/// reading failed, are text from a source, each in its own field, whole.
pub fn message(l: &Level) -> crate::contract::v1::EventLevel {
    use crate::contract::{v1, value_of};
    let n = |x: i64| u64::try_from(x).unwrap_or(0);
    let span = |f: fn(&Tally) -> i64| v1::Span {
        since_check: n(f(&l.since_check)),
        last_day: n(f(&l.last_day)),
    };
    let files = |f: fn(&FileTally) -> i64| v1::Span {
        since_check: n(f(&l.files.since_check)),
        last_day: n(f(&l.files.last_day)),
    };
    let series = |s: &Series| v1::Series {
        ends_at: s.ends_at,
        step_seconds: n(s.step),
        counts: s.counts.iter().map(|c| n(*c)).collect(),
    };
    let said = words(l);
    v1::EventLevel {
        state: value_of::<v1::CollectorState>(&l.state),
        level: LEVEL.to_string(),
        read_at: l.read_at,
        written_at: l.written,
        program_starts: Some(span(|t| t.starts)),
        lost: Some(span(|t| t.lost)),
        unknown_losses: Some(span(|t| t.unknown_gaps)),
        unreadable_lines: Some(span(|t| t.unreadable)),
        other_messages: Some(span(|t| t.other)),
        files_removed_by_cap: Some(span(|t| t.removed_cap)),
        files_removed_unread: Some(span(|t| t.removed_unread)),
        message_version: l.version,
        said_by: l.said_by.clone(),
        // Read cut (`level`), as every reader of it reads it.
        said_text: l.said.as_ref().map(crate::secrets::Text::said),
        // Why the reading failed, which can repeat what the system said: cut, as `said_text`.
        reason_text: l.reason.as_deref().map(crate::secrets::said),
        silent_after_seconds: n(l.silent_after),
        cannot_see: cannot_see(l).into_iter().map(str::to_string).collect(),
        not_kept: l.arrivals.named(Arrival::NotKept),
        kept_never_filled: l.arrivals.named(Arrival::Kept(None)),
        not_yet_known: l.arrivals.named(Arrival::Unknown),
        arriving: l.arrivals.arriving(),
        file_events: Some({
            let mut kinds = Vec::new();
            let mut kinds_not_collected = Vec::new();
            for (i, kind) in FILE_KINDS[..CONNECTION_AT].iter().enumerate() {
                if l.files.kinds[i].collected {
                    kinds.push((*kind).to_string());
                } else {
                    let reason = if l.state == NOT_INSTALLED {
                        "the event level is not installed".to_string()
                    } else if l.state == PAUSED {
                        "the event level is paused and its log is kept".to_string()
                    } else {
                        l.files.kinds[i]
                            .why
                            .clone()
                            .unwrap_or_else(|| missing_kind_why(i).to_string())
                    };
                    kinds_not_collected.push(v1::FileKindNotCollected {
                        kind: (*kind).to_string(),
                        reason,
                    });
                }
            }
            v1::FileEvents {
                collected: l.files.collected,
                not_collected_reason: l.files.why.clone().filter(|_| !l.files.collected),
                kinds,
                events: Some(files(|f| f.files)),
                lost: Some(files(|f| f.lost)),
                unknown_losses: Some(files(|f| f.unknown_gaps)),
                unreadable_events: Some(files(|f| f.unreadable)),
                kinds_not_collected,
            }
        }),
        program_starts_by_hour: Some(series(&l.starts_by_hour)),
        program_starts_by_minute: Some(series(&l.starts_by_minute)),
        events_by_hour: Some(series(&l.events_by_hour)),
        events_by_minute: Some(series(&l.events_by_minute)),
        in_words: Some(v1::EventLevelWords {
            state: said.state.to_string(),
            notes: said.notes.clone(),
            caveats: said
                .caveats
                .iter()
                .map(|c| v1::Caveat {
                    kind: c.kind.to_string(),
                    short: c.short.clone(),
                })
                .collect(),
        }),
        log_cap_bytes: l.cap.as_ref().and_then(|c| c.as_ref().ok().copied()),
        log_cap_reason_text: l
            .cap
            .as_ref()
            .and_then(|c| c.as_ref().err().map(|why| crate::secrets::said(why))),
        no_longer_arriving: l.arrivals.no_longer(),
        connections: Some({
            let why = l.connections_not_collected();
            let since = l.files.kinds[CONNECTION_AT].why.as_deref();
            v1::Connections {
                collected: why.is_none(),
                not_collected_reason: why.map(str::to_string),
                since_at: since.filter(|_| why.is_none()).and_then(|t| t.parse().ok()),
            }
        }),
        forks_lost: Some(span(|t| t.forks_lost)),
        ended_at_bound: Some(span(|t| t.ended_at_bound)),
        ..Default::default()
    }
}

/// `program_starts_by_minute`, in the status and in what a watcher says after a reading.
pub fn minutes(s: &Series) -> Value {
    json!({
        "ends_at": crate::figures::iso(s.ends_at),
        "minute_seconds": MINUTE,
        "counts": s.counts,
        "last_hour": s.counts.iter().sum::<i64>(),
    })
}

/// `in_words`, see `Said`.
pub fn in_words(said: &Said) -> Value {
    json!({
        "state": said.state,
        "notes": said.notes,
        "caveats": said.caveats.iter().map(|c| json!({ "kind": c.kind, "short": c.short })).collect::<Vec<_>>(),
    })
}

/// The level for a person: a short state, the count of program starts while it records them,
/// and each caveat as a short sentence of its own, so that a surface shows the state at a
/// glance and the caveats under it, quieter, or folded. The page's row, `immunity status` and
/// anything else that tells the level take these words. None names `eslogger`: a person reads
/// "the collector".
pub struct Said {
    pub state: &'static str,
    pub notes: Vec<String>,
    /// The same caveats, one for each note while the level records program starts, each with
    /// a stable name and a few words: for a row that has room for a mark and not a sentence.
    pub caveats: Vec<Caveat>,
}

/// A caveat in a few words, "2 restarts", "12 lost"; `kind` is a stable name.
#[derive(Debug, PartialEq)]
pub struct Caveat {
    pub kind: &'static str,
    pub short: String,
}

/// How many times, as a person says it: once, twice, then a number.
fn how_often(n: i64) -> String {
    match n {
        1 => "once".to_string(),
        2 => "twice".to_string(),
        n => crate::figures::counted(n, "time", "times"),
    }
}

/// The level in words, see `Said`. A restart of the collector is counted only after a start
/// it continued from (`count_seq`), so installing the level is never one; each restart after
/// that is a short moment in which program starts were not seen, and is said so, neither
/// hidden nor made more of.
pub fn words(l: &Level) -> Said {
    let mut said = state_words(l);
    // An earlier collector keeps less than this version reads, as its latest lines show: said
    // in every state it is installed in, and as a caveat while it records.
    let missing = l.arrivals.keeps(|a| a == Arrival::NotKept);
    if missing != 0 {
        let what: Vec<&str> = of(missing).map(|(_, words)| *words).collect();
        let list = match what.split_last() {
            Some((last, [])) => last.to_string(),
            Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
            None => String::new(),
        };
        said.notes.push(format!(
            "The collector installed here is an earlier one and does not keep {list}; installing the event level again adds {}.",
            if what.len() == 1 { "it" } else { "them" }
        ));
        if l.state == RUNNING {
            said.caveats.push(Caveat {
                kind: "earlier_collector",
                short: "reinstall needed".to_string(),
            });
        }
    }
    said
}

/// The level's state in words, before what its collector does not keep.
fn state_words(l: &Level) -> Said {
    let counted = crate::figures::counted;
    let not_seen = |state: &'static str, why: String| Said {
        state,
        notes: vec![why],
        caveats: Vec::new(),
    };
    match l.state.as_str() {
        RUNNING => {
            let d = &l.last_day;
            let mut notes = Vec::new();
            let mut caveats = Vec::new();
            let mut short = |kind, n, one, many| {
                caveats.push(Caveat {
                    kind,
                    short: counted(n, one, many),
                })
            };
            if d.unknown_gaps > 0 {
                short("restarts", d.unknown_gaps, "restart", "restarts");
                notes.push(format!(
                    "The collector restarted {}; program starts in {} were not seen.",
                    how_often(d.unknown_gaps),
                    if d.unknown_gaps == 1 {
                        "that moment"
                    } else {
                        "those moments"
                    }
                ));
            }
            if d.lost > 0 {
                short("lost", d.lost, "lost", "lost");
                notes.push(format!(
                    "{} missed because the collector fell behind.",
                    counted(d.lost, "program start was", "program starts were")
                ));
            }
            if d.forks_lost > 0 {
                short("forks_lost", d.forks_lost, "fork lost", "forks lost");
                notes.push(format!(
                    "{} missed, so what started some programs may not be known in full.",
                    counted(d.forks_lost, "fork of a process was", "forks of processes were")
                ));
            }
            if d.unreadable > 0 {
                short(
                    "unreadable",
                    d.unreadable,
                    "unreadable line",
                    "unreadable lines",
                );
                notes.push(format!(
                    "{} of the log could not be read.",
                    counted(d.unreadable, "line", "lines")
                ));
            }
            if d.removed_cap > 0 {
                short(
                    "deleted_early",
                    d.removed_cap,
                    "file deleted early",
                    "files deleted early",
                );
                notes.push(format!(
                    "{} deleted early to keep the log under its size limit{}.",
                    counted(
                        d.removed_cap,
                        "file of the log was",
                        "files of the log were"
                    ),
                    match &l.cap {
                        Some(Ok(bytes)) => format!(" of {}", cap_words(*bytes)),
                        _ => String::new(),
                    }
                ));
            }
            if d.removed_unread > 0 {
                short(
                    "deleted_unread",
                    d.removed_unread,
                    "file deleted unread",
                    "files deleted unread",
                );
                notes.push(format!(
                    "{} deleted before they were read.",
                    counted(
                        d.removed_unread,
                        "file of the log was",
                        "files of the log were"
                    )
                ));
            }
            Said {
                state: "on",
                notes,
                caveats,
            }
        }
        NOT_INSTALLED => not_seen(
            "not installed",
            "Events are not seen until it is installed.".to_string(),
        ),
        PAUSED => not_seen(
            "paused",
            "Recording was stopped and its log is kept, so events are not seen. immunity on starts it again when immunity off stopped it; the event level's install command does when it was paused with uninstall --keep-log.".to_string(),
        ),
        REFUSED => not_seen(
            "refused by macOS",
            "macOS does not give the collector Full Disk Access, so events are not seen."
                .to_string(),
        ),
        FAILING => not_seen(
            "stopped by an error",
            "The collector reported an error, so events are not seen.".to_string(),
        ),
        SILENT => not_seen(
            "silent",
            format!(
                "Nothing has been recorded {}, so events are not seen.",
                l.written
                    .map_or("since it was installed".to_string(), |t| format!(
                        "since {}",
                        crate::figures::utc(t)
                    ))
            ),
        ),
        _ => not_seen(
            "cannot be read",
            "Its log could not be read, so events are not seen.".to_string(),
        ),
    }
}
