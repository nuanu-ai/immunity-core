//! `immunity matches`: every match of the published rules over the collector's log, of every
//! level, each with the event it matched, printed as the contract's `Matches` message
//! (`contract/immunity/v1/matches.proto`). The responder reads it to look into what the core
//! is not sure of.
//!
//! Nothing is written to the store and nothing is evaluated. The answer is the record the
//! evaluator keeps (`rule_line`, see `events::record`): a row for every match of every rule, by a
//! number never given twice, each with its line's place and the finding it went to. The event is
//! read again from the log at that place (`events::at_line`), and given only when it is the line
//! judged. With a program start goes the parent its reader found and the record kept with the
//! match, and the parent's arguments and signer read again while its own line is still its
//! start (`parents::read_args`). The caller's place is the store's id, the number of the last row
//! it was given and the
//! running totals of the counts its answer reached (`events::totals`), printed as an opaque token
//! (`Place`); a place from another store, or one this version cannot read, is refused with what to
//! do.
//!
//! No false calm. An answer with no matches says how far the evaluator has read and whether it
//! reads now (`Evaluated`), what the lines it counted after the caller's place held, what was
//! lost, unreadable or deleted before it was read, whether rows the caller had not been given went
//! with their files, the collector's state, and which rules judge nothing here and why. All of it
//! is read in one transaction, so the rows, the counts and how far the evaluator read are of one
//! moment. A store that is not there, or cannot be read, is a failure.

use crate::contract::{v1, value_of};
use crate::escaped::whole;
use crate::events::{self, Arrival, Arrivals, AtLine, Evidence, Lacked};
use crate::outcome::Outcome;
use crate::secrets::Args;
use crate::sigma::{self, Loaded, Meta, Placement, Reason, Rules};
use crate::{answer, codesign, findings, known, store, verdict};
use rusqlite::Connection;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The version of the contract this build prints.
const FORMAT: u32 = 1;
/// How many matches one answer holds unless `--limit` says otherwise. A match of a program
/// start is about a kilobyte of JSON and half that in binary, measured on invented logs, so the
/// default answer is about a megabyte; `BYTES` keeps one with very long command lines small too.
pub const LIMIT: usize = 1000;
/// The most bytes of matched lines one answer holds, each line counted once for every rule it
/// matched. An argument list is never cut and can be a megabyte, so the count of matches alone
/// does not keep an answer small.
pub const BYTES: usize = 4 << 20;
/// The version of a place's encoding, its first number. This build writes it and reads only it.
const PLACE_VERSION: u64 = 7;
/// How long after its last write an evaluator that had caught up is current though a whole line
/// waits past where the store says it read, in seconds: silent for longer, it is behind. While
/// it reads it writes at least once a second (`evaluator::IDLE`), and the time of its write is
/// kept to the second, so a healthy evaluator is at most two seconds old by it; three leaves a
/// second for a write that waits on SQLite's lock.
const LATE: i64 = 3;
/// How long the evaluator may be silent with lines left, and nobody holding the store, before it
/// is taken as not advancing, in seconds: as long as its watcher gives it (`Evaluator::stalled`).
const STALLED: i64 =
    crate::watcher::EVENTS_EVERY.as_secs() as i64 * crate::watcher::STALLED_AFTER as i64;

const AFTER: &str = "--after takes the place an answer of immunity matches printed in continue_after, whole and as printed; for a place this version cannot read, such as one an earlier version printed, run immunity matches without --after to start from the oldest match kept";

/// Why rules for file events judge nothing while the collector is not installed, while it is
/// paused, and before the store holds any reading of it.
const NOT_INSTALLED: &str = "the event level is not installed";
const PAUSED: &str = "the event level is paused and its log is kept";
const NOT_READ: &str = "the store holds no reading of the event level yet";

/// `immunity matches`.
pub struct MatchesArgs {
    pub store: PathBuf,
    pub form: answer::Form,
    /// The place given with `--after`, as given, and as read.
    pub after: Option<(String, Place)>,
    pub limit: usize,
    /// `--limit` was given: the text for a person lists every match one row each.
    pub single: bool,
    /// The folder `/Library` is resolved under: `/` unless a test gives another.
    pub system_root: PathBuf,
}

/// Reads the arguments after `matches`.
pub fn parse(
    it: impl Iterator<Item = String>,
    options: &mut answer::Options,
) -> Result<MatchesArgs, String> {
    let (mut after, mut limit, mut root, mut single) = (None, LIMIT, None, false);
    options.read(it, |arg, it| {
        match arg.as_str() {
            "--system-root" => root = Some(answer::value(it, &arg)?.into()),
            "--after" => {
                let p = answer::value(it, &arg)?;
                let place = Place::parse(&p).ok_or(AFTER)?;
                after = Some((p, place));
            }
            "--limit" => {
                single = true;
                // More than the record can hold is all of it: the number is capped before any
                // arithmetic, so it never wraps.
                limit = answer::value(it, &arg)?
                    .parse::<u64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or("--limit takes a whole number of at least 1")?
                    .min(i64::MAX as u64 - 1) as usize;
            }
            _ => return Err(format!("unexpected argument: {arg}")),
        }
        Ok(())
    })?;
    Ok(MatchesArgs {
        store: options.store()?,
        form: options.form(),
        after,
        limit,
        single,
        system_root: root.unwrap_or_else(|| PathBuf::from("/")),
    })
}

/// A caller's place in the record: the store it was printed for, the number of the last row of
/// the record it was given, and the running totals of the counts its answer reached
/// (`events::totals`): the next answer gives the rows after the one and the totals now less these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    store: [u8; 16],
    seq: u64,
    totals: [u64; events::TOTALS],
}

/// A place is printed as lower-case hexadecimal of a run of unsigned varints in protobuf's
/// encoding, written and read by prost: the encoding's version (`PLACE_VERSION`); the sixteen bytes of the
/// store's id, one varint each; the row of the record; and the totals, in the store's order.
/// Hexadecimal, because it passes through a shell and an argument parser untouched and is checked
/// character by character.
impl std::fmt::Display for Place {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let bytes = self.encode();
        bytes.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl Place {
    /// The place in the store whose id is `store`, as `store::id` gives it.
    fn of(store: &str, seq: i64, totals: &[i64; events::TOTALS]) -> Option<Place> {
        let bytes = unhex(store)?;
        let mut kept = [0; events::TOTALS];
        for (k, t) in kept.iter_mut().zip(totals) {
            *k = u64::try_from(*t).ok()?;
        }
        Some(Place {
            store: bytes.try_into().ok()?,
            seq: u64::try_from(seq).ok()?,
            totals: kept,
        })
    }

    fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        let mut put = |n: u64| prost::encoding::encode_varint(n, &mut bytes);
        put(PLACE_VERSION);
        self.store.iter().for_each(|b| put(u64::from(*b)));
        put(self.seq);
        self.totals.iter().for_each(|t| put(*t));
        bytes
    }

    /// A place as `immunity matches` prints it; `None` for any other text, a place of another
    /// version of the encoding among them. The text must be exactly what this build prints for
    /// the place it reads: lower case, nothing left over, and no two texts one place.
    pub fn parse(text: &str) -> Option<Place> {
        let bytes = unhex(text)?;
        let mut buf = bytes.as_slice();
        let mut next = || prost::encoding::decode_varint(&mut buf).ok();
        // The encoding's version: a place of another one fails the round trip below, which
        // writes `PLACE_VERSION`.
        next()?;
        let mut store = [0u8; 16];
        for b in &mut store {
            *b = u8::try_from(next()?).ok()?;
        }
        let seq = next()?;
        let mut totals = [0; events::TOTALS];
        for t in &mut totals {
            *t = next()?;
        }
        let place = Place { store, seq, totals };
        (place.to_string() == text).then_some(place)
    }
}

/// The bytes two hexadecimal digits each write; `None` for any other text. What it takes in
/// either case or with a sign, a place's round trip refuses (`Place::parse`).
fn unhex(text: &str) -> Option<Vec<u8>> {
    (text.as_bytes().chunks(2))
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

/// Why an answer could not be given.
pub(crate) enum Failure {
    Store(Outcome),
    Log(String),
    /// The place given was not printed for this store, or names rows it never gave.
    Place,
}

pub(crate) fn read(args: &MatchesArgs, now: i64) -> Result<v1::Matches, Failure> {
    read_with(Rules::shipped(), args, now)
}

/// `read`, naming in `unevaluated` these rules. What matched is what the record holds.
pub(crate) fn read_with(
    rules: &Rules,
    args: &MatchesArgs,
    now: i64,
) -> Result<v1::Matches, Failure> {
    let delay = sensor_delay(&args.system_root, now);
    store::read(&args.store, |tx| answered(rules, args, now, delay, tx)).map_err(Failure::Store)?
}

/// The answer, read in `tx`, one read of the store: the rows after the caller's place, the
/// counts after it, how far the evaluator read, and the lines of the rows read again from the
/// log. `delay` is the sensor's, read before the store was taken.
fn answered(
    rules: &Rules,
    args: &MatchesArgs,
    now: i64,
    delay: Option<SensorDelay>,
    tx: &Connection,
) -> Result<Result<v1::Matches, Failure>, Box<dyn std::error::Error>> {
    let id = store::id(tx)?;
    let (given, removed) = events::marks(tx)?;
    let totals = events::totals(tx)?;
    let Some((seq, from)) = start(args.after.as_ref().map(|(_, p)| p), &id, given, &totals) else {
        return Ok(Err(Failure::Place));
    };
    let home = store::home(&args.store);
    let lock = crate::watcher::Lock::read(&home);
    let (source, level) = source_and_level(tx, args, &lock, now)?;
    let (rows, mut last, events_gone) = match rows_after(tx, rules, args, now, &id, seq)? {
        Ok(given) => given,
        Err(why) => return Ok(Err(Failure::Log(why))),
    };
    let gone = removed > seq || events_gone;
    let mut answer = v1::Matches {
        format: FORMAT,
        answered_at: now,
        after: args.after.as_ref().map(|(text, _)| text.clone()),
        store_id: Some(id.clone()),
        ..rows
    };
    // With nothing left, the next answer starts after every number given so far: a row is given a
    // number larger than any before it, so none can come before it later.
    if !answer.more {
        last = last.max(given);
    }
    // The counts are the totals now less the place's.
    let counted = events::counted_between(&from, &totals);
    let state = evaluator(tx, &home, &lock, level.as_ref(), &source, now)?;
    let not_judged = events::not_judged_after(tx, seq)?;
    let evaluated = evaluated(tx, state, &counted, &not_judged, gone)?;
    let delay = delay.filter(|_| source.runs());
    answer.collector = Some(v1::Collector {
        sensor_delay_seconds: delay.map(|d| d.seconds),
        sensor_delay_at: delay.map(|d| d.at),
        ..collector(level.as_ref(), &evaluated, &source)
    });
    answer.unevaluated = unevaluated_here(tx, rules, level.as_ref(), &source, &counted.lacked)?;
    answer
        .unevaluated
        .extend(not_judged_unevaluated(rules, &not_judged));
    answer.evaluated = Some(evaluated);
    answer.continue_after = Place::of(&id, last, &totals).map(|p| p.to_string());
    Ok(Ok(answer))
}

/// Where the answer starts: the number of the last row the caller was given and the totals its
/// place reached, both nothing without a place. The place is checked against the store's `id`,
/// the last number it gave a row (`given`) and its `totals` now; `None` for one it never printed.
fn start(
    after: Option<&Place>,
    id: &str,
    given: i64,
    totals: &[i64; events::TOTALS],
) -> Option<(i64, [i64; events::TOTALS])> {
    let Some(p) = after else {
        return Some((0, [0; events::TOTALS]));
    };
    let ours = Place::of(id, 0, &[0; events::TOTALS]).is_some_and(|o| o.store == p.store);
    // A number past any this store gave, or past what its totals reached, was never
    // printed by it; one that does not fit the store's numbers is no place at all.
    let seq = i64::try_from(p.seq).ok().filter(|s| *s <= given);
    let mut from = [0; events::TOTALS];
    let fits = from
        .iter_mut()
        .zip(&p.totals)
        .zip(totals)
        .all(|((f, p), now)| {
            i64::try_from(*p).is_ok_and(|p| {
                *f = p;
                p <= *now
            })
        });
    match seq {
        Some(seq) if ours && fits => Some((seq, from)),
        _ => None,
    }
}

/// What the collector's own files say now, and the evaluator's latest conclusion on the level as
/// it is served beside them, read from the store with what failed in the watcher holding `lock`.
fn source_and_level(
    tx: &Connection,
    args: &MatchesArgs,
    lock: &crate::watcher::Lock,
    now: i64,
) -> rusqlite::Result<(events::Source, Option<events::Level>)> {
    let failed = crate::watcher::failures(tx, lock)?;
    // The source as its own files say now, never as the last conclusion left it: it serves the
    // level when it found the collector stopped since that conclusion (`events::serve`).
    let source = events::source_now(tx, &args.system_root, now)?;
    let level = events::serve(
        events::level(tx, now)?,
        crate::watcher::events_failed(&failed),
        Some(&source),
        now,
    );
    Ok((source, level))
}

/// The rows of the record after `seq`, as many as the answer holds: the matches, the starts a rule
/// could not judge and whether more are left, in a message with nothing else set; the number of
/// the last row given, `seq` when none is; and whether the event of a row given is gone. Reads
/// from the store the rows, the findings, the checkouts, and each row's verdicts and sequence, and
/// from the log each row's lines; a failure to read the log is the reason.
fn rows_after(
    tx: &Connection,
    rules: &Rules,
    args: &MatchesArgs,
    now: i64,
    id: &str,
    seq: i64,
) -> rusqlite::Result<Result<(v1::Matches, i64, bool), String>> {
    // The rows after the place, one more than asked to tell whether more are left.
    let rows = events::recorded_after(tx, seq, args.limit + 1)?;
    // Polling an empty page still reports the frontier and losses, but has no
    // events or verdicts to link to projects and findings.
    let (refs, checkouts) = if rows.is_empty() {
        (BTreeMap::new(), Checkouts::new())
    } else {
        (finding_refs(tx, now)?, checkouts(tx)?)
    };
    let mut answer = v1::Matches::default();
    let mut last = seq;
    let mut bytes = 0;
    let mut gone = false;
    for row in &rows {
        if answer.matches.len() + answer.not_judged.len() == args.limit || bytes >= BYTES {
            answer.more = true;
            break;
        }
        let given = match events::at_line(&args.system_root, &row.at, row.inode, &row.line) {
            Ok(AtLine::Event(mut e, len)) => {
                bytes += len;
                match rehydrate_start(
                    &args.system_root,
                    &mut e,
                    row.parent.as_ref(),
                    row.responsible.as_ref(),
                ) {
                    Ok(parent_len) => bytes += parent_len,
                    Err(why) => return Ok(Err(why)),
                }
                Some(self::event(&e, row.at.run(), &checkouts))
            }
            // The line judged went from the log a moment ago, or another line is in its place:
            // the match is given, and that its event is gone said.
            Ok(AtLine::Gone | AtLine::NoLine) => {
                gone = true;
                None
            }
            Err(why) => return Ok(Err(why)),
        };
        let (rule, raised, mut findings) =
            rule_and_raised(rules, &row.rule, row.finding.as_deref(), &refs);
        let position = row.at.to_string();
        // The responder's verdicts about the match, read by the match; the finding its
        // latest suspicious one went to is named after the core's.
        let (verdicts, went_to) = verdicts_on(tx, id, &position, &row.rule, &refs)?;
        findings.extend(went_to);
        let steps = match steps_again(tx, &args.system_root, row.seq, &checkouts)? {
            Ok((steps, len)) => {
                bytes += len;
                steps
            }
            Err(why) => return Ok(Err(why)),
        };
        match &row.not_judged {
            None => answer.matches.push(v1::RuleMatch {
                verdicts,
                position,
                rule: Some(rule),
                event: given,
                raised: raised as i32,
                findings,
                steps,
            }),
            // A start the rule could not judge raised nothing: its findings are its verdicts'.
            Some(why) => {
                let (reason, cause) = why_not_judged(why, row.parent.as_ref());
                answer.not_judged.push(v1::NotJudged {
                    position,
                    rule: Some(rule),
                    event: given,
                    reason,
                    cause,
                    findings,
                    verdicts,
                });
            }
        }
        last = row.seq;
    }
    Ok(Ok((answer, last, gone)))
}

/// The rule named `name` as this build ships it, what became of its match by the `finding` the
/// record holds, and the findings it went to, named from `refs`.
fn rule_and_raised(
    rules: &Rules,
    name: &str,
    finding: Option<&str>,
    refs: &BTreeMap<String, v1::FindingRef>,
) -> (v1::Rule, v1::Raised, Vec<v1::FindingRef>) {
    let loaded = rules.by_name(name);
    match loaded.and_then(|l| Some((l.file, l.meta.as_ref()?))) {
        Some((file, meta)) => {
            let (raised, findings) = raised(meta, finding, refs);
            (sigma::rule(file, meta), raised, findings)
        }
        // A rule this build no longer ships, recorded by an earlier build of the same format:
        // given by its name, never left out, and what it raised left to the reader.
        None => (
            v1::Rule {
                name: name.to_string(),
                ..Default::default()
            },
            v1::Raised::Unspecified,
            Vec::new(),
        ),
    }
}

/// The responder's verdicts about the match of `rule` at `position`, read by the match, and the
/// finding its latest suspicious one went to, named from `refs`. `id` is the store's.
fn verdicts_on(
    tx: &Connection,
    id: &str,
    position: &str,
    rule: &str,
    refs: &BTreeMap<String, v1::FindingRef>,
) -> rusqlite::Result<(Option<v1::Verdicts>, Option<v1::FindingRef>)> {
    let said = verdict::listed(tx, "position = ?1 AND rule = ?2", &[&position, &rule])?;
    let went_to = verdict::finding_of_match(tx, position, rule)?;
    let went_to = went_to.and_then(|f| refs.get(&f).cloned());
    Ok((verdict::verdicts(said, Some(id), refs, None), went_to))
}

/// The earlier events of the sequence the row `seq` completed, each read again from the log at its
/// place, as the match's own, with the bytes read for them; a failure to read the log is the reason.
fn steps_again(
    tx: &Connection,
    root: &Path,
    seq: i64,
    checkouts: &Checkouts,
) -> rusqlite::Result<Result<(Vec<v1::Step>, usize), String>> {
    let mut steps = Vec::new();
    let mut bytes = 0;
    for (at, inode, line) in events::steps_of(tx, seq)? {
        let event = match events::at_line(root, &at, inode, &line) {
            Ok(AtLine::Event(e, len)) => {
                bytes += len;
                Some(self::event(&e, at.run(), checkouts))
            }
            Ok(AtLine::Gone | AtLine::NoLine) => None,
            Err(why) => return Ok(Err(why)),
        };
        steps.push(v1::Step {
            position: at.to_string(),
            gone: event.is_none(),
            event,
        });
    }
    Ok(Ok((steps, bytes)))
}

/// Why the rule could not judge the row's start, by the record's word for it, `why`, and for a
/// parent not known what kept `parent` from being found, as the contract gives both.
fn why_not_judged(why: &str, parent: Option<&crate::parents::Parent>) -> (i32, Option<i32>) {
    let reason = value_of::<v1::NotJudgedReason>(why);
    let cause = (reason == v1::NotJudgedReason::ParentNotKnown as i32)
        .then(|| parent.and_then(|p| p.cause))
        .flatten()
        .map(|c| value_of::<v1::ParentCause>(c.word()));
    (reason, cause)
}

/// How far the evaluator read and what the lines after the caller's place held: its `state`, the
/// counts (`counted`), the rows no rule could judge (`not_judged`), whether events or rows are
/// `gone`, and the time of its last write, read from the store.
fn evaluated(
    tx: &Connection,
    state: (v1::EvaluatorState, v1::BehindReason, Option<String>),
    counted: &events::Counted,
    not_judged: &BTreeMap<(String, String), i64>,
    gone: bool,
) -> rusqlite::Result<v1::Evaluated> {
    let events::Counted {
        tally,
        file_tally,
        shadowed,
        lacked: _,
        parents,
    } = counted;
    let n = |v: i64| v.max(0) as u64;
    Ok(v1::Evaluated {
        state: state.0 as i32,
        behind: state.1 as i32,
        reason_text: state.2.map(|r| whole(&r)),
        read_until_at: events::evaluated_at(tx)?,
        program_starts: n(tally.starts),
        file_events: n(file_tally.files),
        other: n(tally.other),
        unreadable_lines: n(tally.unreadable),
        unreadable_file_events: n(file_tally.unreadable),
        program_starts_lost: n(tally.lost),
        program_starts_unknown_losses: n(tally.unknown_gaps),
        file_events_lost: n(file_tally.lost),
        file_events_unknown_losses: n(file_tally.unknown_gaps),
        files_removed_unread: n(tally.removed_unread),
        gone,
        parents_seen: Some(v1::ParentsSeen {
            own_start: n(parents.0[0]),
            launchd: n(parents.0[1]),
            image_at_fork: n(parents.0[2]),
            not_found: n(parents.0[3]),
            forked: n(parents.0[4]),
        }),
        not_judged: not_judged.values().map(|c| n(*c)).sum(),
        sequence_shadowed: n(*shadowed),
        forks_lost: n(tally.forks_lost),
    })
}

/// The rules that judge nothing here, or only in part (`unevaluated`), by what the collector's
/// files say now (`source`), the level as served, and what the lines counted did not give
/// (`lacked`). Reads from the store only why file events are not collected.
fn unevaluated_here(
    tx: &Connection,
    rules: &Rules,
    level: Option<&events::Level>,
    source: &events::Source,
    lacked: &Lacked,
) -> rusqlite::Result<Vec<v1::Unevaluated>> {
    // Not installed as the source says now, whatever the last conclusion said.
    let all_err = |why: &str| -> [Result<(), String>; events::FILE_KINDS.len()] {
        std::array::from_fn(|_| Err(why.to_string()))
    };
    Ok(match level {
        _ if matches!(source, events::Source::NotInstalled) => {
            unevaluated(rules, &all_err(NOT_INSTALLED), None, None)
        }
        _ if matches!(source, events::Source::Paused { .. }) => {
            unevaluated(rules, &all_err(PAUSED), None, None)
        }
        Some(l) => {
            let collects = kinds_collected(tx, l, source)?;
            unevaluated(rules, &collects, Some(&l.arrivals), Some(lacked))
        }
        // Before any conclusion on the level nothing is known of what it records, but what the
        // lines counted so far, of a first pass under way, did not give.
        None => unevaluated(
            rules,
            &all_err(NOT_READ),
            Some(&Arrivals::default()),
            Some(lacked),
        ),
    })
}

/// Whether each kind of file event is collected here, or why not, by the level as served and what
/// the collector's files say now (`source`). Reads from the store why the files' reading failed.
fn kinds_collected(
    tx: &Connection,
    l: &events::Level,
    source: &events::Source,
) -> rusqlite::Result<[Result<(), String>; events::FILE_KINDS.len()]> {
    use rusqlite::OptionalExtension;
    // Why file events are not collected, with what the system said when the record of
    // what the collector records could not be read: as the files' coverage keeps it.
    let failed_files = (!l.files.collected)
        .then(|| {
            tx.query_row(
                "SELECT reason FROM coverage WHERE reader = ?1 AND kind = ?2
                         AND cause = 'failed' ORDER BY id DESC LIMIT 1",
                rusqlite::params![events::READER, events::KIND_FILES],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()
        })
        .transpose()?
        .flatten()
        .flatten();
    let now_kinds = match source {
        events::Source::Read(s) => Some(&s.kinds),
        _ => None,
    };
    Ok(std::array::from_fn(|k| {
        if k == events::CONNECTION_AT {
            let why = l.connections_not_collected();
            return why.map_or(Ok(()), |why| Err(why.to_string()));
        }
        if let Some(Err(not_collected)) = now_kinds.map(|ks| &ks[k]) {
            return Err(not_collected.reason());
        }
        match l.files.kinds[k].collected {
            true => Ok(()),
            false => Err(failed_files
                .clone()
                .or_else(|| l.files.kinds[k].why.clone())
                .unwrap_or_default()),
        }
    }))
}

/// Whether the evaluator has read the log up to about now, why not, and what failed, from the
/// evaluator's own writes and never from the times of the log's files. Failed when the level is
/// served failed, or when the log folder or a file in it cannot be read (`source`, with why).
/// Current only when a live watcher holds its lock, the evaluator that wrote last is the one its
/// lock file names, it has read every whole line it listed since its start, and either no whole
/// line waits past where the store says it read or it wrote within `LATE` seconds of now, either
/// way. Else behind: no watcher; another evaluator wrote last, or this one has lines left and
/// wrote within `LATE`, catching up; or it has been silent with lines left (it has not caught up,
/// or a line waits), because a full check holds the store, because another writer holds the run
/// lock, which is catching up while the watcher starts for as long as it lets its evaluator wait
/// for that lock (`watcher::CHECK_LIMIT`) and after that for as long as the watcher may go
/// untouched (`watcher::UNTOUCHED`), or with nobody holding it, catching up until `STALLED`, when
/// the watcher itself takes its evaluator as stalled, and not advancing after. Both `immunity
/// matches` and `immunity status` judge the evaluator here.
pub(crate) fn evaluator(
    tx: &Connection,
    home: &Path,
    lock: &crate::watcher::Lock,
    level: Option<&events::Level>,
    source: &events::Source,
    now: i64,
) -> rusqlite::Result<(v1::EvaluatorState, v1::BehindReason, Option<String>)> {
    use v1::{BehindReason as Why, EvaluatorState as State};
    if let Some(l) = level.filter(|l| l.state == events::FAILED) {
        return Ok((State::Failed, Why::Unspecified, l.reason.clone()));
    }
    let waiting = match source {
        events::Source::Failed(why) => {
            return Ok((State::Failed, Why::Unspecified, Some(why.clone())));
        }
        events::Source::Read(s) => s.waiting,
        events::Source::Paused { waiting } => *waiting,
        events::Source::NotInstalled => false,
    };
    let behind = |why| Ok((State::Behind, why, None));
    if !lock.watcher_alive() {
        return behind(Why::NoWatcher);
    }
    let Some((id, caught_up, at)) = events::evaluator(tx)? else {
        return behind(Why::CatchingUp);
    };
    if lock.evaluator() != Some(id) {
        return behind(Why::CatchingUp);
    }
    let silent = (now - at).abs();
    if silent <= LATE || (caught_up && !waiting) {
        return match caught_up {
            true => Ok((State::Current, Why::Unspecified, None)),
            false => behind(Why::CatchingUp),
        };
    }
    // Silent with lines left: the store is held, by a check or by another writer of Immunity
    // Core, or it stalled. A check says that it holds the store; any other writer is the watcher's
    // own reading, a command, or the evaluator itself. The watcher's first reading, which marks
    // its progress, holds the run lock for as long as it takes, so while the watcher starts the
    // bound is the wait it gives its evaluator for that lock (`watcher::CHECK_LIMIT`). After it
    // the lock may be the evaluator's own, which stalled holding it: the bound is then the time a
    // watcher goes untouched before it is taken as gone (`watcher::UNTOUCHED`). Past the bound
    // this is a stall whoever holds the lock. A lock that cannot be looked at is not taken as
    // held.
    if crate::status::check_holds_store(tx, home)? {
        return behind(Why::StoreHeld);
    }
    let bound = match lock.responsive() {
        Some((_, crate::watcher::LockState::Starting)) => crate::watcher::CHECK_LIMIT,
        _ => crate::watcher::UNTOUCHED,
    };
    let within = u64::try_from(silent).is_ok_and(|s| s <= bound.as_secs());
    if within && crate::store::run_held(home).unwrap_or(false) {
        return behind(Why::CatchingUp);
    }
    // Behind with nobody holding the store: it writes after each batch of the log, and a batch
    // can take longer than `LATE` to judge on a loaded Mac. One that had caught up writes only at
    // its conclusions, so a line that came a moment ago finds it silent for longer than `LATE`
    // too. Until its watcher takes it as stalled, both are catching up.
    match silent <= STALLED {
        true => behind(Why::CatchingUp),
        false => behind(Why::NotAdvancing),
    }
}

/// Whether anyone reads the event log now, by what `evaluator` says: caught up, or behind and on its
/// way, as while a check holds the store or through a long first pass. Without a watcher, before a
/// watcher that starts has its evaluator (`lock`), stalled, failed, or in a state this build does
/// not know, nobody does, and no rule watches whatever is recorded.
pub(crate) fn log_read(
    state: v1::EvaluatorState,
    behind: v1::BehindReason,
    lock: &crate::watcher::Lock,
) -> bool {
    use v1::{BehindReason as Why, EvaluatorState as State};
    match state {
        _ if lock.evaluator().is_none() => false,
        State::Current => true,
        State::Behind => matches!(behind, Why::CatchingUp | Why::StoreHeld),
        _ => false,
    }
}

/// What became of a match among the findings, and the findings it went to: what the evaluator
/// recorded with the match, `finding`.
fn raised(
    meta: &Meta,
    finding: Option<&str>,
    refs: &BTreeMap<String, v1::FindingRef>,
) -> (v1::Raised, Vec<v1::FindingRef>) {
    // A rule raises by its level; one whose set states none has a value of its own, so that
    // `below_high` keeps the meaning it had.
    if meta.level.is_none() {
        return (v1::Raised::LevelNotStated, Vec::new());
    }
    if !meta.raises() {
        return (v1::Raised::BelowHigh, Vec::new());
    }
    match finding {
        Some(id) => {
            // Every finding of a shipped rule is among them; the id alone stands for one that is
            // not.
            let finding = refs.get(id).cloned().unwrap_or(v1::FindingRef {
                id: id.to_string(),
                ..Default::default()
            });
            (v1::Raised::Finding, vec![finding])
        }
        None => (v1::Raised::NoFinding, Vec::new()),
    }
}

/// Every finding in the store, by id, as `immunity project` and the others name one.
fn finding_refs(conn: &Connection, now: i64) -> rusqlite::Result<BTreeMap<String, v1::FindingRef>> {
    let found = findings::all(conn, now)?;
    Ok(found
        .iter()
        .map(findings::item)
        .map(|i| (i.id.clone(), known::finding_ref(&i)))
        .collect())
}

/// When an event happened, as seconds and nanoseconds.
fn happened(e: &Evidence) -> Option<(i64, u32)> {
    events::instant(match e {
        Evidence::Start(s) => &s.timestamp,
        Evidence::File(f) => &f.timestamp,
    })
}

use crate::event_log::files::{SensorDelay, sensor_delay};
use crate::event_log::types::{Direction, instance};

/// A process the log gives the program of, and who it is as far as the log says.
fn program(executable: &str, who: &events::Identity, run: Option<u64>) -> v1::Process {
    let started = who.started.as_deref().and_then(events::instant);
    v1::Process {
        executable_text: whole(executable),
        pid: who.pid,
        pid_version: who.pid_version,
        started_at: started.map(|s| s.0),
        started_nanos: started.map(|s| s.1),
        user_id: who.user_id,
        real_user_id: who.users.real_user_id,
        group_id: who.users.group_id,
        real_group_id: who.users.real_group_id,
        instance: instance(run, who.pid, who.pid_version),
        ..Default::default()
    }
}

/// The process behind a file event, with its signer.
fn actor(f: &events::FileEvent, run: Option<u64>) -> v1::Process {
    codesign::with_signature(
        program(&f.executable, &f.instigator, run),
        codesign::Signed {
            signing_id: f.signing_id.as_deref(),
            team_id: f.team_id.as_deref(),
            platform_binary: f.platform_binary,
            codesigning_flags: f.codesigning_flags,
        },
    )
}

/// A value of one of the header's enums that count from 0, as the contract gives it: the enum with
/// `UNSPECIFIED` before the same names in the same order, which stands for any other number.
fn from_zero<E: TryFrom<i32> + Into<i32>>(n: Option<i64>) -> i32 {
    let n = n.and_then(|n| i32::try_from(n).ok()?.checked_add(1));
    n.and_then(|n| E::try_from(n).ok()).map_or(0, Into::into)
}

/// An item added to what starts by itself, as the contract gives it.
fn launch_item(i: &crate::event_log::types::LaunchItem) -> v1::LaunchItem {
    let signed = |s: &crate::event_log::types::Signed| v1::Process {
        executable_text: whole(&s.executable),
        signing_id_text: s.signing_id.as_deref().map(whole),
        team_id_text: s.team_id.as_deref().map(whole),
        ..Default::default()
    };
    use v1::LaunchItemType as T;
    v1::LaunchItem {
        // `es_btm_item_type_t` counts from 0.
        r#type: match i.item_type {
            Some(0) => T::UserItem,
            Some(1) => T::App,
            Some(2) => T::LoginItem,
            Some(3) => T::Agent,
            Some(4) => T::Daemon,
            _ => T::Unspecified,
        } as i32,
        legacy: i.legacy,
        managed: i.managed,
        user_id: i.user_id,
        program_text: i.program.as_deref().map(whole),
        item_url_text: whole(&i.item_url),
        app_url_text: i.app_url.as_deref().map(whole),
        instigator: i.instigator.as_ref().map(signed),
        app: i.app.as_ref().map(signed),
    }
}

/// A process the log gives the pid of, without its program, as the contract gives it: absent
/// when the log does not give its pid.
fn identity(who: &events::Identity, run: Option<u64>) -> Option<v1::Identity> {
    who.pid.map(|pid| v1::Identity {
        pid: Some(pid),
        pid_version: who.pid_version,
        instance: instance(run, Some(pid), who.pid_version),
    })
}

/// This Mac's live checkout ids by the path of their folders, for one answer. One in the home
/// folder is under the home folder's real path too, as macOS gives a path in an event.
pub(crate) type Checkouts = BTreeMap<std::ffi::OsString, String>;

pub(crate) fn checkouts(conn: &Connection) -> rusqlite::Result<Checkouts> {
    let Some(machine) = store::this_machine(conn)? else {
        return Ok(Checkouts::new());
    };
    let homes = crate::watched::homes(&store::user_home().unwrap_or_default());
    let mut held = Checkouts::new();
    for rel in store::live_checkouts(conn, &machine, None)? {
        let id = whole(&format!("checkout:{machine}/{rel}"));
        for home in &homes {
            let folder = crate::checkouts::path_of(home, &rel);
            held.insert(folder.into_os_string(), id.clone());
        }
    }
    Ok(held)
}

/// Try the recorded path itself, then each enclosing folder, without following links.
pub(crate) fn checkout(checkouts: &Checkouts, path: &str) -> Option<String> {
    let parents = path.rmatch_indices('/').map(|(i, _)| &path[..i]);
    std::iter::once(path)
        .chain(parents)
        .find_map(|folder| checkouts.get(std::ffi::OsStr::new(folder)))
        .cloned()
}

/// An event as the contract gives it: every field the log holds, each whole, but for the
/// secrets cut out of the arguments. `run` is the collector's run from the line's file name,
/// which scopes each process's `instance`; `None` leaves `instance` absent.
pub fn event(e: &Evidence, run: Option<u64>, checkouts: &Checkouts) -> v1::Event {
    let args = match e {
        Evidence::Start(s) => Args::raw(&s.args),
        Evidence::File(_) => Args(Vec::new()),
    };
    event_with(e, &args, Args::raw, run, checkouts)
}

/// The same, with a program start's arguments as given, already cut: a stored row's are read
/// back from the store (`finding_answer`). The start's own `args` are not read; a parent it
/// carries is given with its arguments as the store keeps them (`events::keep`). The line's
/// place is not stored, so `instance` is absent.
pub fn event_cut(e: &Evidence, args: &Args, checkouts: &Checkouts) -> v1::Event {
    event_with(e, args, Args::stored, None, checkouts)
}

/// Converts `e` to a contract event using `args` for a program start's arguments and
/// `parent_args` for any attached parent's arguments (`Args::raw` from the log, `Args::stored`
/// from the store).
fn event_with(
    e: &Evidence,
    args: &Args,
    parent_args: fn(&[String]) -> Args,
    run: Option<u64>,
    checkouts: &Checkouts,
) -> v1::Event {
    use v1::event::Body;
    let project = |path: &str| checkout(checkouts, path);
    let when = happened(e);
    let (happened_at, happened_nanos) = (when.map(|w| w.0), when.map(|w| w.1));
    v1::Event {
        body: Some(match e {
            Evidence::Start(s) => Body::ProgramStart(v1::ProgramStart {
                happened_at,
                happened_nanos,
                executable_checkout_id_text: project(&s.executable),
                process: Some(codesign::with_signature(
                    program(
                        &s.executable,
                        &events::Identity {
                            pid: Some(s.pid),
                            pid_version: s.who.pid_version,
                            started: s.who.started.clone(),
                            user_id: s.user_id,
                            users: s.who.users.clone(),
                        },
                        run,
                    ),
                    codesign::Signed {
                        signing_id: s.signing_id.as_deref(),
                        team_id: s.team_id.as_deref(),
                        platform_binary: s.platform_binary,
                        codesigning_flags: s.who.codesigning_flags,
                    },
                )),
                instigator: s.parent_executable.as_deref().map(|p| {
                    codesign::with_signature(
                        program(p, &s.who.instigator, run),
                        codesign::Signed {
                            signing_id: s.who.instigator_signing_id.as_deref(),
                            team_id: s.who.instigator_team_id.as_deref(),
                            platform_binary: s.who.instigator_platform_binary,
                            codesigning_flags: s.who.instigator_codesigning_flags,
                        },
                    )
                }),
                parent_pid: s.parent_pid,
                args_text: args.shown(whole),
                cuts: cuts(args),
                working_directory_checkout_id_text: s
                    .working_directory
                    .as_deref()
                    .and_then(project),
                working_directory_text: s.working_directory.as_deref().map(whole),
                parent: identity(&s.who.parent, run),
                script_checkout_id_text: s.who.script.as_deref().and_then(project),
                script_text: s.who.script.as_deref().map(whole),
                responsible: identity(&s.who.responsible, run),
                process_group_id: s.who.process_group,
                parent_seen: (s.parent_seen.as_deref()).map(|p| {
                    let args = parent_args(p.args.as_deref().unwrap_or_default());
                    seen(p, &args)
                }),
                responsible_program_text: s.responsible_program.as_deref().map(whole),
            }),
            Evidence::File(f) if let Some(s) = &f.ssh_sign_in => Body::SshSignIn(v1::SshSignIn {
                happened_at,
                happened_nanos,
                accepted: s.success,
                result: from_zero::<v1::SshSignInResult>(s.result_type),
                account_text: s.username.as_deref().map(whole),
                user_id: s.user_id,
                source_address_text: s.source_address.as_deref().map(whole),
                source_address_type: from_zero::<v1::SourceAddressType>(s.source_address_type),
                instigator: Some(actor(f, run)),
            }),
            Evidence::File(f) if let Some(c) = &f.connection => {
                let args = parent_args(&c.args);
                Body::Connection(v1::Connection {
                    happened_at,
                    happened_nanos,
                    direction: match c.direction {
                        Direction::In => v1::ConnectionDirection::In,
                        Direction::Out => v1::ConnectionDirection::Out,
                    } as i32,
                    protocol: c.protocol.into(),
                    remote_address_text: whole(&c.remote_address),
                    remote_port: c.remote_port.into(),
                    local_address_text: c.local_address.as_deref().map(whole),
                    local_port: c.local_port.map(Into::into),
                    remote_name_text: c.remote_name.as_deref().map(whole),
                    process: Some(actor(f, run)),
                    args_text: args.shown(whole),
                    cuts: cuts(&args),
                    parent_executable_text: c.parent.as_deref().map(whole),
                })
            }
            Evidence::File(f) => Body::FileEvent(v1::FileEvent {
                happened_at,
                happened_nanos,
                action: value_of::<v1::FileAction>(f.action),
                path_checkout_id_text: project(&f.path),
                path_text: whole(&f.path),
                source_checkout_id_text: f.source.as_deref().and_then(project),
                source_text: f.source.as_deref().map(whole),
                attribute_text: f.attribute.as_deref().map(whole),
                launch_item: f.launch_item.as_deref().map(launch_item),
                instigator: Some(actor(f, run)),
            }),
        }),
    }
}

/// Rehydrates a program start read from the log with the parent and responsible program kept on
/// its recorded match, reading the parent's arguments and signer again when its own log line
/// is still the start of the process the child's parent token names (`parents::read_args`).
/// Returns the length of the parent's line read from the log, or `0` when none was read. A
/// failure to read the log is the reason, in the program's words.
pub(crate) fn rehydrate_start(
    root: &Path,
    event: &mut Evidence,
    parent: Option<&crate::parents::Parent>,
    responsible: Option<&std::sync::Arc<str>>,
) -> Result<usize, String> {
    let s = match event {
        Evidence::Start(s) => s,
        // Of these only a connection's row names a start, the one it joined.
        Evidence::File(f) => {
            let Some((at, parent)) = parent.and_then(|p| Some((p.at.as_ref()?, &p.program))) else {
                return Ok(0);
            };
            return crate::parents::rejoin(root, f, at, parent.clone());
        }
    };
    let mut len = 0;
    if let Some(p) = parent {
        let mut p = p.clone();
        len = crate::parents::read_args(root, &mut p, &s.who.parent)?;
        s.parent_seen = Some(Box::new(p));
    }
    s.responsible_program = responsible.cloned();
    Ok(len)
}

/// A parent as the contract gives it: how it was found, its program, its signer, its arguments
/// already cut, and why they are not given.
fn seen(p: &crate::parents::Parent, args: &Args) -> v1::ParentSeen {
    let signer = p.signer.as_ref();
    v1::ParentSeen {
        found: value_of::<v1::ParentFound>(p.found.word()),
        executable_text: p.program.as_deref().map(whole),
        args_text: args.shown(whole),
        cuts: cuts(args),
        cause: p.cause.map(|c| value_of::<v1::ParentCause>(c.word())),
        signing_id_text: signer.and_then(|s| s.signing_id.as_deref()).map(whole),
        team_id_text: signer.and_then(|s| s.team_id.as_deref()).map(whole),
        platform_binary: signer.and_then(|s| s.platform_binary),
        codesigning_flags: codesign::flags(signer.and_then(|s| s.codesigning_flags)),
    }
}

/// What was cut out of arguments, as the contract lists it beside them.
pub fn cuts(args: &Args) -> Vec<v1::Cut> {
    args.cuts()
        .into_iter()
        .map(|c| v1::Cut {
            argument: c.argument as u32,
            kind: c.kind,
            length: c.length as u64,
        })
        .collect()
}

/// The collector as its own files say at the answer (`source`), as a reading judges it: not
/// installed, refused, failing or silent as they say, and failed when its log cannot be read. Its
/// state is `running` only while the answer can be quiet by what `evaluated` holds: else `failed`
/// or `behind`, so that a reader built before `evaluated` never takes the answer for quiet. What
/// arrives is the evaluator's latest conclusion's (`level`), as of `status_read_at`.
fn collector(
    level: Option<&events::Level>,
    e: &v1::Evaluated,
    source: &events::Source,
) -> v1::Collector {
    let looked = match source {
        events::Source::Read(s) => Some(s.as_ref()),
        _ => None,
    };
    let whole = e.unreadable_lines
        + e.unreadable_file_events
        + e.program_starts_lost
        + e.program_starts_unknown_losses
        + e.file_events_lost
        + e.file_events_unknown_losses
        + e.files_removed_unread
        + e.not_judged
        + e.sequence_shadowed
        + e.forks_lost
        == 0
        && !e.gone;
    use v1::CollectorState as C;
    let state = match (source, e.state()) {
        (_, v1::EvaluatorState::Failed) | (events::Source::Failed(_), _) => C::Failed as i32,
        (events::Source::NotInstalled, _) => C::NotInstalled as i32,
        (events::Source::Paused { .. }, _) => C::Paused as i32,
        (events::Source::Read(s), state) if s.state == events::RUNNING => {
            match state == v1::EvaluatorState::Current && whole {
                true => C::Running as i32,
                false => C::Behind as i32,
            }
        }
        (events::Source::Read(s), _) => value_of::<C>(s.state),
    };
    let none = Arrivals::default();
    let arrivals = level.map_or(&none, |l| &l.arrivals);
    v1::Collector {
        state,
        said_by: looked
            .and_then(|s| s.said.as_ref())
            .map(|(by, _)| by.to_string()),
        said_text: looked
            .and_then(|s| s.said.as_ref())
            .map(|(_, said)| said.said()),
        written_at: looked.and_then(|s| s.written),
        file_events_collected: looked.is_some_and(|s| s.collects),
        status_state: level.map(|l| value_of::<C>(&l.state)),
        status_read_at: level.map(|l| l.read_at),
        foreign_files: looked.map_or(0, |s| s.foreign),
        not_kept: arrivals.named(Arrival::NotKept),
        kept_never_filled: arrivals.named(Arrival::Kept(None)),
        not_yet_known: arrivals.named(Arrival::Unknown),
        arriving: arrivals.arriving(),
        no_longer_arriving: arrivals.no_longer(),
        ..Default::default()
    }
}

/// The rules that judge nothing here, or only in part, each with why, in the order they are
/// shipped. `collects` is whether file events are collected here, or why not; `arrivals` what
/// the core's latest reading says of what a collector may keep, so that a rule that reads one
/// that does not arrive judges nothing; `lacked` what the lines this answer judged did not give,
/// so that a rule that was not asked about some of them, or was asked without what it reads, is
/// named whatever the store says. Both `None` when no collector is installed.
///
/// What this list says rests on the lines read: the store can only add to it. A reading older
/// than the lines, as after a downgrade with the app closed, never makes a stretch whose lines
/// lack a field look judged.
fn unevaluated(
    rules: &Rules,
    collects: &[Result<(), String>; events::FILE_KINDS.len()],
    arrivals: Option<&Arrivals>,
    lacked: Option<&Lacked>,
) -> Vec<v1::Unevaluated> {
    let not_arriving = arrivals.map_or(0, Arrivals::not_arriving);
    let not_yet_known = arrivals.map_or(0, Arrivals::not_yet_known);
    let lacked_of = |l: &Loaded| {
        let kinds = l.kinds(rules).into_iter();
        lacked.map_or(0, |lk| kinds.fold(0, |set, k| set | lk.of(k)))
    };
    use v1::UnevaluatedReason as Why;
    let texts = |items: &[String]| items.iter().map(|s| whole(s)).collect();
    rules
        .rules
        .iter()
        .filter_map(|l| {
            // For a rule a translated set did not take, what the translation said of it.
            let said = l.detail.map(str::to_string);
            let missing_file = missing_file_detail(collects, l.file_kinds);
            let (why, fields, detail): (Why, Vec<String>, Option<String>) =
                match (&l.placement, missing_file) {
                    (Placement::NotEvaluated(r), _) => match r {
                        Reason::NeedsEvents(c) => (Why::NeedsEvents, Vec::new(), Some(c.clone())),
                        Reason::NeedsFields(f) => (Why::NeedsFields, texts(f), said),
                        Reason::KeywordSearch => (Why::KeywordSearch, Vec::new(), None),
                        Reason::NotParsed(s) => (Why::NotParsed, Vec::new(), Some(s.clone())),
                        Reason::Sequence => (Why::Sequence, Vec::new(), said),
                        Reason::NotEql => (Why::NotEql, Vec::new(), said),
                        Reason::BackslashInWildcard => (Why::BackslashInWildcard, Vec::new(), said),
                        Reason::SpansKinds => (Why::SpansKinds, Vec::new(), said),
                        Reason::NeverTrue => (Why::NeverTrue, Vec::new(), said),
                        Reason::Regex => (Why::Regex, Vec::new(), said),
                        Reason::Unsupported => (Why::Unsupported, Vec::new(), said),
                        Reason::Function => (Why::Function, Vec::new(), said),
                    },
                    (_, Some(why)) => (Why::NotCollected, Vec::new(), Some(why)),
                    // A line that did not give it says more than that nothing is known of it.
                    _ if l.silenced_by(not_arriving)
                        && !l.silenced_by(lacked_of(l) & not_yet_known) =>
                    {
                        (
                            Why::NotCollected,
                            texts(&l.needs_fields),
                            arrivals
                                .and_then(|a| a.worst(l.needs & not_arriving).why())
                                .map(str::to_string),
                        )
                    }
                    _ if l.silenced_by(lacked_of(l)) => (
                        Why::NotCollected,
                        texts(&l.needs_fields),
                        Some(events::NOT_IN_LINES.to_string()),
                    ),
                    (Placement::InPart(branches), _) => {
                        let mut fields: Vec<String> =
                            branches.iter().flat_map(|b| b.fields.clone()).collect();
                        fields.sort();
                        fields.dedup();
                        // What a translation left out that is not a missing field, such as a
                        // pattern it could not carry, as it wrote it.
                        let left: Vec<&str> = branches
                            .iter()
                            .filter(|b| b.fields.is_empty())
                            .filter_map(|b| b.said.as_deref())
                            .collect();
                        let detail = (!left.is_empty()).then(|| left.join("; "));
                        (Why::InPart, texts(&fields), detail)
                    }
                    (Placement::Evaluated, _) => return None,
                };
            Some(v1::Unevaluated {
                fields_text: fields,
                detail_text: detail.map(|d| whole(&d)),
                ..listed(l, why)
            })
        })
        .collect()
}

/// Why the kinds of file events a rule reads, `file_kinds`, are not all collected, by `collects`;
/// `None` when they are.
fn missing_file_detail(
    collects: &[Result<(), String>; events::FILE_KINDS.len()],
    file_kinds: events::FileKinds,
) -> Option<String> {
    let mut missing_mask: events::FileKinds = 0;
    let mut first_why: Option<&str> = None;
    for (k, c) in collects.iter().enumerate() {
        if file_kinds & (1 << k) != 0
            && let Err(why) = c
        {
            missing_mask |= 1 << k;
            first_why.get_or_insert(why.as_str());
        }
    }
    let why = first_why?;
    // For create and rename, keep the existing message verbatim; for any rare kind, name the
    // kind in the detail.
    if missing_mask & !events::FILE_CREATE_RENAME == 0 {
        Some(why.to_string())
    } else {
        let names = events::file_kind_names(missing_mask).join(", ");
        Some(format!("{names}: {why}"))
    }
}

/// A shipped rule as `unevaluated` names it, with `why`.
fn listed(l: &Loaded, why: v1::UnevaluatedReason) -> v1::Unevaluated {
    let meta = l.meta.as_ref();
    v1::Unevaluated {
        file: l.file.to_string(),
        name: meta.map(|m| m.name.clone()),
        id_text: meta.map(|m| whole(&m.id)),
        title_text: meta.map(|m| whole(&m.title)),
        level: meta.map(sigma::level),
        reason: why as i32,
        source: l.source.name.to_string(),
        set: l.source.set.to_string(),
        ..Default::default()
    }
}

/// The rules that could not judge events after the caller's place, by the count of rows
/// of each rule and reason (`events::not_judged_after`), in the order they are shipped, then any
/// this build does not ship, by name, as the record names them. A rule can appear once for each
/// reason.
fn not_judged_unevaluated(
    rules: &Rules,
    counts: &BTreeMap<(String, String), i64>,
) -> Vec<v1::Unevaluated> {
    let reasons = [
        (
            events::PARENT_NOT_KNOWN,
            v1::UnevaluatedReason::ParentNotKnown,
        ),
        (
            events::EFFECTIVE_PARENT_NOT_KNOWN,
            v1::UnevaluatedReason::EffectiveParentNotKnown,
        ),
        (
            events::SIGNER_NOT_KNOWN,
            v1::UnevaluatedReason::SignerNotKnown,
        ),
        (
            events::CONNECTION_NOT_KNOWN,
            v1::UnevaluatedReason::ConnectionNotKnown,
        ),
    ];
    // The signer's reason counts starts and the other events together, which the record does not
    // tell apart; the parent's reasons are of starts alone.
    let counted = |word: &str, c: &i64, mut u: v1::Unevaluated| {
        let count = Some(c.max(&0).unsigned_abs());
        match [events::SIGNER_NOT_KNOWN, events::CONNECTION_NOT_KNOWN].contains(&word) {
            true => u.events = count,
            false => u.starts = count,
        }
        u
    };
    let mut out = Vec::new();
    for l in &rules.rules {
        let Some(meta) = &l.meta else { continue };
        for (word, why) in reasons {
            if let Some(c) = counts.get(&(meta.name.clone(), word.to_string())) {
                out.push(counted(word, c, listed(l, why)));
            }
        }
    }
    for ((name, word), c) in counts {
        if rules.by_name(name).is_none() {
            let named = v1::Unevaluated {
                name: Some(name.clone()),
                reason: value_of::<v1::UnevaluatedReason>(word),
                ..Default::default()
            };
            out.push(counted(word, c, named));
        }
    }
    out
}

#[cfg(test)]
mod tests;
