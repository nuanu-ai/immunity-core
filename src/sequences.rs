//! Sequences of events: a rule that matches when its steps happen in order, each step an event
//! of its own, for one key, within a span: "first A, then B". The meaning is Elasticsearch's, of
//! an EQL `sequence by <keys> with maxspan=<span>`, as its `SequenceMatcher` evaluates it; the
//! shape of the rule file is Sigma's correlation, `temporal_ordered` (`correlation`).
//!
//! Why this code is the core's own. The rules on where our own code ends ask for a tested
//! implementation where a mistake would be silent, and none exists in a form the core can take:
//! no Rust crate evaluates EQL sequences, Elasticsearch's matcher is Java inside Elasticsearch,
//! Endgame's `eql` is Python, and `rsigma-eval` is a second Sigma engine whose correlations leave
//! order, ties and overlap undefined. So the matcher follows Elasticsearch's own, as read in its
//! source (`SequenceMatcher`, `OrdinalGroup`, `Sequence`), and the tests hold it to the 25 cases of
//! Elasticsearch's `sequences.series-spec` (`tests/eql/`). What it does:
//! - an event of the first step starts a pending sequence for its key;
//! - an event of step k takes, for its key, the newest pending sequence that has reached step
//!   k − 1, and every older one goes with it; then the span is checked from the first event, the
//!   bound included: a sequence completed `maxspan` after it began counts, a millisecond later it
//!   does not;
//! - an event that matches several steps is taken for the last of them first, so it never
//!   completes with itself;
//! - a key that is absent never matches;
//! - `with runs=N` is the step N times, as Elasticsearch's documentation says it is.
//!
//! An event is fed as it is read, in the order of the log. A step takes only a pending sequence of
//! an earlier line, so of those pending in one group only the newest can ever be taken: a group
//! keeps that one alone, and a newer one takes its place.
//!
//! What is Immunity Core's own:
//! - Order. An event's place is its place in the log, and a time is used for the span and for the
//!   clock alone. The span is checked, as Elasticsearch checks it, between the event's own time and
//!   the first event's, each cut to the millisecond. The clock is the latest time read: a line
//!   earlier than it by more than τ is the clock set back, and what was pending is dropped.
//!   Elasticsearch orders by time, so where two lines' times are the other way round from their
//!   places, the core may find or miss a sequence Elasticsearch would not.
//! - The state is a function of the log's lines and the place, as the parent of a start is
//!   (`parents`). It lives in the reader's memory beside the memory of processes, is built again
//!   with it, and is moved by the same lines (`events::scan`). What is pending at a time depends
//!   only on the events of the longest `maxspan` before it, so a reader that builds it at a place
//!   evaluates the steps over that window before the place and only reads the times and numbers
//!   of the lines before it (`events::Walk`). No table and no file holds it.
//! - The shadow. Where something was lost, the steps of a sequence may be in what was lost: after
//!   a gap in eslogger's numbering, a filter's marker, a line that could not be read, a restart of
//!   the collector or a boot, the clock set back, and the start of the log, every line judged for
//!   as long as the window is counted (`State::shadowed`), the same lines whoever reads them.
//! - Keys: a process is its pid and start time; a parent is its pid and start time when the
//!   memory of processes holds the process that drew its token's version, else its token; the
//!   keys of one Mac are one; any other key is the line's value, kept as a hash. Nothing is joined
//!   across a restart.
//!
//! A pending sequence holds where its events are and when it began: places, hashes and times,
//! never an event or a command line.

use crate::sigma::unknown::Answer;
use crate::sigma::{Kind, Rules, Schema, Subject};
use serde_norway::Value;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;

/// How far back, in milliseconds, a line's time may step before it is taken for the clock set
/// back: τ. It is above any skew between the times of events the kernel makes at once (an
/// estimate: Endpoint Security stamps each message as it is made, on several cores), and a third
/// of the shortest `maxspan` of Elastic's sequence rules for macOS, 3 s, so a clock set back by
/// less than a sequence can span is not taken for time going on. The window and the shadow are
/// the longest `maxspan` and τ: τ covers a line taken at a later time than its own.
pub const TAU: i64 = 1_000;

/// The longest span a sequence rule may give, in milliseconds: a day, the span the log keeps
/// (`events::DAY`). A sequence longer than that could never be seen whole.
const LONGEST: i64 = 24 * 60 * 60 * 1_000;

/// The keys of a correlation document the core reads; any other is refused, so that nothing it
/// does not evaluate passes as evaluated.
const CORRELATION: [&str; 5] = ["type", "rules", "group-by", "aliases", "timespan"];

/// A sequence rule's correlation document, in the shape of Sigma's correlation specification
/// 2.1.0: `type: temporal_ordered`, the steps in order by their documents' ids (`rules`), the keys
/// (`group-by`), the field a key is for each step where it differs (`aliases`), and the span
/// (`timespan`), Elastic's `maxspan`.
#[derive(Debug, PartialEq)]
pub(crate) struct Correlation {
    /// A step listed N times in a row is Elastic's `with runs=N`.
    pub steps: Vec<String>,
    pub group_by: Vec<String>,
    /// For a key of `group_by` that differs by step: each step's id, and its field.
    pub aliases: BTreeMap<String, BTreeMap<String, String>>,
    /// In milliseconds.
    pub maxspan: i64,
}

/// The correlation of a rule's last document, or why it cannot be read.
pub(crate) fn correlation(doc: &Value) -> Result<Correlation, String> {
    let c = &doc["correlation"];
    let Some(map) = c.as_mapping() else {
        return Err("the correlation is not a mapping".into());
    };
    for k in map.keys() {
        match k.as_str() {
            Some(k) if CORRELATION.contains(&k) => {}
            _ => return Err(format!("the core reads no key {k:?} of a correlation")),
        }
    }
    if c["type"].as_str() != Some("temporal_ordered") {
        return Err("only a correlation of type temporal_ordered is read".into());
    }
    let texts = |v: &Value, what: &str| -> Result<Vec<String>, String> {
        match v {
            Value::Null => Ok(Vec::new()),
            Value::Sequence(items) => (items.iter())
                .map(|i| i.as_str().map(str::to_string))
                .collect::<Option<_>>()
                .ok_or(format!("the correlation's {what} are not texts")),
            _ => Err(format!("the correlation's {what} are not a list")),
        }
    };
    let steps = texts(&c["rules"], "rules")?;
    if steps.len() < 2 {
        return Err("a sequence has at least two steps".into());
    }
    let mut aliases = BTreeMap::new();
    match &c["aliases"] {
        Value::Null => {}
        Value::Mapping(m) => {
            for (alias, fields) in m {
                let fields = (fields.as_mapping().into_iter().flatten())
                    .map(|(s, f)| Some((s.as_str()?.to_string(), f.as_str()?.to_string())))
                    .collect::<Option<BTreeMap<_, _>>>();
                // An alias that names no field for a step is refused with the step (`sequence`).
                match (alias.as_str(), fields) {
                    (Some(a), Some(f)) => aliases.insert(a.to_string(), f),
                    _ => return Err("an alias is not a mapping of steps to fields".into()),
                };
            }
        }
        _ => return Err("the correlation's aliases are not a mapping".into()),
    }
    let maxspan = (c["timespan"].as_str())
        .and_then(span)
        .ok_or("the correlation's timespan is not whole seconds from 1 s to a day, as 60s")?;
    Ok(Correlation {
        steps,
        group_by: texts(&c["group-by"], "group-by")?,
        aliases,
        maxspan,
    })
}

/// A span as the translator writes a timespan, whole seconds, in milliseconds. Sigma also allows
/// minutes, hours and days; no translated rule gives one, and one is refused rather than read.
fn span(text: &str) -> Option<i64> {
    let ms = text
        .strip_suffix('s')?
        .parse::<i64>()
        .ok()?
        .checked_mul(1_000)?;
    (ms > 0 && ms <= LONGEST).then_some(ms)
}

impl Correlation {
    /// The fields the step `id` is keyed by, each once, in order of their names, as a translated
    /// step states them (`step_keys`).
    pub fn names(&self, id: &str) -> Vec<String> {
        let mut names: Vec<String> = (self.group_by.iter())
            .filter_map(|g| match self.aliases.get(g) {
                Some(by_step) => by_step.get(id).cloned(),
                None => Some(g.clone()),
            })
            .collect();
        names.sort();
        names.dedup();
        names
    }
}

/// What a sequence's key is made of, by field.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Field {
    /// Elastic's `process.entity_id`: the process by its pid and start time.
    Process,
    /// `process.parent.entity_id`, on a program start.
    Parent,
    /// `host.id`, `host.hostname` and `agent.id`: the one Mac.
    Host,
    /// `process.pid`.
    Pid,
    /// `process.parent.pid`, on a program start.
    ParentPid,
    /// `user.id` on a file event: the effective user of the process that did it, from its audit
    /// token, as Elastic gives it. On a program start it is a field of the start (`Given`).
    User,
    /// A field of the step's schema and kind, by its place there, as its text.
    Given(usize),
}

impl Field {
    /// Whether it is read from who a process is, which only a collector that keeps `identity`
    /// writes.
    fn who(self) -> bool {
        matches!(self, Field::Process | Field::Parent | Field::User)
    }
}

/// The field a key's name is on a step of `kind` under `schema`; `None` for one its events do not
/// give.
fn field(name: &str, kind: Kind, schema: &Schema) -> Option<Field> {
    let given = |names: Vec<&str>| names.iter().position(|n| *n == name).map(Field::Given);
    match (name, kind) {
        ("process.entity_id", _) => Some(Field::Process),
        ("process.parent.entity_id", Kind::Process) => Some(Field::Parent),
        ("host.id" | "host.hostname" | "agent.id", _) => Some(Field::Host),
        ("process.pid", _) => Some(Field::Pid),
        ("process.parent.pid", Kind::Process) => Some(Field::ParentPid),
        ("user.id", Kind::File) => Some(Field::User),
        (_, Kind::Process) => given(schema.process.iter().map(|(n, _)| *n).collect()),
        (_, Kind::File) => given(schema.file.iter().map(|(n, _)| *n).collect()),
    }
}

/// A sequence rule as it is evaluated: its steps in order, each by its document among
/// `Rules::steps`, each step's key, and its span.
#[derive(Debug)]
pub(crate) struct Sequence {
    pub steps: Vec<usize>,
    /// For each step, the fields of its key, in the order of `group-by`.
    pub keys: Vec<Vec<Field>>,
    pub maxspan: i64,
    /// The keys read from who a process is, which only a collector that keeps `identity` writes,
    /// by their names.
    pub who: Vec<String>,
}

/// Why a correlation cannot be evaluated as a sequence of its documents.
#[derive(Debug, PartialEq)]
pub(crate) enum Refused {
    /// It names a step no document of the file is, or an alias that does not name every step.
    NotRead(String),
    /// Keys the events of some step do not give.
    Fields(Vec<String>),
}

/// The sequence `c` makes of the file's step documents, each its id, its place among
/// `Rules::steps` and its kind, under `schema`.
pub(crate) fn sequence(
    c: &Correlation,
    docs: &[(String, usize, Kind)],
    schema: &Schema,
) -> Result<Sequence, Refused> {
    let (mut lacking, mut who) = (Vec::new(), Vec::new());
    let (mut steps, mut keys) = (Vec::new(), Vec::new());
    for id in &c.steps {
        let Some((_, at, kind)) = docs.iter().find(|(d, _, _)| d == id) else {
            return Err(Refused::NotRead(format!(
                "no document of the file is the step {id}"
            )));
        };
        let mut key = Vec::new();
        for g in &c.group_by {
            let name = match c.aliases.get(g) {
                Some(by_step) => by_step.get(id).ok_or_else(|| {
                    Refused::NotRead(format!("the alias {g} names no field for the step {id}"))
                })?,
                None => g,
            };
            match field(name, *kind, schema) {
                Some(f) => {
                    if f.who() && !who.contains(name) {
                        who.push(name.clone());
                    }
                    key.push(f);
                }
                None => lacking.push(name.clone()),
            }
        }
        steps.push(*at);
        keys.push(key);
    }
    if let Some((id, _, _)) = docs.iter().find(|(d, _, _)| !c.steps.contains(d)) {
        return Err(Refused::NotRead(format!(
            "the document {id} is no step of the correlation"
        )));
    }
    if let Some(alias) = c.aliases.keys().find(|a| !c.group_by.contains(a)) {
        return Err(Refused::NotRead(format!(
            "the alias {alias} is no key of group-by"
        )));
    }
    if !lacking.is_empty() {
        lacking.sort();
        lacking.dedup();
        return Err(Refused::Fields(lacking));
    }
    Ok(Sequence {
        steps,
        keys,
        maxspan: c.maxspan,
        who,
    })
}

/// A part of a key, as compared.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Part {
    /// A process by its pid and its start time, in nanoseconds since the epoch.
    Process(i64, i64),
    /// A parent the memory of processes does not hold, by its token: pid and pid version.
    Token(i64, i64),
    /// The one Mac.
    Host,
    /// A value, by the hash of its text: no text of a line is held.
    Value(String),
}

/// The key an event gives for a step whose key is `fields`, under `schema`; `None` when a part of
/// it is absent, which never matches. `named` is the start time of the process that drew the
/// parent token's version, when the memory of processes holds it (`parents::Table::start`).
fn key(
    fields: &[Field],
    schema: &Schema,
    subject: Subject,
    named: Option<i64>,
) -> Option<Vec<Part>> {
    let value = |text: &str| Part::Value(crate::events::line_hash(text.as_bytes()));
    let process =
        |pid: Option<i64>, started: Option<&str>| Some(Part::Process(pid?, nanos(started?)?));
    fields
        .iter()
        .map(|f| match (f, subject) {
            (Field::Process, Subject::Start(s)) => process(Some(s.pid), s.who.started.as_deref()),
            (Field::Process, Subject::File(e)) => {
                process(e.instigator.pid, e.instigator.started.as_deref())
            }
            (Field::Parent, Subject::Start(s)) => {
                let (pid, version) = (s.who.parent.pid?, s.who.parent.pid_version);
                Some(match named {
                    Some(started) => Part::Process(pid, started),
                    None => Part::Token(pid, version?),
                })
            }
            (Field::Host, _) => Some(Part::Host),
            (Field::Pid, Subject::Start(s)) => Some(value(&s.pid.to_string())),
            (Field::Pid, Subject::File(e)) => e.instigator.pid.map(|p| value(&p.to_string())),
            (Field::ParentPid, Subject::Start(s)) => s.parent_pid.map(|p| value(&p.to_string())),
            (Field::Given(i), Subject::Start(s)) => (schema.process.get(*i))
                .and_then(|(_, take)| take(s))
                .map(|v| value(&v)),
            (Field::Given(i), Subject::File(e)) => (schema.file.get(*i))
                .and_then(|(_, take)| take(e, &e.path))
                .map(|v| value(&v)),
            (Field::User, Subject::File(e)) => e.instigator.user_id.map(|u| value(&u.to_string())),
            (Field::Parent | Field::ParentPid, Subject::File(_))
            | (Field::User, Subject::Start(_)) => None,
        })
        .collect()
}

/// A time as eslogger writes it, in nanoseconds since the epoch: how a process's start time is
/// compared. `None` for a text that is no time.
pub(crate) fn nanos(text: &str) -> Option<i64> {
    let (secs, nanos) = crate::events::instant(text)?;
    secs.checked_mul(1_000_000_000)?
        .checked_add(i64::from(nanos))
}

/// What a line's head says, read the same way by every reader whether it evaluates the line or
/// only walks past it: its time and its number in eslogger's numbering.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Facts {
    /// In milliseconds since the epoch.
    pub time: Option<i64>,
    pub numbered: Numbered,
}

/// A line's place in eslogger's numbering, which is kept per kind of event.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) enum Numbered {
    #[default]
    None,
    Start(u64),
    /// A file event, by its kind's place in `events::FILE_KINDS`.
    File(usize, u64),
    /// The filter's marker for a message it could not read: a number was taken.
    Marker,
}

/// The marker the filter writes for a message it could not read (`events::Line::Marker`).
const MARKER: &[u8] = br#"{"unreadable":true}"#;

/// Where `needle` first stands in `hay`. A key with its quotes cannot stand inside a JSON text,
/// whose quotes are escaped, so the first is the key.
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len())
        .position(|w| w == needle)
        .map(|at| at + needle.len())
}

/// What a line's head says: its time, and its number with the kind of its `event`.
pub(crate) fn facts(line: &[u8]) -> Facts {
    if line == MARKER {
        return Facts {
            time: None,
            numbered: Numbered::Marker,
        };
    }
    let time = find(line, br#""time":""#).and_then(|at| {
        let end = line[at..].iter().position(|b| *b == b'"')?;
        let (secs, nanos) = crate::events::instant(std::str::from_utf8(&line[at..at + end]).ok()?)?;
        Some(secs.checked_mul(1_000)? + i64::from(nanos / 1_000_000))
    });
    let seq = find(line, br#""seq_num":"#).and_then(|at| {
        let n = line[at..].iter().take_while(|b| b.is_ascii_digit()).count();
        std::str::from_utf8(&line[at..at + n]).ok()?.parse().ok()
    });
    let kind = || {
        let at = find(line, br#""event":{""#)?;
        let end = line[at..].iter().position(|b| *b == b'"')?;
        Some(&line[at..at + end])
    };
    let numbered = match seq {
        None => Numbered::None,
        Some(n) => match kind() {
            Some(b"exec") => Numbered::Start(n),
            Some(k) => (crate::events::FILE_KINDS.iter())
                .position(|f| f.as_bytes() == k)
                .map_or(Numbered::None, |at| Numbered::File(at, n)),
            None => Numbered::None,
        },
    };
    Facts { time, numbered }
}

/// Where an event of a step is: its log file by name and inode, where its line begins, and the
/// hash of the line (`events::line_hash`), as the record keeps it.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Place {
    pub file: Arc<str>,
    pub inode: u64,
    pub offset: u64,
    pub line: Arc<str>,
}

/// A sequence pending: when its first event was, by its own time, and where each event so far is.
#[derive(Debug)]
struct Pending {
    first: i64,
    places: Vec<Place>,
}

/// A group of pending sequences: the rule, by its place among `Rules::rules`, the step reached,
/// and the key.
type Group = (usize, usize, Vec<Part>);

/// What the steps of one event made: the sequences it completed, each with its rule and where its
/// earlier events are, oldest first; and the rules a step of which could not judge it and that it
/// completed none of.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Taken {
    pub completed: Vec<(usize, Vec<Place>)>,
    pub not_judged: Vec<usize>,
}

/// The state of the sequences at a place in the log, as the lines before it make it.
#[derive(Debug, Default)]
pub(crate) struct State {
    /// A line was taken since the state was built: the first is the start of the log.
    fed: bool,
    /// The run of the filter the last line's file belongs to (`events::Key::run`).
    run: Option<u64>,
    /// The latest time read since the last restart or clock set back, in milliseconds: where the
    /// window and the shadow stand.
    clock: Option<i64>,
    /// The time of the line just taken in, in milliseconds: the time its event is judged at, as
    /// Elasticsearch compares an event's own time with its sequence's first.
    at: Option<i64>,
    /// The last number read of program starts, and of each kind of file event.
    starts: Option<u64>,
    files: [Option<u64>; 2],
    /// Lines judged at or before this time are in the shadow.
    shadow: Option<i64>,
    /// A cause of a shadow was read before any time: it opens at the next time read.
    owed: bool,
    pending: HashMap<Group, Pending>,
    /// Every group as it was made, with when its first event was, to drop it once that is more
    /// than the window before the clock: in the order made, so one is dropped once those made
    /// before it are, which only keeps it longer, and a pending past its span never completes.
    expiry: VecDeque<(i64, Group)>,
}

impl State {
    /// As before any line.
    pub fn reset(&mut self) {
        *self = State::default();
    }

    /// Takes in what a line's head says (`facts`), the line read in a file of the filter's run
    /// `run`, `window` the longest `maxspan` and τ: a restart of the collector or a boot, which
    /// nothing is joined across; the clock, set back or going on; the numbering; and whether a
    /// shadow opens. Every line read or walked past is taken in, in the order of the log.
    pub fn begin(&mut self, window: i64, run: u64, facts: &Facts) {
        let mut cause = !self.fed;
        self.fed = true;
        // A new run of the filter, or a program start's number at or below the last, is a restart
        // of the collector or a boot, as the memory of processes takes it.
        let restarted =
            matches!(facts.numbered, Numbered::Start(n) if self.starts.is_some_and(|l| n <= l));
        // A shadow's end is a time on the clock before: one set back or started again ends it.
        if self.run.is_some_and(|r| r != run) || restarted {
            self.clear();
            (self.clock, self.starts, self.files, self.shadow) = (None, None, [None; 2], None);
            cause = true;
        }
        (self.run, self.at) = (Some(run), facts.time);
        if let Some(t) = facts.time {
            match self.clock {
                Some(c) if t < c - TAU => {
                    self.clear();
                    (self.clock, self.shadow) = (Some(t), None);
                    cause = true;
                }
                c => self.clock = Some(c.map_or(t, |c| c.max(t))),
            }
        }
        match facts.numbered {
            Numbered::Start(n) => {
                cause |= self.starts.is_some_and(|l| n > l + 1);
                self.starts = Some(n);
            }
            Numbered::File(k, n) => {
                cause |= self.files[k].is_some_and(|l| n != l + 1);
                self.files[k] = Some(n);
            }
            Numbered::Marker => cause = true,
            Numbered::None => {}
        }
        if cause || self.owed {
            self.open(window);
        }
        self.expire(window);
    }

    /// A line was not read, or an event not made out: a shadow opens.
    pub fn unreadable(&mut self, window: i64) {
        self.open(window);
    }

    /// A shadow opens at the clock, or at the next time read when there is none yet.
    fn open(&mut self, window: i64) {
        match self.clock {
            Some(c) => {
                self.shadow = self.shadow.max(Some(c + window));
                self.owed = false;
            }
            None => self.owed = true,
        }
    }

    /// Drops the groups whose first event is more than the window before the clock: an event
    /// judged later is at most τ before the clock, so none of them can complete, nor change what
    /// completes.
    fn expire(&mut self, window: i64) {
        let Some(c) = self.clock else { return };
        while let Some((first, _)) = self.expiry.front() {
            if *first >= c - window {
                break;
            }
            let (first, group) = self.expiry.pop_front().expect("looked at above");
            if self.pending.get(&group).is_some_and(|p| p.first == first) {
                self.pending.remove(&group);
            }
        }
    }

    /// Every sequence pending is dropped.
    fn clear(&mut self) {
        self.pending.clear();
        self.expiry.clear();
    }

    /// Where the matcher's clock stands: the time a line just taken in is taken at.
    pub fn clock(&self) -> Option<i64> {
        self.clock
    }

    /// Whether the line just taken in is in the shadow. A line with no time yet is.
    pub fn shadowed(&self) -> bool {
        match self.clock {
            None => true,
            Some(c) => self.shadow.is_some_and(|s| c <= s),
        }
    }

    /// Feeds the line just taken in, an event that the rules' steps answered `answers` of (by
    /// their place among `Rules::steps`), to each sequence rule of `rules`. `named` is the start
    /// time of the process its parent token names, when known; `place` says where the line is.
    pub fn steps(
        &mut self,
        rules: &Rules,
        answers: &[Answer],
        subject: Subject,
        named: Option<i64>,
        place: &mut dyn FnMut() -> Place,
    ) -> Taken {
        let mut taken = Taken::default();
        let Some(now) = self.at.or(self.clock) else {
            return taken;
        };
        let answer = |d: usize| answers.get(d).copied().unwrap_or(Answer::No);
        for (r, seq) in rules.sequences() {
            let matched = |k: usize| answer(seq.steps[k]) == Answer::Match;
            let not_judged = seq.steps.iter().any(|d| answer(*d) == Answer::NotJudged);
            let schema = rules.rules[r].source.schema;
            let mut done = None;
            for k in (0..seq.steps.len()).rev().filter(|k| matched(*k)) {
                let Some(key) = key(&seq.keys[k], schema, subject, named) else {
                    continue;
                };
                let (places, first) = match k {
                    0 => (Vec::new(), now),
                    _ => match self.pending.remove(&(r, k - 1, key.clone())) {
                        Some(p) if now - p.first <= seq.maxspan => (p.places, p.first),
                        _ => continue,
                    },
                };
                if k + 1 == seq.steps.len() {
                    done = Some(places);
                    continue;
                }
                let mut places = places;
                places.push(place());
                let group = (r, k, key);
                self.expiry.push_back((first, group.clone()));
                self.pending.insert(group, Pending { first, places });
            }
            match done {
                Some(places) => taken.completed.push((r, places)),
                None if not_judged => taken.not_judged.push(r),
                None => {}
            }
        }
        taken
    }

    /// How many sequences are pending, and every place they hold, for the tests' look inside.
    #[cfg(test)]
    pub fn held(&self) -> (usize, Vec<&Place>) {
        let places = self.pending.values().flat_map(|p| &p.places).collect();
        (self.pending.len(), places)
    }
}

#[cfg(test)]
pub(crate) mod tests;
