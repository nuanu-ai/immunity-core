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
//!   with it, and is moved by the same lines (`events::scan`). Each pending sequence is dropped
//!   once its first event is more than its own rule's `maxspan` and τ before the clock, swept
//!   whenever the clock advances past the last sweep by the shortest loaded `maxspan` and τ, and
//!   the map gives back its capacity once a sweep leaves it much emptier. What can still complete
//!   across all rules depends only on the events of the longest `maxspan` and τ before the place,
//!   so a reader that builds the state at a place evaluates the steps over that window before the
//!   place and only reads the times and numbers of the lines before it (`events::Walk`). No table
//!   and no file holds it.
//! - The shadow. Where something was lost, the steps of a sequence may be in what was lost: after
//!   a gap in eslogger's numbering, a filter's marker, a line that could not be read, a restart of
//!   the collector or a boot, the clock set back, a step not judged, and the start of the log,
//!   every line judged for as long as the window is counted (`State::shadowed`), the same lines
//!   whoever reads them. A cause with no time of its own opens it at the next time read.
//! - Keys: a process is its pid and start time; a parent is its pid and start time when the
//!   memory of processes holds the process that drew its token's version, else its token; the
//!   keys of one Mac are one; any other key is the line's value, kept as a hash. A part of a key
//!   the core makes that is absent leaves the event not judged; a field of the parent that may be
//!   not known is refused as a key. Nothing is joined across a restart.
//!
//! A pending sequence holds where its events are and when it began: places, hashes and times,
//! never an event or a command line.

use crate::events::{IDENTITY, Keeps};
use crate::sigma::unknown::Answer;
use crate::sigma::{Kind, Reason, Rules, Schema, Subject};
use serde_norway::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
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
    /// What of `crate::events::KEEPS` its collector must have kept for it to be on a line of
    /// `kind`, `name` its name: who a process is, which only a collector that keeps `identity`
    /// writes; for a field of the line's own, what its schema says fills it (`sigma::keeps`).
    fn keep(self, name: &str, kind: Kind, schema: &Schema) -> Keeps {
        match self {
            Field::Process | Field::Parent | Field::User => IDENTITY,
            Field::Given(_) => crate::sigma::keeps(schema, kind, name),
            Field::Host | Field::Pid | Field::ParentPid => 0,
        }
    }
}

/// The field a key's name is on a step of `kind` under `schema`; `None` for one its events do not
/// give, and for a field of the parent that may be not known (`sigma::unknown`): where it is not
/// known the key would be taken for absent, and the step would never match, silently.
fn field(name: &str, kind: Kind, schema: &Schema) -> Option<Field> {
    let given = |names: Vec<&str>| names.iter().position(|n| *n == name).map(Field::Given);
    if crate::sigma::unknown::may_be_not_known(name, kind) {
        return None;
    }
    match (name, kind) {
        ("process.entity_id", _) => Some(Field::Process),
        ("process.parent.entity_id", Kind::Process) => Some(Field::Parent),
        ("host.id" | "host.hostname" | "agent.id", _) => Some(Field::Host),
        ("process.pid", _) => Some(Field::Pid),
        ("process.parent.pid", Kind::Process) => Some(Field::ParentPid),
        ("user.id", Kind::File) => Some(Field::User),
        (_, Kind::Process) => given(schema.process.iter().map(|(n, _)| *n).collect()),
        (_, Kind::File | Kind::Connection) => {
            given(schema.acted(kind).iter().map(|(n, _)| *n).collect())
        }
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
    /// What of `crate::events::KEEPS` its keys need the collector to have kept, and those keys by
    /// their names. A key the collector did not keep is absent on every line and its step never
    /// matches, so the rule needs them as a rule needs the fields its conditions read.
    pub needs: Keeps,
    pub needs_fields: BTreeSet<String>,
}

/// The sequence `c` makes of the file's step documents, each its id, its place among
/// `Rules::steps`, its kind and the fields of its key as a translated step states them
/// (`step_keys`), under `schema`; or why it cannot be evaluated.
pub(crate) fn sequence(
    c: &Correlation,
    docs: &[(String, usize, Kind, Option<Vec<String>>)],
    schema: &Schema,
) -> Result<Sequence, Reason> {
    let not_read = |said: String| Err(Reason::NotParsed(said));
    let (mut lacking, mut needs, mut needs_fields) = (BTreeSet::new(), 0, BTreeSet::new());
    let (mut steps, mut keys, mut stated) = (Vec::new(), Vec::new(), true);
    for id in &c.steps {
        let Some((_, at, kind, said)) = docs.iter().find(|(d, ..)| d == id) else {
            return not_read(format!("no document of the file is the step {id}"));
        };
        let (mut names, mut key) = (Vec::new(), Vec::new());
        for g in &c.group_by {
            let name = match c.aliases.get(g).map(|by_step| by_step.get(id)) {
                Some(Some(name)) => name,
                Some(None) => {
                    return not_read(format!("the alias {g} names no field for the step {id}"));
                }
                None => g,
            };
            match field(name, *kind, schema) {
                Some(f) => {
                    let keep = f.keep(name, *kind, schema);
                    if keep != 0 {
                        needs |= keep;
                        needs_fields.insert(name.clone());
                    }
                    key.push(f);
                }
                None => drop(lacking.insert(name.clone())),
            }
            names.push(name.as_str());
        }
        // A translated step states the fields of its key, each once, in order of their names.
        names.sort();
        names.dedup();
        stated &= said.as_ref().is_none_or(|s| *s == names);
        steps.push(*at);
        keys.push(key);
    }
    if let Some((id, ..)) = docs.iter().find(|(d, ..)| !c.steps.contains(d)) {
        return not_read(format!("the document {id} is no step of the correlation"));
    }
    if let Some(alias) = c.aliases.keys().find(|a| !c.group_by.contains(a)) {
        return not_read(format!("the alias {alias} is no key of group-by"));
    }
    let named = c.aliases.values().flat_map(|by_step| by_step.keys());
    if let Some(id) = named.into_iter().find(|id| !c.steps.contains(id)) {
        return not_read(format!(
            "an alias names {id}, which is no step of the correlation"
        ));
    }
    if !lacking.is_empty() {
        return Err(Reason::NeedsFields(lacking.into_iter().collect()));
    }
    if !stated {
        return not_read(
            "a step's `step_keys` are not the fields the correlation keys it by".into(),
        );
    }
    Ok(Sequence {
        steps,
        keys,
        maxspan: c.maxspan,
        needs,
        needs_fields,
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

/// What an event gives for a step's key.
#[derive(Debug, PartialEq)]
enum Keyed {
    Key(Vec<Part>),
    /// A field of the event's own is absent: as in Elasticsearch, it never matches.
    Absent,
    /// A part the core makes of who a process is, or of its parent, is absent: the event may be
    /// of any key, so the step does not judge it.
    NotKnown,
}

/// The key an event gives for a step whose key is `fields`, under `schema`. `named` is the start
/// time of the process that drew the parent token's version, when the memory of processes holds
/// it (`parents::Table::start`). A part the core derives (`Process`, `Parent`, `User`, `Pid`,
/// `ParentPid`) that is absent leaves the key not known; a field of the event's own (`Given`) that
/// is absent leaves it absent, which wins, since then the event matches no key whatever the rest.
fn key(fields: &[Field], schema: &Schema, subject: Subject, named: Option<i64>) -> Keyed {
    let value = |text: &str| Part::Value(crate::events::line_hash(text.as_bytes()));
    let process =
        |pid: Option<i64>, started: Option<&str>| Some(Part::Process(pid?, nanos(started?)?));
    let (mut parts, mut not_known) = (Vec::new(), false);
    for f in fields {
        let part = match (f, subject) {
            (Field::Given(i), Subject::Start(s)) => {
                match (schema.process.get(*i)).and_then(|(_, take)| take(s)) {
                    Some(v) => value(&v),
                    None => return Keyed::Absent,
                }
            }
            (Field::Given(i), Subject::File(e)) => {
                match (schema.acted(subject.kind()).get(*i)).and_then(|(_, take)| take(e, &e.path))
                {
                    Some(v) => value(&v),
                    None => return Keyed::Absent,
                }
            }
            (Field::Host, _) => Part::Host,
            (derived, subject) => {
                let part = match (derived, subject) {
                    (Field::Process, Subject::Start(s)) => {
                        process(Some(s.pid), s.who.started.as_deref())
                    }
                    (Field::Process, Subject::File(e)) => {
                        process(e.instigator.pid, e.instigator.started.as_deref())
                    }
                    (Field::Parent, Subject::Start(s)) => {
                        s.who.parent.pid.and_then(|pid| match named {
                            Some(started) => Some(Part::Process(pid, started)),
                            None => Some(Part::Token(pid, s.who.parent.pid_version?)),
                        })
                    }
                    (Field::Pid, Subject::Start(s)) => Some(value(&s.pid.to_string())),
                    (Field::Pid, Subject::File(e)) => {
                        e.instigator.pid.map(|p| value(&p.to_string()))
                    }
                    (Field::ParentPid, Subject::Start(s)) => {
                        s.parent_pid.map(|p| value(&p.to_string()))
                    }
                    (Field::User, Subject::File(e)) => {
                        e.instigator.user_id.map(|u| value(&u.to_string()))
                    }
                    // A key `field` gives no step of this kind.
                    _ => None,
                };
                match part {
                    Some(part) => part,
                    None => {
                        not_known = true;
                        continue;
                    }
                }
            }
        };
        parts.push(part);
    }
    match not_known {
        true => Keyed::NotKnown,
        false => Keyed::Key(parts),
    }
}

// How a process's start time is compared, shared with the ancestor chain (`ancestors`).
pub(crate) use crate::event_log::decode::nanos;

/// What a line's head says, read the same way by every reader whether it evaluates the line or
/// only walks past it: its time and its number in eslogger's numbering.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Facts {
    /// In milliseconds since the epoch.
    pub time: Option<i64>,
    pub numbered: Numbered,
    /// The line is of the connections' pipe (`decode::of_connections`).
    pub beside: bool,
}

/// A line's place in eslogger's numbering, which is kept per kind of event.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) enum Numbered {
    #[default]
    None,
    Start(u64),
    /// A file event, by its kind's place in `events::FILE_KINDS`.
    File(usize, u64),
}

/// Where `needle` first stands in `hay`. A key with its quotes cannot stand inside a JSON text,
/// whose quotes are escaped, so the first is the key.
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len())
        .position(|w| w == needle)
        .map(|at| at + needle.len())
}

/// What a line's head says: its time, and its number with the kind of its `event`. The filter's
/// marker for a message it could not read has neither.
pub(crate) fn facts(line: &[u8]) -> Facts {
    let time = find(line, br#""time":""#).and_then(|at| {
        let end = line[at..].iter().position(|b| *b == b'"')?;
        let (secs, nanos) = crate::events::instant(std::str::from_utf8(&line[at..at + end]).ok()?)?;
        Some(secs.checked_mul(1_000)? + i64::from(nanos / 1_000_000))
    });
    let seq = find(line, br#""seq_num":"#).and_then(|at| {
        let n = line[at..].iter().take_while(|b| b.is_ascii_digit()).count();
        std::str::from_utf8(&line[at..at + n]).ok()?.parse().ok()
    });
    let kind = crate::event_log::decode::kind_of(line);
    let numbered = match seq {
        None => Numbered::None,
        Some(n) => match kind {
            Some(b"exec") => Numbered::Start(n),
            Some(k) => (crate::events::FILE_KINDS.iter())
                .position(|f| f.as_bytes() == k)
                .map_or(Numbered::None, |at| Numbered::File(at, n)),
            None => Numbered::None,
        },
    };
    Facts {
        time,
        numbered,
        beside: kind.is_some_and(crate::event_log::decode::of_connections),
    }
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
    /// The run of the filter the last line's file belongs to (`events::Key::run`).
    run: Option<u64>,
    /// The latest time read since the last restart or clock set back, in milliseconds: where the
    /// window and the shadow stand.
    clock: Option<i64>,
    /// The time of the line just taken in, in milliseconds: the time its event is judged at, as
    /// Elasticsearch compares an event's own time with its sequence's first.
    at: Option<i64>,
    /// That line is of the connections' pipe: its steps are taken at its own time, and it neither
    /// moves the clock, which is eslogger's, nor ends a shadow that waits for eslogger's next time.
    beside: bool,
    /// The last number read of program starts, and of each kind of file event.
    starts: Option<u64>,
    files: [Option<u64>; crate::events::FILE_KINDS.len()],
    /// Lines judged at or before this time are in the shadow. `None` is a cause read where no
    /// time was, the start of the log the first: its shadow opens at the next time read, and every
    /// line until then is in it.
    shadow: Option<i64>,
    pending: HashMap<Group, Pending>,
    /// The clock when `pending` was last swept (`sweep`).
    swept: Option<i64>,
}

impl State {
    /// As before any line.
    pub fn reset(&mut self) {
        *self = State::default();
    }

    /// Takes in what a line's head says (`facts`), the line read in a file of the filter's run
    /// `run`, under `rules`: a restart of the collector or a boot, which nothing is joined across;
    /// the clock, set back or going on; the numbering; whether a shadow opens (for the longest
    /// `maxspan` and τ); and whether pending sequences are swept (by each rule's own `maxspan` and
    /// τ). Every line read or walked past is taken in, in the order of the log.
    pub fn begin(&mut self, rules: &Rules, run: u64, facts: &Facts) {
        let (Some(window), Some(shortest)) = (rules.window(), rules.shortest_window()) else {
            return;
        };
        // A new run of the filter, or a program start's number at or below the last, is a restart
        // of the collector or a boot, as the memory of processes takes it.
        let restarted =
            matches!(facts.numbered, Numbered::Start(n) if self.starts.is_some_and(|l| n <= l));
        // A shadow's end is a time on the clock before: one set back or started again ends it, and
        // either is a cause.
        if self.run.is_some_and(|r| r != run) || restarted {
            self.clear();
            (self.clock, self.starts, self.files, self.shadow) =
                (None, None, [None; crate::events::FILE_KINDS.len()], None);
        }
        (self.run, self.at, self.beside) = (Some(run), facts.time, facts.beside);
        if let Some(t) = facts.time.filter(|_| !facts.beside) {
            match self.clock {
                Some(c) if t < c - TAU => {
                    self.clear();
                    (self.clock, self.shadow) = (Some(t), None);
                }
                c => self.clock = Some(c.map_or(t, |c| c.max(t))),
            }
        }
        let gap = match facts.numbered {
            Numbered::Start(n) => self.starts.replace(n).is_some_and(|l| n > l + 1),
            Numbered::File(k, n) => self.files[k].replace(n).is_some_and(|l| n != l + 1),
            Numbered::None => false,
        };
        // A gap in the numbering is a cause, and so is a line with no time of its own, which was
        // not read, as the filter's marker: what it stands for happened before the next time read.
        // A shadow that waits for a time opens at this line's. Every reader takes this from the
        // line's head, whether it evaluates the line or walks past it.
        if gap || (!facts.beside && (facts.time.is_none() || self.shadow.is_none())) {
            self.cause(window);
        }
        self.sweep(shortest, rules);
    }

    /// The line just taken in could not be read, or its event made out: a shadow opens, at its
    /// time when its head gave one (`begin`), else at the next time read.
    pub fn unreadable(&mut self, window: i64) {
        self.cause(window);
    }

    /// A line was lost before its head could be read, as one too long to keep or the unfinished
    /// end of a file: its time is not known, so its shadow opens at the next time read.
    pub fn lost(&mut self) {
        (self.at, self.shadow) = (None, None);
    }

    /// A cause of a shadow on the line just taken in. With a time of its own the shadow runs to the
    /// window after the clock, never ending earlier than it did: what was lost happened before it,
    /// so until then a step may be missing. Without one it opens at the next time read.
    fn cause(&mut self, window: i64) {
        if self.beside && self.shadow.is_none() {
            return;
        }
        self.shadow = match (self.at, self.clock) {
            (Some(_), Some(c)) => self.shadow.max(Some(c + window)),
            _ => None,
        };
    }

    /// Once the clock is more than the shortest rule's window (`interval`: the shortest `maxspan`
    /// among the loaded sequences and τ) past the last sweep, drops every pending sequence whose
    /// first event is more than its own rule's `maxspan` and τ before the clock (`evict`). An
    /// event judged later is at most τ before the clock, so a pending dropped could complete
    /// nothing for its rule. One kept past its own rule's window changes no answer either: a step
    /// that takes it finds it past its span, completes nothing and drops it, as a step that found
    /// nothing would; a newer one replaces it in its group. So a pending lives at most its own
    /// rule's `maxspan` + τ + the shortest rule's `maxspan` + τ after its first event (at most two
    /// of its own windows when its rule is the shortest), while the map is walked at most once per
    /// shortest window and not on every line.
    fn sweep(&mut self, interval: i64, rules: &Rules) {
        let Some(c) = self.clock else { return };
        if self.swept.is_some_and(|s| c - s <= interval) {
            return;
        }
        self.evict(rules);
    }

    /// Drops every pending sequence whose first event is more than its own rule's `maxspan` and τ
    /// before the clock, and one whose rule is not a sequence of `rules`, which a reader with one
    /// set of rules never holds. When the map's capacity is more than four times what is left, shrinks it
    /// to twice what is left (0 when empty) so a peak does not hold its buckets until the next
    /// reset.
    pub fn evict(&mut self, rules: &Rules) {
        let Some(c) = self.clock else { return };
        self.pending.retain(|(r, _, _), p| {
            let sequence = rules.rules.get(*r).and_then(|l| l.sequence.as_deref());
            sequence.is_some_and(|s| p.first >= c - (s.maxspan + TAU))
        });
        let left = self.pending.len();
        if self.pending.capacity() > left.saturating_mul(4) {
            self.pending.shrink_to(left.saturating_mul(2));
        }
        self.swept = Some(c);
    }

    /// Every sequence pending is dropped. The next line sweeps from its own clock, so a clock set
    /// back does not put the next sweep off.
    fn clear(&mut self) {
        self.pending.clear();
        self.swept = None;
    }

    /// Where the matcher's clock stands: the time a line just taken in is taken at.
    pub fn clock(&self) -> Option<i64> {
        self.clock
    }

    /// Whether the line just taken in is in the shadow. A line before any time, or after a cause
    /// whose shadow waits for the next time read, is.
    pub fn shadowed(&self) -> bool {
        match (self.clock, self.shadow) {
            (Some(c), Some(s)) => c <= s,
            _ => true,
        }
    }

    /// Feeds the line just taken in, an event that the rules' steps answered `answers` of (by
    /// their place among `Rules::steps`), to each sequence rule of `rules`, `window` the longest
    /// `maxspan` and τ. A step not judged, or a key not known, tells its rule and opens a shadow. `named` is the start
    /// time of the process its parent token names, when known; `place` says where the line is.
    pub fn steps(
        &mut self,
        window: i64,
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
        let mut any_not_judged = false;
        for (r, seq) in rules.sequences() {
            let matched = |k: usize| answer(seq.steps[k]) == Answer::Match;
            let mut not_judged = seq.steps.iter().any(|d| answer(*d) == Answer::NotJudged);
            let schema = rules.rules[r].source.schema;
            let mut done = None;
            for k in (0..seq.steps.len()).rev().filter(|k| matched(*k)) {
                let mut key_of = |fields: &[Field]| match key(fields, schema, subject, named) {
                    Keyed::Key(key) => Some(key),
                    Keyed::Absent => None,
                    Keyed::NotKnown => {
                        not_judged = true;
                        None
                    }
                };
                let (places, first, key) = match k {
                    0 => match key_of(&seq.keys[0]) {
                        Some(key) => (Vec::new(), now, key),
                        None => continue,
                    },
                    _ => {
                        // With nothing pending anywhere, a later step cannot advance a sequence.
                        // A key made only of `Given` and `Host` fields can never be `NotKnown`,
                        // so skipping `key()` avoids hashing values (e.g. `process.executable`)
                        // on every event that matches an always-matching later step.
                        if self.pending.is_empty()
                            && seq.keys[k]
                                .iter()
                                .all(|f| matches!(f, Field::Given(_) | Field::Host))
                        {
                            continue;
                        }
                        let Some(key) = key_of(&seq.keys[k]) else {
                            continue;
                        };
                        let group = (r, k - 1, key);
                        // An event before the sequence's first is none of its steps, and leaves
                        // it to one that comes after.
                        if self.pending.get(&group).is_some_and(|p| now < p.first) {
                            continue;
                        }
                        let taken = self.pending.remove(&group);
                        let key = group.2;
                        match taken {
                            Some(p) if now - p.first <= seq.maxspan => (p.places, p.first, key),
                            _ => continue,
                        }
                    }
                };
                if k + 1 == seq.steps.len() {
                    done = Some(places);
                    continue;
                }
                let mut places = places;
                places.push(place());
                self.pending.insert((r, k, key), Pending { first, places });
            }
            any_not_judged |= not_judged;
            match done {
                Some(places) => taken.completed.push((r, places)),
                None if not_judged => taken.not_judged.push(r),
                None => {}
            }
        }
        // An event that may have been a step may have begun or moved a sequence: for the window
        // after it a completion may be missing, whoever reads the line.
        if any_not_judged {
            self.cause(window);
        }
        taken
    }

    /// How many sequences are pending, and every place they hold, for the tests' look inside.
    #[cfg(test)]
    pub fn held(&self) -> (usize, Vec<&Place>) {
        let places = self.pending.values().flat_map(|p| &p.places).collect();
        (self.pending.len(), places)
    }

    /// The allocated capacity of the pending map, for the tests' look inside.
    #[cfg(test)]
    pub fn capacity(&self) -> usize {
        self.pending.capacity()
    }
}

#[cfg(test)]
pub(crate) mod tests;

#[cfg(test)]
mod step_tests {
    use super::*;

    /// A later step (`k > 0`) whose derived key is not known still reports `not_judged` and opens
    /// a shadow even when no sequence is pending anywhere, while a later step keyed only by
    /// `Given` or `Host` fields skips hashing when nothing is pending.
    #[test]
    fn a_later_step_with_an_unknown_derived_key_still_opens_a_shadow_when_nothing_is_pending() {
        let rules = tests::invented(&[tests::rule_file(
            "later-unknown",
            &["a", "b"],
            &["process.parent.entity_id"],
            "9s",
        )]);
        let window = rules.window().unwrap();
        let mut state = State::default();
        let line0 = tests::start(1, 0, &[], "k").line();
        state.begin(rules, 1, &facts(line0.as_bytes()));
        let line1 = tests::start(2, 20_000, &[], "k").line();
        state.begin(rules, 1, &facts(line1.as_bytes()));
        assert!(!state.shadowed());
        assert_eq!(state.held().0, 0);
        // Step 1 ("b") matches with a parent token that lacks its pidversion: `Keyed::NotKnown`.
        let versionless = tests::start(3, 20_001, &["b"], "k").line().replace(
            r#""parent_audit_token":{"pid":401,"pidversion":9401}"#,
            r#""parent_audit_token":{"pid":401}"#,
        );
        state.begin(rules, 1, &facts(versionless.as_bytes()));
        let crate::events::Line::Exec { start, .. } =
            crate::events::line(versionless.as_bytes()).unwrap()
        else {
            panic!("exec")
        };
        let steps = rules.judge(&*start).steps;
        let mut place = || Place {
            file: "f".into(),
            inode: 1,
            offset: 0,
            line: "h".into(),
        };
        let taken = state.steps(
            window,
            rules,
            &steps,
            Subject::Start(&start),
            None,
            &mut place,
        );
        assert_eq!(taken.completed, Vec::new());
        assert_eq!(taken.not_judged, vec![0]);
        assert!(state.shadowed());
    }
}
