//! What a rule says of a program start whose parent is not wholly known: match, no match, or not
//! judged.
//!
//! The rules read the parent the memory of processes found (`crate::parents`). Its program is
//! known unless it was not found, and its arguments only when its own start is in the log and was
//! read again (`of`). A field not known is not the same as a field absent: absent, a comparison
//! with it is false; not known, it may be anything, absent included. Elasticsearch, whose meaning
//! the translated rules were checked against, gives a comparison with a missing field neither
//! true nor false and its negation the same, which is Kleene's logic of three values; the core
//! takes that logic for a field not known. What is its own is that "not judged" is kept and told,
//! never taken for "no match".
//!
//! The promise, the first invariant of the core (no false calm): for a rule that reads a field not
//! known, the answer is a match only when the rule matches whatever the field holds, no match only
//! when it matches for no value, and otherwise not judged.
//!
//! How, with the evaluator left a black box. From the rule two rules are made for each set of
//! fields not known that it reads (`Bounds`), at its first use, never at load: a lower one, true
//! only where the rule surely matches, and an upper one, false only where it surely does not. Each
//! selection that names a field not known is replaced, where it stands outside `not`, by its sure
//! part in the lower rule (its alternatives that name no such field) and by its possible part in
//! the upper one (every alternative with the keys of such fields dropped); under `not` the two are
//! swapped. The lower rule true is a match, the upper rule false no match, and anything else is
//! not judged. A key dropped or an alternative left out makes a selection weaker or stronger
//! whatever the key's form, `null` and `exists` among them, so no form needs a case of its own.
//!
//! A selection that stands both under `not` and outside it has no one side. On any event its
//! value is its sure part's or its possible part's, which differ only where one is false and the
//! other true; so a pair of rules is made for each way of taking it as one or the other, and the
//! rule is a match only where every lower rule is true, no match only where every upper rule is
//! false. A condition the core cannot read (`Condition`), or a selection it cannot take apart,
//! leaves the rule not judged wherever a field it reads is not known; such a condition needs
//! nothing of the prefilter, so the rule is asked wherever it could be.

use super::{Condition, Logic, Schema};
use crate::events::ProcessStart;
use crate::parents::Found;
use serde_norway::{Mapping, Value};
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Which fields of a parent an event does not know, or a rule reads: its program, its arguments.
pub type Unknown = u8;
pub const PROGRAM: Unknown = 1;
pub const ARGS: Unknown = 2;

/// The fields a program start's parent fills, under either schema's names, and which they are.
const FIELDS: [(&str, Unknown); 6] = [
    ("ParentImage", PROGRAM),
    ("process.parent.executable", PROGRAM),
    ("process.parent.name", PROGRAM),
    ("process.parent.args", ARGS),
    ("process.parent.args_count", ARGS),
    ("process.parent.command_line", ARGS),
];

/// Whether `name` is a field of a program start's parent that may be not known (`FIELDS`).
pub fn may_be_not_known(name: &str) -> bool {
    FIELDS.iter().any(|(n, _)| *n == name)
}

/// A field the evaluator is given in every event a bound is asked about, and one it is never
/// given: what a selection that is always true, or never, reads in a bound.
const ALWAYS: &str = "immunity.always";
const NEVER: &str = "immunity.never";

/// What a start does not know of its parent: its program when it was not found, and its
/// arguments unless they were read from its own line. A start that carries no parent knows
/// neither.
pub fn of(s: &ProcessStart) -> Unknown {
    match s.parent_seen.as_deref() {
        Some(p) if p.program.is_some() && p.args.is_some() => 0,
        Some(p) if p.program.is_some() => ARGS,
        _ => Unknown::MAX,
    }
}

/// Whether the arguments of a start's parent can still be read from its own line: it was found
/// by its own start, at a place, and they were not read, nor tried and refused with a cause.
pub fn readable(s: &ProcessStart) -> bool {
    s.parent_seen.as_deref().is_some_and(|p| {
        p.found == Found::OwnStart && p.args.is_none() && p.cause.is_none() && p.at.is_some()
    })
}

/// Which of a parent's fields the field a rule's key names is, under `schema`, a folded copy as its
/// field; 0 for any other, and for a parent's field the schema does not give, which is absent on
/// every event and so known.
pub(super) fn group(schema: &Schema, key: &str) -> Unknown {
    let name = key.split('|').next().unwrap_or_default();
    let base = schema
        .folded
        .and_then(|p| name.strip_prefix(p))
        .unwrap_or(name);
    let given = schema.process.iter().any(|(n, _)| *n == base);
    FIELDS
        .iter()
        .find(|(n, _)| given && *n == base)
        .map_or(0, |(_, g)| *g)
}

/// What a rule answers of one event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Answer {
    No,
    NotJudged,
    Match,
}

/// A rule's lower and upper rules for one set of fields not known: one pair for each way of
/// taking the selections that stand on both sides of `not`.
pub(super) struct Bounds {
    lower: Vec<sigma_rust::Rule>,
    upper: Vec<sigma_rust::Rule>,
}

/// What a rule reads of a parent, and its bounds for each set of those fields not known, each
/// made at its first use.
#[derive(Default)]
pub(super) struct Open {
    pub reads: Unknown,
    text: &'static str,
    /// By the set of fields not known it reads, less one: program, arguments, both. `None` in a
    /// cell is a rule not judged wherever those fields are not known.
    bounds: [OnceLock<Option<Bounds>>; 3],
}

impl Open {
    /// What the rule `text`, read as `yaml` under `schema`, reads of a parent.
    pub fn of(yaml: &Value, schema: &Schema, text: &'static str) -> Open {
        let reads = yaml["detection"]
            .as_mapping()
            .into_iter()
            .flatten()
            .flat_map(|(_, selection)| maps(selection).unwrap_or_default())
            .flat_map(Mapping::keys)
            .filter_map(Value::as_str)
            .fold(0, |r, key| r | group(schema, key));
        Open {
            reads,
            text,
            bounds: Default::default(),
        }
    }

    /// What the rule `rule` answers of `event`, which does not know `unknown` of its parent.
    pub fn answer(
        &self,
        rule: &sigma_rust::Rule,
        event: &mut sigma_rust::Event,
        unknown: Unknown,
        schema: &Schema,
    ) -> Answer {
        let open = unknown & self.reads;
        if open == 0 {
            return match rule.is_match(event) {
                true => Answer::Match,
                false => Answer::No,
            };
        }
        let built =
            self.bounds[usize::from(open) - 1].get_or_init(|| bounds(self.text, schema, open));
        let Some(b) = built else {
            return Answer::NotJudged;
        };
        event.insert(ALWAYS, "1".to_string());
        if b.lower.iter().all(|r| r.is_match(event)) {
            Answer::Match
        } else if b.upper.iter().any(|r| r.is_match(event)) {
            Answer::NotJudged
        } else {
            Answer::No
        }
    }
}

/// The alternatives of a selection: its map, or each map of its list. `None` for a selection of
/// any other shape, a keyword list among them.
fn maps(selection: &Value) -> Option<Vec<&Mapping>> {
    match selection {
        Value::Mapping(m) => Some(vec![m]),
        Value::Sequence(items) => items.iter().map(Value::as_mapping).collect(),
        _ => None,
    }
}

/// Where the selections stand in a condition, by name: outside `not`, under it, or both.
#[derive(Clone)]
pub(super) struct Polarity(BTreeMap<String, u8>);

const OUTSIDE: u8 = 1;
const UNDER: u8 = 2;

impl Polarity {
    fn merged(parts: Vec<Polarity>) -> Polarity {
        let mut all = BTreeMap::new();
        for (name, at) in parts.into_iter().flat_map(|p| p.0) {
            *all.entry(name).or_default() |= at;
        }
        Polarity(all)
    }
}

impl Logic for Polarity {
    const SURE: bool = false;
    fn and(parts: Vec<Polarity>) -> Polarity {
        Polarity::merged(parts)
    }
    fn or(parts: Vec<Polarity>) -> Polarity {
        Polarity::merged(parts)
    }
    fn not(self) -> Polarity {
        let swap = |at: u8| (at & OUTSIDE) << 1 | (at & UNDER) >> 1;
        Polarity(self.0.into_iter().map(|(n, at)| (n, swap(at))).collect())
    }
    fn nothing() -> Polarity {
        Polarity(BTreeMap::new())
    }
}

/// A selection of one field that is always true, or never, in a bound.
fn constant(field: &str) -> Value {
    let mut m = Mapping::new();
    m.insert(Value::from(field), Value::from("1"));
    Value::Mapping(m)
}

/// The lower and upper rule of the rule `text` under `schema` where the fields `open` names are
/// not known; `None` when the rule cannot be taken apart so.
fn bounds(text: &str, schema: &Schema, open: Unknown) -> Option<Bounds> {
    let mut yaml: Value = serde_norway::from_str(text).ok()?;
    let detection = yaml["detection"].as_mapping()?.clone();
    let condition = yaml["detection"]["condition"].as_str()?.to_string();
    let mut stands = BTreeMap::new();
    for name in detection.keys() {
        let name = name.as_str()?;
        if name != "condition" {
            stands.insert(
                name.to_string(),
                Polarity(BTreeMap::from([(name.to_string(), OUTSIDE)])),
            );
        }
    }
    let polarity = Condition::parse(&condition, &stands)?;
    let names = |key: &Value| key.as_str().is_some_and(|k| group(schema, k) & open != 0);
    let (mut lower, mut upper) = (detection.clone(), detection.clone());
    // The selections on both sides of `not`, each with its sure and its possible part.
    let mut both: Vec<(Value, [Value; 2])> = Vec::new();
    for (name, selection) in &detection {
        if name.as_str() == Some("condition") {
            continue;
        }
        let alternatives = maps(selection)?;
        let mentions = |m: &&Mapping| m.keys().any(names);
        if !alternatives.iter().any(mentions) {
            continue;
        }
        let sure: Vec<Value> = alternatives
            .iter()
            .filter(|m| !mentions(m))
            .map(|m| Value::Mapping((*m).clone()))
            .collect();
        let possible: Vec<Mapping> = alternatives
            .iter()
            .map(|m| {
                m.iter()
                    .filter(|(k, _)| !names(k))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            })
            .collect();
        let sure = match sure.len() {
            0 => constant(NEVER),
            _ => Value::Sequence(sure),
        };
        let possible = match possible.iter().any(Mapping::is_empty) {
            true => constant(ALWAYS),
            false => Value::Sequence(possible.into_iter().map(Value::Mapping).collect()),
        };
        let (low, high) = match polarity.0.get(name.as_str()?).copied() {
            None => continue,
            Some(OUTSIDE) => (sure, possible),
            Some(UNDER) => (possible, sure),
            Some(_) => {
                both.push((name.clone(), [sure, possible]));
                continue;
            }
        };
        lower.insert(name.clone(), low);
        upper.insert(name.clone(), high);
    }
    let mut rule = |mut detection: Mapping, way: usize| {
        for (i, (name, parts)) in both.iter().enumerate() {
            detection.insert(name.clone(), parts[way >> i & 1].clone());
        }
        yaml["detection"] = Value::Mapping(detection);
        <sigma_rust::Rule as serde::Deserialize>::deserialize(&yaml).ok()
    };
    let ways = 0..1 << both.len();
    Some(Bounds {
        lower: (ways.clone().map(|w| rule(lower.clone(), w))).collect::<Option<_>>()?,
        upper: ways
            .map(|w| rule(upper.clone(), w))
            .collect::<Option<_>>()?,
    })
}

#[cfg(test)]
mod tests;
