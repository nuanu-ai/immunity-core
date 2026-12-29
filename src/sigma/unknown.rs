//! What a rule says of a program start whose parent is not wholly known, or whose effective parent
//! is stood in for by macOS's responsible process, and of an event whose process's signer does
//! not settle whether it is signed or trusted: match, no match, or not judged.
//!
//! The rules read the parent and the responsible process the memory of processes found
//! (`crate::parents`). The parent's program is known unless it was not found, and its arguments
//! and signer only when its own start is in the log and was read again (`of`). A field not known is not the
//! same as a field absent: absent, a comparison with it is false; not known, it may be anything,
//! absent included. Elasticsearch, whose meaning the translated rules were checked against, gives
//! a comparison with a missing field neither true nor false and its negation the same, which is
//! Kleene's logic of three values; the core takes that logic for a field not known. What is its
//! own is that "not judged" is kept and told, never taken for "no match".
//!
//! The responsible process (`process.Ext.effective_parent.executable` and `.name`) is a stand-in
//! for Elastic's effective parent, and the two are not shown to be the same. A wrong value must
//! never silence a rule: the sure side (the lower rule) reads the stand-in when one was found,
//! and the possible side (the upper rule) treats the field as not known always, found or not.
//! When the stand-in is not found, both sides treat it as not known. So a match may come from the
//! stand-in, "no match" holds only when the rule matches for no value of the field, and anything
//! else is not judged.
//!
//! Elastic's `process.code_signature.exists` and `.trusted`, on a program start and on a file
//! event, are taken from the process's code-signing flags (`crate::events::signature`). `trusted`
//! is Elastic's verified signing chain, which the log does not give: it is known only where the
//! kernel's flags settle it, and not known for a team's signature. Where the flags are not given,
//! neither field is known. The same holds for the parent.
//!
//! The promise, the first invariant of the core (no false calm): for a rule that reads a field not
//! known, the answer is a match only when the rule matches whatever the field holds, no match only
//! when it matches for no value, and otherwise not judged. For a stand-in, "no match" holds the
//! same invariant.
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

use super::{Condition, Kind, Logic, Schema};
use crate::events::{FileEvent, ProcessStart, Signature};
use crate::parents::Found;
use serde_norway::{Mapping, Value};
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Which fields an event does not know, or a rule reads: the parent's program, its arguments, and
/// the effective parent (stood in for by macOS's responsible process), of a program start; and
/// whether the process is signed and whether it is trusted, of a program start or a file event;
/// and what `CONNECTION_FIELDS` says of a connection.
pub type Unknown = u32;
pub const PROGRAM: Unknown = 1;
pub const ARGS: Unknown = 2;
pub const EFFECTIVE_PARENT: Unknown = 4;
pub const SIGNED: Unknown = 8;
pub const TRUSTED: Unknown = 16;
const PARENT_SIGNED: Unknown = 32;
const PARENT_TRUSTED: Unknown = 64;
const PARENT_IDS: Unknown = 128;
const PROCESS: Unknown = 256;
const DOMAIN: Unknown = 512;
const ADDRESS_TO: Unknown = 1024;
const PORT_TO: Unknown = 2048;
const ADDRESS_FROM: Unknown = 4096;
const PORT_FROM: Unknown = 8192;
const TRANSPORT: Unknown = 16384;
const USER_ID: Unknown = 1 << 15;
const USER_NAME: Unknown = 1 << 16;
const TEAM_ID: Unknown = 1 << 17;
const SIGNING_ID: Unknown = 1 << 18;
/// What only a connection may not know.
const OF_A_CONNECTION: Unknown = PROCESS
    | DOMAIN
    | ADDRESS_TO
    | PORT_TO
    | ADDRESS_FROM
    | PORT_FROM
    | TRANSPORT
    | USER_ID
    | USER_NAME
    | TEAM_ID
    | SIGNING_ID;
pub const SIGNER: Unknown = SIGNED | TRUSTED;
pub const PARENT_SIGNER: Unknown = PARENT_SIGNED | PARENT_TRUSTED | PARENT_IDS;

/// The fields a program start's parent and responsible process fill, and the process's signer,
/// under either schema's names, and which they are.
const FIELDS: [(&str, Unknown); 14] = [
    ("ParentImage", PROGRAM),
    ("process.parent.executable", PROGRAM),
    ("process.parent.name", PROGRAM),
    ("process.parent.args", ARGS),
    ("process.parent.args_count", ARGS),
    ("process.parent.command_line", ARGS),
    ("process.Ext.effective_parent.executable", EFFECTIVE_PARENT),
    ("process.Ext.effective_parent.name", EFFECTIVE_PARENT),
    ("process.parent.code_signature.exists", PARENT_SIGNED),
    ("process.parent.code_signature.trusted", PARENT_TRUSTED),
    ("process.parent.code_signature.team_id", PARENT_IDS),
    ("process.parent.code_signature.signing_id", PARENT_IDS),
    ("process.code_signature.exists", SIGNED),
    ("process.code_signature.trusted", TRUSTED),
];

/// The same of a connection: its process when it joined no program start, that start's account,
/// signer and parent, the name, which only some connections carry, this Mac's end where the line gives
/// none, and the transport where the protocol is another than TCP and UDP.
const CONNECTION_FIELDS: [(&str, Unknown); 20] = [
    ("process.executable", PROCESS),
    ("process.name", PROCESS),
    ("process.args", PROCESS),
    ("process.args_count", PROCESS),
    ("process.command_line", PROCESS),
    ("user.id", USER_ID),
    ("user.name", USER_NAME),
    ("process.code_signature.team_id", TEAM_ID),
    ("process.code_signature.signing_id", SIGNING_ID),
    ("process.parent.executable", PROGRAM),
    ("process.parent.name", PROGRAM),
    ("process.code_signature.exists", SIGNED),
    ("process.code_signature.trusted", TRUSTED),
    ("destination.domain", DOMAIN),
    ("destination.ip", ADDRESS_TO),
    ("destination.address", ADDRESS_TO),
    ("destination.port", PORT_TO),
    ("source.ip", ADDRESS_FROM),
    ("source.port", PORT_FROM),
    ("network.transport", TRANSPORT),
];

fn fields(kind: Kind) -> &'static [(&'static str, Unknown)] {
    match kind {
        Kind::Connection => &CONNECTION_FIELDS,
        Kind::Process | Kind::File => &FIELDS,
    }
}

/// Whether `name` is a field of an event of `kind` that may be not known (`fields`).
pub fn may_be_not_known(name: &str, kind: Kind) -> bool {
    fields(kind).iter().any(|(n, _)| *n == name)
}

/// Which of `KEEPS` a field that may be not known (`FIELDS`) rests on, the group whose mark tells
/// whether its collector keeps it: who each process is for the parent and the effective parent,
/// the code-signing details for the signer. `None` for any other field.
#[cfg(test)]
pub fn kept_by(name: &str) -> Option<crate::event_log::Keeps> {
    let (_, group) = FIELDS.iter().find(|(n, _)| *n == name)?;
    Some(match group & SIGNER {
        0 => crate::event_log::IDENTITY,
        _ => crate::event_log::SIGNATURE,
    })
}

/// A field the evaluator is given in every event a bound is asked about, and one it is never
/// given: what a selection that is always true, or never, reads in a bound.
const ALWAYS: &str = "immunity.always";
const NEVER: &str = "immunity.never";

/// What an event does not know on each side of a bound: `sure` for the lower rule (which reads
/// the stand-in when found) and `possible` for the upper rule (which treats a stand-in as not
/// known always, so a wrong value can never produce "no match").
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sides {
    pub sure: Unknown,
    pub possible: Unknown,
}

/// What a start does not know of its parent and effective parent: the parent's program when it
/// was not found, its arguments unless they were read from its own line, and the effective parent
/// always on the possible side and on the sure side when no responsible process was found. A start
/// that carries no parent knows neither of its parent's fields. What it does not know of the signer
/// of the program started is not known on both sides (`signer`).
pub fn of(s: &ProcessStart) -> Sides {
    let parent = match s.parent_seen.as_deref() {
        Some(p) if p.program.is_some() && p.args.is_some() => {
            s.parent_signature().map_or(PARENT_SIGNER, |sig| {
                signer(sig, PARENT_SIGNED, PARENT_TRUSTED)
            })
        }
        Some(p) if p.program.is_some() => ARGS | PARENT_SIGNER,
        _ => PROGRAM | ARGS | PARENT_SIGNER,
    };
    let parent = parent | signer(s.signature(), SIGNED, TRUSTED);
    let sure = match s.responsible_program {
        Some(_) => parent,
        None => parent | EFFECTIVE_PARENT,
    };
    Sides {
        sure,
        possible: parent | EFFECTIVE_PARENT,
    }
}

/// What a file event does not know: what its signer leaves not known of the process that acted,
/// on both sides. A file event that gives rules no process knows everything it gives.
pub fn of_file(f: &FileEvent) -> Sides {
    let open = match &f.connection {
        Some(c) => of_connection(f, c),
        None => f.signature().map_or(0, |sig| signer(sig, SIGNED, TRUSTED)),
    };
    Sides {
        sure: open,
        possible: open,
    }
}

fn of_connection(f: &FileEvent, c: &crate::event_log::types::Connection) -> Unknown {
    let went_out = c.direction == crate::event_log::types::Direction::Out;
    let (address, port) = match went_out {
        true => (ADDRESS_FROM, PORT_FROM),
        false => (ADDRESS_TO, PORT_TO),
    };
    let signer = f.signature().map_or(0, |s| signer(s, SIGNED, TRUSTED));
    // With its flags the start says what it has no identifier of; without them, and for a
    // connection that joined none, one left out is not known.
    let flags = f.codesigning_flags.is_some();
    let user = f.instigator.user_id;
    [
        (c.start.is_none(), PROCESS),
        (user.is_none(), USER_ID),
        (user.and_then(crate::events::user_name).is_none(), USER_NAME),
        (!flags && f.team_id.is_none(), TEAM_ID),
        (!flags && f.signing_id.is_none(), SIGNING_ID),
        (c.parent.is_none(), PROGRAM),
        (!went_out || c.remote_name.is_none(), DOMAIN),
        (c.local_address.is_none(), address),
        (c.local_port.is_none(), port),
        (![6, 17].contains(&c.protocol), TRANSPORT),
    ]
    .iter()
    .fold(signer, |open, (not, group)| {
        open | if *not { *group } else { 0 }
    })
}

/// Which of the signer's fields a signature leaves not known.
fn signer(s: Signature, signed: Unknown, trusted: Unknown) -> Unknown {
    let not_known = |v: Option<bool>, group| match v {
        Some(_) => 0,
        None => group,
    };
    not_known(s.exists, signed) | not_known(s.trusted, trusted)
}

/// Whether the arguments of a start's parent can still be read from their line: it was found
/// by its own start or the one it was forked from, at a place, and they were not read, nor tried
/// and refused with a cause.
pub fn readable(s: &ProcessStart) -> bool {
    s.parent_seen.as_deref().is_some_and(|p| {
        matches!(p.found, Found::OwnStart | Found::Forked)
            && p.args.is_none()
            && p.cause.is_none()
            && p.at.is_some()
    })
}

/// Which of the fields that may be not known the field a rule's key names is, for events of
/// `kind`, under `schema`, a folded copy as its field; 0 for any other, and for such a field the
/// schema does not give, which is absent on every event and so known.
pub(super) fn group(schema: &Schema, kind: Kind, key: &str) -> Unknown {
    let name = key.split('|').next().unwrap_or_default();
    let base = schema
        .folded
        .and_then(|p| name.strip_prefix(p))
        .unwrap_or(name);
    let given = (schema.process.iter().map(|(n, _)| *n))
        .chain(schema.file.iter().map(|(n, _)| *n))
        .chain(schema.connection.iter().map(|(n, _)| *n))
        .any(|n| n == base);
    fields(kind)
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

/// Why a rule could not judge an event: a field of the parent that it reads is not known for the
/// start, the stand-in for Elastic's effective parent did not settle it, whether the process is
/// signed or trusted is not known, or something only a connection may not know (`OF_A_CONNECTION`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Why {
    Parent,
    EffectiveParent,
    Signer,
    Connection,
}

impl Why {
    /// Every reason, in the order the store's totals and the contract's `NotJudgedReason` have.
    pub const ALL: [Why; 4] = [
        Why::Parent,
        Why::EffectiveParent,
        Why::Signer,
        Why::Connection,
    ];

    /// Where it stands in `ALL`.
    pub fn at(self) -> usize {
        self as usize
    }

    /// The contract's word for it (`NotJudgedReason`).
    pub fn word(self) -> &'static str {
        match self {
            Why::Parent => crate::events::PARENT_NOT_KNOWN,
            Why::EffectiveParent => crate::events::EFFECTIVE_PARENT_NOT_KNOWN,
            Why::Signer => crate::events::SIGNER_NOT_KNOWN,
            Why::Connection => crate::events::CONNECTION_NOT_KNOWN,
        }
    }
}

/// Why a rule reading `reads` could not judge an event whose unknown bits on the sure side are
/// `sure`: `Connection` when it reads what only a connection may not know; else `Parent` when the rule reads a field of the parent (`PROGRAM` or `ARGS`) that
/// the start does not know; else `Signer` when it reads a field of the signer the event does not
/// know; else `EffectiveParent` when it reads the effective parent; else `Parent`.
pub fn why(reads: Unknown, sure: Unknown) -> Why {
    let open = reads & sure;
    // A missing parent line also leaves its arguments unknown, even for a rule that
    // reads only its signer. With the line read, the signer itself is why.
    if open & OF_A_CONNECTION != 0 {
        Why::Connection
    } else if open & (PROGRAM | ARGS) != 0 || (open & PARENT_SIGNER != 0 && sure & ARGS != 0) {
        Why::Parent
    } else if open & (SIGNER | PARENT_SIGNER) != 0 {
        Why::Signer
    } else if reads & EFFECTIVE_PARENT != 0 {
        Why::EffectiveParent
    } else {
        Why::Parent
    }
}

/// A rule's lower and upper rules for one set of fields not known: one pair for each way of
/// taking the selections that stand on both sides of `not`.
pub(super) struct Bounds {
    lower: Vec<sigma_rust::Rule>,
    upper: Vec<sigma_rust::Rule>,
}

/// What a rule reads of the fields that may be not known, and its bounds for each set of those
/// fields not known, each made at its first use.
#[derive(Default)]
pub(super) struct Open {
    pub reads: Unknown,
    kind: Option<Kind>,
    text: &'static str,
    /// One cell per non-empty subset of the groups this rule reads. A full table
    /// would reserve 255 cells even for a rule that reads none.
    bounds: BTreeMap<Unknown, OnceLock<Option<Bounds>>>,
}

impl Open {
    /// What the rule `text` about events of `kind`, read as `yaml` under `schema`, reads of the
    /// fields that may be not known.
    pub fn of(yaml: &Value, schema: &Schema, kind: Option<Kind>, text: &'static str) -> Open {
        let reads = yaml["detection"]
            .as_mapping()
            .into_iter()
            .flatten()
            .flat_map(|(_, selection)| maps(selection).unwrap_or_default())
            .flat_map(Mapping::keys)
            .filter_map(Value::as_str)
            .fold(0, |r, key| {
                r | kind.map_or(0, |kind| group(schema, kind, key))
            });
        Open {
            reads,
            kind,
            text,
            bounds: std::iter::successors(Some(reads), |&set| {
                set.checked_sub(1).map(|n| n & reads)
            })
            .take_while(|&set| set != 0)
            .map(|set| (set, OnceLock::new()))
            .collect(),
        }
    }

    fn bounds_of(&self, open: Unknown, schema: &Schema) -> Option<&Bounds> {
        self.bounds[&open]
            .get_or_init(|| bounds(self.text, schema, self.kind?, open))
            .as_ref()
    }

    /// What the rule `rule` answers of `event`, which does not know `sides`.
    pub fn answer(
        &self,
        rule: &sigma_rust::Rule,
        event: &mut sigma_rust::Event,
        sides: Sides,
        schema: &Schema,
    ) -> Answer {
        let lower_open = sides.sure & self.reads;
        let upper_open = sides.possible & self.reads;
        if upper_open == 0 {
            return match rule.is_match(event) {
                true => Answer::Match,
                false => Answer::No,
            };
        }
        event.insert(ALWAYS, "1".to_string());
        let sure = match lower_open {
            0 => rule.is_match(event),
            open => self
                .bounds_of(open, schema)
                .is_some_and(|b| b.lower.iter().all(|r| r.is_match(event))),
        };
        if sure {
            return Answer::Match;
        }
        match self.bounds_of(upper_open, schema) {
            Some(b) if !b.upper.iter().any(|r| r.is_match(event)) => Answer::No,
            _ => Answer::NotJudged,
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
fn bounds(text: &str, schema: &Schema, kind: Kind, open: Unknown) -> Option<Bounds> {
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
    let names = |key: &Value| {
        key.as_str()
            .is_some_and(|k| group(schema, kind, k) & open != 0)
    };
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
