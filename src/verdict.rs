//! Verdicts of the responder, as the store keeps them and as a finding carries them.
//!
//! A verdict never writes into a finding the core raised. A `suspicious` verdict is an event of
//! one rule of Immunity Core's own, `verdict.suspicious` (`RULE`), and goes through the path every rule
//! that finds an event goes through (`findings::occur`, `events::keep`), with no case of its own:
//! its finding is about the rule the verdict names and the thing that rule's findings are about
//! on this Mac, so its rule as the store keeps it is `verdict.suspicious:<that rule>` (`PREFIX`).
//! Its levels are the highest its verdicts gave (`attach`). A `harmless` verdict is a record and
//! nothing else.
//!
//! What is shown beside a finding is read when asked, by what the verdicts are about: counted in
//! SQL, and listed at most the first and the latest `LISTED`.
//!
//! The command `immunity verdict` lives in `verdict_command.rs`.

use crate::contract::{v1, value_of};
use crate::escaped::whole;
use crate::findings::{CONFIDENCES, Found, Item, SEVERITIES, Words};
use crate::secrets::{Kept, Text, reason_cuts};
use rusqlite::{Connection, OptionalExtension};
use std::collections::BTreeMap;

/// The version of the contract this build reads and prints.
pub const FORMAT: u32 = 1;
/// The most verdicts an answer lists after the first: the latest ones.
pub const LISTED: i64 = 20;

/// The rule of Immunity Core's own that a `suspicious` verdict is an event of, and how its findings'
/// rule begins in the store: `verdict.suspicious:<the rule the verdict is about>`.
pub const RULE: &str = "verdict.suspicious";
pub const PREFIX: &str = "verdict.suspicious:";
pub const KIND: &str = "verdict of the responder";
/// The core's words for a finding of `RULE`. What it is about is beside them: the rule's title
/// and the thing.
pub const WORDS: Words = Words::fixed(
    "The responder judged something on this Mac suspicious.",
    "Judged suspicious by the responder",
    "The responder, a separate program that looks into what Immunity Core finds, judged this suspicious; it can be wrong.",
    "Read the reason quoted here and check whether you know what it is about. If you cannot tell, ask your coding agent to look into it.",
);
/// The core's words for an occurrence raised by a verdict whose line had left the log
/// (`event_gone`): the responder names a match Immunity Core could no longer check.
pub const WORDS_EVENT_GONE: Words = Words::fixed(
    "The responder judged something on this Mac suspicious.",
    "Judged suspicious, event not checked",
    "The responder, a separate program, judged this suspicious; Immunity Core could not check it, as the record was gone.",
    "Read the reason quoted here and check whether you know what it is about. If you cannot tell, ask your coding agent to look into it.",
);

/// The core's words for a finding of `RULE`, by the verdict that raised its occurrence.
pub fn words(verdicts: Option<&Summary>) -> Words {
    match verdicts.and_then(|v| v.opening.as_ref()) {
        Some(opening) if opening.event_gone => WORDS_EVENT_GONE,
        _ => WORDS,
    }
}

// The table is defined in `store/schema.rs` (`VERDICT`).

/// What the responder concluded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Suspicious,
    Harmless,
}

impl Kind {
    /// The store's word, the contract's value without its prefix.
    pub fn word(self) -> &'static str {
        match self {
            Kind::Suspicious => "suspicious",
            Kind::Harmless => "harmless",
        }
    }
}

/// A verdict as the store keeps it.
#[derive(Clone, Debug)]
pub struct Recorded {
    pub at: i64,
    pub kind: Kind,
    /// The finding it named, as sent.
    pub named: Option<String>,
    /// Or the match it named: its position and its rule's name, as sent.
    pub position: Option<String>,
    pub rule: Option<String>,
    /// The `verdict.suspicious` finding it went to; `None` when harmless.
    pub finding: Option<String>,
    pub raised: bool,
    pub severity: Option<String>,
    pub confidence: Option<String>,
    /// The responder's text, read cut (`secrets::Kept`), as every reader shows it.
    pub reason: Text,
    pub case: Text,
    /// The responder's id for it, a token kept and shown as sent (`verdict_command.rs`);
    /// `None` when it gave none.
    pub verdict_id: Option<String>,
    /// About a match whose line was no longer in the log: the event was not read again.
    pub event_gone: bool,
    /// The tag its finding had when it came, of a harmless one that gave it (`Finding.shown_tag`);
    /// kept in its journal entry.
    pub shown_tag: Option<String>,
}

/// A verdict's columns, and its tag out of its journal entry; of `verdict` by its name.
pub const COLUMNS: &str = "at, kind, named, position, rule, finding, raised, severity, confidence, reason, case_ref, verdict_id, event_gone,
    (SELECT json_extract(j.text, '$.shown_tag') FROM journal j WHERE j.seq = verdict.journal)";

/// A verdict's row.
pub fn row(r: &rusqlite::Row) -> rusqlite::Result<Recorded> {
    let kind: String = r.get(1)?;
    Ok(Recorded {
        at: r.get(0)?,
        kind: if kind == "suspicious" {
            Kind::Suspicious
        } else {
            Kind::Harmless
        },
        named: r.get(2)?,
        position: r.get(3)?,
        rule: r.get(4)?,
        finding: r.get(5)?,
        raised: r.get(6)?,
        severity: r.get(7)?,
        confidence: r.get(8)?,
        reason: Kept::Reason.read(&r.get::<_, String>(9)?),
        case: Kept::Case.read(&r.get::<_, String>(10)?),
        verdict_id: r.get(11)?,
        event_gone: r.get(12)?,
        shown_tag: r.get(13)?,
    })
}

/// The verdicts that meet `cond`, counted, and listed oldest first: the first and the latest
/// `LISTED`.
pub fn listed(
    conn: &Connection,
    cond: &str,
    args: &[&dyn rusqlite::ToSql],
) -> rusqlite::Result<(u32, u32, Vec<Recorded>)> {
    let (total, suspicious): (u32, u32) = conn.query_row(
        &format!(
            "SELECT COUNT(*), COALESCE(SUM(kind = 'suspicious'), 0) FROM verdict WHERE {cond}"
        ),
        args,
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let list = conn
        .prepare(&format!(
            "SELECT {COLUMNS} FROM verdict WHERE {cond}
               AND (id = (SELECT MIN(id) FROM verdict WHERE {cond})
                    OR id IN (SELECT id FROM verdict WHERE {cond} ORDER BY id DESC LIMIT {LISTED}))
             ORDER BY id"
        ))?
        .query_map(args, row)?
        .collect::<rusqlite::Result<_>>()?;
    Ok((total, suspicious, list))
}

/// The finding of the latest `suspicious` verdict about the match at `position` of `rule`, whichever
/// verdicts are listed.
pub fn finding_of_match(
    conn: &Connection,
    position: &str,
    rule: &str,
) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT finding FROM verdict
         WHERE position = ?1 AND rule = ?2 AND finding IS NOT NULL ORDER BY id DESC LIMIT 1",
        [position, rule],
        |r| r.get(0),
    )
    .optional()
}

/// The verdicts a whole view of a finding lists: those of this occurrence for a
/// `verdict.suspicious` finding, those that name it for a finding of the core.
pub fn of_finding(
    conn: &Connection,
    id: &str,
    rule: &str,
) -> rusqlite::Result<(u32, u32, Vec<Recorded>)> {
    let cond = if rule.starts_with(PREFIX) {
        "finding = ?1"
    } else {
        "named = ?1"
    };
    listed(conn, cond, &[&id])
}

/// What a finding carries of the verdicts, read with the findings (`findings::all`), counted in
/// SQL: for a finding of the core, the verdicts that name it and its `verdict.suspicious`
/// finding that stands; for a `verdict.suspicious` finding, the verdicts of this occurrence,
/// their highest levels and the one that raised it.
#[derive(Clone, Debug, Default)]
pub struct Summary {
    pub total: u32,
    pub suspicious: u32,
    /// The highest severity and confidence given, as places in `SEVERITIES` and `CONFIDENCES`.
    pub levels: Option<(usize, usize)>,
    pub opening: Option<Recorded>,
    /// For a finding of the core, the latest `verdict.suspicious` finding of its rule and thing that
    /// is open or expected: a later one that is closed does not hide it.
    pub standing: Option<String>,
    /// The tag kept with the latest verdict that names it: only a `harmless` one keeps any.
    pub shown_tag: Option<String>,
}

/// The tag kept with the latest verdict about the finding `f`, shown as `i`, when it is judged
/// harmless once that is its tag now (`finding_answer`); else why no verdict makes it so.
pub fn tag_to_meet<'a>(f: &'a Found, i: &Item) -> Result<&'a str, v1::Counted> {
    use v1::Counted as C;
    let said = f.verdicts.as_ref();
    if i.subject.is_some() {
        return Err(C::NotOfTheCore);
    }
    if f.state != "open" {
        return Err(C::NotOpen);
    }
    if f.superseded {
        return Err(C::LaterOccurrence);
    }
    if f.untold {
        return Err(C::NotEstablished);
    }
    if i.severity.is_none() {
        return Err(C::SeverityNotKnown);
    }
    if i.urgent() {
        return Err(C::Urgent);
    }
    if said.is_some_and(|v| v.standing.is_some()) {
        return Err(C::SuspiciousStands);
    }
    said.and_then(|v| v.shown_tag.as_deref()).ok_or(C::NoTag)
}

/// Gives each finding what it carries of the verdicts (`Summary`).
pub fn attach(conn: &Connection, found: &mut [Found]) -> rusqlite::Result<()> {
    let rank = |column: &str, scale: &[&str]| {
        let whens: String = scale
            .iter()
            .enumerate()
            .map(|(i, s)| format!(" WHEN '{s}' THEN {i}"))
            .collect();
        format!("MAX(CASE {column}{whens} END)")
    };
    let mut named: BTreeMap<String, Summary> = BTreeMap::new();
    let mut stmt = conn.prepare(&format!(
        "SELECT named, NULL, COUNT(*), SUM(kind = 'suspicious'), NULL, NULL
           FROM verdict WHERE named IS NOT NULL GROUP BY named
         UNION ALL
         SELECT NULL, finding, COUNT(*), COUNT(*), {}, {}
           FROM verdict WHERE finding IS NOT NULL GROUP BY finding",
        rank("severity", &SEVERITIES),
        rank("confidence", &CONFIDENCES)
    ))?;
    let mut of_finding: BTreeMap<String, Summary> = BTreeMap::new();
    for r in stmt.query_map([], |r| {
        Ok((
            r.get::<_, Option<String>>(0)?,
            r.get::<_, Option<String>>(1)?,
            r.get::<_, u32>(2)?,
            r.get::<_, u32>(3)?,
            r.get::<_, Option<u32>>(4)?.map(|x| x as usize),
            r.get::<_, Option<u32>>(5)?.map(|x| x as usize),
        ))
    })? {
        let (by_name, finding, total, suspicious, s, c) = r?;
        let summary = Summary {
            total,
            suspicious,
            levels: s.zip(c),
            ..Summary::default()
        };
        match (by_name, finding) {
            (Some(id), _) => named.insert(id, summary),
            (_, Some(id)) => of_finding.insert(id, summary),
            _ => None,
        };
    }
    for v in conn
        .prepare(&format!("SELECT {COLUMNS} FROM verdict WHERE raised"))?
        .query_map([], row)?
    {
        let v = v?;
        if let Some(s) = v.finding.as_ref().and_then(|f| of_finding.get_mut(f)) {
            s.opening = Some(v);
        }
    }
    let mut stmt = conn.prepare(
        "SELECT v.named, json_extract(j.text, '$.shown_tag')
         FROM verdict v JOIN journal j ON j.seq = v.journal
         WHERE v.id IN (SELECT MAX(id) FROM verdict WHERE named IS NOT NULL GROUP BY named)",
    )?;
    for r in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get(1)?)))? {
        let (id, tag) = r?;
        named.entry(id).or_default().shown_tag = tag;
    }
    // The `verdict.suspicious` findings open or marked expected for a rule and a thing, in the
    // order of their occurrences: the latest of them stands.
    let mut standing: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut stmt = conn.prepare(
        "SELECT substr(rule, length(?1) + 1), about, id FROM finding
         WHERE rule LIKE ?1 || '%' AND state IN ('open', 'expected') ORDER BY occurrence",
    )?;
    for r in stmt.query_map([PREFIX], |r| Ok(((r.get(0)?, r.get(1)?), r.get(2)?)))? {
        let (about, id) = r?;
        standing.insert(about, id);
    }
    for f in found.iter_mut() {
        f.verdicts = if f.rule.starts_with(PREFIX) {
            of_finding.remove(&f.id)
        } else {
            let stands = standing.get(&(f.rule.clone(), f.about.clone()));
            match (named.remove(&f.id), stands.cloned()) {
                (None, None) => None,
                (s, standing) => Some(Summary {
                    standing,
                    ..s.unwrap_or_default()
                }),
            }
        };
    }
    Ok(())
}

/// A verdict as the contract gives it, with its finding by reference.
pub fn recorded(
    r: &Recorded,
    store_id: Option<&str>,
    finding: Option<v1::FindingRef>,
) -> v1::RecordedVerdict {
    use v1::verdict::About;
    let about = match (&r.named, &r.position, &r.rule) {
        (Some(id), ..) => About::Finding(v1::AboutFinding { id: whole(id) }),
        (None, position, rule) => About::Match(v1::AboutMatch {
            position: whole(position.as_deref().unwrap_or_default()),
            rule: whole(rule.as_deref().unwrap_or_default()),
        }),
    };
    v1::RecordedVerdict {
        verdict: Some(v1::Verdict {
            format: FORMAT,
            store_id: store_id.unwrap_or_default().to_string(),
            about: Some(about),
            kind: value_of::<v1::VerdictKind>(r.kind.word()),
            reason_text: r.reason.said(),
            case_text: r.case.said(),
            severity: r.severity.as_deref().map(value_of::<v1::Level>),
            confidence: r.confidence.as_deref().map(value_of::<v1::Level>),
            verdict_id: r.verdict_id.clone(),
            shown_tag: r.shown_tag.clone(),
        }),
        recorded_at: r.at,
        finding,
        raised: r.raised,
        reason_cuts: reason_cuts(&r.reason),
        event_gone: r.event_gone,
    }
}

/// The contract's `Verdicts`: counted, listed, and the finding that stands.
pub fn verdicts(
    (total, suspicious, list): (u32, u32, Vec<Recorded>),
    store_id: Option<&str>,
    refs: &BTreeMap<String, v1::FindingRef>,
    standing: Option<&String>,
) -> Option<v1::Verdicts> {
    let of = |id: &String| refs.get(id).cloned();
    (total > 0 || standing.is_some()).then(|| v1::Verdicts {
        total,
        suspicious,
        listed: list
            .iter()
            .map(|v| recorded(v, store_id, v.finding.as_ref().and_then(of)))
            .collect(),
        verdict_finding: standing.and_then(of),
    })
}
