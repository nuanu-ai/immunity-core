//! The text for a person of `immunity finding <id>` and of an answer to a finding, rendered from
//! the message alone (`Finding`) for a screen (`screen.rs`), in
//! the layout of the core's language for a person (`docs/how-it-works.md`).
//!
//! One finding answers "what is this, is it bad, what do I do": its level and short title with
//! its id, the thing it is about and its state; the core's three sentences; the evidence by its
//! kind; the verdicts and the person's answer when there are any; the rule, the confidence and
//! the technique in one dim line; last, the next commands that apply to its state. An answer says
//! first that it took and what it does. A refusal of either is told as every command tells one
//! (`text::refusal`), with the command typed in its right form (`usage::finding_next`).
//!
//! Text from a source is in a message's `_text` fields, already escaped one to one
//! (`escaped::whole`), and every piece is escaped again as it reaches the screen, before it is
//! measured, cut, broken into lines or styled (`screen.rs`). It is never placed at the start of
//! a line: every line that holds it is indented, so it cannot pass for a line of Immunity Core's own
//! (`✓`, `→ immunity …`, `error:`). Alone beside a label it goes without quotes (`Name::bare`);
//! after the core's words or in a list it is quoted, each name by itself (`Name::quoted`).

use crate::contract::v1;
use crate::figures::{count, unstopped};
use crate::finding_evidence::{self as blocks, Block, Part, Row, Tone};
use crate::screen::{self, BOLD, CYAN, DIM, GREEN, PLAIN, RED, Screen, Style};
use crate::secrets::{Name, Said};
use crate::text::{self, level, words};
use crate::{escaped, findings, store};

/// The labels beside the core's words and the person's answer: "Your answer" is the widest.
const LABEL: usize = 11;
/// The labels of the evidence: "First read" and "About rule" fill it. "Fixes named" is one column
/// wider, so its value, in the same column as the others', starts two spaces after it.
const EVIDENCE_LABEL: usize = 10;
/// The labels of an event's fields and of a verdict's: "Responsible" is the widest.
const EVENT_LABEL: usize = 11;
/// The fewest columns a value is given beside its label. On a terminal narrower than that, the
/// label is on a line of its own and the value under it.
const BESIDE: usize = 24;
/// The fewest columns a short title keeps on the first line before it goes to a line of its own.
const TITLE_KEPT: usize = 12;
/// The fewest columns the thing a finding is about keeps beside its state, at least, before the
/// state goes to a line of its own: half the terminal's width when that is more.
const WHERE_KEPT: usize = 20;

/// A labelled field: the label bold after `indent`, the value in its parts' styles beside it,
/// broken into lines under itself on a terminal and never cut. On a terminal too narrow for a
/// value beside its label, the label is on a line of its own and the value under it, two
/// columns in. Each part is escaped before it is measured (`Screen::labelled_parts`).
fn field(
    s: &Screen,
    indent: usize,
    label_width: usize,
    label: &str,
    parts: &[(&str, Style)],
) -> Vec<String> {
    s.field(indent, label_width, BESIDE, indent + 2, label, parts)
}

/// A section's head, bold, two columns in.
fn head(s: &Screen, text: &str) -> String {
    format!("  {}", s.paint(BOLD, text))
}

/// A finding's state, one that is not stated or that this build does not know read as open, as
/// the schema says (`common.proto`). The one place that decides it.
pub(crate) fn state(value: i32) -> v1::FindingState {
    match v1::FindingState::try_from(value) {
        Ok(v1::FindingState::Unspecified) | Err(_) => v1::FindingState::Open,
        Ok(s) => s,
    }
}

/// Whether a finding in this state is open, as `state` reads it. One predicate for every page.
pub(crate) fn is_open(state: i32) -> bool {
    self::state(state) == v1::FindingState::Open
}

/// The state a finding's reference gives (`state`); open without a reference.
pub(crate) fn state_of(f: &v1::Finding) -> v1::FindingState {
    (f.finding.as_ref()).map_or(v1::FindingState::Open, |r| state(r.state))
}

/// Whether the finding is the responder's, raised by a `suspicious` verdict.
fn of_the_responder(f: &v1::Finding) -> bool {
    f.finding
        .as_ref()
        .and_then(|r| r.rule.as_deref())
        .is_some_and(|r| r == crate::verdict::RULE || r.starts_with(crate::verdict::PREFIX))
}

/// What a finding is called on its first line: its short title, or its title from a core that
/// gives no short one.
fn short_of(f: &v1::Finding) -> &str {
    if f.short_title.is_empty() {
        unstopped(&f.title)
    } else {
        &f.short_title
    }
}

/// The first line: the mark and the level in the level's colour, `urgent` in red when it is, the
/// short title bold, and the id dim at the right. On a terminal the title is cut to keep the id
/// in sight, and goes to lines of its own, under them, when too little of it would be left; the
/// level and the id are never cut. In a pipe the id follows the title.
fn first_line(s: &Screen, f: &v1::Finding) -> Vec<String> {
    let r = f.finding.clone().unwrap_or_default();
    let (said, style) = match r.severity {
        None => ("severity not known".to_string(), PLAIN),
        Some(_) => level(r.severity),
    };
    let marked = escaped::shown(&format!("● {said}"));
    let mut fixed = s.paint(style, &marked);
    let mut fixed_w = screen::columns(&marked);
    if r.urgent {
        fixed.push_str(" · ");
        fixed.push_str(&s.paint(RED, "urgent"));
        fixed_w += screen::columns(" · urgent");
    }
    let title = escaped::shown(short_of(f));
    let id = escaped::shown(&r.id);
    let (title_w, id_w) = (screen::columns(&title), screen::columns(&id));
    let Some(width) = s.fits() else {
        return vec![format!(
            "{fixed}  {}   {}",
            s.paint(BOLD, &title),
            s.paint(DIM, &id)
        )];
    };
    let room = width.saturating_sub(fixed_w + 2 + 3 + id_w);
    if title_w <= room || room >= TITLE_KEPT {
        let title = screen::cut_end(&title, room);
        let pad = width - fixed_w - 2 - screen::columns(&title) - id_w;
        return vec![format!(
            "{fixed}  {}{}{}",
            s.paint(BOLD, &title),
            " ".repeat(pad),
            s.paint(DIM, &id)
        )];
    }
    let mut out = Vec::new();
    if fixed_w + 3 + id_w <= width {
        out.push(format!(
            "{fixed}{}{}",
            " ".repeat(width - fixed_w - id_w),
            s.paint(DIM, &id)
        ));
    } else {
        out.push(fixed);
        out.push(format!(
            "{}{}",
            " ".repeat(width.saturating_sub(id_w)),
            s.paint(DIM, &id)
        ));
    }
    out.extend(s.para(2, &title, BOLD));
    out
}

/// Where a finding stands, with its times as the screen shows them.
fn state_said(s: &Screen, f: &v1::Finding) -> String {
    let now = f.answered_at;
    let answer = f.answer.as_ref();
    match state_of(f) {
        v1::FindingState::Expected => match answer.and_then(|a| a.until_at) {
            Some(until) => format!("expected until {}", s.time(until, now)),
            None => "expected".to_string(),
        },
        v1::FindingState::Seen => match answer {
            Some(a) => format!("seen {}", s.time(a.given_at, now)),
            None => "seen".to_string(),
        },
        v1::FindingState::Cleared => {
            format!("cleared, last seen {}", s.time(f.last_seen_at, now))
        }
        _ => {
            let (first, last) = (s.time(f.first_seen_at, now), s.time(f.last_seen_at, now));
            if last == first {
                format!("open, first seen {first}")
            } else {
                format!("open, first seen {first}, last seen {last}")
            }
        }
    }
}

/// The second line: the thing the finding is about, two columns in, cut in the middle on a
/// terminal to keep its state in sight, and its state at the right. Where that would leave the
/// thing less than half the line, the state is on a line of its own, at the right.
fn second_line(s: &Screen, f: &v1::Finding) -> Vec<String> {
    let place = Name::given(&f.where_text).quoted();
    let thing = escaped::shown(&match &f.thing {
        Some(t) => format!("{t} on {place}"),
        None => place,
    });
    let state = escaped::shown(&state_said(s, f));
    let Some(width) = s.fits() else {
        return vec![format!("  {thing}   {state}")];
    };
    let (thing_w, state_w) = (screen::columns(&thing), screen::columns(&state));
    let room = width.saturating_sub(2 + 3 + state_w);
    if thing_w <= room || room >= WHERE_KEPT.max(width / 2) {
        let thing = screen::cut_middle(&thing, room);
        let pad = width - 2 - screen::columns(&thing) - state_w;
        return vec![format!(
            "  {}{}{}",
            s.paint(PLAIN, &thing),
            " ".repeat(pad),
            s.paint(PLAIN, &state)
        )];
    }
    let mut out = vec![format!(
        "  {}",
        s.paint(PLAIN, &screen::cut_middle(&thing, width.saturating_sub(2)))
    )];
    if 2 + state_w <= width {
        out.push(format!(
            "{}{}",
            " ".repeat(width - state_w),
            s.paint(PLAIN, &state)
        ));
    } else {
        out.extend(s.para(2, &state, PLAIN));
    }
    out
}

/// What a finding of a project that is no longer on this Mac says in lists.
pub const PROJECT_GONE: &str = "project deleted";

/// Whether a finding's `no_longer_found` field says its project is no longer on this Mac.
pub fn project_gone(why: Option<i32>) -> bool {
    why == Some(v1::NoLongerFound::ProjectGone as i32)
}

/// The core's three sentences: what happened, when it is normal, what to do. A title that only
/// says again what the short title said is not said twice.
fn words_lines(s: &Screen, f: &v1::Finding) -> Vec<String> {
    let mut out = rows_lines(s, &blocks::belongs(f), 2, LABEL, f.answered_at);
    let same = unstopped(&f.title).eq_ignore_ascii_case(short_of(f));
    for (label, text) in [
        ("What it is", if same { "" } else { f.title.as_str() }),
        ("Meaning", f.meaning.as_str()),
        ("What to do", f.advice.as_str()),
    ] {
        if !text.is_empty() {
            out.extend(field(s, 2, LABEL, label, &[(text, PLAIN)]));
        }
    }
    out
}

/// A command line from its arguments, each escaped as the contract gives it: an argument that
/// holds a space outside a mark, a double quote, or nothing, is set in double quotes with a quote
/// inside written `\"`, so where one argument ends is always seen. A mark (`\cut{…}`) stays as
/// it is.
pub(crate) fn command_line(args: &[String]) -> String {
    args.iter()
        .map(|a| {
            let marks = crate::secrets::marks(a);
            let inside = |i: usize| marks.iter().any(|(start, end, ..)| *start <= i && i < *end);
            let spaced = a.char_indices().any(|(i, c)| c == ' ' && !inside(i));
            if a.is_empty() || spaced || a.contains('"') {
                Said::given(a).quoted()
            } else {
                a.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Who signed a process's program, as far as the event says.
pub(crate) fn signer(s: &Screen, p: &v1::Process) -> Option<String> {
    let said = blocks::signer(p);
    (!said.is_empty()).then(|| {
        (value(s, &said, PLAIN, 0).into_iter())
            .map(|(text, _)| text)
            .collect()
    })
}

/// The parts of a value as the screen shows them, each with its style; `base` is the style of
/// what has none of its own.
fn value(s: &Screen, parts: &[Part], base: Style, now: i64) -> Vec<(String, Style)> {
    let alone = parts.len() == 1;
    (parts.iter())
        .map(|part| match part {
            Part::Own(text, tone) => (text.to_string(), style_of(*tone, base)),
            Part::Name(n) if alone => (n.bare(), base),
            Part::Name(n) | Part::Quoted(n) => (n.quoted(), base),
            Part::Said(t) if alone => (t.bare(), base),
            Part::Said(t) => (t.quoted(), base),
            Part::Args(args) => (command_line(args), base),
            Part::At(at) => (s.time(*at, now), base),
        })
        .collect()
}

/// A tone in the colours of a screen, where `base` is what is plain.
fn style_of(tone: Tone, base: Style) -> Style {
    match tone {
        Tone::Plain => base,
        Tone::Quiet => DIM,
        Tone::Strong => BOLD,
        Tone::Bad => RED,
        Tone::Good => GREEN,
    }
}

/// `value` as the screen takes it.
fn styled(parts: &[(String, Style)]) -> Vec<(&str, Style)> {
    parts
        .iter()
        .map(|(text, style)| (text.as_str(), *style))
        .collect()
}

/// Rows as labelled fields, `indent` columns in.
fn rows_lines(s: &Screen, rows: &[Row], indent: usize, width: usize, now: i64) -> Vec<String> {
    (rows.iter())
        .flat_map(|r| {
            let said = value(s, &r.parts, style_of(r.tone, PLAIN), now);
            field(s, indent, width, r.label, &styled(&said))
        })
        .collect()
}

/// One block of what a finding rests on: its head, when it has one, and its rows under it.
fn block_lines(s: &Screen, b: &Block, now: i64) -> Vec<String> {
    if b.head.is_empty() {
        return rows_lines(s, &b.rows, 4, EVIDENCE_LABEL, now);
    }
    let mut out = s.parts_line(4, &styled(&value(s, &b.head, DIM, now)));
    out.extend(rows_lines(s, &b.rows, 6, EVENT_LABEL, now));
    out
}

/// Blocks one after another, a blank line before each with a head but a step, which goes on with
/// its sequence.
fn blocks_lines(s: &Screen, all: impl IntoIterator<Item = Block>, now: i64) -> Vec<String> {
    let mut out = Vec::new();
    for b in all {
        if !b.head.is_empty() && !b.step {
            out.push(String::new());
        }
        out.extend(block_lines(s, &b, now));
    }
    out
}

/// One event of `immunity history`, with `mark` after what it is.
pub(crate) fn event_lines(s: &Screen, event: &v1::Event, now: i64, mark: &str) -> Vec<String> {
    block_lines(s, &blocks::event(&[event], mark), now)
}

/// The ancestor chain and why it ends, as labelled lines under `"Ancestors"`.
pub(crate) fn ancestors_lines(
    s: &Screen,
    ancestors: &[v1::ProgramStart],
    cause: Option<i32>,
) -> Vec<String> {
    let rows = blocks::ancestors(ancestors, cause);
    rows_lines(s, &rows, 4, EVIDENCE_LABEL, 0)
}

/// What happened to a watched place, in the words a person reads wherever the core says it: the
/// list, the finding and the pages. A value this build does not know is `changed`, as the schema
/// says.
pub fn change_said(change: i32) -> &'static str {
    match v1::Change::try_from(change) {
        Ok(v1::Change::New) => "added",
        Ok(v1::Change::Gone) => "removed",
        Ok(v1::Change::FirstRead) => "read for the first time",
        Ok(v1::Change::NotRead) => "could not be read",
        _ => "changed",
    }
}

/// What the finding rests on, by its kind; none for a kind this build does not shape.
fn evidence_lines(s: &Screen, f: &v1::Finding) -> Vec<String> {
    let lines = blocks_lines(s, blocks::evidence(f), f.answered_at);
    if lines.is_empty() {
        return lines;
    }
    let mut out = vec![head(s, "Evidence")];
    out.extend(lines);
    out
}

/// The earlier occurrence of a finding: its id and state, and its answer with when and how it was
/// given and its reason as source text.
fn earlier_lines(s: &Screen, f: &v1::Finding) -> Vec<String> {
    let Some(e) = &f.earlier else {
        return Vec::new();
    };
    let r = e.finding.clone().unwrap_or_default();
    let said = match &e.answer {
        Some(a) => format!("{}, {}", r.id, given(s, a, f.answered_at)),
        None => format!("{}, {}", r.id, words::<v1::FindingState>(r.state)),
    };
    let mut out = field(s, 2, LABEL, "Earlier", &[(&said, PLAIN)]);
    if let Some(reason) = e.answer.as_ref().and_then(|a| a.reason_text.as_deref()) {
        let reason = Said::given(reason).bare();
        out.extend(field(s, 2, LABEL, "Said then", &[(&reason, PLAIN)]));
    }
    out
}

/// What a verdict about a match whose line had left the event log says of it, in Immunity Core's words.
const EVENT_GONE: &str = "The line of the match it names was no longer in the event log when it came, so Immunity Core did not read that event again or check that the rule matched it.";

/// A verdict's kind as a person reads it, and its style: suspicious red, harmless green.
fn kind_said(kind: i32) -> (String, Style) {
    match v1::VerdictKind::try_from(kind) {
        Ok(v1::VerdictKind::Suspicious) => ("suspicious".to_string(), RED),
        Ok(v1::VerdictKind::Harmless) => ("harmless".to_string(), GREEN),
        _ => ("of a kind this build does not know".to_string(), PLAIN),
    }
}

/// The verdicts of the responder: what a verdict is, said first in the core's words, then
/// each verdict listed with its kind in its colour, when it came, its reason and its case as
/// source text under labels. A harmless verdict on an open finding says the finding stays open,
/// and the responder's own finding about the same thing is named by its id last.
fn verdict_lines(s: &Screen, f: &v1::Finding) -> Vec<String> {
    let Some(v) = &f.verdicts else {
        return Vec::new();
    };
    if v.total == 0 && v.verdict_finding.is_none() {
        return Vec::new();
    }
    let mut out = vec![head(s, "Verdicts")];
    let plural = |n: u32, one: &str, many: &str| count(u64::from(n), one, many);
    let what = "The responder is another program that runs Immunity Core and looks into what its rules found; a verdict is what it concluded, and it never changes Immunity Core's own finding.";
    let intro = if of_the_responder(f) {
        let more = v.total.saturating_sub(1);
        match more {
            0 => format!("{what} It judged this suspicious."),
            n => format!(
                "{what} It judged this suspicious, and sent {} since.",
                plural(n, "more verdict", "more verdicts")
            ),
        }
    } else {
        format!(
            "{what} It sent {} about this finding, {} suspicious.",
            plural(v.total, "verdict", "verdicts"),
            match v.suspicious {
                0 => "none".to_string(),
                n => n.to_string(),
            }
        )
    };
    out.extend(s.para(4, &intro, PLAIN));
    if (v.listed.len() as u64) < u64::from(v.total) && !v.listed.is_empty() {
        out.extend(s.para(
            4,
            &format!(
                "Listed here: the first and the latest {}.",
                v.listed.len() - 1
            ),
            PLAIN,
        ));
    }
    let mut harmless = false;
    for r in &v.listed {
        let verdict = r.verdict.clone().unwrap_or_default();
        let (kind, style) = kind_said(verdict.kind);
        harmless |= verdict.kind == v1::VerdictKind::Harmless as i32;
        let levels = match (verdict.severity, verdict.confidence) {
            (Some(sev), Some(conf)) => format!(
                " · {}, confidence {}",
                words::<v1::Level>(sev),
                words::<v1::Level>(conf)
            ),
            _ => String::new(),
        };
        let at = format!(" · {}", s.time(r.recorded_at, f.answered_at));
        let raised = match r.raised && of_the_responder(f) {
            true => " · raised this finding",
            false => "",
        };
        out.extend(s.parts_line(
            4,
            &[
                (&kind, style.bold()),
                (&levels, PLAIN),
                (&at, DIM),
                (raised, PLAIN),
            ],
        ));
        // The core's own words come before the responder's text, never after it.
        if r.event_gone {
            out.extend(s.para(6, EVENT_GONE, PLAIN));
        }
        out.extend(field(
            s,
            6,
            EVENT_LABEL,
            "Reason",
            &[(&Said::given(&verdict.reason_text).bare(), PLAIN)],
        ));
        out.extend(field(
            s,
            6,
            EVENT_LABEL,
            "Case",
            &[(&Said::given(&verdict.case_text).bare(), PLAIN)],
        ));
    }
    if harmless && state_of(f) == v1::FindingState::Open {
        out.extend(s.para(
            4,
            "A harmless verdict changes nothing here: this finding stays open until you answer it.",
            PLAIN,
        ));
    }
    if let Some(other) = &v.verdict_finding {
        let state = words::<v1::FindingState>(other.state);
        out.extend(s.para(
            4,
            &format!(
                "The responder's own finding about the same thing is {}, {state}.",
                other.id
            ),
            PLAIN,
        ));
    }
    out
}

/// Who gave an answer, as a person reads it.
pub(crate) fn given_by(via: i32) -> &'static str {
    text::given_by(match v1::Via::try_from(via) {
        Ok(v1::Via::App) => store::Via::App,
        Ok(v1::Via::Agent) => store::Via::Agent,
        Ok(v1::Via::Command) => store::Via::Command,
        _ => store::Via::Unknown,
    })
}

/// The kind of an answer in a word, `expected` with when it ends.
fn answer_said(s: &Screen, a: &v1::Answer, now: i64) -> String {
    match (v1::AnswerKind::try_from(a.given), a.until_at) {
        (Ok(v1::AnswerKind::Expected), Some(until)) => {
            format!("expected until {}", s.time(until, now))
        }
        (Ok(v1::AnswerKind::Expected), None) => "expected".to_string(),
        (Ok(v1::AnswerKind::Seen), _) => "seen".to_string(),
        _ => "an answer this build does not know".to_string(),
    }
}

/// An answer, when and how it was given. Who gave it follows when it was given; that it is not
/// known is a clause of its own.
fn given(s: &Screen, a: &v1::Answer, now: i64) -> String {
    let by = match v1::Via::try_from(a.via) {
        Ok(v1::Via::App | v1::Via::Agent | v1::Via::Command) => format!(" {}", given_by(a.via)),
        _ => format!(", {}", given_by(a.via)),
    };
    format!(
        "{}, given {}{by}",
        answer_said(s, a, now),
        s.time(a.given_at, now)
    )
}

/// The person's answer: what it is, when and how it was given, its reason as source text, and
/// that it no longer hides the finding when it does not.
fn answer_lines(s: &Screen, f: &v1::Finding) -> Vec<String> {
    let Some(a) = &f.answer else {
        return Vec::new();
    };
    let mut out = field(
        s,
        2,
        LABEL,
        "Your answer",
        &[(&given(s, a, f.answered_at), PLAIN)],
    );
    if let Some(reason) = &a.reason_text {
        let reason = Said::given(reason).bare();
        out.extend(field(s, 2, LABEL, "Reason", &[(&reason, PLAIN)]));
    }
    if !a.in_force {
        out.extend(field(
            s,
            2,
            LABEL,
            "",
            &[("It no longer hides this finding.", PLAIN)],
        ));
    }
    out
}

/// The dim line of what the finding's rule is: the rule, the confidence and the technique.
fn rule_line(s: &Screen, f: &v1::Finding) -> Vec<String> {
    let parts: Vec<String> = (blocks::found_by(f).iter())
        .map(|r| {
            let said = value(s, &r.parts, DIM, f.answered_at).into_iter();
            let said: String = said.map(|(text, _)| text).collect();
            match r.label {
                "ATT&CK" => format!("ATT&CK {said}"),
                label => format!("{} {said}", label.to_lowercase()),
            }
        })
        .collect();
    match parts.is_empty() {
        true => Vec::new(),
        false => s.para(2, &parts.join(" · "), DIM),
    }
}

/// The next commands, each after `→` in cyan with what it does beside it, the columns of what
/// they do lined up. On a terminal where a command and what it does do not fit on one line,
/// what it does goes on the line under it; a command is one line whatever the width, never
/// broken or cut, since its first line alone would be another command.
fn next_lines(s: &Screen, steps: &[(String, &str)]) -> Vec<String> {
    let arrows: Vec<String> = steps.iter().map(|(c, _)| format!("→ {c}")).collect();
    let fits = |aw: usize, dw: usize| s.fits().is_none_or(|w| aw + 3 + dw <= w);
    // What they do is lined up over the commands that fit on one line with it.
    let column = arrows
        .iter()
        .zip(steps)
        .map(|(a, (_, d))| (screen::columns(a), screen::columns(d)))
        .filter(|(aw, dw)| fits(*aw, *dw))
        .map(|(aw, _)| aw)
        .max()
        .unwrap_or(0);
    let mut out = Vec::new();
    for (arrow, (_, does)) in arrows.iter().zip(steps) {
        let (aw, dw) = (screen::columns(arrow), screen::columns(does));
        match s.fits() {
            None => out.push(format!("{}   {does}", s.paint(CYAN, arrow))),
            Some(_) if fits(aw, dw) => {
                let at = if fits(column, dw) { column } else { aw };
                out.push(format!(
                    "{}{}{does}",
                    s.paint(CYAN, arrow),
                    " ".repeat(at - aw + 3)
                ));
            }
            Some(_) => {
                out.push(s.paint(CYAN, arrow));
                out.extend(s.para(2, does, PLAIN));
            }
        }
    }
    out
}

/// The commands that apply to the finding's state: `seen` and `expected` for an open one,
/// `reopen` for an answered one, `seen` and `reopen` also with `--with` for a pair; none for a
/// cleared one. Only what the command takes: no `expected` where it is refused
/// (`findings::takes_expected`), and no `reopen` of a partner with no answer
/// (`findings::takes_reopen`).
fn steps(f: &v1::Finding) -> Vec<(String, &'static str)> {
    let id = &crate::text::shell_word_or(f.finding.as_ref().map_or("", |r| r.id.as_str()), "<id>");
    let other = f.verdicts.as_ref().and_then(|v| v.verdict_finding.as_ref());
    let mut out = Vec::new();
    match state_of(f) {
        v1::FindingState::Expected | v1::FindingState::Seen => {
            out.push((
                format!("immunity finding {id} reopen"),
                "takes the answer back",
            ));
            let answered = |o: &&v1::FindingRef| {
                findings::takes_reopen(&crate::text::word::<v1::FindingState>(o.state))
            };
            if let Some(o) = other.filter(answered) {
                out.push((
                    format!(
                        "immunity finding {id} reopen --with {}",
                        crate::text::shell_word_or(&o.id, "<id>")
                    ),
                    "takes back this answer and the responder's",
                ));
            }
        }
        v1::FindingState::Cleared => {}
        _ => {
            out.push((
                format!("immunity finding {id} seen --reason <text>"),
                "you looked, it is fine",
            ));
            let about = f.finding.as_ref().map_or("", |r| r.about_text.as_str());
            if findings::takes_expected(about) {
                out.push((
                    format!("immunity finding {id} expected --reason <text>"),
                    "fine and will recur",
                ));
            }
            if let Some(o) = other {
                out.push((
                    format!(
                        "immunity finding {id} seen --with {} --journal-seq {}",
                        crate::text::shell_word_or(&o.id, "<id>"),
                        f.journal_seq
                    ),
                    "answers this and the responder's finding together",
                ));
            }
        }
    }
    out
}

/// The parts of a text, each followed by a blank line, the empty ones left out.
fn parts_joined(parts: Vec<Vec<String>>) -> String {
    let mut out: Vec<String> = Vec::new();
    for p in parts.into_iter().filter(|p| !p.is_empty()) {
        if !out.is_empty() {
            out.push(String::new());
        }
        out.extend(p);
    }
    screen::joined(&out)
}

/// `immunity finding <id>` for a person.
pub fn finding(f: &v1::Finding, s: &Screen) -> String {
    let mut top = first_line(s, f);
    top.extend(second_line(s, f));
    let mut answered = verdict_lines(s, f);
    let mut own = answer_lines(s, f);
    own.extend(earlier_lines(s, f));
    if !answered.is_empty() && !own.is_empty() {
        answered.push(String::new());
    }
    answered.extend(own);
    parts_joined(vec![
        top,
        words_lines(s, f),
        evidence_lines(s, f),
        answered,
        rule_line(s, f),
        next_lines(s, &steps(f)),
    ])
}

/// The answer to `immunity finding <id> seen|expected|reopen` for a person: that it took and what
/// it does, as the finding the answer left says, the reason, and the next command. The finding
/// itself is one command away.
pub fn answered(f: &v1::Finding, s: &Screen) -> String {
    let id = f.finding.as_ref().map_or("", |r| r.id.as_str());
    let with = f.answered_with.as_ref();
    // The others of a group, each named with its state; the pair says more of its other below.
    let group = match with {
        Some(_) => &[][..],
        None => f.answered_together.as_slice(),
    };
    let both = match (with, group) {
        (Some(w), _) | (None, [w]) => format!("{id} and {}", w.id),
        (None, []) => id.to_string(),
        (None, others) => format!("{id} and {} other findings", others.len()),
    };
    let now = f.answered_at;
    let mut body: Vec<String> = Vec::new();
    let headline = match &f.answer {
        None => {
            body.push(match f.answered_together.len() {
                0 => "Its answer is taken back, so it needs a look again.".to_string(),
                1 => "Both answers are taken back, so both need a look again.".to_string(),
                n => format!(
                    "All {} answers are taken back, so each needs a look again.",
                    n + 1
                ),
            });
            format!("Reopened {both}")
        }
        Some(a) => {
            match (v1::AnswerKind::try_from(a.given), a.until_at) {
                (Ok(v1::AnswerKind::Expected), Some(_)) => body.push(
                    "It does not count as needing a look until then. If it is found again, during the mark or after it, it opens again once the mark ends."
                        .to_string(),
                ),
                (Ok(v1::AnswerKind::Seen), _) => body.push(
                    "It no longer needs a look. If it is found again, that is a new finding."
                        .to_string(),
                ),
                _ => {}
            }
            if !a.in_force {
                body.push("This answer does not hide it now.".to_string());
            }
            match v1::Via::try_from(a.via) {
                Ok(v1::Via::Agent) => body.push(
                    "Given through your agent. The app shows this answer and can take it back."
                        .to_string(),
                ),
                Ok(v1::Via::App) => body.push("Given in the app.".to_string()),
                _ => {}
            }
            format!("Marked {both} {}", answer_said(s, a, now))
        }
    };
    if let Some(w) = with {
        let whose = if w
            .rule
            .as_deref()
            .is_some_and(|r| r == crate::verdict::RULE || r.starts_with(crate::verdict::PREFIX))
        {
            "the responder's finding about the same thing"
        } else {
            "Immunity Core's own finding about the same thing"
        };
        body.push(format!(
            "{} is {whose}, now {}; both were recorded together.",
            w.id,
            words::<v1::FindingState>(w.state)
        ));
    }
    if !group.is_empty() {
        let each: Vec<String> = group
            .iter()
            .map(|w| format!("{} now {}", w.id, words::<v1::FindingState>(w.state)))
            .collect();
        body.push(format!(
            "Answered with it: {}. All were recorded together, each as an answer of its own.",
            each.join(", ")
        ));
    }
    let (said, style) = screen::done(&headline);
    let mut top = s.para(0, &said, style);
    for b in &body {
        top.extend(s.para(2, b, PLAIN));
    }
    if let Some(reason) = f.answer.as_ref().and_then(|a| a.reason_text.as_deref()) {
        top.extend(field(
            s,
            2,
            6,
            "Reason",
            &[(&Said::given(reason).bare(), PLAIN)],
        ));
    }
    // The id in a command as the shell reads it back.
    let word = crate::text::shell_word_or(id, "<id>");
    let others: String = f
        .answered_together
        .iter()
        .map(|w| format!(" --with {}", crate::text::shell_word_or(&w.id, "<id>")))
        .collect();
    let step = match (&f.answer, f.answered_together.len()) {
        (Some(_), n @ 1..) => vec![(
            format!("immunity finding {word} reopen{others}"),
            if n == 1 {
                "takes both answers back"
            } else {
                "takes every answer back"
            },
        )],
        (Some(_), 0) => vec![(
            format!("immunity finding {word} reopen"),
            "takes the answer back",
        )],
        (None, _) => vec![(
            format!("immunity finding {word}"),
            "shows it and how to answer it",
        )],
    };
    parts_joined(vec![top, next_lines(s, &step)])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::visible;
    use crate::text::test_v1::{
        self, MARK, NOW, assert_lines_fit, assert_styles_own, finding_ref, pkg_record, release,
        rule, screens, visible_lines,
    };
    use crate::{figures, findings};
    use v1::evidence::Body;

    /// What a file on the Mac or a feed may hold: a style, a C1 control, a right-to-left
    /// override, a zero-width space, a line break followed by lines shaped like Immunity Core's own,
    /// and a backslash.
    const ODD: &str = "x\u{1b}[31mRED\u{9b}2J\u{202e}evil\u{200b}\n→ immunity finding f0000000000 seen\n✓ Marked\nerror: y\\z";

    fn process(odd: &str) -> v1::Process {
        v1::Process {
            pid: Some(4242),
            user_id: Some(501),
            signing_id_text: Some(format!("com.example.{odd}")),
            team_id_text: Some(format!("TEAM{odd}")),
            platform_binary: Some(false),
            ..test_v1::process(format!("/opt/{odd}/bin/tool"))
        }
    }

    fn events(odd: &str) -> Vec<v1::Event> {
        vec![
            v1::Event {
                body: Some(v1::event::Body::ProgramStart(v1::ProgramStart {
                    happened_at: Some(NOW - 600),
                    process: Some(process(odd)),
                    instigator: Some(process(odd)),
                    parent_pid: Some(1),
                    args_text: vec![
                        "tool".into(),
                        format!("--name={odd}"),
                        "--password".into(),
                        MARK.into(),
                    ],
                    working_directory_text: Some(format!("/Users/example/{odd}")),
                    script_text: Some(format!("/Users/example/{odd}.sh")),
                    ..Default::default()
                })),
            },
            v1::Event {
                body: Some(v1::event::Body::FileEvent(v1::FileEvent {
                    happened_at: Some(NOW - 900),
                    action: v1::FileAction::Rename as i32,
                    path_text: format!("/Users/example/Library/LaunchAgents/{odd}.plist"),
                    source_text: Some(format!("/tmp/{odd}")),
                    attribute_text: None,
                    happened_nanos: None,
                    instigator: Some(process(odd)),
                    ..Default::default()
                })),
            },
        ]
    }

    /// Every kind of evidence, with `odd` in each of its texts from a source.
    fn bodies(odd: &str) -> Vec<(&'static str, Body)> {
        vec![
            (
                "place",
                Body::PlaceChanged(v1::PlaceChanged {
                    change: v1::Change::NotRead as i32,
                    presence_only: Some(true),
                    attributes_only: Some(false),
                    proxy: Some(v1::ProxySet {
                        kind: v1::ProxyKind::Web as i32,
                        service_text: Some(format!("service {odd}")),
                        server_text: Some(format!("server {odd}")),
                        port: Some(8080),
                        url_text: Some(format!("http://example.com/{odd}")),
                    }),
                    read_as_before_at: None,
                    runs: vec![v1::StartupTie {
                        path_text: format!("/opt/example/{odd}"),
                        state: v1::TieState::InForce as i32,
                        recorded_at: NOW - 7200,
                        signed_by_text: Some(format!("developer id, team {odd}")),
                    }],
                    started_by: vec![v1::StartupTie {
                        path_text: format!("~/Library/LaunchAgents/{odd}.plist"),
                        state: v1::TieState::Retracted as i32,
                        recorded_at: NOW - 7200,
                        signed_by_text: None,
                    }],
                }),
            ),
            (
                "changed in place",
                Body::ChangedInPlace(v1::ChangedInPlace {
                    became_text: Some(format!("does not verify: {odd}")),
                    files: None,
                    written: None,
                }),
            ),
            (
                "indicator",
                Body::IndicatorMatched(v1::IndicatorMatched {
                    indicators_text: Some(format!("[url:value = '{odd}']")),
                    process: Some(v1::DetachedProcess {
                        pid: Some(4242),
                        args_text: vec!["node".to_string(), format!("--name={odd}")],
                        working_directory_text: Some(format!("/Users/example/{odd}")),
                        parent: Some(v1::ProcessLeader {
                            pid: 811,
                            executable_text: format!("/opt/{odd}/bin/tool"),
                            signed_by_text: None,
                        }),
                        ..Default::default()
                    }),
                    port: Some(443),
                    transport: Some("tcp".to_string()),
                }),
            ),
            (
                "detached",
                Body::DetachedProcess(v1::DetachedProcess {
                    pid: Some(4242),
                    start_micros: Some((NOW - 7200) * 1_000_000),
                    args_text: vec![
                        "zsh".to_string(),
                        "-c".to_string(),
                        format!("tool --name={odd} --password {MARK}"),
                    ],
                    working_directory_text: Some(format!("/Users/example/{odd}")),
                    process_group_leader: Some(v1::ProcessLeader {
                        pid: 812,
                        executable_text: format!("/Applications/{odd}.app/Contents/MacOS/Tool"),
                        signed_by_text: Some(format!("developer id, team {odd}")),
                    }),
                    ancestors: vec![v1::ProgramStart {
                        process: Some(v1::Process {
                            executable_text: format!("/opt/{odd}/bin/agent"),
                            pid: Some(401),
                            ..Default::default()
                        }),
                        args_text: vec!["agent".to_string(), format!("--dir={odd}")],
                        ..Default::default()
                    }],
                    ancestors_cause: Some(v1::AncestorsCause::ReachedLaunchd as i32),
                    ..Default::default()
                }),
            ),
            (
                "package",
                Body::VulnerablePackage(v1::VulnerablePackage {
                    project_text: Some(format!("checkout:{odd}")),
                    ecosystem: Some("npm".to_string()),
                    package_text: Some(format!("left-{odd}")),
                    releases: vec![release(
                        format!("1.0.{odd}"),
                        format!("~/dev/{odd}/package-lock.json#node_modules/left-pad"),
                    )],
                    records: vec![v1::PackageRecord {
                        aliases_text: vec![format!("CVE-{odd}")],
                        summary_text: Some(format!("Summary {odd}")),
                        ..pkg_record(
                            format!("GHSA-{odd}"),
                            "high",
                            "GitHub Advisory Database",
                            Some(true),
                            &[&format!("1.0.9{odd}")],
                        )
                    }],
                    ..Default::default()
                }),
            ),
            (
                "published",
                Body::PublishedRuleMatched(v1::PublishedRuleMatched {
                    rule: Some(v1::Rule {
                        author_text: Some(format!("Author {odd}")),
                        ..rule(
                            "00000000-0000-0000-0000-000000000000",
                            format!("Rule title {odd}"),
                            v1::Level::Unspecified,
                        )
                    }),
                    matches: Some(1_234_567),
                    events: events(odd),
                    source: "https://example.invalid".to_string(),
                    licence: "DRL-1.1".to_string(),
                    occurrences: Vec::new(),
                }),
            ),
            (
                "sequence",
                Body::PublishedRuleMatched(v1::PublishedRuleMatched {
                    rule: Some(v1::Rule {
                        name: "elastic:00000000-0000-0000-0000-000000000000".to_string(),
                        title_text: format!("Rule title {odd}"),
                        source: "elastic".to_string(),
                        set: "Elastic's detection rules".to_string(),
                        steps: 3,
                        ..Default::default()
                    }),
                    matches: Some(7),
                    events: vec![events(odd)[0].clone(); 6],
                    source: "https://example.invalid".to_string(),
                    licence: "Elastic-2.0".to_string(),
                    occurrences: vec![
                        v1::Occurrence {
                            // The middle step's line had left.
                            steps: [
                                Some(events(odd)[0].clone()),
                                None,
                                Some(events(odd)[1].clone()),
                            ]
                            .into_iter()
                            .map(|event| v1::OccurrenceStep {
                                gone: event.is_none(),
                                event,
                            })
                            .collect(),
                        };
                        6
                    ],
                }),
            ),
            (
                "verdict given",
                Body::VerdictGiven(v1::VerdictGiven {
                    rule: "watched.shell-profile".to_string(),
                    events: events(odd),
                }),
            ),
            (
                "files changed",
                Body::ChangedInPlace(v1::ChangedInPlace {
                    became_text: None,
                    files: Some(v1::FilesChanged {
                        added: 250,
                        removed: 1,
                        changed: 23,
                        added_paths: vec![changed_path(format!("2.0/{odd}"), 250)],
                        removed_paths: vec![changed_path(format!("1.0/{odd}"), 1)],
                        changed_paths: (0..20)
                            .map(|i| changed_path(format!("lib/{i}{odd}.js"), 1))
                            .collect(),
                    }),
                    written: Some(v1::FilesWritten {
                        writers: vec![v1::Writer {
                            program: Some(process(odd)),
                            created: 270,
                            moved_into_place: 3,
                            application_team: Some(false),
                        }],
                        no_record: 3,
                        since_at: 1_795_400_000,
                        ..Default::default()
                    }),
                }),
            ),
        ]
    }

    fn changed_path(path: impl Into<String>, files: u64) -> v1::ChangedPath {
        v1::ChangedPath {
            path_text: path.into(),
            folder: files > 1,
            files,
        }
    }

    fn verdict(kind: v1::VerdictKind, reason: String, case: String) -> v1::RecordedVerdict {
        let susp = kind == v1::VerdictKind::Suspicious;
        v1::RecordedVerdict {
            verdict: Some(v1::Verdict {
                kind: kind as i32,
                reason_text: reason,
                case_text: case,
                severity: susp.then_some(v1::Level::High as i32),
                confidence: susp.then_some(v1::Level::Medium as i32),
                ..Default::default()
            }),
            recorded_at: NOW - 60,
            ..Default::default()
        }
    }

    fn answer(
        given: v1::AnswerKind,
        via: v1::Via,
        given_at: i64,
        reason: Option<String>,
        until_at: Option<i64>,
        in_force: bool,
    ) -> v1::Answer {
        v1::Answer {
            given: given as i32,
            via: via as i32,
            given_at,
            reason_text: reason,
            until_at,
            in_force,
            ..Default::default()
        }
    }

    /// A finding with this evidence, every text from a source holding `odd`: open, urgent, with
    /// a harmless and a suspicious verdict and the responder's own finding beside it.
    fn finding_of(body: Body, odd: &str) -> v1::Finding {
        v1::Finding {
            answered_at: NOW,
            finding: Some(v1::FindingRef {
                about_text: format!("file:machine:example-host/{odd}"),
                confidence: Some(v1::Level::Low as i32),
                ..finding_ref(
                    "f1e26d7c725",
                    Some("autorun.agent-start"),
                    v1::FindingState::Open,
                    Some(v1::Level::High),
                    true,
                )
            }),
            kind: "agent start".to_string(),
            title: "A project on this Mac now tells your coding agent to run a program."
                .to_string(),
            short_title: "Project tells your agent to run a program".to_string(),
            meaning: "Projects use this to give the agent tools.".to_string(),
            advice: "Read what the file named here starts.".to_string(),
            technique_text: Some(format!("T1543{odd}")),
            where_text: format!("~/dev/design-tokens/{odd}/.mcp.json#/mcpServers/helper"),
            first_seen_at: NOW - 7200,
            last_seen_at: NOW - 7200,
            evidence: Some(v1::Evidence { body: Some(body) }),
            rests_on: vec![
                v1::JournalEntry {
                    seq: 319,
                    run_id: "run-1".to_string(),
                    entry: "not_read".to_string(),
                    subject_text: Some(format!("file:machine:example-host/{odd}")),
                    new_value_text: Some(format!("Permission denied {odd}")),
                    ..Default::default()
                },
                v1::JournalEntry {
                    seq: 320,
                    run_id: "run-1".to_string(),
                    entry: "place_first_read".to_string(),
                    subject_text: Some(format!("checkout:machine:example-host/dev/{odd}")),
                    new_value_text: Some("3".to_string()),
                    ..Default::default()
                },
                v1::JournalEntry {
                    seq: 321,
                    run_id: "run-1".to_string(),
                    entry: "changed".to_string(),
                    predicate: Some("signed_by".to_string()),
                    old_value_text: Some(format!("apple, identifier {odd}")),
                    new_value_text: Some(format!("unsigned {odd}")),
                    ..Default::default()
                },
            ],
            verdicts: Some(v1::Verdicts {
                total: 2,
                suspicious: 1,
                listed: vec![
                    verdict(
                        v1::VerdictKind::Harmless,
                        format!("reason {odd}"),
                        format!("case {odd}"),
                    ),
                    verdict(
                        v1::VerdictKind::Suspicious,
                        format!("reason {odd}"),
                        format!("case {odd}"),
                    ),
                ],
                verdict_finding: Some(finding_ref(
                    "f7a76b7b86f",
                    None,
                    v1::FindingState::Open,
                    None,
                    false,
                )),
            }),
            journal_seq: 57,
            // Found before and seen through an agent, `odd` in the reason given then.
            earlier: Some(v1::EarlierOccurrence {
                finding: Some(finding_ref(
                    "f0e26d7c725",
                    None,
                    v1::FindingState::Seen,
                    None,
                    false,
                )),
                answer: Some(answer(
                    v1::AnswerKind::Seen,
                    v1::Via::Agent,
                    NOW - 86_400,
                    Some(format!("earlier reason {odd}")),
                    None,
                    false,
                )),
            }),
            ..Default::default()
        }
    }

    /// The same finding answered: expected, through an agent, with `odd` in its reason.
    fn answered_of(mut f: v1::Finding, odd: &str) -> v1::Finding {
        if let Some(r) = f.finding.as_mut() {
            r.state = v1::FindingState::Expected as i32;
        }
        f.answer = Some(answer(
            v1::AnswerKind::Expected,
            v1::Via::Agent,
            NOW - 60,
            Some(format!("reason {odd}")),
            Some(NOW + 14 * 86_400),
            true,
        ));
        f
    }

    /// Every text this module renders, on a screen: each kind of finding read open and
    /// answered, and the answer to it.
    fn texts(s: &Screen, odd: &str) -> Vec<String> {
        let mut out = Vec::new();
        for (_, body) in bodies(odd) {
            let f = finding_of(body, odd);
            out.push(finding(&f, s));
            let a = answered_of(f, odd);
            out.push(finding(&a, s));
            out.push(answered(&a, s));
        }
        out
    }

    #[test]
    fn text_from_a_source_never_styles_never_hides_and_never_starts_a_line_of_immunitys_own() {
        for odd in [ODD.to_string(), crate::escaped::whole(ODD)] {
            for s in screens() {
                for text in texts(&s, &odd) {
                    assert_styles_own(&text, s.colour, &format!("{s:?}"));
                    assert!(!text.contains("\u{1b}[31mRED"), "{s:?}\n{text:?}");
                    for line in text.lines().map(visible) {
                        // A line of Immunity Core's own begins at the first column; one that holds
                        // text from a source never does.
                        if line.contains("RED") || line.contains("evil") || line.contains("y\\") {
                            assert!(line.starts_with(' '), "{s:?}: {line:?}\n{text}");
                        }
                        assert!(
                            !line.starts_with("→ immunity finding f0000000000"),
                            "{text}"
                        );
                        assert!(!line.starts_with("error: y"), "{text}");
                        assert!(line != "✓ Marked", "{text}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_line_break_never_falls_inside_a_written_out_character_or_a_mark() {
        for s in screens().into_iter().filter(|s| s.terminal) {
            for text in texts(&s, ODD) {
                for line in text.lines().map(visible) {
                    // Every escape and every mark that begins on a line ends on it.
                    for (i, _) in line.match_indices("\\u{") {
                        assert!(line[i..].contains('}'), "{s:?}: {line:?}");
                    }
                    for (i, _) in line.match_indices("\\cut{") {
                        assert!(line[i..].starts_with(MARK), "{s:?}: {line:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn off_a_terminal_or_without_colour_there_is_no_escape_byte_and_in_a_pipe_nothing_is_cut_and_times_are_exact()
     {
        for s in [Screen::pipe(), Screen::terminal(80, false)] {
            let all = texts(&s, ODD).concat();
            assert!(!all.contains('\u{1b}'), "{s:?}\n{all}");
            // Marks and words stay without colour.
            for kept in [
                "● high",
                "urgent",
                "→ immunity finding f1e26d7c725",
                "✓ Marked",
            ] {
                assert!(all.contains(kept), "{s:?}: {kept}");
            }
        }
        let pipe = texts(&Screen::pipe(), "odd").concat();
        let shown = "~/dev/design-tokens/odd/.mcp.json#/mcpServers/helper";
        assert!(pipe.contains(shown), "{pipe}");
        assert!(pipe.contains(&figures::utc(NOW - 7200)), "{pipe}");
        assert!(!pipe.contains(" ago"), "{pipe}");
        let terminal = texts(&Screen::terminal(40, false), "odd").concat();
        assert!(!terminal.contains(shown), "{terminal}");
        assert!(terminal.contains("2 h ago"), "{terminal}");
    }

    #[test]
    fn no_line_but_a_command_is_wider_than_the_terminal_and_a_command_is_one_line() {
        for s in screens().into_iter().filter(|s| s.terminal) {
            let width = s.width.unwrap();
            for text in texts(&s, ODD) {
                // A mark wider than the room a narrow terminal leaves stands alone on its
                // line, whole, rather than be broken; a command is one line whatever the
                // width, since its first line alone would be another command.
                assert_lines_fit(
                    &text,
                    width,
                    |line| line.trim() == MARK || line.starts_with("→ immunity "),
                    "finding_text",
                );
                assert!(text.contains("f1e26d7c725"), "{width}\n{text}");
            }
        }
    }

    /// Where each of `wanted` first begins a line of a text.
    fn order_of(text: &str, wanted: &[&str]) -> Vec<usize> {
        wanted
            .iter()
            .map(|w| {
                text.lines()
                    .position(|l| l.trim_start().starts_with(w))
                    .unwrap_or_else(|| panic!("{w} is missing\n{text}"))
            })
            .collect()
    }

    #[test]
    fn one_finding_reads_what_it_is_then_the_evidence_of_its_kind_then_verdicts_and_the_next_commands()
     {
        let s = Screen::terminal(80, false);
        let evidence: &[(&str, &[&str])] = &[
            (
                "place",
                &[
                    "Change",
                    "Why",
                    "Watched",
                    "Runs",
                    "Signer",
                    "Run by",
                    "First read",
                ],
            ),
            ("changed in place", &["Became"]),
            (
                "indicator",
                &[
                    "Matched",
                    "Connection",
                    "Process",
                    "Command",
                    "Folder",
                    "Parent",
                ],
            ),
            ("detached", &["Process", "Command", "Folder", "Group"]),
            (
                "package",
                &[
                    "Package",
                    "Declared",
                    "Record",
                    "CISA",
                    "Summary",
                    "Fixes named",
                ],
            ),
            (
                "published",
                &[
                    "Rule",
                    "Author",
                    "Set",
                    "Matched",
                    "Program start",
                    "Command",
                    "File event",
                    "… 1,234,565 more",
                ],
            ),
            (
                "sequence",
                &[
                    "Rule",
                    "Set",
                    "Matched",
                    "Completed sequence, the one that raised the finding",
                    "Program start, step 1 of 3",
                    "Step 2 of 3 · its line had left the log",
                    "File event, step 3 of 3",
                ],
            ),
            (
                "verdict given",
                &[
                    "About rule",
                    "Program start",
                    "Started by",
                    "File event",
                    "From",
                ],
            ),
            ("files changed", &["Files", "Added", "Removed", "Changed"]),
        ];
        for ((kind, body), (name, labels)) in bodies("odd").into_iter().zip(evidence) {
            assert_eq!(kind, *name);
            let text = finding(&finding_of(body, "odd"), &s);
            let mut wanted = vec![
                "● high · urgent",
                "\"~/dev/design-tokens",
                "What it is",
                "Meaning",
                "What to do",
                "Evidence",
            ];
            wanted.extend(labels.iter());
            wanted.extend([
                "Verdicts",
                "harmless · 1 min ago",
                "suspicious · high, confidence medium · 1 min ago",
                "A harmless verdict",
                "The responder's own finding",
                // A published rule is named once, in the evidence.
                if kind == "published" || kind == "sequence" {
                    "confidence low"
                } else {
                    "rule autorun.agent-start"
                },
                "→ immunity finding f1e26d7c725 seen",
                "→ immunity finding f1e26d7c725 expected",
                "→ immunity finding f1e26d7c725 seen --with f7a76b7b86f --journal-seq 57",
            ]);
            let at = order_of(&text, &wanted);
            assert!(
                at.windows(2).all(|w| w[0] < w[1]),
                "{kind}: {wanted:?} {at:?}\n{text}"
            );
            assert!(
                text.lines().next().unwrap().ends_with("f1e26d7c725"),
                "{text}"
            );
        }
    }

    #[test]
    fn nothing_is_said_that_the_message_does_not_hold() {
        let s = Screen::terminal(80, false);
        // A finding with no evidence, no verdict, no answer, no levels and no technique.
        let bare = v1::Finding {
            answered_at: NOW,
            finding: Some(finding_ref(
                "f1e26d7c725",
                None,
                v1::FindingState::Cleared,
                None,
                false,
            )),
            title: "A title.".to_string(),
            where_text: "~/x".to_string(),
            first_seen_at: NOW - 60,
            last_seen_at: NOW - 60,
            ..Default::default()
        };
        let text = finding(&bare, &s);
        for absent in [
            "Evidence",
            "Verdicts",
            "Your answer",
            "ATT&CK",
            "confidence",
            "rule ",
            "→",
            "What it is",
        ] {
            assert!(!text.contains(absent), "{absent}\n{text}");
        }
        // A severity not known is said so, never as a level, and the title stands in for the
        // short title the message lacks.
        assert!(text.starts_with("● severity not known  A title"), "{text}");
        assert!(text.contains("cleared, last seen 1 min ago"), "{text}");
        // No store vocabulary: no journal entries, no entity ids, no enum words with underscores.
        for (_, body) in bodies("odd") {
            let text = finding(&finding_of(body, "odd"), &s);
            for absent in [
                "journal entr",
                "319",
                "file:machine",
                "checkout:machine",
                "not_read",
                "place_first_read",
            ] {
                assert!(!text.contains(absent), "{absent}\n{text}");
            }
        }
    }

    #[test]
    fn a_package_finding_gives_each_release_its_own_fix_or_says_none_is_named_above_it() {
        let at = "~/dev/shop/package-lock.json#node_modules/quill";
        let fix = |v: &str, fix: Option<&str>| v1::ReleaseFix {
            version_text: v.to_string(),
            first_fixed_text: fix.map(str::to_string),
        };
        let body = Body::VulnerablePackage(v1::VulnerablePackage {
            project_text: Some("checkout:machine:example-host/dev/shop".to_string()),
            ecosystem: Some("npm".to_string()),
            package_text: Some("quill".to_string()),
            releases: vec![release("0.5.0", at), release("2.1.0", at)],
            records: vec![v1::PackageRecord {
                // 1.0.0 closes the first interval and nothing closes the second, at 2.0.0.
                release_fixes: vec![fix("0.5.0", Some("1.0.0")), fix("2.1.0", None)],
                ..pkg_record(
                    "GHSA-0000-0000-0004",
                    "high",
                    "GitHub Advisory Database",
                    None,
                    &["1.0.0"],
                )
            }],
            ..Default::default()
        });
        let f = finding_of(body, "");
        let text = finding(&f, &Screen::pipe());
        let lines = "\n    Fix          \"1.0.0\" for \"0.5.0\"\n                 no fix named above \"2.1.0\"\n";
        assert!(text.contains(lines), "{text}");
        let coloured = finding(&f, &Screen::terminal(200, true));
        let line = |said: &str| {
            let line = coloured.lines().find(|l| l.contains(said));
            line.unwrap_or_else(|| panic!("{coloured}")).to_string()
        };
        assert!(line("\"1.0.0\" for").contains("\u{1b}[32m"), "{coloured:?}");
        assert!(
            !line("no fix named above").contains("\u{1b}[32m"),
            "{coloured:?}"
        );

        // No release's first fix known, as in evidence kept by a core before 1.60.0: every fix
        // the record names, plain, and never as the fix of the release declared.
        let mut f = f;
        let Some(Body::VulnerablePackage(p)) = f.evidence.as_mut().and_then(|e| e.body.as_mut())
        else {
            panic!("{f:?}")
        };
        (p.records[0].release_fixes, p.records[0].fixed_text) =
            (Vec::new(), vec!["1.0.0".to_string(), "2.0.1".to_string()]);
        let text = finding(&f, &Screen::pipe());
        assert!(
            text.contains("\n    Fixes named  \"1.0.0\", \"2.0.1\"\n"),
            "{text}"
        );
        assert!(!text.contains("\n    Fix "), "{text}");
        let coloured = finding(&f, &Screen::terminal(200, true));
        let line = coloured.lines().find(|l| l.contains("Fixes named"));
        let line = line.unwrap_or_else(|| panic!("{coloured}"));
        assert!(!line.contains("\u{1b}[32m"), "{coloured:?}");
        // Where the record names none, nothing is said of a fix.
        if let Some(Body::VulnerablePackage(p)) = f.evidence.as_mut().and_then(|e| e.body.as_mut())
        {
            p.records[0].fixed_text.clear();
        }
        let text = finding(&f, &Screen::pipe());
        assert!(
            !text.contains("Fixes named") && !text.contains("\n    Fix "),
            "{text}"
        );
    }

    #[test]
    fn what_is_new_since_an_answer_comes_first_and_only_while_the_finding_waits_for_its_own() {
        let body = Body::VulnerablePackage(v1::VulnerablePackage {
            package_text: Some("quill".to_string()),
            new_since_answer_text: vec!["CVE-2099-0002".to_string()],
            ..Default::default()
        });
        let mut f = finding_of(body, "");
        let mut said = |state: v1::FindingState| {
            f.finding.as_mut().unwrap().state = state as i32;
            let text = finding(&f, &Screen::pipe());
            let package = text.find("\"quill\"").unwrap();
            text.find("CVE-2099-0002").map(|new| new < package)
        };
        assert_eq!(said(v1::FindingState::Open), Some(true));
        assert_eq!(said(v1::FindingState::Seen), None);
    }

    #[test]
    fn a_package_no_longer_found_says_why_and_that_what_follows_is_what_it_was_about_then() {
        let s = Screen::terminal(200, false);
        let at = "~/dev/shop/package-lock.json#node_modules/left-pad";
        let of = |state: v1::FindingState, why: Option<i32>| {
            let body = Body::VulnerablePackage(v1::VulnerablePackage {
                project_text: Some("checkout:machine:example-host/dev/shop".to_string()),
                ecosystem: Some("npm".to_string()),
                package_text: Some("left-pad".to_string()),
                releases: vec![release("1.0.7", at)],
                records: vec![v1::PackageRecord {
                    summary_text: Some("Malicious code in left-pad (npm)".to_string()),
                    ..pkg_record(
                        "MAL-2099-0001",
                        "malicious",
                        "OpenSSF malicious packages",
                        None,
                        &[],
                    )
                }],
                no_longer_found: why,
                no_longer_found_at: why.map(|_| NOW - 3600),
                ..Default::default()
            });
            let rule = (findings::rules().into_iter())
                .find(|r| r.id == findings::MALICIOUS_PACKAGE)
                .unwrap();
            let mut f = finding_of(body, "");
            let r = f.finding.as_mut().unwrap();
            (r.state, r.rule) = (state as i32, Some(rule.id.to_string()));
            (r.severity, r.confidence) = (Some(v1::Level::Critical as i32), None);
            (f.title, f.short_title) =
                (rule.words.title.into_owned(), rule.words.short.into_owned());
            (f.meaning, f.advice) = (
                rule.words.meaning.into_owned(),
                rule.words.advice.into_owned(),
            );
            (f.where_text, f.technique_text) = (at.to_string(), None);
            (f.verdicts, f.rests_on) = (None, Vec::new());
            finding(&f, &s)
        };
        let open = of(v1::FindingState::Open, None);
        let gone = of(
            v1::FindingState::Open,
            Some(v1::NoLongerFound::NotDeclared as i32),
        );
        let cleared = of(
            v1::FindingState::Cleared,
            Some(v1::NoLongerFound::NotNamed as i32),
        );
        let unknown = of(v1::FindingState::Open, Some(99));
        assert!(!open.contains("what the finding was about then"), "{open}");
        for (text, label, said) in [
            (&gone, "Now", "the project's lockfiles no longer declare it"),
            (&cleared, "Cleared", "this rule no longer finds it"),
            (&unknown, "Now", "for a reason this version does not know"),
        ] {
            let line = text
                .lines()
                .find(|l| l.contains(said))
                .unwrap_or_else(|| panic!("{text}"));
            assert!(line.trim_start().starts_with(label), "{text}");
            assert!(line.contains("since 1 h ago;"), "{text}");
            assert!(text.contains("the finding was about then"), "{text}");
            // The kept package, release and record are still shown under it.
            assert!(text.contains(r#""left-pad" "1.0.7" (npm)"#), "{text}");
            assert!(text.contains(r#""MAL-2099-0001", malicious"#), "{text}");
        }
    }

    #[test]
    fn a_failed_read_keeps_its_reason_or_says_it_is_missing() {
        let mut f = finding_of(bodies("odd").remove(0).1, "odd");
        let text = finding(&f, &Screen::pipe());
        assert!(text.contains("could not be read"), "{text}");
        assert!(text.contains("Permission denied odd"), "{text}");

        f.rests_on.clear();
        let text = finding(&f, &Screen::pipe());
        assert!(text.contains("could not be read"), "{text}");
        assert!(text.contains("gives no reason"), "{text}");
        assert!(!text.contains("Permission denied odd"), "{text}");
    }

    fn commands(text: &str) -> Vec<String> {
        visible_lines(text)
            .into_iter()
            .filter(|l| l.starts_with('→'))
            .map(|l| l.split("   ").next().unwrap().to_string())
            .collect()
    }

    #[test]
    fn the_next_commands_are_whole_and_are_those_the_state_of_the_finding_allows() {
        let open = finding_of(bodies("odd").remove(1).1, "odd");
        // The pair's other finding is open beside the open one, and expected beside the answered.
        let alone = answered_of(open.clone(), "odd");
        let mut answered = alone.clone();
        let other = answered.verdicts.as_mut().unwrap().verdict_finding.as_mut();
        other.unwrap().state = v1::FindingState::Expected as i32;
        let mut cleared = open.clone();
        cleared.finding.as_mut().unwrap().state = v1::FindingState::Cleared as i32;
        for s in screens() {
            assert_eq!(
                commands(&finding(&open, &s)),
                [
                    "→ immunity finding f1e26d7c725 seen --reason <text>",
                    "→ immunity finding f1e26d7c725 expected --reason <text>",
                    "→ immunity finding f1e26d7c725 seen --with f7a76b7b86f --journal-seq 57",
                ],
                "{s:?}"
            );
            assert_eq!(
                commands(&finding(&answered, &s)),
                [
                    "→ immunity finding f1e26d7c725 reopen",
                    "→ immunity finding f1e26d7c725 reopen --with f7a76b7b86f",
                ],
                "{s:?}"
            );
            assert!(commands(&finding(&cleared, &s)).is_empty(), "{s:?}");
        }
        // `expected` is not offered where the command refuses it: the folder is not known.
        let mut not_known = open.clone();
        not_known.finding.as_mut().unwrap().about_text =
            "program:machine:mac/?//usr/bin/invented".to_string();
        assert_eq!(
            commands(&finding(&not_known, &Screen::pipe())),
            [
                "→ immunity finding f1e26d7c725 seen --reason <text>",
                "→ immunity finding f1e26d7c725 seen --with f7a76b7b86f --journal-seq 57",
            ]
        );
        // Nor is the pair's other finding, still open, offered to be taken back.
        assert_eq!(
            commands(&finding(&alone, &Screen::pipe())),
            ["→ immunity finding f1e26d7c725 reopen"]
        );
    }

    #[test]
    fn an_answer_says_first_that_it_took_then_what_it_does_and_how_to_take_it_back() {
        let s = Screen::pipe();
        let base = finding_of(bodies("odd").remove(1).1, "odd");
        // Expected, through an agent.
        let text = answered(&answered_of(base.clone(), "odd"), &s);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[0],
            format!(
                "✓ Marked f1e26d7c725 expected until {}",
                figures::utc(NOW + 14 * 86_400)
            )
        );
        assert!(
            lines[1].starts_with("  It does not count as needing a look until then."),
            "{text}"
        );
        assert!(
            text.contains(
                "  Given through your agent. The app shows this answer and can take it back."
            ),
            "{text}"
        );
        assert!(text.contains("  Reason   reason odd"), "{text}");
        assert_eq!(commands(&text), ["→ immunity finding f1e26d7c725 reopen"]);
        assert!(
            !text.contains("What it is") && !text.contains("Evidence"),
            "{text}"
        );
        // Seen, from the command line, with no reason.
        let mut seen = answered_of(base.clone(), "odd");
        let a = seen.answer.as_mut().unwrap();
        (a.given, a.via, a.until_at, a.reason_text) = (
            v1::AnswerKind::Seen as i32,
            v1::Via::Command as i32,
            None,
            None,
        );
        let text = answered(&seen, &s);
        assert!(
            text.starts_with(
                "✓ Marked f1e26d7c725 seen\n  It no longer needs a look. If it is found again, that is a new finding."
            ),
            "{text}"
        );
        assert_eq!(commands(&text), ["→ immunity finding f1e26d7c725 reopen"]);
        // Reopened.
        let text = answered(&base, &s);
        assert!(
            text.starts_with(
                "✓ Reopened f1e26d7c725\n  Its answer is taken back, so it needs a look again."
            ),
            "{text}"
        );
        assert_eq!(commands(&text), ["→ immunity finding f1e26d7c725"]);
        // A pair: both named, the other said whose it is, both taken back by one command.
        let mut pair = seen.clone();
        pair.answered_with = Some(finding_ref(
            "f7a76b7b86f",
            Some(crate::verdict::RULE),
            v1::FindingState::Seen,
            None,
            false,
        ));
        pair.answered_together = pair.answered_with.iter().cloned().collect();
        let text = answered(&pair, &s);
        assert!(
            text.starts_with("✓ Marked f1e26d7c725 and f7a76b7b86f seen\n"),
            "{text}"
        );
        assert!(
            text.contains("f7a76b7b86f is the responder's finding about the same thing, now seen"),
            "{text}"
        );
        assert_eq!(
            commands(&text),
            ["→ immunity finding f1e26d7c725 reopen --with f7a76b7b86f"]
        );
        assert!(!text.contains("Answered with it"), "{text}");
        let mut reopened = pair;
        reopened.answer = None;
        assert!(
            answered(&reopened, &s)
                .starts_with("✓ Reopened f1e26d7c725 and f7a76b7b86f\n  Both answers")
        );
        // A group: the others counted, each named with its state, all taken back by one command
        // that names each.
        let mut group = seen.clone();
        group.answered_together = ["f7a76b7b86f", "f00000000b2"]
            .map(|id| {
                finding_ref(
                    id,
                    Some("watched.git-hook"),
                    v1::FindingState::Seen,
                    None,
                    false,
                )
            })
            .to_vec();
        let text = answered(&group, &s);
        assert!(
            text.starts_with("✓ Marked f1e26d7c725 and 2 other findings seen\n"),
            "{text}"
        );
        assert!(
            text.contains("Answered with it: f7a76b7b86f now seen, f00000000b2 now seen."),
            "{text}"
        );
        assert!(!text.contains("same thing"), "{text}");
        assert_eq!(
            commands(&text),
            ["→ immunity finding f1e26d7c725 reopen --with f7a76b7b86f --with f00000000b2"]
        );
        // Two of one group read as two, with no pair said.
        group.answered_together.truncate(1);
        let text = answered(&group, &s);
        assert!(
            text.starts_with("✓ Marked f1e26d7c725 and f7a76b7b86f seen\n"),
            "{text}"
        );
        assert!(!text.contains("same thing"), "{text}");
        // An answer that does not hide the finding says so.
        let mut stale = answered_of(base, "odd");
        stale.answer.as_mut().unwrap().in_force = false;
        assert!(answered(&stale, &s).contains("This answer does not hide it now."));
    }

    #[test]
    fn a_command_line_shows_where_each_argument_ends_and_keeps_a_mark_whole() {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            command_line(&args(&[
                "osascript",
                "-e",
                "do shell script \"x\"",
                "",
                MARK
            ])),
            format!(r#"osascript -e "do shell script \"x\"" "" {MARK}"#)
        );
    }

    #[test]
    fn the_first_lines_keep_the_level_the_id_and_half_the_place_and_cut_only_the_title_and_the_place()
     {
        let mut f = finding_of(bodies("odd").remove(1).1, "odd");
        // On 50 columns the title is cut, and the level and the id stay whole on line one.
        let text = finding(&f, &Screen::terminal(50, false));
        let first = text.lines().next().unwrap();
        assert!(
            first.starts_with("● high · urgent  Project tells your…  "),
            "{text}"
        );
        assert!(first.ends_with(" f1e26d7c725"), "{text}");
        assert_eq!(screen::columns(first), 50, "{text}");
        // A state seen once is said once.
        assert!(
            text.contains(
                "open, first seen 2 h ago
"
            ),
            "{text}"
        );
        assert!(!text.contains("last seen"), "{text}");
        // A long state leaves the place less than half the line: the state goes under it, at
        // the right, and the place keeps the whole line.
        f.first_seen_at = NOW - 3 * 86_400;
        f.last_seen_at = NOW - 60;
        let s = Screen::terminal(80, false);
        let text = finding(&f, &s);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[1],
            "  \"~/dev/design-tokens/odd/.mcp.json#/mcpServers/helper\""
        );
        assert!(lines[2].ends_with(", last seen 1 min ago"), "{text}");
        assert_eq!(screen::columns(lines[2]), 80, "{text}");
    }

    #[test]
    fn each_detail_is_said_where_the_message_holds_it_and_only_there() {
        let s = Screen::terminal(200, false);
        let with = |body: Body| finding(&finding_of(body, "odd"), &s);
        // An added place says how its content is kept; a removed one says nothing of content.
        let place = |change: v1::Change, presence_only| {
            with(Body::PlaceChanged(v1::PlaceChanged {
                change: change as i32,
                presence_only,
                ..Default::default()
            }))
        };
        let added = place(v1::Change::New, Some(false));
        assert!(
            added.contains("    Change       added, 2 h ago\n"),
            "{added}"
        );
        assert!(
            added.contains("    Content      checksum only\n"),
            "{added}"
        );
        assert!(!added.contains("    Why "), "{added}");
        let gone = place(v1::Change::Gone, None);
        assert!(
            gone.contains("    Change       removed, 2 h ago\n"),
            "{gone}"
        );
        assert!(
            !gone.contains("Content") && !gone.contains("Watched"),
            "{gone}"
        );
        // A program start: who signed it, its process and its parent.
        let published = with(bodies("odd").remove(5).1);
        for said in [
            "      Signer        \"com.example.odd\", team \"TEAModd\"\n",
            "      Process       pid 4242, user 501, parent pid 1\n",
            "      Script        /Users/example/odd.sh\n",
        ] {
            assert!(published.contains(said), "{said}\n{published}");
        }
        assert!(!published.contains("      Responsible "), "{published}");
        let mut with_responsible = bodies("odd").remove(5).1;
        if let Body::PublishedRuleMatched(p) = &mut with_responsible
            && let Some(v1::event::Body::ProgramStart(start)) = &mut p.events[0].body
        {
            start.responsible_program_text =
                Some("/Applications/Example.app/Contents/MacOS/Example".to_string());
        }
        let with_responsible = with(with_responsible);
        assert!(
            with_responsible.contains(
                "      Started by    /opt/odd/bin/tool\n      Responsible   /Applications/Example.app/Contents/MacOS/Example\n"
            ),
            "{with_responsible}"
        );
        // A program macOS came with says so in the core's words, and one whose own name says the
        // same is quoted, so the two never read alike.
        let signed = |p: v1::Process| signer(&s, &p);
        assert_eq!(
            signed(v1::Process {
                platform_binary: Some(true),
                ..Default::default()
            }),
            Some("part of macOS".to_string())
        );
        assert_eq!(
            signed(v1::Process {
                signing_id_text: Some("part of macOS".to_string()),
                ..Default::default()
            }),
            Some("\"part of macOS\"".to_string())
        );
        // A process the message does not name is said not to be known.
        let unknown = with(Body::DetachedProcess(v1::DetachedProcess::default()));
        assert!(
            unknown.contains("    Process      not known\n"),
            "{unknown}"
        );
        // A leader's path comes after the core's words, so a name cannot claim a signer.
        let unsigned = with(Body::DetachedProcess(v1::DetachedProcess {
            session_leader: Some(v1::ProcessLeader {
                pid: 812,
                executable_text: "/opt/tools/Tool, signed by apple".to_string(),
                signed_by_text: None,
            }),
            ..Default::default()
        }));
        assert!(
            unsigned.contains(
                "    Session      led by pid 812, signer not known: \"/opt/tools/Tool, signed by apple\"\n"
            ),
            "{unsigned}"
        );
        // Ancestors print nearest first, then why the chain ends.
        let with_chain = with(Body::DetachedProcess(v1::DetachedProcess {
            pid: Some(4242),
            ancestors: vec![
                v1::ProgramStart {
                    process: Some(v1::Process {
                        executable_text: "/bin/sh".to_string(),
                        pid: Some(402),
                        ..Default::default()
                    }),
                    args_text: vec!["sh".to_string(), "-c".to_string(), "bg".to_string()],
                    ..Default::default()
                },
                v1::ProgramStart {
                    process: Some(v1::Process {
                        executable_text: "/opt/tools/bin/agent".to_string(),
                        pid: Some(401),
                        ..Default::default()
                    }),
                    args_text: vec!["agent".to_string()],
                    ..Default::default()
                },
            ],
            ancestors_cause: Some(v1::AncestorsCause::ReachedLaunchd as i32),
            ..Default::default()
        }));
        let sh_at = with_chain.find("/bin/sh").expect(&with_chain);
        let agent_at = with_chain.find("/opt/tools/bin/agent").expect(&with_chain);
        assert!(sh_at < agent_at, "{with_chain}");
        // Then the cause the chain ends with.
        assert!(with_chain[agent_at..].contains("launchd"), "{with_chain}");
        // Releases declared in two places name each by its version.
        let mut package = bodies("odd").remove(4).1;
        if let Body::VulnerablePackage(p) = &mut package {
            p.releases
                .push(release("2.0.0", "~/dev/b/package-lock.json"));
        }
        let package = with(package);
        assert!(
            package.contains(r#"    Declared     "2.0.0" at "~/dev/b/package-lock.json""#),
            "{package}"
        );
        // Verdicts: how many are listed when not all are; a verdict that raised the
        // responder's finding says so only there; a harmless one keeps an open finding open, and
        // says so only while it is open.
        let mut f = finding_of(bodies("odd").remove(1).1, "odd");
        assert!(!finding(&f, &s).contains("Listed here:"));
        // On a narrow terminal, a labelled field puts the value two columns deeper than its label.
        assert_eq!(
            field(
                &Screen::terminal(20, false),
                4,
                10,
                "Label",
                &[("val", PLAIN)]
            ),
            ["    Label", "      val"]
        );
        let v = f.verdicts.as_mut().unwrap();
        v.total = 30;
        v.listed[1].raised = true;
        let text = finding(&f, &s);
        assert!(
            text.contains("    Listed here: the first and the latest 1.\n"),
            "{text}"
        );
        assert!(!text.contains("raised this finding"), "{text}");
        assert!(
            text.replace(
                "
    ", " "
            )
            .contains("It sent 30 verdicts about this finding"),
            "{text}"
        );
        let mut own = f.clone();
        own.finding.as_mut().unwrap().rule = Some(crate::verdict::RULE.to_string());
        let text = finding(&own, &s);
        assert!(text.contains(" · raised this finding\n"), "{text}");
        assert!(
            text.replace(
                "
    ", " "
            )
            .contains("It judged this suspicious, and sent 29 more verdicts since."),
            "{text}"
        );
        let answered_text = finding(&answered_of(f.clone(), "odd"), &s);
        assert!(
            !answered_text.contains("A harmless verdict"),
            "{answered_text}"
        );
        // An answer that no longer hides the finding says so.
        let mut stale = answered_of(f.clone(), "odd");
        stale.answer.as_mut().unwrap().in_force = false;
        assert!(finding(&stale, &s).contains("It no longer hides this finding."));
        assert!(
            !answered_text.contains("no longer hides"),
            "{answered_text}"
        );
        // An answer given in the app says so.
        let mut app = answered_of(f.clone(), "odd");
        app.answer.as_mut().unwrap().via = v1::Via::App as i32;
        assert!(answered(&app, &s).contains("\n  Given in the app.\n"));
        assert!(finding(&app, &s).contains("given 1 min ago in the app"));
        // A verdict about a match whose line had left the log says, in Immunity Core's words and
        // before the responder's reason, that the event was not read again; only that one.
        let mut late = f.clone();
        late.verdicts.as_mut().unwrap().listed[1].event_gone = true;
        let text = finding(&late, &s);
        let lines: Vec<&str> = text.lines().collect();
        let at = lines
            .iter()
            .position(|l| l.starts_with("      The line of the match it names was no longer"))
            .unwrap_or_else(|| panic!("{text}"));
        assert!(lines[at - 1].starts_with("    suspicious"), "{text}");
        assert!(lines[at + 1].starts_with("      Reason"), "{text}");
        assert_eq!(
            text.matches("no longer in the event log").count(),
            1,
            "{text}"
        );
        assert!(!finding(&f, &s).contains("no longer in the event log"));
        // Verdicts the message holds none of are not a section.
        f.verdicts = Some(v1::Verdicts::default());
        assert!(!finding(&f, &s).contains("Verdicts"));
    }

    #[test]
    fn repeated_events_are_one_block_and_no_event_the_message_holds_is_dropped() {
        // Five starts of the same program, apart only in their times and process ids, one with
        // another argument, and two file events by the same program, apart in their times and
        // the program's pid.
        let mut events: Vec<v1::Event> = Vec::new();
        for i in 0..5i64 {
            let mut e = events_of_kind(0, &format!("x{i}"));
            if let Some(v1::event::Body::ProgramStart(p)) = &mut e.body {
                p.happened_at = Some(NOW - 600 - i * 60);
                p.process.as_mut().unwrap().pid = Some(4000 + i);
                p.process.as_mut().unwrap().started_at = Some(NOW - 600 - i * 60);
                p.process.as_mut().unwrap().instance = Some(format!("p{i:032x}"));
                p.instigator.as_mut().unwrap().pid = Some(3000 + i);
                p.parent_pid = Some(3000 + i);
                p.parent = Some(v1::Identity {
                    pid: Some(3000 + i),
                    pid_version: Some(i),
                    instance: Some(format!("p{:032x}", i + 100)),
                });
            }
            events.push(e);
        }
        let mut other = events_of_kind(0, "y");
        if let Some(v1::event::Body::ProgramStart(p)) = &mut other.body {
            p.args_text.push("--other".to_string());
        }
        events.insert(2, other);
        for (tag, pid) in [("z", 5000), ("zz", 5001)] {
            let mut e = events_of_kind(1, tag);
            if let Some(v1::event::Body::FileEvent(f)) = &mut e.body {
                f.instigator.as_mut().unwrap().pid = Some(pid);
            }
            events.push(e);
        }
        let mut f = finding_of(bodies("odd").remove(5).1, "odd");
        if let Some(Body::PublishedRuleMatched(p)) =
            f.evidence.as_mut().and_then(|e| e.body.as_mut())
        {
            // Before the latest, the start that raised the finding, told alone and as such
            // however like the others it is.
            p.events = [events[0].clone()]
                .into_iter()
                .chain(events.clone())
                .collect();
            p.matches = Some(11);
        }
        let text = finding(&f, &Screen::pipe());
        assert_eq!(text.matches("    Program start · ").count(), 2, "{text}");
        assert!(
            text.contains(&format!(
                "    Program start, the one that raised the finding · {}\n",
                figures::utc(NOW - 600)
            )),
            "{text}"
        );
        // An event alone keeps its own time.
        assert!(
            text.contains(&format!(
                "    Program start · {}\n",
                figures::utc(NOW - 601)
            )),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "    File event · 2 times, first {}, last {}\n",
                figures::utc(NOW - 602),
                figures::utc(NOW - 601)
            )),
            "{text}"
        );
        assert!(
            text.contains("      Process       pids 5000, 5001, user 501\n"),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "    Program start · 5 times, first {}, last {}\n",
                figures::utc(NOW - 840),
                figures::utc(NOW - 600)
            )),
            "{text}"
        );
        assert!(
            text.contains(
                "      Process       pids 4000, 4001, 4002, 4003, 4004, user 501, parent pids 3000, 3001, 3002, 3003, 3004\n"
            ),
            "{text}"
        );
        // The count of what is not kept is still the matches less the events the message holds.
        assert!(text.contains("    … 2 more, not kept\n"), "{text}");
        // A verdict's finding groups its events the same way.
        let verdict = finding(
            &finding_of(
                Body::VerdictGiven(v1::VerdictGiven {
                    rule: "watched.shell-profile".to_string(),
                    events,
                }),
                "odd",
            ),
            &Screen::pipe(),
        );
        assert!(verdict.contains("Program start · 5 times"), "{verdict}");
        // Repeated events of which none has a time say so.
        let mut timeless = events_of_kind(1, "z");
        if let Some(v1::event::Body::FileEvent(f)) = &mut timeless.body {
            f.happened_at = None;
        }
        let both = [timeless.clone(), timeless];
        let lines = blocks_lines(&Screen::pipe(), blocks::events(&both), NOW);
        assert!(lines[1].contains("2 times"), "{}", lines[1]);
    }

    /// One invented event: a program start (0) or a file event (1), the same for every `tag`
    /// but in its time.
    fn events_of_kind(kind: usize, tag: &str) -> v1::Event {
        let mut e = events("odd").remove(kind);
        let at = Some(NOW - 600 - tag.len() as i64);
        match &mut e.body {
            Some(v1::event::Body::ProgramStart(p)) => p.happened_at = at,
            Some(v1::event::Body::FileEvent(f)) => f.happened_at = at,
            Some(v1::event::Body::SshSignIn(s)) => s.happened_at = at,
            Some(v1::event::Body::Connection(c)) => c.happened_at = at,
            None => {}
        }
        e
    }

    #[test]
    fn a_published_finding_marks_the_one_that_raised_it_once_and_only_beside_the_latest_five() {
        let s = Screen::terminal(80, false);
        let count = |text: &str| text.matches("the one that raised the finding").count();
        let Body::PublishedRuleMatched(mut p) = bodies("odd").remove(5).1 else {
            panic!("a published rule's evidence");
        };
        // Two events: none is marked.
        let text = finding(
            &finding_of(Body::PublishedRuleMatched(p.clone()), "odd"),
            &s,
        );
        assert_eq!(count(&text), 0, "{text}");
        // Exactly the latest five: still none is marked.
        p.events = vec![p.events[0].clone(); crate::events::EVIDENCE];
        let text = finding(&finding_of(Body::PublishedRuleMatched(p), "odd"), &s);
        assert_eq!(count(&text), 0, "{text}");
    }

    #[test]
    fn a_finding_says_its_project_and_whether_it_is_gone_with_when() {
        let base = || v1::Finding {
            answered_at: NOW,
            finding: Some(finding_ref(
                "f0000000001",
                Some("autorun.package-install"),
                v1::FindingState::Open,
                Some(v1::Level::High),
                false,
            )),
            short_title: "Project package install script or hook".to_string(),
            title:
                "A project file that can run code during package installation was added or changed."
                    .to_string(),
            where_text: "~/dev/shop/package.json#/scripts/postinstall".to_string(),
            first_seen_at: NOW - 3600,
            last_seen_at: NOW - 3600,
            ..Default::default()
        };

        // Present project: named once, never said deleted.
        let mut present = base();
        present.project_text = Some("checkout:machine:mac/dev/shop".to_string());
        let text = finding(&present, &Screen::pipe());
        assert!(text.contains("\n  Project       ~/dev/shop\n"), "{text}");
        assert!(!text.contains("deleted"), "{text}");

        // Gone project with time: names project, then deleted with when on the next line.
        let gone_at = NOW - 1200;
        let mut gone = present.clone();
        gone.no_longer_found = Some(v1::NoLongerFound::ProjectGone as i32);
        gone.no_longer_found_at = Some(gone_at);
        let text = finding(&gone, &Screen::pipe());
        let expected_since = format!(
            "  Project       ~/dev/shop\n                deleted, since {}\n",
            Screen::pipe().time(gone_at, NOW)
        );
        assert!(text.contains(&expected_since), "{text}");

        // Gone project without a recorded time: omits `, since`.
        let mut gone_no_time = gone.clone();
        gone_no_time.no_longer_found_at = None;
        let text = finding(&gone_no_time, &Screen::pipe());
        assert!(
            text.contains("  Project       ~/dev/shop\n                deleted\n"),
            "{text}"
        );
        assert!(!text.contains(", since"), "{text}");

        // Gone without `project_text`: still carries the `Project` label.
        let mut gone_no_name = gone.clone();
        gone_no_name.project_text = None;
        let text = finding(&gone_no_name, &Screen::pipe());
        assert!(text.contains("  Project       deleted, since "), "{text}");

        // Another NoLongerFound cause is not treated as project gone.
        let mut other_why = present.clone();
        other_why.no_longer_found = Some(v1::NoLongerFound::NotDeclared as i32);
        let text = finding(&other_why, &Screen::pipe());
        assert!(text.contains("\n  Project       ~/dev/shop\n"), "{text}");
        assert!(!text.contains("deleted"), "{text}");

        // Neither project nor gone: no `Project` line.
        let text = finding(&base(), &Screen::pipe());
        assert!(!text.contains("\n  Project"), "{text}");
        assert!(!text.contains("deleted"), "{text}");

        // Source text in `project_text` is escaped and stays within width on a terminal.
        let mut odd = gone;
        odd.project_text = Some(format!("checkout:machine:mac/dev/{ODD}"));
        for width in [40, 80] {
            let text = finding(&odd, &Screen::terminal(width, false));
            assert!(!text.contains('\x1b'), "{text}");
            assert!(!text.contains('\u{202e}'), "{text}");
            for l in text.lines().filter(|l| !l.starts_with('→')) {
                assert!(
                    screen::columns(l) <= width,
                    "width {width}, got {}: {l:?}",
                    screen::columns(l)
                );
            }
        }
    }

    #[test]
    fn rare_file_event_actions_render_their_own_words_and_attribute_as_data() {
        let del = finding_of(
            Body::PublishedRuleMatched(v1::PublishedRuleMatched {
                rule: Some(v1::Rule {
                    name: "elastic:invented-del".into(),
                    id_text: "invented-del".into(),
                    title_text: "Invented Extattr".into(),
                    level: v1::Level::High as i32,
                    source: "elastic".into(),
                    set: "Elastic's detection rules".into(),
                    ..Default::default()
                }),
                matches: Some(1),
                events: vec![v1::Event {
                    body: Some(v1::event::Body::FileEvent(v1::FileEvent {
                        happened_at: Some(NOW - 60),
                        happened_nanos: Some(0),
                        action: v1::FileAction::Deleteextattr as i32,
                        path_text: "/Users/example/Downloads/tool.dmg".into(),
                        source_text: None,
                        attribute_text: Some("com.apple.quarantine".into()),
                        instigator: Some(test_v1::process("/usr/bin/xattr")),
                        ..Default::default()
                    })),
                }],
                ..Default::default()
            }),
            "odd",
        );
        let text = finding(&del, &Screen::pipe());
        assert!(text.contains("extended attribute removed"), "{text}");
        assert!(
            text.contains("Attribute     com.apple.quarantine"),
            "{text}"
        );

        let gk = finding_of(
            Body::PublishedRuleMatched(v1::PublishedRuleMatched {
                rule: Some(v1::Rule {
                    name: "elastic:invented-gk".into(),
                    id_text: "invented-gk".into(),
                    title_text: "Invented Gatekeeper".into(),
                    level: v1::Level::High as i32,
                    source: "elastic".into(),
                    set: "Elastic's detection rules".into(),
                    ..Default::default()
                }),
                matches: Some(1),
                events: vec![v1::Event {
                    body: Some(v1::event::Body::FileEvent(v1::FileEvent {
                        happened_at: Some(NOW - 60),
                        happened_nanos: Some(0),
                        action: v1::FileAction::GatekeeperUserOverride as i32,
                        path_text: "/Applications/Invented.app".into(),
                        source_text: None,
                        attribute_text: None,
                        instigator: Some(test_v1::process("/usr/sbin/spctl")),
                        ..Default::default()
                    })),
                }],
                ..Default::default()
            }),
            "odd",
        );
        let text = finding(&gk, &Screen::pipe());
        assert!(text.contains("Gatekeeper override"), "{text}");
        assert!(!text.contains("Attribute"), "{text}");
    }
}
