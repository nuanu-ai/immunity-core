//! The text for a person of `immunity status`, `immunity status --coverage` and `immunity findings`,
//! rendered from the message alone for a screen (`screen.rs`). The default status says a state
//! and its faults, and nothing else: the answer in one line, then what needs a look by rule, each
//! with the command that shows it, then how this Mac is watched, then one line marked `!` for each
//! thing that should work on this Mac and does not now, with the command that ends it at the end
//! of its line. What this version does not read here, the counts of what was read and the detail
//! are in `--coverage` and in the machine forms. On a terminal no line is longer than the width;
//! in a pipe nothing is cut, no style is written and times are exact.
//!
//! Text from a source is in a message's `_text` fields, already escaped one to one
//! (`escaped::whole`), and every piece of text is escaped again as it reaches the screen, before
//! it is measured, cut or styled (`screen.rs`). In a column or beside a label it is data by its
//! place and goes without quotes (`Name::bare`); inside a sentence or a list it keeps them, each
//! name by itself (`Name::quoted`).
//!
//! Nothing a status says is calmer than the message: a fault the message holds (a check that
//! died, a watcher that does not watch live, an event level that records nothing or lost part of
//! it, a cause of class `failed`, a failed download) is always a line of the default status,
//! never dim.

use crate::contract::v1;
use crate::escaped;
use crate::findings::SHORT_MAX;
use crate::screen::{
    self, BOLD, CYAN, Cell, Column, Cut, DIM, GREEN, PLAIN, RED, Screen, Style, YELLOW,
};
use crate::secrets::{Name, Said};
use crate::text::word;

/// At most this many findings are listed in the text of `immunity findings`; the total is always
/// given.
const FINDINGS_SHOWN: usize = 200;

/// `n one` or `n many`, with thousands grouped.
pub(crate) fn count(n: u64, one: &str, many: &str) -> String {
    crate::figures::counted(i64::try_from(n).unwrap_or(i64::MAX), one, many)
}

/// Readings an earlier check made that the latest finished one did not make again, as the
/// status says them under its gaps.
pub(crate) fn not_repeated(n: u64) -> String {
    format!(
        "{} not repeated",
        count(n, "earlier reading was", "earlier readings were")
    )
}

/// `n` with thousands grouped.
pub(crate) fn grouped(n: u64) -> String {
    count(n, "", "").trim_end().to_string()
}

/// A text without the period that ends it, for a cell or a value beside a label.
pub(crate) fn unstopped(s: &str) -> &str {
    s.strip_suffix('.').unwrap_or(s)
}

/// An enum's value in words: the JSON's name with spaces for underscores.
pub(crate) fn words<E: TryFrom<i32> + serde::Serialize>(value: i32) -> String {
    word::<E>(value).replace('_', " ")
}

/// The lines of a text, each ended.
pub(crate) fn joined(lines: &[String]) -> String {
    let mut out = String::new();
    for l in lines {
        out.push_str(l);
        out.push('\n');
    }
    out
}

/// How bad, in the order of `findings::order`: a severity that is absent or that this build
/// does not know first, as the most severe.
pub(crate) fn rank(severity: Option<i32>) -> u8 {
    match severity.and_then(|s| v1::Level::try_from(s).ok()) {
        Some(v1::Level::Critical) => 5,
        Some(v1::Level::High) => 4,
        Some(v1::Level::Medium) => 3,
        Some(v1::Level::Low) => 2,
        Some(v1::Level::Informational) => 1,
        _ => 6,
    }
}

/// A level as a person reads it, and its style: critical red, high yellow, the others plain.
pub(crate) fn level(severity: Option<i32>) -> (String, Style) {
    match severity.map(|s| (s, v1::Level::try_from(s))) {
        None => ("not known".to_string(), PLAIN),
        Some((_, Ok(v1::Level::Critical))) => ("critical".to_string(), RED),
        Some((_, Ok(v1::Level::High))) => ("high".to_string(), YELLOW),
        Some((s, _)) => (words::<v1::Level>(s), PLAIN),
    }
}

/// A rule's name in a list: a published rule's own title, cut on a terminal to the length of a
/// short title, or the core's short title; the long title from a core that gives no short one.
pub(crate) fn short_title(
    screen: &Screen,
    rule_title: Option<&str>,
    short: &str,
    title: &str,
) -> String {
    match rule_title {
        Some(t) if screen.terminal => screen::cut_end(&Name::given(t).bare(), SHORT_MAX),
        Some(t) => Name::given(t).bare(),
        None if short.is_empty() => unstopped(title).to_string(),
        None => short.to_string(),
    }
}

/// The urgent ones of a count, in a cell: `urgent` when all are, how many when some are.
pub(crate) fn urgent_cell(count: u64, urgent: u64) -> String {
    match urgent {
        0 => String::new(),
        u if u >= count => "urgent".to_string(),
        u => format!("{} urgent", grouped(u)),
    }
}

/// How many need a look, never without how many of them are urgent. When a group joins several
/// findings, the grouped count comes first and the count of findings beside.
pub(crate) fn needing(n: &v1::NeedsALook) -> String {
    let shown_total = n.grouped_total.unwrap_or(n.total);
    let shown_urgent = n.urgent_grouped_total.unwrap_or(n.urgent_total);
    let beside = if shown_total != n.total {
        format!(" ({})", count(n.total, "finding", "findings"))
    } else {
        String::new()
    };
    let urgent = match shown_urgent {
        0 => "none urgent".to_string(),
        u if u != n.urgent_total => format!(
            "{} urgent ({})",
            grouped(u),
            count(n.urgent_total, "finding", "findings")
        ),
        u => format!("{} urgent", grouped(u)),
    };
    let (needs, need) = ("thing needs a look", "things need a look");
    format!("{}{beside}, {urgent}", count(shown_total, needs, need))
}

/// A machine as a person names it: an entity id's type and machine prefix left out.
fn machine_name(scope: &str) -> &str {
    for prefix in [
        "checkout:machine:",
        "container:machine:",
        "file:machine:",
        "machine:",
    ] {
        if let Some(rest) = scope.strip_prefix(prefix) {
            return rest;
        }
    }
    scope
}

/// The things a cause of what is not covered is about, each with what its source said. The cell
/// joins several texts from sources, so each keeps its own quotation, as today: a name that holds
/// a colon, a semicolon or a quote is never read as a name and a reason, or as two names.
fn examples(u: &v1::Uncovered) -> String {
    u.examples_text
        .iter()
        .enumerate()
        .map(
            |(i, name)| match u.examples.get(i).and_then(|e| e.reason_text.as_deref()) {
                Some(r) => format!(
                    "{}: {}",
                    Name::given(name).quoted(),
                    Said::given(r).quoted()
                ),
                None => Name::given(name).quoted(),
            },
        )
        .chain(u.value_text.as_deref().map(|v| Said::given(v).quoted()))
        .collect::<Vec<_>>()
        .join("; ")
}

/// A section of causes for `--coverage`: its label bold on a line when it has one, then each
/// cause's title and the things it is about, whole, both broken into lines. A fault is red
/// wherever it is listed.
fn cause_section(screen: &Screen, out: &mut Vec<String>, label: &str, list: &[&v1::Uncovered]) {
    if list.is_empty() {
        return;
    }
    let style = |u: &v1::Uncovered| {
        if u.fault { RED } else { PLAIN }
    };
    if !label.is_empty() {
        out.push(format!("  {}", screen.paint(BOLD, label)));
    }
    let room = screen.fits().map(|w| w.saturating_sub(6));
    for u in list {
        for l in screen::wrap(
            &escaped::shown(unstopped(&u.title)),
            screen.fits().map(|w| w.saturating_sub(4)),
        ) {
            out.push(format!("    {}", screen.paint(style(u), &l)));
        }
        let about = escaped::shown(&examples(u));
        if about.is_empty() {
            continue;
        }
        // Broken where it is too long and never cut; the lines a break makes are set in further,
        // so they never pass for a piece of their own.
        for (i, l) in screen::wrap(&about, room.map(|r| r.saturating_sub(2)))
            .iter()
            .enumerate()
        {
            let indent = if i == 0 { "      " } else { "        " };
            out.push(format!("{indent}{}", screen.paint(PLAIN, l)));
        }
    }
}

/// The state of this Mac and of its watcher, in words, with the style it is shown in: a watcher
/// that failed red, watched in part or not checked yellow.
pub(crate) fn watching(s: &v1::Status, screen: &Screen) -> (String, Style) {
    let Some(m) = &s.this_mac else {
        return ("whether it is watched is not said".to_string(), YELLOW);
    };
    let state = match v1::ThisMacState::try_from(m.state) {
        Ok(v1::ThisMacState::Watched) => "yes",
        Ok(v1::ThisMacState::WatchedInPart) => "in part",
        _ => "not checked yet",
    };
    let failed: Vec<&str> = s
        .watching
        .as_ref()
        .map(|w| {
            w.failed
                .iter()
                .map(|f| crate::watcher::failed_words(&f.what))
                .collect()
        })
        .unwrap_or_default();
    let style = if !failed.is_empty() {
        RED
    } else if state == "yes" && m.live {
        PLAIN
    } else {
        YELLOW
    };
    use crate::watcher::Case;
    let watcher = match crate::watcher::case(s) {
        Case::Live => "live".to_string(),
        Case::LiveFailed => format!("live, with a failed {}", failed.join(" and ")),
        Case::Failing => crate::watcher::failing_words(&failed),
        Case::Starting => crate::watcher::STARTING_WORDS.to_string(),
        Case::Restarting => crate::watcher::RESTARTING_WORDS.to_string(),
        Case::OffNotByCommand { on, job } => format!(
            "Immunity Core is off, and immunity off did not turn it off. It was turned on {}{}. Turn it on with: immunity on",
            screen.time(on, s.answered_at),
            match job {
                Some(true) => "; its job is in place and not running",
                Some(false) => "; its job is gone",
                None => "",
            }
        ),
        Case::OffByCommand { off } => format!(
            "Immunity Core is off: turned off {} with immunity off",
            screen.time(off, s.answered_at)
        ),
        // Read from the property list alone: whether launchd has the job is not asked.
        Case::JobInPlace => "installed, not running: the login job is in place and no watcher runs now, so changes are seen at each check".to_string(),
        Case::NotInstalled => {
            "not installed: no watcher runs now, so changes are seen at each check".to_string()
        }
        Case::NoWatcher => "no watcher runs now: changes are seen at each check".to_string(),
    };
    (format!("{state}; {watcher}"), style)
}

/// Something that stands between this Mac and watched whole, as one line of the default status,
/// marked `…` while passing and `!` while standing: the core's words, what a source said of it,
/// the core's words after that, and the command its recovery names, with what the person can do
/// on a line of its own under it.
pub(crate) struct Fault {
    words: String,
    /// What a source said, as printed (`Said::quoted`), cut on a terminal to a line: a sentence
    /// keeps its start, names their start and end. Whole in a pipe.
    said: Option<(String, Cut)>,
    /// That `said` is the core's own words, such as why an answer is not fresh, and no source's.
    ours: bool,
    tail: String,
    command: Option<&'static str>,
    advice: Option<String>,
    /// That no watcher watches live, without a failure of one: what a status that is not fresh
    /// gives as its reason.
    not_live: bool,
    /// Routine activity rather than a fault: marked `…` instead of `!`.
    activity: bool,
    /// What it is about (`Of`), which the pages place by.
    of: Of,
}

/// What a fault is about. The text lists every fault alike; the band of a page says a state and
/// counts what could not be read, which a section of its own tells whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Of {
    /// Immunity Core's own work: whether a check finished, whether a watcher runs and what its
    /// latest step said, whether the answer is fresh.
    State,
    /// Something Immunity Core reads that it could not: the event level and what it lost, a
    /// download of vulnerability data.
    Reading,
    /// A cause of `not_covered` that is a fault, whose own message the pages tell it from.
    Cause,
}

impl Fault {
    fn new(words: impl Into<String>) -> Fault {
        Fault {
            words: words.into(),
            said: None,
            ours: false,
            tail: String::new(),
            command: None,
            advice: None,
            not_live: false,
            activity: false,
            of: Of::State,
        }
    }

    /// That this line is routine activity rather than a fault.
    pub(crate) fn is_activity(&self) -> bool {
        self.activity
    }

    /// The same fault, about `of`.
    fn of(self, of: Of) -> Fault {
        Fault { of, ..self }
    }

    /// What it is about.
    pub(crate) fn about(&self) -> Of {
        self.of
    }

    fn said(mut self, text: Option<&str>, cut: Cut) -> Fault {
        self.said = text.filter(|t| !t.is_empty()).map(|t| (t.to_string(), cut));
        self
    }

    /// `said` for the core's own words in its place.
    fn ours(mut self, text: Option<&str>, cut: Cut) -> Fault {
        self.ours = true;
        self.said(text, cut)
    }

    /// That what it says in the place of a source's words is the core's own.
    pub(crate) fn said_is_ours(&self) -> bool {
        self.ours
    }

    fn run(mut self, command: &'static str) -> Fault {
        self.command = Some(command);
        self
    }

    /// Its words, what the source said, the words after that, its command and its advice, whole.
    pub(crate) fn parts(&self) -> (&str, Option<&str>, &str, Option<&'static str>, Option<&str>) {
        let said = self.said.as_ref().map(|(t, _)| t.as_str());
        (
            &self.words,
            said,
            &self.tail,
            self.command,
            self.advice.as_deref(),
        )
    }
}

/// The command shown at the right for a condition's `recovery` word.
fn command_of(recovery: Option<&str>) -> Option<&'static str> {
    match recovery {
        Some(crate::headline::recovery::CHECK_NOW) => Some("immunity run"),
        Some(crate::headline::recovery::TURN_ON) => Some("immunity on"),
        _ => None,
    }
}

/// One line for each condition the message carries, in the message's order, with `…` for a
/// passing condition and `!` for a standing one (or an unknown course), and the command its
/// `recovery` names. Without `with_causes`, conditions backed by an item of `not_covered` are
/// omitted, since `--coverage` prints those causes whole on their own.
fn faults(s: &v1::Status, screen: &Screen, with_causes: bool) -> Vec<Fault> {
    s.conditions
        .iter()
        .filter(|c| with_causes || c.not_covered_id.is_none())
        .map(|c| format_condition(s, c, screen))
        .collect()
}

/// Format one `Condition` into a terminal/page line, keeping the present sentences with their
/// times and counts built from the reason and the message's fields.
fn format_condition(s: &v1::Status, c: &v1::Condition, screen: &Screen) -> Fault {
    use crate::headline::reason;
    let now = s.answered_at;
    let passing = crate::headline::is_passing(c);
    let command = command_of(c.recovery.as_deref());
    if let Some(id) = c.not_covered_id.as_deref()
        && let Some(u) = s.not_covered.iter().find(|u| u.id == id)
    {
        let mut fault = cause_fault(u).of(Of::Cause);
        fault.activity = passing;
        fault.command = command;
        return fault;
    }
    let mut not_live = false;
    let mut of = Of::State;
    let words = match c.reason.as_str() {
        reason::CHECK_DIED => match &s.last_run {
            Some(l) => {
                let tail = stage_words(l.stopped_in)
                    .map(|where_| format!(" (last noted: {where_})"))
                    .unwrap_or_default();
                format!(
                    "The check started {} did not finish{tail}",
                    screen.time(l.started_at, now)
                )
            }
            None => c.words.clone(),
        },
        reason::WATCHER_FAILED => match c.since_at {
            Some(at) => format!("{} {}", c.words, screen.time(at, now)),
            None => c.words.clone(),
        },
        reason::WATCHER_OFF => {
            not_live = true;
            match crate::watcher::case(s) {
                crate::watcher::Case::OffNotByCommand { on, job } => match job {
                    Some(false) => format!(
                        "Immunity Core is off: its job, turned on {}, is gone, and immunity off did not turn it off",
                        screen.time(on, now)
                    ),
                    Some(true) => format!(
                        "Immunity Core is off: its job, turned on {}, is in place and not running, and immunity off did not turn it off",
                        screen.time(on, now)
                    ),
                    None => format!(
                        "Immunity Core is off: turned on {}, and immunity off did not turn it off",
                        screen.time(on, now)
                    ),
                },
                _ => c.words.clone(),
            }
        }
        reason::TURNED_OFF => {
            not_live = true;
            match c.since_at {
                Some(off) => format!(
                    "Immunity Core is off: turned off {} with immunity off",
                    screen.time(off, now)
                ),
                None => c.words.clone(),
            }
        }
        reason::WATCHER_RESTARTING | reason::WATCHER_STARTING => {
            not_live = true;
            c.words.clone()
        }
        reason::COLLECTOR_REFUSED
        | reason::COLLECTOR_NOT_RECORDING
        | reason::EVENTS_LOST_SINCE_CHECK
        | reason::EVALUATOR_FAILED
        | reason::DOWNLOAD_FAILED
        | reason::READING_FAILED => {
            of = Of::Reading;
            c.words.clone()
        }
        _ => c.words.clone(),
    };
    let said = c.said_text.as_deref().map(|t| Said::given(t).quoted());
    Fault {
        activity: passing,
        not_live,
        of,
        command,
        ..Fault::new(words).said(said.as_deref(), Cut::End)
    }
}

/// A cause that is a fault, as a line: what could not be read, by name, for one of this Mac or
/// the projects that names its things; any other by its title and what its source said. What the
/// person can do follows when the person can change it.
fn cause_fault(u: &v1::Uncovered) -> Fault {
    // Each name with what its source said of it, where it said something; names alone
    // otherwise. A place of this Mac or a project is said as a place that could not be read;
    // anything else by its title, with its names where they come with a reason.
    let reason = |i: usize| u.examples.get(i).and_then(|e| e.reason_text.as_deref());
    let with_reasons = (0..u.examples_text.len()).any(|i| reason(i).is_some());
    let place = ["this_mac", "projects"].contains(&u.scope.as_str());
    let mut fault = if u.examples_text.is_empty() {
        let value = u.value_text.as_deref().map(|v| Said::given(v).quoted());
        Fault::new(unstopped(&u.title)).said(value.as_deref(), Cut::End)
    } else {
        let names: Vec<String> = u
            .examples_text
            .iter()
            .enumerate()
            .map(|(i, n)| match reason(i) {
                Some(r) => format!("{}: {}", Name::given(n).quoted(), Said::given(r).quoted()),
                None => Name::given(n).quoted(),
            })
            .collect();
        // A place by its names alone; anything else by its title, and its names with what the
        // source said of the whole, as the full account gives them, where none has a reason.
        let read = match u.id == crate::fault::NO_LONGER_READ.id {
            true => "Can no longer be read",
            false => "Could not read",
        };
        let (words, names) = match (place, with_reasons) {
            (true, _) => (read, names.join(if with_reasons { "; " } else { ", " })),
            (false, true) => (unstopped(&u.title), names.join("; ")),
            (false, false) => (unstopped(&u.title), examples(u)),
        };
        let mut fault = Fault::new(words).said(Some(&names), Cut::Middle);
        let more = u.count.saturating_sub(u.examples_text.len() as u64);
        if more > 0 {
            fault.tail = format!(", and {} more", grouped(more));
        }
        fault
    };
    fault.advice = (u.who == "you" && !u.advice.is_empty()).then(|| u.advice.clone());
    fault
}

/// A line under the headline, set in by `indent`: `mark` and a space before it when one is given,
/// then `lines`, each painted and with the columns it takes, the lines after the first set in
/// under the start of the first; and `command` cyan at the right edge of the last, or on a line
/// of its own set to the right where they do not fit side by side. In a pipe the command follows
/// the last line.
fn aside(
    screen: &Screen,
    indent: usize,
    mark: Option<(&str, Style)>,
    lines: &[(String, usize)],
    command: Option<&str>,
) -> Vec<String> {
    let lead = indent + mark.map_or(0, |(m, _)| screen::columns(m) + 1);
    let mut out: Vec<String> = lines
        .iter()
        .enumerate()
        .map(|(i, (l, _))| match (i, mark) {
            (0, Some((m, st))) => format!("{}{} {l}", " ".repeat(indent), screen.paint(st, m)),
            _ => format!("{}{l}", " ".repeat(lead)),
        })
        .collect();
    let Some(c) = command else { return out };
    let painted = screen.paint(CYAN, c);
    let last = lead + lines.last().map_or(0, |(_, n)| *n);
    let wide = screen::columns(c);
    match (screen.fits(), out.last_mut()) {
        (Some(width), Some(line)) if last + 3 + wide <= width => {
            line.push_str(&" ".repeat(width - last - wide));
            line.push_str(&painted);
        }
        (Some(width), _) => out.push(format!(
            "{}{painted}",
            " ".repeat(width.saturating_sub(wide))
        )),
        (None, Some(line)) => line.push_str(&format!("   {painted}")),
        (None, None) => out.push(painted),
    }
    out
}

/// A text already escaped, broken into lines that fit after `lead` columns on a terminal and one
/// line in a pipe, each painted in `style`, with the columns it takes.
fn painted(screen: &Screen, lead: usize, text: &str, style: Style) -> Vec<(String, usize)> {
    screen::wrap(text, screen.fits().map(|w| w.saturating_sub(lead).max(1)))
        .into_iter()
        .map(|l| (screen.paint(style, &l), screen::columns(&l)))
        .collect()
}

/// A fault's lines: `!` yellow, the words, what the source said and the command; then what the
/// person can do, set in under the words. On a terminal what the source said follows the words
/// on their line when it fits there whole, and otherwise has a line of its own, cut to it.
fn fault_lines(screen: &Screen, indent: usize, f: &Fault) -> Vec<String> {
    let lead = indent + 2;
    let room = screen.fits().map(|w| w.saturating_sub(lead).max(1));
    let tail = escaped::shown(&f.tail);
    let mut text = escaped::shown(&f.words);
    let mut own_line = None;
    if let Some((said, cut)) = &f.said {
        let said = escaped::shown(said);
        text.push(':');
        let last = screen::wrap(&text, room)
            .last()
            .map_or(0, |l| screen::columns(l));
        match room {
            Some(r) if last + 1 + screen::columns(&said) + screen::columns(&tail) > r => {
                let r = r.saturating_sub(screen::columns(&tail)).max(1);
                own_line = Some(match cut {
                    Cut::Middle => screen::cut_middle(&said, r),
                    _ => screen::cut_end(&said, r),
                });
            }
            _ => text.push_str(&format!(" {said}")),
        }
    }
    let mut lines = painted(screen, lead, &text, PLAIN);
    match own_line {
        Some(said) => lines.extend(painted(screen, lead, &format!("{said}{tail}"), PLAIN)),
        None if !tail.is_empty() => {
            text.push_str(&tail);
            lines = painted(screen, lead, &text, PLAIN);
        }
        None => {}
    }
    let mark = match f.activity {
        true => ("…", PLAIN),
        false => ("!", YELLOW),
    };
    let mut out = aside(screen, indent, Some(mark), &lines, f.command);
    if let Some(a) = &f.advice {
        for (l, _) in painted(screen, lead, &escaped::shown(a), PLAIN) {
            out.push(format!("{}{l}", " ".repeat(lead)));
        }
    }
    out
}

/// The full sentence of the event level, as `--coverage` gives it.
fn event_level_long(l: &v1::EventLevel) -> String {
    let words = l.in_words.clone().unwrap_or_default();
    let running = l.state == v1::CollectorState::Running as i32;
    let head = match (running, l.program_starts.as_ref()) {
        (true, Some(p)) => {
            let files = l
                .file_events
                .as_ref()
                .and_then(|f| f.events.as_ref())
                .map_or(0, |e| e.last_day);
            format!(
                "{}, {} in the last day.",
                words.state,
                count(p.last_day.saturating_add(files), "event", "events")
            )
        }
        _ => format!("{}.", words.state),
    };
    let mut line: Vec<String> = std::iter::once(head).chain(words.notes).collect();
    if running
        && let Some(f) = l.file_events.as_ref()
        && !f.kinds_not_collected.is_empty()
    {
        let mut groups: Vec<(&str, Vec<&str>)> = Vec::new();
        for missing in &f.kinds_not_collected {
            if let Some((_, kinds)) = groups.iter_mut().find(|(r, _)| *r == missing.reason) {
                kinds.push(missing.kind.as_str());
            } else {
                groups.push((missing.reason.as_str(), vec![missing.kind.as_str()]));
            }
        }
        let parts: Vec<String> = groups
            .into_iter()
            .map(|(reason, kinds)| {
                let names = kinds.join(", ");
                if reason.is_empty() {
                    names
                } else {
                    format!("{names} ({reason})")
                }
            })
            .collect();
        line.push(format!("Not recorded here: {}.", parts.join("; ")));
    }
    unstopped(&line.join(" ")).to_string()
}

/// `immunity status` for a person. With `coverage`, `immunity status --coverage`: everything the
/// last check read and did not read, laid out by the same rules.
pub fn status(s: &v1::Status, screen: &Screen, coverage: bool) -> String {
    let store = s.store.clone().unwrap_or_default();
    let mut out: Vec<String> = Vec::new();
    if !store.exists {
        out.extend(crate::text::no_store(screen));
        out.push(String::new());
        let path = Name::given(&store.path_text).bare();
        out.extend(screen.labelled(2, 5, "Store", &path, PLAIN, None, 0));
        out.push(String::new());
        out.push(screen.next("immunity run", "makes it"));
        return joined(&out);
    }
    if coverage {
        coverage_text(s, screen, &mut out);
    } else {
        out.extend(answer(s, screen, "", None, &[]));
    }
    joined(&out)
}

/// When the latest full check finished, for the right of a first line.
fn checked(screen: &Screen, s: &v1::Status) -> Option<String> {
    s.this_mac
        .as_ref()
        .and_then(|m| m.checked_at)
        .map(|at| format!("checked {}", screen.time(at, s.answered_at)))
}

/// What the default status says of a message, decided once for its text and for the pages:
/// the headline's words, style and what goes at its right; whether what needs a look is said;
/// the state under the headline, its words and command; and every fault, in order.
pub(crate) struct Told {
    said: String,
    style: Style,
    right: Option<String>,
    findings: bool,
    pub(crate) state: Option<(String, Option<&'static str>)>,
    pub(crate) faults: Vec<Fault>,
}

/// The headline's words for `in_part`, in the text and on the pages: nothing needs a look in a
/// fresh answer, but a fault stands, so it speaks only of what was read and never says calm.
pub(crate) const IN_PART: &str = "No finding is open in what was read";

/// The decision `answer` lays out, from the message alone.
pub(crate) fn told(s: &v1::Status, screen: &Screen) -> Told {
    use v1::Headline as H;
    let now = s.answered_at;
    let mut faults = faults(s, screen, true);
    let look = s.needs_a_look.as_ref();
    let checking = |at: Option<String>| match (at, s.running) {
        (Some(at), true) => Some(format!("{at} · checking now")),
        (None, true) => Some("checking now".to_string()),
        (at, false) => at,
    };
    let headline = H::try_from(s.headline);
    let m = s.this_mac.as_ref();
    let fresh = m.is_some_and(|m| m.fresh);
    let finished = m.and_then(|m| m.checked_at).is_some();
    // A finding is a finding however the message counts it.
    let findings = headline == Ok(H::NeedsALook)
        || look.is_some_and(|n| n.total > 0 || !n.items.is_empty() || !n.by_rule.is_empty());
    // Off is the headline only when it hides neither a finding nor a check that runs; otherwise
    // its own fault line says it.
    let off = match crate::watcher::case(s) {
        crate::watcher::Case::OffByCommand { off } => Some(off),
        _ => None,
    }
    .filter(|_| !findings && !s.running);
    // An answer that is not fresh is said beside what was found, by the reason the message gives.
    if findings && !fresh {
        let no_watcher = !matches!(
            crate::watcher::case(s),
            crate::watcher::Case::Live
                | crate::watcher::Case::LiveFailed
                | crate::watcher::Case::Failing
                | crate::watcher::Case::Starting
                | crate::watcher::Case::Restarting
        );
        let reason = m.and_then(|m| m.stale_reason.as_deref());
        faults.insert(
            0,
            Fault::new("This answer is not fresh")
                .ours(reason, Cut::End)
                .run(if no_watcher {
                    "immunity on"
                } else {
                    "immunity run"
                }),
        );
    }
    // The state under the headline: its words and command, or a fault taken to say it.
    let mut state: Option<(String, Option<&'static str>)> = None;
    let take_not_live = |faults: &mut Vec<Fault>| {
        faults.iter().position(|f| f.not_live).map(|i| {
            let f = faults.remove(i);
            (f.words, f.command)
        })
    };
    // One order of precedence, each form claiming only what the message shows: a finding; off;
    // the first check running; no run of this build that looked; no finished check; not fresh;
    // nothing to look at, by the headline; and what is not known.
    let (said, style, own_right) = if findings {
        let n = look.cloned().unwrap_or_default();
        // Never fewer than the message lists, by item or by rule.
        let total = n
            .total
            .max(n.items.len() as u64)
            .max(n.by_rule.iter().map(|g| g.count).sum());
        let shown_total = n.grouped_total.unwrap_or(total);
        let shown_urgent = n.urgent_grouped_total.unwrap_or(n.urgent_total);
        let beside = if shown_total != total {
            format!(" ({})", count(total, "finding", "findings"))
        } else {
            String::new()
        };
        let urgent = match shown_urgent {
            0 => String::new(),
            u if u != n.urgent_total => format!(
                " · {} urgent ({})",
                grouped(u),
                count(n.urgent_total, "finding", "findings")
            ),
            u => format!(" · {} urgent", grouped(u)),
        };
        let style = if n.urgent_total > 0 { RED } else { YELLOW };
        (
            format!(
                "● {}{beside}{urgent}",
                count(shown_total, "thing needs a look", "things need a look")
            ),
            style.bold(),
            checking(checked(screen, s)),
        )
    } else if let Some(at) = off {
        take_not_live(&mut faults);
        state = Some((
            "Nothing is watched or checked until it is turned on".to_string(),
            Some("immunity on"),
        ));
        (
            "○ Immunity Core is off".to_string(),
            BOLD,
            Some(format!("turned off {}", screen.time(at, now))),
        )
    } else if s.running && !finished {
        state = stage(s, screen).map(|said| (crate::headline::sentence(&said), None));
        (
            "… The first check is running".to_string(),
            YELLOW.bold(),
            s.last_run
                .as_ref()
                .map(|l| format!("started {}", screen.time(l.started_at, now))),
        )
    } else if look.is_none() {
        state = Some(("Check this Mac now".to_string(), Some("immunity run")));
        (
            "? No run of this build has looked for findings yet".to_string(),
            YELLOW.bold(),
            None,
        )
    } else if !finished {
        state = Some(("Check this Mac now".to_string(), Some("immunity run")));
        (
            "? No check has finished yet".to_string(),
            YELLOW.bold(),
            None,
        )
    } else if !fresh {
        // No watcher is why no check ran; otherwise the core's own reason.
        let m = m.cloned().unwrap_or_default();
        state = take_not_live(&mut faults).or_else(|| {
            let why = m
                .stale_reason
                .as_deref()
                .unwrap_or("the core does not say why");
            Some((crate::headline::sentence(why), Some("immunity run")))
        });
        let since = m
            .checked_at
            .map_or_else(String::new, |at| format!(" {}", screen.since(at, now)));
        (
            format!("? Not checked{since}"),
            YELLOW.bold(),
            checking(None),
        )
    } else if headline == Ok(H::Calm) {
        (
            "✓ Nothing needs a look".to_string(),
            GREEN.bold(),
            checking(checked(screen, s)),
        )
    } else if headline == Ok(H::CatchingUp) {
        (
            "… Nothing needed a look at the latest check, and Immunity Core is catching up"
                .to_string(),
            BOLD,
            checking(checked(screen, s)),
        )
    } else if headline == Ok(H::InPart) {
        // Not calm: the claim is only of what was read, and never in calm's colour.
        (
            format!("✓ {IN_PART}"),
            YELLOW.bold(),
            checking(checked(screen, s)),
        )
    } else {
        (
            "? Whether this Mac is watched is not known".to_string(),
            YELLOW.bold(),
            None,
        )
    };
    // In part never shows a bare ✓: a fault line says what was not read in full, or this one does
    // where none says it. A limit never holds it in part (`fault.rs`).
    if said.starts_with('✓') && headline == Ok(H::InPart) && faults.is_empty() {
        faults.push(Fault::new("Something was not read in full").run("immunity status --coverage"));
    }
    // A watcher watching live says so under a headline that says what was found.
    let live = matches!(
        crate::watcher::case(s),
        crate::watcher::Case::Live | crate::watcher::Case::LiveFailed
    );
    let calm = said.starts_with('✓') || headline == Ok(H::CatchingUp);
    if state.is_none() && live && (findings || calm) {
        let projects = s.estate.as_ref().map_or(0, |e| e.checkouts);
        let what = match projects {
            0 => "this Mac".to_string(),
            n => format!("this Mac and {}", count(n, "project", "projects")),
        };
        state = Some((format!("Watching live · {what}"), None));
    }
    Told {
        said,
        style,
        right: own_right,
        findings,
        state,
        faults,
    }
}

/// The default text of `immunity status` and the text of `immunity run`, from the message alone:
/// the headline in the words of the status's own `headline`, with `tail` after its words and
/// `right` at its right edge, or the status's own time there without one; what needs a look by
/// rule; the line that says the state, with its command; the lines the command adds of its own
/// (`own`); then every fault. A value of `headline` this build does not know is said as not
/// known, never as calm.
pub(crate) fn answer(
    s: &v1::Status,
    screen: &Screen,
    tail: &str,
    right: Option<String>,
    own: &[String],
) -> Vec<String> {
    let Told {
        said,
        style,
        right: own_right,
        findings,
        state,
        faults,
    } = told(s, screen);
    let look = s.needs_a_look.as_ref();
    let mut out = screen.headline(
        &format!("{said}{tail}"),
        style,
        right.or(own_right).as_deref(),
    );
    if findings && let Some(n) = look {
        out.extend(needing_lines(screen, n));
    }
    if let Some((words, command)) = &state {
        let lines = painted(screen, 2, &escaped::shown(words), PLAIN);
        out.extend(aside(screen, 2, None, &lines, *command));
    }
    for line in own {
        let lines = painted(screen, 2, &escaped::shown(line), PLAIN);
        out.extend(aside(screen, 2, None, &lines, None));
    }
    for f in &faults {
        out.extend(fault_lines(screen, 2, f));
    }
    out
}

/// What needs a look, by rule as the message orders them, each on two lines: its level and what
/// it is, then the command that shows it. A rule with one finding the message lists says what
/// that one is about and names it; a rule with more says how many, and how many of them are
/// urgent, and the command that lists them.
fn needing_lines(screen: &Screen, n: &v1::NeedsALook) -> Vec<String> {
    if n.by_rule.is_empty() {
        return vec![format!("  {}", screen.paint(CYAN, "immunity findings"))];
    }
    let mut rows: Vec<Vec<Cell>> = Vec::new();
    let mut under: Vec<(Vec<(String, Style)>, String)> = Vec::new();
    for g in &n.by_rule {
        let (lv, style) = level(g.severity);
        let title = short_title(
            screen,
            g.rule_title_text.as_deref(),
            &g.short_title,
            &g.rule,
        );
        let one = n
            .items
            .iter()
            .filter_map(|i| i.finding.as_ref())
            .find(|l| l.finding.as_ref().and_then(|r| r.rule.as_deref()) == Some(g.rule.as_str()))
            .filter(|_| g.count == 1);
        let urgent = urgent_cell(g.count, g.urgent);
        let mut next: Vec<(String, Style)> = Vec::new();
        let (cell, command) = match one {
            Some(l) => {
                let about = telling(l);
                let id = l.finding.as_ref().map_or("", |r| r.id.as_str());
                let command = format!("immunity finding {id}");
                if about.text.is_empty() {
                    (Cell::plain(title), command)
                } else {
                    // A published rule's own title is a name in this sentence.
                    let title = match g.rule_title_text.as_deref() {
                        Some(t) => Name::given(t).quoted(),
                        None => title,
                    };
                    let keep = screen::columns(&escaped::shown(&title)) + 2 + about.keep;
                    let cell = Cell::plain(format!("{title}: {}", about.text)).keeping(keep);
                    (cell, command)
                }
            }
            None => {
                next.push((count(g.count, "finding", "findings"), BOLD));
                (Cell::plain(title), "immunity findings".to_string())
            }
        };
        if !urgent.is_empty() {
            if !next.is_empty() {
                next.push((", ".to_string(), PLAIN));
            }
            next.push((urgent, RED));
        }
        rows.push(vec![Cell::new(lv, style), cell]);
        under.push((next, command));
    }
    let indent = 2
        + n.by_rule
            .iter()
            .map(|g| screen::columns(&level(g.severity).0))
            .max()
            .unwrap_or(0)
        + 2;
    let drawn = screen.table(
        2,
        &[Column::new(Cut::Never), Column::new(Cut::Middle)],
        None,
        &rows,
    );
    // Under each, how many and the command after them, or the command on a line of its own
    // where both do not fit.
    let mut out = Vec::new();
    for (line, (next, command)) in drawn.into_iter().zip(under) {
        out.push(line);
        let wide: usize = next.iter().map(|(t, _)| screen::columns(t)).sum();
        let mut said: String = next.iter().map(|(t, st)| screen.paint(*st, t)).collect();
        let fits = screen
            .fits()
            .is_none_or(|w| indent + wide + 3 + screen::columns(&command) <= w);
        let command = screen.paint(CYAN, &command);
        match (wide, fits) {
            (0, _) => said = command,
            (_, true) => said = format!("{said}   {command}"),
            (_, false) => {
                out.push(format!("{}{said}", " ".repeat(indent)));
                said = command;
            }
        }
        out.push(format!("{}{said}", " ".repeat(indent)));
    }
    out
}

/// The command that lists every application bundle with what macOS says of its seal.
const LISTS_SEALS: &str = "immunity machine --json";

/// How many application bundles do not verify, and how many of them have not since the first
/// check; `None` when all verify.
fn not_verifying(i: &v1::Integrity) -> Option<String> {
    let (n, first) = (i.bundles_not_verifying, i.not_verifying_since_first_reading);
    let since = match first {
        f if f >= n && n == 1 => String::new(),
        f if f >= n => "all ".to_string(),
        f => format!("{} of them ", grouped(f)),
    };
    (n > 0).then(|| {
        format!(
            "{}, {since}since the first check",
            count(n, "app does not verify", "apps do not verify")
        )
    })
}

/// Why what the status says is not fresh, for both texts; `None` when it is fresh. While a full
/// check runs and none has finished, that one is running and since when, never that there has
/// been none.
fn not_fresh(s: &v1::Status, screen: &Screen) -> Option<String> {
    let m = s.this_mac.as_ref().filter(|m| !m.fresh)?;
    // The core says `running` only of the latest start, by that run's own lock.
    let running = s.last_run.as_ref().filter(|_| s.running);
    let why = match (m.checked_at, running) {
        (None, Some(l)) => format!(
            "a full check is running, started {}, and none has finished yet",
            screen.time(l.started_at, s.answered_at)
        ),
        _ => m
            .stale_reason
            .as_deref()
            .unwrap_or("the core does not say why")
            .to_string(),
    };
    Some(format!(
        "{why}; do not take it for calm until a check finishes"
    ))
}

/// The line of a check that started and has not finished: it runs, with the stage it noted and
/// for how long, or it stopped: it died, or it met a store held past its wait and is asked again.
/// The stage is said only beside `running`, which alone says it runs.
fn unfinished(s: &v1::Status, screen: &Screen, started_at: i64) -> (String, Style) {
    let started = screen.time(started_at, s.answered_at);
    if !s.running {
        let said = format!(
            "started {started} and has not finished: it stopped, and nothing it read is in the store"
        );
        return (said, RED);
    }
    let stage = stage(s, screen).map_or_else(String::new, |said| format!(", {said}"));
    let said = format!("started {started} and has not finished: it is running{stage}");
    (said, YELLOW)
}

/// A check stage as a person reads it; `None` for `UNSPECIFIED` or a stage this build cannot name.
fn stage_words(stage: Option<i32>) -> Option<&'static str> {
    use v1::CheckStage as C;
    match stage.and_then(|v| C::try_from(v).ok()) {
        Some(C::Downloading) => Some("downloading vulnerability data"),
        Some(C::Packages) => Some("reading packages and servers"),
        Some(C::Projects) => Some("looking for projects"),
        Some(C::Lockfiles) => Some("reading lockfiles"),
        Some(C::Places) => Some("reading what runs by itself"),
        Some(C::Software) => Some("looking for software changed in place"),
        Some(C::Events) => Some("reading events"),
        Some(C::Saving) => Some("matching and saving"),
        Some(C::Unspecified) | None => None,
    }
}

/// The stage the running check noted and for how long, such as "reading events for 3 min";
/// `None` for a stage this build cannot name or one without its time.
fn stage(s: &v1::Status, screen: &Screen) -> Option<String> {
    let words = stage_words(s.check_stage)?;
    let at = s.check_stage_started_at?;
    Some(format!("{words} {}", screen.since(at, s.answered_at)))
}

/// What the latest check that finished counted, one labelled part each, in the words today's
/// status said them in one paragraph.
fn counted(screen: &Screen, s: &v1::Status, f: &v1::FinishedCheck) -> Vec<(&'static str, String)> {
    let now = s.answered_at;
    let when = |at: Option<i64>, none: &str| {
        at.map_or_else(|| none.to_string(), |at| screen.time(at, now))
    };
    let mut parts: Vec<(&'static str, String)> = Vec::new();
    if let Some(e) = &s.estate {
        let mut line = format!(
            "{}, {}.",
            count(e.checkouts, "checkout", "checkouts"),
            count(e.components, "component", "components")
        );
        if e.servers == 0 {
            line.push_str(" No servers known");
        } else {
            line.push_str(&format!(
                " {} known, {} offered for the sweep, {} read",
                count(e.servers, "server", "servers"),
                grouped(e.servers_offered),
                grouped(e.servers_read)
            ));
        }
        if e.own_devices > 0 {
            line.push_str(&format!(
                "; {} of your other devices seen in the private network, not read",
                grouped(e.own_devices)
            ));
        }
        if e.other_devices > 0 {
            line.push_str(&format!(
                "; {} seen in the private network, not read",
                count(
                    e.other_devices,
                    "other person's device",
                    "other people's devices"
                )
            ));
        }
        if e.machines_set_aside > 0 {
            line.push_str(&format!(
                "; {} retired or disowned by the owner",
                grouped(e.machines_set_aside)
            ));
        }
        line.push('.');
        if !e.machines_seen_after_owner_word_text.is_empty() {
            let seen: Vec<String> = e
                .machines_seen_after_owner_word_text
                .iter()
                .map(|m| Name::given(m).quoted())
                .collect();
            line.push_str(&format!(
                " Seen alive after the owner's word: {}.",
                seen.join(", ")
            ));
        }
        parts.push(("Estate", line));
    }
    if let Some(r) = &f.readings {
        let mut gaps = Vec::new();
        if r.machines_unread > 0 {
            gaps.push(format!(
                "{} could not be read",
                count(r.machines_unread, "machine", "machines")
            ));
        }
        if r.partial > 0 {
            gaps.push(format!(
                "{} partial",
                count(r.partial, "reading was", "readings were")
            ));
        }
        if r.failed > 0 {
            gaps.push(format!(
                "{} nothing",
                count(r.failed, "reading read", "readings read")
            ));
        }
        if r.not_repeated > 0 {
            gaps.push(not_repeated(r.not_repeated));
        }
        if !gaps.is_empty() {
            parts.push(("Gaps", gaps.join("; ")));
        }
    }
    parts.push((
        "Changes",
        match &f.since_previous_run {
            None => "first run".to_string(),
            Some(c) => {
                let counts = format!(
                    "+{} added, {} changed, {} removed",
                    grouped(c.added),
                    grouped(c.changed),
                    grouped(c.removed)
                );
                if !f.unknown.is_empty() {
                    format!("since last run: {counts}; {}", f.unknown.join(", "))
                } else if c.added + c.changed + c.removed == 0 {
                    "none since last run".to_string()
                } else {
                    format!("since last run: {counts}")
                }
            }
        },
    ));
    if f.set_aside > 0 {
        parts.push((
            "Set aside",
            format!(
                "{} as no longer read by this version, not counted as removed",
                count(f.set_aside, "fact", "facts")
            ),
        ));
    }
    parts.push((
        "Watched places",
        match &s.watched {
            None => "never read".to_string(),
            Some(w) => {
                let files = count(w.files, "file", "files");
                let mut said = match (w.first_reading, &w.since_last_reading) {
                    (false, Some(c)) => format!(
                        "{files}, {} new, {} changed, {} gone since the last reading",
                        c.new, c.changed, c.gone
                    ),
                    _ => format!("{files}, first reading, kept as the baseline"),
                };
                let full = v1::Completeness::Full as i32;
                let not_full: Vec<String> = w
                    .kinds
                    .iter()
                    .filter(|k| k.coverage.is_some_and(|c| c != full))
                    .map(|k| {
                        format!(
                            "{} ({})",
                            k.kind,
                            if k.coverage == Some(v1::Completeness::Partial as i32) {
                                "partial"
                            } else {
                                "nothing read"
                            }
                        )
                    })
                    .chain((w.content_not_read > 0).then(|| {
                        format!(
                            "the content of {}",
                            count(w.content_not_read, "file", "files")
                        )
                    }))
                    .collect();
                if !not_full.is_empty() {
                    said.push_str(&format!("; not read in full: {}", not_full.join(", ")));
                }
                let presence: u64 = w.kinds.iter().map(|k| k.presence_only).sum();
                if let Some(note) = w.kinds.iter().find_map(|k| k.presence_only_note.as_ref()) {
                    said.push_str(&format!(
                        "; {} watched only for presence: {note}",
                        count(presence, "entry", "entries")
                    ));
                }
                said
            }
        },
    ));
    parts.push((
        "Installed software",
        match &s.integrity {
            None => "never read".to_string(),
            Some(i) => {
                let counted = format!(
                    "{}, {}, {}",
                    count(i.bundles, "application bundle", "application bundles"),
                    count(i.homebrew_kegs, "Homebrew keg", "Homebrew kegs"),
                    count(
                        i.global_npm_packages,
                        "global npm package",
                        "global npm packages"
                    )
                );
                let mut said = if i.first_reading {
                    format!("{counted}, first reading, kept as the baseline")
                } else {
                    format!(
                        "{counted}, {} changed while the version stayed, since the last reading",
                        i.changed_while_version_stayed
                    )
                };
                if let Some(apps) = not_verifying(i) {
                    said.push_str(&format!(
                        "; {apps}, which kept them as the baseline: a change of their seal or signer while the version stays is a finding, and {LISTS_SEALS} lists each with its seal"
                    ));
                }
                let not_full: Vec<String> = i
                    .readings
                    .iter()
                    .filter(|r| r.completeness != v1::Completeness::Full as i32)
                    .map(|r| {
                        format!(
                            "{} ({})",
                            r.kind,
                            if r.completeness == v1::Completeness::Partial as i32 {
                                "partial"
                            } else {
                                "nothing read"
                            }
                        )
                    })
                    .collect();
                if !not_full.is_empty() {
                    said.push_str(&format!("; not read in full: {}", not_full.join(", ")));
                }
                said
            }
        },
    ));
    if let Some(t) = &s.threats {
        let held = |n: u64| count(n, "exploited vulnerability", "exploited vulnerabilities");
        let judged = "matched against nothing in this estate but through the vulnerability records linked to them, so whether any of them affects this estate is not known from it";
        parts.push((
            "CISA catalogue",
            match (v1::FeedOutcome::try_from(t.outcome), t.entries) {
                (Ok(v1::FeedOutcome::Read), Some(n)) if t.first_reading == Some(true) => {
                    format!("{}, first reading, kept as the baseline; {judged}", held(n))
                }
                (Ok(v1::FeedOutcome::Read | v1::FeedOutcome::Unchanged), Some(n)) => format!(
                    "{}, {} new since the last reading{}; {judged}",
                    held(n),
                    grouped(t.new.unwrap_or_default()),
                    match t.gone {
                        Some(g) if g > 0 => format!(", {} left the catalogue", grouped(g)),
                        _ => String::new(),
                    }
                ),
                (Ok(v1::FeedOutcome::Failed), Some(n)) => format!(
                    "not read: {}; what is new is unknown, and the {} it held at its last reading, {}, are {judged}",
                    Said::given(t.reason_text.as_deref().unwrap_or_default()).quoted(),
                    held(n),
                    when(t.read_at, "an unknown time")
                ),
                (Ok(v1::FeedOutcome::Failed), None) => format!(
                    "not read: {}; the program knows no exploited vulnerability yet, so whether any affects this estate is unknown",
                    Said::given(t.reason_text.as_deref().unwrap_or_default()).quoted()
                ),
                _ => "never read; the program knows no exploited vulnerability yet, so whether any affects this estate is unknown".to_string(),
            },
        ));
    }
    if let Some(d) = &s.vulnerability_data {
        let clauses: Vec<String> = d
            .feeds
            .iter()
            .map(|f| {
                let held = format!(
                    "{}, {} of them on malicious packages",
                    count(f.records.unwrap_or_default(), "record", "records"),
                    grouped(f.malicious_records.unwrap_or_default())
                );
                let since = f.changed_at.or(f.read_at).map_or_else(
                    || "since an unknown time".to_string(),
                    |at| screen.since(at, now),
                );
                match v1::FeedOutcome::try_from(f.outcome) {
                    Ok(v1::FeedOutcome::NeverRead) => format!("{} never read", f.ecosystem),
                    Ok(v1::FeedOutcome::Read) => match (&f.since_last_reading, f.first_reading) {
                        (_, Some(true)) => {
                            format!(
                                "{}: {held}, first reading, kept as the baseline",
                                f.ecosystem
                            )
                        }
                        (Some(c), _) => format!(
                            "{}: {held}, {} new and {} changed since the last reading{}{}",
                            f.ecosystem,
                            grouped(c.new),
                            grouped(c.changed),
                            if c.withdrawn > 0 {
                                format!(", {} withdrawn", grouped(c.withdrawn))
                            } else {
                                String::new()
                            },
                            if c.gone > 0 {
                                format!(", {} left it", grouped(c.gone))
                            } else {
                                String::new()
                            }
                        ),
                        _ => format!("{}: {held}", f.ecosystem),
                    },
                    Ok(v1::FeedOutcome::Unchanged) => {
                        format!("{}: {held}, unchanged {since}", f.ecosystem)
                    }
                    _ => {
                        let reason =
                            Said::given(f.reason_text.as_deref().unwrap_or_default()).quoted();
                        match f.read_at {
                            Some(at) => format!(
                                "{} not read: {reason}; the {held}, read {}, are kept",
                                f.ecosystem,
                                screen.time(at, now)
                            ),
                            None => format!(
                                "{} not read: {reason}; nothing of it is known yet",
                                f.ecosystem
                            ),
                        }
                    }
                }
            })
            .zip(&d.feeds)
            .map(|(said, f)| match v1::FeedOutcome::try_from(f.outcome) {
                Ok(v1::FeedOutcome::NeverRead) => said,
                _ => said + &crate::osv::not_compared(&f.ecosystem, f.matched),
            })
            .collect();
        let mut matched = String::new();
        if let Some(v) = &s.vulnerabilities {
            let (found, scope) = crate::covered::Found::of(v.projects_found.as_ref());
            let projects = s.estate.as_ref().map(|e| e.checkouts);
            matched = format!("; {}", crate::text::Matched::of(v).said(found, projects));
            // The one line of scope, after the count.
            if let Some(line) = scope {
                matched.push_str(&format!(". {}", line.trim_end_matches('.')));
            }
        }
        parts.push(("OSV data", format!("{}{matched}", clauses.join("; "))));
    }
    parts
}

/// A table under a label of its own, as `--coverage` sets each.
fn titled_table(
    screen: &Screen,
    out: &mut Vec<String>,
    label: &str,
    columns_of: &[Column],
    head: &[&str],
    rows: &[Vec<Cell>],
) {
    out.push(String::new());
    out.extend(
        screen
            .headline(label, BOLD, None)
            .into_iter()
            .map(|l| format!("  {l}")),
    );
    if rows.is_empty() {
        out.push("    none".to_string());
    } else {
        out.extend(screen.table(4, columns_of, Some(head), rows));
    }
}

fn coverage_text(s: &v1::Status, screen: &Screen, out: &mut Vec<String>) {
    let now = s.answered_at;
    let headline = match &s.coverage {
        Some(c) if c.failed > 0 => format!(
            "{} of {} full, {} failed",
            grouped(c.full),
            count(c.readings, "reading", "readings"),
            grouped(c.failed)
        ),
        Some(c) => format!(
            "{} of {} full",
            grouped(c.full),
            count(c.readings, "reading", "readings")
        ),
        None => "Nothing has been read yet".to_string(),
    };
    let style = match &s.coverage {
        Some(c) if c.failed == 0 => BOLD,
        _ => YELLOW.bold(),
    };
    out.extend(screen.headline(&headline, style, checked(screen, s).as_deref()));
    out.push(String::new());
    let mut lines: Vec<(&str, String, Style)> = Vec::new();
    let store = s.store.clone().unwrap_or_default();
    lines.push(("Store", Name::given(&store.path_text).bare(), PLAIN));
    if let Some(so) = s.history.as_ref().and_then(|h| h.reset.as_ref()) {
        let via = match v1::Via::try_from(so.via).ok() {
            Some(v1::Via::Agent) => " through an agent",
            Some(v1::Via::App) => " in the app",
            _ => "",
        };
        lines.push((
            "History",
            format!(
                "starts {}, after a reset{via}; earlier store kept as {}",
                screen.time(so.at, now),
                Name::given(&so.set_aside_text).quoted()
            ),
            PLAIN,
        ));
    }
    match &s.last_run {
        None => lines.push(("Last run", "none has started".to_string(), YELLOW)),
        Some(l) => match l.finished_at {
            Some(at) => lines.push((
                "Last run",
                format!(
                    "started {}, finished {}",
                    screen.time(l.started_at, now),
                    screen.time(at, now)
                ),
                PLAIN,
            )),
            None => {
                let (said, style) = unfinished(s, screen, l.started_at);
                lines.push(("Last run", said, style));
            }
        },
    }
    match &s.last_finished_run {
        None => lines.push((
            "Last check",
            "none has finished yet, so nothing of a check is counted".to_string(),
            YELLOW,
        )),
        Some(f) => {
            let check = f.check.clone().unwrap_or_default();
            if s.last_run.as_ref().is_some_and(|l| l.id != check.id) {
                lines.push((
                    "Counted",
                    format!(
                        "by the run that finished {}",
                        screen.time(check.finished_at.unwrap_or(check.started_at), now)
                    ),
                    PLAIN,
                ));
            }
            for (label, value) in counted(screen, s, f) {
                lines.push((label, unstopped(&value).to_string(), PLAIN));
            }
        }
    }
    let mut watched: Vec<Vec<Cell>> = Vec::new();
    match &s.this_mac {
        None => lines.push((
            "This Mac",
            "whether it is watched is not said".to_string(),
            YELLOW,
        )),
        Some(m) => {
            let (state, style) = watching(s, screen);
            let state = match state.split_once("; ") {
                Some(("yes", rest)) => format!("watched; {rest}"),
                Some(("in part", rest)) => format!("watched in part; {rest}"),
                _ => state,
            };
            lines.push((
                "This Mac",
                format!(
                    "{state}; last checked {}",
                    m.checked_at
                        .map_or_else(|| "never".to_string(), |at| screen.time(at, now))
                ),
                style,
            ));
            if let Some(said) = not_fresh(s, screen) {
                lines.push(("Not fresh", said, YELLOW));
            }
            watched = m
                .watched
                .iter()
                .map(|w| {
                    let how = match w.how.as_str() {
                        "events" => "as they happen",
                        other => other,
                    };
                    vec![
                        Cell::plain(w.what.clone()),
                        Cell::new(grouped(w.count), BOLD),
                        Cell::plain(how.to_string()),
                    ]
                })
                .collect();
        }
    }
    if let Some(l) = &s.event_level {
        // A collector installed that does not run red, one that runs with a note yellow.
        let running = l.state == v1::CollectorState::Running as i32;
        let noted = l.in_words.as_ref().is_some_and(|w| !w.notes.is_empty());
        let style = match (running, l.state == v1::CollectorState::NotInstalled as i32) {
            (false, false) => RED,
            _ if noted => YELLOW,
            _ => PLAIN,
        };
        lines.push(("Event level", event_level_long(l), style));
    }
    match &s.needs_a_look {
        None => lines.push((
            "Needs a look",
            "not known yet, no run of this build has looked for findings in this store yet"
                .to_string(),
            BOLD,
        )),
        Some(n) => lines.push((
            "Needs a look",
            needing(n),
            if n.total > 0 { RED } else { PLAIN },
        )),
    }
    let width = lines
        .iter()
        .map(|(l, ..)| screen::columns(l))
        .max()
        .unwrap_or(0);
    for (label, value, style) in &lines {
        out.extend(screen.labelled(2, width, label, value, *style, None, 0));
    }
    // What is watched on this Mac: each kind of place, how many and how often.
    if !watched.is_empty() {
        titled_table(
            screen,
            out,
            "Watched",
            &[
                Column::new(Cut::End),
                Column::right(Cut::Never),
                Column::new(Cut::Never),
            ],
            &["Place", "How many", "How often"],
            &watched,
        );
    }
    // Every cause in two groups: what should work here and does not now, the faults the default
    // status says, each cause of them whole; and the limits of this version here.
    let (failed, limits): (Vec<&v1::Uncovered>, Vec<&v1::Uncovered>) =
        s.not_covered.iter().partition(|u| u.fault);
    let others = faults(s, screen, false);
    if !others.is_empty() || !failed.is_empty() {
        out.push(String::new());
        out.push(format!("  {}", screen.paint(BOLD, "Faults")));
        for f in &others {
            out.extend(fault_lines(screen, 4, f));
        }
        cause_section(screen, out, "", &failed);
    }
    if !limits.is_empty() {
        out.push(String::new());
        cause_section(screen, out, "Limits of this version here", &limits);
    }
    if let Some(c) = &s.coverage {
        out.push(String::new());
        out.extend(screen.labelled(
            2,
            8,
            "Readings",
            &format!(
                "{} at the latest check: {} full, {} failed, {} with no reader, {} where the source does not give it, {} with nothing to read, {} implied by {}",
                grouped(c.readings),
                grouped(c.full),
                grouped(c.failed),
                grouped(c.no_reader),
                grouped(c.not_given),
                grouped(c.read_nothing),
                grouped(c.implied_by_unreached),
                count(
                    c.unreached_total,
                    "machine that could not be reached",
                    "machines that could not be reached"
                )
            ),
            if c.failed > 0 { YELLOW } else { PLAIN },
            None,
            0,
        ));
        if !c.unreached.is_empty() {
            let rows: Vec<Vec<Cell>> = c
                .unreached
                .iter()
                .map(|u| {
                    vec![
                        Cell::new(Name::given(machine_name(&u.scope_text)).bare(), RED),
                        Cell::plain(screen.time(u.since_at, now)),
                        Cell::plain(
                            Said::given(u.reason_text.as_deref().unwrap_or_default()).quoted(),
                        ),
                    ]
                })
                .collect();
            titled_table(
                screen,
                out,
                "Machines not reached",
                &[
                    Column::new(Cut::Middle),
                    Column::new(Cut::Never),
                    Column::new(Cut::End),
                ],
                &["Machine", "Since", "Why"],
                &rows,
            );
            let more = c.unreached_total.saturating_sub(c.unreached.len() as u64);
            if more > 0 {
                out.push(format!(
                    "    {} not listed",
                    count(more, "more machine", "more machines")
                ));
            }
        }
        let shown: Vec<&v1::ReadingGroup> = c
            .problems
            .iter()
            .filter(|g| g.class != v1::ReadingClass::ReadNothing as i32)
            .collect();
        if !shown.is_empty() {
            let rows: Vec<Vec<Cell>> = shown
                .iter()
                .map(|g| {
                    let failed = g.class == v1::ReadingClass::Failed as i32
                        || v1::ReadingClass::try_from(g.class).is_err()
                        || g.class == v1::ReadingClass::Unspecified as i32;
                    vec![
                        Cell::new(
                            words::<v1::ReadingClass>(g.class),
                            if failed { RED } else { PLAIN },
                        ),
                        Cell::plain(g.reader.clone()),
                        Cell::plain(g.kind.clone()),
                        Cell::new(grouped(g.count), BOLD),
                        Cell::plain(
                            g.examples_text
                                .first()
                                .map(|e| Name::given(machine_name(e)).bare())
                                .unwrap_or_default(),
                        ),
                        Cell::plain(
                            Said::given(g.reason_text.as_deref().unwrap_or_default()).quoted(),
                        ),
                    ]
                })
                .collect();
            titled_table(
                screen,
                out,
                "Readings that were not full",
                &[
                    Column::new(Cut::Never),
                    Column::new(Cut::Never),
                    Column::new(Cut::End),
                    Column::right(Cut::Never),
                    Column::new(Cut::Middle).giving(2),
                    Column::new(Cut::End).giving(1),
                ],
                &["Class", "Reader", "What", "Readings", "For example", "Why"],
                &rows,
            );
            let more = c.problems_total.saturating_sub(c.problems.len() as u64);
            if more > 0 {
                out.push(format!(
                    "    {} not listed",
                    count(more, "more group of readings", "more groups of readings")
                ));
            }
        }
    }
    if let Some(list) = s.no_reader_for.as_ref().filter(|l| !l.items.is_empty()) {
        let rows: Vec<Vec<Cell>> = list
            .items
            .iter()
            .map(|r| {
                vec![
                    Cell::plain(r.what.clone()),
                    Cell::plain(Name::given(r.what_text.as_deref().unwrap_or_default()).bare()),
                    Cell::new(grouped(r.where_count), BOLD),
                ]
            })
            .collect();
        titled_table(
            screen,
            out,
            "No reader in this build for",
            &[
                Column::new(Cut::End),
                Column::new(Cut::End),
                Column::right(Cut::Never),
            ],
            &["What", "Which", "Places"],
            &rows,
        );
    }
    if let Some(w) = &s.watched {
        let rows: Vec<Vec<Cell>> = w
            .changes
            .iter()
            .map(|c| {
                vec![
                    Cell::new(screen.time(c.at, now), DIM),
                    Cell::plain(words::<v1::Change>(c.change)),
                    Cell::plain(c.kind.clone()),
                    Cell::plain(Name::given(&c.path_text).bare()),
                ]
            })
            .collect();
        titled_table(
            screen,
            out,
            &format!(
                "Latest changes in watched places, newest first, {} of {}",
                grouped(rows.len() as u64),
                grouped(w.changes_total)
            ),
            &[
                Column::new(Cut::Never),
                Column::new(Cut::Never),
                Column::new(Cut::End).giving(1),
                Column::new(Cut::Middle),
            ],
            &["When", "Change", "Kind", "Path"],
            &rows,
        );
    }
    out.push(String::new());
    out.push(screen.next("immunity status --json", "gives all of it, with every list"));
}

/// What tells a finding from its neighbours in a list, as a cell: the package and its releases
/// in their project for a finding about a package, kept whole while the project's folder is cut;
/// what it is about and where for one whose thing no name says; where it is for the others.
fn telling(l: &v1::ListedFinding) -> Cell {
    if let Some(p) = &l.package_text {
        // The project's folder: the lockfile's path without its line or entry, then its folder.
        let file = l
            .where_text
            .split_once('#')
            .map_or(l.where_text.as_str(), |(f, _)| f);
        let folder = file.rsplit_once('/').map_or(file, |(d, _)| d);
        let releases = crate::text::names(&l.releases_text, ", ");
        let p = Name::given(p).quoted();
        let package = if releases.is_empty() {
            format!("{p} in ")
        } else {
            format!("{p} {releases} in ")
        };
        let keep = screen::columns(&escaped::shown(&package));
        return Cell::plain(format!("{package}{}", Name::given(folder).quoted())).keeping(keep);
    }
    Cell::plain(match &l.thing {
        Some(t) => format!("{t} on {}", Name::given(&l.where_text).quoted()),
        None if l.where_text.is_empty() => String::new(),
        // Quoted also alone: the same words follow a title in the status's sentence.
        None => Name::given(&l.where_text).quoted(),
    })
}

/// `immunity findings` for a person: the open findings, or every one with `all`, grouped under
/// their level, most urgent first, followed by the findings in `whole` (only open ones unless
/// `all` or `named` is set).
pub fn findings(f: &v1::Findings, all: bool, named: bool, screen: &Screen) -> String {
    let mut out: Vec<String> = Vec::new();
    let open = v1::FindingState::Open as i32;
    let state_of = |l: &v1::ListedFinding| l.finding.as_ref().map_or(open, |r| r.state);
    // A state this build does not know is read as open, as the schema says.
    let is_open_state = |s: i32| {
        s == open
            || v1::FindingState::try_from(s).is_err()
            || s == v1::FindingState::Unspecified as i32
    };
    let is_open = |l: &v1::ListedFinding| is_open_state(state_of(l));
    let urgent = |l: &v1::ListedFinding| l.finding.as_ref().is_some_and(|r| r.urgent);
    // Open findings first, each part in the answer's order, so a cut never hides an open
    // finding behind a closed one.
    let (mut shown, closed): (Vec<&v1::ListedFinding>, Vec<&v1::ListedFinding>) =
        f.findings.iter().partition(|l| is_open(l));
    let open_count = shown.len() as u64;
    let urgent_count = shown.iter().filter(|l| urgent(l)).count() as u64;
    if all {
        shown.extend(closed);
    }
    let severity = |l: &v1::ListedFinding| l.finding.as_ref().and_then(|r| r.severity);
    // Per level, the most severe first, over the findings listed.
    let mut levels: Vec<(u8, String, Style, u64)> = Vec::new();
    for l in &shown {
        let (word, style) = level(severity(l));
        let r = rank(severity(l));
        match levels.iter_mut().find(|(_, w, ..)| *w == word) {
            Some(entry) => entry.3 += 1,
            None => levels.push((r, word, style, 1)),
        }
    }
    levels.sort_by_key(|a| std::cmp::Reverse(a.0));
    let by_level: Vec<String> = levels
        .iter()
        .map(|(_, w, _, n)| format!("{} {w}", grouped(*n)))
        .collect();
    let urgent_said = match urgent_count {
        0 => "none urgent".to_string(),
        u => format!("{} urgent", grouped(u)),
    };
    let mut answer = if all {
        match shown.len() {
            0 => "No findings".to_string(),
            n => format!(
                "{}, {} open, {urgent_said}",
                count(n as u64, "finding", "findings"),
                grouped(open_count),
            ),
        }
    } else {
        match open_count {
            0 => "No open findings".to_string(),
            n => format!(
                "{}, {urgent_said}",
                count(n, "open finding", "open findings")
            ),
        }
    };
    if !by_level.is_empty() {
        answer.push_str(&format!(": {}", by_level.join(", ")));
    }
    let checked_at = f
        .latest_run_at
        .map(|at| format!("checked {}", screen.time(at, f.answered_at)));
    const NO_CHECK: &str = "No full check has finished. Only findings recorded so far are shown.";
    if open_count > 0 {
        out.extend(screen.headline(&format!("✗ {answer}"), RED.bold(), checked_at.as_deref()));
        if f.latest_run_at.is_none() {
            out.push(screen.paint(YELLOW, NO_CHECK));
        }
    } else if f.latest_run_at.is_some() {
        out.extend(screen.headline(&format!("✓ {answer}"), GREEN.bold(), checked_at.as_deref()));
    } else {
        // Nothing open and nothing has looked: what is missing comes first, never a calm line.
        out.extend(screen.headline(NO_CHECK, YELLOW.bold(), None));
        out.push(screen.paint(PLAIN, &answer));
    }
    if !shown.is_empty() {
        out.push(String::new());
        let listed = &shown[..shown.len().min(FINDINGS_SHOWN)];
        let with_state = listed.iter().any(|l| !is_open(l));
        // Under each level, the most severe first, the findings of one rule under the rule's name,
        // said once: groups with an urgent finding first, then the largest; within a group, the
        // answer's order.
        struct Group<'a> {
            rank: u8,
            level: (String, Style),
            rule: String,
            title: String,
            rows: Vec<&'a v1::ListedFinding>,
        }
        let mut groups: Vec<Group> = Vec::new();
        for l in listed {
            let rule = l
                .finding
                .as_ref()
                .and_then(|r| r.rule.clone())
                .unwrap_or_default();
            let title = short_title(
                screen,
                l.rule_title_text.as_deref(),
                &l.short_title,
                &l.title,
            );
            let level = level(severity(l));
            match groups
                .iter_mut()
                .find(|g| g.rule == rule && g.title == title && g.level.0 == level.0)
            {
                Some(g) => g.rows.push(l),
                None => groups.push(Group {
                    rank: rank(severity(l)),
                    level,
                    rule,
                    title,
                    rows: vec![l],
                }),
            }
        }
        // Then by rule, as the status orders its rules.
        groups.sort_by_key(|g| {
            (
                std::cmp::Reverse(g.rank),
                !g.rows.iter().any(|l| urgent(l)),
                std::cmp::Reverse(g.rows.len()),
                g.rule.clone(),
            )
        });
        // Under a rule's name, the findings of one group (`group`, equal and present) that share
        // urgency and state are one line: drawing only, every finding still named by its id.
        // A line of several says their folder, so one without it is never folded; one with a
        // verdict of the response layer stays a row of its own, as on the pages.
        let key = |l: &v1::ListedFinding| {
            let group = l
                .group
                .clone()
                .filter(|_| l.folder_text.is_some() && l.verdicts.is_none())?;
            Some((group, urgent(l), state_of(l)))
        };
        let lines_of: Vec<Vec<Vec<&v1::ListedFinding>>> = groups
            .iter()
            .map(|g| {
                let mut lines: Vec<Vec<&v1::ListedFinding>> = Vec::new();
                for l in &g.rows {
                    match lines
                        .iter_mut()
                        .find(|line| key(l).is_some() && key(line[0]) == key(l))
                    {
                        Some(line) => line.push(l),
                        None => lines.push(vec![l]),
                    }
                }
                lines
            })
            .collect();
        let with_change = listed.iter().any(|l| l.change.is_some());
        let with_gone = listed
            .iter()
            .any(|l| crate::finding_text::project_gone(l.no_longer_found));
        // One table for every line, so the columns line up down the page.
        let mut rows: Vec<Vec<Cell>> = lines_of
            .iter()
            .flatten()
            .map(|line| {
                let (l, n) = (line[0], line.len() as u64);
                let r = l.finding.clone().unwrap_or_default();
                let mut row = vec![match n {
                    1 => Cell::new(r.id.clone(), DIM),
                    n => Cell::new(count(n, "file", "files"), BOLD),
                }];
                if with_state {
                    row.push(Cell::plain(words::<v1::FindingState>(r.state)));
                }
                if with_change {
                    let said = l.change.map_or("", crate::finding_text::change_said);
                    row.push(Cell::plain(said));
                }
                row.push(match &l.folder_text {
                    Some(folder) if n > 1 => Cell::plain(Name::given(folder).bare()),
                    _ => telling(l),
                });
                if with_gone {
                    let said = match crate::finding_text::project_gone(l.no_longer_found) {
                        true => crate::finding_text::PROJECT_GONE,
                        false => "",
                    };
                    row.push(Cell::new(said, DIM));
                }
                row.push(Cell::new(if r.urgent { "urgent" } else { "" }, RED));
                row
            })
            .collect();
        let mut columns_of = vec![Column::new(Cut::Never)];
        if with_state {
            columns_of.push(Column::new(Cut::Never));
        }
        if with_change {
            columns_of.push(Column::new(Cut::Never));
        }
        let where_col = columns_of.len();
        columns_of.push(Column::new(Cut::Middle).giving(1));
        if with_gone {
            columns_of.push(Column::new(Cut::Never));
        }
        columns_of.push(Column::new(Cut::Never));
        // Show "project deleted" whole or not at all, never cut: drop its column when keeping it
        // whole would leave the path fewer than `NARROWEST` columns.
        if with_gone && let Some(width) = screen.fits() {
            let max = |col: usize| {
                rows.iter()
                    .map(|r| screen::columns(&escaped::shown(&r[col].text)))
                    .max()
                    .unwrap_or(0)
            };
            let needed: usize = 4
                + (0..columns_of.len())
                    .map(|i| {
                        let w = max(i);
                        if i == where_col {
                            w.min(screen::NARROWEST)
                        } else {
                            w
                        }
                    })
                    .sum::<usize>()
                + 2 * (columns_of.len() - 1);
            if needed > width {
                let gone_col = where_col + 1;
                for row in &mut rows {
                    row.remove(gone_col);
                }
                columns_of.remove(gone_col);
            }
        }
        let mut lines = screen.table(4, &columns_of, None, &rows).into_iter();
        let mut last_level: Option<String> = None;
        for (g, folded) in groups.iter().zip(&lines_of) {
            if last_level.as_deref() != Some(g.level.0.as_str()) {
                if last_level.is_some() {
                    out.push(String::new());
                }
                out.push(screen.paint(g.level.1.bold(), &g.level.0));
                last_level = Some(g.level.0.clone());
            }
            // Findings, never lines; with folded lines under it, both.
            let n = match folded.len() {
                l if l == g.rows.len() => grouped(l as u64),
                l => format!(
                    "{} in {}",
                    count(g.rows.len() as u64, "finding", "findings"),
                    count(l as u64, "line", "lines")
                ),
            };
            // A title from a core that gives no short one is a sentence, cut to fit on a terminal.
            let title = match screen.fits() {
                Some(w) => screen::cut_end(
                    &escaped::shown(&g.title),
                    w.saturating_sub(5 + screen::columns(&n)),
                ),
                None => g.title.clone(),
            };
            out.push(format!(
                "  {}   {}",
                screen.paint(PLAIN, &title),
                screen.paint(BOLD, &n)
            ));
            for line in folded {
                let drawn = lines.next().unwrap_or_default();
                out.push(drawn);
                if line.len() == 1 {
                    continue;
                }
                // Every id whole, under the line, so the folder ends its own line as a path does
                // and the ids' lines hold nothing from the Mac: one line in a pipe, wrapped on a
                // terminal. Open folded rows are followed by the one `seen` command that answers
                // every id of the row.
                let ids: Vec<String> = line
                    .iter()
                    .map(|l| l.finding.as_ref().map_or(String::new(), |r| r.id.clone()))
                    .collect();
                let width = screen.fits().map(|w| w.saturating_sub(6));
                for l in screen::wrap("seen changed in the same check", width) {
                    out.push(format!("      {}", screen.paint(DIM, &l)));
                }
                for l in screen::wrap(&ids.join(", "), width) {
                    out.push(format!("      {}", screen.paint(DIM, &l)));
                }
                if is_open(line[0]) {
                    let mut cmd = format!(
                        "immunity finding {} seen",
                        crate::text::shell_word_or(&ids[0], "<id>")
                    );
                    for id in &ids[1..] {
                        cmd.push_str(&format!(
                            " --with {}",
                            crate::text::shell_word_or(id, "<id>")
                        ));
                    }
                    cmd.push_str(&format!(" --journal-seq {}", f.journal_seq));
                    // A line that is not the last ends in the shell's continuation, so the
                    // lines pasted into a shell are one command and never a shorter one.
                    let parts = screen::wrap(&cmd, width.map(|w| w.saturating_sub(2)));
                    let last = parts.len().saturating_sub(1);
                    for (k, l) in parts.iter().enumerate() {
                        let more = if k < last { " \\" } else { "" };
                        out.push(format!("      {}{more}", screen.paint(CYAN, l)));
                    }
                }
            }
        }
    }
    if shown.len() > FINDINGS_SHOWN {
        let hidden = &shown[FINDINGS_SHOWN..];
        let urgent = hidden.iter().filter(|l| urgent(l)).count();
        out.push(String::new());
        for l in screen::wrap(
            &format!(
                "Showing the first {FINDINGS_SHOWN}; {} more not shown, {} of them urgent. Use --json or --proto for the full list.",
                grouped(hidden.len() as u64),
                grouped(urgent as u64)
            ),
            screen.fits(),
        ) {
            out.push(screen.paint(if urgent > 0 { RED } else { PLAIN }, &l));
        }
    }
    out.push(String::new());
    out.push(screen.next("immunity finding <id>", "shows one and how to answer it"));
    let mut text = joined(&out);
    let (mut whole, whole_closed): (Vec<&v1::Finding>, Vec<&v1::Finding>) = f
        .whole
        .iter()
        .partition(|w| is_open_state(w.finding.as_ref().map_or(open, |r| r.state)));
    if all || named {
        whole.extend(whole_closed);
    }
    for w in whole {
        text.push('\n');
        text.push_str(&crate::finding_text::finding(w, screen));
    }
    text
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::figures;
    use crate::screen::visible;

    /// The text of a status made by hand, with the headline `status::message` would give it,
    /// computed from the message as it stands.
    fn status(s: &v1::Status, screen: &Screen, coverage: bool) -> String {
        super::status(&crate::headline::headed(s.clone()), screen, coverage)
    }

    /// The same for the text of `immunity run`.
    fn ran(s: &v1::Status, screen: &Screen) -> String {
        crate::after_run::run(&crate::headline::headed(s.clone()), screen)
    }

    /// When the invented answers were made, and a check that finished three minutes before.
    const NOW: i64 = 1_794_807_960;
    const CHECKED: i64 = NOW - 180;
    /// A style sequence, a title sequence and a right-to-left override, as a name may hold them.
    const ODD: &str = "shop\u{1b}[31mRED\u{1b}[0m\u{202e}evil\u{1b}]0;owned\u{7}title";
    /// A path longer than any terminal.
    const LONG: &str = "~/Developer/clients/northwind-traders/customer-portal-frontend-monorepo-with-a-very-long-name/package-lock.json#node_modules/@ctrl/tinycolor";

    /// The screens a text is rendered for.
    fn screens() -> Vec<Screen> {
        let mut out = vec![Screen::pipe()];
        for width in [60, 80, 120] {
            out.push(Screen::terminal(width, true));
            out.push(Screen::terminal(width, false));
        }
        out
    }

    /// The class the core gives the cause with this id.
    fn class_of(id: &str) -> v1::Cause {
        let cause = crate::covered::CAUSES
            .iter()
            .find(|c| c.id == id)
            .unwrap_or_else(|| panic!("no cause {id}"));
        crate::status::cause_class(cause.class)
    }

    fn uncovered(
        id: &str,
        who: &str,
        every_mac: bool,
        title: &str,
        names: &[(&str, Option<&str>)],
    ) -> v1::Uncovered {
        v1::Uncovered {
            id: id.to_string(),
            who: who.to_string(),
            class: class_of(id) as i32,
            // As the core gives a cause that no reading of this Mac sorts.
            fault: class_of(id) == v1::Cause::Failed,
            title: title.to_string(),
            holds_on: if every_mac {
                v1::HoldsOn::EveryMac as i32
            } else {
                v1::HoldsOn::ThisMac as i32
            },
            examples_text: names.iter().map(|(n, _)| n.to_string()).collect(),
            examples: names
                .iter()
                .map(|(n, r)| v1::UncoveredExample {
                    name_text: n.to_string(),
                    reason_text: r.map(str::to_string),
                })
                .collect(),
            ..Default::default()
        }
    }

    fn group(rule: &str, level: v1::Level, count: u64, urgent: u64) -> v1::RuleCount {
        v1::RuleCount {
            rule: rule.to_string(),
            short_title: format!("Short title of {rule}"),
            rule_title_text: None,
            severity: Some(level as i32),
            count,
            urgent,
        }
    }

    /// A status of real size: every part a status can carry, counts of seven digits, long paths,
    /// and `odd` in every text from a source.
    fn status_of(odd: &str) -> v1::Status {
        let long = format!("{LONG}/{odd}");
        v1::Status {
            answered_at: NOW,
            store: Some(v1::StoreFile {
                path_text: format!(
                    "/Users/example/Library/Application Support/ai.nuanu.immunity.core/{odd}/store.db"
                ),
                exists: true,
                ..Default::default()
            }),
            last_run: Some(v1::CheckMark {
                id: "run-2".to_string(),
                started_at: NOW - 600,
                finished_at: None,
                ..Default::default()
            }),
            running: false,
            last_finished_run: Some(v1::FinishedCheck {
                check: Some(v1::CheckMark {
                    id: "run-1".to_string(),
                    started_at: CHECKED - 30,
                    finished_at: Some(CHECKED),
                    ..Default::default()
                }),
                readings: Some(v1::CheckReadings {
                    partial: 1_234_567,
                    failed: 14,
                    not_repeated: 2,
                    machines_unread: 1,
                }),
                since_previous_run: Some(v1::SinceCheck {
                    added: 1_000_000,
                    changed: 3,
                    removed: 0,
                }),
                unknown: vec!["removals unknown where a reading was partial".to_string()],
                set_aside: 2,
                ..Default::default()
            }),
            estate: Some(v1::Estate {
                checkouts: 1_234_567,
                components: 7_654_321,
                servers: 9,
                servers_offered: 7,
                servers_read: 2,
                machines_set_aside: 2,
                machines_seen_after_owner_word_text: vec![odd.to_string()],
                ..Default::default()
            }),
            watched: Some(v1::WatchedPlaces {
                files: 1_234_567,
                since_last_reading: Some(v1::PlaceCounts {
                    new: 1,
                    changed: 2,
                    gone: 3,
                }),
                kinds: vec![v1::WatchedKind {
                    kind: "authentication module".to_string(),
                    coverage: Some(v1::Completeness::Partial as i32),
                    ..Default::default()
                }],
                changes: (0..50)
                    .map(|i| v1::PlaceChange {
                        at: CHECKED - i,
                        change: v1::Change::New as i32,
                        kind: "script run when a project's packages are installed".to_string(),
                        path_text: format!("{long}/{i}"),
                        ..Default::default()
                    })
                    .collect(),
                changes_total: 1_234_567,
                ..Default::default()
            }),
            threats: Some(v1::Threats {
                outcome: v1::FeedOutcome::Failed as i32,
                entries: Some(1_234_567),
                read_at: Some(NOW - 90_000),
                reason_text: Some(format!("curl: (6) Could not resolve host {odd}")),
                ..Default::default()
            }),
            vulnerability_data: Some(v1::VulnerabilityData {
                matched: true,
                feeds: vec![v1::FeedState {
                    ecosystem: "npm".to_string(),
                    outcome: v1::FeedOutcome::Unchanged as i32,
                    records: Some(1_234_567),
                    malicious_records: Some(4),
                    read_at: Some(CHECKED),
                    matched: true,
                    ..Default::default()
                }],
            }),
            vulnerabilities: Some(v1::VulnerabilityTotals {
                affected_records: 12,
                unknown_packages: 2,
                ..Default::default()
            }),
            integrity: Some(v1::Integrity {
                bundles: 4,
                homebrew_kegs: 8,
                global_npm_packages: 4,
                bundles_not_verifying: 4,
                not_verifying_since_first_reading: 4,
                ..Default::default()
            }),
            no_reader_for: Some(v1::NoReaderFor {
                items: vec![v1::NoReader {
                    what: "lockfile kind".to_string(),
                    what_text: Some(odd.to_string()),
                    where_count: 1_234_567,
                }],
            }),
            coverage: Some(v1::CoverageSummary {
                readings: 9_999_999,
                full: 9_876_543,
                failed: 1_234_567,
                no_reader: 9,
                problems: vec![v1::ReadingGroup {
                    class: v1::ReadingClass::Failed as i32,
                    reader: "watched-places".to_string(),
                    kind: "PAM policies and modules, and authorization plugins".to_string(),
                    reason_text: Some(format!("could not be read: {long} (Permission denied)")),
                    count: 1_234_567,
                    examples_text: vec![format!("checkout:machine:example-host/{odd}")],
                }],
                problems_total: 3,
                unreached: vec![v1::Unreached {
                    scope_text: format!("machine:{odd}"),
                    since_at: CHECKED - 3600,
                    reason_text: Some("the sweep of this server did not complete".to_string()),
                }],
                unreached_total: 1_234_567,
                ..Default::default()
            }),
            needs_a_look: Some(v1::NeedsALook {
                items: Vec::new(),
                total: 1_234_567,
                urgent_total: 765_432,
                by_rule: vec![
                    v1::RuleCount {
                        rule_title_text: Some(format!(
                            "A published rule whose own title is far longer than a short one {odd}"
                        )),
                        ..group("sigma:a", v1::Level::Critical, 1_000_000, 1_000_000)
                    },
                    group(
                        "lockfiles.exploited-vulnerability",
                        v1::Level::Critical,
                        3,
                        3,
                    ),
                    group("autorun.agent-start", v1::Level::High, 9, 9),
                    group("autorun.folder-open", v1::Level::High, 3, 2),
                    group("indicator.match", v1::Level::High, 2, 2),
                    group("integrity.package-files", v1::Level::High, 2, 2),
                    group("processes.detached-inline-code", v1::Level::High, 2, 2),
                    group("watched.git-hook", v1::Level::Medium, 234_000, 0),
                    v1::RuleCount {
                        severity: None,
                        ..group("kept.rule", v1::Level::Unspecified, 546, 0)
                    },
                ],
                ..Default::default()
            }),
            this_mac: Some(v1::ThisMac {
                state: v1::ThisMacState::WatchedInPart as i32,
                live: false,
                checked_at: Some(CHECKED),
                watched: vec![v1::WatchedThing {
                    what: "startup items".to_string(),
                    count: 1_234_567,
                    how: "hourly".to_string(),
                }],
                fresh: false,
                stale_reason: Some("no full check has finished on this store".to_string()),
                ..Default::default()
            }),
            watching: Some(v1::Watcher {
                failed: vec![v1::WatcherFailure {
                    what: crate::watcher::STORE.to_string(),
                    at: CHECKED,
                    detail_text: odd.to_string(),
                }],
                ..Default::default()
            }),
            event_level: Some(v1::EventLevel {
                state: v1::CollectorState::Running as i32,
                program_starts: Some(v1::Span {
                    since_check: 1,
                    last_day: 1_234_567,
                }),
                unknown_losses: Some(v1::Span {
                    since_check: 1,
                    last_day: 1,
                }),
                lost: Some(v1::Span {
                    since_check: 1,
                    last_day: 1_234_567,
                }),
                in_words: Some(v1::EventLevelWords {
                    state: "on".to_string(),
                    notes: vec![
                        "The collector restarted once; program starts in that moment were not seen."
                            .to_string(),
                        "1,234,567 program starts were missed because the collector fell behind."
                            .to_string(),
                    ],
                    caveats: vec![
                        v1::Caveat {
                            kind: "restarts".to_string(),
                            short: "1 restart".to_string(),
                        },
                        v1::Caveat {
                            kind: "lost".to_string(),
                            short: "1,234,567 lost".to_string(),
                        },
                    ],
                }),
                ..Default::default()
            }),
            not_covered: vec![
                uncovered(
                    "servers-not-checked",
                    "you",
                    false,
                    "1,234,567 of your servers were not checked last time.",
                    &[("staging-api", None), (odd, None)],
                ),
                uncovered(
                    "not-permitted",
                    "you",
                    false,
                    "1 file could not be opened because of its permissions.",
                    &[("example-host", Some(&format!("could not be read: {long}")))],
                ),
                uncovered(
                    "could-not-read",
                    "nothing",
                    false,
                    "2 things could not be read at the last check.",
                    &[("example-host", Some("sockets that could not be read: 1"))],
                ),
                uncovered(
                    "not-understood",
                    "nothing",
                    false,
                    "Some files and packages are not understood by this version yet.",
                    &[("poetry.lock", None), (odd, None), ("yarn.lock", None)],
                ),
                uncovered(
                    "vulnerabilities-unknown",
                    "nothing",
                    false,
                    "For 2 of the packages your projects use, this version cannot tell whether a known vulnerability affects them.",
                    &[],
                ),
                uncovered(
                    "persistence-not-read",
                    "nothing",
                    true,
                    "Some places where something can be set to start by itself on this Mac are not checked.",
                    &[],
                ),
            ],
            ..Default::default()
        }
    }

    fn listed(i: usize, level: v1::Level, urgent: bool, where_text: String) -> v1::ListedFinding {
        v1::ListedFinding {
            finding: Some(v1::FindingRef {
                id: format!("f{i:010x}"),
                rule: Some("watched.git-hook".to_string()),
                state: v1::FindingState::Open as i32,
                severity: Some(level as i32),
                urgent,
                ..Default::default()
            }),
            title: "A script that git runs by itself in one of your projects was added, changed or removed.".to_string(),
            short_title: "Script git runs by itself changed".to_string(),
            where_text,
            last_seen_at: CHECKED,
            ..Default::default()
        }
    }

    /// A list of real size: tens of findings of every level, long paths, a package, a published
    /// rule, and `odd` in every text from a source.
    pub(crate) fn findings_of(odd: &str) -> v1::Findings {
        let mut list: Vec<v1::ListedFinding> = Vec::new();
        for i in 0..7 {
            list.push(v1::ListedFinding {
                package_text: Some(format!("@ctrl/tinycolor-{odd}")),
                releases_text: vec!["4.1.1".to_string(), "4.1.2".to_string()],
                short_title: "Malicious package in a project".to_string(),
                ..listed(i, v1::Level::Critical, true, format!("{LONG}{i}"))
            });
        }
        list.push(v1::ListedFinding {
            rule_title_text: Some(format!(
                "Osacompile Execution By Potentially Suspicious Process {odd}"
            )),
            short_title: "Program start a published rule marks risky".to_string(),
            ..listed(7, v1::Level::High, true, "example-host".to_string())
        });
        for i in 8..40 {
            list.push(v1::ListedFinding {
                change: Some(v1::Change::Changed as i32),
                ..listed(
                    i,
                    v1::Level::High,
                    i % 2 == 0,
                    format!("~/dev/{odd}-{i}/.git/hooks/pre-commit"),
                )
            });
        }
        for i in 40..60 {
            let mut l = listed(i, v1::Level::Medium, false, format!("{LONG}/{i}"));
            // Ten of one group, folded under their folder, which holds `odd` too.
            if i >= 50 {
                l.group = Some("g1".to_string());
                l.folder_text = Some(format!("~/dev/{odd}/.git/hooks"));
                l.change = Some(v1::Change::NotRead as i32);
            }
            list.push(l);
        }
        let mut seen = listed(60, v1::Level::Low, false, "~/.zshrc".to_string());
        if let Some(r) = seen.finding.as_mut() {
            r.state = v1::FindingState::Seen as i32;
        }
        list.push(seen);
        v1::Findings {
            answered_at: NOW,
            latest_run_at: Some(CHECKED),
            findings: list,
            ..Default::default()
        }
    }

    /// Every text a person reads of these answers, on one screen.
    fn texts(screen: &Screen, odd: &str) -> Vec<String> {
        let s = status_of(odd);
        let f = findings_of(odd);
        vec![
            status(&s, screen, false),
            status(&s, screen, true),
            findings(&f, false, false, screen),
            findings(&f, true, false, screen),
        ]
    }

    #[test]
    fn no_line_is_longer_than_the_terminal_at_sixty_eighty_and_a_hundred_and_twenty_columns() {
        for screen in screens().into_iter().filter(|s| s.terminal) {
            let width = screen.width.unwrap();
            for text in texts(&screen, ODD) {
                for line in text.lines() {
                    assert!(
                        screen::columns(&visible(line)) <= width,
                        "{width}: {line:?}\n{text}"
                    );
                }
            }
        }
    }

    #[test]
    fn in_a_pipe_there_is_no_escape_byte_nothing_is_cut_and_times_are_exact() {
        let pipe = Screen::pipe();
        let all = texts(&pipe, ODD).concat();
        assert!(!all.contains('\u{1b}'), "{all}");
        // Whole: the longest path, a long reason, a published rule's own title.
        for whole in [
            format!("{LONG}/40"),
            format!("could not be read: {LONG}/{}", escaped::shown(ODD)),
            format!(
                "Osacompile Execution By Potentially Suspicious Process {}",
                escaped::shown(ODD)
            ),
        ] {
            assert!(all.contains(&whole), "{whole}\n{all}");
        }
        assert!(all.contains(&figures::utc(CHECKED)), "{all}");
        assert!(!all.contains(" ago"), "{all}");
        // And on a terminal the same answers are cut and timed from now.
        let terminal = texts(&Screen::terminal(80, false), ODD).concat();
        assert!(!terminal.contains(&format!("{LONG}/40")));
        assert!(terminal.contains("checked 3 min ago"), "{terminal}");
    }

    /// Whether every escape byte of a text begins a style sequence of the program's own, every
    /// line closes each style it opens, and nothing a name held reached the terminal raw.
    fn styles_are_the_programs_own(text: &str) -> bool {
        let own = |seq: &str| {
            seq.strip_prefix("\u{1b}[")
                .and_then(|s| s.strip_suffix('m'))
                .is_some_and(|codes| {
                    codes
                        .split(';')
                        .all(|c| ["0", "1", "2", "31", "32", "33", "36"].contains(&c))
                })
        };
        text.lines().all(|line| {
            let mut opened = 0i32;
            let mut rest = line;
            while let Some(at) = rest.find('\u{1b}') {
                let after = &rest[at..];
                let Some(end) = after.find('m') else {
                    return false;
                };
                let seq = &after[..=end];
                if !own(seq) || seq.contains(']') {
                    return false;
                }
                opened += if seq == "\u{1b}[0m" { -1 } else { 1 };
                rest = &after[end + 1..];
            }
            opened == 0
        }) && !text.contains('\u{7}')
            && !text.contains('\u{202e}')
            && !text.contains("\u{1b}[31mRED")
            && !text.contains("\u{1b}]")
    }

    #[test]
    fn text_from_a_source_is_written_out_and_never_opens_or_closes_a_style() {
        // A name holding a style sequence, a title sequence and U+202E, given raw and as the
        // core gives it, escaped once already: on every screen it is written out, and every
        // escape byte is the program's own style, opened and closed on the same line.
        for odd in [ODD.to_string(), crate::escaped::whole(ODD)] {
            for screen in screens() {
                let all = texts(&screen, &odd).concat();
                assert!(styles_are_the_programs_own(&all), "{screen:?}\n{all:?}");
                // A terminal may break a long name between two of its characters; each hidden
                // one is written out whole all the same.
                let shown: &[&str] = if screen.terminal {
                    &[r"\u{1b}", r"\u{202e}", r"\u{7}"]
                } else {
                    &[r"\u{1b}[31m", r"\u{202e}", r"\u{1b}]0;owned\u{7}"]
                };
                for shown in shown {
                    assert!(all.contains(shown), "{screen:?}: {shown}\n{all}");
                }
            }
        }
        // Not vacuous: the program's own styles are there on a screen with colour.
        assert!(
            texts(&Screen::terminal(80, true), ODD)
                .concat()
                .contains("\u{1b}[1;31m")
        );
    }

    /// The labelled line about OSV data in the coverage view of `s`, unwrapped.
    fn osv_line(s: &v1::Status) -> String {
        let text = status(s, &Screen::pipe(), true);
        let line = text
            .lines()
            .find(|l| l.trim_start().starts_with("OSV data"))
            .unwrap_or_default()
            .to_string();
        let mut joined = line.clone();
        // The value may wrap; what follows the label line up to the next label is its value.
        for l in text.lines().skip_while(|l| *l != line).skip(1) {
            if !l.starts_with("    ") || l.trim().is_empty() {
                break;
            }
            joined.push(' ');
            joined.push_str(l.trim());
        }
        joined.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// `status_of` with these counts of projects and of known vulnerabilities.
    fn compared(known: u64, compared: u64, not_read: u64, no_lockfile: u64) -> v1::Status {
        let mut s = status_of("x");
        if let Some(v) = s.vulnerabilities.as_mut() {
            v.affected_records = known;
            v.unknown_packages = 0;
            v.projects_compared = compared;
            v.projects_not_read = not_read;
            v.projects_without_lockfile = no_lockfile;
        }
        s
    }

    #[test]
    fn with_no_project_compared_the_osv_line_says_so_by_count_and_gives_no_count_of_zero() {
        // No false calm: with none compared, a count of zero would read as "checked and fine".
        let said = osv_line(&compared(0, 0, 4, 12));
        assert!(
            said.contains("; no project's packages could be compared in full: the lockfiles of 4 projects were not all read, so whether a known vulnerability affects what was not read cannot be told, and 12 projects have no lockfile this version reads"),
            "{said}"
        );
        assert!(!said.contains("0 known vulnerabilit"), "{said}");
        // A count found in the packages read is still said.
        let found = osv_line(&compared(2, 0, 4, 0));
        assert!(
            found.contains("; 2 known vulnerabilities in the packages read"),
            "{found}"
        );
        // With no project held, only that is said; held projects that all three counts leave
        // out, such as those read against data not current, are not "none found".
        let mut none = compared(0, 0, 0, 0);
        none.estate.as_mut().unwrap().checkouts = 0;
        let said = osv_line(&none);
        assert!(
            said.contains("; no projects were found to compare. "),
            "{said}"
        );
        // A count that is not zero is said even when no project is held, never dropped.
        let mut left = compared(1, 0, 1, 0);
        left.estate.as_mut().unwrap().checkouts = 0;
        let said = osv_line(&left);
        assert!(
            !said.contains("no projects were found") && said.contains("1 known vulnerability"),
            "{said}"
        );
        // Nothing follows when no count gives a reason and nothing was read.
        let held = osv_line(&compared(0, 0, 0, 0));
        assert!(
            held.contains("; no project's packages could be compared in full. "),
            "{held}"
        );
    }

    #[test]
    fn with_some_projects_compared_the_osv_line_names_how_many_and_what_was_not() {
        let s = compared(0, 3, 4, 12);
        let said = osv_line(&s);
        assert!(
            said.contains(", 3 compared in full: 0 known vulnerabilities in the packages read; not compared: the lockfiles of 4 projects were not all read, so whether a known vulnerability affects what was not read cannot be told, and 12 projects have no lockfile this version reads"),
            "{said}"
        );
        // Either count alone is enough to leave projects not compared, and only it is said.
        let not_read = osv_line(&compared(0, 3, 4, 0));
        assert!(
            not_read.contains("; not compared: the lockfiles of 4 projects were not all read, so whether a known vulnerability affects what was not read cannot be told. "),
            "{not_read}"
        );
        let no_lockfile = osv_line(&compared(0, 3, 0, 12));
        assert!(
            no_lockfile
                .contains("; not compared: 12 projects have no lockfile this version reads. "),
            "{no_lockfile}"
        );
        // The headline is left alone.
        assert_eq!(
            status(&s, &Screen::pipe(), false).lines().next(),
            status(&compared(0, 3, 0, 0), &Screen::pipe(), false)
                .lines()
                .next()
        );
    }

    #[test]
    fn with_every_project_compared_the_osv_line_counts_in_packages_they_use() {
        let said = osv_line(&compared(0, 3, 0, 0));
        assert!(
            said.contains(", 3 compared in full: 0 known vulnerabilities in packages they use"),
            "{said}"
        );
        assert!(!said.contains("not compared"), "{said}");
    }

    #[test]
    fn a_package_that_cannot_be_told_leaves_the_projects_not_all_compared_and_is_the_reason() {
        // Never "packages they use" while a package cannot be told, and no "not compared:"
        // with nothing after it: the package is the reason, said by count, "it" for one.
        let mut s = compared(0, 3, 0, 0);
        s.vulnerabilities.as_mut().unwrap().unknown_packages = 1;
        let said = osv_line(&s);
        assert!(
            said.contains(", 3 compared in full: 0 known vulnerabilities in the packages read, and for 1 package whether one affects it cannot be told. "),
            "{said}"
        );
        let mut none = compared(0, 0, 0, 0);
        none.vulnerabilities.as_mut().unwrap().unknown_packages = 2;
        let said = osv_line(&none);
        assert!(
            said.contains(
                "; for 2 packages whether a known vulnerability affects them cannot be told. "
            ),
            "{said}"
        );
    }

    #[test]
    fn the_coverage_of_a_status_carries_every_part_the_status_used_to_say() {
        let text = status(&status_of("x"), &Screen::pipe(), true);
        for part in [
            "Store",
            "Last run",
            "Counted",
            "Estate",
            "Gaps",
            "Changes",
            "Set aside",
            "Watched places",
            "Installed software",
            "CISA catalogue",
            "OSV data",
            "This Mac",
            "Not fresh",
            "Watched",
            "Event level",
            "Needs a look",
            "Faults",
            "Limits of this version here",
            "Readings",
            "Machines not reached",
            "Readings that were not full",
            "No reader in this build for",
            "Latest changes in watched places, newest first, 50 of 1,234,567",
        ] {
            assert!(
                text.lines().any(|l| l.trim_start().starts_with(part)),
                "{part}\n{text}"
            );
        }
        // Each list whole, as the message holds it, and what it does not hold counted.
        assert!(text.contains("x/49"), "{text}");
        assert!(
            text.contains("2 more groups of readings not listed"),
            "{text}"
        );
        assert!(
            text.contains("1,234,566 more machines not listed"),
            "{text}"
        );
        // On a terminal too, every cause of what is not judged is there whole, broken into lines.
        let mut s = status_of("x");
        s.not_covered.push(v1::Uncovered {
            id: "not-understood".to_string(),
            who: "nothing".to_string(),
            class: v1::Cause::NoReader as i32,
            holds_on: v1::HoldsOn::ThisMac as i32,
            title: "Some files and packages are not understood by this version yet.".to_string(),
            examples_text: (0..5)
                .map(|i| format!("~/dev/project-{i}/poetry.lock"))
                .collect(),
            ..Default::default()
        });
        let narrow = status(&s, &Screen::terminal(80, false), true);
        let bare = |t: &str| t.split_whitespace().collect::<String>();
        let all = bare(&narrow);
        for u in s.not_covered.iter().filter(|u| u.who == "nothing") {
            assert!(
                all.contains(&bare(unstopped(&u.title))),
                "{}\n{narrow}",
                u.title
            );
            assert!(
                all.contains(&bare(&escaped::shown(&examples(u)))),
                "{}\n{narrow}",
                u.title
            );
        }
    }

    #[test]
    fn findings_are_grouped_under_their_level_most_severe_first_with_state_only_when_needed() {
        let f = findings_of("x");
        let text = findings(&f, false, false, &Screen::pipe());
        assert!(
            text.starts_with("✗ 60 open findings, 24 urgent: 7 critical, 33 high, 20 medium"),
            "{text}"
        );
        let heads: Vec<&str> = text
            .lines()
            .filter(|l| ["critical", "high", "medium", "low"].contains(l))
            .collect();
        assert_eq!(heads, ["critical", "high", "medium"], "{text}");
        assert!(
            !text.contains("  open  ") && !text.contains("f000000003c"),
            "{text}"
        );
        assert!(
            text.trim_end()
                .ends_with("→ immunity finding <id>   shows one and how to answer it"),
            "{text}"
        );
        let all = findings(&f, true, false, &Screen::pipe());
        assert!(
            all.starts_with("✗ 61 findings, 60 open, 24 urgent"),
            "{all}"
        );
        assert!(
            all.contains("  open  ") && all.contains("  seen  "),
            "{all}"
        );
        assert!(all.contains("\nlow\n"), "{all}");
    }

    #[test]
    fn a_package_finding_is_told_by_its_package_releases_and_project() {
        let text = findings(&findings_of("x"), false, false, &Screen::pipe());
        assert!(
            text.contains(
                r#""@ctrl/tinycolor-x" "4.1.1", "4.1.2" in "~/Developer/clients/northwind-traders/customer-portal-frontend-monorepo-with-a-very-long-name""#
            ),
            "{text}"
        );
        // On a terminal the package and its releases stay whole while the folder is cut.
        let cut = findings(
            &findings_of("x"),
            false,
            false,
            &Screen::terminal(120, false),
        );
        assert!(
            cut.contains(r#""@ctrl/tinycolor-x" "4.1.1", "4.1.2" in "~/Dev"#),
            "{cut}"
        );
    }

    #[test]
    fn a_published_rule_is_named_by_its_own_title_cut_on_a_terminal_and_whole_in_a_pipe() {
        let f = findings_of("x");
        let title = "Osacompile Execution By Potentially Suspicious Process x";
        assert!(findings(&f, false, false, &Screen::pipe()).contains(title));
        let cut = findings(&f, false, false, &Screen::terminal(200, false));
        assert!(
            cut.contains(&format!("{}…", &title[..SHORT_MAX - 1])) && !cut.contains(title),
            "{cut}"
        );
    }

    #[test]
    fn a_findings_list_that_reaches_its_text_limit_says_how_many_it_shows() {
        let f = v1::Findings {
            latest_run_at: Some(1),
            findings: (1..=201)
                .map(|i| listed(i, v1::Level::Medium, false, format!("~/{i}")))
                .collect(),
            ..Default::default()
        };
        let text = findings(&f, false, false, &Screen::pipe());
        assert!(
            text.starts_with("✗ 201 open findings, none urgent"),
            "{text}"
        );
        assert!(
            text.contains("f00000000c8") && !text.contains("f00000000c9"),
            "{text}"
        );
        assert!(
            text.contains("Showing the first 200; 1 more not shown, 0 of them urgent."),
            "{text}"
        );
    }

    #[test]
    fn every_finding_as_text_puts_open_ones_first_and_its_cut_says_how_many_hidden_are_urgent() {
        // The answer's order is urgent first across states: closed urgent findings come before
        // open ones that are not urgent. Open ones are shown first all the same.
        let found = |i: usize, state: v1::FindingState, urgent: bool| {
            let mut l = listed(i, v1::Level::High, urgent, format!("~/{i}"));
            if let Some(r) = l.finding.as_mut() {
                r.state = state as i32;
            }
            l
        };
        let closed = (0..150).map(|i| found(i, v1::FindingState::Expected, true));
        let open = (150..300).map(|i| found(i, v1::FindingState::Open, false));
        let f = v1::Findings {
            latest_run_at: Some(1),
            findings: closed.chain(open).collect(),
            ..Default::default()
        };
        let text = findings(&f, true, false, &Screen::pipe());
        assert!(
            text.starts_with("✗ 300 findings, 150 open, none urgent"),
            "{text}"
        );
        // All 150 open ones, then the first 50 closed ones; 100 closed urgent ones are hidden.
        assert!(
            text.contains("f000000012b") && text.contains("f0000000031"),
            "{text}"
        );
        assert!(!text.contains("f0000000032"), "{text}");
        assert!(
            text.contains("Showing the first 200; 100 more not shown, 100 of them urgent."),
            "{text}"
        );
    }

    #[test]
    fn findings_of_one_rule_are_listed_under_its_name_said_once_urgent_groups_first() {
        let of = |i: usize, rule: &str, short: &str, urgent: bool| {
            let mut l = listed(i, v1::Level::High, urgent, format!("~/dev/p{i}/x"));
            if let Some(r) = l.finding.as_mut() {
                r.rule = Some(rule.to_string());
            }
            l.short_title = short.to_string();
            l
        };
        let f = v1::Findings {
            latest_run_at: Some(CHECKED),
            answered_at: NOW,
            findings: vec![
                of(1, "a", "Three that are not urgent", false),
                of(2, "c", "Two that are not urgent", false),
                of(3, "a", "Three that are not urgent", false),
                of(4, "b", "One that is urgent", true),
                of(5, "a", "Three that are not urgent", false),
                of(6, "c", "Two that are not urgent", false),
            ],
            ..Default::default()
        };
        for screen in [Screen::pipe(), Screen::terminal(80, false)] {
            let text = findings(&f, false, false, &screen);
            let titles: Vec<&str> = text
                .lines()
                .filter(|l| l.starts_with("  ") && !l.starts_with("    "))
                .collect();
            assert_eq!(
                titles,
                [
                    "  One that is urgent   1",
                    "  Three that are not urgent   3",
                    "  Two that are not urgent   2"
                ],
                "{text}"
            );
            // Each title once; under it, its findings only, with no title on their rows.
            for short in ["One that is urgent", "Three that are not urgent"] {
                assert_eq!(text.matches(short).count(), 1, "{text}");
            }
            let rows: Vec<&str> = text.lines().filter(|l| l.starts_with("    f")).collect();
            assert_eq!(rows.len(), 6, "{text}");
            assert!(
                rows[0].starts_with("    f0000000004  \"~/dev/p4/x") && rows[0].ends_with("urgent"),
                "{text}"
            );
            assert!(rows[1].contains("f0000000001") && rows[3].contains("f0000000005"));
        }
        // The room the title took is the place's: a long path keeps more of itself at 80.
        let long = v1::Findings {
            latest_run_at: Some(CHECKED),
            findings: vec![listed(
                1,
                v1::Level::High,
                false,
                format!("{LONG}/package-lock.json"),
            )],
            ..Default::default()
        };
        let text = findings(&long, false, false, &Screen::terminal(80, false));
        let row = text.lines().find(|l| l.starts_with("    f")).unwrap();
        assert!(screen::columns(row) >= 70, "{text}");
    }

    /// A new hook of a group in `folder`, as the core lists it.
    fn hook(
        i: usize,
        group: Option<&str>,
        folder: Option<&str>,
        urgent: bool,
    ) -> v1::ListedFinding {
        v1::ListedFinding {
            group: group.map(str::to_string),
            folder_text: folder.map(str::to_string),
            change: Some(v1::Change::New as i32),
            ..listed(
                i,
                v1::Level::Medium,
                urgent,
                format!("~/dev/shop/.git/hooks/h{i}"),
            )
        }
    }

    fn list_of(findings: Vec<v1::ListedFinding>) -> v1::Findings {
        v1::Findings {
            answered_at: NOW,
            latest_run_at: Some(CHECKED),
            findings,
            ..Default::default()
        }
    }

    /// The lines of a text that hold `id`.
    fn holding<'a>(text: &'a str, id: &str) -> Vec<&'a str> {
        text.lines().filter(|l| l.contains(id)).collect()
    }

    #[test]
    fn a_folded_line_prints_files_same_check_each_id_and_the_seen_command_for_an_open_group() {
        let folder = Some("~/dev/shop");
        let mut list: Vec<v1::ListedFinding> = (0..14)
            .map(|i| hook(i, Some("g1"), folder, false))
            .collect();
        // A group of one is an ordinary row.
        list.push(hook(20, Some("g2"), Some("~/dev/cart"), false));
        let mut f = list_of(list);
        f.journal_seq = 42;
        for screen in screens() {
            let text = visible(&findings(&f, false, false, &screen));
            // The heading counts findings, and says the lines too.
            assert!(
                text.contains("Script git runs by itself changed   15 findings in 2 lines"),
                "{text}"
            );
            // Every id of the open folded group appears twice: once in the id list and once in
            // the `seen` command; the group of one appears once.
            for l in &f.findings[..14] {
                let id = &l.finding.as_ref().unwrap().id;
                assert_eq!(text.matches(id.as_str()).count(), 2, "{id}\n{text}");
            }
            assert_eq!(text.matches("f0000000014").count(), 1, "{text}");
            // The folder ends its line, as a path does; under it come the same-check note, the
            // ids, and the `seen` command (never `expected`).
            let lines: Vec<&str> = text.lines().collect();
            let k = lines
                .iter()
                .position(|l| *l == "    14 files     added  ~/dev/shop")
                .unwrap_or_else(|| panic!("{text}"));
            assert_eq!(
                lines[k + 1],
                "      seen changed in the same check",
                "{text}"
            );
            let under: Vec<&str> = lines[k + 2..]
                .iter()
                .take_while(|l| l.starts_with("      f"))
                .copied()
                .collect();
            let named: Vec<&str> = under
                .iter()
                .flat_map(|l| l.split([',', ' ']))
                .filter(|s| !s.is_empty())
                .collect();
            let ids: Vec<String> = (0..14).map(|i| format!("f{i:010x}")).collect();
            assert_eq!(named, ids, "{text}");
            if !screen.terminal {
                assert_eq!(under.len(), 1, "{text}");
            }
            let cmd_lines: Vec<&str> = lines[k + 2 + under.len()..]
                .iter()
                .take_while(|l| l.starts_with("      "))
                .copied()
                .collect();
            // Pasted into a shell the lines are one command: each but the last ends in the
            // shell's continuation, so no line is a shorter command of its own.
            let (last, wrapped) = cmd_lines.split_last().unwrap_or_else(|| panic!("{text}"));
            assert!(wrapped.iter().all(|l| l.ends_with(" \\")), "{text}");
            assert!(!last.ends_with('\\'), "{text}");
            if let Some(width) = screen.fits() {
                assert!(!wrapped.is_empty(), "{text}");
                assert!(
                    cmd_lines.iter().all(|l| l.chars().count() <= width),
                    "{text}"
                );
            }
            let cmd = cmd_lines
                .iter()
                .map(|l| l.trim().trim_end_matches('\\').trim())
                .collect::<Vec<_>>()
                .join(" ");
            let mut expected_cmd = format!("immunity finding {} seen", ids[0]);
            for id in &ids[1..] {
                expected_cmd.push_str(&format!(" --with {id}"));
            }
            expected_cmd.push_str(" --journal-seq 42");
            assert_eq!(cmd, expected_cmd, "{text}");
            assert!(!cmd.contains("expected"), "{cmd}");
            // The group of one: its own id first on its row, with its own place.
            assert!(
                holding(&text, "f0000000014")[0]
                    .starts_with("    f0000000014  added  \"~/dev/shop/.git/hooks/h20"),
                "{text}"
            );
        }
        // Answered folded rows do not print a `seen` command.
        let answered: Vec<v1::ListedFinding> = (0..2)
            .map(|i| {
                let mut h = hook(i, Some("g1"), folder, false);
                h.finding.as_mut().unwrap().state = v1::FindingState::Seen as i32;
                h
            })
            .collect();
        let text = visible(&findings(&list_of(answered), true, false, &Screen::pipe()));
        assert!(text.contains("seen changed in the same check"), "{text}");
        assert!(!text.contains("--with"), "{text}");
    }

    #[test]
    fn findings_fold_only_by_a_group_key_present_and_equal_and_never_across_urgency_or_state() {
        let folder = Some("~/dev/shop/.git/hooks");
        let mut seen = hook(7, Some("g1"), folder, false);
        if let Some(r) = seen.finding.as_mut() {
            r.state = v1::FindingState::Seen as i32;
        }
        // With the response layer's verdicts, counted, or naming its own finding about it.
        let judged = |i: usize, verdicts: v1::Verdicts| v1::ListedFinding {
            verdicts: Some(verdicts),
            ..hook(i, Some("g1"), folder, false)
        };
        let f = list_of(vec![
            hook(0, Some("g1"), folder, false),
            hook(1, Some("g1"), folder, true),
            hook(2, Some("g1"), folder, false),
            hook(3, Some("g1"), folder, true),
            // The same folder, no key; a key with no folder.
            hook(4, None, folder, false),
            hook(5, None, folder, false),
            hook(6, Some("g3"), None, false),
            hook(8, Some("g3"), None, false),
            seen,
            hook(9, Some("g1"), folder, false),
            judged(
                10,
                v1::Verdicts {
                    total: 1,
                    ..Default::default()
                },
            ),
            judged(
                11,
                v1::Verdicts {
                    verdict_finding: Some(v1::FindingRef::default()),
                    ..Default::default()
                },
            ),
        ]);
        for screen in [Screen::pipe(), Screen::terminal(80, false)] {
            let text = findings(&f, true, false, &screen);
            // The urgent two apart from the others, on a line that says it.
            let urgent = holding(&text, "f0000000001");
            assert_eq!(urgent, holding(&text, "f0000000003"), "{text}");
            let other = holding(&text, "f0000000000");
            assert_eq!(other, holding(&text, "f0000000009"), "{text}");
            assert_ne!(urgent, other, "{text}");
            // The folded line an id is named under.
            let line = |id: &str| {
                let at = text.find(id).unwrap();
                let head = text[..at].rfind("files").unwrap();
                text[text[..head].rfind('\n').unwrap()..]
                    .lines()
                    .nth(1)
                    .unwrap()
            };
            assert!(line("f0000000001").contains("2 files"), "{text}");
            assert!(line("f0000000001").contains("urgent"), "{text}");
            assert!(line("f0000000000").contains("3 files"), "{text}");
            assert!(!line("f0000000000").contains("urgent"), "{text}");
            // The answered one of the group apart from the open ones.
            let row = |id: &str| holding(&text, id)[0].starts_with(&format!("    {id}  "));
            assert!(row("f0000000007"), "{text}");
            // Without a key, without a folder to say, or with a verdict, each its own row.
            for id in [
                "f0000000004",
                "f0000000005",
                "f0000000006",
                "f0000000008",
                "f000000000a",
                "f000000000b",
            ] {
                assert!(row(id), "{text}");
            }
        }
    }

    #[test]
    fn the_coverage_of_a_status_lists_what_is_watched_as_a_table() {
        let mut s = status_of("x");
        if let Some(m) = s.this_mac.as_mut() {
            m.watched.push(v1::WatchedThing {
                what: "events".to_string(),
                count: 35,
                how: "events".to_string(),
            });
        }
        let text = status(&s, &Screen::pipe(), true);
        let lines: Vec<&str> = text.lines().collect();
        let at = lines
            .iter()
            .position(|l| *l == "  Watched")
            .unwrap_or_else(|| panic!("{text}"));
        let words = |l: &str| l.split_whitespace().collect::<Vec<_>>().join(" ");
        assert_eq!(words(lines[at + 1]), "Place How many How often", "{text}");
        assert_eq!(
            words(lines[at + 2]),
            "startup items 1,234,567 hourly",
            "{text}"
        );
        assert_eq!(words(lines[at + 3]), "events 35 as they happen", "{text}");
        // The counts stand to the right, in one column.
        assert_eq!(
            lines[at + 2]
                .find("1,234,567")
                .map(|i| i + "1,234,567".len()),
            lines[at + 3].find("35").map(|i| i + 2),
            "{text}"
        );
        assert!(
            !text.contains("startup items: 1,234,567 (hourly)"),
            "{text}"
        );
    }

    /// A status with nothing found, after a fresh check, on a Mac watched whole by a live
    /// watcher, nothing failed and every download current: the one the green headline is for.
    fn calm_status() -> v1::Status {
        let mut s = status_of("x");
        s.needs_a_look = Some(v1::NeedsALook::default());
        s.last_run = None;
        s.watching = Some(v1::Watcher::default());
        s.event_level = None;
        s.not_covered.clear();
        if let Some(m) = s.this_mac.as_mut() {
            m.fresh = true;
            m.live = true;
            m.state = v1::ThisMacState::Watched as i32;
        }
        if let Some(t) = s.threats.as_mut() {
            t.outcome = v1::FeedOutcome::Unchanged as i32;
        }
        if let Some(c) = s.coverage.as_mut() {
            c.failed = 0;
            c.unreached_total = 0;
            c.unreached.clear();
        }
        s
    }

    /// The fault lines of a text, as a terminal shows them, each with the lines it goes on to.
    fn fault_lines_of(text: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for l in text.lines().map(visible) {
            if l.starts_with("  ! ") {
                out.push(l.trim().to_string());
            } else if l.starts_with("    ")
                && let Some(last) = out.last_mut()
            {
                last.push(' ');
                last.push_str(l.trim());
            }
        }
        out
    }

    /// Both standing (`!`) and passing (`…`) condition lines of the default status of `s` in a pipe.
    fn condition_lines_of(text: &str) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for l in text.lines().map(visible) {
            if l.starts_with("  ! ") || l.starts_with("  … ") {
                out.push(l.trim().to_string());
            } else if l.starts_with("    ")
                && let Some(last) = out.last_mut()
            {
                last.push(' ');
                last.push_str(l.trim());
            }
        }
        out
    }

    fn conditions_in(s: &v1::Status) -> Vec<String> {
        condition_lines_of(&status(s, &Screen::pipe(), false))
    }

    /// The fault lines of the default status of `s` in a pipe.
    fn faults_in(s: &v1::Status) -> Vec<String> {
        fault_lines_of(&status(s, &Screen::pipe(), false))
    }

    #[test]
    fn a_calm_status_is_the_headline_and_how_this_mac_is_watched_and_nothing_else() {
        let mut s = calm_status();
        s.estate.as_mut().unwrap().checkouts = 46;
        let text = status(&s, &Screen::terminal(80, false), false);
        assert_eq!(
            text,
            "✓ Nothing needs a look                                         checked 3 min ago\n  Watching live · this Mac and 46 projects\n"
        );
        // A store that knows no project says this Mac alone.
        s.estate = None;
        assert_eq!(
            status(&s, &Screen::pipe(), false),
            format!(
                "✓ Nothing needs a look   checked {}\n  Watching live · this Mac\n",
                figures::utc(CHECKED)
            )
        );
    }

    #[test]
    fn a_limit_of_this_version_leaves_the_default_text_and_the_headline_calm() {
        // Every cause of a class other than failed, as the core gives it, with the counts of
        // what was read and not read, bundles that do not verify and kinds no reader reads.
        let mut s = calm_status();
        for cause in crate::covered::CAUSES
            .iter()
            .filter(|c| c.class != crate::store::Cause::Failed)
        {
            s.not_covered.push(v1::Uncovered {
                advice: "Do something.".to_string(),
                ..uncovered(
                    cause.id,
                    cause.who,
                    false,
                    &format!("What the cause {} says.", cause.id),
                    &[("example-limit", None)],
                )
            });
        }
        if let Some(c) = s.coverage.as_mut() {
            (c.no_reader, c.not_given) = (9, 7);
        }
        s.integrity.as_mut().unwrap().bundles_not_verifying = 4;
        s.event_level = Some(v1::EventLevel {
            state: v1::CollectorState::NotInstalled as i32,
            ..Default::default()
        });
        let calm = calm_status();
        for screen in screens() {
            assert_eq!(status(&s, &screen, false), status(&calm, &screen, false));
        }
        assert!(
            status(&s, &Screen::pipe(), false).starts_with("✓ Nothing needs a look"),
            "{}",
            status(&s, &Screen::pipe(), false)
        );
        // `--coverage` keeps each of them, under the limits.
        let whole = status(&s, &Screen::pipe(), true);
        assert!(whole.contains("  Limits of this version here\n"), "{whole}");
        assert!(
            whole.contains("What the cause not-understood says"),
            "{whole}"
        );
    }

    #[test]
    fn a_check_that_died_is_passing_with_a_live_watcher_and_standing_without_one() {
        let mut s = calm_status();
        s.last_run = Some(v1::CheckMark {
            id: "run-3".to_string(),
            started_at: NOW - 600,
            finished_at: None,
            ..Default::default()
        });
        let passing = format!(
            "… The check started {} did not finish   immunity run",
            figures::utc(NOW - 600)
        );
        assert_eq!(conditions_in(&s), [passing]);
        assert!(status(&s, &Screen::pipe(), false).starts_with(
            "… Nothing needed a look at the latest check, and Immunity Core is catching up"
        ));
        // Without a live watcher it stands (`!`) and holds the headline in part.
        let mut off = s.clone();
        off.watching = None;
        off.this_mac.as_mut().unwrap().live = false;
        let standing = format!(
            "! The check started {} did not finish   immunity run",
            figures::utc(NOW - 600)
        );
        assert_eq!(faults_in(&off)[0], standing);
        assert!(
            status(&off, &Screen::pipe(), false)
                .starts_with("✓ No finding is open in what was read")
        );
        // While it runs, it has not died: the headline says it is checking now.
        s.running = true;
        assert!(conditions_in(&s).is_empty());
        assert!(
            status(&s, &Screen::terminal(80, false), false)
                .lines()
                .next()
                .unwrap()
                .ends_with("checked 3 min ago · checking now"),
        );
    }

    #[test]
    fn a_status_that_is_not_fresh_says_since_when_and_why_and_is_never_calm() {
        let mut s = calm_status();
        let m = s.this_mac.as_mut().unwrap();
        (m.fresh, m.checked_at) = (false, Some(NOW - 3 * 3600));
        m.stale_reason = Some("the latest full check finished more than 2 hours ago".to_string());
        let text = status(&s, &Screen::terminal(80, false), false);
        assert_eq!(
            text,
            "? Not checked for 3 h\n  The latest full check finished more than 2 hours ago              immunity run\n"
        );
        // With no watcher, or one restarting or starting, the watcher is the reason, said once.
        s.watching = None;
        s.this_mac.as_mut().unwrap().live = false;
        let text = status(&s, &Screen::terminal(80, false), false);
        assert_eq!(
            text,
            "? Not checked for 3 h\n  No watcher runs: changes are seen only at a check you run          immunity on\n"
        );
        s.watcher_restarting_since_at = Some(NOW - 10);
        let text = status(&s, &Screen::terminal(80, false), false);
        assert_eq!(
            text,
            "? Not checked for 3 h\n  The watcher is restarting on a new core\n"
        );
        assert!(!text.contains('✓'));
        // Yellow on a screen with colour.
        assert!(
            status(&s, &Screen::terminal(80, true), false).starts_with("\u{1b}[1;33m? Not checked")
        );
    }

    #[test]
    fn a_watcher_that_does_not_watch_live_is_a_fault_line_with_the_command_that_starts_one() {
        let on = "immunity on";
        let not_running = |change: fn(&mut v1::Status)| {
            let mut s = calm_status();
            s.watching = None;
            s.this_mac.as_mut().unwrap().live = false;
            change(&mut s);
            faults_in(&s)
        };
        assert_eq!(
            not_running(|_| {}),
            [format!(
                "! No watcher runs: changes are seen only at a check you run   {on}"
            )]
        );
        assert_eq!(
            not_running(|s| s.login_job_installed = Some(true)),
            [format!(
                "! The watcher is not running: its login job is in place   {on}"
            )]
        );
        assert_eq!(
            {
                let mut s = calm_status();
                s.watching = None;
                s.this_mac.as_mut().unwrap().live = false;
                s.watcher_restarting_since_at = Some(NOW - 5);
                conditions_in(&s)
            },
            ["… The watcher is restarting on a new core"]
        );
        // Gone after `immunity on`, by something other than `immunity off`.
        assert_eq!(
            not_running(|s| {
                (s.turned_on_at, s.turned_on_latest) = (Some(NOW - 60), Some(true));
                s.login_job_installed = Some(false);
            }),
            [format!(
                "! Immunity Core is off: its job, turned on {}, is gone, and immunity off did not turn it off   {on}",
                figures::utc(NOW - 60)
            )]
        );
        // A watcher that holds the store and has not read yet: passing (`…`).
        let mut s = calm_status();
        s.this_mac.as_mut().unwrap().live = false;
        assert_eq!(
            conditions_in(&s),
            ["… A watcher runs and has not completed its first reading"]
        );
        // Live, as the message says, but no watcher holds the store: not live.
        let mut s = calm_status();
        s.watching = None;
        assert_eq!(faults_in(&s).len(), 1, "{:?}", faults_in(&s));
        // None of them leaves the headline green, and the line is never dim.
        let screen = Screen::terminal(100, true);
        let text = status(&s, &screen, false);
        assert!(text.contains("\u{1b}[33m!\u{1b}[0m"), "{text:?}");
        assert!(!text.contains("\u{1b}[2m!"), "{text:?}");
    }

    #[test]
    fn a_watcher_failure_of_a_full_check_is_passing_and_any_other_stands_with_when_and_what_it_said()
     {
        let mut s = calm_status();
        s.this_mac.as_mut().unwrap().live = false;
        s.watching.as_mut().unwrap().failed = vec![
            v1::WatcherFailure {
                what: crate::watcher::FULL_CHECK.to_string(),
                at: NOW - 3600,
                detail_text: "the store was busy".to_string(),
            },
            v1::WatcherFailure {
                what: crate::watcher::READ.to_string(),
                at: NOW - 120,
                detail_text: format!("could not be read: {LONG}"),
            },
        ];
        assert_eq!(
            conditions_in(&s),
            [
                format!(
                    "… The watcher's latest full check failed {}: \"the store was busy\"   immunity run",
                    figures::utc(NOW - 3600)
                ),
                format!(
                    "! The watcher's latest reading of the watched places failed {}: \"could not be read: {LONG}\"   immunity on",
                    figures::utc(NOW - 120)
                ),
            ]
        );
        // On a terminal what the source said is cut to a line, from its start, and the time is
        // how long ago.
        let text = status(&s, &Screen::terminal(80, false), false);
        let lines = condition_lines_of(&text);
        assert!(
            lines[0].starts_with(
                "… The watcher's latest full check failed 1 h ago: \"the store was busy\""
            ) && lines[0].ends_with("immunity run"),
            "{text}"
        );
        assert!(
            lines[1].starts_with("! ")
                && lines[1].contains("…\"")
                && lines[1].ends_with("immunity on")
                && !text.contains(LONG),
            "{text}"
        );
    }

    #[test]
    fn immunity_off_is_the_off_form_and_never_calm() {
        let mut s = calm_status();
        s.watching = None;
        s.this_mac.as_mut().unwrap().live = false;
        (s.turned_off_at, s.turned_on_latest) = (Some(NOW - 7200), Some(false));
        s.login_job_installed = Some(false);
        let text = status(&s, &Screen::terminal(80, false), false);
        assert_eq!(
            text,
            "○ Immunity Core is off                                        turned off 2 h ago\n  Nothing is watched or checked until it is turned on                immunity on\n"
        );
        // Not fresh as well: still the off form, since being off is why.
        s.this_mac.as_mut().unwrap().fresh = false;
        assert!(status(&s, &Screen::pipe(), false).starts_with("○ Immunity Core is off"));
        // With something to look at, the finding leads and being off is a fault line.
        s.this_mac.as_mut().unwrap().fresh = true;
        s.needs_a_look = Some(v1::NeedsALook {
            total: 1,
            by_rule: vec![group("watched.git-hook", v1::Level::Medium, 1, 0)],
            ..Default::default()
        });
        let text = status(&s, &Screen::pipe(), false);
        assert!(text.starts_with("● 1 thing needs a look"), "{text}");
        assert_eq!(
            fault_lines_of(&text),
            [format!(
                "! Immunity Core is off: turned off {} with immunity off   immunity on",
                figures::utc(NOW - 7200)
            )]
        );
    }

    #[test]
    fn off_never_hides_a_finding_or_a_check_that_runs() {
        let mut s = calm_status();
        s.watching = None;
        s.this_mac.as_mut().unwrap().live = false;
        (s.turned_off_at, s.turned_on_latest) = (Some(NOW - 7200), Some(false));
        s.login_job_installed = Some(false);
        let off = format!(
            "! Immunity Core is off: turned off {} with immunity off   immunity on",
            figures::utc(NOW - 7200)
        );
        // A check running after one finished: what was found leads, checking now, and off is a
        // fault line.
        s.running = true;
        s.last_run = Some(v1::CheckMark {
            id: "run-2".to_string(),
            started_at: NOW - 60,
            ..Default::default()
        });
        let text = status(&s, &Screen::pipe(), false);
        assert!(
            text.starts_with("✓ No finding is open in what was read   checked ")
                && text.lines().next().unwrap().ends_with(" · checking now"),
            "{text}"
        );
        assert_eq!(fault_lines_of(&text), std::slice::from_ref(&off));
        // The first check running: its own form, and off a fault line.
        s.this_mac.as_mut().unwrap().checked_at = None;
        let text = status(&s, &Screen::pipe(), false);
        assert!(text.starts_with("… The first check is running"), "{text}");
        assert!(fault_lines_of(&text).contains(&off), "{text}");
    }

    #[test]
    fn the_terminal_says_the_watchers_one_case_and_a_restart_only_while_no_watcher_holds_the_store()
    {
        // Live, with a watcher on the store, and a restart's time, which one reading never gives
        // together: the watcher on the store is the case (`watcher::case`), as on the pages.
        let mut s = calm_status();
        s.watcher_restarting_since_at = Some(NOW - 30);
        let text = super::status(&s, &Screen::pipe(), false);
        assert!(fault_lines_of(&text).is_empty(), "{text}");
        // With none on the store, the restart is the case: passing (`…`).
        s.this_mac.as_mut().unwrap().live = false;
        s.watching = None;
        let text = status(&s, &Screen::pipe(), false);
        assert_eq!(
            condition_lines_of(&text),
            ["… The watcher is restarting on a new core"],
            "{text}"
        );
    }

    #[test]
    fn nothing_to_look_at_is_said_only_of_a_fresh_answer_that_looked_whatever_the_headline() {
        // The message says calm; its own fields do not hold it up.
        let mut s = calm_status();
        s.headline = v1::Headline::Calm as i32;
        let text = |s: &v1::Status| super::status(s, &Screen::pipe(), false);
        assert!(text(&s).starts_with("✓ Nothing needs a look"));
        s.this_mac.as_mut().unwrap().fresh = false;
        assert!(text(&s).starts_with("? Not checked since "), "{}", text(&s));
        s.this_mac.as_mut().unwrap().checked_at = None;
        assert!(
            text(&s).starts_with("? No check has finished yet"),
            "{}",
            text(&s)
        );
        s.needs_a_look = None;
        assert!(
            text(&s).starts_with("? No run of this build has looked for findings yet"),
            "{}",
            text(&s)
        );
        // No this Mac in the message: no finished check is known.
        let mut s = calm_status();
        s.headline = v1::Headline::InPart as i32;
        s.this_mac = None;
        assert!(
            text(&s).starts_with("? No check has finished yet"),
            "{}",
            text(&s)
        );
    }

    #[test]
    fn an_answer_that_is_not_fresh_is_said_beside_a_finding_with_why_and_the_command_that_fits() {
        let mut s = calm_status();
        s.needs_a_look = Some(v1::NeedsALook {
            total: 1,
            by_rule: vec![group("watched.git-hook", v1::Level::Medium, 1, 0)],
            ..Default::default()
        });
        let m = s.this_mac.as_mut().unwrap();
        m.fresh = false;
        m.stale_reason = Some("the latest full check finished more than 2 hours ago".to_string());
        let text = status(&s, &Screen::pipe(), false);
        assert!(text.starts_with("● 1 thing needs a look"), "{text}");
        assert_eq!(
            fault_lines_of(&text)[0],
            "! This answer is not fresh: the latest full check finished more than 2 hours ago   immunity run"
        );
        // On a page they are the core's words, never set apart as what a source said.
        let faults = crate::pages::band(&s).faults.join("\n");
        assert!(
            faults.contains("not fresh: <span class=\"said\">the latest full check finished more than 2 hours ago</span>"),
            "{faults}"
        );
        // No watcher runs: the command that starts one.
        s.watching = None;
        s.this_mac.as_mut().unwrap().live = false;
        let text = status(&s, &Screen::pipe(), false);
        assert!(
            fault_lines_of(&text)[0].starts_with("! This answer is not fresh: ")
                && fault_lines_of(&text)[0].ends_with("   immunity on"),
            "{text}"
        );
    }

    #[test]
    fn in_part_never_shows_a_bare_check_mark_unless_only_a_limit_the_design_accepts_holds_it() {
        let line = ["! Something was not read in full   immunity status --coverage"];
        let pipe = |s: &v1::Status| super::status(s, &Screen::pipe(), false);
        // This Mac watched in part with nothing else to say it: gets a `reading_failed` condition.
        let mut in_part = calm_status();
        in_part.this_mac.as_mut().unwrap().state = v1::ThisMacState::WatchedInPart as i32;
        let s = crate::headline::headed(in_part);
        assert_eq!(s.headline, v1::Headline::InPart as i32);
        assert!(pipe(&s).starts_with("✓ No finding is open in what was read"));
        assert_eq!(
            fault_lines_of(&pipe(&s)),
            ["! Something on this Mac was not read in full   immunity run"],
            "{}",
            pipe(&s)
        );
        // A reason, or a state of this Mac, this build does not know, with no conditions.
        let mut s = calm_status();
        s.headline = v1::Headline::InPart as i32;
        s.headline_because = vec![99];
        assert_eq!(fault_lines_of(&pipe(&s)), line);
        s.headline_because = vec![v1::HeadlineBecause::ThisMac as i32];
        s.this_mac.as_mut().unwrap().state = 99;
        assert_eq!(fault_lines_of(&pipe(&s)), line);
        // Readings counted as failed and machines not reached with no fault that names them, as
        // the core heads it: in part, with a `reading_failed` condition.
        let mut s = calm_status();
        let c = s.coverage.as_mut().unwrap();
        (c.failed, c.unreached_total) = (3, 2);
        let s = crate::headline::headed(s);
        assert_eq!(s.headline, v1::Headline::InPart as i32);
        assert_eq!(
            fault_lines_of(&pipe(&s)),
            ["! A reading failed at the last check   immunity run"],
            "{}",
            pipe(&s)
        );
        // Deleted unread as well as by the cap: said as a passing `events_lost_since_check` line.
        let mut s = calm_status();
        let span = Some(v1::Span {
            since_check: 1,
            last_day: 1,
        });
        s.event_level = Some(v1::EventLevel {
            state: v1::CollectorState::Running as i32,
            files_removed_by_cap: span,
            files_removed_unread: span,
            ..Default::default()
        });
        let s = crate::headline::headed(s);
        assert_eq!(s.headline, v1::Headline::CatchingUp as i32);
        assert_eq!(
            condition_lines_of(&pipe(&s)),
            [
                "… 1 file of the event log was deleted before it was read since the latest check   immunity run"
            ]
        );
    }

    #[test]
    fn an_answer_in_part_with_no_fault_line_says_something_was_not_read_in_full_and_a_fault_says_itself()
     {
        // No limit holds an answer in part, so every reason with no line of its own, a reason
        // this build does not know among them, is said by the one line; a fault says itself.
        use v1::HeadlineBecause as B;
        let line =
            vec!["! Something was not read in full   immunity status --coverage".to_string()];
        let status = |because: &[i32]| {
            let mut s = calm_status();
            s.headline = v1::Headline::InPart as i32;
            s.headline_because = because.to_vec();
            s
        };
        let (m, w) = (B::ThisMac as i32, B::Watcher as i32);
        for (case, s) in [
            ("this Mac", status(&[m])),
            ("a reason repeated", status(&[m, m])),
            ("an unknown reason", status(&[m, 99])),
            ("another reason", status(&[m, w])),
            ("no reason", status(&[])),
        ] {
            let text = super::status(&s, &Screen::pipe(), false);
            assert!(
                text.starts_with("✓ No finding is open in what was read"),
                "{case}\n{text}"
            );
            assert_eq!(fault_lines_of(&text), line, "{case}\n{text}");
        }
        let mut s = status(&[m, B::NotCovered as i32]);
        s.not_covered.push(v1::Uncovered {
            scope: "this_mac".to_string(),
            ..uncovered(
                "not-permitted",
                "you",
                false,
                "1 file could not be opened.",
                &[("~/a", None)],
            )
        });
        let s = crate::headline::headed(s);
        assert_eq!(
            condition_lines_of(&super::status(&s, &Screen::pipe(), false)),
            [r#"! Could not read: "~/a"   immunity run"#]
        );
        // A cause nobody can act on stands (`!`) with no command and no fallback line.
        let mut s = status(&[m, B::NotCovered as i32]);
        s.not_covered.push(v1::Uncovered {
            scope: "this_mac".to_string(),
            ..uncovered(
                "could-not-read",
                "nothing",
                false,
                "1 thing could not be read.",
                &[("~/a", None)],
            )
        });
        let s = crate::headline::headed(s);
        assert_eq!(s.headline, v1::Headline::InPart as i32);
        assert_eq!(
            condition_lines_of(&super::status(&s, &Screen::pipe(), false)),
            [r#"! Could not read: "~/a""#]
        );
    }

    #[test]
    fn a_finding_is_a_finding_however_the_message_counts_it() {
        let mut one = listed(3, v1::Level::Medium, false, "~/dev/site".to_string());
        if let Some(r) = one.finding.as_mut() {
            r.rule = Some("watched.git-hook".to_string());
        }
        let items = v1::NeedsALook {
            items: vec![v1::LookFinding {
                finding: Some(one),
                ..Default::default()
            }],
            ..Default::default()
        };
        let rules = v1::NeedsALook {
            by_rule: vec![group("watched.git-hook", v1::Level::Medium, 1, 0)],
            ..Default::default()
        };
        // Counted as none, but listed by item or by rule, in a message that says calm.
        for (case, n) in [("an item", items), ("a rule", rules)] {
            let mut s = calm_status();
            s.headline = v1::Headline::Calm as i32;
            s.needs_a_look = Some(n);
            let text = super::status(&s, &Screen::pipe(), false);
            assert!(text.starts_with("● 1 thing needs a look"), "{case}\n{text}");
            assert!(!text.contains('✓'), "{case}\n{text}");
            // The run says the same, so what it first saw never follows a ✓.
            let ran = crate::after_run::run(&s, &Screen::pipe());
            assert!(ran.starts_with("● 1 thing needs a look"), "{case}\n{ran}");
        }
    }

    #[test]
    fn a_cause_that_names_what_failed_without_reasons_still_names_it() {
        let mut s = calm_status();
        s.not_covered.push(v1::Uncovered {
            scope: "servers".to_string(),
            count: 3,
            ..uncovered(
                "servers-not-checked",
                "you",
                false,
                "3 of your servers were not checked last time.",
                &[("staging-api", None), ("db-2", None)],
            )
        });
        assert_eq!(
            faults_in(&s),
            [
                "! 3 of your servers were not checked last time: \"staging-api\"; \"db-2\", and 1 more   immunity run"
            ]
        );
    }

    #[test]
    fn an_event_level_that_records_nothing_is_a_fault_line_said_once() {
        let level = |state: v1::CollectorState, words: &str| v1::EventLevel {
            state: state as i32,
            said_text: Some("eslogger: Not permitted".to_string()),
            in_words: Some(v1::EventLevelWords {
                state: words.to_string(),
                ..Default::default()
            }),
            ..Default::default()
        };
        for (state, words) in [
            (v1::CollectorState::Refused, "refused by macOS"),
            (v1::CollectorState::Failing, "stopped by an error"),
            (v1::CollectorState::Silent, "silent"),
            (v1::CollectorState::Failed, "cannot be read"),
            (v1::CollectorState::Unspecified, ""),
        ] {
            let mut s = calm_status();
            s.event_level = Some(level(state, words));
            let words = if words.is_empty() {
                "not running"
            } else {
                words
            };
            assert_eq!(
                faults_in(&s),
                [format!(
                    "! Events are not seen; event level: {words}: \"eslogger: Not permitted\""
                )]
            );
        }
        // As the core gives it, with its cause: the cause's words and advice, and the level's
        // own line is not said again.
        let mut s = calm_status();
        s.event_level = Some(level(v1::CollectorState::Refused, "refused by macOS"));
        s.not_covered.push(v1::Uncovered {
            advice: "Open System Settings and turn on eslogger.".to_string(),
            value_text: Some("eslogger: Not permitted".to_string()),
            ..uncovered(
                "eslogger-refused",
                "you",
                false,
                "Events are not seen: macOS refuses eslogger Full Disk Access.",
                &[],
            )
        });
        assert_eq!(
            faults_in(&s),
            [
                r#"! Events are not seen: macOS refuses eslogger Full Disk Access: "eslogger: Not permitted" Open System Settings and turn on eslogger."#
            ]
        );
        // Not installed is a limit and says nothing.
        let mut s = calm_status();
        s.event_level = Some(level(v1::CollectorState::NotInstalled, "not installed"));
        assert!(faults_in(&s).is_empty());
    }

    #[test]
    fn events_lost_since_the_latest_check_stand_when_earlier_losses_lie_in_the_day_and_pass_otherwise()
     {
        let span = |since_check: u64, last_day: u64| {
            Some(v1::Span {
                since_check,
                last_day,
            })
        };
        let running = v1::EventLevel {
            state: v1::CollectorState::Running as i32,
            ..Default::default()
        };
        let mut s = calm_status();
        s.event_level = Some(v1::EventLevel {
            lost: span(3, 9),
            unknown_losses: span(1, 4),
            unreadable_lines: span(1_234_567, 1_234_567),
            files_removed_unread: span(2, 2),
            files_removed_by_cap: span(5, 5),
            file_events: Some(v1::FileEvents {
                collected: true,
                lost: span(4, 4),
                unreadable_events: span(1, 1),
                unknown_losses: span(2, 2),
                ..Default::default()
            }),
            ..running.clone()
        });
        // Earlier losses in the last day (`lost` 9 > 3, `unknown_losses` 4 > 1): standing with no
        // command.
        assert_eq!(
            conditions_in(&s),
            ["! 3 program starts were missed since the latest check; \
                 The collector restarted once since the latest check, and program starts in those moments were not seen; \
                 1,234,567 lines of the event log could not be read since the latest check; \
                 2 files of the event log were deleted before they were read since the latest check; \
                 5 file events were missed since the latest check; \
                 The numbering of file events started again twice since the latest check"]
        );
        // Losses of the last day that a finished check has covered, a line that could not be
        // read among them, files the cap deleted once they were read, and file events not
        // collected say nothing.
        s.event_level = Some(v1::EventLevel {
            lost: span(0, 9),
            unreadable_lines: span(0, 1),
            files_removed_by_cap: span(5, 5),
            file_events: Some(v1::FileEvents {
                collected: false,
                lost: span(4, 4),
                ..Default::default()
            }),
            ..running
        });
        assert!(conditions_in(&s).is_empty(), "{:?}", conditions_in(&s));
        // A line read since the latest check beside an earlier program-start loss stands with no
        // command.
        if let Some(l) = s.event_level.as_mut() {
            l.unreadable_lines = span(1, 1);
        }
        assert_eq!(
            conditions_in(&s),
            ["! 1 line of the event log could not be read since the latest check"]
        );
        // With no loss of the last day before the latest check, it passes with `immunity run`.
        if let Some(l) = s.event_level.as_mut() {
            l.lost = None;
        }
        assert_eq!(
            conditions_in(&s),
            ["… 1 line of the event log could not be read since the latest check   immunity run"]
        );
    }

    #[test]
    fn every_cause_with_fault_stands_with_no_command_when_nobody_can_act_and_a_limit_never_does() {
        let screen = Screen::terminal(400, true);
        // Every cause the core can raise, alone in that status, a fault and a limit, whatever its
        // class, and a class this build does not know, or none.
        let later = |class| v1::Uncovered {
            id: "a-cause-of-a-later-core".to_string(),
            who: "nothing".to_string(),
            class,
            title: "What the cause a-cause-of-a-later-core says.".to_string(),
            ..Default::default()
        };
        let causes = crate::covered::CAUSES.iter().map(|cause| v1::Uncovered {
            scope: cause.scope.to_string(),
            ..uncovered(
                cause.id,
                cause.who,
                false,
                &format!("What the cause {} says.", cause.id),
                &[],
            )
        });
        for u in causes.chain([later(0), later(99)]) {
            let can_act = u.who == crate::covered::YOU;
            for fault in [true, false] {
                let mut s = calm_status();
                s.not_covered.push(v1::Uncovered { fault, ..u.clone() });
                let lines = conditions_in(&s);
                match (fault, can_act) {
                    (true, true) => assert_eq!(
                        lines,
                        [format!("! {}   immunity run", unstopped(&u.title))],
                        "{}",
                        u.id
                    ),
                    (true, false) => {
                        assert_eq!(lines, [format!("! {}", unstopped(&u.title))], "{}", u.id)
                    }
                    (false, _) => assert!(lines.is_empty(), "{}: {lines:?}", u.id),
                }
                // Every fault cause stands and holds the headline in part; a limit leaves it calm.
                let head = match fault {
                    true => "\u{1b}[1;33m✓ No finding is open in what was read",
                    false => "\u{1b}[1;32m✓ Nothing needs a look",
                };
                assert!(status(&s, &screen, false).starts_with(head), "{}", u.id);
                // In the full account a fault is red and a limit is not.
                let red = screen.paint(RED, &escaped::shown(unstopped(&u.title)));
                assert_eq!(status(&s, &screen, true).contains(&red), fault, "{}", u.id);
            }
        }
    }

    #[test]
    fn a_failed_reading_of_this_mac_names_what_could_not_be_read_and_what_the_person_can_do() {
        let mut s = calm_status();
        let one = v1::Uncovered {
            scope: "this_mac".to_string(),
            count: 1,
            advice: "If they are yours, make them readable again.".to_string(),
            ..uncovered(
                "not-permitted",
                "you",
                false,
                "1 file could not be opened because of its permissions.",
                &[(
                    "~/Library/LaunchAgents/com.example.sync.plist",
                    Some("Permission denied"),
                )],
            )
        };
        let many = v1::Uncovered {
            scope: "this_mac".to_string(),
            count: 1_234_567,
            advice: "Nothing to do for now.".to_string(),
            ..uncovered(
                "could-not-read",
                "nothing",
                false,
                "1,234,567 things could not be read at the last check.",
                &[("~/a, b", None), ("~/.zshrc", None)],
            )
        };
        s.not_covered = vec![one, many];
        assert_eq!(
            conditions_in(&s),
            [
                r#"! Could not read: "~/Library/LaunchAgents/com.example.sync.plist": "Permission denied" If they are yours, make them readable again."#,
                // A name holding ", " never passes for two; only the person's own advice is said.
                r#"! Could not read: "~/a, b", "~/.zshrc", and 1,234,565 more"#,
            ]
        );
        // Where a source said why of one, each name has what its source said after it.
        s.not_covered[1].examples[1].reason_text = Some("Is a directory".to_string());
        assert_eq!(
            conditions_in(&s)[1],
            r#"! Could not read: "~/a, b"; "~/.zshrc": "Is a directory", and 1,234,565 more"#
        );
        // On a terminal a long path is cut in its middle, and the count of the rest is whole.
        s.not_covered[1].examples_text = vec![format!("{LONG}/poetry.lock")];
        s.not_covered[1].examples.clear();
        let text = status(&s, &Screen::terminal(60, false), false);
        let line = &condition_lines_of(&text)[1];
        assert!(
            line.starts_with("! ")
                && line.contains(".lock\", and 1,234,566 more")
                && !line.contains("immunity run"),
            "{text}"
        );
    }

    #[test]
    fn a_failed_download_stands_with_no_command_only_while_its_data_is_not_current() {
        let mut s = calm_status();
        assert!(conditions_in(&s).is_empty());
        let feed =
            |ecosystem: &str, outcome: v1::FeedOutcome, read_at: Option<i64>| v1::FeedState {
                source: format!("osv-{ecosystem}"),
                ecosystem: ecosystem.to_string(),
                outcome: outcome as i32,
                read_at,
                matched: true,
                ..Default::default()
            };
        let fresh = |source: &str, current: bool| v1::FeedFreshness {
            source: source.to_string(),
            current,
            ..Default::default()
        };
        // npm's data could not be downloaded and what was read before is current, as the core
        // judges it: silent, and so is the catalogue's failed download, which the core tells
        // only by its cause.
        let feeds = &mut s.vulnerability_data.as_mut().unwrap().feeds;
        feeds.push(feed("npm", v1::FeedOutcome::Failed, Some(CHECKED - 3600)));
        let freshness = &mut s.vulnerabilities.as_mut().unwrap().feeds;
        freshness.push(fresh("osv-npm", true));
        s.threats.as_mut().unwrap().outcome = v1::FeedOutcome::Failed as i32;
        assert!(conditions_in(&s).is_empty(), "{:?}", conditions_in(&s));
        // A feed whose data is not current stands with no command, judged by its own freshness
        // alone, and holds the headline in part, never calm or catching up.
        let feeds = &mut s.vulnerability_data.as_mut().unwrap().feeds;
        feeds.push(feed("PyPI", v1::FeedOutcome::Failed, Some(CHECKED - 3600)));
        let freshness = &mut s.vulnerabilities.as_mut().unwrap().feeds;
        freshness.push(fresh("osv-PyPI", false));
        assert_eq!(
            conditions_in(&s),
            [
                "! OSV data for PyPI not downloaded at the last check, the data read before is not current"
            ]
        );
        assert!(
            status(&s, &Screen::pipe(), false).starts_with("✓ No finding is open in what was read")
        );
        // Once npm's data is not current, its download stands too. So does a feed the status gives
        // no freshness for, here one never read; an outcome this build does not know is a failure.
        s.vulnerabilities.as_mut().unwrap().feeds[0].current = false;
        let feeds = &mut s.vulnerability_data.as_mut().unwrap().feeds;
        feeds.push(feed("crates.io", v1::FeedOutcome::Unspecified, None));
        assert_eq!(
            conditions_in(&s),
            [
                "! OSV data for npm, PyPI not downloaded at the last check, the data read before is not current",
                "! OSV data for crates.io not downloaded, nothing of it is known yet",
            ]
        );
        // As the core gives them, with the causes that say the same: each said once.
        s.not_covered.push(uncovered(
            "vulnerability-list-not-downloaded",
            "nothing",
            false,
            "The list of vulnerabilities attackers are using could not be downloaded since the first check.",
            &[],
        ));
        s.not_covered.push(uncovered(
            "vulnerability-data-old",
            "nothing",
            false,
            "The list of known vulnerabilities could not be updated since the first check.",
            &[],
        ));
        assert_eq!(
            conditions_in(&s),
            [
                "! The list of vulnerabilities attackers are using could not be downloaded since the first check",
                "! The list of known vulnerabilities could not be updated since the first check",
                "! OSV data for npm, PyPI not downloaded at the last check, the data read before is not current",
            ]
        );
        // What was read whole, or never asked for, is no failure.
        let mut s = calm_status();
        let feeds = &mut s.vulnerability_data.as_mut().unwrap().feeds;
        feeds.push(feed("PyPI", v1::FeedOutcome::NeverRead, None));
        assert!(conditions_in(&s).is_empty());
    }

    #[test]
    fn each_headline_has_its_glyph_and_only_calm_says_nothing_needs_a_look_in_green() {
        let screen = Screen::terminal(80, true);
        let first = |s: &v1::Status| {
            status(s, &screen, false)
                .lines()
                .next()
                .unwrap()
                .to_string()
        };
        assert!(first(&calm_status()).starts_with("\u{1b}[1;32m✓ Nothing needs a look\u{1b}[0m"));
        // Catching up: `…` with no colour of alarm, and never calm's words.
        let mut s = calm_status();
        s.this_mac.as_mut().unwrap().live = false;
        assert_eq!(
            crate::headline::headed(s.clone()).headline,
            v1::Headline::CatchingUp as i32
        );
        assert!(
            first(&s).starts_with(
                "\u{1b}[1m… Nothing needed a look at the latest check, and Immunity Core is catching up\u{1b}[0m"
            ),
            "{}",
            first(&s)
        );
        assert!(!status(&s, &screen, false).contains("Nothing needs a look"));
        // In part: the claim is only of what was read, in yellow, and never calm's words.
        let mut s = calm_status();
        s.coverage.as_mut().unwrap().unreached_total = 1;
        assert_eq!(
            crate::headline::headed(s.clone()).headline,
            v1::Headline::InPart as i32
        );
        assert!(
            first(&s).starts_with("\u{1b}[1;33m✓ No finding is open in what was read\u{1b}[0m"),
            "{}",
            first(&s)
        );
        assert!(!status(&s, &screen, false).contains("Nothing needs a look"));
        // Something to look at: red when some of it is urgent, yellow when none is.
        let mut s = calm_status();
        s.needs_a_look = Some(v1::NeedsALook {
            total: 4,
            urgent_total: 1,
            by_rule: vec![group("watched.git-hook", v1::Level::Medium, 4, 1)],
            ..Default::default()
        });
        assert!(
            first(&s).starts_with("\u{1b}[1;31m● 4 things need a look · 1 urgent\u{1b}[0m"),
            "{}",
            first(&s)
        );
        let n = s.needs_a_look.as_mut().unwrap();
        (n.urgent_total, n.by_rule[0].urgent) = (0, 0);
        assert!(first(&s).starts_with("\u{1b}[1;33m● 4 things need a look\u{1b}[0m"));
        // Not known: never calm.
        let mut s = calm_status();
        s.this_mac.as_mut().unwrap().state = v1::ThisMacState::Unspecified as i32;
        assert!(first(&s).starts_with("\u{1b}[1;33m? Whether this Mac is watched is not known"));
        s.needs_a_look = None;
        let unknown = status(&s, &Screen::pipe(), false);
        assert!(
            unknown.starts_with("? No run of this build has looked for findings yet\n  Check this Mac now   immunity run\n"),
            "{unknown}"
        );
    }

    #[test]
    fn what_needs_a_look_is_listed_by_every_rule_with_the_command_that_shows_it() {
        let mut s = calm_status();
        let mut hook = listed(7, v1::Level::Critical, true, "~/dev/site".to_string());
        hook.package_text = Some("left-pad".to_string());
        hook.releases_text = vec!["1.0.7".to_string()];
        hook.short_title = "Malicious package in a project".to_string();
        hook.where_text = "~/dev/site/package-lock.json#node_modules/left-pad".to_string();
        if let Some(r) = hook.finding.as_mut() {
            r.rule = Some("lockfiles.malicious-package".to_string());
        }
        let mut by_rule = vec![v1::RuleCount {
            short_title: "Malicious package in a project".to_string(),
            ..group("lockfiles.malicious-package", v1::Level::Critical, 1, 1)
        }];
        // Nine rules more, none left out for a number.
        for i in 0..9 {
            by_rule.push(group(&format!("rule.{i}"), v1::Level::Medium, 2 + i, i % 2));
        }
        s.needs_a_look = Some(v1::NeedsALook {
            items: vec![v1::LookFinding {
                finding: Some(hook),
                ..Default::default()
            }],
            total: 1 + (0..9).map(|i| 2 + i).sum::<u64>(),
            urgent_total: 5,
            by_rule,
            ..Default::default()
        });
        let text = status(&s, &Screen::pipe(), false);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[0],
            format!(
                "● 55 things need a look · 5 urgent   checked {}",
                figures::utc(CHECKED)
            )
        );
        assert_eq!(
            lines[1],
            r#"  critical  Malicious package in a project: "left-pad" "1.0.7" in "~/dev/site""#
        );
        assert_eq!(
            lines[2],
            "            urgent   immunity finding f0000000007"
        );
        assert_eq!(lines[3], "  medium    Short title of rule.0");
        assert_eq!(lines[4], "            2 findings   immunity findings");
        assert_eq!(
            lines[6],
            "            3 findings, 1 urgent   immunity findings"
        );
        assert_eq!(lines[19], "  medium    Short title of rule.8");
        assert_eq!(lines[20], "            10 findings   immunity findings");
        assert_eq!(
            lines[21],
            "  Watching live · this Mac and 1,234,567 projects"
        );
        // A rule of one finding that the message does not list is counted like the others.
        s.needs_a_look.as_mut().unwrap().items.clear();
        let text = status(&s, &Screen::pipe(), false);
        assert_eq!(
            text.lines().nth(2),
            Some("            1 finding, urgent   immunity findings")
        );
        assert_eq!(
            text.lines().nth(1),
            Some("  critical  Malicious package in a project")
        );
    }

    #[test]
    fn a_running_first_check_says_when_it_started_and_its_stage_and_never_that_nothing_needed_a_look()
     {
        let mut s = calm_status();
        s.running = true;
        s.last_run = Some(v1::CheckMark {
            id: "run-1".to_string(),
            started_at: NOW - 120,
            finished_at: None,
            ..Default::default()
        });
        s.last_finished_run = None;
        s.this_mac.as_mut().unwrap().checked_at = None;
        s.check_stage = Some(v1::CheckStage::Lockfiles as i32);
        s.check_stage_started_at = Some(NOW - 40);
        for text in [
            status(&s, &Screen::terminal(80, false), false),
            ran(&s, &Screen::terminal(80, false)),
        ] {
            assert!(
                text.starts_with("… The first check is running                                   started 2 min ago\n  Reading lockfiles for less than a minute\n"),
                "{text}"
            );
            assert!(!text.to_lowercase().contains("nothing need") && !text.contains('✓'));
        }
        // A stage this build cannot name, or one without its time, is no stage.
        for (stage, at) in [
            (Some(99), Some(NOW - 40)),
            (Some(0), Some(NOW - 40)),
            (Some(4), None),
        ] {
            (s.check_stage, s.check_stage_started_at) = (stage, at);
            let text = status(&s, &Screen::pipe(), false);
            assert_eq!(text.lines().count(), 1, "{text}");
        }
        // None running and none finished: what to run.
        s.running = false;
        s.last_run = None;
        let text = status(&s, &Screen::terminal(80, true), false);
        assert!(
            text.starts_with(
                "\u{1b}[1;33m? No check has finished yet\u{1b}[0m\n  Check this Mac now"
            ),
            "{text:?}"
        );
        assert!(text.contains("\u{1b}[36mimmunity run\u{1b}[0m"));
    }

    #[test]
    fn a_command_that_does_not_fit_beside_its_line_goes_on_the_next_line_set_to_the_right() {
        let mut s = calm_status();
        s.last_run = Some(v1::CheckMark {
            started_at: NOW - 600,
            ..Default::default()
        });
        // Its last line ends where the screen does, whatever the width.
        for width in [40, 50, 60, 80, 100] {
            let text = status(&s, &Screen::terminal(width, false), false);
            let line = text.lines().find(|l| l.contains("immunity run")).unwrap();
            assert_eq!(screen::columns(line), width, "{width}\n{text}");
        }
        // At 50 columns the words take 47 of them: the command goes under them, to the right.
        let narrow = status(&s, &Screen::terminal(50, false), false);
        assert!(
            narrow.ends_with(&format!(
                "  … The check started 10 min ago did not finish\n{}immunity run\n",
                " ".repeat(38)
            )),
            "{narrow}"
        );
        // In a pipe the command follows the line.
        assert!(status(&s, &Screen::pipe(), false).contains(" did not finish   immunity run\n"));
    }

    #[test]
    fn the_default_text_never_says_coverage_reading_store_or_estate_but_in_what_a_source_said() {
        let mut s = status_of("x");
        s.not_covered.retain(|u| u.fault);
        for screen in screens() {
            let text = visible(&status(&s, &screen, false)).to_lowercase();
            for word in ["coverage", "reading", "store", "estate"] {
                // The source texts here that hold a word of them: a watcher's failure, and why the
                // answer is not fresh, given as the message gives it.
                let said = text
                    .replace("the watcher's latest write to the store failed", "")
                    .replace("no full check has finished on this store", "");
                assert!(!said.contains(word), "{word}\n{text}");
            }
        }
    }

    #[test]
    fn the_json_of_a_status_with_faults_and_limits_is_unchanged_by_what_its_text_leaves_out() {
        let s = crate::headline::headed(v1::Status {
            answered_at: NOW,
            needs_a_look: Some(v1::NeedsALook::default()),
            this_mac: Some(v1::ThisMac {
                state: v1::ThisMacState::Watched as i32,
                live: true,
                checked_at: Some(CHECKED),
                fresh: true,
                ..Default::default()
            }),
            watching: Some(v1::Watcher {
                failed: vec![v1::WatcherFailure {
                    what: crate::watcher::READ.to_string(),
                    at: CHECKED,
                    detail_text: "busy".to_string(),
                }],
                ..Default::default()
            }),
            not_covered: vec![
                uncovered(
                    "could-not-read",
                    "nothing",
                    false,
                    "1 thing.",
                    &[("~/a", None)],
                ),
                uncovered(
                    "not-understood",
                    "nothing",
                    false,
                    "Some files.",
                    &[("x.lock", None)],
                ),
            ],
            ..Default::default()
        });
        let before = serde_json::to_string(&s).unwrap();
        let _ = status(&s, &Screen::terminal(80, true), false);
        let _ = status(&s, &Screen::pipe(), true);
        let _ = ran(&s, &Screen::pipe());
        assert_eq!(serde_json::to_string(&s).unwrap(), before);
        assert_eq!(before, JSON_GOLDEN);
    }

    #[test]
    fn when_grouped_and_finding_counts_are_equal_status_and_run_show_one_number_and_both_when_they_differ()
     {
        let mut s = calm_status();
        s.needs_a_look = Some(v1::NeedsALook {
            total: 2,
            urgent_total: 0,
            grouped_total: Some(2),
            urgent_grouped_total: Some(0),
            by_rule: vec![group("watched.git-hook", v1::Level::Medium, 2, 0)],
            ..Default::default()
        });
        // Equal counts: one number, exactly as before.
        let equal_status = status(&s, &Screen::pipe(), false);
        assert!(
            equal_status.starts_with("● 2 things need a look   checked "),
            "{equal_status}"
        );
        assert!(!equal_status.contains("(2 findings)"), "{equal_status}");
        let equal_cov = status(&s, &Screen::pipe(), true);
        let cov_line = |text: &str| {
            text.lines()
                .find_map(|l| l.trim_start().strip_prefix("Needs a look"))
                .map(str::trim)
                .unwrap_or_default()
                .to_string()
        };
        assert_eq!(
            cov_line(&equal_cov),
            "2 things need a look, none urgent",
            "{equal_cov}"
        );
        let equal_run = ran(&s, &Screen::pipe());
        assert!(
            equal_run.starts_with("● 2 things need a look"),
            "{equal_run}"
        );
        assert!(!equal_run.contains("(2 findings)"), "{equal_run}");
        // Measured case: 2 to look at, 18 findings.
        s.needs_a_look = Some(v1::NeedsALook {
            total: 18,
            urgent_total: 0,
            grouped_total: Some(2),
            urgent_grouped_total: Some(0),
            by_rule: vec![
                group("watched.git-hook", v1::Level::Medium, 17, 0),
                group("autorun.package-install", v1::Level::Medium, 1, 0),
            ],
            ..Default::default()
        });
        let grouped_status = status(&s, &Screen::pipe(), false);
        assert!(
            grouped_status.starts_with("● 2 things need a look (18 findings)   checked "),
            "{grouped_status}"
        );
        let grouped_cov = status(&s, &Screen::pipe(), true);
        assert_eq!(
            cov_line(&grouped_cov),
            "2 things need a look (18 findings), none urgent",
            "{grouped_cov}"
        );
        let grouped_run = ran(&s, &Screen::pipe());
        assert!(
            grouped_run.starts_with("● 2 things need a look (18 findings)"),
            "{grouped_run}"
        );
        // Urgent count grouped too.
        s.needs_a_look = Some(v1::NeedsALook {
            total: 20,
            urgent_total: 3,
            grouped_total: Some(2),
            urgent_grouped_total: Some(1),
            by_rule: vec![group("watched.git-hook", v1::Level::High, 20, 3)],
            ..Default::default()
        });
        let urgent_status = status(&s, &Screen::pipe(), false);
        assert!(
            urgent_status
                .starts_with("● 2 things need a look (20 findings) · 1 urgent (3 findings)"),
            "{urgent_status}"
        );
        let urgent_cov = status(&s, &Screen::pipe(), true);
        assert_eq!(
            cov_line(&urgent_cov),
            "2 things need a look (20 findings), 1 urgent (3 findings)",
            "{urgent_cov}"
        );
        // Equal urgent counts show one urgent number without parenthesis in both status and --coverage.
        s.needs_a_look = Some(v1::NeedsALook {
            total: 19,
            urgent_total: 2,
            grouped_total: Some(3),
            urgent_grouped_total: Some(2),
            by_rule: vec![group("watched.git-hook", v1::Level::High, 19, 2)],
            ..Default::default()
        });
        assert!(
            status(&s, &Screen::pipe(), false)
                .starts_with("● 3 things need a look (19 findings) · 2 urgent   checked ")
        );
        assert_eq!(
            cov_line(&status(&s, &Screen::pipe(), true)),
            "3 things need a look (19 findings), 2 urgent"
        );
    }

    #[test]
    fn findings_text_says_when_a_project_is_gone_and_keeps_lines_within_width() {
        let mut gone = listed(
            1,
            v1::Level::High,
            true,
            "~/dev/old/package.json#/scripts/postinstall".to_string(),
        );
        gone.finding.as_mut().unwrap().rule = Some("autorun.package-install".to_string());
        gone.short_title = "Project package install script or hook".to_string();
        gone.project_text = Some("checkout:machine:mac/dev/old".to_string());
        gone.no_longer_found = Some(v1::NoLongerFound::ProjectGone as i32);
        gone.no_longer_found_at = Some(CHECKED);

        let mut hook_a = listed(
            2,
            v1::Level::Medium,
            false,
            "~/dev/old/.git/hooks/pre-commit".to_string(),
        );
        hook_a.group = Some("ggone".to_string());
        hook_a.folder_text = Some("~/dev/old".to_string());
        hook_a.project_text = Some("checkout:machine:mac/dev/old".to_string());
        hook_a.no_longer_found = Some(v1::NoLongerFound::ProjectGone as i32);
        let mut hook_b = hook_a.clone();
        hook_b.finding.as_mut().unwrap().id = "f0000000003".to_string();
        hook_b.where_text = "~/dev/old/.git/hooks/post-checkout".to_string();

        let mut present = listed(
            4,
            v1::Level::High,
            false,
            "~/dev/keep/package.json#/scripts/postinstall".to_string(),
        );
        present.finding.as_mut().unwrap().rule = Some("autorun.package-install".to_string());
        present.short_title = "Project package install script or hook".to_string();
        present.project_text = Some("checkout:machine:mac/dev/keep".to_string());

        let mut other_why = listed(
            5,
            v1::Level::High,
            false,
            "~/dev/keep/package-lock.json".to_string(),
        );
        other_why.finding.as_mut().unwrap().rule = Some("autorun.package-install".to_string());
        other_why.short_title = "Project package install script or hook".to_string();
        other_why.project_text = Some("checkout:machine:mac/dev/keep".to_string());
        other_why.no_longer_found = Some(v1::NoLongerFound::NotDeclared as i32);

        let list = v1::Findings {
            answered_at: NOW,
            latest_run_at: Some(CHECKED),
            findings: vec![gone, hook_a, hook_b, present.clone(), other_why],
            ..Default::default()
        };
        let pipe = findings(&list, false, false, &Screen::pipe());
        let line = |needle: &str| {
            pipe.lines()
                .find(|l| l.contains(needle))
                .unwrap_or_else(|| panic!("no line with {needle}:\n{pipe}"))
        };
        assert!(
            line("dev/old/package.json").contains("project deleted"),
            "{pipe}"
        );
        assert!(line("2 files").contains("project deleted"), "{pipe}");
        assert!(
            !line("dev/keep/package.json").contains("project deleted"),
            "{pipe}"
        );
        assert!(
            !line("dev/keep/package-lock.json").contains("project deleted"),
            "{pipe}"
        );
        // On a terminal, every line stays within the screen width, and `project deleted` is told
        // whole when it fits (50 columns here) or left out completely when narrower, never cut.
        for width in [40, 49, 50, 60, 80, 120] {
            let text = findings(&list, false, false, &Screen::terminal(width, false));
            for l in text.lines() {
                assert!(
                    screen::columns(l) <= width,
                    "width {width}, got {}: {l:?}",
                    screen::columns(l)
                );
            }
            assert!(!text.contains("project…"), "width {width}:\n{text}");
            if width >= 50 {
                let row = |needle: &str| {
                    text.lines()
                        .find(|l| l.contains(needle))
                        .unwrap_or_else(|| panic!("width {width}, no {needle}:\n{text}"))
                };
                assert!(
                    row("f0000000001").contains("project deleted"),
                    "width {width}:\n{text}"
                );
                assert!(
                    row("2 files").contains("project deleted"),
                    "width {width}:\n{text}"
                );
                assert!(
                    !row("f0000000004").contains("project deleted"),
                    "width {width}:\n{text}"
                );
            } else {
                assert!(!text.contains("project deleted"), "width {width}:\n{text}");
                assert!(text.contains("f0000000001"), "width {width}:\n{text}");
            }
        }
        // When no finding is from a gone project, the gone text never appears.
        let only_present = v1::Findings {
            answered_at: NOW,
            latest_run_at: Some(CHECKED),
            findings: vec![present],
            ..Default::default()
        };
        assert!(
            !findings(&only_present, false, false, &Screen::pipe()).contains("project deleted")
        );
    }

    #[test]
    fn findings_text_with_whole_honours_all_and_named_prints_closed_without_hiding_open() {
        let open_ref = v1::FindingRef {
            id: "f0000000001".into(),
            rule: Some("watched.shell-profile".into()),
            state: v1::FindingState::Open as i32,
            severity: Some(v1::Level::Medium as i32),
            confidence: Some(v1::Level::Low as i32),
            ..Default::default()
        };
        let seen_ref = v1::FindingRef {
            id: "f0000000002".into(),
            rule: Some("watched.shell-profile".into()),
            state: v1::FindingState::Seen as i32,
            severity: Some(v1::Level::Medium as i32),
            confidence: Some(v1::Level::Low as i32),
            ..Default::default()
        };
        let whole_of = |r: v1::FindingRef, place: &str| v1::Finding {
            answered_at: NOW,
            finding: Some(r),
            short_title: "File your terminal runs at start changed".into(),
            title: "A file your terminal runs changed.".into(),
            where_text: place.into(),
            first_seen_at: CHECKED,
            last_seen_at: CHECKED,
            ..Default::default()
        };
        let open_w = whole_of(open_ref.clone(), "~/.zshrc");
        let seen_w = whole_of(seen_ref.clone(), "~/.bashrc");
        let list_only = v1::Findings {
            answered_at: NOW,
            latest_run_at: Some(CHECKED),
            findings: vec![
                v1::ListedFinding {
                    finding: Some(open_ref),
                    short_title: "File your terminal runs at start changed".into(),
                    where_text: "~/.zshrc".into(),
                    ..Default::default()
                },
                v1::ListedFinding {
                    finding: Some(seen_ref),
                    short_title: "File your terminal runs at start changed".into(),
                    where_text: "~/.bashrc".into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let with_whole = v1::Findings {
            whole: vec![seen_w.clone(), open_w.clone()],
            ..list_only.clone()
        };
        let screen = Screen::pipe();
        let expected_open = format!(
            "{}\n{}",
            findings(&list_only, false, false, &screen),
            crate::finding_text::finding(&open_w, &screen)
        );
        assert_eq!(findings(&with_whole, false, false, &screen), expected_open);
        let expected_all = format!(
            "{}\n{}\n{}",
            findings(&list_only, true, false, &screen),
            crate::finding_text::finding(&open_w, &screen),
            crate::finding_text::finding(&seen_w, &screen)
        );
        assert_eq!(findings(&with_whole, true, false, &screen), expected_all);
        // With `--id` (`named = true`), closed named findings are printed even without `--all`,
        // while the list and its headline remain of the whole store.
        let named_seen = v1::Findings {
            whole: vec![seen_w.clone()],
            ..list_only.clone()
        };
        let rendered_named_seen = findings(&named_seen, false, true, &screen);
        assert!(
            rendered_named_seen.starts_with("✗ 1 open finding, none urgent"),
            "{rendered_named_seen}"
        );
        assert_eq!(
            rendered_named_seen,
            format!(
                "{}\n{}",
                findings(&list_only, false, false, &screen),
                crate::finding_text::finding(&seen_w, &screen)
            )
        );
        assert_eq!(
            findings(&with_whole, false, true, &screen),
            format!(
                "{}\n{}\n{}",
                findings(&list_only, false, false, &screen),
                crate::finding_text::finding(&open_w, &screen),
                crate::finding_text::finding(&seen_w, &screen)
            )
        );
    }

    #[test]
    fn an_unfinished_check_fault_line_says_the_stage_from_check_mark_fields_alone() {
        let when = figures::utc(NOW - 600);
        let check_line = |stopped_in: Option<i32>| {
            let mut s = calm_status();
            // No watcher failure is present: the fault line comes from `CheckMark` alone.
            s.watching.as_mut().unwrap().failed.clear();
            s.last_run = Some(v1::CheckMark {
                id: "run-2".to_string(),
                started_at: NOW - 600,
                finished_at: None,
                stopped_in,
                stopped_in_since: stopped_in.map(|_| NOW - 500),
            });
            let text = status(&s, &Screen::pipe(), false);
            condition_lines_of(&text).into_iter().next().unwrap()
        };
        assert_eq!(
            check_line(None),
            format!("… The check started {when} did not finish   immunity run")
        );
        assert_eq!(
            check_line(Some(v1::CheckStage::Unspecified as i32)),
            format!("… The check started {when} did not finish   immunity run")
        );
        assert_eq!(
            check_line(Some(99)),
            format!("… The check started {when} did not finish   immunity run")
        );
        assert_eq!(
            check_line(Some(v1::CheckStage::Lockfiles as i32)),
            format!(
                "… The check started {when} did not finish (last noted: reading lockfiles)   immunity run"
            )
        );
        assert_eq!(
            check_line(Some(v1::CheckStage::Events as i32)),
            format!(
                "… The check started {when} did not finish (last noted: reading events)   immunity run"
            )
        );
    }

    #[test]
    fn evaluator_delay_reads_as_activity_and_faults_read_as_faults_with_their_recovery_command() {
        use v1::{BehindReason as Why, CollectorState as C, EvaluatorState as State};
        let with = |state: i32, behind: Option<i32>, reason: Option<&str>| {
            let mut s = calm_status();
            s.event_level = Some(v1::EventLevel {
                state: C::Running as i32,
                evaluator_state: Some(state),
                evaluator_behind: behind,
                evaluator_reason_text: reason.map(str::to_string),
                ..Default::default()
            });
            crate::headline::headed(s)
        };
        // Current stays calm with no extra line.
        let cur = status(
            &with(State::Current as i32, None, None),
            &Screen::pipe(),
            false,
        );
        assert!(cur.starts_with("✓ Nothing needs a look"), "{cur}");
        assert!(!cur.contains("  !") && !cur.contains("  …"), "{cur}");
        // Routine delay (`store_held`, `catching_up`) reads with `…`, never `!`, no command,
        // and the catching up headline.
        for (behind, expected) in [
            (
                Why::StoreHeld,
                "  … A check is running and events wait for it to finish",
            ),
            (
                Why::CatchingUp,
                "  … The watcher started a moment ago and is reading what was written while none read",
            ),
        ] {
            let text = status(
                &with(State::Behind as i32, Some(behind as i32), None),
                &Screen::pipe(),
                false,
            );
            assert!(
                text.starts_with(
                    "… Nothing needed a look at the latest check, and Immunity Core is catching up"
                ),
                "{text}"
            );
            assert!(text.lines().any(|l| l == expected), "{text}");
            assert!(fault_lines_of(&text).is_empty(), "{text}");
            assert!(!text.contains("immunity "), "{text}");
        }
        // Standing faults read with `!` and the command their recovery names.
        for (s, expected) in [
            (
                with(State::Behind as i32, Some(Why::NoWatcher as i32), None),
                "! No watcher runs, so lines written since the latest full check are not read   immunity on",
            ),
            (
                with(State::Behind as i32, Some(Why::NotAdvancing as i32), None),
                "! Lines have waited in the log and the evaluator has not read them   immunity on",
            ),
            (
                with(State::Behind as i32, Some(99), None),
                "! The evaluator is behind for a reason this version cannot judge   immunity on",
            ),
            (
                with(State::Failed as i32, None, Some("Permission denied")),
                "! The event log could not be read: \"Permission denied\"   immunity run",
            ),
            (
                with(99, None, None),
                "! The evaluator is in a state this version cannot judge   immunity on",
            ),
        ] {
            let text = status(&s, &Screen::pipe(), false);
            assert_eq!(fault_lines_of(&text), [expected], "{text}");
        }
    }

    /// The terminal prints exactly one line for each condition, in the message's order, `…` for
    /// passing and `!` for standing, with the command its recovery names.
    #[test]
    fn the_terminal_prints_one_line_per_condition_in_order_with_its_course_mark_and_recovery_command()
     {
        use crate::headline::{reason, recovery};
        let mut s = calm_status();
        s.headline = v1::Headline::InPart as i32;
        s.not_covered = vec![v1::Uncovered {
            id: "not-permitted".to_string(),
            who: "you".to_string(),
            title: "1 file could not be opened.".to_string(),
            advice: "Make it readable again.".to_string(),
            fault: true,
            ..Default::default()
        }];
        s.conditions = vec![
            v1::Condition {
                because: v1::HeadlineBecause::Watcher as i32,
                reason: reason::WATCHER_STARTING.to_string(),
                course: v1::Course::Passing as i32,
                words: "A watcher runs and has not completed its first reading".to_string(),
                ..Default::default()
            },
            v1::Condition {
                because: v1::HeadlineBecause::LastRun as i32,
                reason: reason::CHECK_DIED.to_string(),
                course: v1::Course::Standing as i32,
                recovery: Some(recovery::CHECK_NOW.to_string()),
                words: "The latest check did not finish".to_string(),
                ..Default::default()
            },
            v1::Condition {
                because: v1::HeadlineBecause::ThisMac as i32,
                reason: reason::EVENTS_LOST_SINCE_CHECK.to_string(),
                course: v1::Course::Passing as i32,
                recovery: Some(recovery::CHECK_NOW.to_string()),
                words: "2 program starts were missed since the latest check".to_string(),
                ..Default::default()
            },
            v1::Condition {
                because: v1::HeadlineBecause::Evaluator as i32,
                reason: reason::EVALUATOR_NOT_ADVANCING.to_string(),
                course: v1::Course::Standing as i32,
                recovery: Some(recovery::TURN_ON.to_string()),
                words: "Lines have waited in the log and the evaluator has not read them"
                    .to_string(),
                ..Default::default()
            },
            v1::Condition {
                because: v1::HeadlineBecause::NotCovered as i32,
                reason: reason::NOT_READ.to_string(),
                course: v1::Course::Standing as i32,
                recovery: Some(recovery::FOLLOW_ADVICE.to_string()),
                words: "1 file could not be opened".to_string(),
                not_covered_id: Some("not-permitted".to_string()),
                ..Default::default()
            },
            v1::Condition {
                because: v1::HeadlineBecause::NotCovered as i32,
                reason: reason::DOWNLOAD_FAILED.to_string(),
                course: v1::Course::Standing as i32,
                recovery: None,
                words: "OSV data for npm not downloaded, nothing of it is known yet".to_string(),
                ..Default::default()
            },
        ];
        // Render without re-heading so the message's own order and conditions are checked directly.
        let text = super::status(&s, &Screen::pipe(), false);
        assert_eq!(
            condition_lines_of(&text),
            [
                "… A watcher runs and has not completed its first reading",
                "! The latest check did not finish   immunity run",
                "… 2 program starts were missed since the latest check   immunity run",
                "! Lines have waited in the log and the evaluator has not read them   immunity on",
                "! 1 file could not be opened Make it readable again.",
                "! OSV data for npm not downloaded, nothing of it is known yet",
            ],
            "{text}"
        );
    }

    /// An unknown `course` value read back (unspecified, a future word in JSON, or an unknown
    /// protobuf number) is treated as standing (`!`), never as passing (`…`).
    #[test]
    fn an_unknown_course_value_read_back_is_treated_as_standing_in_the_terminal() {
        let mut s = calm_status();
        s.headline = v1::Headline::InPart as i32;
        s.conditions = vec![v1::Condition {
            because: v1::HeadlineBecause::Watcher as i32,
            reason: "added_later".to_string(),
            course: v1::Course::Passing as i32,
            recovery: Some("turn_on".to_string()),
            words: "A condition added later".to_string(),
            ..Default::default()
        }];
        let mut json: serde_json::Value = serde_json::to_value(&s).unwrap();
        json["conditions"][0]["course"] = serde_json::json!("added_later_course");
        let from_json: v1::Status = serde_json::from_value(json).unwrap();
        assert_eq!(
            from_json.conditions[0].course,
            v1::Course::Unspecified as i32
        );
        for mut msg in [from_json, s] {
            if msg.conditions[0].course != v1::Course::Unspecified as i32 {
                msg.conditions[0].course = 99;
            }
            let text = super::status(&msg, &Screen::pipe(), false);
            assert_eq!(
                condition_lines_of(&text),
                ["! A condition added later   immunity on"],
                "{text}"
            );
            assert_eq!(
                fault_lines_of(&text),
                ["! A condition added later   immunity on"],
                "{text}"
            );
        }
    }

    #[test]
    fn status_coverage_shows_a_reset_on_one_line_short_status_leaves_it_out_and_headline_ignores_it()
     {
        let mut s = calm_status();
        s.history = Some(v1::StoreHistory {
            since: Some(CHECKED),
            reset: Some(v1::StoreReset {
                at: CHECKED,
                via: v1::Via::Agent as i32,
                reason_text: Some("invented: owner agreed".to_string()),
                set_aside_text: "store.db.aside-20261115T000000Z".to_string(),
                reason_cuts: Vec::new(),
            }),
        });
        let headed = crate::headline::headed(s);
        assert_eq!(headed.headline, v1::Headline::Calm as i32);
        assert!(headed.headline_because.is_empty());
        let short = status(&headed, &Screen::pipe(), false);
        assert!(!short.contains("History"), "{short}");
        assert!(!short.contains("after a reset"), "{short}");
        let cov = status(&headed, &Screen::pipe(), true);
        assert!(cov.contains("History"), "{cov}");
        assert!(cov.contains("after a reset"), "{cov}");
        assert!(cov.contains("through an agent"), "{cov}");
        assert!(cov.contains("store.db.aside-20261115T000000Z"), "{cov}");
        let mut app = headed;
        app.history.as_mut().unwrap().reset.as_mut().unwrap().via = v1::Via::App as i32;
        assert!(status(&app, &Screen::pipe(), true).contains("in the app"));
    }

    #[test]
    fn event_level_long_groups_unrecorded_file_kinds_by_reason_and_short_status_leaves_them_out() {
        let mut s = calm_status();
        let el = s.event_level.get_or_insert_with(|| v1::EventLevel {
            state: v1::CollectorState::Running as i32,
            program_starts: Some(v1::Span {
                since_check: 0,
                last_day: 2,
            }),
            in_words: Some(v1::EventLevelWords {
                state: "on".to_string(),
                notes: Vec::new(),
                caveats: Vec::new(),
            }),
            ..Default::default()
        });
        el.file_events = Some(v1::FileEvents {
            collected: true,
            kinds: vec!["create".into(), "rename".into()],
            kinds_not_collected: vec![
                v1::FileKindNotCollected {
                    kind: "deleteextattr".into(),
                    reason: "earlier collector".into(),
                },
                v1::FileKindNotCollected {
                    kind: "gatekeeper_user_override".into(),
                    reason: "earlier collector".into(),
                },
            ],
            ..Default::default()
        });
        let headed = crate::headline::headed(s);
        assert_eq!(headed.headline, v1::Headline::Calm as i32);
        let short = status(&headed, &Screen::pipe(), false);
        assert!(!short.contains("Not recorded here:"), "{short}");
        let cov = status(&headed, &Screen::pipe(), true);
        assert!(cov.contains("on, 2 events in the last day."), "{cov}");
        assert!(
            cov.contains(
                "Not recorded here: deleteextattr, gatekeeper_user_override (earlier collector)"
            ),
            "{cov}"
        );

        // Two distinct reasons and an empty reason format each group apart.
        let mut mixed = headed.event_level.clone().unwrap();
        mixed.file_events.as_mut().unwrap().kinds_not_collected = vec![
            v1::FileKindNotCollected {
                kind: "deleteextattr".into(),
                reason: "reason a".into(),
            },
            v1::FileKindNotCollected {
                kind: "gatekeeper_user_override".into(),
                reason: String::new(),
            },
        ];
        assert!(
            event_level_long(&mixed)
                .contains("Not recorded here: deleteextattr (reason a); gatekeeper_user_override")
        );

        // When not running, `Not recorded here` is omitted.
        mixed.state = v1::CollectorState::Silent as i32;
        assert!(!event_level_long(&mixed).contains("Not recorded here:"));
    }

    /// The JSON of the status above, as this build gives it and gave it before its text changed.
    const JSON_GOLDEN: &str = r#"{"format":0,"answered_at":1794807960,"store_id":null,"running":false,"store":null,"cannot_judge":[],"rules":null,"watching":{"since_at":null,"last_read_at":null,"failed":[{"what":"read","at":1794807780,"detail_text":"busy"}],"cannot_see":[]},"this_mac":{"state":"watched","live":true,"checked_at":1794807780,"live_read_at":null,"watched":[],"fresh":true,"stale_reason":null,"fresh_for_seconds":0,"id_text":null,"name_text":null,"latest_sample":null},"event_level":null,"not_covered":[{"id":"could-not-read","who":"nothing","scope":"","kind":"","title":"1 thing.","meaning":"","advice":"","count":0,"since_at":null,"value_text":null,"examples_text":["~/a"],"holds_on":"this_mac","examples":[{"name_text":"~/a","reason_text":null}],"class":"failed","fault":true,"watched_kinds":[]},{"id":"not-understood","who":"nothing","scope":"","kind":"","title":"Some files.","meaning":"","advice":"","count":0,"since_at":null,"value_text":null,"examples_text":["x.lock"],"holds_on":"this_mac","examples":[{"name_text":"x.lock","reason_text":null}],"class":"no_reader","fault":false,"watched_kinds":[]}],"last_run":null,"last_finished_run":null,"estate":null,"watched":null,"threats":null,"vulnerability_data":null,"vulnerabilities":null,"integrity":null,"no_reader_for":null,"coverage":null,"needs_a_look":{"items":[],"total":0,"urgent_total":0,"by_rule":[],"grouped_total":null,"urgent_grouped_total":null},"answers_note":"","answered_outside_app":null,"statements_outside_app":null,"not_computed":[],"journal_seq":null,"login_job_installed":null,"watcher_restarting_since_at":null,"turned_on_at":null,"turned_off_at":null,"turned_on_latest":null,"check_stage":null,"check_stage_started_at":null,"headline":"in_part","headline_because":["watcher","not_covered"],"history":null,"conditions":[{"because":"watcher","reason":"watcher_failed","course":"standing","since_at":1794807780,"recovery":"turn_on","words":"The watcher's latest reading of the watched places failed","said_text":"busy","not_covered_id":null},{"because":"not_covered","reason":"not_read","course":"standing","since_at":null,"recovery":null,"words":"1 thing","said_text":null,"not_covered_id":"could-not-read"}]}"#;
}
