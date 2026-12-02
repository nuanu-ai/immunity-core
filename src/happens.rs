//! The summary's section "As it happens": every program start on this Mac, checked against the
//! published rules. The program starts themselves are the chart at the top of the page (`chart`):
//! a line through the count of each hour of the last day, or of each minute of the last hour.
//! The section has two numbers first: how many rules watch here now, and the matches of this
//! week; a line of what was lost, only when something was. Then the rules that matched this week,
//! the most severe first, and
//! a grid of ATT&CK techniques for macOS, a row for each tactic in the matrix's order: one grey
//! square for each technique a rule watching now covers, told apart by its fill as a finding,
//! a match this week or watched. A technique no rule watches is not drawn: what the version
//! does not cover holds on every Mac and is kept in the documents and the commands' machine
//! form, not on the pages. Drawn in Rust as inline SVG and plain elements.
//!
//! Alive while open. A running watcher writes `view/live.js` after every reading of program
//! starts (`live`): numbers, rule ids of shipped rules and fixed words, nothing from an event,
//! a rule's text or the store's free text. One fixed script, `src/happens.js`, written beside
//! the pages, loads it every ten seconds and redraws the numbers in place; the header says how
//! fresh they are, or "not updating: no watcher is running" once the file is a minute old. It is
//! the page's only script, and it adds no text but its own words and numbers and, in a pop-up
//! over a technique's square, what the square carries as data. It also shows the button beside
//! each finding's command for an agent and copies the command's text, as the page wrote it.
//! Without it the section is complete as made, and says when it was made, and there is no button.
//!
//! Drawn from the messages the commands answer: the status (`event_level`, `rules`), the answer
//! of `immunity rules` and the findings (`view::Answers`). Nothing here reads the store or
//! decides again whether a rule watches.
//!
//! No false calm, the project's first invariant. Nothing is drawn as watching unless the status
//! says the rules watch (`RulesNow.watching`): while they do not, one named line says so in place
//! of the numbers, the rules and the grid. A technique is drawn as watched only for a rule
//! evaluated in full that watches now, which the status says by not naming it among the rules
//! that do not (`not_watching`); one named only by rules evaluated in part or not at all is not
//! drawn unless one of them matched. "0 lost" is said only when coverage over the day is full.
//! No square is in a state colour.
//!
//! The list of techniques is MITRE's, `rules/attack/macos.json` with its NOTICE, compiled in,
//! each with the first sentence of MITRE's description of it, which the pop-up shows.
//! Which techniques a rule covers is the rule's own `attack.t…` tags (`Rule.techniques_text`), a
//! sub-technique counted as its parent. Every string taken from a rule is data, printed through
//! `secrets::Name`.

use crate::contract::v1;
use crate::events::{self, Level};
use crate::secrets::Name;
use crate::sigma::{self, Rules};
use crate::view::{DETAILS, Out, esc};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::sync::OnceLock;

/// The section's anchor, which the app opens, and its heading.
pub const ANCHOR: &str = "as-it-happens";
pub const TITLE: &str = "As it happens";
/// How many rules that matched this week the section lists; the rest are counted.
const ROWS_SHOWN: usize = 10;
/// The section's script, and where it is written, relative to the store's folder, beside the
/// pages; the summary names it in its one script tag.
pub const SCRIPT: &str = include_str!("happens.js");
pub const SCRIPT_FILE: &str = "view/happens.js";
pub const SCRIPT_TAG: &str = "<script src=\"view/happens.js\"></script>";
/// What a running watcher writes after each reading of program starts, for the script.
pub const LIVE_FILE: &str = "view/live.js";
/// MITRE's techniques for macOS, as `rules/attack/NOTICE` says they were made.
const ATTACK: &str = include_str!("../rules/attack/macos.json");
/// MITRE's copyright designation, which its licence asks every copy to carry.
const MITRE: &str = "© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.";

/// The ATT&CK techniques for macOS, by tactic in the matrix's order.
pub struct Attack {
    pub release: String,
    pub tactics: Vec<Tactic>,
    /// Every technique's name, by its id.
    pub names: BTreeMap<String, String>,
    /// Every technique's first sentence of MITRE's description, by its id.
    pub about: BTreeMap<String, String>,
}

pub struct Tactic {
    pub name: String,
    pub techniques: Vec<String>,
}

/// The data file, read once. It is compiled in, and a test reads it whole, so a malformed file
/// fails the build's tests, never a page.
pub fn attack() -> &'static Attack {
    static READ: OnceLock<Attack> = OnceLock::new();
    READ.get_or_init(|| {
        let v: Value = serde_json::from_str(ATTACK).expect("rules/attack/macos.json is JSON");
        let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
        // One field of every technique, by its id.
        let by_id = |field: &str| -> BTreeMap<String, String> {
            v["techniques"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|t| (text(&t["id"]), text(&t[field])))
                .collect()
        };
        Attack {
            release: text(&v["release"]),
            tactics: v["tactics"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|t| Tactic {
                    name: text(&t["name"]),
                    techniques: t["techniques"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(text)
                        .collect(),
                })
                .collect(),
            names: by_id("name"),
            about: by_id("description"),
        }
    })
}

/// A technique as the grid draws it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Square {
    /// A rule for it raised a finding that is open.
    Finding,
    /// A rule for it matched this week.
    Matched,
    /// A rule evaluated in full covers it, the level runs, and nothing matched: calm.
    Quiet,
    /// A rule evaluated in full covers it, but the level does not run: nothing watches it now.
    Would,
}

impl Square {
    fn class(self) -> &'static str {
        match self {
            Square::Finding => "look",
            Square::Matched => "hit",
            Square::Quiet => "calm",
            Square::Would => "would",
        }
    }

    fn said(self) -> &'static str {
        match self {
            Square::Finding => "a rule for it raised a finding",
            Square::Matched => "a rule for it matched this week",
            Square::Quiet => "watched, quiet",
            Square::Would => "has a rule, not watching now",
        }
    }

    /// What the legend calls it, as the panel's words.
    fn legend(self) -> &'static str {
        match self {
            Square::Finding => "A finding",
            Square::Matched => "A match this week",
            Square::Quiet => "Watched",
            Square::Would => "Not watching now",
        }
    }
}

/// A technique id as the grid counts it: a sub-technique as its parent.
fn parent(t: &str) -> &str {
    t.split('.').next().unwrap_or(t)
}

/// A rule as the section draws it: from the answer of `immunity rules`, with what the status
/// says the rules do now (`RulesNow`). Whether it watches is the status's word: checked in full,
/// the level running, and not named among the rules that do not watch (`not_watching`), whatever
/// the reason or a reason the reader does not know. A rule checked in part never watches.
pub struct Drawn<'a> {
    pub rule: &'a v1::Rule,
    /// Checked in full.
    pub full: bool,
    pub watching: bool,
    /// How many events it matched this week.
    pub week: u64,
}

/// Every rule the answer lists that could be read, in full, in part and not at all.
pub fn drawn<'a>(m: &'a v1::Rules, r: &v1::RulesNow) -> Vec<Drawn<'a>> {
    let on = r.watching == Some(true);
    let named = |name: &str| {
        (r.not_watching.iter()).any(|n| n.rule.as_ref().is_some_and(|x| x.name == name))
    };
    let of = |list: &'a [v1::ShippedRule], full: bool| {
        list.iter().filter_map(move |s| {
            let rule = s.rule.as_ref()?;
            Some(Drawn {
                rule,
                full,
                watching: full && on && !named(&rule.name),
                week: s.matches_last_week.unwrap_or(0),
            })
        })
    };
    let all = of(&m.evaluated, true).chain(of(&m.in_part, false));
    all.chain(of(&m.not_evaluated, false)).collect()
}

/// The techniques the rules name, as parents, for the rules `which` picks.
fn named<'a>(rules: &'a [Drawn], which: impl Fn(&Drawn) -> bool) -> BTreeSet<&'a str> {
    (rules.iter().filter(|d| which(d)))
        .flat_map(|d| d.rule.techniques_text.iter().map(|t| parent(t)))
        .collect()
}

/// Matches this week by technique, as parents: for each, the matches of the rules that name it,
/// a rule counted once however many of its sub-techniques it names.
fn matches_by_technique<'a>(rules: &'a [Drawn]) -> BTreeMap<&'a str, u64> {
    let mut out: BTreeMap<&str, u64> = BTreeMap::new();
    for d in rules.iter().filter(|d| d.week > 0) {
        let named: BTreeSet<&str> = d.rule.techniques_text.iter().map(|t| parent(t)).collect();
        for t in named {
            *out.entry(t).or_default() += d.week;
        }
    }
    out
}

/// The step of a technique's tint by its matches this week, three at most: one, two to nine,
/// ten or more. The number itself is in the square's title.
fn step(n: u64) -> &'static str {
    match n {
        ..=1 => "s1",
        2..=9 => "s2",
        _ => "s3",
    }
}

/// Every tactic with the techniques a rule checked in full covers, or a rule matched or raised
/// a finding for, each in its state, the most telling first and then by id. Any other technique
/// is not drawn, and a tactic with none is left out: the grid shows the rules taken and what
/// they found, not what is not covered. `raised`: the names of rules with an open finding.
pub fn grid<'a>(
    attack: &'a Attack,
    rules: &[Drawn],
    raised: &BTreeSet<&str>,
) -> Vec<(&'a Tactic, Vec<(&'a str, Square)>)> {
    let watched = named(rules, |d| d.full);
    let now = named(rules, |d| d.watching);
    let matched = named(rules, |d| d.week > 0);
    let found = named(rules, |d| raised.contains(d.rule.name.as_str()));
    attack
        .tactics
        .iter()
        .map(|t| {
            let mut squares: Vec<(&str, Square)> = t
                .techniques
                .iter()
                .map(String::as_str)
                .filter(|tech| {
                    watched.contains(tech) || matched.contains(tech) || found.contains(tech)
                })
                .map(|tech| {
                    let square = if found.contains(tech) {
                        Square::Finding
                    } else if matched.contains(tech) {
                        Square::Matched
                    } else if now.contains(tech) {
                        Square::Quiet
                    } else {
                        Square::Would
                    };
                    (tech, square)
                })
                .collect();
            squares.sort_by_key(|(tech, square)| (*square, *tech));
            (t, squares)
        })
        .filter(|(_, squares)| !squares.is_empty())
        .collect()
}

/// One rule that matched this week, as a row.
struct Row<'a> {
    rule: &'a v1::Rule,
    count: u64,
    /// Its finding: the id, and whether it is open, else answered and in force.
    finding: Option<(&'a str, bool)>,
}

/// A number as a person reads it, thousands separated.
fn num(n: u64) -> String {
    crate::view::counted(i64::try_from(n).unwrap_or(i64::MAX), "", "")
        .trim_end()
        .to_string()
}

/// The level's state as one of the fixed words `events` names, any other word `failed`: neither
/// the store nor a message is trusted to hold only those.
fn fixed(state: &str) -> &'static str {
    let states = [
        events::NOT_INSTALLED,
        events::RUNNING,
        events::REFUSED,
        events::FAILING,
        events::SILENT,
        events::FAILED,
    ];
    (states.into_iter().find(|s| *s == state)).unwrap_or(events::FAILED)
}

/// The level's state as the store holds it, in the fixed words.
pub fn known(l: Option<&Level>) -> &'static str {
    l.map_or("none", |l| fixed(&l.state))
}

/// The level's state as the message gives it, in the same fixed words.
fn known_of(l: Option<&v1::EventLevel>) -> &'static str {
    l.map_or("none", |l| {
        let word = v1::CollectorState::try_from(l.state).map(|s| s.as_str_name());
        fixed(
            &word
                .unwrap_or("")
                .trim_start_matches("COLLECTOR_STATE_")
                .to_ascii_lowercase(),
        )
    })
}

/// A rule's place on the scale of severity, the most severe highest; `None` for a rule of a set
/// that states no level, which is not on it. A level the reader does not know is read as the
/// highest (`common.proto`).
fn rank(rule: &v1::Rule) -> Option<i32> {
    use v1::Level as L;
    match L::try_from(rule.level) {
        Ok(L::NotStated) => None,
        Ok(L::Informational | L::Low | L::Medium | L::High | L::Critical) => Some(rule.level),
        _ => Some(L::Critical as i32),
    }
}

/// The section, from the status, the answer of `immunity rules` and the findings, made at `now`.
/// While the level does not run, one line says so, named, in place of the numbers and the grid.
pub fn draw(
    out: &mut String,
    r: &v1::Status,
    m: &v1::Rules,
    found: &v1::Findings,
    now: i64,
) -> Out {
    let rules_now = r.rules.clone().unwrap_or_default();
    let level = r.event_level.as_ref();
    let rules = drawn(m, &rules_now);
    let matched_ids: Vec<String> = (rules.iter().filter(|d| d.week > 0))
        .map(|d| Name::given(&d.rule.id_text).attr())
        .collect();
    writeln!(
        out,
        "<section id=\"{ANCHOR}\" data-state=\"{}\" data-matched=\"{}\">\n<div class=\"wsh\"><h2>{TITLE}</h2><span class=\"n\">every program start, checked against published rules</span><span class=\"live\" data-live=\"said\">as made, {}</span></div>\n<p class=\"first\" data-live=\"moved\" hidden></p>",
        known_of(level),
        matched_ids.join(" "),
        crate::view::when(now, now)
    )?;
    let Some(l) = watched(r) else {
        let (state, notes) = off_words(level);
        writeln!(
            out,
            "<p class=\"first\"><strong>Program starts: {}.</strong> {} No rule is watching now.</p>\n<p class=\"first\"><a href=\"{DETAILS}/{}.html\">Published rules, each with what it looks for</a></p>\n{SCRIPT_TAG}\n</section>",
            esc(state),
            esc(&notes),
            crate::pages::RULES,
        )?;
        return Ok(());
    };
    out.push_str("<div class=\"stats\">\n");
    watching(out, &rules_now, l)?;
    stat(
        out,
        ("Matches this week", "week"),
        &num(m.matches_last_week.unwrap_or(0)),
        "",
        &["only a rule rated high raises a finding; the rest are counted".to_string()],
    )?;
    out.push_str("</div>\n");
    lost(out, l)?;
    matched(out, &rules, found)?;
    cover(out, &rules, found)?;
    out.push_str(SCRIPT_TAG);
    out.push_str("\n</section>\n");
    Ok(())
}

/// One of the three numbers: what it counts, the number, a drawing under it, and quieter lines.
/// `live` names the number for the script, and its lines as `<live>-note`.
fn stat(
    out: &mut String,
    (title, live): (&str, &str),
    big: &str,
    drawing: &str,
    notes: &[String],
) -> Out {
    write!(
        out,
        "<div class=\"stat\"><span class=\"st\">{}</span><span class=\"sv\" data-live=\"{live}\">{}</span>{drawing}",
        esc(title),
        esc(big)
    )?;
    for n in notes {
        write!(
            out,
            "<span class=\"ss\" data-live=\"{live}-note\">{}</span>",
            esc(n)
        )?;
    }
    out.push_str("</div>\n");
    Ok(())
}

/// What was lost over the last day as the number says it. "0" only when nothing was lost,
/// unreadable or deleted before it was read; a restart of the collector is a loss of unknown
/// size, said as "some" or as "at least". A file the size cap deleted after it was read lost
/// nothing (`Tally::gaps`).
fn lost_shown(d: &events::Tally) -> String {
    if d.whole() {
        return "0".to_string();
    }
    let unknown = d.unknown_gaps + d.unreadable + d.removed_unread > 0;
    match (d.lost, unknown) {
        (0, _) => "some".to_string(),
        (n, true) => format!("{}+", num(n as u64)),
        (n, false) => num(n as u64),
    }
}

/// The last day's counts of program starts as the message gives them.
fn last_day(l: &v1::EventLevel) -> events::Tally {
    let day = |s: &Option<v1::Span>| s.as_ref().map_or(0, |s| s.last_day as i64);
    events::Tally {
        starts: day(&l.program_starts),
        lost: day(&l.lost),
        unknown_gaps: day(&l.unknown_losses),
        unreadable: day(&l.unreadable_lines),
        other: day(&l.other_messages),
        removed_cap: day(&l.files_removed_by_cap),
        removed_unread: day(&l.files_removed_unread),
    }
}

/// What was lost over the last day, in one line with the reader's own caveats, shown only when
/// something was; the script shows it when a loss comes later. What the collector does not
/// keep is said in a line of its own even when nothing was lost.
fn lost(out: &mut String, l: &v1::EventLevel) -> Out {
    let day = last_day(l);
    let whole = day.whole();
    let mut notes = (l.in_words.as_ref()).map_or(String::new(), |w| w.notes.join(" "));
    if whole {
        if !notes.is_empty() {
            writeln!(out, "<p class=\"first note\">{}</p>", esc(&notes))?;
        }
        notes.clear();
    }
    writeln!(
        out,
        "<p class=\"first\" data-live=\"lostline\"{}>Program starts lost in the last day: <span data-live=\"lost\">{}</span>. <span data-live=\"lost-note\">{}</span></p>",
        if whole { " hidden" } else { "" },
        esc(&lost_shown(&day)),
        esc(&notes)
    )?;
    Ok(())
}

/// What `LIVE_FILE` says while the watcher's evaluator has lines of the log left unread: the
/// counts of matches are not yet of the whole log, and the page says no rule matched only once
/// they are.
pub const CATCHING_UP: &str = "catching up on the log";

/// What a running watcher writes to `LIVE_FILE` at each conclusion of its evaluator, at `now`:
/// the level's numbers, its state as a fixed word, the caveats in their few words, how many
/// program starts matched each shipped rule this week, by id, and why it is behind the log,
/// when it is. Nothing else: a title or anything read from an event stays in the page as it was
/// made.
pub fn live(l: Option<&Level>, now: i64, behind: Option<&str>) -> Value {
    let series = |s: &events::Series| serde_json::json!({ "ends_at_seconds": s.ends_at, "step": s.step, "counts": s.counts });
    let Some(level) = l else {
        return serde_json::json!({ "written_at_seconds": now, "state": known(None), "behind": behind });
    };
    let said = events::words(level);
    let rules = Rules::shipped();
    let week: BTreeMap<&str, i64> = level
        .matches_last_week
        .iter()
        .filter_map(|(id, n)| Some((rules.by_id(id)?.meta.as_ref()?.id.as_str(), *n)))
        .collect();
    serde_json::json!({
        "written_at_seconds": now,
        "behind": behind,
        "state": known(l),
        "state_words": said.state,
        "last_day": level.last_day.starts,
        "last_hour": level.starts_by_minute.counts.iter().sum::<i64>(),
        "by_hour": series(&level.starts_by_hour),
        "by_minute": series(&level.starts_by_minute),
        "lost": lost_shown(&level.last_day),
        "caveats": said.caveats.iter().map(|c| serde_json::json!({ "kind": c.kind, "short": c.short })).collect::<Vec<_>>(),
        "matches_last_week": week,
        // File events of the last day while the rules for them watch, else null.
        "file_events_last_day": level.files_watched().then_some(level.files.last_day.files),
    })
}

/// `live` as the script file the page loads: one assignment. Written whole and then moved into
/// place, so that the page never loads half of one.
pub fn write_live(
    folder: &std::path::Path,
    l: Option<&Level>,
    now: i64,
    behind: Option<&str>,
) -> std::io::Result<()> {
    let path = folder.join(LIVE_FILE);
    std::fs::create_dir_all(path.parent().unwrap_or(folder))?;
    let part = path.with_extension("js.part");
    std::fs::write(
        &part,
        format!("window.immunityLive = {};\n", live(l, now, behind)),
    )?;
    std::fs::rename(&part, &path)
}

/// How many rules watch on this Mac now, and why some taken here do not: the collector here
/// records no file events. Drawn only while the level runs. How much of the published sets is
/// evaluated at all holds on every Mac and is not said on the pages; the page of rules lists
/// each rule with what it needs, and the status gives the counts.
fn watching(out: &mut String, r: &v1::RulesNow, l: &v1::EventLevel) -> Out {
    let files_watched = r.file_events_collected == Some(true);
    let mut notes: Vec<String> =
        vec!["published rules, each checking every program start".to_string()];
    if !files_watched {
        // Named on the rules page and in the status; here, how many and why, quietly.
        notes.push(format!(
            "{} for files created or renamed do not watch: the collector here records program starts only",
            r.file_rules
        ));
    }
    if let Some(note) = r.judged_note.as_deref() {
        notes.push(note.to_string());
    }
    // File events, many a second, are said once, quietly, here, where the rules that read
    // them are counted; never as a number beside program starts.
    let mut files = String::new();
    if files_watched {
        let n = (l.file_events.as_ref().and_then(|f| f.events.as_ref())).map_or(0, |s| s.last_day);
        write!(
            files,
            "<span class=\"ss\" data-live=\"files\">{}</span>",
            esc(&files_said(n))
        )?;
    }
    // The number, its caption and the rest of its notes, then the file events last.
    let mut drawn = String::new();
    stat(
        &mut drawn,
        ("Rules watching now", "watching"),
        &num(r.watching_rules.unwrap_or(0)),
        "",
        &notes,
    )?;
    let end = drawn.len() - "</div>\n".len();
    drawn.insert_str(end, &files);
    out.push_str(&drawn);
    Ok(())
}

/// The file events of the last day, as the section says them.
fn files_said(n: u64) -> String {
    format!(
        "{} checked in the last day",
        crate::view::counted(
            i64::try_from(n).unwrap_or(i64::MAX),
            "file event",
            "file events"
        )
    )
}

/// The event level as the status gives it, while the status says the rules watch; else `None`,
/// and nothing of program starts is drawn as watched.
fn watched(r: &v1::Status) -> Option<&v1::EventLevel> {
    let on = r.rules.as_ref().and_then(|n| n.watching) == Some(true);
    r.event_level.as_ref().filter(|_| on)
}

/// What a page says of program starts while no rule watches them: the level's state and its
/// notes in the core's words, or that it was not looked for yet.
fn off_words(level: Option<&v1::EventLevel>) -> (&str, String) {
    match level.and_then(|l| l.in_words.as_ref()) {
        Some(w) => (w.state.as_str(), w.notes.join(" ")),
        None => (
            "not looked for yet",
            "The next check looks for them.".to_string(),
        ),
    }
}

/// The chart's height in pixels, which its drawing keeps at every width, and the room left above
/// the highest count and below a count of none. `src/happens.js` draws with the same three.
const CHART_H: f64 = 78.0;
const ROOM_TOP: f64 = 8.0;
const ROOM_BOTTOM: f64 = 4.0;

/// Where each count of a series is drawn: across, in percent of the width, the first count at
/// the left edge and the last at the right; down, in pixels, the highest count at the top of its
/// room and none at the bottom. One point for each count, and no other.
fn points(counts: &[u64]) -> Vec<(f64, f64)> {
    let last = counts.len().saturating_sub(1).max(1) as f64;
    let top = counts.iter().copied().max().unwrap_or(0).max(1) as f64;
    let room = CHART_H - ROOM_TOP - ROOM_BOTTOM;
    let at = |i: usize| match counts.len() {
        1 => 100.0,
        _ => i as f64 * 100.0 / last,
    };
    (counts.iter().enumerate())
        .map(|(i, c)| (at(i), ROOM_TOP + (1.0 - *c as f64 / top) * room))
        .collect()
}

/// The two ranges of the chart: the class that shows it, the series the script redraws it from,
/// a step's name and the span in words.
const RANGES: [(&str, &str, &str, &str); 2] = [
    ("r24", "by_hour", "hour", "the last 24 hours"),
    ("r60", "by_minute", "minute", "the last 60 minutes"),
];

/// The chart at the top of the summary: program starts read in each hour of the last day, or in
/// each minute of the last hour, drawn as a line through the counts the status gives
/// (`program_starts_by_hour` and `program_starts_by_minute`), straight from one count to the
/// next, so it never shows a count between two that nobody counted. Above it, the count of the
/// range and the two ranges, the day first; under it, what was lost in the last day, "0" only
/// when nothing was (`lost_shown`), and a dashed line while something was. A range the status
/// gives no counts for says so in the chart's place. Which range shows is two radio buttons and
/// the stylesheet, so it works without the script; the script redraws the line from the file a
/// running watcher writes and reads a count out under the pointer. While the rules do not watch,
/// one line says so in the chart's place, as the section "As it happens" says it.
pub fn chart(out: &mut String, r: &v1::Status) -> Out {
    let Some(l) = watched(r) else {
        let (state, _) = off_words(r.event_level.as_ref());
        writeln!(
            out,
            "<div class=\"chart off\"><p>Program starts: {}. No rule is watching now. <a href=\"#{ANCHOR}\">{TITLE}</a></p></div>",
            esc(state)
        )?;
        return Ok(());
    };
    let series = [&l.program_starts_by_hour, &l.program_starts_by_minute];
    let day = l.program_starts.as_ref().map_or(0, |s| s.last_day);
    let hour: u64 = (series[1].iter()).flat_map(|s| &s.counts).sum();
    let lost = lost_shown(&last_day(l));
    writeln!(
        out,
        "<div class=\"chart\" data-lost=\"{}\"><input type=\"radio\" name=\"range\" id=\"range-24h\" class=\"hidden\" checked><input type=\"radio\" name=\"range\" id=\"range-60m\" class=\"hidden\">\n<div class=\"ch\"><span class=\"ct r24\"><span class=\"n\" data-live=\"last_day\">{}</span> program starts</span><span class=\"ct r60\"><span class=\"n\" data-live=\"last_hour\">{}</span> program starts</span><span class=\"cx\"><span class=\"n\"></span><span></span></span><span class=\"cr\"><label for=\"range-24h\">24h</label><label for=\"range-60m\">60m</label></span></div>",
        if lost == "0" { "no" } else { "yes" },
        num(day),
        num(hour)
    )?;
    for (s, (class, name, step, span)) in series.into_iter().zip(RANGES) {
        plot(out, s.as_ref(), (class, name, step, span))?;
    }
    writeln!(
        out,
        "<p class=\"cb\"><span data-live=\"lost\">{}</span> lost in the last day</p></div>",
        esc(&lost)
    )?;
    Ok(())
}

/// One range of the chart: the line through its counts and the area under it, the latest count
/// marked, and its counts, end and step as data for the script; or, with no counts, a line that
/// says so.
fn plot(
    out: &mut String,
    s: Option<&v1::Series>,
    (class, name, step, span): (&str, &str, &str, &str),
) -> Out {
    let Some(s) = s.filter(|s| !s.counts.is_empty()) else {
        writeln!(
            out,
            "<div class=\"plot {class}\"><p class=\"none\">No counts of program starts for {span}.</p></div>"
        )?;
        return Ok(());
    };
    let at = points(&s.counts);
    let line: Vec<String> = at.iter().map(|(x, y)| format!("{x:.2},{y:.1}")).collect();
    let line = line.join(" ");
    let base = CHART_H - ROOM_BOTTOM;
    let counts: Vec<String> = s.counts.iter().map(u64::to_string).collect();
    let most = s.counts.iter().copied().max().unwrap_or(0);
    let (x, y) = at.last().copied().unwrap_or((100.0, base));
    writeln!(
        out,
        "<div class=\"plot {class}\"><svg data-series=\"{name}\" data-ends=\"{}\" data-step=\"{}\" data-counts=\"{}\" viewBox=\"0 0 100 {CHART_H}\" preserveAspectRatio=\"none\" role=\"img\" aria-label=\"Program starts by {step} over {span}; the most in one {step}: {}\"><line class=\"top\" x1=\"0\" y1=\"{ROOM_TOP}\" x2=\"100\" y2=\"{ROOM_TOP}\" vector-effect=\"non-scaling-stroke\"/><line class=\"base\" x1=\"0\" y1=\"{base}\" x2=\"100\" y2=\"{base}\" vector-effect=\"non-scaling-stroke\"/><polygon class=\"area\" points=\"0,{base} {line} 100,{base}\"/><polyline class=\"line\" points=\"{line}\" vector-effect=\"non-scaling-stroke\"/></svg><span class=\"pt\" style=\"left:{x:.2}%;top:{y:.1}px\"></span><span class=\"scrub\" hidden></span><span class=\"pt at\" hidden></span></div>",
        s.ends_at,
        s.step_seconds,
        counts.join(" "),
        num(most)
    )?;
    Ok(())
}

/// One rule's row: its title as data in an element of its own and its set, the level its
/// authors give it, the count, and its finding, linked, or "Counted".
fn rule_row(out: &mut String, row: &Row) -> Out {
    let state = match row.finding {
        Some((id, true)) => format!("<a href=\"#{}\">Finding</a>", esc(id)),
        Some((id, false)) => format!("<a href=\"#answered-{}\">Finding, answered</a>", esc(id)),
        None if rank(row.rule).is_some_and(|r| r >= v1::Level::High as i32) => {
            "Finding".to_string()
        }
        None => "Counted".to_string(),
    };
    let level = match rank(row.rule) {
        None => sigma::NO_LEVEL.to_string(),
        Some(_) => crate::text::word::<v1::Level>(row.rule.level),
    };
    writeln!(
        out,
        "<div class=\"rr\" data-rule=\"{}\"><span class=\"rt\">{} ({})</span><span class=\"rl\">{}</span><span class=\"rc\">{}</span><span class=\"rs\">{state}</span></div>",
        Name::given(&row.rule.id_text).attr(),
        Name::given(&row.rule.title_text).html(),
        esc(&row.rule.set),
        esc(&level),
        num(row.count),
    )?;
    Ok(())
}

/// The rules that matched this week, most severe first, then by count: each with its title as
/// data, its level, a bar for its count, the count, and its finding or "Counted". Its finding is
/// the first open one of the rule in the list's order, else the latest answered.
fn matched(out: &mut String, rules: &[Drawn], found: &v1::Findings) -> Out {
    let finding_of = |name: &str| -> Option<(&str, bool)> {
        let of = (found.findings.iter())
            .filter_map(|l| Some((l, l.finding.as_ref()?)))
            .filter(|(_, r)| r.rule.as_deref() == Some(name));
        let mut answered = None;
        for (l, r) in of {
            if crate::pages::findings_table::is_open(r.state) {
                return Some((r.id.as_str(), true));
            }
            let at = l.answer.as_ref().filter(|a| a.in_force).map(|a| a.given_at);
            if at.is_some() && answered.is_none_or(|(_, then)| at > then) {
                answered = Some((r.id.as_str(), at));
            }
        }
        answered.map(|(id, _)| (id, false))
    };
    let mut rows: Vec<Row> = (rules.iter().filter(|d| d.week > 0))
        .map(|d| Row {
            rule: d.rule,
            count: d.week,
            finding: finding_of(&d.rule.name),
        })
        .collect();
    out.push_str("<div class=\"matched\">\n<div class=\"rr rh\"><span>Rule that matched this week</span><span>Its authors rate it</span><span class=\"rc\">Matches</span><span>Became</span></div>\n");
    matched_rows(out, &mut rows)?;
    writeln!(
        out,
        "<p class=\"all\">{}<a href=\"{DETAILS}/{}.html\">Published rules, each with what it looks for</a></p>\n</div>",
        shown_said(&rows),
        crate::pages::RULES,
    )?;
    Ok(())
}

/// The rows of the rules that matched, sorted and cut. Most severe first, then by count. The
/// rules of a set that states no level are not ranked among them: they are a group of their
/// own after them, by count, with its own heading, count and cut.
fn matched_rows(out: &mut String, rows: &mut [Row]) -> Out {
    rows.sort_by(|a, b| {
        rank(b.rule)
            .cmp(&rank(a.rule))
            .then(b.count.cmp(&a.count))
            .then_with(|| (&a.rule.title_text, &a.rule.set).cmp(&(&b.rule.title_text, &b.rule.set)))
    });
    let (ranked, unranked): (Vec<&Row>, Vec<&Row>) =
        rows.iter().partition(|r| rank(r.rule).is_some());
    if rows.is_empty() {
        out.push_str("<p class=\"none\" data-live=\"none\">No rule matched this week.</p>\n");
    }
    for row in ranked.iter().take(ROWS_SHOWN) {
        rule_row(out, row)?;
    }
    if !unranked.is_empty() {
        writeln!(
            out,
            "<div class=\"sh grp\"><h4>{}</h4><span class=\"n\">{}, counted and not ranked by severity</span></div>",
            esc(&crate::pages::capital(sigma::NO_LEVEL_GROUP)),
            crate::view::counted(unranked.len() as i64, "rule", "rules")
        )?;
        for row in unranked.iter().take(ROWS_SHOWN) {
            rule_row(out, row)?;
        }
    }
    out.push_str("<p class=\"all\" data-live=\"more\" hidden></p>\n");
    Ok(())
}

/// What the cut left out, said for each group apart: the rules with a level by severity, the
/// rules of a set that states no level by count.
fn shown_said(rows: &[Row]) -> String {
    let ranked = rows.iter().filter(|r| rank(r.rule).is_some()).count();
    let unranked = rows.len() - ranked;
    let mut shown = String::new();
    if ranked > ROWS_SHOWN {
        shown.push_str(&format!(
            "{ranked} rules with a level matched this week; the {ROWS_SHOWN} most severe are shown · "
        ));
    }
    if unranked > ROWS_SHOWN {
        shown.push_str(&format!(
            "{unranked} rules {} matched this week; the {ROWS_SHOWN} counted most are shown · ",
            sigma::NO_LEVEL_GROUP
        ));
    }
    shown
}

/// One technique's square. Its id, name and state are its title, which a browser shows without
/// the script, and its accessible name; the same and MITRE's first sentence of what the
/// technique is are data the script's pop-up sets as text. MITRE's words are written in the
/// printer's attribute form (`Name::attr`), the state in the core's. `now`: its finding needs the
/// person now.
fn square(
    out: &mut String,
    class: &str,
    (tech, name, about): (&str, &str, &str),
    said: &str,
    now: bool,
) -> Out {
    let attr = |s: &str| Name::of(s).attr();
    let (tech, name, about, said) = (attr(tech), attr(name), attr(about), esc(said));
    write!(
        out,
        "<span class=\"m {class}\" title=\"{tech} {name}: {said}\" role=\"img\" aria-label=\"{tech} {name}: {said}\" data-t=\"{tech}\" data-n=\"{name}\" data-d=\"{about}\" data-s=\"{said}\"{}></span>",
        if now { " data-now" } else { "" }
    )?;
    Ok(())
}

/// The grid of techniques, drawn only while the level runs: a legend, a row for each tactic
/// with a square for each technique watched now or that a rule matched or raised a finding
/// for, and what the squares are, with MITRE's notice. A technique whose rules do not watch
/// now (rules for file events where the collector records none) is not drawn.
fn cover(out: &mut String, rules: &[Drawn], found: &v1::Findings) -> Out {
    let attack = attack();
    // The rules of the open findings, and of those that need the person now.
    let raised_by = |urgent_only: bool| -> BTreeSet<&str> {
        (found.findings.iter().filter_map(|l| l.finding.as_ref()))
            .filter(|r| crate::pages::findings_table::is_open(r.state))
            .filter(|r| !urgent_only || r.urgent)
            .filter_map(|r| r.rule.as_deref())
            .collect()
    };
    let raised = raised_by(false);
    // The techniques of a finding that needs the person now: their squares are red, the rest of
    // the findings' orange, as the findings table groups them.
    let urgent_names = raised_by(true);
    let urgent = named(rules, |d| urgent_names.contains(d.rule.name.as_str()));
    let grid: Vec<(&Tactic, Vec<(&str, Square)>)> = grid(attack, rules, &raised)
        .into_iter()
        .map(|(t, squares)| {
            let watched: Vec<(&str, Square)> = squares
                .into_iter()
                .filter(|(_, s)| *s != Square::Would)
                .collect();
            (t, watched)
        })
        .filter(|(_, squares)| !squares.is_empty())
        .collect();
    out.push_str("<div class=\"covers\">\n<div class=\"wsh3\"><h3>What the rules watch</h3><ul class=\"legend\">");
    if !urgent.is_empty() {
        out.push_str(
            "<li><span class=\"m look\" data-now aria-hidden=\"true\"></span>Needs you now</li>",
        );
    }
    for s in [Square::Finding, Square::Matched, Square::Quiet] {
        write!(
            out,
            "<li><span class=\"m {}\" aria-hidden=\"true\"></span>{}</li>",
            s.class(),
            s.legend()
        )?;
    }
    out.push_str("</ul></div>\n<div class=\"tactics\">\n");
    let counts = matches_by_technique(rules);
    if grid.is_empty() {
        out.push_str("<p class=\"meta\">No rule watching now names a technique.</p>\n");
    }
    for (tactic, squares) in &grid {
        write!(
            out,
            "<div class=\"tactic\"><span class=\"tn2\">{}</span><span class=\"sq\">",
            Name::of(&tactic.name).html()
        )?;
        for (tech, s) in squares {
            let name = attack.names.get(*tech).map_or("", String::as_str);
            // A match's tint is stronger with more matches, and its title says how many.
            let (class, said) = match s {
                Square::Matched => {
                    let n = counts.get(tech).copied().unwrap_or(0);
                    (
                        format!("{} {}", s.class(), step(n)),
                        format!(
                            "{}, {} {}",
                            s.said(),
                            n,
                            if n == 1 { "match" } else { "matches" }
                        ),
                    )
                }
                _ => (s.class().to_string(), s.said().to_string()),
            };
            // A technique of a finding that needs the person now is always drawn as a finding.
            let now = urgent.contains(tech);
            let about = attack.about.get(*tech).map_or("", String::as_str);
            square(out, &class, (tech, name, about), &said, now)?;
        }
        out.push_str("</span></div>\n");
    }
    out.push_str("</div>\n");
    let listed: BTreeSet<&str> = attack.names.keys().map(String::as_str).collect();
    let all = named(rules, |_| true);
    let outside: Vec<&str> = all.difference(&listed).copied().collect();
    // The techniques the rules name are the rules' words: each through the printer.
    let mut said = esc(
        "Each square is one ATT&CK technique for macOS that a published rule watches now, grouped by what an attacker is trying to do.",
    );
    if !outside.is_empty() {
        let named: Vec<String> = outside.iter().map(|t| Name::given(t).html()).collect();
        said.push_str(&format!(
            " Named by the rules but not listed by ATT&amp;CK for macOS: {}.",
            named.join(", ")
        ));
    }
    writeln!(
        out,
        "<p class=\"meta\">{said}</p>\n<p class=\"meta\">Techniques from MITRE ATT&amp;CK {}. {}</p>\n</div>",
        Name::of(&attack.release).html(),
        esc(MITRE)
    )?;
    Ok(())
}

#[cfg(test)]
mod tests;
