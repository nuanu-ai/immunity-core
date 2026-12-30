//! The summary's section "Attack techniques watched", under the masthead: the ATT&CK techniques
//! for macOS watched, matched or named by an open finding here, one column of tactic rows in the
//! matrix's order with a panel beside it of the column's height. A row has the tactic's name, how
//! many of its techniques are watched, and a square for each shown technique, a sub-technique
//! counted as its parent. Unwatched techniques with no recent match or open finding are omitted.
//! A technique that serves several tactics has a square in each.
//!
//! A square's state, the most telling first (`State`): an open finding that needs the person now
//! names it; an open finding to look at names it; a rule matched it this week; a rule watching now
//! names it. Watched is a neutral colour and never green: one narrow rule and ten rules draw the
//! same square, and green would read as safe from it. Alert squares (`now` and `look`) render as
//! native `#open` links so clicking or pressing Enter switches the findings table to Open even
//! without JavaScript. The section counts techniques watched and gives no share of the matrix.
//!
//! Whose rules. A published rule watches a technique only while the status says it watches
//! (`happens::drawn`): checked in full, the level running, and not named among the rules that do
//! not. The core's own rules (`CoreRule.technique` in the catalogue of `immunity rules`) watch
//! what they name without the event level, while a watcher runs. While the status does not say the
//! rules watch, one line above the grid says so in its words for the level's state, as the
//! masthead's chart does, and no technique only published rules name is drawn as watched; while no
//! watcher runs either, the line says that no rule watches where the status counts events as watched,
//! else that nothing is watched, and no technique is drawn so.
//!
//! A finding names the techniques of its rule (a published rule's `attack.t…` tags, a core rule's
//! technique) and the one `immunity finding <id>` gives as its `technique_text`. Its tier is
//! `FindingRef.urgent`, as the findings table groups the open ones.
//!
//! Beside the grid stands a panel of the grid's height: with nothing selected it explains how to
//! read the section, where the rules come from and what a match means. Each shown technique's
//! detail panel is written in the page as hidden HTML through `secrets::Name`; the page's one
//! script (`src/happens.js`) only shows and hides those panels on click, Enter or Space, and
//! clears selection on clicking the selected square or pressing Escape. Without the script the
//! first panel stays visible, every square keeps its title as its tooltip and accessible name, and
//! alert squares stay links to `#open`.
//!
//! The list of techniques is MITRE's, `rules/attack/macos.json` with its NOTICE, compiled in,
//! each with the first sentence of MITRE's description of it. Text from that file and from rules
//! is printed through `secrets::Name`.

use super::findings_table::happened;
use crate::contract::v1;
use crate::escaped::esc;
use crate::figures::counted;
use crate::finding_text::is_open;
use crate::happens::{self, Drawn, drawn, off_words, watched};
use crate::secrets::Name;
use crate::view::{Answers, Out};
use crate::view_paths::DETAILS;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::error::Error;
use std::fmt::Write;
use std::sync::OnceLock;

/// The section's anchor and its heading.
pub const ANCHOR: &str = "techniques";
const TITLE: &str = "Attack techniques watched";
/// MITRE's macOS matrix page, linked as a plain link the person clicks.
const MITRE_MATRIX: &str = "https://attack.mitre.org/matrices/enterprise/macos/";
/// MITRE's techniques for macOS, as `rules/attack/NOTICE` says they were made.
const ATTACK: &str = include_str!("../../rules/attack/macos.json");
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

/// A technique as the grid draws it, the most telling first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum State {
    /// An open finding that needs the person now names it.
    Now,
    /// An open finding to look at names it, and none that needs the person now.
    Look,
    /// A rule that names it matched this week, and no open finding names it.
    Matched,
    /// A rule watching now names it, and nothing else of the above.
    Watched,
}

impl State {
    const SHOWN: [State; 4] = [State::Now, State::Look, State::Matched, State::Watched];

    fn class(self) -> &'static str {
        match self {
            State::Now => "now",
            State::Look => "look",
            State::Matched => "hit",
            State::Watched => "watched",
        }
    }

    /// The state's word, which the legend, the title and the panel use.
    fn word(self) -> &'static str {
        match self {
            State::Now => "needs you now",
            State::Look => "to look at",
            State::Matched => "seen this week, nothing open",
            State::Watched => "watched",
        }
    }
}

/// An open finding as the section reads it: its id, whether it needs the person now, its title as
/// the findings table gives it, where it is, the rule that raised it, and the technique
/// `immunity finding <id>` names for it.
#[derive(Clone, Debug)]
pub(crate) struct Open<'a> {
    pub(crate) id: &'a str,
    pub(crate) urgent: bool,
    pub(crate) title: String,
    pub(crate) place: &'a str,
    pub(crate) rule: Option<&'a str>,
    pub(crate) technique: Option<String>,
}

/// What the section knows of one technique.
#[derive(Clone, Debug, Default)]
pub(crate) struct Known<'a> {
    /// Published rules watching now that name it.
    published: Vec<&'a Drawn<'a>>,
    /// The core's own rules watching now that name it.
    core: Vec<&'a v1::CoreRule>,
    /// Published rules that matched this week and name it, whether or not they watch now.
    matched: Vec<&'a Drawn<'a>>,
    /// The matches this week of the rules that name it, a rule counted once however many of its
    /// sub-techniques it names.
    matches: u64,
    /// Open findings that name it.
    findings: Vec<&'a Open<'a>>,
}

impl Known<'_> {
    fn watched(&self) -> bool {
        !self.published.is_empty() || !self.core.is_empty()
    }

    pub(crate) fn state(&self) -> Option<State> {
        if self.findings.iter().any(|f| f.urgent) {
            Some(State::Now)
        } else if !self.findings.is_empty() {
            Some(State::Look)
        } else if self.matches > 0 {
            Some(State::Matched)
        } else if self.watched() {
            Some(State::Watched)
        } else {
            None
        }
    }
}

/// What `draw` needs beside the per-technique map to write the default panel and each technique's
/// panel.
pub(crate) struct Context<'a> {
    pub(crate) sources: &'a [v1::RuleSet],
    pub(crate) rules: &'a [Drawn<'a>],
    pub(crate) core_count: usize,
    pub(crate) findings: &'a v1::Findings,
    pub(crate) off: Option<Off<'a>>,
}

/// What does not watch now, said above the grid.
#[derive(Clone, Copy)]
pub(crate) enum Off<'a> {
    /// No published rule: the event level's state, in the core's words.
    Events(&'a str),
    /// No rule at all, while the status counts events among what is watched: the collector records
    /// them and no watcher runs. The event level's state, in the core's words.
    Rules(&'a str),
    /// Nothing at all: no watcher runs, and no event is recorded.
    All,
}

/// A technique id as the grid counts it: a sub-technique as its parent.
fn parent(t: &str) -> &str {
    t.split('.').next().unwrap_or(t)
}

/// Whether `id` is a well-formed MITRE parent technique id (`T` followed by four ASCII digits),
/// the only form linked to `attack.mitre.org`.
fn is_mitre_id(id: &str) -> bool {
    id.strip_prefix('T')
        .is_some_and(|rest| rest.len() == 4 && rest.bytes().all(|b| b.is_ascii_digit()))
}

/// Every technique a rule, a core rule or an open finding names, as parents, with what each says
/// of it. The core's own rules watch while a watcher runs (`core_watches`).
pub(crate) fn known<'a>(
    rules: &'a [Drawn<'a>],
    core: &'a [v1::CoreRule],
    core_watches: bool,
    open: &'a [Open<'a>],
) -> BTreeMap<&'a str, Known<'a>> {
    let mut out: BTreeMap<&str, Known<'a>> = BTreeMap::new();
    let tags = |d: &'a Drawn<'a>| d.rule.techniques_text.iter().map(|t| parent(t));
    let mut rule_techs: HashMap<&str, Vec<&str>> = HashMap::new();
    for d in rules {
        for t in tags(d).collect::<BTreeSet<&str>>() {
            let k = out.entry(t).or_default();
            if d.watching {
                k.published.push(d);
            }
            if d.week > 0 {
                k.matched.push(d);
                k.matches += d.week;
            }
            rule_techs.entry(d.rule.name.as_str()).or_default().push(t);
        }
    }
    for c in core {
        if let Some(t) = c.technique.as_deref() {
            let t = parent(t);
            let k = out.entry(t).or_default();
            if core_watches {
                k.core.push(c);
            }
            rule_techs.entry(c.id.as_str()).or_default().push(t);
        }
    }
    for o in open {
        let mut techs: BTreeSet<&str> = BTreeSet::new();
        if let Some(t) = o.technique.as_deref() {
            techs.insert(parent(t));
        }
        if let Some(rule) = o.rule
            && let Some(of) = rule_techs.get(rule)
        {
            techs.extend(of.iter().copied());
        }
        for t in techs {
            out.entry(t).or_default().findings.push(o);
        }
    }
    out
}

/// Every tactic of the matrix with watched or matched/alerting techniques, in its state, the most
/// telling first and then by id. Empty tactics and unwatched techniques are omitted so the grid
/// shows only what Immunity watches here.
pub(crate) fn grid<'a>(
    attack: &'a Attack,
    known: &BTreeMap<&str, Known<'_>>,
) -> Vec<(&'a Tactic, Vec<(&'a str, State)>)> {
    (attack.tactics.iter())
        .filter_map(|t| {
            let mut squares: Vec<(&str, State)> = (t.techniques.iter())
                .filter_map(|tech| {
                    let s = known.get(tech.as_str()).and_then(Known::state)?;
                    Some((tech.as_str(), s))
                })
                .collect();
            if squares.is_empty() {
                return None;
            }
            squares.sort_by_key(|(tech, s)| (*s, *tech));
            Some((t, squares))
        })
        .collect()
}

/// The open findings of the answers, each with the technique `immunity finding <id>` names.
fn open<'a>(a: &'a Answers) -> Vec<Open<'a>> {
    let mut out = Vec::new();
    for l in &a.findings.findings {
        let Some(r) = l.finding.as_ref().filter(|r| is_open(r.state)) else {
            continue;
        };
        out.push(Open {
            id: r.id.as_str(),
            urgent: r.urgent,
            title: happened(l),
            place: l.where_text.as_str(),
            rule: r.rule.as_deref(),
            technique: (a.technique)(&r.id),
        });
    }
    out
}

/// What does not watch now by the status: `live` that published rules watch, `runs` that a watcher
/// runs. Whether events are watched is what the status counts (`ThisMac.watched`).
fn off(r: &v1::Status, live: bool, runs: bool) -> Option<Off<'_>> {
    let events = || off_words(r.event_level.as_ref()).0;
    let counted =
        (r.this_mac.iter().flat_map(|m| &m.watched)).any(|w| w.what == crate::covered::EVENTS);
    match (runs, live) {
        (false, _) if counted => Some(Off::Rules(events())),
        (false, _) => Some(Off::All),
        (true, false) => Some(Off::Events(events())),
        (true, true) => None,
    }
}

/// The section, from the status, the answer of `immunity rules` and the findings.
pub(crate) fn section(out: &mut String, r: &v1::Status, a: &Answers) -> Result<(), Box<dyn Error>> {
    // No published rule watches while the status does not say the rules watch program starts.
    let live = watched(r).is_some();
    let owned_rules;
    let rules_now = match (live, r.rules.as_ref()) {
        (true, Some(rn)) => rn,
        _ => {
            owned_rules = v1::RulesNow {
                watching: if live { None } else { Some(false) },
                ..r.rules.clone().unwrap_or_default()
            };
            &owned_rules
        }
    };
    let rules = drawn(&a.rules, rules_now);
    let core = a.rules.catalogue.as_ref().map_or(&[][..], |c| &c.rules);
    let open = open(a);
    let runs = live || crate::watcher::case(r).runs();
    let known = known(&rules, core, runs, &open);
    let ctx = Context {
        sources: &a.rules.sources,
        rules: &rules,
        core_count: core.len(),
        findings: &a.findings,
        off: off(r, live, runs),
    };
    draw(out, &known, &ctx)?;
    Ok(())
}

/// The levels whose matches open a finding, taken from `sigma::Level::raises` so the wording
/// cannot drift from the code.
fn raising_levels() -> String {
    use crate::sigma::Level as L;
    let levels: Vec<&str> = [L::Informational, L::Low, L::Medium, L::High, L::Critical]
        .into_iter()
        .filter(|l| l.raises())
        .map(L::as_str)
        .collect();
    levels.join(" or ")
}

/// The short description beside a published rule set in "Where the rules come from". Whether a
/// set's matches open a finding comes from `states_levels` on the answer, never from the set's
/// name.
fn set_words(s: &v1::RuleSet) -> String {
    let base = match s.publisher.as_str() {
        "SigmaHQ" => "open rules kept by the community".to_string(),
        "Elastic" => "open rules published by Elastic".to_string(),
        other => format!("open rules published by {other}"),
    };
    match s.states_levels {
        true => base,
        false => format!("{base}; a match is counted"),
    }
}

/// A rule's rating label for the technique's rule list and whether it is drawn stronger (`high`,
/// `critical`, or an unknown level read as highest).
fn rated(level: i32) -> (&'static str, bool) {
    match crate::screen::rule_level(level) {
        (0, ..) => ("no level", false),
        (rank, word, _) => (word, rank >= 4),
    }
}

/// The section for what is known of each technique.
pub(crate) fn draw(out: &mut String, known: &BTreeMap<&str, Known<'_>>, ctx: &Context<'_>) -> Out {
    let attack = attack();
    let none = Known::default();
    let of = |t: &str| known.get(t).unwrap_or(&none);
    let watched = (attack.names.keys()).filter(|t| of(t).watched()).count();
    let with_open = (attack.names.keys())
        .filter(|t| matches!(of(t).state(), Some(State::Now | State::Look)))
        .count();
    let seen_week = (attack.names.keys())
        .filter(|t| of(t).state() == Some(State::Matched))
        .count();
    let mut note = counted(watched as i64, "technique watched", "techniques watched");
    if with_open > 0 {
        write!(
            note,
            " · {} with an open finding",
            happens::num(with_open as u64)
        )?;
    }
    if seen_week > 0 {
        write!(note, " · {} seen this week", happens::num(seen_week as u64))?;
    }
    writeln!(
        out,
        "<section id=\"{ANCHOR}\">\n<div class=\"wsh\"><h2>{TITLE}</h2><span class=\"n\">{note}</span></div>",
    )?;
    if let Some(off) = ctx.off {
        let said = match off {
            Off::Events(state) => format!(
                "<strong>Events: {}.</strong> No published rule is watching now.",
                esc(state)
            ),
            Off::Rules(state) => format!(
                "<strong>Events: {}.</strong> No rule is watching now.",
                esc(state)
            ),
            Off::All => "<strong>Nothing is watched now.</strong>".to_string(),
        };
        writeln!(out, "<p class=\"tqo\">{said}</p>")?;
    }
    let grid = grid(attack, known);
    if grid.is_empty() {
        out.push_str(
            "<p class=\"empty\">No watched techniques, recent activity or open findings to show here.</p>\n",
        );
    } else {
        out.push_str("<ul class=\"tql\">");
        for s in State::SHOWN {
            write!(
                out,
                "<li><span class=\"tq {}\" aria-hidden=\"true\"></span>{}</li>",
                s.class(),
                crate::figures::capital(s.word())
            )?;
        }
        out.push_str("</ul>\n<div class=\"tqm\">\n<div class=\"tqg\">\n<p class=\"tqh\">What an attacker is trying to do<span>techniques watched</span></p>\n");
        let mut shown_techs: BTreeMap<&str, State> = BTreeMap::new();
        for (tactic, squares) in &grid {
            let n = squares.iter().filter(|(t, _)| of(t).watched()).count();
            write!(
                out,
                "<div class=\"tqt\"><span class=\"tqn\">{}</span><span class=\"tqk\" title=\"{}\">{n}</span><span class=\"tqs\">",
                Name::of(&tactic.name).html(),
                counted(n as i64, "technique watched", "techniques watched")
            )?;
            for (tech, s) in squares {
                shown_techs.entry(*tech).or_insert(*s);
                square(out, tech, *s, of(tech))?;
            }
            out.push_str("</span></div>\n");
        }
        out.push_str("</div>\n<div class=\"tqp\" aria-live=\"polite\">\n");
        intro_panel(out, ctx)?;
        for (tech, state) in shown_techs {
            technique_panel(out, attack, tech, state, of(tech), ctx)?;
        }
        out.push_str("</div>\n</div>\n");
    }
    // The techniques the rules name are the rules' words: each through the printer.
    let outside: Vec<String> = (known.keys())
        .filter(|t| !attack.names.contains_key(**t))
        .map(|t| Name::given(t).html())
        .collect();
    let mut said = String::new();
    if !outside.is_empty() {
        said = format!(
            "Named by the rules but not listed by ATT&amp;CK for macOS: {}. ",
            outside.join(", ")
        );
    }
    writeln!(
        out,
        "<p class=\"meta\">A sub-technique is counted as its parent. {said}Techniques from <a class=\"ext\" href=\"{MITRE_MATRIX}\" rel=\"noreferrer noopener\" target=\"_blank\">MITRE ATT&amp;CK {}</a>. {}</p>\n</section>",
        Name::of(&attack.release).html(),
        esc(MITRE)
    )?;
    Ok(())
}

/// The default panel shown when no square is selected (and always when scripting is off).
fn intro_panel(out: &mut String, ctx: &Context<'_>) -> Out {
    writeln!(
        out,
        "<div class=\"tpi\">\n<h3>How to read this</h3>\n<p>A technique is one way attackers work, from <a class=\"ext\" href=\"{MITRE_MATRIX}\" rel=\"noreferrer noopener\" target=\"_blank\">MITRE ATT&amp;CK</a>, a public catalogue that security tools share. A rule is a check that notices one technique. A square is a technique at least one rule watches on this Mac.</p>\n<h4>Where the rules come from</h4>\n<div class=\"tqw\">"
    )?;
    for s in ctx.sources {
        let watching_set = ctx
            .rules
            .iter()
            .any(|d| d.watching && d.rule.source == s.name);
        if !watching_set {
            continue;
        }
        let n = s.totals.as_ref().map_or(0, |t| t.evaluated + t.in_part);
        writeln!(
            out,
            "<span class=\"num\">{}</span><span><strong>{}</strong><span class=\"why\">{}</span></span>",
            happens::num(n),
            esc(&s.set),
            esc(&set_words(s)),
        )?;
    }
    if ctx.core_count > 0 {
        writeln!(
            out,
            "<span class=\"num\">{}</span><span><strong>Immunity Core&#39;s own</strong><span class=\"why\">for what no published rule covers, such as a program set to start by itself</span></span>",
            happens::num(ctx.core_count as u64),
        )?;
    }
    writeln!(
        out,
        "</div>\n<h4>What a match means</h4>\n<p>A rule matched something a program did. Ordinary programs do most of these things too, so only a rule its authors rate {} opens a finding. The rest are counted.</p>\n<p class=\"hint\" hidden>Select a square to see its rules and what they matched.</p>\n</div>",
        esc(&raising_levels()),
    )?;
    Ok(())
}

/// One technique's hidden detail panel: its header stays pinned and everything under it scrolls
/// as one inside the panel when longer than the panel.
fn technique_panel(
    out: &mut String,
    attack: &Attack,
    tech: &str,
    state: State,
    k: &Known<'_>,
    ctx: &Context<'_>,
) -> Out {
    let name = attack.names.get(tech).map_or("", String::as_str);
    write!(
        out,
        "<div class=\"tpd\" data-p=\"{}\" hidden>\n<div class=\"ph\"><h3><span class=\"tq {}\" aria-hidden=\"true\"></span>{} {}</h3>",
        Name::of(tech).attr(),
        state.class(),
        Name::of(tech).html(),
        Name::of(name).html(),
    )?;
    if is_mitre_id(tech) {
        write!(
            out,
            "<a class=\"ext\" href=\"https://attack.mitre.org/techniques/{tech}/\" rel=\"noreferrer noopener\" target=\"_blank\" title=\"This technique on attack.mitre.org\">MITRE</a>"
        )?;
    }
    out.push_str("</div>\n<div class=\"tpb\">\n");
    let tactics: Vec<String> = (attack.tactics.iter())
        .filter(|t| t.techniques.iter().any(|x| x == tech))
        .map(|t| Name::of(&t.name).html())
        .collect();
    if !tactics.is_empty() {
        writeln!(out, "<p class=\"pt\">{}</p>", tactics.join(" · "))?;
    }
    let about = attack.about.get(tech).map_or("", String::as_str);
    if !about.is_empty() {
        writeln!(out, "<p class=\"pd\">{}</p>", Name::of(about).html())?;
    }
    state_box(out, state, k, ctx.findings)?;
    watching_rules(out, k, ctx.sources)?;
    out.push_str("</div>\n</div>\n");
    Ok(())
}

/// The state box inside a technique's panel: open findings, matches this week (or both, findings
/// first), or watched with no recent match and no open finding.
fn state_box(out: &mut String, state: State, k: &Known<'_>, findings: &v1::Findings) -> Out {
    writeln!(out, "<div class=\"ps {}\">", state.class())?;
    if !k.findings.is_empty() {
        writeln!(
            out,
            "<p class=\"pw\">{} · {}</p>",
            crate::figures::capital(state.word()),
            counted(k.findings.len() as i64, "open finding", "open findings")
        )?;
        let mut open = k.findings.clone();
        open.sort_by_key(|f| !f.urgent);
        for f in open {
            write!(
                out,
                "<a class=\"pf\" href=\"#{}\">{}",
                esc(f.id),
                esc(&f.title)
            )?;
            if !f.place.is_empty() {
                write!(out, "<span>{}</span>", Name::given(f.place).html())?;
            }
            out.push_str("</a>\n");
        }
    }
    if !k.matched.is_empty() {
        let heading = match k.findings.is_empty() {
            true => format!(
                "Seen this week · {}, nothing open",
                counted(k.matches as i64, "match", "matches")
            ),
            false => format!(
                "Seen this week · {}",
                counted(k.matches as i64, "match", "matches")
            ),
        };
        let cls = if k.findings.is_empty() {
            "pw"
        } else {
            "pw pmh"
        };
        writeln!(out, "<p class=\"{cls}\">{heading}</p>")?;
        let mut rows = k.matched.clone();
        rows.sort_by(|a, b| {
            happens::rank(b.rule)
                .cmp(&happens::rank(a.rule))
                .then(b.week.cmp(&a.week))
                .then_with(|| {
                    (&a.rule.title_text, &a.rule.set).cmp(&(&b.rule.title_text, &b.rule.set))
                })
        });
        out.push_str("<div class=\"pm\"><span class=\"mh\">Rule that matched</span><span class=\"mh\">Rated</span><span class=\"mh mc\">Matches</span><span class=\"mh\">Became</span>");
        let mut all_counted = true;
        for d in &rows {
            let finding = happens::finding_of(findings, &d.rule.name);
            let (became_html, is_counted) = happens::became(d.rule, finding);
            all_counted &= is_counted;
            write!(
                out,
                "<span class=\"rt\">{}</span><span>{}</span><span class=\"mc\">{}</span><span>{became_html}</span>",
                Name::given(&d.rule.title_text).html(),
                esc(&happens::level_word(d.rule)),
                happens::num(d.week),
            )?;
        }
        out.push_str("</div>\n");
        if all_counted {
            out.push_str("<p class=\"pn\">A rule rated below high matches what ordinary programs do too. The match is counted and opens no finding.</p>\n");
        }
    }
    if k.findings.is_empty() && k.matched.is_empty() {
        out.push_str("<p class=\"pw\">Watched · no match this week, no open finding</p>\n");
    }
    out.push_str("</div>\n");
    Ok(())
}

/// The rules watching a technique now, grouped: Immunity Core's own first, then each published
/// set in the answer's order.
fn watching_rules(out: &mut String, k: &Known<'_>, sources: &[v1::RuleSet]) -> Out {
    let total = k.core.len() + k.published.len();
    writeln!(
        out,
        "<p class=\"lh\">Rules watching it here<span>{total}</span><a href=\"{DETAILS}/{}.html\" aria-label=\"All published rules\">All rules</a></p>",
        super::RULES
    )?;
    if total == 0 {
        out.push_str("<p class=\"meta\">No rule watching now names it.</p>\n");
        return Ok(());
    }
    out.push_str("<div class=\"tqrr ch\"><span class=\"rt\">Rule</span><span class=\"rd\">Looks at</span><span class=\"rl\">Rated</span></div>\n");
    if !k.core.is_empty() {
        let mut core_rules = k.core.clone();
        core_rules.sort_by(|a, b| (&a.short_title, &a.id).cmp(&(&b.short_title, &b.id)));
        writeln!(
            out,
            "<div class=\"tqgr\"><p class=\"gh\">Immunity Core&#39;s own<span>{}</span></p>",
            core_rules.len()
        )?;
        for c in core_rules {
            let (level, strong) = rated(c.severity);
            let hi = if strong { " hi" } else { "" };
            writeln!(
                out,
                "<div class=\"tqrr\"><span class=\"rt\">{}</span><span class=\"rd\">{}</span><span class=\"rl{hi}\">{level}</span></div>",
                esc(&c.short_title),
                esc(&c.kind),
            )?;
        }
        out.push_str("</div>\n");
    }
    let mut sets: Vec<(&str, &str)> = sources
        .iter()
        .map(|s| (s.name.as_str(), s.set.as_str()))
        .collect();
    for d in &k.published {
        if !sets.iter().any(|(name, _)| *name == d.rule.source) {
            sets.push((d.rule.source.as_str(), d.rule.set.as_str()));
        }
    }
    for (source, set_name) in sets {
        let mut group: Vec<&Drawn> = k
            .published
            .iter()
            .copied()
            .filter(|d| d.rule.source == source)
            .collect();
        if group.is_empty() {
            continue;
        }
        group.sort_by(|a, b| {
            (&a.rule.title_text, &a.rule.name).cmp(&(&b.rule.title_text, &b.rule.name))
        });
        writeln!(
            out,
            "<div class=\"tqgr\"><p class=\"gh\">{}<span>{}</span></p>",
            esc(set_name),
            group.len()
        )?;
        for d in group {
            let reads = if d.file_events {
                "file changes"
            } else {
                "program starts"
            };
            let (level, strong) = rated(d.rule.level);
            let hi = if strong { " hi" } else { "" };
            writeln!(
                out,
                "<div class=\"tqrr\"><span class=\"rt\">{}</span><span class=\"rd\">{reads}</span><span class=\"rl{hi}\">{level}</span></div>",
                Name::given(&d.rule.title_text).html(),
            )?;
        }
        out.push_str("</div>\n");
    }
    Ok(())
}

/// What a square's state says, in the core's words.
fn said(s: State, k: &Known<'_>) -> String {
    match s {
        State::Now | State::Look => format!("{}: an open finding names it", s.word()),
        State::Matched => format!(
            "{}: {}",
            s.word(),
            counted(k.matches as i64, "match", "matches")
        ),
        State::Watched => s.word().to_string(),
    }
}

/// Whose rules watch a technique, in the core's words.
fn who(k: &Known<'_>) -> String {
    let published = || {
        counted(
            k.published.len() as i64,
            "published rule",
            "published rules",
        )
    };
    let core = || counted(k.core.len() as i64, "rule", "rules");
    match (k.published.len(), k.core.len()) {
        (0, 0) => "no rule watching now names it".to_string(),
        (_, 0) => format!("{} watching now", published()),
        (0, _) => format!("{} of Immunity Core's own", core()),
        _ => format!(
            "{} watching now and {} of Immunity Core's own",
            published(),
            core()
        ),
    }
}

/// One technique's square in one of the tactics it serves. Its id, name, state and whose rules
/// watch it are its title, which stays as its tooltip and accessible name with or without the
/// script. MITRE's words are written in the printer's attribute form (`Name::attr`), the state
/// and the rules in the core's.
fn square(out: &mut String, tech: &str, s: State, k: &Known<'_>) -> Out {
    let attack = attack();
    let attr = |s: &str| Name::of(s).attr();
    let name = attack.names.get(tech).map_or("", String::as_str);
    let (t, n) = (attr(tech), attr(name));
    if matches!(s, State::Now | State::Look) {
        write!(
            out,
            "<a class=\"tq {}\" href=\"#open\" title=\"{t} {n}: {} · {} · open findings\" data-t=\"{t}\"></a>",
            s.class(),
            esc(&said(s, k)),
            esc(&who(k)),
        )?;
    } else {
        write!(
            out,
            "<span class=\"tq {}\" role=\"img\" title=\"{t} {n}: {} · {}\" data-t=\"{t}\"></span>",
            s.class(),
            esc(&said(s, k)),
            esc(&who(k)),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
