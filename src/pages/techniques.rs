//! The summary's section "Attack techniques watched", under the masthead: the ATT&CK techniques
//! for macOS watched, matched or named by an open finding here, a row for each tactic with at
//! least one shown technique in the matrix's order, in two columns. A row has the tactic's name,
//! how many of its techniques are watched, and a square for each shown technique, a sub-technique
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
//! what they name without the event level. While the status does not say the rules watch, one
//! line above the grid says so in its words for the level's state, as the masthead's chart does,
//! and no technique only published rules name is drawn as watched.
//!
//! A finding names the techniques of its rule (a published rule's `attack.t…` tags, a core rule's
//! technique) and the one `immunity finding <id>` gives as its `technique_text`. Its tier is
//! `FindingRef.urgent`, as the findings table groups the open ones.
//!
//! Under the grid a readout of fixed height says what a square is while pointed at or focused.
//! The page's one script (`src/happens.js`) sets it as text from the square's title, data and
//! row, without sticky pinning. Without the script every square has its id, name, state and whose
//! rules watch it as its title, also its accessible name.
//!
//! The list of techniques is MITRE's, `rules/attack/macos.json` with its NOTICE, compiled in,
//! each with the first sentence of MITRE's description of it. Text from that file and from rules
//! is printed through `secrets::Name`.

use super::findings_table::is_open;
use crate::contract::v1;
use crate::happens::{Drawn, drawn, off_words, watched};
use crate::secrets::Name;
use crate::view::{Answers, Out, counted, esc};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::error::Error;
use std::fmt::Write;
use std::sync::OnceLock;

/// The section's anchor and its heading.
pub const ANCHOR: &str = "techniques";
const TITLE: &str = "Attack techniques watched";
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

    /// The state's word, which the legend, the title and the readout use.
    fn word(self) -> &'static str {
        match self {
            State::Now => "needs you now",
            State::Look => "to look at",
            State::Matched => "matched this week",
            State::Watched => "watched",
        }
    }
}

/// What the section knows of one technique.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct Known {
    /// Published rules watching now that name it.
    published: usize,
    /// The core's own rules that name it.
    core: usize,
    /// The matches this week of the rules that name it, a rule counted once however many of its
    /// sub-techniques it names.
    matches: u64,
    /// An open finding names it: `Some(true)` when one of them needs the person now.
    finding: Option<bool>,
}

impl Known {
    fn watched(&self) -> bool {
        self.published + self.core > 0
    }

    pub(crate) fn state(&self) -> Option<State> {
        match self.finding {
            Some(true) => Some(State::Now),
            Some(false) => Some(State::Look),
            None if self.matches > 0 => Some(State::Matched),
            None if self.watched() => Some(State::Watched),
            None => None,
        }
    }
}

/// An open finding as the section reads it: whether it needs the person now, the rule that raised
/// it, and the technique `immunity finding <id>` names for it.
pub(crate) struct Open<'a> {
    pub(crate) urgent: bool,
    pub(crate) rule: Option<&'a str>,
    pub(crate) technique: Option<String>,
}

/// A technique id as the grid counts it: a sub-technique as its parent.
fn parent(t: &str) -> &str {
    t.split('.').next().unwrap_or(t)
}

/// Every technique a rule, a core rule or an open finding names, as parents, with what each says
/// of it.
pub(crate) fn known<'a>(
    rules: &'a [Drawn],
    core: &'a [v1::CoreRule],
    open: &'a [Open],
) -> BTreeMap<&'a str, Known> {
    let mut out: BTreeMap<&str, Known> = BTreeMap::new();
    let tags = |d: &'a Drawn| d.rule.techniques_text.iter().map(|t| parent(t));
    let mut rule_techs: HashMap<&str, Vec<&str>> = HashMap::new();
    for d in rules {
        for t in tags(d).collect::<BTreeSet<&str>>() {
            let k = out.entry(t).or_default();
            k.published += usize::from(d.watching);
            k.matches += d.week;
            rule_techs.entry(d.rule.name.as_str()).or_default().push(t);
        }
    }
    for c in core {
        if let Some(t) = c.technique.as_deref() {
            let t = parent(t);
            out.entry(t).or_default().core += 1;
            rule_techs.entry(c.id.as_str()).or_default().push(t);
        }
    }
    for o in open {
        let mut mark = |t: &'a str| {
            let k = out.entry(t).or_default();
            k.finding = Some(k.finding == Some(true) || o.urgent);
        };
        if let Some(t) = o.technique.as_deref() {
            mark(parent(t));
        }
        if let Some(rule) = o.rule
            && let Some(techs) = rule_techs.get(rule)
        {
            for &t in techs {
                mark(t);
            }
        }
    }
    out
}

/// Every tactic of the matrix with watched or matched/alerting techniques, in its state, the most
/// telling first and then by id. Empty tactics and unwatched techniques are omitted so the grid
/// shows only what Immunity watches here.
pub(crate) fn grid<'a>(
    attack: &'a Attack,
    known: &BTreeMap<&str, Known>,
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
fn open<'a>(a: &'a Answers) -> Result<Vec<Open<'a>>, Box<dyn Error>> {
    let refs = (a.findings.findings.iter()).filter_map(|l| l.finding.as_ref());
    let mut out = Vec::new();
    for r in refs.filter(|r| is_open(r.state)) {
        out.push(Open {
            urgent: r.urgent,
            rule: r.rule.as_deref(),
            technique: (a.finding)(&r.id)?.and_then(|f| f.technique_text),
        });
    }
    Ok(out)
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
    let open = open(a)?;
    let known = known(&rules, core, &open);
    let off = (!live).then(|| off_words(r.event_level.as_ref()).0);
    draw(out, &known, off)?;
    Ok(())
}

/// The section for what is known of each technique; `off`, the level's state in the status's
/// words while no published rule watches.
pub(crate) fn draw(out: &mut String, known: &BTreeMap<&str, Known>, off: Option<&str>) -> Out {
    let attack = attack();
    let none = Known::default();
    let of = |t: &str| known.get(t).unwrap_or(&none);
    let watched = (attack.names.keys()).filter(|t| of(t).watched()).count();
    writeln!(
        out,
        "<section id=\"{ANCHOR}\">\n<div class=\"wsh\"><h2>{TITLE}</h2><span class=\"n\">{}, by what an attacker is trying to do</span></div>",
        counted(watched as i64, "technique watched", "techniques watched")
    )?;
    if let Some(state) = off {
        writeln!(
            out,
            "<p class=\"tqo\"><strong>Program starts: {}.</strong> No published rule is watching now, so only techniques Immunity Core's own rules watch, recent matches or open findings are shown.</p>",
            esc(state)
        )?;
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
                super::capital(s.word())
            )?;
        }
        out.push_str("</ul>\n<div class=\"tqg\">\n");
        for column in grid.chunks(grid.len().div_ceil(2).max(1)) {
            out.push_str("<div class=\"tqc\">\n");
            for (tactic, squares) in column {
                let n = squares.iter().filter(|(t, _)| of(t).watched()).count();
                write!(
                    out,
                    "<div class=\"tqt\"><span class=\"tqn\">{}</span><span class=\"tqk\" title=\"{}\">{n}</span><span class=\"tqs\">",
                    Name::of(&tactic.name).html(),
                    counted(n as i64, "technique watched", "techniques watched")
                )?;
                for (tech, s) in squares {
                    square(out, tech, *s, of(tech))?;
                }
                out.push_str("</span></div>\n");
            }
            out.push_str("</div>\n");
        }
        out.push_str("</div>\n");
        readout(out)?;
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
        "<p class=\"meta\">A sub-technique is counted as its parent. {said}Techniques from MITRE ATT&amp;CK {}. {}</p>\n</section>",
        Name::of(&attack.release).html(),
        esc(MITRE)
    )?;
    Ok(())
}

/// The readout under the grid, of fixed height: what the squares are and which techniques are
/// not drawn, until the script sets in it what a square pointed at or focused says. Which are not
/// drawn stands in the last line, the one the style sheet lets wrap at every width, so it is read
/// whole. Its lines are named for the script.
fn readout(out: &mut String) -> Out {
    out.push_str("<div class=\"tqr\" aria-live=\"polite\"><p data-r=\"t\">Each square is one ATT&amp;CK technique for macOS, in each tactic it serves.</p><p data-r=\"s\">A square's title says what it is, its state and whose rules watch it.</p><p class=\"tqd\" data-r=\"d\">A technique no rule watches, with no match this week and no open finding, is not drawn.</p></div>\n");
    Ok(())
}

/// What a square's state says, in the core's words.
fn said(s: State, k: &Known) -> String {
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
fn who(k: &Known) -> String {
    let published = || counted(k.published as i64, "published rule", "published rules");
    let core = || counted(k.core as i64, "rule", "rules");
    match (k.published, k.core) {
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
/// watch it are its title, which a browser shows and reads as its name without the script. The
/// script's readout takes the same from the title, the tactics from the rows the technique's
/// squares are in, and MITRE's first sentence of what the technique is from `data-d`. MITRE's
/// words are written in the printer's attribute form (`Name::attr`), the state and the rules in
/// the core's.
fn square(out: &mut String, tech: &str, s: State, k: &Known) -> Out {
    let attack = attack();
    let attr = |s: &str| Name::of(s).attr();
    let name = attack.names.get(tech).map_or("", String::as_str);
    let about = attack.about.get(tech).map_or("", String::as_str);
    let (t, n) = (attr(tech), attr(name));
    if matches!(s, State::Now | State::Look) {
        write!(
            out,
            "<a class=\"tq {}\" href=\"#open\" title=\"{t} {n}: {} · {} · open findings\" data-t=\"{t}\" data-n=\"{n}\" data-d=\"{}\"></a>",
            s.class(),
            esc(&said(s, k)),
            esc(&who(k)),
            attr(about)
        )?;
    } else {
        write!(
            out,
            "<span class=\"tq {}\" role=\"img\" title=\"{t} {n}: {} · {}\" data-t=\"{t}\" data-n=\"{n}\" data-d=\"{}\"></span>",
            s.class(),
            esc(&said(s, k)),
            esc(&who(k)),
            attr(about)
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
