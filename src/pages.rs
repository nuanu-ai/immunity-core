//! The pages a person lands on: the summary, which answers what the app answers; what is
//! watched on this Mac, kind by kind; and what is beyond it. Every sentence is in plain
//! words: what something means for the owner, and whether he can do something about it.
//! The summary says a state at the top, and counts what could not be read, as the default status
//! decides them (`overview::told`); what is read, a row for each group never calmer than a kind
//! it sums, and the table of every kind, a row drawn as a fault only by a fault of the status
//! (`read.rs`); each thing that could not be read in full, once, in its own section; and
//! every limit of this version here once, collapsed, at its end (`not_read_here.rs`).
//! Whether a thing not covered is a fault or a limit is the status's word (`Uncovered.fault`):
//! the pages decide neither. The other pages are reached from the links at the bottom of the
//! summary.
//!
//! Every link on the summary leads to a section that lists exactly what its label says,
//! under a heading that says it, first thing on arrival.
//!
//! Every page is drawn from the messages the commands answer (`view::Answers` and the status),
//! and prints names and text from a source through `secrets::Name` and `secrets::Said` alone;
//! `esc` is for the core's own words, as on every page of the view.

pub(crate) mod beyond;
pub(crate) mod coverage;
pub(crate) mod findings_table;
mod masthead;
mod not_read;
mod read;
pub(crate) mod rules;
mod techniques;
pub(crate) mod this_mac;
pub(crate) mod vulnerabilities;

use crate::contract::v1;
use crate::covered::Latest;
use crate::escaped::esc;
use crate::figures::counted;
use crate::secrets::{Name, Said};
use crate::view::{self, FOOT, Out};
use crate::view_paths::{self, DETAILS, RULES, THREAT_DATA_TITLE};
// The band is read by the tests of the status's text, which say the same faults.
#[cfg(test)]
pub(crate) use masthead::{Band, band};
use masthead::{TERMINAL, fault_html, state};
use read::installed_whole;
pub(crate) use read::read_index;
use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::Write;

/// The person's pages of details, by file name in the folder of details.
pub const THIS_MAC: &str = "this-mac";
/// The heading of that page, which a link to it is named by.
pub const THIS_MAC_TITLE: &str = "What is watched on this Mac";
pub const BEYOND: &str = "beyond";
/// Every source of threat data, with the list of vulnerabilities used in attacks.
pub const THREAT_DATA: &str = "threats";
/// The heading of the page of published rules (`RULES`) and of the summary's section about it.
const RULES_TITLE: &str = "Published rules";
pub const TECHNICAL: &str = "technical";
pub const VULNERABILITIES: &str = "vulnerabilities";
/// What was read and how completely, from the coverage summary of the status.
pub const COVERAGE: &str = "coverage";
/// The heading of that page, which the link to it is named by.
const COVERAGE_TITLE: &str = "What was read and how completely";

/// The link back to the summary, on every page of details.
const BACK: &str = "<nav class=\"meta\"><a href=\"../view.html\">← What needs a look</a></nav>\n";

/// The anchor of a kind of watched thing: its words in lower case, joined by dashes.
pub fn anchor(what: &str) -> String {
    what.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>()
        .join("-")
}

/// Names from `_text` fields, each in its own element, joined by commas.
fn names(all: &[String]) -> String {
    let shown: Vec<String> = all.iter().map(|n| Name::given(n).html()).collect();
    shown.join(", ")
}

/// A reason a message gives whole, cut where it is shown.
fn said(whole: &str) -> String {
    Said::of(&crate::contract::unescape(whole)).html()
}

/// `1,234`.
fn grouped(n: i64) -> String {
    counted(n, "", "").trim_end().to_string()
}

/// Every page the view writes, as its path relative to the store's folder and its HTML: the
/// summary first, then the pages its links lead a person to (`pages.rs`). Each is drawn from what
/// the commands answer (`Answers`, and the result `immunity status --json` gives), so the two say
/// the same.
pub fn pages(
    result: &crate::contract::v1::Status,
    answers: &view::Answers,
    now: i64,
) -> Result<Vec<(String, String)>, Box<dyn Error>> {
    // This Mac's page lists every watched file on it, so it asks as `immunity machine <this Mac>
    // --files-anywhere` does.
    let this = (result.this_mac.as_ref()).and_then(|m| m.id_text.as_deref());
    let machine = match this {
        Some(id) => (answers.machine)(id, true)?,
        None => None,
    };
    let empty_vulnerabilities = crate::contract::v1::Vulnerabilities::default();
    let vulnerabilities = answers
        .vulnerabilities
        .as_ref()
        .unwrap_or(&empty_vulnerabilities);
    let detail = |name: &str| format!("{}/{name}.html", view_paths::DETAILS);
    let mut pages = vec![
        (view::SUMMARY.to_string(), summary(result, answers, now)?),
        (
            detail(THIS_MAC),
            this_mac::page(result, machine.as_ref(), now),
        ),
        (
            detail(BEYOND),
            beyond::page(result, &answers.statements, &answers.machine, now)?,
        ),
        (detail(TECHNICAL), technical()),
        (
            detail(VULNERABILITIES),
            vulnerabilities::page(vulnerabilities, result, now),
        ),
        (
            detail(THREAT_DATA),
            vulnerabilities::threat_data(result, now),
        ),
        (detail(RULES), rules::page(&answers.rules, result, now)),
        (detail(COVERAGE), coverage::page(result, now)),
    ];
    for (anchor, title) in view_paths::SECTIONS {
        pages.push((
            view_paths::section_file(anchor),
            section_page(anchor, title),
        ));
    }
    Ok(pages)
}

/// The pages that show what the event level counts, as `pages` makes them: the summary and the
/// page of rules. When only `events::basis` moved since the pages were made, these alone are
/// written again.
pub fn event_pages(
    result: &crate::contract::v1::Status,
    answers: &view::Answers,
    now: i64,
) -> Result<Vec<(String, String)>, Box<dyn Error>> {
    Ok(vec![
        (view::SUMMARY.to_string(), summary(result, answers, now)?),
        (
            format!("{}/{}.html", view_paths::DETAILS, RULES),
            rules::page(&answers.rules, result, now),
        ),
    ])
}

/// A page that only sends the browser on to the summary at one section, with a plain link
/// for a browser that does not follow the refresh. No script.
fn section_page(anchor: &str, title: &str) -> String {
    let target = format!("../{}#{}", view::SUMMARY, esc(anchor));
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta http-equiv=\"refresh\" content=\"0; url={target}\">\n<title>{title}</title>\n\
         </head>\n<body>\n<p><a href=\"{target}\">{title}</a></p>\n</body>\n</html>\n",
        title = esc(title)
    )
}

/// The summary page, a report read from the top: the state in the panel's words, with one line
/// on what it rests on; the attack techniques watched (`techniques.rs`); the findings as a table,
/// open, answered and all, each row opening in place to its evidence as `immunity finding` gives
/// it; what is read, group by group, with the table of every kind under them (`read.rs`); right
/// under it each thing that could not be read, in full (`not_read`); "As it happens", every
/// event checked against published rules (`happens.rs`); once, collapsed, what this
/// version does not read here (`not_read_here.rs`); and a line of links to the other pages.
/// Drawn from what the commands answer alone, the status first, so the two agree.
pub fn summary(
    r: &v1::Status,
    answers: &view::Answers,
    now: i64,
) -> Result<String, Box<dyn Error>> {
    let mut out = view::head("What needs a look").replacen("<body>", "<body class=\"summary\">", 1);
    // Whether a thing not covered is a fault or a limit is the status's word.
    let limits: Vec<&v1::Uncovered> = r.not_covered.iter().filter(|u| !u.fault).collect();
    state(&mut out, r, now)?;
    techniques::section(&mut out, r, answers)?;
    findings_table::table(&mut out, answers, now)?;
    read::watched_table(&mut out, r, now)?;
    not_read::section(&mut out, r)?;
    crate::happens::draw(&mut out, r, &answers.rules, &answers.findings, now)?;
    crate::not_read_here::section(&mut out, &limits)?;
    links(&mut out, r, now)?;
    out.push_str(FOOT);
    Ok(out)
}

/// The button beside the command an agent reads a finding with, fixed: the one script shows it
/// and copies the text of the command beside it (`src/happens.js`), so without the script there
/// is no button. Its icon is drawn by the style sheet, so a summary with many findings stays small.
pub(crate) const COPY: &str = "<button class=\"copy\" type=\"button\" aria-label=\"Copy the command\" title=\"Copy the command\" hidden></button>";

/// The anchor of what could not be read, on the summary.
pub const NOT_READ: &str = "not-read";
/// Its heading.
const NOT_READ_TITLE: &str = "Could not be read";

/// The links to the other pages, and when the page was made and on which Mac.
fn links(out: &mut String, r: &v1::Status, now: i64) -> Out {
    let name = r.this_mac.as_ref().and_then(|m| m.name_text.as_deref());
    writeln!(
        out,
        "<footer class=\"links\">\n<a href=\"{DETAILS}/{RULES}.html\">{RULES_TITLE}</a>\n<a href=\"{DETAILS}/{TECHNICAL}.html\">Technical details</a>\n</footer>\n<p class=\"wfoot\">Page made at {} by immunity view{}</p>",
        view::when(now, now),
        name.map_or(String::new(), |n| format!(
            " on <span class=\"mono\">{}</span>",
            Name::given(n).html()
        ))
    )?;
    Ok(())
}

/// What is told apart from a thing's words, as safe HTML: each example the status gives with what
/// its source said, cut as the status gives it, then what sources said of it, such as why a
/// download failed; and last, how many things it names past those examples, as the terminal
/// counts them.
pub(crate) fn apart(u: &v1::Uncovered) -> Vec<String> {
    let mut out: Vec<String> = (u.examples.iter())
        .map(|e| {
            let name = Name::given(&e.name_text).html();
            match &e.reason_text {
                Some(r) => format!("{name}: {}", Said::given(r).html()),
                None => name,
            }
        })
        .collect();
    out.extend(u.value_text.as_deref().map(|v| Said::given(v).html()));
    let more = u.count.saturating_sub(u.examples.len() as u64);
    if !u.examples.is_empty() && more > 0 {
        out.push(format!(
            "<span class=\"muted\">and {} more</span>",
            grouped(more as i64)
        ));
    }
    out
}

/// At most this many readings are named under a list that is not whole.
const GAPS_SHOWN: usize = 3;

/// What a list cannot claim, as safe HTML, from the latest readings that fill it: `None` when
/// there is at least one and every one is full and fresh, that is taken by the latest check and
/// dated no later than now (`store::age`); else a sentence naming each one that is not, with why
/// and when it was last read in full, and `extra`, what else the list rests on that is not
/// current, each already safe HTML. A list states that nothing is there only when this is `None`
/// (`absent`).
fn unread(
    readings: &[&Latest],
    latest_run: Option<i64>,
    now: i64,
    extra: &[String],
) -> Option<String> {
    let fresh = |r: &Latest| crate::look::fresh(r.at, latest_run, now);
    let mut seen = BTreeSet::new();
    let mut said: Vec<String> = readings
        .iter()
        .filter(|r| r.completeness != "full" || !fresh(r))
        .map(|r| {
            let why = match (r.completeness.as_str(), r.reason.as_deref()) {
                ("full", _) if latest_run.is_none_or(|run| r.at < run) => {
                    "not read at the latest check".to_string()
                }
                ("full", _) if crate::store::age(r.at, now).is_none() => {
                    crate::store::AHEAD.to_string()
                }
                ("full", _) => format!(
                    "read more than {} hours ago",
                    crate::store::FRESH_FOR / 3600
                ),
                // What the reader's source said, given whole: cut where it is printed.
                (_, Some(reason)) => Said::of(reason).html(),
                (_, None) => "not read in full".to_string(),
            };
            let last = r.last_full.map_or("never read in full".to_string(), |at| {
                format!("last read in full {}", view::when(at, now))
            });
            format!("{} ({why}; {last})", esc(&r.kind))
        })
        .filter(|s| seen.insert(s.clone()))
        .collect();
    if said.len() > GAPS_SHOWN {
        let more = said.len() - GAPS_SHOWN;
        said.truncate(GAPS_SHOWN);
        said.push(format!("and {more} more"));
    }
    said.extend(extra.iter().cloned());
    if readings.is_empty() && extra.is_empty() {
        return Some(NOT_READ_YET.to_string());
    }
    (!said.is_empty()).then(|| {
        format!(
            "Not read in full, so this list may not be whole: {}.",
            said.join("; ")
        )
    })
}

/// What a list says of a kind that has no reading yet.
const NOT_READ_YET: &str = "Not read yet, so what is here is not known.";

/// Writes what a list rests on when it is not whole, as safe HTML, and, for an empty list, that
/// nothing is there only when it is (`unread`).
fn coverage_of_list(out: &mut String, unread: Option<&str>, empty: bool, absent: &str) {
    match unread {
        // What `unread` says, whose sources' words went through the printer.
        Some(said) => {
            out.push_str("<p class=\"muted\">");
            out.push_str(said);
            out.push_str("</p>\n");
        }
        None if empty => {
            out.push_str("<p class=\"muted\">");
            out.push_str(&esc(absent));
            out.push_str("</p>\n");
        }
        None => {}
    }
}

/// The top of a page of details for a person: its title, and under it a line already safe HTML,
/// such as the times it rests on (`view::when`).
fn top(title: &str, meta: &str) -> String {
    let mut out = view::head(title);
    out.push_str(BACK);
    out.push_str(&format!(
        "<header>\n<h1>{}</h1>\n<p class=\"meta\">{}</p>\n</header>\n",
        esc(title),
        meta
    ));
    out
}

/// The technical pages, each in a line: everything the program keeps, as it keeps it.
pub fn technical() -> String {
    let mut out = top(
        "Technical details",
        "Everything the program keeps, as it keeps it: for your agent, or for a closer look.",
    );
    out.push_str("<section id=\"technical\">\n<ul class=\"counts\">\n");
    out.push_str(&format!(
        "<li><a href=\"{THIS_MAC}.html\">{THIS_MAC_TITLE}: every kind of place, its things and its rules</a></li>\n<li><a href=\"{VULNERABILITIES}.html\">Known vulnerabilities in the packages your projects use</a></li>\n"
    ));
    out.push_str(&format!(
        "<li><a href=\"{BEYOND}.html\">Beyond this Mac: servers with what was read on each, your other devices, other people's devices, and machines you set aside</a></li>\n"
    ));
    out.push_str(&format!(
        "<li><a href=\"{THREAT_DATA}.html\">{THREAT_DATA_TITLE}: every source of known vulnerabilities, and the list of those used in attacks</a></li>\n"
    ));
    out.push_str(&format!(
        "<li><a href=\"{COVERAGE}.html\">{COVERAGE_TITLE}: every kind of reading that was not full, with why</a></li>\n"
    ));
    out.push_str("</ul>\n</section>\n");
    out.push_str(FOOT);
    out
}

#[cfg(test)]
mod tests {
    use super::masthead::*;
    use super::*;
    use crate::covered::{self, YOU};
    use crate::overview::Of;

    /// A masthead that cannot tell says why in the status's own reason for what needs a look, and
    /// a reason the status gives for another of its sections is not taken for it.
    #[test]
    fn a_masthead_that_cannot_tell_gives_the_status_s_reason_for_what_needs_a_look_alone() {
        let r = v1::Status {
            not_computed: vec![
                v1::NotComputed {
                    section: "rules".to_string(),
                    reason: "the rules were not read".to_string(),
                },
                v1::NotComputed {
                    section: "needs_a_look".to_string(),
                    reason: "the findings were not read".to_string(),
                },
            ],
            ..Default::default()
        };
        let mut out = String::new();
        state(&mut out, &r, 1_000_000).unwrap();
        assert!(
            out.contains("<h1>I can't tell</h1>")
                && out.contains("the findings were not read")
                && !out.contains("the rules were not read"),
            "{out}"
        );
    }

    /// The masthead's glyph, the name above its words and its words are the status's headline:
    /// the calm disc, "Calm" in green and "Nothing needs you" only for `calm`; the ring, "In part"
    /// and words that speak only of what was read for `in_part`; the clock for `stale`; and the
    /// question mark and "Not known" for a headline not known. How this Mac is watched is said by
    /// the message's watcher, and one not live is never said to be.
    #[test]
    fn a_page_draws_the_calm_disc_and_says_nothing_needs_you_only_for_a_calm_headline() {
        let now = 1_000_001;
        let draw = |r: &v1::Status| {
            let mut out = String::new();
            state(&mut out, r, now).unwrap();
            out
        };
        // A status that is calm by the core's rule: fresh, nothing to look at, this Mac watched
        // whole by a live watcher.
        let calm = crate::headline::headed(v1::Status {
            this_mac: Some(v1::ThisMac {
                state: v1::ThisMacState::Watched as i32,
                live: true,
                checked_at: Some(now - 1),
                fresh: true,
                ..Default::default()
            }),
            watching: Some(v1::Watcher::default()),
            needs_a_look: Some(v1::NeedsALook::default()),
            ..Default::default()
        });
        assert_eq!(calm.headline, v1::Headline::Calm as i32);
        let drawn = draw(&calm);
        assert!(
            drawn.contains(GLYPH_CALM)
                && drawn.contains("<h1>Nothing needs you</h1>")
                && drawn.contains("Watching live"),
            "{drawn}"
        );
        // Every other headline, set by hand to pick the glyph, never draws the calm disc.
        let band = |headline: v1::Headline| {
            let mut r = calm.clone();
            r.headline = headline as i32;
            draw(&r)
        };
        let kicker = |tone: &str, glyph: &str, named: &str| {
            format!("<p class=\"kicker{tone}\">{glyph}<span>{named}</span></p>")
        };
        assert!(
            drawn.contains(&kicker(" calm", GLYPH_CALM, "Calm")),
            "{drawn}"
        );
        for (headline, glyph, tone, named) in [
            (v1::Headline::InPart, GLYPH_PART, " look", "In part"),
            (v1::Headline::Stale, GLYPH_STALE, "", "Not fresh"),
            (v1::Headline::NotChecked, GLYPH_STALE, "", "Not checked"),
            (
                v1::Headline::NeedsALook,
                GLYPH_LOOK,
                " look",
                "Needs a look",
            ),
            (v1::Headline::Unknown, GLYPH_UNKNOWN, "", "Not known"),
            (v1::Headline::Unspecified, GLYPH_UNKNOWN, "", "Not known"),
        ] {
            let drawn = band(headline);
            assert!(
                drawn.contains(&kicker(tone, glyph, named))
                    && !drawn.contains(GLYPH_CALM)
                    && !drawn.contains("kicker calm")
                    && !drawn.contains("Nothing needs you"),
                "{headline:?}: {drawn}"
            );
        }
        let part = band(v1::Headline::InPart);
        assert!(
            part.contains("<h1>No finding is open in what was read</h1>"),
            "{part}"
        );
        // Catching up: kicker "Catching up" with no alarm colour, calm's heading, never calm's disc.
        let catching = band(v1::Headline::CatchingUp);
        assert!(
            catching.contains(&kicker("", GLYPH_CATCHING_UP, "Catching up"))
                && catching.contains("<h1>Nothing needs you</h1>")
                && !catching.contains(GLYPH_CALM)
                && !catching.contains("kicker calm"),
            "{catching}"
        );
        // A value this build does not know is not known, never calm.
        let mut r = calm.clone();
        r.headline = 99;
        assert!(draw(&r).contains(&kicker("", GLYPH_UNKNOWN, "Not known")));
        // Red only while a finding needs the person now.
        r.headline = v1::Headline::NeedsALook as i32;
        r.needs_a_look = Some(v1::NeedsALook {
            total: 3,
            urgent_total: 1,
            ..Default::default()
        });
        let urgent = draw(&r);
        assert!(
            urgent.contains(&kicker(" now", GLYPH_NOW, "Needs a look"))
                && urgent.contains("<h1>1 needs you now · 2 to look at</h1>"),
            "{urgent}"
        );
        // Equal grouped and finding counts produce the exact same masthead as before; when a group
        // joins several, the headline counts groups with no parenthesis and the count of findings
        // sits in the quiet line under it.
        r.needs_a_look = Some(v1::NeedsALook {
            total: 3,
            urgent_total: 1,
            grouped_total: Some(3),
            urgent_grouped_total: Some(1),
            ..Default::default()
        });
        let equal = draw(&r);
        assert_eq!(equal, urgent);
        assert!(!equal.contains("3 findings"), "{equal}");
        r.needs_a_look = Some(v1::NeedsALook {
            total: 18,
            urgent_total: 0,
            grouped_total: Some(2),
            urgent_grouped_total: Some(0),
            ..Default::default()
        });
        let grouped_page = draw(&r);
        assert!(
            grouped_page.contains("<h1>2 to look at</h1>")
                && grouped_page.contains("<p class=\"sub\">18 findings · "),
            "{grouped_page}"
        );
        r.needs_a_look = Some(v1::NeedsALook {
            total: 27,
            urgent_total: 2,
            grouped_total: Some(11),
            urgent_grouped_total: Some(2),
            ..Default::default()
        });
        let both = draw(&r);
        assert!(
            both.contains("<h1>2 need you now · 9 to look at</h1>")
                && both.contains("<p class=\"sub\">27 findings · "),
            "{both}"
        );
        // When the headline is not `needs_a_look`, the findings count is not added to the sub line.
        r.headline = v1::Headline::Stale as i32;
        let stale_with_counts = draw(&r);
        assert!(
            !stale_with_counts.contains("27 findings"),
            "{stale_with_counts}"
        );
        // In part never stands bare: whatever reason `headline_because` gives, a reason this
        // build does not know among them, a line under the masthead says what kept it from calm.
        use v1::HeadlineBecause as B;
        for because in [
            B::Watcher,
            B::ThisMac,
            B::Coverage,
            B::NotCovered,
            B::EventLevel,
            B::LastRun,
            B::Evaluator,
        ]
        .map(|b| b as i32)
        .into_iter()
        .chain([99])
        {
            let mut r = calm.clone();
            (r.headline, r.headline_because) = (v1::Headline::InPart as i32, vec![because]);
            let drawn = draw(&r);
            let faults = &drawn[drawn.find("<div class=\"faults\">").expect(&drawn)..];
            assert!(
                faults.contains("<p class=\"sub fault\">! ") && drawn.contains("In part"),
                "{because}: {drawn}"
            );
        }
        // Routine evaluator delay gives `catching_up` with `…` in the masthead, not a fault or unread.
        let mut held = calm.clone();
        held.event_level = Some(v1::EventLevel {
            state: v1::CollectorState::Running as i32,
            evaluator_state: Some(v1::EvaluatorState::Behind as i32),
            evaluator_behind: Some(v1::BehindReason::StoreHeld as i32),
            ..Default::default()
        });
        let held = crate::headline::headed(held);
        let drawn = draw(&held);
        assert!(
            drawn.contains(&kicker("", GLYPH_CATCHING_UP, "Catching up"))
                && drawn.contains("<h1>Nothing needs you</h1>")
                && drawn.contains(
                    "<p class=\"sub\">… A check is running and events wait for it to finish</p>"
                )
                && !drawn.contains("could not be read"),
            "{drawn}"
        );
        // Not checked: a Mac never checked says so, and one checked before says since when, by
        // the message's state of this Mac.
        let before = band(v1::Headline::NotChecked);
        assert!(
            before.contains("Not checked since") && before.contains(GLYPH_STALE),
            "{before}"
        );
        let mut r = calm.clone();
        r.headline = v1::Headline::NotChecked as i32;
        r.this_mac.as_mut().unwrap().state = v1::ThisMacState::NotChecked as i32;
        let never = draw(&r);
        assert!(
            never.contains("Nothing has been checked yet.") && never.contains(GLYPH_UNKNOWN),
            "{never}"
        );
        // The watcher's case is the message's: one that is not live is never said to be.
        let mut stopped = calm.clone();
        (stopped.this_mac.as_mut().unwrap().live, stopped.watching) = (false, None);
        let stopped = crate::headline::headed(stopped);
        let stopped = draw(&stopped);
        assert!(
            stopped.contains("No watcher runs") && !stopped.contains("live"),
            "{stopped}"
        );
        // A watcher's failure is of Immunity Core's own work: said once, under the line, as the
        // terminal says it (`…` for a failed full check, `!` for any other); the line says nothing
        // of how much is read or of the failure, and the failure is never counted as something that
        // could not be read.
        for (what, words, passing) in [
            (crate::watcher::FULL_CHECK, "full check", true),
            (crate::watcher::EVENTS, "reading of events", false),
        ] {
            let mut r = calm.clone();
            r.watching = Some(v1::Watcher {
                failed: vec![v1::WatcherFailure {
                    what: what.to_string(),
                    at: now,
                    detail_text: "invented refusal".to_string(),
                }],
                ..Default::default()
            });
            let r = crate::headline::headed(r);
            let failed = draw(&r);
            let sub = failed.split("<div class=\"faults\">").next().unwrap();
            assert!(
                sub.contains("<p class=\"sub\">Watching live · "),
                "{failed}"
            );
            assert!(
                !sub.contains(" failed") && !sub.contains("in part"),
                "{failed}"
            );
            let (class, mark) = if passing {
                ("sub", "…")
            } else {
                ("sub fault", "!")
            };
            let line =
                format!("<p class=\"{class}\">{mark} The watcher&#39;s latest {words} failed");
            assert_eq!(failed.matches(&line).count(), 1, "{failed}");
            assert!(!failed.contains("could not be read"), "{failed}");
            assert!(!failed.contains(GLYPH_CALM), "{failed}");
        }
    }

    /// The band of a page in parts: the line under the headline, each condition line in the band
    /// (`!` or `…`) other than the unread count, in order, and the line that counts what could not
    /// be read, when there is one.
    fn band_drawn(page: &str) -> (String, Vec<String>, Option<String>) {
        let mut sub = page.split("<p class=\"sub\">").nth(1).unwrap().to_string();
        sub.truncate(sub.find("</p>").unwrap());
        let faults_div = page
            .split("<div class=\"faults\">\n")
            .nth(1)
            .and_then(|s| s.split("</div>").next())
            .unwrap_or("");
        let lines = faults_div.lines().filter_map(|l| {
            let body = l
                .strip_prefix("<p class=\"sub fault\">")
                .or_else(|| l.strip_prefix("<p class=\"sub\">"))?;
            Some(body.strip_suffix("</p>")?.to_string())
        });
        let (count, own): (Vec<String>, Vec<String>) = lines.partition(|l| {
            l.starts_with(&format!("! <a href=\"#{NOT_READ}\">"))
                || l.starts_with(&format!("… <a href=\"#{NOT_READ}\">"))
        });
        assert!(count.len() <= 1, "{page}");
        (sub, own, count.into_iter().next())
    }

    /// The pages and the text agree, as values, and the band says less than the text of nothing:
    /// for every case of the watcher, a check not fresh with and without findings, and a status of
    /// real size with faults and with only limits, the line under the headline holds the state the
    /// default status decides (`overview::told`), and every fault of Immunity Core's own work is a
    /// `!` line of its own, as it was, in order, each with its own words, what its source said, its
    /// command and its advice; every other fault is a reading that failed, out of the band's words
    /// and counted on one `!` line, which leads to "Could not be read" and says how many the person
    /// can fix. The state is said
    /// once, the ring is drawn only while a fault stands, and a watcher that is starting is never
    /// said to be off. After `immunity on`, a job in place with no watcher and none restarting is
    /// off and not by `immunity off`, and never calm.
    #[test]
    fn the_band_says_each_state_in_its_words_and_counts_each_reading_that_failed_as_the_text_lists_them()
     {
        use crate::watcher::{Case, EVENTS, READ};
        let now = 1_800_000_000;
        let on = now - 60;
        let failed = |what: &str| v1::Watcher {
            failed: vec![v1::WatcherFailure {
                what: what.to_string(),
                at: now - 5,
                detail_text: "an invented <refusal>".to_string(),
            }],
            ..Default::default()
        };
        let calm = || v1::Status {
            answered_at: now,
            ..crate::headline::tests::calm()
        };
        let off = |job: Option<bool>, entries: (Option<i64>, Option<i64>, Option<bool>)| {
            let mut s = calm();
            (s.this_mac.as_mut().unwrap().live, s.watching) = (false, None);
            s.login_job_installed = job;
            (s.turned_on_at, s.turned_off_at, s.turned_on_latest) = entries;
            s
        };
        let after_on = (Some(on), None, Some(true));
        let after_off = (Some(on - 60), Some(on), Some(false));
        let mut live_failed = calm();
        live_failed.watching = Some(failed(EVENTS));
        let mut full_failed = calm();
        full_failed.watching = Some(failed(crate::watcher::FULL_CHECK));
        let mut failing = off(None, (None, None, None));
        failing.watching = Some(failed(READ));
        let mut starting = off(None, (None, None, None));
        starting.watching = Some(v1::Watcher::default());
        let mut restarting = off(Some(false), after_on);
        restarting.watcher_restarting_since_at = Some(now - 5);
        let cases = [
            (Some(Case::Live), calm()),
            (Some(Case::LiveFailed), live_failed),
            (Some(Case::LiveFailed), full_failed),
            (Some(Case::Failing), failing),
            (Some(Case::Starting), starting),
            (Some(Case::Restarting), restarting),
            (
                Some(Case::OffNotByCommand {
                    on,
                    job: Some(true),
                }),
                off(Some(true), after_on),
            ),
            (
                Some(Case::OffNotByCommand {
                    on,
                    job: Some(false),
                }),
                off(Some(false), after_on),
            ),
            (
                Some(Case::OffNotByCommand { on, job: None }),
                off(None, after_on),
            ),
            (
                Some(Case::OffByCommand { off: on }),
                off(Some(false), after_off),
            ),
            (Some(Case::JobInPlace), off(Some(true), after_off)),
            (
                Some(Case::NotInstalled),
                off(Some(false), (None, None, None)),
            ),
            (Some(Case::NoWatcher), off(None, (None, None, None))),
        ];
        // Not fresh with no watcher: the terminal takes the watcher for the state; with a finding,
        // it says the answer is not fresh as a fault.
        let mut stale = off(None, (None, None, None));
        stale.headline = v1::Headline::Stale as i32;
        let t = stale.this_mac.as_mut().unwrap();
        (t.fresh, t.stale_reason) = (false, Some("an invented reason".to_string()));
        let mut stale_found = stale.clone();
        stale_found.headline = v1::Headline::NeedsALook as i32;
        stale_found.needs_a_look = Some(v1::NeedsALook {
            total: 1,
            ..Default::default()
        });
        // A status of real size, with its faults, and with only limits.
        let sample = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/contract/samples/status-real-size.json"
        ));
        let mut real: v1::Status = serde_json::from_str(sample).unwrap();
        real.answered_at = now;
        real.needs_a_look = Some(v1::NeedsALook::default());
        let mut limits = real.clone();
        for u in &mut limits.not_covered {
            u.fault = false;
        }
        // No download failed either: the text says a failed one by the feeds themselves.
        (limits.watching, limits.threats, limits.vulnerability_data) =
            (Some(v1::Watcher::default()), None, None);
        limits.this_mac.as_mut().unwrap().state = v1::ThisMacState::Watched as i32;
        if let Some(c) = limits.coverage.as_mut() {
            (c.failed, c.unreached_total) = (0, 0);
        }
        // Live as `this_mac` says, with no watcher on the store, is no watcher; a watcher on the
        // store, not live, beside a restart's time is starting, and no restart is said.
        let mut left = calm();
        left.watching = None;
        assert_eq!(crate::watcher::case(&left), Case::NoWatcher);
        let mut both = calm();
        both.this_mac.as_mut().unwrap().live = false;
        both.watcher_restarting_since_at = Some(now - 5);
        both.store = Some(v1::StoreFile {
            exists: true,
            ..Default::default()
        });
        assert_eq!(crate::watcher::case(&both), Case::Starting);
        let both = crate::headline::headed(both);
        let mut drawn_both = String::new();
        state(&mut drawn_both, &both, now).unwrap();
        assert!(!drawn_both.contains("restarting"), "{drawn_both}");
        // Faults with commands of their own: a check that died, then no watcher.
        let mut died = off(None, (None, None, None));
        died.last_run = Some(v1::CheckMark {
            started_at: now - 600,
            ..Default::default()
        });
        // Readings that failed of the event level: one that records nothing, and two that lost
        // program starts since the latest check (one passing, one standing).
        let level = |state: v1::CollectorState, lost: u64, last_day: u64| {
            let mut s = calm();
            s.event_level = Some(v1::EventLevel {
                state: state as i32,
                said_text: Some("an invented <line>".to_string()),
                lost: Some(v1::Span {
                    since_check: lost,
                    last_day,
                }),
                ..Default::default()
            });
            s
        };
        // A `not_covered` cause nobody can act on stands under `!` (`in_part`), never `catching_up`.
        let mut nobody_cause = calm();
        nobody_cause.not_covered = vec![v1::Uncovered {
            id: "could-not-read".to_string(),
            who: "nothing".to_string(),
            title: "An invented thing could not be read at the last check.".to_string(),
            fault: true,
            count: 1,
            ..Default::default()
        }];
        let others = [
            (None, level(v1::CollectorState::Failing, 0, 0)),
            (None, level(v1::CollectorState::Running, 3, 3)),
            (None, level(v1::CollectorState::Running, 3, 5)),
            (None, died),
            (None, left),
            (None, both),
            (None, stale),
            (None, stale_found),
            (None, nobody_cause),
            (None, real),
            (None, limits),
        ];
        for (case, s) in cases.into_iter().chain(others) {
            let s = crate::headline::headed(s);
            if let Some(case) = case {
                assert_eq!(crate::watcher::case(&s), case);
            }
            let mut page = String::new();
            state(&mut page, &s, now).unwrap();
            let (sub, lines, count) = band_drawn(&page);
            let told = crate::overview::told(&s, &TERMINAL);
            // The state under the headline, then each band line (`Of::State`) in the text's order:
            // its words, what its source said, its command and its advice.
            let own: Vec<&crate::overview::Fault> = (told.faults.iter())
                .filter(|f| f.about() == Of::State)
                .collect();
            assert_eq!(lines.len(), own.len(), "{page}");
            let state = (told.state.iter()).map(|(w, c)| ((w.as_str(), None, "", *c, None), false));
            let parts = own.iter().map(|f| (f.parts(), f.said_is_ours()));
            let stripped: Vec<&str> = lines
                .iter()
                .zip(own.iter())
                .map(|(l, f)| {
                    let prefix = if f.is_activity() { "… " } else { "! " };
                    l.strip_prefix(prefix)
                        .unwrap_or_else(|| panic!("expected {prefix:?} in {l:?}"))
                })
                .collect();
            let drawn = (told.state.iter().map(|_| sub.as_str())).chain(stripped);
            for (((words, said, tail, c, advice), ours), line) in state.chain(parts).zip(drawn) {
                let said = said.map(|s| match ours {
                    true => esc(s),
                    false => crate::secrets::quoted_html(s),
                });
                let command = c.map(|c| format!("<span class=\"mono\">{}</span>", esc(c)));
                let mut at = 0;
                for piece in [
                    Some(esc(words)),
                    said,
                    Some(esc(tail)),
                    command,
                    advice.map(esc),
                ]
                .into_iter()
                .flatten()
                {
                    let found = line[at..].find(&piece);
                    assert!(found.is_some(), "{piece} after {at}: {page}");
                    at += found.unwrap() + piece.len();
                }
            }
            // The state is said once.
            if let Some((words, _)) = &told.state {
                assert_eq!(sub.matches(&esc(words)).count(), 1, "{page}");
            }
            // Every other item (`Of::Cause` or `Of::Reading`) is out of the band's words,
            // and counted under them.
            let failed: Vec<&crate::overview::Fault> = (told.faults.iter())
                .filter(|f| f.about() == Of::Cause || f.about() == Of::Reading)
                .collect();
            for f in &failed {
                let (words, ..) = f.parts();
                assert!(!page.contains(&esc(words)), "{words}: {page}");
            }
            // Counted by the things: a cause as many as its title counts, at least one, and each
            // reading one; the mark comes from the conditions' `course`, never from `who`.
            let things = |u: &&v1::Uncovered| u.count.max(1);
            let causes: Vec<&v1::Uncovered> = s.not_covered.iter().filter(|u| u.fault).collect();
            let readings = (failed.iter().filter(|f| f.about() == Of::Reading)).count() as u64;
            let n = causes.iter().map(things).sum::<u64>() + readings;
            let yours: u64 = (causes.iter().filter(|u| u.who == YOU)).map(things).sum();
            let standing = failed.iter().any(|f| !f.is_activity());
            let mark = if standing { "!" } else { "…" };
            let wanted = (!failed.is_empty()).then(|| {
                let n = counted(n as i64, "thing", "things");
                let yours = match yours {
                    0 => String::new(),
                    y => format!(", {y} you can fix"),
                };
                format!("{mark} <a href=\"#{NOT_READ}\">{n} could not be read{yours}</a>")
            });
            assert_eq!(count, wanted, "{page}");
            // Of statuses with `not_covered`: the ring only while a standing fault holds, and
            // never calm's disc while any condition holds.
            if !s.not_covered.is_empty() {
                let calm = s.headline == v1::Headline::Calm as i32;
                let in_part = s.headline == v1::Headline::InPart as i32;
                assert_eq!(page.contains(GLYPH_PART), in_part, "{page}");
                assert_eq!(page.contains(GLYPH_CALM), calm, "{page}");
                assert_eq!(own.is_empty() && count.is_none(), calm, "{page}");
            }
            if let Some(case) = case {
                let band = format!("{sub} {lines:?} {count:?}");
                if case == Case::Starting {
                    assert!(!band.contains("off"), "{band}");
                }
                if let Case::OffNotByCommand { .. } = case {
                    assert!(band.contains("did not turn it off"), "{band}");
                    let headline = crate::headline::headline(&s).0;
                    assert_ne!(headline, v1::Headline::Calm, "{case:?}");
                }
            }
        }
    }

    #[test]
    fn a_list_says_nothing_is_there_only_when_every_reading_that_fills_it_is_full_and_fresh() {
        // "None found" on a list whose reading failed, was partial, was taken by an earlier
        // check, is dated ahead of the clock, or never ran, is false calm.
        let (run, now) = (1_000_000, 1_000_100);
        let reading = |completeness: &str, at: i64| Latest {
            reader: "invented".to_string(),
            scope: "machine:mac".to_string(),
            kind: "invented things".to_string(),
            completeness: completeness.to_string(),
            reason: (completeness != "full").then(|| "an invented reason".to_string()),
            cause: None,
            at,
            last_full: Some(run - 86_400),
            ..Default::default()
        };
        let said = |readings: &[&Latest], extra: &[String]| {
            let mut out = String::new();
            coverage_of_list(
                &mut out,
                unread(readings, Some(run), now, extra).as_deref(),
                true,
                NONE_KNOWN,
            );
            out
        };
        let full = reading("full", run);
        assert!(said(&[&full], &[]).contains(NONE_KNOWN));
        for (not, expected_why) in [
            (reading("partial", run), "an invented reason"),
            (reading("none", run), "an invented reason"),
            (reading("full", run - 1), "not read at the latest check"),
            (
                reading("full", now + crate::store::AHEAD_ALLOWED + 1),
                crate::store::AHEAD,
            ),
        ] {
            let out = said(&[&full, &not], &[]);
            assert!(
                !out.contains(NONE_KNOWN)
                    && out.contains("invented things")
                    && out.contains(expected_why)
                    && out.contains("last read in full"),
                "{out}"
            );
        }
        assert!(!said(&[], &[]).contains(NONE_KNOWN));
        // Many gaps are told briefly: the first few and how many more, each kind once.
        let many: Vec<Latest> = (0..5)
            .map(|i| Latest {
                kind: format!("invented kind {i}"),
                ..reading("none", run)
            })
            .collect();
        let mut refs: Vec<&Latest> = many.iter().collect();
        refs.push(&many[0]);
        let out = said(&refs, &[]);
        assert!(
            out.contains("invented kind 2 (")
                && out.contains("; and 2 more.")
                && !out.contains("invented kind 3")
                && out.matches("invented kind 0").count() == 1,
            "{out}"
        );
        let old = ["the invented data (it is old)".to_string()];
        let out = said(&[&full], &old);
        assert!(!out.contains(NONE_KNOWN) && out.contains(&old[0]), "{out}");
        // A full reading taken in the latest run whose observation is older than `FRESH_FOR` is
        // not fresh and says its age rather than claiming it was not read at the latest check,
        // including when observed at the exact start of that run (`r.at == stale_run`).
        let stale_run = now - crate::store::FRESH_FOR - 10;
        for stale_at in [stale_run, stale_run + 5] {
            let stale_reading = reading("full", stale_at);
            let stale_out = unread(&[&stale_reading], Some(stale_run), now, &[]).unwrap();
            assert!(
                stale_out.contains("read more than 2 hours ago")
                    && !stale_out.contains("not read at the latest check"),
                "{stale_out}"
            );
        }
        // Without any finished check, nothing is fresh.
        let mut out = String::new();
        coverage_of_list(
            &mut out,
            unread(&[&full], None, now, &[]).as_deref(),
            true,
            NONE_KNOWN,
        );
        assert!(!out.contains(NONE_KNOWN), "{out}");
        // A list that is not empty is not told as empty either way.
        let mut out = String::new();
        coverage_of_list(&mut out, None, false, NONE_KNOWN);
        assert!(out.is_empty());
    }

    /// What a list of servers says when it is empty, as the page beyond this Mac says it.
    const NONE_KNOWN: &str = "None known.";

    /// The part of a page from the section with `id` to its end, or nothing.
    pub(super) fn section_of<'a>(html: &'a str, id: &str) -> &'a str {
        let rest = html
            .find(&format!("<section id=\"{id}\">"))
            .map_or("", |i| &html[i..]);
        &rest[..rest.find("</section>").unwrap_or(rest.len())]
    }

    /// Nothing is hidden and nothing is told twice: every thing not covered, for every cause of
    /// the catalogue, is on the pages once, a fault under "Could not be read", marked where the
    /// person can fix it, and a limit in the collapsed section at the end, by the status's `fault`
    /// alone; a limit's names are there only, and stay text.
    #[test]
    fn every_thing_not_covered_is_on_the_pages_once_a_fault_in_its_section_a_limit_at_the_end() {
        let now = 1_800_000_000;
        let mut r = v1::Status {
            answered_at: now,
            not_covered: (covered::CAUSES.iter())
                .map(|c| {
                    crate::status::uncovered_message(&covered::Uncovered {
                        examples: vec![covered::Example::named(format!("<b>{}</b>", c.id))],
                        ..covered::Uncovered::new(c, 1)
                    })
                })
                .collect(),
            ..Default::default()
        };
        // Both sorts of every cause: the status's word, then its opposite.
        for flip in [false, true] {
            for u in &mut r.not_covered {
                u.fault = (u.class == v1::Cause::Failed as i32) != flip;
            }
            let pages = pages(&r, &view::Answers::none(), now).unwrap();
            let page = |name: &str| &pages.iter().find(|(n, _)| n == name).unwrap().1;
            let summary = page(view::SUMMARY);
            let limits = section_of(summary, crate::not_read_here::ANCHOR);
            let all = |what: &str| -> usize {
                pages
                    .iter()
                    .map(|(_, html)| html.matches(what).count())
                    .sum()
            };
            for u in &r.not_covered {
                let (id, name) = (
                    format!("id=\"{}\"", u.id),
                    format!("&lt;b&gt;{}&lt;/b&gt;", u.id),
                );
                assert_eq!(all(&id), 1, "{} flip {flip}", u.id);
                assert_eq!(all(&format!("<b>{}", u.id)), 0, "{}", u.id);
                let home = match u.fault {
                    false => limits,
                    true => section_of(summary, NOT_READ),
                };
                assert!(
                    home.contains(&id) && home.contains(&name),
                    "{} flip {flip}",
                    u.id
                );
                // A fault the person can fix says so beside it.
                if u.fault {
                    let article = &home[home.find(&id).unwrap()..];
                    let article = &article[..article.find("</article>").unwrap()];
                    let you = article.contains(">You can fix</p>");
                    assert_eq!(you, u.who == YOU, "{article}");
                }
                if !u.fault {
                    assert_eq!(all(&name), 1, "{} flip {flip}", u.id);
                }
            }
            let n = r.not_covered.iter().filter(|u| !u.fault).count();
            assert!(
                limits.contains(&format!("<span class=\"n\">{n} things</span>")),
                "{limits}"
            );
        }
    }

    /// The status of real size, its faults standing, made at `now`, with a day of program starts
    /// counted while the rules watch.
    pub(super) fn real_size(now: i64) -> v1::Status {
        let sample = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/contract/samples/status-real-size.json"
        ));
        let mut r: v1::Status = serde_json::from_str(sample).unwrap();
        r.answered_at = now;
        let l = r.event_level.as_mut().unwrap();
        let series = Some(v1::Series {
            ends_at: now,
            step_seconds: 3600,
            counts: (0..24).map(|i| 40_000 + i * 1_000).collect(),
        });
        l.program_starts_by_hour = series.clone();
        l.events_by_hour = series;
        r
    }

    /// Without the script the summary is whole: the state, the chart of the day, which the
    /// stylesheet shows while its radio button is checked as the page writes it, and every
    /// section a link outside the page may ask for. The script is the page's one tag.
    #[test]
    fn without_the_script_the_page_shows_the_state_the_chart_of_the_day_and_every_section() {
        let now = 1_800_000_000;
        let r = real_size(now);
        let pages = pages(&r, &view::Answers::none(), now).unwrap();
        let summary = &pages.iter().find(|(n, _)| n == view::SUMMARY).unwrap().1;
        assert_eq!(summary.matches("<script").count(), 1, "{summary}");
        let page = summary.replace(crate::happens::SCRIPT_TAG, "");
        let masthead = section_of(&page, "this-mac");
        let (_, named) = kicker(v1::Headline::try_from(r.headline).ok(), 0);
        assert!(
            masthead.contains(&format!(
                "<span>{named}</span></p>\n<h1>{}</h1>",
                needs_you(0, 2)
            )),
            "{masthead}"
        );
        assert!(
            masthead.contains("id=\"range-24h\" class=\"hidden\" checked>")
                && !masthead.contains("id=\"range-60m\" class=\"hidden\" checked")
                && masthead.contains("<div class=\"plot r24\"><svg data-series=\"by_hour\"")
                && masthead.contains("<polyline class=\"line\""),
            "{masthead}"
        );
        assert!(view::head("").contains(
            ".chart:has(#range-24h:checked) .r60, .chart:has(#range-60m:checked) .r24 { display: none; }"
        ));
        for (anchor, _) in crate::view_paths::SECTIONS {
            assert!(page.contains(&format!("id=\"{anchor}\"")), "{anchor}");
        }
    }

    /// A fault stands on the page wherever the layout puts it: each line the band says, a fault
    /// of Immunity Core's own work or the count of what could not be read, is in the masthead,
    /// above the findings and in no collapsed part, and each fault is told under "Could not be
    /// read", which is never collapsed.
    #[test]
    fn a_fault_stands_in_the_masthead_and_under_could_not_be_read_never_folded_away() {
        let now = 1_800_000_000;
        let mut r = real_size(now);
        r.watching = Some(v1::Watcher {
            failed: vec![v1::WatcherFailure {
                what: crate::watcher::FULL_CHECK.to_string(),
                at: now - 5,
                detail_text: "an invented refusal".to_string(),
            }],
            ..Default::default()
        });
        let r = crate::headline::headed(r);
        let pages = pages(&r, &view::Answers::none(), now).unwrap();
        let page = &pages.iter().find(|(n, _)| n == view::SUMMARY).unwrap().1;
        let Band { faults, unread, .. } = band(&r);
        let unread = unread.expect("the real size has faults that are readings");
        assert!(!faults.is_empty());
        let findings = page.find("<section id=\"findings\"").unwrap();
        let masthead = section_of(page, "this-mac");
        for line in faults.iter().chain([&unread]) {
            let at = page.find(line.as_str()).unwrap_or_else(|| panic!("{line}"));
            assert!(at < findings && masthead.contains(line.as_str()), "{line}");
            assert!(!page[..at].contains("<details"), "{line}");
        }
        let not_read = section_of(page, NOT_READ);
        assert!(!not_read.contains("<details"), "{not_read}");
        // The masthead's count leads to it, and it stands in no disclosure.
        let at = page.find(&format!("<section id=\"{NOT_READ}\">")).unwrap();
        assert!(
            masthead.contains(&format!("<a href=\"#{NOT_READ}\">")),
            "{masthead}"
        );
        let before = &page[..at];
        assert_eq!(
            before.matches("<details").count(),
            before.matches("</details>").count()
        );
        for u in r.not_covered.iter().filter(|u| u.fault) {
            assert!(not_read.contains(&format!("id=\"{}\"", u.id)), "{}", u.id);
        }
    }

    /// The text and the pages give the same mark (`…` for passing, `!` for standing or any course
    /// this build does not know) for every kind of condition, from `Condition.course` alone and
    /// never from `who`.
    #[test]
    fn the_text_and_the_page_give_the_same_mark_for_every_condition_including_an_unknown_course() {
        use crate::headline::reason;
        let now = 1_800_000_000;
        let base = || v1::Status {
            answered_at: now,
            store: Some(v1::StoreFile {
                exists: true,
                ..Default::default()
            }),
            ..crate::headline::tests::calm()
        };
        let text_mark = |s: &v1::Status| -> &'static str {
            let text = crate::overview::status(s, &crate::screen::Screen::pipe(), false);
            let line = text
                .lines()
                .find(|l| l.starts_with("  ! ") || l.starts_with("  … "))
                .unwrap_or_else(|| panic!("no condition line in {text}"));
            if line.starts_with("  … ") {
                "…"
            } else {
                "!"
            }
        };
        let courses = [
            (v1::Course::Passing as i32, "…", false),
            (v1::Course::Standing as i32, "!", true),
            (v1::Course::Unspecified as i32, "!", true),
            (99, "!", true),
        ];
        // A band line (`Of::State`): text and summary band agree for every course.
        for (course, want, fault_class) in courses {
            let mut s = base();
            s.headline = if fault_class {
                v1::Headline::InPart as i32
            } else {
                v1::Headline::CatchingUp as i32
            };
            s.conditions = vec![v1::Condition {
                because: v1::HeadlineBecause::Watcher as i32,
                reason: "added_later".to_string(),
                course,
                words: "A condition added later".to_string(),
                ..Default::default()
            }];
            assert_eq!(text_mark(&s), want, "state course {course}");
            let b = band(&s);
            let expected_class = if fault_class { "sub fault" } else { "sub" };
            assert_eq!(
                b.faults,
                [format!(
                    "<p class=\"{expected_class}\">{want} A condition added later</p>"
                )],
                "state course {course}"
            );
        }
        // A reading condition (`Of::Reading`): text, summary band, and this-mac page agree.
        for (course, want, fault_class) in courses {
            let mut s = base();
            s.headline = if fault_class {
                v1::Headline::InPart as i32
            } else {
                v1::Headline::CatchingUp as i32
            };
            s.conditions = vec![v1::Condition {
                because: v1::HeadlineBecause::ThisMac as i32,
                reason: reason::EVENTS_LOST_SINCE_CHECK.to_string(),
                course,
                words: "2 program starts were missed since the latest check".to_string(),
                ..Default::default()
            }];
            assert_eq!(text_mark(&s), want, "reading course {course}");
            let b = band(&s);
            let sub = if fault_class { "sub fault" } else { "sub" };
            assert_eq!(
                b.unread.as_deref(),
                Some(
                    format!("<p class=\"{sub}\">{want} <a href=\"#{NOT_READ}\">1 thing could not be read</a></p>")
                        .as_str()
                ),
                "reading course {course}"
            );
            let tm = this_mac::page(&s, None, now);
            let meta = if fault_class { "meta fault" } else { "meta" };
            assert!(
                tm.contains(&format!(
                    "<p class=\"{meta}\">{want} <a href=\"../{}#{NOT_READ}\">1 thing could not be read</a></p>",
                    view::SUMMARY
                )),
                "reading course {course}: {tm}"
            );
        }
        // A cause condition (`Of::Cause`): mark comes from `course`, never from `who`. Include a
        // second unrelated condition first so matching by `not_covered_id` is pinned.
        for who in [YOU, "nothing"] {
            for (course, want, fault_class) in courses {
                let mut s = base();
                s.headline = if fault_class {
                    v1::Headline::InPart as i32
                } else {
                    v1::Headline::CatchingUp as i32
                };
                s.not_covered = vec![v1::Uncovered {
                    id: "invented-cause".to_string(),
                    who: who.to_string(),
                    title: "An invented cause.".to_string(),
                    fault: true,
                    count: 1,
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
                        because: v1::HeadlineBecause::NotCovered as i32,
                        reason: reason::NOT_READ.to_string(),
                        course,
                        words: "An invented cause".to_string(),
                        not_covered_id: Some("invented-cause".to_string()),
                        ..Default::default()
                    },
                ];
                let text = crate::overview::status(&s, &crate::screen::Screen::pipe(), false);
                let cause_line = text
                    .lines()
                    .find(|l| l.contains("An invented cause"))
                    .unwrap_or_else(|| panic!("{text}"));
                assert!(
                    cause_line.starts_with(&format!("  {want} ")),
                    "who={who} course={course}: {cause_line}"
                );
                let b = band(&s);
                let sub = if fault_class { "sub fault" } else { "sub" };
                let yours = if who == YOU { ", 1 you can fix" } else { "" };
                assert_eq!(
                    b.unread.as_deref(),
                    Some(
                        format!(
                            "<p class=\"{sub}\">{want} <a href=\"#{NOT_READ}\">1 thing could not be read{yours}</a></p>"
                        )
                        .as_str()
                    ),
                    "who={who} course={course}"
                );
                let tm = this_mac::page(&s, None, now);
                let meta = if fault_class { "meta fault" } else { "meta" };
                assert!(
                    tm.contains(&format!(
                        "<p class=\"{meta}\">{want} <a href=\"../{}#{NOT_READ}\">1 thing could not be read{yours}</a></p>",
                        view::SUMMARY
                    )),
                    "who={who} course={course}: {tm}"
                );
            }
        }
    }
}
