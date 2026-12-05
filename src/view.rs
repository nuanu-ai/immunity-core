//! The view: a small summary page that answers what the app answers, and pages of details
//! next to it. Every page is drawn from what the commands answer (`Answers` and the status), and
//! nothing here reads the store. Nothing from the network: plain HTML, `<details>` and inline
//! CSS. One script, fixed in the program and named by one fixed tag, keeps the numbers of "As it
//! happens" fresh while the summary is open (`happens.rs`) and copies a finding's command for an
//! agent; no other page has one, and nothing from the store ever becomes script.
//!
//! Invariant: text the core did not write (a name, a path, a reason, a rule's title, anything in
//! a field whose name ends in `_text`) may have been written by an attacker for a person or an
//! agent to read. It reaches a page only through the printers `secrets::Name` and
//! `secrets::Said`: `html`, in an element of its own, or `attr`, inside an attribute's quotes.
//! `esc` is for the core's own words.

use std::error::Error;
use std::fmt::Write;

pub type Out = Result<(), Box<dyn Error>>;

/// The summary page, in the store's folder.
pub const SUMMARY: &str = "view.html";

/// The folder next to the summary page that holds the pages of details.
pub const DETAILS: &str = "view";

/// What the pages were made from and when, written after them, relative to the store's folder.
pub const MADE: &str = "view/made.json";

/// How long pages stand as current while nothing in their basis moved, in seconds. What
/// changes with time alone, such as an answer that expires or how old the last check is, is
/// shown at most this late; every page says when it was made.
pub const CURRENT_FOR: i64 = 3600;

/// What the commands answer, built in process from the read the pages are made in, which the
/// pages are drawn from: so a page shows what the command shows and decides nothing again.
pub struct Answers<'a> {
    /// `immunity findings`.
    pub findings: crate::contract::v1::Findings,
    /// `immunity finding <id>` for a finding a page opens; `None` for an id the store does not
    /// hold.
    pub finding: Box<FindingOf<'a>>,
    /// `immunity rules`, of the event level the status rests on.
    pub rules: crate::contract::v1::Rules,
    /// `immunity owner`: the statements that stand, and the machines beyond this Mac.
    pub statements: crate::contract::v1::Statements,
    /// `immunity machine <id>` for a machine a page opens, with `--files-anywhere` when asked;
    /// `None` when it names no one machine.
    pub machine: Box<MachineOf<'a>>,
    /// `immunity vulnerabilities`: `None` where only the pages that show the event level are
    /// written.
    pub vulnerabilities: Option<crate::contract::v1::Vulnerabilities>,
}

/// `immunity machine <id>` as the pages ask it, by an id as the contract gives it, and with
/// `--files-anywhere` when the second is true.
pub type MachineOf<'a> =
    dyn Fn(&str, bool) -> Result<Option<crate::contract::v1::Known>, Box<dyn Error>> + 'a;

/// `immunity finding <id>` as the pages ask it.
pub type FindingOf<'a> =
    dyn Fn(&str) -> Result<Option<crate::contract::v1::Finding>, Box<dyn Error>> + 'a;

#[cfg(test)]
impl Answers<'_> {
    /// No finding, and the rules with no reading of the event level.
    pub fn none() -> Answers<'static> {
        Answers {
            findings: Default::default(),
            finding: Box::new(|_| Ok(None)),
            rules: Default::default(),
            statements: Default::default(),
            machine: Box::new(|_, _| Ok(None)),
            vulnerabilities: None,
        }
    }
}

/// Every page the view writes, as its path relative to the store's folder and its HTML: the
/// summary first, then the pages its links lead a person to (`pages.rs`). Each is drawn from what
/// the commands answer (`Answers`, and the result `immunity status --json` gives), so the two say
/// the same.
pub fn pages(
    result: &crate::contract::v1::Status,
    answers: &Answers,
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
    let detail = |name: &str| format!("{DETAILS}/{name}.html");
    let mut pages = vec![
        (
            SUMMARY.to_string(),
            crate::pages::summary(result, answers, now)?,
        ),
        (
            detail(crate::pages::THIS_MAC),
            crate::pages::this_mac::page(result, machine.as_ref(), now),
        ),
        (
            detail(crate::pages::BEYOND),
            crate::pages::beyond::page(result, &answers.statements, &answers.machine, now)?,
        ),
        (detail(crate::pages::TECHNICAL), crate::pages::technical()),
        (
            detail(crate::pages::VULNERABILITIES),
            crate::pages::vulnerabilities::page(vulnerabilities, result, now),
        ),
        (
            detail(crate::pages::THREAT_DATA),
            crate::pages::vulnerabilities::threat_data(result, now),
        ),
        (
            detail(crate::pages::RULES),
            crate::pages::rules::page(&answers.rules, result, now),
        ),
        (
            detail(crate::pages::COVERAGE),
            crate::pages::coverage::page(result, now),
        ),
    ];
    for (anchor, title) in SECTIONS {
        pages.push((section_file(anchor), section_page(anchor, title)));
    }
    Ok(pages)
}

/// The pages that show what the event level counts, as `pages` makes them: the summary and the
/// page of rules. When only `events::basis` moved since the pages were made, these alone are
/// written again.
pub fn event_pages(
    result: &crate::contract::v1::Status,
    answers: &Answers,
    now: i64,
) -> Result<Vec<(String, String)>, Box<dyn Error>> {
    Ok(vec![
        (
            SUMMARY.to_string(),
            crate::pages::summary(result, answers, now)?,
        ),
        (
            format!("{DETAILS}/{}.html", crate::pages::RULES),
            crate::pages::rules::page(&answers.rules, result, now),
        ),
    ])
}

/// Takes away the pages the view's previous full write wrote and this one did not, such as a
/// page an earlier build wrote and this one does not: each name the previous manifest
/// (`previous`, the bytes of `MADE` before this write) lists under `"pages"` that is not one of
/// `written`. The manifest is a file on disk that may have been edited, so a name is acted on
/// only in a form the view writes a page of details by (`of_a_page`); any other is skipped, and
/// a manifest that is not what the view writes takes nothing away. Nothing else in the folder
/// is looked at. Each is taken away itself (`remove_file`, which never follows a link in its
/// last part); one that cannot be stays, and the view does not fail for it.
pub fn remove_stale(folder: &std::path::Path, previous: &[u8], written: &[String]) {
    let Ok(made) = serde_json::from_slice::<serde_json::Value>(previous) else {
        return;
    };
    let Some(pages) = made["pages"].as_array() else {
        return;
    };
    for name in pages.iter().filter_map(|p| p.as_str()) {
        if of_a_page(name) && !written.iter().any(|w| w == name) {
            let _ = std::fs::remove_file(folder.join(name));
        }
    }
}

/// Whether `name` has the form the view names a page of details by, relative to the store's
/// folder: `DETAILS`, a slash, and one plain file name ending in `.html`. Not absolute, no
/// `..`, no folder below, never empty.
fn of_a_page(name: &str) -> bool {
    (name.strip_prefix(DETAILS).and_then(|n| n.strip_prefix('/')))
        .is_some_and(|file| file.ends_with(".html") && !file.contains('/'))
}

/// The sections of the summary something outside the page may ask for, by anchor and
/// title. Each has a page of its own that only sends the browser on to it, because macOS
/// can lose the `#section` of a file URL when it hands one to the browser.
pub const SECTIONS: [(&str, &str); 6] = [
    ("watched-here", "What is read"),
    (
        "vulnerabilities",
        "Known vulnerabilities in packages your projects use",
    ),
    ("not-read", "Could not be read"),
    (
        crate::not_read_here::ANCHOR,
        "What this version does not read here",
    ),
    ("answered", "Answered"),
    ("as-it-happens", "As it happens"),
];

/// Where a section's own page is, relative to the store's folder.
pub fn section_file(anchor: &str) -> String {
    format!("{DETAILS}/section-{anchor}.html")
}

/// The files of the sections for a store, as anchor and absolute path: what
/// `immunity status --json` names so that nothing outside builds these paths.
pub fn section_files(store: &std::path::Path) -> Vec<(&'static str, std::path::PathBuf)> {
    let folder = store.parent().unwrap_or(std::path::Path::new("."));
    SECTIONS
        .iter()
        .map(|(anchor, _)| (*anchor, folder.join(section_file(anchor))))
        .collect()
}

/// A page that only sends the browser on to the summary at one section, with a plain link
/// for a browser that does not follow the refresh. No script.
fn section_page(anchor: &str, title: &str) -> String {
    let target = format!("../{SUMMARY}#{}", esc(anchor));
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta http-equiv=\"refresh\" content=\"0; url={target}\">\n<title>{title}</title>\n\
         </head>\n<body>\n<p><a href=\"{target}\">{title}</a></p>\n</body>\n</html>\n",
        title = esc(title)
    )
}

pub const FOOT: &str = "</main>\n</body>\n</html>\n";

pub fn head(title: &str) -> String {
    HEAD.replace(
        "<title>What the store holds</title>",
        &format!("<title>{}</title>", esc(title)),
    )
}

/// `15,617 components`.
pub fn counted(n: i64, one: &str, many: &str) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    format!("{out} {}", if n == 1 { one } else { many })
}

/// Who gave an answer, as the owner reads it after the answer.
pub fn given_by(via: crate::findings::Via) -> &'static str {
    match via {
        crate::findings::Via::App => "in the app",
        crate::findings::Via::Agent => "through your agent",
        crate::findings::Via::Command => "from the command line",
        crate::findings::Via::Unknown => "how it came is not recorded",
    }
}

/// The core's own words as a page writes them, inside elements and inside quoted attributes:
/// the five characters of markup as entities, and nothing else changed. Text from outside goes
/// through the printers instead (`secrets::Name::html`, `secrets::Said::html`), which write a
/// hidden character or a backslash as `\u{…}`.
pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Text as the terminal may show it: every character that is hidden is written as
/// `\u{…}`. The store keeps the text as it was read; only what is shown is escaped.
pub fn shown(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if crate::icu::hidden(c) {
            out.extend(c.escape_unicode());
        } else {
            out.push(c);
        }
    }
    out
}

/// UTC seconds as `YYYY-MM-DD HH:MM UTC`.
pub fn utc(secs: i64) -> String {
    let (date, rest) = civil(secs);
    format!("{date} {:02}:{:02} UTC", rest / 3600, rest % 3600 / 60)
}

/// UTC seconds as ISO 8601 in UTC, `YYYY-MM-DDTHH:MM:SSZ`, for the machine-readable form.
pub fn iso(secs: i64) -> String {
    let (date, rest) = civil(secs);
    format!(
        "{date}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}
/// The date `YYYY-MM-DD` and the seconds into that day, from the civil-from-days algorithm.
fn civil(secs: i64) -> (String, i64) {
    let (days, rest) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (format!("{year:04}-{month:02}-{day:02}"), rest)
}

/// The date `YYYY-MM-DD` and the time `HH:MM` of UTC seconds in the Mac's own time zone, as
/// macOS converts them (`localtime_r`, which reads the zone the system or `TZ` names). Turning
/// a time into a zone's is someone else's logic, with its rules of summer time; it is not
/// written here. `None` when the system cannot convert it.
pub fn local(secs: i64) -> Option<(String, String)> {
    let t: libc::time_t = secs;
    // SAFETY: `localtime_r` writes only into `tm`, which lives through the call, and reads `t`.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
        return None;
    }
    Some((
        format!(
            "{:04}-{:02}-{:02}",
            i64::from(tm.tm_year) + 1900,
            tm.tm_mon + 1,
            tm.tm_mday
        ),
        format!("{:02}:{:02}", tm.tm_hour, tm.tm_min),
    ))
}

/// A time as the person's pages show it: in the Mac's time zone, the time alone on the day of
/// `now` and the date with it on any other, with the time in UTC as its tooltip and its machine
/// form in `datetime`. Only digits and fixed words: nothing from the Mac enters it.
pub fn when(secs: i64, now: i64) -> String {
    let shown = match (local(secs), local(now)) {
        (Some((day, time)), Some((today, _))) if day == today => time,
        (Some((day, time)), _) => format!("{day} {time}"),
        (None, _) => utc(secs),
    };
    format!(
        "<time datetime=\"{}\" title=\"{}\">{shown}</time>",
        iso(secs),
        utc(secs)
    )
}

pub fn utc_or(secs: Option<i64>, missing: &str) -> String {
    secs.map(utc).unwrap_or_else(|| missing.to_string())
}

/// Place, ecosystem and name from `component:<place>/<ecosystem>/<name>`. The place is
/// an entity id and may hold slashes; a scoped npm name (`@scope/name`) holds one too, and
/// a Homebrew name from a tap other than core, `<user>/<tap>/<name>`, holds two.
fn split_component(id: &str) -> Option<(&str, &str, &str)> {
    let rest = id.strip_prefix("component:")?;
    let (head, name) = rest.rsplit_once('/')?;
    let (place, ecosystem) = head.rsplit_once('/')?;
    let whole = |place: &'_ str, ecosystem: &'_ str| &rest[place.len() + ecosystem.len() + 2..];
    if ecosystem.starts_with('@') {
        let (place, ecosystem) = place.rsplit_once('/')?;
        return Some((place, ecosystem, whole(place, ecosystem)));
    }
    if let Some((tapped, _user)) = place.rsplit_once('/')
        && let Some((place, ecosystem)) = tapped.rsplit_once('/')
        && matches!(ecosystem, "brew" | "brew-cask")
    {
        return Some((place, ecosystem, whole(place, ecosystem)));
    }
    Some((place, ecosystem, name))
}

/// Ecosystem and name of a component, or no ecosystem and the whole id for anything else.
pub fn component_name(id: &str) -> (&str, &str) {
    split_component(id).map_or(("", id), |(_, ecosystem, name)| (ecosystem, name))
}

/// The time as the pages show it (`when`) and how many whole days ago it was, or that it is
/// ahead of the clock (`store::age`).
pub(crate) fn when_age(secs: i64, now: i64) -> String {
    match crate::store::age(secs, now).map(|age| age / 86_400) {
        Some(1) => format!("{} · 1 day ago", when(secs, now)),
        Some(days) => format!("{} · {days} days ago", when(secs, now)),
        None => format!("{} · ahead of this Mac's clock", when(secs, now)),
    }
}

/// A table cell with the core's own words, escaped, and an optional class.
pub fn td(out: &mut String, class: &str, text: &str) -> Out {
    cell(out, class, &esc(text))
}

pub(crate) fn cell(out: &mut String, class: &str, html: &str) -> Out {
    if class.is_empty() {
        write!(out, "<td>{html}</td>")?;
    } else {
        write!(out, "<td class=\"{class}\">{html}</td>")?;
    }
    Ok(())
}

pub fn thead(out: &mut String, columns: &[&str]) {
    out.push_str("<thead><tr>");
    for c in columns {
        out.push_str("<th>");
        out.push_str(c);
        out.push_str("</th>");
    }
    out.push_str("</tr></thead>\n<tbody>\n");
}

/// A completeness as the owner reads it: what is known and what is not. A full reading
/// with a note had nothing to read, which is not the same as having read something.
fn completeness_label<'a>(completeness: &'a str, note: Option<&str>) -> &'a str {
    match (completeness, note) {
        ("full", Some(_)) => "nothing to read",
        ("none", _) => "could not be read",
        ("partial", _) => "partial, removals unknown",
        (other, _) => other,
    }
}

pub(crate) fn badge(out: &mut String, completeness: &str, note: Option<&str>) -> Out {
    write!(
        out,
        "<span class=\"badge {}\">{}</span>",
        if completeness == "full" {
            "good"
        } else {
            "bad"
        },
        esc(completeness_label(completeness, note))
    )?;
    Ok(())
}

pub(crate) fn plural(n: usize, one: &str, many: &str) -> String {
    counted(i64::try_from(n).unwrap_or(i64::MAX), one, many)
}

const HEAD: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>What the store holds</title>
<style>
/* One stylesheet for every page, with the colours and measures of the design sheet. Its values
   are the custom properties below; a change of design is a change of these values.
   The neutrals are tinted, warm in light and cool in dark, with hairlines of 1px. Five colour
   roles:
   --now (red): needs the person now; the response layer said suspicious.
   --look (orange): to look at, not urgent; watched or read in part; could not be read; you can fix.
   --calm (green): watched, read in full, nothing to look at; the response layer said harmless.
   --link (blue): what opens something: links, counts that are links, the selected control.
   --quiet (grey): none here, not applicable, off, never checked.
   Colour is a mark (a dot, a glyph, one word), never a filled row and never body text, and it
   always stands beside the word that says the same. A dot or a glyph takes the hue itself; a word
   takes its -ink variant, dark enough to read on the page. The chart of program starts is in
   --bar. */
:root {
  color-scheme: light dark;
  --now: #dc2626; --look: #b45309; --calm: #15803d; --link: #0066d6; --quiet: #63636c;
  --now-ink: #b91c1c; --look-ink: #92400e; --calm-ink: #15803d;
  --bg: #f5f5f3; --surface: #ffffff; --fill: #f5f5f3; --t1: #18181b; --t2: #52525b; --t3: #63636c;
  --sep: rgba(24, 24, 27, .10); --sep-soft: rgba(24, 24, 27, .05); --sep-strong: rgba(24, 24, 27, .20);
  --grid: var(--sep-strong); --bar: #007aff; --on: #ffffff; --tq-watched: #8e8e98;
  --caution-soft: rgba(180, 83, 9, .08); --caution-border: rgba(180, 83, 9, .26);
  --font: -apple-system, BlinkMacSystemFont, "SF Pro Text", "SF Pro", "Helvetica Neue", Helvetica, Arial, sans-serif;
  --mono: ui-monospace, "SF Mono", SFMono-Regular, Menlo, Consolas, monospace;
  /* Type: size / line height (v11.2 Design System parity with Immunity.app). */
  --title: 600 20px/26px var(--font); --heading: 600 15px/20px var(--font); --body: 13px/20px var(--font);
  --caption: 12px/16px var(--font); --data: 12px/20px var(--mono); --number: 600 20px/26px var(--font);
  /* Measures, aligned with Immunity.app v11.2 radii and spacing. */
  --page: 880px; --gutter: 32px; --section: 24px; --radius: 10px; --radius-row: 10px; --radius-tab: 6px;
}
@media (prefers-color-scheme: dark) {
  :root {
    --now: #ff453a; --look: #ff9f0a; --calm: #30d158; --link: #409cff; --quiet: #9b9ba5;
    --now-ink: #ff6961; --look-ink: #ff9f0a; --calm-ink: #30d158;
    --bg: #18181b; --surface: #222226; --fill: rgba(255, 255, 255, .04); --t1: #f4f4f5; --t2: #a1a1aa; --t3: #9b9ba5;
    --sep: rgba(255, 255, 255, .10); --sep-soft: rgba(255, 255, 255, .06); --sep-strong: rgba(255, 255, 255, .22);
    --bar: #0a84ff; --tq-watched: #6e6e78;
    --caution-soft: rgba(255, 159, 10, .12); --caution-border: rgba(255, 159, 10, .30);
  }
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body { margin: 0; background: var(--bg); color: var(--t1); font: var(--body); }
main { max-width: calc(var(--page) + 2 * var(--gutter)); margin: 0 auto; padding: 32px var(--gutter) 40px; }
h1 { font: var(--title); margin: 0 0 4px; }
h2 { font: var(--heading); margin: var(--section) 0 8px; }
h3 { font: 600 13px/20px var(--font); margin: 16px 0 4px; }
h4 { font: 600 12px/16px var(--font); margin: 12px 0 4px; }
p { margin: 8px 0; }
a { color: var(--link); text-decoration: none; }
a:hover { text-decoration: underline; }
a:focus-visible { outline: 2px solid var(--link); outline-offset: 2px; border-radius: 4px; }
summary:focus-visible { outline: 2px solid var(--link); outline-offset: -2px; border-radius: 4px; }
.meta { color: var(--t2); font: var(--caption); margin: 0; overflow-wrap: anywhere; }
.muted, .sec, .quiet, .t2 { color: var(--t2); }
.mono, code, .said { font-family: var(--mono); font-size: 12px; overflow-wrap: anywhere; }
/* Text from the Mac or a source (`secrets::Name::html`): isolated, so it cannot reorder the words around it. */
bdi.src { unicode-bidi: isolate; overflow-wrap: anywhere; }
.nowrap { white-space: nowrap; }
.num { font-variant-numeric: tabular-nums; }
.hidden { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
nav { margin-bottom: 12px; }
header { margin-bottom: 8px; }

/* Tables of the pages of details. */
.scroll { overflow-x: auto; margin: 4px 0; }
/* A table wider than the page scrolls in its box; its scroll bar stays drawn, so a column past the
   right edge reads as more to scroll to and not as cut off. */
.scroll::-webkit-scrollbar { height: 8px; }
.scroll::-webkit-scrollbar-thumb { background: var(--t3); border-radius: 4px; }
table { border-collapse: collapse; width: 100%; font: var(--body); }
th, td { text-align: left; padding: 8px 12px; border-bottom: 1px solid var(--sep); vertical-align: top; }
th { color: var(--t2); font: var(--caption); white-space: nowrap; }
table.dense th, table.dense td { padding: 4px 8px; }
/* One rule for every table: a column of short data is as wide as its content and keeps it on one
   line; prose takes the rest and wraps, no column of it narrower than 12 characters; a table that
   cannot fit scrolls in its own box (.scroll), never the page.
   - A time (td.nowrap, by .nowrap above) never wraps.
   - Data (td.mono) wraps only between the names of a list, and breaks inside a name only past 36
     characters, so a long path neither stays on one line nor squeezes the prose beside it.
   - Words (a plain td) wrap, and a long path or id among them breaks rather than widening the
     column. */
td.mono { white-space: normal; overflow-wrap: break-word; max-width: 36ch; }
/* A name from a source is wrapped in its own element, which breaks anywhere; in a column of data
   it follows the column, or the column would shrink to a few letters and cut every name. */
td.mono bdi.src { overflow-wrap: break-word; }
td:not(.mono):not(.nowrap) { min-width: 12ch; overflow-wrap: anywhere; }
tr.bad td { font-weight: 600; }

/* Marks and notes of the pages of details: words, never a colour. */
.badge { display: inline-block; padding: 0 8px; border-radius: 999px; font: 600 12px/20px var(--font); white-space: nowrap; border: 1px solid var(--sep); }
.badge.notify { font-weight: 400; }
.alert, .ok { border-left: 2px solid var(--t3); padding: 8px 12px; overflow-wrap: anywhere; background: var(--fill); }
.alert { font-weight: 600; }
details { margin: 8px 0; }
summary { cursor: pointer; padding: 4px 0; overflow-wrap: anywhere; }
details.machine { border-top: 1px solid var(--sep); margin: 0; padding: 4px 0; }
details.machine > .inner { padding: 0 0 8px 12px; }
details.sub { margin: 4px 0; }
ul.readings { margin: 4px 0; padding-left: 16px; font: var(--data); }
ul.readings li { margin: 0; overflow-wrap: anywhere; }
ul.counts { list-style: none; padding: 0; }
ul.counts li { margin: 4px 0; }
ul.rules { margin: 4px 0 12px; padding-left: 16px; }
ul.rules li { margin: 4px 0; }
article.item { border-top: 1px solid var(--sep); padding: 12px 0; margin: 0; }
article.item h3 { margin: 0 0 4px; }
.advice { color: var(--t2); }
.scale { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(240px, 100%), 1fr)); gap: 24px; margin: 16px 0 8px; }
.scale p { margin: 0; display: flex; flex-direction: column; gap: 4px; }
.scale .num { font: var(--number); }
article.rule { border-top: 1px solid var(--sep); padding: 12px 0; }
article.rule h4 { font: 600 13px/20px var(--font); margin: 0 0 4px; display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 12px; }
.chip { font: var(--caption); color: var(--t2); }
article.rule .missing { margin: 4px 0; }
article.rule details { margin: 0; }
article.rule summary { color: var(--t2); list-style: none; display: flex; gap: 8px; }
article.rule summary::-webkit-details-marker { display: none; }
article.rule summary::before { content: "\25B8"; flex: none; color: var(--t3); }
article.rule details[open] summary::before { content: "\25BE"; }
article.rule summary .desc { display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; }
article.rule details[open] summary .desc { display: block; }
article.rule ul.about { margin: 4px 0 0; padding-left: 16px; }
article.rule ul.about li { margin: 4px 0; overflow-wrap: anywhere; }
footer.licence { margin-top: 32px; }

/* The report: src/pages.rs and src/happens.rs — v11.2 elevated cards matching Immunity.app. */
.summary section { margin-top: var(--section); }
.summary section:not(#this-mac) { background: var(--surface); border: 1px solid var(--sep); border-radius: var(--radius); overflow: hidden; }
.wsh { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 12px; padding: 14px 16px; border-bottom: 1px solid var(--sep); min-height: 44px; }
.wsh h2 { margin: 0; letter-spacing: -0.015em; }
.wsh .n { font: var(--caption); color: var(--t2); }
.wsh .tabs { margin-left: auto; }

/* The summary is one column. */
.summary main { max-width: 920px; padding: 20px 28px 72px; }

/* The masthead: a line with the program's name, then the state on the left and the chart of
   program starts on the right, then the faults the width of the column. */
#this-mac { margin-top: 0; }
.colophon { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 4px 12px; font: var(--caption); color: var(--t2);
  padding-bottom: 16px; border-bottom: 1px solid var(--sep); margin-bottom: 20px; }
.colophon .brand { font-weight: 600; letter-spacing: -0.01em; color: var(--t1); }
.mast { display: grid; grid-template-columns: minmax(0, 1.15fr) 324px; column-gap: 40px; row-gap: 20px; align-items: end; }
.mast > * { min-width: 0; }
.kicker { display: flex; align-items: center; gap: 8px; font: 500 12px/16px var(--font); color: var(--t2); margin: 0 0 8px; }
.kicker .glyph { width: 18px; height: 18px; flex: none; }
.kicker.now { color: var(--now-ink); }
.kicker.look { color: var(--look-ink); }
.kicker.calm { color: var(--calm-ink); }
#this-mac h1 { font: 600 28px/1.15 var(--font); letter-spacing: -0.025em; margin: 0; overflow-wrap: anywhere; }
#this-mac .sub { font: var(--body); color: var(--t2); margin: 8px 0 0; overflow-wrap: anywhere; }
/* Each fault of Immunity Core's own work, and what could not be read counted on a line of its
   own, in the main colour, leading to where each is told. */
#this-mac .faults { margin-top: 20px; padding-top: 12px; border-top: 1px solid var(--sep); }
#this-mac .fault { color: var(--t1); margin: 4px 0 0; }
.meta.fault { color: var(--t1); margin: 0 0 16px; }
#this-mac .cmd { white-space: nowrap; }

/* The chart of program starts, src/happens.rs: its head and foot keep their height, so reading a
   count out under the pointer moves nothing. Which range shows is two radio buttons. */
.chart .ch { height: 24px; display: flex; align-items: baseline; justify-content: space-between; gap: 8px; margin-bottom: 6px; white-space: nowrap; }
.chart .ct, .chart .cx { min-width: 0; overflow: hidden; text-overflow: ellipsis; font: var(--caption); color: var(--t2); }
.chart .ct .n, .chart .cx .n { font: 600 15px/20px var(--font); color: var(--t1); font-variant-numeric: tabular-nums; }
.chart .cx, .chart[data-scrub="yes"] .ct, .chart:has(#range-24h:checked) .r60, .chart:has(#range-60m:checked) .r24 { display: none; }
.chart[data-scrub="yes"] .cx { display: inline; }
.chart .cr { display: flex; gap: 12px; flex: none; }
.chart .cr label { font: var(--caption); color: var(--t2); cursor: pointer; padding-bottom: 3px; border-bottom: 1px solid transparent; }
.chart:has(#range-24h:checked) label[for="range-24h"], .chart:has(#range-60m:checked) label[for="range-60m"] { color: var(--t1); border-bottom-color: var(--t1); }
.chart:has(#range-24h:focus-visible) label[for="range-24h"], .chart:has(#range-60m:focus-visible) label[for="range-60m"] { outline: 2px solid var(--link); outline-offset: 2px; }
.plot { position: relative; height: 78px; cursor: crosshair; touch-action: pan-y; }
.plot svg { display: block; width: 100%; height: 78px; overflow: visible; }
.plot .top { stroke: var(--sep); stroke-dasharray: 2 4; }
.plot .base { stroke: var(--sep); }
.plot .area { fill: color-mix(in srgb, var(--bar) 14%, transparent); }
.plot .line { fill: none; stroke: var(--bar); stroke-width: 1.75; stroke-linejoin: round; stroke-linecap: round; }
/* While something was lost in the last day the line is dashed, and the foot says how much. */
.chart[data-lost="yes"] .line { stroke-dasharray: 4 3; }
.plot .pt { position: absolute; width: 6px; height: 6px; border-radius: 50%; transform: translate(-50%, -50%); background: var(--bar);
  box-shadow: 0 0 0 1.75px var(--bg); pointer-events: none; }
.plot .pt.at { width: 7px; height: 7px; background: var(--t1); }
.plot .scrub { position: absolute; top: 4px; bottom: 2px; width: 1px; background: var(--sep-strong); pointer-events: none; }
.plot [hidden] { display: none; }
.plot .none { margin: 0; padding-top: 28px; font: var(--caption); color: var(--t2); }
.chart .cb { height: 18px; margin: 6px 0 0; font: 12px/18px var(--font); color: var(--t3); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.chart[data-lost="yes"] .cb { color: var(--look-ink); }
.chart.off p { margin: 0; font: var(--caption); color: var(--t2); }
/* A page made while the level ran, which no longer runs: its numbers are as the page was made. */
body:has(#as-it-happens[data-moved="yes"]) .chart { opacity: .5; }

/* Findings: the tabs, a group for each, one row per thing that opens in place. */
.tabs { display: inline-flex; padding: 2px; background: var(--sep-soft); border-radius: 8px; }
.tabs a { height: 26px; display: inline-flex; align-items: center; gap: 6px; padding: 0 12px; border-radius: var(--radius-tab);
  font: 500 12px/26px var(--font); color: var(--t2); }
.tabs a:hover { text-decoration: none; color: var(--t1); }
.tabs .tn { color: var(--t2); font-variant-numeric: tabular-nums; }
.findings:not(:has(#answered:target, #all:target)) #open, #answered:target, #all:target {
  background: var(--surface); color: var(--t1); box-shadow: 0 0 0 .5px rgba(0, 0, 0, .10), 0 1px 2px rgba(0, 0, 0, .08); font-weight: 600; }
.findings:not(:has(#answered:target, #all:target, .fr.answered:not(.open):target, .fr.answered:not(.open) :target)) :is(.fr, .empty, .more, .fg):not(.open) { display: none; }
.findings:has(#answered:target) :is(.fr, .empty, .more, .fg):not(.answered) { display: none; }
/* A tier's head: its name in its colour, and how many findings it holds in how many rows. */
.fg { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 4px 12px;
  font: 600 12px/16px var(--font); color: var(--t2); padding: 24px 12px 8px; margin: 0; border-bottom: 1px solid var(--sep); }
.fg .gn { font-weight: 400; color: var(--t2); font-variant-numeric: tabular-nums; }
.fg.open { color: var(--look-ink); }
.fg.now { color: var(--now-ink); }
/* A row: what happened and the thing, then in how many places and when it was last seen. Seen
   holds a time, or a date and a time: one line, as wide as "2026-11-13 14:37" in its digits. */
.fr > summary { display: grid; grid-template-columns: minmax(0, 1fr) auto 16ch 16px; column-gap: 16px;
  align-items: baseline; padding: 10px 12px; border-bottom: 1px solid var(--sep); }
/* Each row's mark in its tier's colour, in the row's padding beside the first line: a solid red
   dot needs you now, an orange ring to look at, a small grey dot answered. */
.fr > summary { position: relative; }
.fr > summary::before { content: ""; position: absolute; left: 2px; top: 17px; width: 6px; height: 6px;
  border-radius: 50%; background: var(--quiet); }
.fr.open > summary::before { width: 8px; height: 8px; background: none; box-shadow: inset 0 0 0 1.75px var(--look); }
.fr.urgent > summary::before { background: var(--now); box-shadow: none; }
.findings .fr > summary { padding: 10px 12px 10px 28px; }
.findings .fr > summary::before { left: 11px; top: 17px; }
.findings .fr.open > summary::before { left: 10px; top: 16px; }
/* What happened, heaviest in the first tier, then the thing in the secondary ink, a path or a name
   from the Mac in the monospace face; under them the response layer's word and the answer. */
.findings .fr .fk { overflow-wrap: break-word; font: 400 14px/20px var(--font); color: var(--t1); }
.findings .fr.open .fk { font-weight: 500; }
.findings .fr.urgent .fk { font-weight: 600; }
.findings .fr .fw { font: 12px/20px var(--font); color: var(--t2); }
.findings .fr .fw bdi.src { font-family: var(--mono); }
.findings .fr.gone .fw, .findings .fr.gone .fw .v { color: var(--t3); }
.fgone { display: inline-flex; align-items: center; gap: 4px; padding: 1px 6px; border-radius: 4px;
  background: var(--fill); color: var(--t2); font: var(--caption); white-space: nowrap; vertical-align: -2px; }
.fgone .gi { width: 13px; height: 13px; flex: none; }
.fr > summary:hover .fgone, .fr[open] > summary .fgone { background: var(--bg); }
/* A part of a path (`Name::html_path`), whole where it fits. */
bdi.src .sg { display: inline-block; max-width: 100%; overflow-wrap: anywhere; }
.fr .fl { display: block; font: var(--caption); color: var(--t2); margin-top: 2px; }
.fr .fl > * + *::before { content: " · "; color: var(--t2); }
.findings .fr .fc, .fr .fs { font: 12px/20px var(--font); }
.fr.suspicious .fv { color: var(--now-ink); }
.fr.harmless .fv { color: var(--calm-ink); }
.fr { margin: 0; }
.fr > summary { list-style: none; cursor: pointer; }
.fr > summary::-webkit-details-marker { display: none; }
.fr > summary:hover { background: var(--fill); }
.fr[open] > summary { background: var(--fill); border-bottom: 0; border-radius: var(--radius-row) var(--radius-row) 0 0; }
.fr .fw { font: var(--data); overflow-wrap: anywhere; min-width: 0; }
.fr .fw .v { color: var(--t2); }
.fr .fk { min-width: 0; }
.fr .fc, .fr .fs { color: var(--t2); text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
/* The response layer's word under what happened, whose word it is said first. */
.fr .fv .src { color: var(--t2); }
.fr .fch { color: var(--t3); justify-self: end; }
.fr .fch::before { content: "\203A"; }
.fr[open] .fch::before { content: "\2039"; display: inline-block; transform: rotate(-90deg); }
.fx { background: var(--fill); border-radius: 0 0 var(--radius-row) var(--radius-row); padding: 8px 12px 20px 48px; margin-bottom: 4px;
  display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); column-gap: 32px; row-gap: 16px; }
.fx > * { min-width: 0; }
.fx .also { grid-column: 1 / -1; border-top: 1px solid var(--sep); padding-top: 12px;
  display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); column-gap: 32px; row-gap: 16px; }
.fx .also > .wsh2 { grid-column: 1 / -1; }
/* The places of a row of several, a line each: where, the command for its finding, and what it
   alone says under them. */
.fx .in { grid-column: 1 / -1; border-top: 1px solid var(--sep); padding-top: 12px; }
.in ul { list-style: none; margin: 0; padding: 0; }
.in li { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 0 16px;
  padding: 4px 0; border-bottom: 1px solid var(--sep); }
.in li:last-child { border-bottom: 0; }
.in .p { flex: 1 1 240px; font: var(--data); overflow-wrap: anywhere; min-width: 0; }
.in .cmd { white-space: nowrap; }
.in .cmd .mono { color: var(--t2); }
.in .own { flex: 1 1 100%; display: flex; flex-direction: column; gap: 8px; padding: 4px 0 4px 12px; }
dl.facts { display: grid; grid-template-columns: 96px minmax(0, 1fr); column-gap: 12px; row-gap: 4px; margin: 0; align-content: start; }
dl.facts dt { font: 12px/20px var(--font); color: var(--t2); }
dl.facts dd { margin: 0; font: var(--data); overflow-wrap: anywhere; min-width: 0; }
dl.facts dd .w { font: 12px/20px var(--font); }
.arg { background: var(--bg); border-radius: 4px; padding: 0 4px; }
.wsh2 { font: 600 12px/16px var(--font); color: var(--t2); margin: 0 0 8px; }
.voices { display: flex; flex-direction: column; gap: 12px; }
.voice .vn { font: var(--caption); color: var(--t2); }
.voice .vs { font: var(--body); color: var(--t1); }
.voice .vd { font: var(--caption); color: var(--t2); }
.quote { margin: 4px 0 0; padding-left: 8px; border-left: 2px solid var(--t3); font: var(--data); white-space: pre-wrap; overflow-wrap: anywhere; }
.fxb { grid-column: 1 / -1; display: flex; flex-wrap: wrap; justify-content: space-between; gap: 8px 24px; font: var(--caption); color: var(--t2);
  padding-top: 12px; border-top: 1px solid var(--sep); }
.fxb .mono { color: var(--t1); }
/* The command and its copy button never part; "For your agent" may wrap away from them. */
.fxb .cmd { margin-left: 3px; white-space: nowrap; }
/* The copy button beside it (src/happens.js): two overlapping squares in the line's height, no
   box; a check mark for a moment once it copied. */
.copy { position: relative; width: 14px; height: 16px; margin: 0 0 0 4px; padding: 0; border: 0; background: none;
  color: var(--t2); cursor: pointer; vertical-align: top; border-radius: 4px; }
.copy:hover { color: var(--t1); }
.copy:focus-visible { outline: 2px solid var(--link); outline-offset: 2px; }
.copy::before, .copy::after { content: ""; position: absolute; width: 8px; height: 8px; border: 1.2px solid currentColor; border-radius: 2px; }
.copy::before { left: 1px; top: 2px; }
.copy::after { left: 4px; top: 5px; background: var(--fill); }
.copy.done { color: var(--calm-ink); }
.copy.done::before { display: none; }
.copy.done::after { left: 4px; top: 2px; width: 5px; height: 9px; border-width: 0 1.5px 1.5px 0; border-radius: 0; background: none; transform: rotate(45deg); }
.empty, .more { padding: 24px 12px; color: var(--t2); margin: 0; border-bottom: 1px solid var(--sep); }
.more { padding: 12px; }

/* Known vulnerabilities, src/pages/vulnerabilities.rs: a row per record, the finding row's form. */
.vr > summary { grid-template-columns: minmax(0, 0.9fr) minmax(0, 1.3fr) 172px 88px 16px; }
.vr .fk .mono { color: var(--t2); margin-right: 4px; }
.vr .att { color: var(--t2); }
.vr .att.now { color: var(--now-ink); }
.in .c { font: var(--data); color: var(--t2); overflow-wrap: anywhere; min-width: 0; }

/* As it happens: src/happens.rs. */
#as-it-happens .live { margin-left: auto; font: var(--caption); color: var(--t2); font-variant-numeric: tabular-nums; }
#as-it-happens .first { padding: 16px 12px 0; color: var(--t2); margin: 0; }
#as-it-happens .first strong { color: var(--t1); font-weight: 600; }
#as-it-happens .first.note { font: var(--caption); padding-top: 4px; }
#as-it-happens[data-moved="yes"] .stats, #as-it-happens[data-moved="yes"] .matched { opacity: .5; }
#as-it-happens [hidden] { display: none; }
.stats { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); column-gap: 24px; row-gap: 16px; padding: 16px 12px 8px; }
.stat { display: flex; flex-direction: column; min-width: 0; }
.stat .st, .stat .ss { font: var(--caption); color: var(--t2); }
.stat .ss { margin-top: 4px; max-width: 260px; }
.stat .sv { font: var(--number); font-variant-numeric: tabular-nums; }
.rr { display: grid; grid-template-columns: minmax(0, 1fr) 136px 88px 136px; column-gap: 16px; align-items: center; min-height: 36px;
  padding: 0 12px; border-bottom: 1px solid var(--sep); }
.rr.rh { min-height: 32px; font: var(--caption); color: var(--t2); }
.rr .rt { overflow-wrap: anywhere; min-width: 0; }
.rr .rc { text-align: right; font-variant-numeric: tabular-nums; }
.rr .rl, .rr .rs { color: var(--t2); }
.matched .none, .matched .all { color: var(--t2); padding: 12px; margin: 0; }
.matched { margin-top: 16px; }
.matched .sh { display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 12px; padding: 16px 12px 4px; }
.matched .sh h4 { font: 600 12px/16px var(--font); color: var(--t2); margin: 0; }
.matched .sh .n { font: var(--caption); color: var(--t2); }

/* Attack techniques watched: src/pages/techniques.rs — v11.2 watched-only matrix matching Immunity.app.
   One column of tactics with watched techniques beside a panel of the column's height (stacked
   below 780px): a tactic's name, how many of its techniques are watched, and a square for each
   shown technique. A square: needs you now red with a dot, to look at amber, seen this week
   accent blue, watched neutral grey (never green). Selecting a square rings it, rings its twins
   in other tactics thinly and shows its hidden detail panel without moving anything on the page. */
#techniques { padding-bottom: 16px; }
#techniques [hidden] { display: none; }
#techniques .tqo { margin: 12px 16px 0; padding: 8px 12px; border-radius: var(--radius-tab); border: 1px solid var(--caution-border); background: var(--caution-soft); color: var(--t1); font: var(--caption); }
#techniques .tqo strong { color: var(--t1); font-weight: 600; }
.tql { display: flex; flex-wrap: wrap; gap: 6px 18px; list-style: none; padding: 14px 16px 12px; margin: 0; font: var(--caption); color: var(--t2); }
.tql li { display: flex; align-items: center; gap: 6px; }
.tqm { display: grid; grid-template-columns: minmax(0, 388px) minmax(0, 1fr); column-gap: 24px; padding: 0 16px; align-items: stretch; }
.tqg { display: flex; flex-direction: column; min-width: 0; }
.tqh { display: flex; justify-content: space-between; margin: 0; padding: 0 0 6px; font: 11px/14px var(--font); color: var(--t3); border-bottom: 1px solid var(--sep); }
.tqt { display: grid; grid-template-columns: 140px 22px minmax(0, 1fr); column-gap: 8px; align-items: start; padding: 8px 0; border-top: 1px solid var(--sep); min-height: 20px; }
.tqt:first-of-type { border-top: 0; }
.tqn { font: 500 12px/16px var(--font); color: var(--t1); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.tqk { font: var(--caption); color: var(--t3); text-align: right; font-variant-numeric: tabular-nums; }
.tqs { display: flex; flex-wrap: wrap; gap: 4px; padding-top: 2px; min-width: 0; }
.tq { display: block; flex: none; position: relative; width: 13px; height: 13px; border-radius: 3px; cursor: default; text-decoration: none; transition: transform 120ms ease-out; }
.tq[data-t] { cursor: pointer; }
.tq[data-t]:hover { transform: scale(1.15); z-index: 1; text-decoration: none; }
.tq.watched { background: var(--tq-watched); }
.tq.hit { background: var(--bar); }
.tq.look { background: var(--look); cursor: pointer; }
.tq.now { background: var(--now); cursor: pointer; }
.tq.now::after { content: ""; position: absolute; inset: 4px; border-radius: 50%; background: var(--on); }
.tq.lit { box-shadow: 0 0 0 1px var(--surface), 0 0 0 2.5px var(--t1); z-index: 2; }
.tq.twin { box-shadow: 0 0 0 1px var(--surface), 0 0 0 2px var(--t3); }
.tq:focus-visible { outline: 2px solid var(--link); outline-offset: 1px; }
.tqp { position: relative; height: 0; min-height: 100%; box-sizing: border-box; overflow: hidden; display: flex; flex-direction: column; border: 1px solid var(--sep); border-radius: var(--radius); background: var(--fill); padding: 14px 16px; min-width: 0; }
.tpi, .tpd { display: flex; flex-direction: column; flex: 1 1 0; min-height: 0; }
.tpi { overflow-y: auto; }
.tpi h3 { margin: 0 0 6px; font: 600 14px/20px var(--font); color: var(--t1); }
.tpd h3 { margin: 0; font: 600 14px/20px var(--font); color: var(--t1); display: flex; align-items: center; gap: 8px; min-width: 0; }
.tqp h4 { margin: 14px 0 6px; font: 600 12px/16px var(--font); color: var(--t1); }
.tqp p { margin: 0; font: var(--caption); color: var(--t2); }
.tpi .hint { margin-top: auto; padding-top: 10px; color: var(--t3); }
.tqw { display: grid; grid-template-columns: 30px minmax(0, 1fr); gap: 5px 10px; font: var(--caption); color: var(--t2); }
.tqw .num { text-align: right; font-weight: 600; color: var(--t1); font-variant-numeric: tabular-nums; }
.tqw strong { color: var(--t1); font-weight: 600; }
.tqw .why::before { content: " · "; }
a.ext::after { content: " \2197"; font-size: 11px; }
.tpd .ph { flex: none; display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; }
.tpd .ph a { flex: none; font: var(--caption); line-height: 20px; }
.tpd .tpb { flex: 1 1 0; min-height: 0; overflow-y: auto; }
.tpd .pt { margin-top: 2px; color: var(--t3); }
.tpd .pd { margin-top: 6px; }
.tpd .ps { margin-top: 12px; padding: 9px 12px; border-radius: var(--radius-tab); background: var(--surface); border: 1px solid var(--sep); }
.tpd .ps .pw { font-weight: 600; color: var(--t1); }
.tpd .ps .pmh { margin-top: 10px; padding-top: 8px; border-top: 1px solid var(--sep); }
.tpd .ps.now { border-color: var(--now); }
.tpd .ps.look { border-color: var(--look); }
.tpd .ps.now .pw:first-child { color: var(--now-ink); }
.tpd .ps.look .pw:first-child { color: var(--look-ink); }
.tpd .pf { display: block; margin-top: 6px; font: var(--caption); font-weight: 600; }
.tpd .pf span { display: block; font: 11px/15px var(--mono); color: var(--t2); overflow-wrap: anywhere; }
.tpd .pm { display: grid; grid-template-columns: minmax(0, 1fr) auto auto auto; gap: 3px 14px; margin-top: 8px; font: var(--caption); color: var(--t1); }
.tpd .pm .mh { font-size: 11px; color: var(--t3); }
.tpd .pm .mc { text-align: right; font-variant-numeric: tabular-nums; }
.tpd .pn { margin-top: 8px; }
.tpd .lh { display: flex; align-items: baseline; gap: 6px; margin-top: 12px; font: 600 12px/16px var(--font); color: var(--t1); }
.tpd .lh span { font-weight: 400; color: var(--t3); }
.tpd .lh a { margin-left: auto; font-weight: 400; }
.tqgr .gh { display: flex; gap: 6px; padding: 8px 0 2px; font: 600 11px/14px var(--font); color: var(--t2); }
.tqgr .gh span { font-weight: 400; color: var(--t3); }
.tqrr.ch { margin-top: 8px; padding: 0 0 5px; font-size: 11px; line-height: 14px; border-bottom: 1px solid var(--sep); }
.tqrr.ch span { color: var(--t3); font-weight: 400; }
.tqrr { display: grid; grid-template-columns: minmax(0, 1fr) 104px 76px; column-gap: 10px; padding: 3px 0; font: var(--caption); color: var(--t1); align-items: start; }
.tqrr .rt { min-width: 0; overflow-wrap: break-word; }
.tqrr .rd { min-width: 0; color: var(--t3); overflow-wrap: break-word; }
.tqrr .rl { text-align: right; color: var(--t3); white-space: nowrap; }
.tqrr .rl.hi { color: var(--t1); font-weight: 600; }
#techniques > .meta { margin: 10px 16px 0; padding-top: 2px; font-size: 11px; color: var(--t3); }
@media (max-width: 779px) {
  .tqm { grid-template-columns: minmax(0, 1fr); row-gap: 14px; }
  .tqt { grid-template-columns: 144px 24px minmax(0, 1fr); column-gap: 10px; }
  .tqp { height: auto; min-height: 0; }
  .tpi, .tpd { flex: none; }
  .tpi { overflow-y: visible; }
  .tpd .tpb { flex: none; max-height: 420px; }
  .tpi .hint { margin-top: 0; }
  .tqrr { grid-template-columns: minmax(0, 1fr) 76px; }
  .tqrr .rd { display: none; }
}

/* What is read, Could not be read and the end of the page (src/pages/read.rs, not_read.rs,
   src/not_read_here.rs): one grid of a label, the text, and a state or a command. */
.sw { display: grid; grid-template-columns: 148px minmax(0, 1fr) 184px; column-gap: 20px; align-items: baseline;
  padding: 12px; margin: 0; border-bottom: 1px solid var(--sep); }
.sw > * { min-width: 0; margin: 0; overflow-wrap: anywhere; }
.swl { font-weight: 600; }
.swm { color: var(--t2); }
.swr { text-align: right; }
/* A row with nothing on the right gives its text the width of both. */
.sw > .swm:last-child { grid-column: 2 / -1; }
/* The table of every kind, folded. */
details.kinds { margin: 0; }
details.kinds > summary { list-style: none; display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 12px; padding: 12px;
  color: var(--link); border-bottom: 1px solid var(--sep); }
details.kinds > summary::-webkit-details-marker { display: none; }
details.kinds > summary::before { content: "\25B8"; color: var(--t3); margin-right: -4px; }
details.kinds[open] > summary::before { content: "\25BE"; }
details.kinds > summary .n { font: var(--caption); color: var(--t2); }
/* A row per kind of place; the state is coverage alone. */
.wt { overflow-x: auto; }
.wr { display: grid; grid-template-columns: minmax(0, 1fr) 112px 96px 216px 112px; column-gap: 16px; align-items: start;
  padding: 8px 12px; border-bottom: 1px solid var(--sep); min-height: 36px; }
.wr.wh { font: var(--caption); color: var(--t2); padding-top: 12px; }
.wr .wn { text-align: right; font-variant-numeric: tabular-nums; }
.wr .wl { color: var(--t2); text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
.wr .wc { color: var(--t2); }
.wg { font: 600 12px/16px var(--font); color: var(--t2); padding: 16px 12px 8px; margin: 0; }
/* Green read; orange hollow a fault; grey none here or a count; grey hollow never checked. */
.dot { display: inline-block; width: 6px; height: 6px; border-radius: 50%; background: var(--quiet); vertical-align: 1px; margin-right: 4px; }
.dot.calm { background: var(--calm); }
.dot.off { background: transparent; box-shadow: inset 0 0 0 1px var(--quiet); }
.dot.off.look { box-shadow: inset 0 0 0 1.5px var(--look); }
/* The kinds of place that hold nothing, read in full, folded into one line of their names. */
.kn { padding: 8px 12px; margin: 0; font: var(--caption); color: var(--t2); border-bottom: 1px solid var(--sep); }
.kn strong { font-weight: 600; }
/* Could not be read: who can act, what and why, the command. */
#not-read .who { font: var(--caption); color: var(--t2); }
#not-read .who.you { color: var(--look-ink); }
#not-read .swm { color: var(--t1); }
#not-read h3 { margin: 0 0 4px; }
#not-read .swm p { margin: 4px 0 0; }
#not-read .swm .advice { color: var(--t2); }
#not-read ul.readings { list-style: none; padding: 0; }
#not-read .cmd { white-space: nowrap; }
#not-read .cmd .mono { user-select: all; }
/* What this version does not read here: collapsed, its heading the control. */
#not-read-here details { margin: 0; }
#not-read-here summary { list-style: none; }
#not-read-here summary::-webkit-details-marker { display: none; }
#not-read-here summary::before { content: "\25B8"; color: var(--t3); }
#not-read-here details[open] summary::before { content: "\25BE"; }
ul.limits { list-style: none; padding: 0; margin: 0; grid-column: 2 / -1; color: var(--t1); }
ul.limits li { padding: 0 0 8px; }
ul.limits li:last-child { padding-bottom: 0; }
ul.limits .advice { display: block; color: var(--t2); }
footer.links { display: flex; flex-wrap: wrap; gap: 8px 24px; margin-top: var(--section); padding: 16px 12px 0; border-top: 1px solid var(--sep); }
.wfoot { font: var(--caption); color: var(--t2); padding: 8px 12px 0; margin: 0; }
@media (max-width: 760px) {
  .wr.wh { display: none; }
  .wr { grid-template-columns: minmax(0, 1fr) auto; row-gap: 0; }
  .wr .wn { grid-row: 1; grid-column: 2; }
  .wr .wh2 { grid-row: 2; grid-column: 1; }
  .wr .wl { grid-row: 2; grid-column: 2; }
  .wr .wc { grid-column: 1 / -1; }
}
@media (max-width: 640px) {
  .sw { grid-template-columns: minmax(0, 1fr) auto; row-gap: 4px; }
  .sw > .swm, .sw > .swm:last-child { grid-column: 1 / -1; order: 3; }
  /* A command goes under the words it ends. */
  #not-read .swr { grid-column: 1 / -1; order: 4; text-align: left; }
}

@media (max-width: 820px) {
  .mast { grid-template-columns: minmax(0, 1fr) 292px; column-gap: 28px; }
}
@media (max-width: 760px) {
  main, .summary main { padding: 16px 16px 40px; }
  /* A row of findings stacks: what happened, the thing and the line under them on the left, when
     it was seen on the right of the first line and in how many places under it. */
  .fr > summary { grid-template-columns: minmax(0, 1fr) auto 16px; column-gap: 12px; row-gap: 2px; padding: 8px 12px; }
  .findings .fr > summary { grid-template-rows: auto 1fr; }
  .findings .fr > summary .fk { grid-row: 1 / 3; }
  .fr > summary .fw { grid-column: 1; grid-row: 1; }
  .fr > summary .fs { grid-column: 2; grid-row: 1; font: var(--caption); }
  .fr > summary .fch { grid-column: 3; grid-row: 1; }
  .fr > summary .fk { grid-column: 1; grid-row: 2; font: var(--caption); color: var(--t2); }
  .fr > summary .fc { grid-column: 2 / 4; grid-row: 2; font: var(--caption); }
  .fr > summary::before { top: 15px; }
  .fx, .fx .also { grid-template-columns: minmax(0, 1fr); padding-left: 12px; }
  /* A record in three lines: its packages and in how many projects, the record, its mark. */
  .vr > summary .fc { grid-column: 2; grid-row: 1; font: var(--body); }
  .vr > summary .fk { grid-column: 1 / -1; grid-row: 2; }
  .vr > summary .att { grid-column: 1 / -1; grid-row: 3; font: var(--caption); }
  /* A table in one column: each row its first cell, then the others as a caption under it, in
     the order the header names them once above the rows, so no cell is off the screen. */
  .scroll { overflow-x: visible; }
  .scroll table, .scroll thead, .scroll tbody, .scroll tr { display: block; }
  .scroll tr { padding: 8px 0; border-bottom: 1px solid var(--sep); }
  .scroll thead tr { padding: 0 0 4px; }
  .scroll th, .scroll td { display: inline; padding: 0; border: 0; white-space: normal; max-width: none; min-width: 0; }
  .scroll table.dense th, .scroll table.dense td { padding: 0; }
  .scroll th:first-child, .scroll td:first-child { display: block; }
  .scroll th + th + th::before, .scroll td + td + td::before { content: " · "; }
  .scroll td { font: var(--caption); color: var(--t2); }
  .scroll td:first-child { font: var(--body); color: var(--t1); }
  .scroll td.mono:first-child { font: var(--data); }
  .stats { grid-template-columns: minmax(0, 1fr); }
  .rr { grid-template-columns: minmax(0, 1fr) auto; }
  .rr .rl, .rr.rh { display: none; }
}
@media (max-width: 640px) {
  .mast { grid-template-columns: minmax(0, 1fr); }
  #this-mac h1 { font-size: 30px; }
}
</style>
</head>
<body>
<main>
"#;

#[cfg(test)]
mod tests {
    use super::{esc, shown, utc, when};
    use crate::secrets::{Name, Said};

    #[test]
    fn a_time_ahead_of_the_clock_is_said_to_be_ahead_and_never_given_an_age() {
        let now = 1_800_000_000;
        let ahead = now + crate::store::AHEAD_ALLOWED + 1;
        assert_eq!(
            super::when_age(ahead, now),
            format!("{} · ahead of this Mac's clock", when(ahead, now))
        );
        assert_eq!(
            super::when_age(now - 86_400, now),
            format!("{} · 1 day ago", when(now - 86_400, now))
        );
        assert_eq!(
            super::when_age(now - 3 * 86_400, now),
            format!("{} · 3 days ago", when(now - 3 * 86_400, now))
        );
    }

    #[test]
    fn a_name_on_a_page_never_reads_as_a_mark_or_as_markup_and_a_mark_the_core_made_stays_one() {
        // A page writes every name through the printer: a file named like a mark shows its
        // backslash as a source's, a tag in it is shown as text, and it stands in an element of
        // its own. A name the contract gave, already written so, is kept as it is, and a mark the
        // core made in cut text stays bare. The core's own words change only by their markup.
        let forged = "/Users/example/\\cut{gitleaks:github-pat 40}<b>";
        let shown = "/Users/example/\\u{5c}cut{gitleaks:github-pat 40}&lt;b&gt;";
        assert_eq!(
            Name::of(forged).html(),
            format!("<bdi class=\"src\">{shown}</bdi>")
        );
        assert_eq!(Name::of(forged).attr(), shown);
        assert_eq!(
            Name::given("a\\u{5c}b \\u{202e}").attr(),
            "a\\u{5c}b \\u{202e}"
        );
        let mark = crate::secrets::mark("gitleaks:github-pat", 40);
        let cut = format!("token {mark} \"q\"");
        assert_eq!(
            Said::given(&cut).html(),
            format!("<bdi class=\"src\">token {mark} &quot;q&quot;</bdi>")
        );
        assert_eq!(esc("<a href='x'>&\\"), "&lt;a href=&#39;x&#39;&gt;&amp;\\");
    }

    #[test]
    fn every_character_that_could_reorder_or_hide_text_is_shown_escaped() {
        // A name from a source is partly written by an attacker. Printed raw, a direction
        // control reorders the rest of the line and an invisible character hides text.
        let hidden = [
            '\u{0}',
            '\u{9}',
            '\u{A}',
            '\u{1B}',
            '\u{7F}',
            '\u{85}',
            '\u{9F}',
            '\u{AD}',
            '\u{600}',
            '\u{605}',
            '\u{61C}',
            '\u{6DD}',
            '\u{70F}',
            '\u{890}',
            '\u{891}',
            '\u{8E2}',
            '\u{180E}',
            '\u{200B}',
            '\u{200F}',
            '\u{2028}',
            '\u{2029}',
            '\u{202E}',
            '\u{2060}',
            '\u{2064}',
            '\u{2066}',
            '\u{206F}',
            '\u{FEFF}',
            '\u{FFF9}',
            '\u{FFFB}',
            '\u{110BD}',
            '\u{110CD}',
            '\u{13430}',
            '\u{1343F}',
            '\u{1BCA0}',
            '\u{1BCA3}',
            '\u{1D173}',
            '\u{1D17A}',
            '\u{E0001}',
            '\u{E0020}',
            '\u{E007F}',
            // Default-ignorable: drawn as nothing, though not format characters.
            '\u{34F}',
            '\u{115F}',
            '\u{1160}',
            '\u{3164}',
            '\u{FE00}',
            '\u{FE0F}',
            '\u{FFA0}',
            '\u{E0100}',
            '\u{E01EF}',
        ];
        for c in hidden {
            let escaped: String = c.escape_unicode().collect();
            let text = format!("a{c}b");
            assert_eq!(shown(&text), format!("a{escaped}b"), "{escaped}");
            assert_eq!(Name::of(&text).attr(), format!("a{escaped}b"), "{escaped}");
        }
        // A version carrying variation selectors is not shown as clean text.
        assert_eq!(shown("1.2.3\u{FE0F}\u{E0100}"), "1.2.3\\u{fe0f}\\u{e0100}");
        // Everything else is shown as it is, names in any script included.
        let plain = "web-1 сервер 東京 café ✓ \u{2027}\u{2030}\u{FFFC} Ελλάδα مرحبا שלום \
                     नमस्ते 한국어 ไทย ጤና Ꭰ 𝔘 😀";
        assert_eq!(shown(plain), plain);
        assert_eq!(Name::of(plain).attr(), plain);
    }

    #[test]
    fn times_are_shown_as_utc_calendar_dates() {
        // The owner reads every time on the page; a wrong date misleads silently.
        assert_eq!(utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(utc(951_782_400), "2000-02-29 00:00 UTC");
        assert_eq!(utc(1_731_196_800), "2024-11-10 00:00 UTC");
        assert_eq!(utc(4_107_542_340), "2100-02-28 23:59 UTC");
    }

    #[test]
    fn a_secret_in_what_a_reader_s_source_said_reaches_no_page_and_no_form_of_the_status_and_is_marked_cut()
     {
        // A reader's reason is its source's words, which can hold a token: a tool that echoes a
        // URL, a server that repeats a command. Wherever it is printed (the run's line, why a
        // kind of watched place was not read in full in each form of the status, the hint of
        // "not read in full" on the summary and the page of what was read) it is cut, marked as
        // every cut is, and the token is in no byte of any page or answer.
        use crate::store::{Cause, Gap, Reading, journal_note, put_coverage, put_entity};
        use crate::watched::{AUTOSTART_KIND, PROFILE, PROFILE_KIND, READER};
        use prost::Message;
        let scratch = crate::common::Scratch::new("view-reason-cut");
        let dir = scratch.0.clone();
        let store = dir.join("store.db");
        let mut conn = crate::store::open_or_make(&store).unwrap();
        // Invented, of a kind the patterns know, and put together so none stands in the file.
        let token = format!(
            "{}{}",
            ["gh", "p_"].concat(),
            "Q7mZ2xK9pL4vR8nT3wY6bH1cJ5dF0gS2aE7u"
        );
        let mark = crate::secrets::mark("gitleaks:github-pat", 40);
        let said = format!("a tool answered: fetch https://example.invalid/?t={token} refused");
        let (mac, server) = ("machine:mac", "machine:db-1");
        let at = 1_900_000_000;
        let run_id = format!("{at}-000000000");
        journal_note(&conn, at, &run_id, "run_started", "").unwrap();
        let tx = conn.transaction().unwrap();
        put_entity(&tx, mac).unwrap();
        put_entity(&tx, server).unwrap();
        let r = |reader, scope, kind| Reading {
            reader,
            scope,
            kind,
            run_id: &run_id,
            at,
            observed_at: at,
        };
        let failed = Gap::of(Cause::Failed);
        put_coverage(
            &tx,
            &r(READER, mac, PROFILE_KIND),
            "none",
            Some(&said),
            &failed,
        )
        .unwrap();
        put_coverage(
            &tx,
            &r(READER, mac, AUTOSTART_KIND),
            "full",
            None,
            &Gap::default(),
        )
        .unwrap();
        let visit = r(crate::servers::READER, server, crate::servers::VISIT);
        put_coverage(&tx, &visit, "none", Some(&said), &failed).unwrap();
        // A watched file whose content was not read, and a project on this Mac whose lockfiles
        // were not read, each with the same words.
        let (file, checkout) = ("file:machine:mac/.zshrc", "checkout:machine:mac/dev/site");
        put_entity(&tx, file).unwrap();
        put_entity(&tx, checkout).unwrap();
        for (subject, predicate, object, reader, scope, kind) in [
            (file, "watched_as", PROFILE, READER, mac, PROFILE_KIND),
            (
                checkout,
                "located_on",
                mac,
                crate::checkouts::READER,
                mac,
                crate::checkouts::KIND,
            ),
        ] {
            tx.execute(
                "INSERT INTO assertion (layer, subject, predicate, object, reader, scope, kind,
                                        source_ref, basis, observed_at, run_id)
                 VALUES ('live', ?1, ?2, ?3, ?4, ?5, ?6, 'invented:1', 'observed', ?7, ?8)",
                rusqlite::params![subject, predicate, object, reader, scope, kind, at, run_id],
            )
            .unwrap();
        }
        let content = r(READER, file, crate::watched::CONTENT);
        put_coverage(&tx, &content, "none", Some(&said), &failed).unwrap();
        let lockfiles = r(crate::lockfiles::READER, checkout, crate::lockfiles::KIND);
        put_coverage(&tx, &lockfiles, "none", Some(&said), &failed).unwrap();
        // The other places the store keeps a source's words: a reading of installed software,
        // downloads of the catalogue and of a feed that failed, and a reading of the event level
        // that failed, with why the cap of its log could not be read.
        let installed = r(crate::integrity::READER, mac, crate::integrity::BUNDLES);
        put_coverage(&tx, &installed, "none", Some(&said), &failed).unwrap();
        let download = crate::threats::Reading {
            outcome: "failed",
            reason: Some(said.clone()),
            ..Default::default()
        };
        crate::threats::put_reading(&tx, &run_id, at, &download).unwrap();
        tx.execute(
            "INSERT INTO feed_reading (source, run_id, at, outcome, reason)
             VALUES (?1, ?2, ?3, 'failed', ?4)",
            rusqlite::params![crate::osv::FEEDS[0].source, run_id, at, said],
        )
        .unwrap();
        // What the collector printed, as the store keeps it: a source's backslash as `\u{5c}`.
        let collector = "the log said \\u{5c}n";
        tx.execute(
            "INSERT INTO event_level (id, read_at, state, reason, said_by, said)
             VALUES (1, ?1, ?2, ?3, 'scripts', ?4)",
            rusqlite::params![at, crate::events::FAILING, said, collector],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO event_cap (id, bytes, why) VALUES (1, NULL, ?1)",
            [&said],
        )
        .unwrap();
        // The run's line, as a run writes it: its readers' reasons, each cut, inside its own
        // words.
        let line = format!(
            "1 reader. db-1 was never read; {}",
            crate::sweep::failed_visit(at, &said)
        );
        assert!(line.contains(&mark) && !line.contains(&token), "{line}");
        journal_note(&tx, at, &run_id, "report", &line).unwrap();
        journal_note(&tx, at + 1, &run_id, "run_finished", "").unwrap();
        tx.commit().unwrap();

        let now = at + 60;
        let st = crate::status::state(&conn, &dir, now).unwrap();
        let m = crate::status::message(Some(&conn), Some(&st), false, &store, now).unwrap();
        let kind = m
            .watched
            .as_ref()
            .and_then(|w| w.kinds.iter().find(|k| k.kind == PROFILE))
            .unwrap_or_else(|| panic!("{m:#?}"));
        let reason = kind.reason_text.as_deref().unwrap_or_default();
        assert!(
            reason.contains(&mark)
                && reason.starts_with("a tool answered: ")
                && !reason.contains(&token),
            "{reason}"
        );
        // Every other field the status gives such words in holds them, cut.
        let cut = |field: &str, said: Option<&str>| {
            let said = said.unwrap_or_else(|| panic!("{field} is absent: {m:#?}"));
            assert!(
                said.contains(&mark) && !said.contains(&token),
                "{field}: {said}"
            );
        };
        let threats = m.threats.as_ref().unwrap();
        cut("threats.reason_text", threats.reason_text.as_deref());
        let feeds = &m.vulnerability_data.as_ref().unwrap().feeds;
        let feed = feeds
            .iter()
            .find(|f| f.source == crate::osv::FEEDS[0].source);
        cut(
            "vulnerability_data.feeds.reason_text",
            feed.and_then(|f| f.reason_text.as_deref()),
        );
        let installed = &m.integrity.as_ref().unwrap().readings;
        cut(
            "integrity.readings.reason_text",
            installed.first().and_then(|r| r.reason_text.as_deref()),
        );
        let level = m.event_level.as_ref().unwrap();
        cut("event_level.reason_text", level.reason_text.as_deref());
        cut(
            "event_level.log_cap_reason_text",
            level.log_cap_reason_text.as_deref(),
        );
        let download = m.not_covered.iter().find(|u| {
            u.value_text
                .as_deref()
                .is_some_and(|v| v.contains("a tool answered"))
        });
        cut(
            "not_covered.value_text",
            download.and_then(|u| u.value_text.as_deref()),
        );
        let json = serde_json::to_string(&m).unwrap();
        assert!(
            json.contains(&serde_json::to_string(&mark).unwrap().replace('"', "")),
            "{json}"
        );
        let proto = m.encode_to_vec();
        let pipe = crate::screen::Screen::pipe();
        let text = crate::overview::status(&m, &pipe, false);
        let whole = crate::overview::status(&m, &pipe, true);
        for (form, bytes) in [
            ("json", json.as_bytes()),
            ("proto", &proto),
            ("text", text.as_bytes()),
            ("coverage", whole.as_bytes()),
        ] {
            assert!(
                !bytes.windows(token.len()).any(|w| w == token.as_bytes()),
                "{form}"
            );
        }

        // This Mac's page from the answer of `immunity machine`, whose reasons are given whole.
        let answers = super::Answers {
            machine: Box::new(|id, files_anywhere| {
                let home = std::path::Path::new("/");
                Ok(crate::machine::answer(&conn, Some(id), home, files_anywhere, now)?.ok())
            }),
            ..super::Answers::none()
        };
        let pages = super::pages(&m, &answers, now).unwrap();
        let page = |name: &str| {
            pages
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, html)| html.clone())
                .unwrap_or_else(|| panic!("{name}"))
        };
        let summary = page(super::SUMMARY);
        // The reading that failed is told whole under "Could not be read": what its source said
        // as data, the name and its reason each apart, cut once.
        let not_read = &summary[summary.find("<section id=\"not-read\">").unwrap()..];
        let reason = format!("a tool answered: fetch https://example.invalid/?t={mark} refused");
        let said = format!(
            "{}: {}",
            Name::given("~/.zshrc").html(),
            Said::given(&reason).html()
        );
        assert!(not_read.contains(&said), "{summary}");
        // What not covered says a source said, as the status gives it: cut once, where it was
        // put together.
        let value = download.and_then(|u| u.value_text.clone()).unwrap();
        assert!(
            pages
                .iter()
                .any(|(_, html)| html.contains(&Said::given(&value).html())),
            "{value}"
        );
        // A mark the core made is never written again as a source's, and what the collector
        // printed keeps its own backslash written as a source's.
        assert!(
            m.not_covered
                .iter()
                .any(|u| u.value_text.as_deref() == Some("the log said \\u{5c}n")),
            "{m:#?}"
        );
        // A reason `immunity machine` gives whole is cut on the page of this Mac.
        let this_mac = page(&format!(
            "{}/{}.html",
            super::DETAILS,
            crate::pages::THIS_MAC
        ));
        assert!(this_mac.contains(&mark), "{this_mac}");
        // So is a reason the coverage summary gives, on the page of what was read.
        let coverage = page(&format!(
            "{}/{}.html",
            super::DETAILS,
            crate::pages::COVERAGE
        ));
        assert!(coverage.contains(&mark), "{coverage}");
        for (name, html) in &pages {
            assert!(!html.contains(&token), "{name}");
            assert!(!html.contains("\\u{5c}cut{gitleaks"), "{name}");
        }
    }

    #[test]
    fn a_page_the_previous_write_listed_and_this_one_did_not_is_taken_away_and_nothing_else() {
        // A page of a thing that is gone, or one an earlier build wrote, would stand beside the
        // current pages as if it were current. Only a page the view's own previous write listed
        // goes: never a person's file beside them, a name the manifest was edited to hold that
        // the view never writes, or what a link points to.
        let scratch = crate::common::Scratch::new("view-stale");
        let root = scratch.0.clone();
        let folder = root.join("store");
        let details = folder.join(super::DETAILS);
        std::fs::create_dir_all(details.join("sub")).unwrap();
        let elsewhere = [
            root.join("outside.html"),
            folder.join("outside.html"),
            folder.join("viewer.html"),
            root.join("abs.html"),
            root.join("kept.html"),
            details.join("sub/x.html"),
            details.join("notes.txt"),
            details.join("notes.html"),
            details.join("current.html"),
        ];
        for path in elsewhere.iter().chain([&details.join("stale.html")]) {
            std::fs::write(path, "page").unwrap();
        }
        std::os::unix::fs::symlink(root.join("kept.html"), details.join("link.html")).unwrap();
        let previous = serde_json::json!({"pages": [
            "view/stale.html", "view/current.html", "view/link.html", "../outside.html",
            "view/../outside.html", root.join("abs.html").to_str(), "view/sub/x.html",
            "view/notes.txt", "viewer.html", "view/", 3,
        ]})
        .to_string();
        let written = ["view.html".to_string(), "view/current.html".to_string()];
        // No manifest, or one the view does not write, takes nothing away.
        for nothing in ["", "not json", "{\"pages\": \"view/stale.html\"}"] {
            super::remove_stale(&folder, nothing.as_bytes(), &written);
            assert!(details.join("stale.html").is_file(), "{nothing}");
        }
        super::remove_stale(&folder, previous.as_bytes(), &written);
        assert!(!details.join("stale.html").exists());
        assert!(std::fs::symlink_metadata(details.join("link.html")).is_err());
        for path in &elsewhere {
            assert!(path.is_file(), "{}", path.display());
        }
        // With the folder of details a link to a folder another program writes in, what is there
        // and no manifest names stays.
        let (other, shared) = (root.join("other"), root.join("shared"));
        std::fs::create_dir_all(&other).unwrap();
        std::fs::create_dir_all(&shared).unwrap();
        std::os::unix::fs::symlink(&shared, other.join(super::DETAILS)).unwrap();
        std::fs::write(shared.join("foreign.html"), "theirs").unwrap();
        std::fs::write(shared.join("stale.html"), "ours").unwrap();
        let ours = r#"{"pages": ["view/stale.html"]}"#;
        super::remove_stale(&other, ours.as_bytes(), &written);
        assert!(shared.join("foreign.html").is_file() && !shared.join("stale.html").exists());
    }

    #[test]
    fn event_pages_returns_only_the_summary_and_the_rules_page() {
        let now = 1_900_000_000;
        let pages = super::event_pages(
            &crate::contract::v1::Status::default(),
            &super::Answers::none(),
            now,
        )
        .unwrap();
        let names: Vec<&str> = pages.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            [
                super::SUMMARY,
                &format!("{}/{}.html", super::DETAILS, crate::pages::RULES)
            ]
        );
        assert!(pages[0].1.contains("<body class=\"summary\">"));
        assert!(pages[1].1.contains("Published rules"));
    }
}
