//! The text for a person of `immunity project`, `immunity program`, `immunity machine`,
//! `immunity vulnerabilities` and `immunity vulnerability <id>`, rendered from the message alone for a
//! screen (`screen.rs`), in the layout of the core's language for a person
//! (`docs/how-it-works.md`): the answer first; then what needs the person, grouped; then context,
//! one labelled line each; last, the next command after `→`. On a terminal no line is longer than
//! the width; in a pipe nothing is cut, no style is written and times are exact.
//!
//! Nothing here is calmer than the message. A reading made by rule about what was asked (a path
//! inside a unit, spelled otherwise, a folder that holds units, a place under none) is said near
//! the top, in a style that is never dim. A presence of `unknown` with the thing set is said as
//! "cannot tell whether it is there now", never as gone. A count of readings always says how many
//! are not full, and each that is not full is said with its reason. The list of vulnerabilities is
//! calm only when its totals allow it; an answer of `unknown` is never said as not affected.
//!
//! Text from a source is in a message's `_text` fields, already escaped one to one
//! (`escaped::whole`), and is escaped again as it reaches the screen, before it is measured, cut or
//! styled (`screen.rs`). Alone beside a label or in a cell it goes without quotes (`Name::bare`);
//! after the core's words or in a list it is quoted, each name by itself (`Name::quoted`). No line begins with text from a source: each begins with Immunity Core's own
//! words, an indent or a mark of Immunity Core's, so a name made to look like `✓ Nothing needs a look`
//! can never stand where Immunity Core's own answer stands.
//!
//! The short title of a finding's rule comes from this build's own catalogue of rules, by the
//! rule's id the message gives, as the status's does.

use crate::calm::{Grounds, calm};
use crate::contract::v1;
use crate::covered::Found;
use crate::escaped;
use crate::figures::count;
use crate::finding_text::is_open;
use crate::overview::{rank, short_title, urgent_cell};
use crate::screen::{self, BOLD, Cell, Column, Cut, DIM, GREEN, PLAIN, RED, Screen, Style, YELLOW};
use crate::secrets::{self, Name};
use crate::text::{grouped, level, names};
use std::collections::BTreeMap;

/// At most this many rules are listed in the findings of an answer; the rest are counted.
const GROUPS_SHOWN: usize = 6;
/// A group's finding ids are listed under it when it holds at most this many.
const IDS_SHOWN: usize = 3;
/// At most this many things of a kind are named in a labelled line; the rest are counted.
const NAMED: usize = 6;
/// At most this many readings that are not full are listed; the rest are counted.
const NOT_FULL_SHOWN: usize = 8;
/// At most this many packages that cannot be told, or places not read, are listed without
/// `--all`; the rest are counted.
const ROWS_SHOWN: usize = 10;
/// The widest an item named in a labelled line is on a terminal, cut in the middle.
const ITEM_WIDTH: usize = 40;

/// A sentence of Immunity Core's own words that may hold text from a source, at `indent`: escaped,
/// broken into lines that fit, and every line after the first two columns further in, so that no
/// text from a source begins a line.
fn sentence(screen: &Screen, indent: usize, text: &str, style: Style) -> Vec<String> {
    let text = escaped::shown(text);
    let room = screen.fits().map(|w| w.saturating_sub(indent + 2).max(1));
    screen::wrap(&text, room)
        .iter()
        .enumerate()
        .map(|(i, l)| {
            let at = if i == 0 { indent } else { indent + 2 };
            format!("{}{}", " ".repeat(at), screen.paint(style, l))
        })
        .collect()
}

/// Pieces of Immunity Core's own words in styles of their own, joined by ` · ` at `indent`, broken
/// between pieces where the line would pass the width.
fn pieces(screen: &Screen, indent: usize, parts: &[(String, Style)]) -> Vec<String> {
    let mut out = Vec::new();
    let (mut line, mut used) = (" ".repeat(indent), indent);
    for (i, (text, style)) in parts.iter().enumerate() {
        let text = escaped::shown(text);
        let w = screen::columns(&text);
        if i > 0 {
            match screen.fits() {
                Some(width) if used + 3 + w > width => {
                    out.push(std::mem::take(&mut line));
                    line = " ".repeat(indent);
                    used = indent;
                }
                _ => {
                    line.push_str(" · ");
                    used += 3;
                }
            }
        }
        line.push_str(&screen.paint(*style, &text));
        used += w;
    }
    out.push(line);
    out
}

/// The first line of an answer about one thing: Immunity Core's word for what kind of thing it is, the
/// thing as asked, bold, cut in the middle on a terminal, and the time at the right, dim; where
/// both do not fit, the time goes on a line of its own below. In a pipe the time follows.
fn first_line(screen: &Screen, label: &str, what: &str, right: &str) -> Vec<String> {
    let what = Name::given(what).quoted();
    let right = escaped::shown(right);
    let fixed = screen::columns(label) + 2;
    let start = |what: &str| {
        format!(
            "{}  {}",
            screen.paint(BOLD, label),
            screen.paint(BOLD, what)
        )
    };
    let Some(width) = screen.fits() else {
        return vec![format!("{}   {}", start(&what), screen.paint(DIM, &right))];
    };
    let r = screen::columns(&right);
    let w = screen::columns(&what);
    if fixed + w.min(16) + 3 + r <= width {
        let cut = screen::cut_middle(&what, width - fixed - 3 - r);
        let pad = width - fixed - screen::columns(&cut) - r;
        return vec![format!(
            "{}{}{}",
            start(&cut),
            " ".repeat(pad),
            screen.paint(DIM, &right)
        )];
    }
    let cut = screen::cut_middle(&what, width.saturating_sub(fixed));
    let right = screen::cut_end(&right, width);
    vec![
        start(&cut),
        format!(
            "{}{}",
            " ".repeat(width.saturating_sub(screen::columns(&right))),
            screen.paint(DIM, &right)
        ),
    ]
}

/// A path as ids name it, as a person reads it: under the home folder as `~/…`.
fn path_shown(rel: &str) -> String {
    match rel {
        "." => "~".to_string(),
        r if r.starts_with('/') => r.to_string(),
        r => format!("~/{r}"),
    }
}

/// A thing as a person names it, from its id: a project's or a file's path, a package's or a
/// program's name, a machine's name. The id is escaped text, and what is made of it stays so.
fn name_of(id: &str) -> String {
    if let Some(rest) = id.strip_prefix("machine:") {
        return rest.to_string();
    }
    if id.starts_with("component:") {
        return crate::unit::component_name(id, None).1.to_string();
    }
    if let Some((_, rel)) = crate::unit::place_of(id) {
        return path_shown(rel);
    }
    match id.split_once(':') {
        Some((_, rest)) => rest
            .split_once('/')
            .map_or(rest, |(_, after)| after)
            .to_string(),
        None => id.to_string(),
    }
}

/// Whether a reading was full; a value this build does not know is read as not full.
fn full(c: &v1::Coverage) -> bool {
    c.completeness == v1::Completeness::Full as i32
}

/// Whether a reading is a failure, as its cause says: one that is absent, or that this build
/// does not know, is read as a failure.
fn failed(c: &v1::Coverage) -> bool {
    !matches!(
        c.cause.map(v1::Cause::try_from),
        Some(Ok(v1::Cause::NoReader | v1::Cause::NotGiven))
    )
}

/// The short title of a finding's rule, from this build's catalogue: a published rule's own
/// title cut on a terminal, Immunity Core's short title, or the rule's id when this build does not have
/// the rule.
fn rule_title(screen: &Screen, rule: Option<&str>) -> String {
    let Some(rule) = rule else {
        return "a rule this build does not name".to_string();
    };
    let published = crate::finding_answer::rule_title(rule);
    let own = crate::findings::rules()
        .into_iter()
        .find(|r| r.id == rule)
        .map(|r| r.words.short)
        .or_else(|| {
            (rule == crate::verdict::RULE || rule.starts_with(crate::verdict::PREFIX))
                .then_some(crate::verdict::WORDS.short)
        });
    short_title(
        screen,
        published.as_deref(),
        own.as_deref().unwrap_or(""),
        rule,
    )
}

/// The findings that need a look, by rule as the status groups them: urgent first, then the most
/// severe, then the most findings, then by rule.
struct Group<'a> {
    rule: Option<&'a str>,
    worst: Option<i32>,
    urgent: u64,
    ids: Vec<&'a str>,
}

fn groups(findings: &[v1::FindingRef]) -> Vec<Group<'_>> {
    let mut out: Vec<Group> = Vec::new();
    for f in findings.iter().filter(|f| is_open(f.state)) {
        let rule = f.rule.as_deref();
        let at = match out.iter().position(|g| g.rule == rule) {
            Some(at) => at,
            None => {
                out.push(Group {
                    rule,
                    worst: f.severity,
                    urgent: 0,
                    ids: Vec::new(),
                });
                out.len() - 1
            }
        };
        let g = &mut out[at];
        if rank(f.severity) > rank(g.worst) {
            g.worst = f.severity;
        }
        g.urgent += u64::from(f.urgent);
        g.ids.push(&f.id);
    }
    out.sort_by(|a, b| {
        (b.urgent > 0)
            .cmp(&(a.urgent > 0))
            .then_with(|| rank(b.worst).cmp(&rank(a.worst)))
            .then_with(|| b.ids.len().cmp(&a.ids.len()))
            .then_with(|| a.rule.cmp(&b.rule))
    });
    out
}

/// The findings that need a look as a table, a row a rule with its ids under it when they are
/// few, and the rules past the first few counted.
fn findings_table(screen: &Screen, groups: &[Group]) -> Vec<String> {
    let shown = &groups[..groups.len().min(GROUPS_SHOWN)];
    let rows: Vec<Vec<Cell>> = shown
        .iter()
        .map(|g| {
            let (lv, style) = level(g.worst);
            vec![
                Cell::new(lv, style),
                Cell::plain(rule_title(screen, g.rule)),
                Cell::new(grouped(g.ids.len() as u64), BOLD),
                Cell::new(urgent_cell(g.ids.len() as u64, g.urgent), RED),
            ]
        })
        .collect();
    let lines = screen.table(
        2,
        &[
            Column::new(Cut::Never),
            Column::new(Cut::End),
            Column::right(Cut::Never),
            Column::new(Cut::Never),
        ],
        None,
        &rows,
    );
    let indent = 2
        + shown
            .iter()
            .map(|g| screen::columns(&level(g.worst).0))
            .max()
            .unwrap_or(0)
        + 2;
    let room = screen.fits().map(|w| w.saturating_sub(indent).max(1));
    let mut out = Vec::new();
    for (line, g) in lines.into_iter().zip(shown) {
        out.push(line);
        if g.ids.len() <= IDS_SHOWN {
            for l in screen::wrap(&g.ids.join(", "), room) {
                out.push(format!("{}{}", " ".repeat(indent), screen.paint(DIM, &l)));
            }
        }
    }
    let rest = &groups[shown.len()..];
    if !rest.is_empty() {
        let more: u64 = rest.iter().map(|g| g.ids.len() as u64).sum();
        let urgent: u64 = rest.iter().map(|g| g.urgent).sum();
        let said = format!(
            "… {} more in {}, {}",
            grouped(more),
            count(rest.len() as u64, "kind", "kinds"),
            match urgent {
                0 => "none urgent".to_string(),
                u => format!("{} urgent", grouped(u)),
            }
        );
        let style = if urgent > 0 { RED } else { PLAIN };
        for l in screen::wrap(&said, room) {
            out.push(format!("{}{}", " ".repeat(indent), screen.paint(style, &l)));
        }
    }
    out
}

/// A predicate as the label of its line, in a person's words.
fn predicate_label(p: &str) -> String {
    match p {
        "has_version" => "Version".to_string(),
        "installed_at" => "Installed at".to_string(),
        "known_as" => "Known as".to_string(),
        "signed_by" => "Signed by".to_string(),
        "watched_as" => "Watched as".to_string(),
        "holds_autorun_point" => "Can run code".to_string(),
        "runs_os" => "System".to_string(),
        "runs_kernel" => "Kernel".to_string(),
        "runs_platform" => "Platform".to_string(),
        "runs_image" => "Image".to_string(),
        other => screen::capital(&other.replace('_', " ")),
    }
}

/// Facts that are the store's fingerprints of a thing, which say nothing to a person by
/// themselves: what changed in them is a finding.
const FINGERPRINTS: [&str; 4] = ["has_digest", "has_content", "has_seal", "same_as"];

/// The values of one predicate about a subject, in the order the message gives them.
fn values<'a>(k: &'a v1::Known, subject: &str, predicate: &str) -> Vec<&'a str> {
    k.facts
        .iter()
        .filter(|f| f.subject_text == subject && f.predicate == predicate)
        .map(|f| f.object_text.as_str())
        .collect()
}

/// A list of names, each already printed: how many, the first few, and how many more.
fn named(items: &[String]) -> String {
    let shown = &items[..items.len().min(NAMED)];
    let more = items.len() - shown.len();
    let mut said = format!("{}: {}", grouped(items.len() as u64), shown.join(", "));
    if more > 0 {
        said.push_str(&format!(" +{}", grouped(more as u64)));
    }
    said
}

/// Names from `_text` fields beside a label: one alone, bare; several, each quoted.
fn beside(values: &[String]) -> String {
    match values {
        [one] => Name::given(one).bare(),
        all => names(all, ", "),
    }
}

/// The places held where a tool can run code by itself: those this version reads, then those a
/// reading in the message names as having no reader, said as not read.
fn points_said(k: &v1::Known, values: &[String]) -> String {
    let unread = |v: &String| {
        k.coverage.iter().flat_map(|c| &c.lacks).any(|l| {
            [crate::autorun::OTHER_WAY, crate::autorun::OTHER_HOME].contains(&l.what.as_str())
                && l.name_text.as_ref() == Some(v)
        })
    };
    let (unread, read): (Vec<String>, Vec<String>) = values.iter().cloned().partition(unread);
    let mut said = Vec::new();
    if !read.is_empty() {
        said.push(beside(&read));
    }
    if !unread.is_empty() {
        said.push(format!("not read by this version: {}", beside(&unread)));
    }
    said.join("; ")
}

/// The things inside a thing, one labelled line a kind, each by its name, or a file by its path in
/// `folder`, with the version and the watch the store holds of it.
fn part_lines(screen: &Screen, k: &v1::Known, folder: Option<&str>) -> Vec<(String, String)> {
    let mut by_type: BTreeMap<u8, (String, Vec<String>)> = BTreeMap::new();
    for p in &k.parts {
        let (at, label) = match p.r#type.as_str() {
            "checkout" => (0, "Projects".to_string()),
            "component" if k.question == v1::Question::Project as i32 => {
                (1, "Packages".to_string())
            }
            "component" => (1, "Programs".to_string()),
            "file" => (2, "Files".to_string()),
            "container" => (3, "Containers".to_string()),
            other => (4, screen::capital(&format!("{other}s"))),
        };
        let mut item = match (p.r#type.as_str(), crate::unit::place_of(&p.id_text), folder) {
            // A file inside the thing's folder, by its path in it.
            ("file", Some((_, rel)), Some(f)) if rel.starts_with(&format!("{f}/")) => {
                rel[f.len() + 1..].to_string()
            }
            // A package's or a program's name, told by the thing it is part of.
            ("component", _, _) => {
                let place = k.thing.as_ref().map(|t| t.id_text.as_str());
                crate::unit::component_name(&p.id_text, place).1.to_string()
            }
            _ => name_of(&p.id_text),
        };
        item = Name::given(&item).quoted();
        // A long name is cut in the middle on a terminal, its quotes kept; what is said of it
        // stays whole.
        if screen.fits().is_some() {
            item = screen::cut_middle(&item, ITEM_WIDTH);
        }
        if let Some(v) = values(k, &p.id_text, "has_version").first() {
            item = format!("{item} {}", Name::given(v).quoted());
        }
        if let Some(w) = values(k, &p.id_text, "watched_as").first() {
            item = format!("{item} ({w})");
        }
        by_type
            .entry(at)
            .or_insert_with(|| (label, Vec::new()))
            .1
            .push(item);
    }
    by_type
        .into_values()
        .map(|(label, items)| (label, named(&items)))
        .collect()
}

/// The lockfiles of the project `id` at `folder` that the things inside it were declared in, each
/// once by its path in the folder: those of its `has_lockfile` facts that a source of such a
/// thing's facts names, with the place inside the file after a `:` or a `#`.
fn declared_files(k: &v1::Known, id: &str, folder: &str) -> Vec<String> {
    let folder = format!("{folder}/");
    let parts: Vec<&str> = k.parts.iter().map(|p| p.id_text.as_str()).collect();
    let places: Vec<&str> = (k.facts.iter())
        .filter(|x| parts.contains(&x.subject_text.as_str()))
        .flat_map(|x| &x.assertions)
        .filter(|a| a.basis == v1::Basis::Declared as i32)
        .filter_map(|a| a.source_ref_text.strip_prefix(&folder))
        .collect();
    let declares = |file: &&str| {
        (places.iter())
            .filter_map(|at| at.strip_prefix(file))
            .any(|inside| inside.starts_with([':', '#']))
    };
    values(k, id, crate::lockfiles::HAS_LOCKFILE)
        .into_iter()
        .filter(declares)
        .map(str::to_string)
        .collect()
}

/// What the store holds of the thing, one labelled line a kind: where it is, its own facts, the
/// other ids it is known by, the things inside it by kind, and the files they were declared in.
fn known_lines(screen: &Screen, k: &v1::Known, what: &str) -> Vec<(String, String)> {
    let mut lines: Vec<(String, String)> = Vec::new();
    let Some(thing) = &k.thing else {
        return lines;
    };
    let mut own: Vec<&str> = vec![thing.id_text.as_str()];
    own.extend(k.same_as.iter().map(|e| e.id_text.as_str()));
    // What it is, when what was asked names it otherwise: its folder, or its name.
    let name = name_of(&thing.id_text);
    if name != escaped::shown(what) {
        let label = match crate::unit::place_of(&thing.id_text) {
            Some(_) => "Where",
            None => "Name",
        };
        lines.push((label.to_string(), Name::given(&name).bare()));
    }
    // The thing's own facts, one line a label, in the order the message gives them: a machine
    // it is part of and one it is located on are both where it is.
    let mut said: Vec<(String, Vec<String>)> = Vec::new();
    for f in k
        .facts
        .iter()
        .filter(|f| own.contains(&f.subject_text.as_str()))
    {
        if FINGERPRINTS.contains(&f.predicate.as_str()) {
            continue;
        }
        let (label, value) = match f.predicate.as_str() {
            "located_on" | "part_of" => ("On".to_string(), name_of(&f.object_text)),
            p => (predicate_label(p), f.object_text.clone()),
        };
        match said.iter_mut().find(|(l, _)| *l == label) {
            Some((_, values)) if values.contains(&value) => {}
            Some((_, values)) => values.push(value),
            None => said.push((label, vec![value])),
        }
    }
    let points = predicate_label(crate::autorun::HOLDS);
    for (label, values) in said {
        let value = match label == points {
            true => points_said(k, &values),
            false => beside(&values),
        };
        lines.push((label, value));
    }
    if !k.same_as.is_empty() {
        let names: Vec<String> = k.same_as.iter().map(|e| name_of(&e.id_text)).collect();
        lines.push(("Also known as".to_string(), beside(&names)));
    }
    let folder = crate::unit::place_of(&thing.id_text).map(|(_, rel)| rel);
    lines.extend(part_lines(screen, k, folder));
    if let (Some(f), true) = (folder, k.question == v1::Question::Project as i32) {
        let files = declared_files(k, &thing.id_text, f);
        if !files.is_empty() {
            lines.push(("Declared in".to_string(), beside(&files)));
        }
    }
    lines
}

/// How much of a reading was read, in words.
fn completeness_said(c: &v1::Coverage) -> &'static str {
    match v1::Completeness::try_from(c.completeness) {
        Ok(v1::Completeness::Partial) => "in part",
        Ok(v1::Completeness::None) => "not read",
        _ => "not full",
    }
}

/// Why a reading was not full, in words: its reason, or its cause, and what this build has no
/// reader for.
fn why_said(c: &v1::Coverage) -> String {
    let mut said = match &c.reason_text {
        Some(r) => secrets::Said::given(r).quoted(),
        None => match c.cause.map(v1::Cause::try_from) {
            Some(Ok(v1::Cause::NoReader)) => "this version has no reader for it".to_string(),
            Some(Ok(v1::Cause::NotGiven)) => "it was not given to the reader".to_string(),
            Some(Ok(v1::Cause::Failed)) => "the reader could not read it".to_string(),
            _ => "the core does not say why".to_string(),
        },
    };
    let lacks: Vec<String> = c
        .lacks
        .iter()
        .map(|l| match &l.name_text {
            Some(name) => format!("{} {}", l.what, Name::given(name).quoted()),
            None => l.what.clone(),
        })
        .collect();
    if !lacks.is_empty() {
        said.push_str(&format!("; no reader for {}", lacks.join(", ")));
    }
    said
}

/// Whether a reading is the one made by rule about what was asked: a path inside a unit,
/// spelled otherwise, a folder that holds units, or a place under none.
fn about_asked(k: &v1::Known, c: &v1::Coverage) -> bool {
    let question = v1::Question::try_from(k.question).unwrap_or(v1::Question::Unspecified);
    c.observed_at.is_none()
        && c.reader == crate::known::RULE_READER
        && c.kind == crate::known::unread_kind(question)
}

/// Whether a reading speaks for now by its age. One the server check made says nothing by it: a
/// server is read only when the person runs that check, and the answer gives the time of its last
/// complete visit on a line of its own.
fn read_lately(c: &v1::Coverage, now: i64) -> bool {
    c.reader == crate::servers::READER
        || (c.observed_at.and_then(|at| crate::store::age(at, now)))
            .is_some_and(|age| age <= crate::store::FRESH_FOR)
}

/// A time as this screen shows it (`Screen::time`) and how many whole days ago, as the pages say
/// it (`view::when_age`): "18 Nov 10:00 · 21 days ago". On a terminal a time less than a day old
/// already says how long ago.
fn time_and_age(screen: &Screen, at: i64, now: i64) -> String {
    let time = screen.time(at, now);
    match crate::store::age(at, now).map(|age| age / 86_400) {
        Some(0) if screen.terminal => time,
        Some(1) => format!("{time} · 1 day ago"),
        Some(days) => format!("{time} · {days} days ago"),
        None => format!("{time} · ahead of this Mac's clock"),
    }
}

/// Whether the thing is there, from the message's presence: nothing where it is held, and a line
/// where it is gone or not known, with why by `asked_why`, the readings made by rule about what
/// was asked.
fn presence_lines(
    screen: &Screen,
    k: &v1::Known,
    presence: v1::Presence,
    asked_why: &[String],
) -> Vec<String> {
    let mut out = Vec::new();
    match (presence, &k.thing) {
        (v1::Presence::Held, _) => {}
        (v1::Presence::Gone, _) => out.extend(sentence(
            screen,
            0,
            "Gone: it was there, and what was read of it is retracted",
            BOLD,
        )),
        (v1::Presence::Unknown, Some(_)) => out.extend(sentence(
            screen,
            0,
            "Cannot tell whether it is there now: the store knows it, and a reading of it was not full",
            YELLOW.bold(),
        )),
        (v1::Presence::Unknown, None) if !asked_why.is_empty() => out.extend(sentence(
            screen,
            0,
            &format!("Not known: {}", asked_why.join("; ")),
            YELLOW.bold(),
        )),
        (v1::Presence::Unknown, None) => out.extend(sentence(
            screen,
            0,
            "Not known: the store holds nothing by this name or at this place",
            YELLOW.bold(),
        )),
        (v1::Presence::Unspecified, _) => out.extend(sentence(
            screen,
            0,
            "Not known: this build cannot read whether it is there",
            YELLOW.bold(),
        )),
    }
    out
}

/// What needs a look, from the findings and the readings: the open findings counted; or, of a
/// thing that is there, that nothing needs a look, with the reading that withholds the calm mark,
/// or that not everything could be read. `not_full_all` counts every reading that is not full.
fn look_lines(
    screen: &Screen,
    k: &v1::Known,
    presence: v1::Presence,
    not_full_all: u64,
) -> Vec<String> {
    let mut out = Vec::new();
    let open: Vec<&v1::FindingRef> = k.findings.iter().filter(|f| is_open(f.state)).collect();
    let urgent = open.iter().filter(|f| f.urgent).count() as u64;
    if !open.is_empty() {
        let need = count(
            open.len() as u64,
            "finding needs a look",
            "findings need a look",
        );
        let urgent = match urgent {
            0 => "none urgent".to_string(),
            u => format!("{} urgent", grouped(u)),
        };
        out.extend(screen.headline(&format!("✗ {need}, {urgent}"), RED.bold(), None));
    } else if presence == v1::Presence::Held && not_full_all == 0 {
        let old: Vec<&v1::Coverage> = (k.coverage.iter())
            .filter(|c| !read_lately(c, k.answered_at))
            .collect();
        let grounds = Grounds {
            fresh: old.is_empty(),
            whole: !k.coverage.is_empty(),
        };
        let (said, style) = match calm(&grounds) {
            Some(leave) => screen::calm(leave, "Nothing needs a look in what was read"),
            None => (crate::overview::IN_PART.to_string(), BOLD),
        };
        out.extend(screen.headline(&said, style, None));
        // What withholds the mark, by its oldest reading, one with no time first.
        if let Some(c) = old.iter().min_by_key(|c| c.observed_at) {
            let when = match c.observed_at {
                Some(at) if crate::store::age(at, k.answered_at).is_none() => {
                    time_and_age(screen, at, k.answered_at)
                }
                Some(at) => screen.time(at, k.answered_at),
                None => "at a time not known".to_string(),
            };
            let (more, them) = match old.len() as u64 - 1 {
                0 => (String::new(), "it"),
                n => (
                    format!(", and {}", count(n, "more reading", "more readings")),
                    "them",
                ),
            };
            out.extend(sentence(
                screen,
                2,
                &format!(
                    "This may not hold now: {}, read {when}{more}; immunity run reads {them} again",
                    c.kind
                ),
                YELLOW,
            ));
        }
    } else if presence == v1::Presence::Held {
        out.extend(screen.headline(
            &format!(
                "Not everything could be read, {} not full; no finding is open in what was read",
                count(not_full_all, "reading", "readings")
            ),
            YELLOW.bold(),
            None,
        ));
    }
    out
}

/// When the server check last read the machine whole, from its visits in the message; nothing
/// where no visit says a time.
fn last_visit(screen: &Screen, k: &v1::Known) -> Vec<String> {
    // A server is read only when the person runs the server check, and every run reads its file
    // again, so the latest run says nothing of when it was read. Its visits do: one that left a
    // complete file says its own time, and one that failed says the last that did. The readings
    // that find machines are of this Mac, made in every run, and are not taken.
    let complete = v1::Completeness::Full as i32;
    let visited_at = (k.coverage.iter())
        .filter(|c| c.reader == crate::servers::READER && c.kind == crate::servers::VISIT)
        .filter_map(|c| match c.completeness == complete {
            true => c.observed_at,
            false => c.last_full_at,
        })
        .max();
    let Some(at) = visited_at else {
        return Vec::new();
    };
    sentence(
        screen,
        0,
        &format!(
            "Last complete visit by the server check {}",
            time_and_age(screen, at, k.answered_at)
        ),
        PLAIN,
    )
}

/// The context, one labelled line each: what the store holds of the thing, the count of readings
/// with those that are not full under it, what is not judged by rule, and the findings that are
/// not open. `not_full_all` counts every reading that is not full.
fn context_lines(screen: &Screen, k: &v1::Known, what: &str, not_full_all: u64) -> Vec<String> {
    let not_full: Vec<&v1::Coverage> = k
        .coverage
        .iter()
        .filter(|c| c.observed_at.is_some() && !full(c))
        .collect();
    let by_rule: Vec<&v1::Coverage> = k
        .coverage
        .iter()
        .filter(|c| c.observed_at.is_none() && !about_asked(k, c))
        .collect();
    type Parts = Vec<(String, Style)>;
    let mut lines: Vec<(String, Parts)> = known_lines(screen, k, what)
        .into_iter()
        .map(|(l, v)| (l, vec![(v, PLAIN)]))
        .collect();
    lines.push((
        "Readings".to_string(),
        vec![
            (grouped(k.coverage.len() as u64), PLAIN),
            match not_full_all {
                0 => (", all full".to_string(), PLAIN),
                n => (format!(", {} not full", grouped(n)), YELLOW),
            },
        ],
    ));
    let readings_at = lines.len();
    for (i, c) in by_rule.iter().enumerate() {
        let label = if i == 0 { "Not judged" } else { "" };
        let style = if failed(c) { RED } else { YELLOW };
        lines.push((
            label.to_string(),
            vec![(format!("{}: {}", c.kind, why_said(c)), style)],
        ));
    }
    let mut states: BTreeMap<String, u64> = BTreeMap::new();
    for f in k.findings.iter().filter(|f| !is_open(f.state)) {
        *states
            .entry(crate::text::word::<v1::FindingState>(f.state))
            .or_default() += 1;
    }
    if !states.is_empty() {
        let said: Vec<String> = states
            .iter()
            .map(|(s, n)| format!("{} {s}", grouped(*n)))
            .collect();
        lines.push(("Not open".to_string(), vec![(said.join(", "), PLAIN)]));
    }
    let width = lines
        .iter()
        .map(|(l, _)| screen::columns(l))
        .max()
        .unwrap_or(0);
    let mut out = Vec::new();
    for (i, (label, parts)) in lines.iter().enumerate() {
        let parts: Vec<(&str, Style)> = parts.iter().map(|(t, s)| (t.as_str(), *s)).collect();
        out.extend(screen.labelled_parts(2, width, label, &parts, None, 0));
        if i + 1 == readings_at {
            out.extend(not_full_lines(screen, k, &not_full));
        }
    }
    out
}

/// `immunity project`, `immunity program` and `immunity machine` for a person.
pub fn known(k: &v1::Known, screen: &Screen) -> String {
    let mut out: Vec<String> = Vec::new();
    let question = v1::Question::try_from(k.question).unwrap_or(v1::Question::Unspecified);
    let this_mac = question == v1::Question::Machine && k.asked_text.is_empty();
    let (label, what) = match question {
        v1::Question::Project => ("Project", k.asked_text.clone()),
        v1::Question::Program => ("Program", k.asked_text.clone()),
        v1::Question::Machine if this_mac => (
            "This Mac",
            k.thing
                .as_ref()
                .map_or(String::new(), |t| name_of(&t.id_text)),
        ),
        v1::Question::Machine => ("Machine", k.asked_text.clone()),
        v1::Question::Unspecified => ("Asked", k.asked_text.clone()),
    };
    let right = match k.latest_run_at {
        Some(at) => format!("checked {}", screen.time(at, k.answered_at)),
        None => "no check has finished".to_string(),
    };
    out.extend(first_line(screen, label, &what, &right));
    // Every reading that is not full, those made by rule among them, keeps the answer from calm.
    let not_full_all = k.coverage.iter().filter(|c| !full(c)).count() as u64;
    let asked: Vec<&v1::Coverage> = k.coverage.iter().filter(|c| about_asked(k, c)).collect();
    let presence = v1::Presence::try_from(k.presence).unwrap_or(v1::Presence::Unspecified);
    let asked_why: Vec<String> = asked.iter().map(|c| why_said(c)).collect();
    // The answer: whether it is there, then what needs a look.
    out.extend(presence_lines(screen, k, presence, &asked_why));
    out.extend(look_lines(screen, k, presence, not_full_all));
    // The server check never visits this Mac: a file of a server that goes by this Mac's name
    // is not said of it.
    if !this_mac {
        out.extend(last_visit(screen, k));
    }
    // A path answered for the unit that holds it, or spelled otherwise: said near the top.
    if let (Some(thing), false) = (&k.thing, asked_why.is_empty()) {
        out.extend(sentence(
            screen,
            0,
            &format!(
                "Answered for {}: {}",
                Name::given(&name_of(&thing.id_text)).quoted(),
                asked_why.join("; ")
            ),
            YELLOW,
        ));
    }
    let groups = groups(&k.findings);
    if !groups.is_empty() {
        out.push(String::new());
        out.extend(findings_table(screen, &groups));
    }
    out.push(String::new());
    out.extend(context_lines(screen, k, &what, not_full_all));
    if let Some(first) = groups.first().and_then(|g| g.ids.first()) {
        out.push(String::new());
        out.push(screen.next(
            &format!(
                "immunity finding {}",
                crate::text::shell_word_or(first, "<id>")
            ),
            "shows one and how to answer it",
        ));
    }
    screen::joined(&out)
}

/// Each reading that is not full, under the count of readings: its reader, what it looked for,
/// where when that is not the thing itself, how much was read and why. A failure is red, and
/// nothing here is dim.
fn not_full_lines(screen: &Screen, k: &v1::Known, not_full: &[&v1::Coverage]) -> Vec<String> {
    let shown = &not_full[..not_full.len().min(NOT_FULL_SHOWN)];
    let width = shown
        .iter()
        .map(|c| screen::columns(&escaped::shown(&c.reader)))
        .max()
        .unwrap_or(0);
    let mut own: Vec<&str> = k.thing.iter().map(|t| t.id_text.as_str()).collect();
    own.extend(k.same_as.iter().map(|e| e.id_text.as_str()));
    let mut out = Vec::new();
    let mut cut = false;
    for c in shown {
        let on = if own.contains(&c.scope_text.as_str()) {
            String::new()
        } else {
            format!(" on {}", Name::given(&name_of(&c.scope_text)).quoted())
        };
        let why = escaped::shown(&why_said(c));
        // A reason that already says how much was read is not preceded by the same words.
        let words = completeness_said(c);
        let words = match &c.reason_text {
            Some(r) if r.starts_with(words) => String::new(),
            _ => format!("{words}, "),
        };
        let said = escaped::shown(&format!("{}{on}: {words}", c.kind));
        // On a terminal a reading takes two lines at most, the rest cut with the mark, escaped
        // before it is cut. The pipe form keeps it whole.
        let whole = format!("{said}{why}");
        let said = match screen.fits() {
            Some(screen_width) => {
                let room = screen_width.saturating_sub(4 + width + 3);
                // Room for two lines, less what breaking at spaces may leave unused.
                let room = (2 * room).saturating_sub(room / 4).max(1);
                screen::cut_end(&whole, room)
            }
            None => whole.clone(),
        };
        cut |= said != whole;
        let style = if failed(c) { RED } else { YELLOW };
        out.extend(screen.labelled(4, width, &c.reader, &said, style, None, 0));
    }
    let more = not_full.len() - shown.len();
    if more > 0 {
        out.extend(sentence(
            screen,
            4,
            &format!("… {} more not full", grouped(more as u64)),
            YELLOW,
        ));
    }
    if cut {
        out.extend(sentence(
            screen,
            4,
            "Each reason is whole with --json, or in a pipe.",
            PLAIN,
        ));
    }
    out
}

/// A record's label as a person reads it, and its style: malicious and critical red, high
/// yellow, the others plain.
fn label_style(label: &str) -> Style {
    match label {
        "malicious" | "critical" => RED,
        "high" => YELLOW,
        _ => PLAIN,
    }
}

/// Why it cannot be told whether a record affects a package, in words.
fn reason_said(reason: &str) -> String {
    match reason {
        crate::vulnerabilities::PLACE_NOT_READ => "its lockfiles were not all read".to_string(),
        crate::vulnerabilities::FEED_NOT_READ => {
            "the vulnerability data is not current".to_string()
        }
        crate::vulnerabilities::NOT_COMPARABLE => "its version cannot be compared".to_string(),
        crate::vulnerabilities::NOT_FROM_REGISTRY => {
            "it does not come from the registry".to_string()
        }
        crate::vulnerabilities::NOT_COVERED => "the data does not cover this version".to_string(),
        crate::vulnerabilities::INDEX_NOT_RECORDED => {
            "its lockfile does not record which index it comes from".to_string()
        }
        crate::vulnerabilities::NO_MATCHER => {
            "no vulnerability data is read for its ecosystem".to_string()
        }
        other => other.replace('_', " "),
    }
}

/// Why a project's lockfiles of an ecosystem were not all read, in words.
fn unread_said(p: &v1::UnreadPlace) -> String {
    let word = match p.lockfiles.as_str() {
        "partial" => "some lockfiles not read",
        "not_read" => "lockfiles not read",
        "no_reader" => "lockfiles of a kind this version does not read",
        "none_found" => return "no lockfile this version reads".to_string(),
        other => return other.replace('_', " "),
    };
    match &p.why_text {
        Some(why) => format!("{word}: {}", secrets::Said::given(why).quoted()),
        None => word.to_string(),
    }
}

/// A package and its releases in a cell, each quoted.
fn package_said(package: &str, versions: &[&str]) -> String {
    match versions {
        [] => Name::given(package).quoted(),
        _ => format!(
            "{} {}",
            Name::given(package).quoted(),
            names(versions, ", ")
        ),
    }
}

/// Every fix the record names, for an affected row where no release's first fix is known, as in
/// an answer kept by a core before 1.60.0. One of them may be below the release declared, so they
/// are plain and never said as its fix: on a terminal the first and how many more, in a pipe
/// every one.
fn fix_cell(screen: &Screen, fixed: &[String]) -> Cell {
    let named = match fixed {
        [] => return Cell::plain("no fix named"),
        [first, rest @ ..] if screen.fits().is_some() && !rest.is_empty() => format!(
            "{} +{}",
            Name::given(first).quoted(),
            grouped(rest.len() as u64)
        ),
        all => names(all, ", "),
    };
    Cell::plain(format!("{FIXES_NAMED} {named}"))
}

/// The words before every fix a record names, where no release's first fix is known.
pub(crate) const FIXES_NAMED: &str = "fixes the record names:";

/// Each release of an affected row with its first fix: `Some(Some(fix))`, `Some(None)` when the
/// core looked and the record names none above it, `None` when it is not known.
pub(crate) type OwnFixes = Vec<(String, Option<Option<String>>)>;

/// What fixes the releases of an affected row, in words, each name as `name` gives it. One
/// release is fixed in its own, or no fix is named above it; of several, each is said so, those
/// with no fix named above them first, then those whose fix is not known, then those with a fix,
/// each group in the releases' own order, so that a terminal, which shows the first and how many
/// more, never leaves out a missing fix. `None` when no release's first fix is known, as in an
/// answer of a core before 1.60.0: then only every fix the record names can be said.
pub(crate) fn own_fix_words(
    own: &[(String, Option<Option<String>>)],
    name: impl Fn(&str) -> String,
) -> Option<Vec<String>> {
    if own.iter().all(|(_, fix)| fix.is_none()) {
        return None;
    }
    let said = match own {
        [(_, Some(Some(fix)))] => format!("fixed in {}", name(fix)),
        [(release, Some(None))] => format!("no fix named above {}", name(release)),
        _ => {
            let mut ordered: Vec<&(String, Option<Option<String>>)> = own.iter().collect();
            // A stable sort: each group keeps the releases' own order.
            ordered.sort_by_key(|(_, fix)| match fix {
                Some(None) => 0,
                None => 1,
                Some(Some(_)) => 2,
            });
            let each = (ordered.into_iter()).map(|(release, fix)| match fix {
                Some(Some(fix)) => format!("{} fixed in {}", name(release), name(fix)),
                Some(None) => format!("{} with no fix named above it", name(release)),
                None => format!("{} with its fix not known", name(release)),
            });
            return Some(each.collect());
        }
    };
    Some(vec![said])
}

/// What fixes the releases of an affected row (`own_fix_words`), or every fix the record names
/// (`fix_cell`) when no release's first fix is known. Green only when every release has its fix.
fn own_fix_cell(
    screen: &Screen,
    fixed: &[String],
    own: &[(String, Option<Option<String>>)],
) -> Cell {
    let Some(each) = own_fix_words(own, |s| Name::given(s).quoted()) else {
        return fix_cell(screen, fixed);
    };
    let all_fixed = own.iter().all(|(_, fix)| matches!(fix, Some(Some(_))));
    let text = match each.as_slice() {
        [first, rest @ ..] if screen.fits().is_some() && !rest.is_empty() => {
            format!("{first} +{}", grouped(rest.len() as u64))
        }
        all => all.join(", "),
    };
    Cell::new(text, if all_fixed { GREEN } else { PLAIN })
}

/// Each of `releases` once, with the first fix the record's `release_fixes` gives it.
pub(crate) fn record_fixes(r: &v1::PackageRecord, releases: &[&str]) -> OwnFixes {
    own_fixes(releases, |v| {
        (r.release_fixes.iter())
            .find(|f| f.version_text == v)
            .map(|f| f.first_fixed_text.as_deref())
    })
}

/// Each of `releases` once, with the first fix `fix_of` gives it.
fn own_fixes<'a>(releases: &[&str], fix_of: impl Fn(&str) -> Option<Option<&'a str>>) -> OwnFixes {
    let mut out: OwnFixes = Vec::new();
    for release in releases {
        if !out.iter().any(|(r, _)| r == release) {
            let fix = fix_of(release).map(|fix| fix.map(str::to_string));
            out.push((release.to_string(), fix));
        }
    }
    out
}

/// The whole text of a list with no totals: nothing was counted, and why.
fn nothing_counted(m: &v1::Vulnerabilities, screen: &Screen) -> String {
    let mut out: Vec<String> = Vec::new();
    // Nothing was counted: why, in the core's words, and never a 0. No store is said in the
    // one wording every command gives it, with what makes one.
    let why = m
        .not_computed
        .first()
        .map_or(crate::store::NO_STORE_REASON, |n| n.reason.as_str());
    let no_store = why == crate::store::NO_STORE_REASON;
    if no_store {
        out.extend(crate::text::no_store(screen));
    } else {
        out.extend(sentence(
            screen,
            0,
            &format!("Nothing is known yet: {why}"),
            YELLOW.bold(),
        ));
    }
    if !m.declared_note.is_empty() {
        out.push(String::new());
        out.extend(screen.labelled(2, 10, "Speaks for", &m.declared_note, PLAIN, None, 0));
    }
    if !no_store {
        out.push(String::new());
        out.push(screen.next("immunity run", "checks this Mac now"));
    }
    screen::joined(&out)
}

/// Whether the record that affects a package is on the list of those used in attacks.
fn exploited(a: &v1::AffectedPackage) -> bool {
    a.record.as_ref().and_then(|r| r.exploited) == Some(true)
}

/// The answer of the list and its style, from its totals: how many vulnerabilities affect how
/// many projects, with those of `items` used in attacks; or that none is known to, calm only when
/// the totals allow it; or that it cannot be told. `total` is how many rows `items` is from.
fn list_said(
    t: &v1::VulnerabilityTotals,
    items: &[v1::AffectedPackage],
    total: u64,
    found: Found,
) -> (String, Style) {
    let mut used: Vec<&str> = items
        .iter()
        .filter(|a| exploited(a))
        .filter_map(|a| a.record.as_ref().map(|r| r.id_text.as_str()))
        .collect();
    used.sort_unstable();
    used.dedup();
    // Calm only when a project was compared and nothing at all could not be told.
    let compared = calm(&Grounds {
        // A feed no project here uses, which is downloaded all the same, takes nothing from the
        // answer. A package whose feed is not current now cannot be told; a lockfile with no
        // package has none to be counted there.
        fresh: t.unknown_packages == 0 && crate::text::feeds_used(t).all(|f| f.current),
        whole: crate::text::Matched::of(t).all_compared(),
    });
    if t.affected_records > 0 {
        let mut said = format!(
            "✗ {} {} {}",
            count(
                t.affected_records,
                "known vulnerability",
                "known vulnerabilities"
            ),
            if t.affected_records == 1 {
                "affects"
            } else {
                "affect"
            },
            count(t.affected_projects, "project", "projects")
        );
        if !used.is_empty() {
            let of = if (items.len() as u64) < total {
                " of those listed"
            } else {
                ""
            };
            said.push_str(&format!(
                ", {}{of} used in attacks",
                grouped(used.len() as u64)
            ));
        }
        (said, RED.bold())
    } else if let Some(leave) = compared {
        match found {
            Found::All => screen::calm(leave, "No known vulnerability affects your projects"),
            // Every project found was compared: they are the ones counted.
            Found::NotEntered => screen::calm(
                leave,
                &format!(
                    "No known vulnerability affects the {} found",
                    count(t.projects_compared, "project", "projects")
                ),
            ),
            Found::LookedAt => (
                "No known vulnerability affects the projects that were looked at".to_string(),
                BOLD,
            ),
        }
    // No project compared in full, whatever the reason: "what could be compared" would be said
    // of nothing when the data of every package is not current. Where a project was compared,
    // the answers that are known stand, and the rest is said as not told.
    } else if t.projects_compared == 0 {
        (
            "No project's lockfiles were compared in full with current vulnerability data, so none is known to be affected or not".to_string(),
            YELLOW.bold(),
        )
    } else {
        (
            "None of the known vulnerabilities affects what could be compared; the rest cannot be told".to_string(),
            YELLOW.bold(),
        )
    }
}

/// The opening counts, from the totals: what was compared, and what was not, always.
fn opening_counts(screen: &Screen, t: &v1::VulnerabilityTotals) -> Vec<String> {
    let warn = |n: u64| if n > 0 { YELLOW } else { PLAIN };
    let mut counts = vec![
        (
            format!(
                "{} compared",
                count(t.projects_compared, "project", "projects")
            ),
            PLAIN,
        ),
        (
            format!("{} not wholly read", grouped(t.projects_not_read)),
            warn(t.projects_not_read),
        ),
        (
            format!("{} with no lockfile", grouped(t.projects_without_lockfile)),
            warn(t.projects_without_lockfile),
        ),
    ];
    if t.unknown_packages > 0 {
        counts.push((
            format!(
                "{} cannot be told",
                count(t.unknown_packages, "package", "packages")
            ),
            YELLOW,
        ));
    }
    pieces(screen, 2, &counts)
}

/// The rows of what affects the projects, `cells` of five columns a row, as the lines of one
/// table, so the columns of both groups line up: a row a line where every row fits whole; else a
/// row takes two lines, the level, the id and the package on the first, the project and the fix
/// on the second under the package. The level and the id are never cut.
fn affected_table(screen: &Screen, cells: &[Vec<Cell>]) -> Vec<String> {
    let width_of = |i: usize| {
        cells
            .iter()
            .map(|r| screen::columns(&escaped::shown(&r[i].text)))
            .max()
            .unwrap_or(0)
    };
    let whole = 4 + (0..5).map(width_of).sum::<usize>() + 2 * 4;
    if screen.fits().is_none_or(|w| whole <= w) {
        screen.table(
            4,
            &[
                Column::new(Cut::Never),
                Column::new(Cut::Never),
                Column::new(Cut::End),
                Column::new(Cut::Middle),
                Column::new(Cut::End),
            ],
            None,
            cells,
        )
    } else {
        let firsts: Vec<Vec<Cell>> = cells.iter().map(|r| r[..3].to_vec()).collect();
        let seconds: Vec<Vec<Cell>> = cells.iter().map(|r| r[3..].to_vec()).collect();
        let under = 4 + width_of(0) + 2 + width_of(1) + 2;
        let firsts = screen.table(
            4,
            &[
                Column::new(Cut::Never),
                Column::new(Cut::Never),
                Column::new(Cut::End),
            ],
            None,
            &firsts,
        );
        let seconds = screen.table(
            under,
            &[Column::new(Cut::Middle), Column::new(Cut::End)],
            None,
            &seconds,
        );
        firsts
            .into_iter()
            .zip(seconds)
            .flat_map(|(a, b)| [a, b])
            .collect()
    }
}

/// What affects the projects, under a heading each: `attacks`, those used in attacks, then the
/// `other` ones.
fn affected_groups(
    screen: &Screen,
    attacks: &[&v1::AffectedPackage],
    other: &[&v1::AffectedPackage],
) -> Vec<String> {
    let mut out = Vec::new();
    let heads = [
        ("Used in attacks", RED.bold()),
        if attacks.is_empty() {
            ("Affected", RED.bold())
        } else {
            ("Other", BOLD)
        },
    ];
    let cells: Vec<Vec<Cell>> = attacks
        .iter()
        .chain(other)
        .map(|a| {
            let r = a.record.clone().unwrap_or_default();
            let versions: Vec<&str> = a.releases.iter().map(|x| x.version_text.as_str()).collect();
            let own = record_fixes(&r, &versions);
            vec![
                Cell::new(r.label.clone(), label_style(&r.label)),
                Cell::plain(Name::given(&r.id_text).bare()),
                Cell::plain(package_said(&a.package_text, &versions)),
                Cell::plain(Name::given(&a.project_text).bare()),
                own_fix_cell(screen, &r.fixed_text, &own),
            ]
        })
        .collect();
    let lines = affected_table(screen, &cells);
    // A row's lines, one or two each.
    let per_row = if cells.is_empty() {
        1
    } else {
        lines.len() / cells.len()
    };
    let (first, rest) = lines.split_at(attacks.len() * per_row);
    for ((head, style), rows) in heads.iter().zip([first, rest]) {
        if rows.is_empty() {
            continue;
        }
        out.push(String::new());
        out.push(format!("  {}", screen.paint(*style, head)));
        out.extend(rows.iter().cloned());
    }
    out
}

/// The packages for which it cannot be told, by name, and why: the first `rows_shown`, and the
/// rest counted with the reasons of all of them, from the totals.
fn untold_packages(
    screen: &Screen,
    u: &v1::UnknownPackages,
    t: &v1::VulnerabilityTotals,
    rows_shown: usize,
) -> Vec<String> {
    let mut out = Vec::new();
    out.push(String::new());
    out.push(format!(
        "  {}  {}",
        screen.paint(YELLOW.bold(), "Cannot be told"),
        count(u.total, "package", "packages")
    ));
    let rows: Vec<Vec<Cell>> = u
        .items
        .iter()
        .take(rows_shown)
        .map(|p| {
            vec![
                Cell::plain(Name::given(&p.project_text).bare()),
                Cell::plain(Name::given(&p.package_text).bare()),
                Cell::new(p.ecosystem.clone(), DIM),
                Cell::new(reason_said(&p.reason), YELLOW),
            ]
        })
        .collect();
    out.extend(screen.table(
        4,
        &[
            Column::new(Cut::Middle).giving(1),
            Column::new(Cut::End),
            Column::new(Cut::Never),
            Column::new(Cut::End),
        ],
        None,
        &rows,
    ));
    let left = u.total.saturating_sub(rows.len() as u64);
    if left > 0 {
        let reasons: Vec<String> = t
            .unknown_packages_by_reason
            .iter()
            .map(|c| format!("{} {}", reason_said(&c.name), grouped(c.count)))
            .collect();
        out.extend(sentence(
            screen,
            4,
            &format!(
                "… {} more not listed here; all of them by reason: {}",
                grouped(left),
                reasons.join(", ")
            ),
            YELLOW,
        ));
    }
    out
}

/// The projects whose lockfiles were not all read, and those with none this version reads: the
/// first `rows_shown`, and the rest counted.
fn unread_places(screen: &Screen, u: &v1::UnreadPlaces, rows_shown: usize) -> Vec<String> {
    let mut out = Vec::new();
    out.push(String::new());
    out.push(format!(
        "  {}  {}",
        screen.paint(YELLOW.bold(), "Not read"),
        count(u.total, "place", "places")
    ));
    let rows: Vec<Vec<Cell>> = u
        .items
        .iter()
        .take(rows_shown)
        .map(|p| {
            let ecosystem = if p.ecosystem == "any" {
                String::new()
            } else {
                p.ecosystem.clone()
            };
            vec![
                Cell::plain(Name::given(&p.project_text).bare()),
                Cell::new(ecosystem, DIM),
                Cell::new(unread_said(p), YELLOW),
            ]
        })
        .collect();
    out.extend(screen.table(
        4,
        &[
            Column::new(Cut::Middle).giving(1),
            Column::new(Cut::Never),
            Column::new(Cut::End),
        ],
        None,
        &rows,
    ));
    let left = u.total.saturating_sub(rows.len() as u64);
    if left > 0 {
        out.extend(sentence(
            screen,
            4,
            &format!("… {} more not listed here", grouped(left)),
            YELLOW,
        ));
    }
    out
}

/// `immunity vulnerabilities` for a person.
pub fn vulnerabilities(m: &v1::Vulnerabilities, all: bool, screen: &Screen) -> String {
    let Some(t) = &m.totals else {
        return nothing_counted(m, screen);
    };
    // With `--all`, every row the message carries; without it, the first `ROWS_SHOWN`.
    let rows_shown = if all { usize::MAX } else { ROWS_SHOWN };
    let mut out: Vec<String> = Vec::new();
    let items: &[v1::AffectedPackage] = m.affected.as_ref().map_or(&[], |a| &a.items);
    let total = m.affected.as_ref().map_or(0, |a| a.total);
    // What is said of the projects as a whole speaks only for those found while not all were.
    let (found, scope) = Found::of(t.projects_found.as_ref());
    let (said, style) = list_said(t, items, total, found);
    // The oldest reading the answer rests on.
    let read_at = crate::text::feeds_used(t).filter_map(|f| f.read_at).min();
    let right = read_at.map(|at| format!("data read {}", screen.time(at, m.answered_at)));
    out.extend(screen.headline(&said, style, right.as_deref()));
    out.extend(opening_counts(screen, t));
    if let Some(line) = &scope {
        out.extend(sentence(screen, 2, line, PLAIN));
    }
    // Only data the answer rests on: a feed no project uses is told in the status alone.
    for f in crate::text::feeds_used(t) {
        if let Some(why) = &f.not_current_why {
            out.extend(sentence(
                screen,
                2,
                &format!("The {} data is not current: {why}", f.ecosystem),
                YELLOW,
            ));
        }
    }
    // What affects them: used in attacks first, then the others.
    let (attacks, other): (Vec<&v1::AffectedPackage>, Vec<&v1::AffectedPackage>) =
        items.iter().partition(|a| exploited(a));
    out.extend(affected_groups(screen, &attacks, &other));
    if (items.len() as u64) < total {
        out.extend(sentence(
            screen,
            4,
            &format!(
                "… {} more not listed here",
                grouped(total - items.len() as u64)
            ),
            PLAIN,
        ));
    }
    if let Some(u) = m.unknown.as_ref().filter(|u| u.total > 0) {
        out.extend(untold_packages(screen, u, t, rows_shown));
    }
    if let Some(u) = m.unread.as_ref().filter(|u| u.total > 0) {
        out.extend(unread_places(screen, u, rows_shown));
    }
    out.push(String::new());
    out.extend(screen.labelled(2, 10, "Speaks for", &m.declared_note, PLAIN, None, 0));
    if let Some(r) = attacks
        .iter()
        .chain(&other)
        .next()
        .and_then(|a| a.record.as_ref())
    {
        out.push(String::new());
        out.push(screen.next(
            &format!(
                "immunity vulnerability {}",
                crate::text::shell_word_or(&r.id_text, "<id>")
            ),
            "one record in every project",
        ));
    }
    screen::joined(&out)
}

/// What a record says of one project, as one class: affected, cannot be told, not affected.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Said {
    Affected,
    Untold,
    NotAffected,
}

/// A package's answer as a class; a value this build does not know cannot be told.
fn said_of(answer: Option<i32>) -> Said {
    match answer.map(v1::PackageAnswer::try_from) {
        Some(Ok(v1::PackageAnswer::Affected)) => Said::Affected,
        Some(Ok(v1::PackageAnswer::NotAffected)) => Said::NotAffected,
        _ => Said::Untold,
    }
}

/// Why a record does not affect a package, in words: by OpenVEX's justification, and how sure.
fn not_affected_said(openvex: Option<&str>, certainty: Option<&str>) -> String {
    match (certainty, openvex) {
        (Some("no_signs"), _) => "no signs: no record names it".to_string(),
        (_, Some("fixed")) => "at or above a fix".to_string(),
        (_, Some("vulnerable_code_not_present")) => "not in the affected range".to_string(),
        (_, Some("component_not_present")) => "does not use the package".to_string(),
        (_, Some(other)) => other.replace('_', " "),
        (_, None) => "not affected".to_string(),
    }
}

/// One row of a record's answer: the project, what it declares, the answer in words, and when it
/// is affected the releases it is fixed in, with each affected release's own first fix.
struct Row {
    said: Said,
    project: String,
    what: String,
    answer: String,
    fixed: Vec<String>,
    own: OwnFixes,
}

/// An answer in words, for what is not affected: why not, or why it cannot be told.
fn answer_said(
    said: Said,
    openvex: Option<&str>,
    certainty: Option<&str>,
    reason: Option<&str>,
) -> String {
    match said {
        Said::Affected => String::new(),
        Said::NotAffected => not_affected_said(openvex, certainty),
        Said::Untold => reason.map_or("cannot be told".to_string(), reason_said),
    }
}

/// The rows of the answers in each place: one a package the record names, or one for the place,
/// with the ecosystem, when it names none of its packages.
fn rows_of(answers: &[v1::PlaceAnswer]) -> Vec<Row> {
    let mut out = Vec::new();
    for a in answers {
        if a.packages.is_empty() {
            let said = said_of(a.answer);
            out.push(Row {
                said,
                project: Name::given(&a.project_text).bare(),
                what: a.ecosystem.clone(),
                answer: answer_said(
                    said,
                    a.openvex.as_deref(),
                    a.certainty.as_deref(),
                    a.reason.as_deref(),
                ),
                fixed: Vec::new(),
                own: Vec::new(),
            });
        }
        for p in &a.packages {
            let said = said_of(Some(p.answer));
            let versions: Vec<&str> = p
                .entries
                .iter()
                .filter(|e| said != Said::Affected || e.affected)
                .filter_map(|e| e.version_text.as_deref())
                .collect();
            let own = own_fixes(&versions, |v| {
                (p.entries.iter())
                    .filter(|e| e.affected && e.version_text.as_deref() == Some(v))
                    .find(|e| e.first_fixed_known)
                    .map(|e| e.first_fixed_text.as_deref())
            });
            out.push(Row {
                said,
                project: Name::given(&a.project_text).bare(),
                what: package_said(&p.package_text, &versions),
                answer: answer_said(
                    said,
                    p.openvex.as_deref(),
                    p.certainty.as_deref(),
                    p.reason.as_deref(),
                ),
                fixed: p.fixed_text.clone(),
                own,
            });
        }
    }
    out
}

/// The rows grouped so that what cannot be told is never below what is not affected: affected,
/// then cannot be told, then not affected, each under its heading, in one table so the columns
/// line up.
fn answer_rows(screen: &Screen, rows: &[Row]) -> Vec<String> {
    let groups = [
        (Said::Affected, "Affected", RED.bold()),
        (Said::Untold, "Cannot be told", YELLOW.bold()),
        (Said::NotAffected, "Not affected", BOLD),
    ];
    let ordered: Vec<&Row> = groups
        .iter()
        .flat_map(|(said, ..)| rows.iter().filter(move |r| r.said == *said))
        .collect();
    let cells: Vec<Vec<Cell>> = ordered
        .iter()
        .map(|r| {
            vec![
                Cell::plain(r.project.clone()),
                Cell::plain(r.what.clone()),
                match r.said {
                    Said::Affected => own_fix_cell(screen, &r.fixed, &r.own),
                    Said::Untold => Cell::new(r.answer.clone(), YELLOW),
                    Said::NotAffected => Cell::plain(r.answer.clone()),
                },
            ]
        })
        .collect();
    let mut lines = screen
        .table(
            6,
            &[
                Column::new(Cut::Middle).giving(1),
                Column::new(Cut::End).giving(1),
                Column::new(Cut::End),
            ],
            None,
            &cells,
        )
        .into_iter();
    let mut out = Vec::new();
    for (said, head, style) in groups {
        let n = rows.iter().filter(|r| r.said == said).count();
        if n == 0 {
            continue;
        }
        out.push(format!("    {}", screen.paint(style, head)));
        out.extend(lines.by_ref().take(n));
    }
    out
}

/// The first line of an answer about one id: the id as asked, and whether it is used in attacks,
/// on a line of its own where both do not fit.
fn id_lines(screen: &Screen, m: &v1::Vulnerability) -> Vec<String> {
    let mut out = Vec::new();
    let (attacks, attacks_style) = match m.in_catalogue {
        Some(true) => ("used in attacks", RED.bold()),
        Some(false) => ("not on the list of those used in attacks", PLAIN),
        None => (
            "whether it is used in attacks is not known: the list was not read or is not current",
            YELLOW,
        ),
    };
    let id = Name::given(&m.id_text).quoted();
    match screen.fits() {
        Some(width) => {
            let line = format!("Vulnerability {id}   {attacks}");
            if screen::columns(&line) <= width {
                out.push(format!(
                    "{} {}   {}",
                    screen.paint(BOLD, "Vulnerability"),
                    screen.paint(BOLD, &id),
                    screen.paint(attacks_style, attacks)
                ));
            } else {
                out.push(format!(
                    "{} {}",
                    screen.paint(BOLD, "Vulnerability"),
                    screen.paint(BOLD, &id)
                ));
                out.extend(sentence(screen, 2, attacks, attacks_style));
            }
        }
        None => out.push(format!("Vulnerability {id}   {attacks}")),
    }
    out
}

/// The answer about one id, from the worst answer of each project: how many it affects, cannot be
/// told for or does not affect, calm only when every project compared is told; for an id no
/// record names, the core's sentence; without a store, that there is none.
fn affects_lines(
    screen: &Screen,
    m: &v1::Vulnerability,
    worst: &BTreeMap<&str, Said>,
    found: Found,
) -> Vec<String> {
    let mut out = Vec::new();
    let of = |s: Said| worst.values().filter(|w| **w == s).count() as u64;
    let (affected, untold, not_affected) =
        (of(Said::Affected), of(Said::Untold), of(Said::NotAffected));
    match m.data.map(v1::RecordData::try_from) {
        // No store, in the one wording every command gives it, with what makes one.
        None => out.extend(crate::text::no_store(screen)),
        Some(Ok(v1::RecordData::Held)) => {
            let (said, style) = if affected > 0 {
                let mut said = format!("✗ Affects {}", count(affected, "project", "projects"));
                if untold > 0 {
                    said.push_str(&format!("; cannot be told for {}", grouped(untold)));
                }
                (said, RED.bold())
            } else if untold > 0 {
                let mut said = format!(
                    "Cannot be told for {}",
                    count(untold, "project", "projects")
                );
                if not_affected > 0 {
                    said.push_str(&format!("; {} not affected", grouped(not_affected)));
                }
                (said, YELLOW.bold())
            } else if let Some(leave) = calm(&Grounds {
                // A project not read lately, or compared with data that is not current, is among
                // those it cannot be told for.
                fresh: untold == 0,
                whole: not_affected > 0,
            }) {
                let n = count(not_affected, "project", "projects");
                match found {
                    Found::All => screen::calm(
                        leave,
                        &format!("Affects none of the {n} whose lockfiles were compared"),
                    ),
                    Found::NotEntered => screen::calm(
                        leave,
                        &format!("Affects none of the {n} found whose lockfiles were compared"),
                    ),
                    Found::LookedAt => (
                        format!("Affects none of the {n} looked at whose lockfiles were compared"),
                        BOLD,
                    ),
                }
            } else {
                (
                    "Cannot be told: no project's lockfiles were compared with it".to_string(),
                    YELLOW.bold(),
                )
            };
            out.extend(sentence(screen, 0, &said, style));
        }
        // An id no record names: the core's sentence, never calmer than any answer.
        _ => {
            let style = if affected > 0 {
                RED.bold()
            } else if untold > 0 || worst.is_empty() {
                YELLOW.bold()
            } else {
                BOLD
            };
            out.extend(sentence(
                screen,
                0,
                m.said
                    .as_deref()
                    .unwrap_or("Nothing can be said of this id"),
                style,
            ));
        }
    }
    out
}

/// One record of an id: what it is and where it comes from, then its `rows`, or why it is not
/// answered.
fn record_lines(screen: &Screen, r: &v1::RecordAnswers, rows: &[Row]) -> Vec<String> {
    let mut out = Vec::new();
    let head = match r.summary_text.as_deref() {
        Some(summary) => format!(
            "{}  {}",
            Name::given(&r.record_text).quoted(),
            secrets::Said::given(summary).quoted()
        ),
        None => Name::given(&r.record_text).bare(),
    };
    let head = match screen.fits() {
        Some(width) => screen::cut_end(&head, width.saturating_sub(2)),
        None => head,
    };
    out.push(format!("  {}", screen.paint(BOLD, &head)));
    out.extend(sentence(
        screen,
        2,
        &format!(
            "{}, {} data, modified {}",
            r.record_source,
            r.ecosystem,
            Name::given(&r.modified_text).quoted()
        ),
        DIM,
    ));
    if !r.answered {
        out.extend(sentence(
            screen,
            4,
            r.said.as_deref().unwrap_or("It is not answered"),
            YELLOW,
        ));
    } else {
        out.extend(answer_rows(screen, rows));
    }
    out
}

/// `immunity vulnerability <id>` for a person.
pub fn vulnerability(m: &v1::Vulnerability, screen: &Screen) -> String {
    let mut out: Vec<String> = Vec::new();
    out.extend(id_lines(screen, m));
    // Every answer, those from the place for an id no record names and those of each record
    // that is answered.
    let top = rows_of(&m.answers);
    let records: Vec<(&v1::RecordAnswers, Vec<Row>)> = m
        .records
        .iter()
        .map(|r| {
            let rows = if r.answered {
                rows_of(&r.answers)
            } else {
                Vec::new()
            };
            (r, rows)
        })
        .collect();
    // A project is as bad as its worst answer: affected, then cannot be told.
    let mut worst: BTreeMap<&str, Said> = BTreeMap::new();
    for r in top.iter().chain(records.iter().flat_map(|(_, rows)| rows)) {
        let e = worst.entry(&r.project).or_insert(r.said);
        *e = (*e).min(r.said);
    }
    let (found, scope) = Found::of(m.projects_found.as_ref());
    out.extend(affects_lines(screen, m, &worst, found));
    // Under an answer about the projects, the scope it speaks for when not all were found.
    let about_projects = matches!(
        m.data.map(v1::RecordData::try_from),
        Some(Ok(v1::RecordData::Held | v1::RecordData::NoRecord))
    );
    if let Some(line) = scope.filter(|_| about_projects) {
        out.extend(sentence(screen, 2, &line, PLAIN));
    }
    if !top.is_empty() {
        out.push(String::new());
        out.extend(answer_rows(screen, &top));
    }
    for (r, rows) in &records {
        out.push(String::new());
        out.extend(record_lines(screen, r, rows));
    }
    out.push(String::new());
    out.extend(screen.labelled(2, 10, "Speaks for", &m.declared_note, PLAIN, None, 0));
    if m.data.is_some() {
        out.push(String::new());
        out.push(screen.next(
            "immunity vulnerabilities",
            "every known vulnerability in your projects",
        ));
    }
    screen::joined(&out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::escaped::whole;
    use crate::figures;
    use crate::screen::visible;
    use crate::text::test_v1::{
        HOSTILE, NOW, affected_pkg, asked_coverage as asked, assert_lines_fit, assert_styles_own,
        declared_fact, entity, fact, known_project as project, lack, open_finding as finding,
        pkg_record, place_answer, reading, release, screens, unread_place,
    };

    /// The words that say a thing is calm, each allowed only where the message says it.
    const CALM: [&str; 5] = [
        "gone",
        "not there",
        "not affected",
        "nothing needs",
        "no known",
    ];

    /// The calm words a text holds.
    fn calm_in(text: &str) -> Vec<&'static str> {
        let lower = visible(text).to_lowercase();
        CALM.into_iter().filter(|w| lower.contains(w)).collect()
    }

    fn feed_freshness(
        eco: &str,
        matched: bool,
        read_at: Option<i64>,
        not_current_why: Option<&str>,
    ) -> v1::FeedFreshness {
        v1::FeedFreshness {
            ecosystem: eco.into(),
            matched,
            read_at,
            current: read_at.is_some() && not_current_why.is_none(),
            not_current_why: not_current_why.map(str::to_string),
            used_here: Some(matched),
            ..Default::default()
        }
    }

    fn projects_found_all() -> Option<v1::ProjectsFound> {
        Some(v1::ProjectsFound {
            all: true,
            ..Default::default()
        })
    }

    #[test]
    fn what_was_asked_is_said_near_the_top_never_dim_and_with_no_calm_word() {
        // A path inside a project, one spelled otherwise, a folder that holds projects, and a
        // place under none: each says why near the top, never dim, and the text holds no calm
        // word. A presence of unknown with the thing set says it cannot tell, never gone.
        let inside = "a single path inside a project is not judged on its own: the answer is about the project that holds it";
        let spelled =
            "the path is spelled otherwise than the store holds it, in case or Unicode form";
        let holder = "this folder is not a project the store knows, and it holds 7 projects: ask about one of them by its id or its path";
        let none = "no reading opened this place for this answer: no project the store knows is at it or holds it";
        let mut cases: Vec<(v1::Known, &str)> = Vec::new();
        for (reason, presence, thing) in [
            (inside, v1::Presence::Held, true),
            (spelled, v1::Presence::Held, true),
            (holder, v1::Presence::Unknown, false),
            (none, v1::Presence::Unknown, false),
        ] {
            let mut k = project("~/dev/shop/x", presence, thing);
            k.coverage.push(asked(v1::Question::Project, reason));
            cases.push((k, reason));
        }
        let mut unknown = project("~/dev/shop", v1::Presence::Unknown, true);
        unknown.coverage[0] = reading(
            "lockfile dependencies",
            v1::Completeness::Partial,
            Some("a lockfile could not be read"),
        );
        cases.push((unknown, "Cannot tell whether it is there now"));
        for (k, said) in &cases {
            let text = known(k, &Screen::pipe());
            let top: String = text.lines().take(3).collect::<Vec<_>>().join(" ");
            assert!(top.contains(said), "{text}");
            for screen in screens() {
                let text = known(k, &screen);
                assert_eq!(calm_in(&text), Vec::<&str>::new(), "{text}");
                assert!(!text.contains('✓'), "{text}");
                // The lines that say it are never dim; the time of the first line, on a line of
                // its own where the first does not hold it, is.
                let stamp = screen.time(k.latest_run_at.unwrap(), k.answered_at);
                let time = |l: &&str| visible(l).contains(&stamp);
                for line in text.lines().skip(1).filter(|l| !time(l)).take(4) {
                    assert!(!line.contains("\u{1b}[2m"), "{line:?}");
                }
            }
        }
    }

    #[test]
    fn on_a_terminal_a_reading_not_full_takes_two_lines_at_most_and_the_pipe_keeps_its_reason_whole()
     {
        let long = format!(
            "the file could not be verified: {}; and more after it",
            "a source's long words ".repeat(12)
        );
        let mut k = project("~/dev/shop", v1::Presence::Held, true);
        k.coverage.push(reading(
            "package integrity",
            v1::Completeness::Partial,
            Some(&format!("x\u{1b}[31m{long}")),
        ));
        let text = known(&k, &Screen::terminal(80, false));
        let lines: Vec<&str> = text.lines().collect();
        let at = lines
            .iter()
            .position(|l| l.contains("package integrity"))
            .unwrap_or_else(|| panic!("{text}"));
        // The first clause, cut with the mark, and the next line is no longer the reason.
        assert!(
            lines[at].contains("in part, \"x\\u{1b}[31mthe file could"),
            "{text}"
        );
        assert!(lines[at..at + 2].concat().contains('…'), "{text}");
        assert!(!text.contains("and more after it"), "{text}");
        assert!(lines.iter().all(|l| screen::columns(l) <= 80), "{text}");
        assert!(
            text.contains("Each reason is whole with --json, or in a pipe."),
            "{text}"
        );
        // In a pipe the reason is whole and nothing is said about where it is.
        let piped = known(&k, &Screen::pipe());
        assert!(piped.contains("and more after it"), "{piped}");
        assert!(!piped.contains("whole with --json"), "{piped}");
        // A short reason is not cut and says nothing more.
        let mut short = project("~/dev/shop", v1::Presence::Held, true);
        short.coverage.push(reading(
            "lockfile dependencies",
            v1::Completeness::Partial,
            Some("not supported yet"),
        ));
        let text = known(&short, &Screen::terminal(80, false));
        assert!(text.contains("in part, \"not supported yet\"\n"), "{text}");
        assert!(!text.contains("whole with --json"), "{text}");
    }

    #[test]
    fn a_reading_not_full_says_how_much_was_read_once_whether_or_not_its_reason_says_it() {
        for (completeness, words) in [
            (v1::Completeness::None, "not read"),
            (v1::Completeness::Partial, "in part"),
            (v1::Completeness::Unspecified, "not full"),
        ] {
            let mut k = project("~/dev/shop", v1::Presence::Held, true);
            let own = format!("{words}: .npmrc in 1 checkout");
            k.coverage.push(reading("one", completeness, Some(&own)));
            k.coverage
                .push(reading("two", completeness, Some("the file is gone")));
            let text = known(&k, &Screen::pipe());
            assert!(text.contains(&format!("one: \"{own}\"\n")), "{text}");
            assert!(
                text.contains(&format!("two: {words}, \"the file is gone\"\n")),
                "{text}"
            );
        }
    }

    #[test]
    fn a_count_of_readings_says_how_many_are_not_full_and_each_is_said_with_its_reason() {
        let mut k = project("~/dev/shop", v1::Presence::Held, true);
        k.coverage.push(reading(
            "lockfile dependencies",
            v1::Completeness::Partial,
            Some("not supported yet: yarn.lock"),
        ));
        let text = known(&k, &Screen::pipe());
        assert!(text.contains("Readings   2, 1 not full"), "{text}");
        assert!(
            text.contains(r#"lockfile dependencies: in part, "not supported yet: yarn.lock""#),
            "{text}"
        );
        // A partial reading keeps the answer from calm.
        assert!(!text.contains('✓'), "{text}");
        assert_eq!(calm_in(&text), Vec::<&str>::new(), "{text}");
        // All full: calm, and the count says so.
        let calm = known(
            &project("~/dev/shop", v1::Presence::Held, true),
            &Screen::pipe(),
        );
        assert!(calm.contains('✓'), "{calm}");
        assert!(calm.contains("1, all full"), "{calm}");
        // Full but too old to speak for now, ahead of the clock or with no time: never the mark,
        // and the reading that withholds it is named with its time, one read now beside it not.
        for at in [
            Some(NOW - crate::store::FRESH_FOR - 1),
            Some(NOW + 3600),
            None,
        ] {
            let mut old = project("~/dev/shop", v1::Presence::Held, true);
            old.coverage[0].kind = "invented kind".to_string();
            old.coverage[0].observed_at = at;
            old.coverage
                .push(reading("read now", v1::Completeness::Full, None));
            old.coverage[1].observed_at = Some(NOW);
            let text = known(&old, &Screen::pipe());
            assert!(
                !text.contains('✓') && text.contains("2, all full"),
                "{text}"
            );
            let named = text.lines().find(|l| l.contains("invented kind")).unwrap();
            assert!(
                at.is_none_or(|at| named.contains(&figures::utc(at)))
                    && !named.contains("more reading")
                    && !text.contains("read now"),
                "{text}"
            );
        }
        // A reading made by rule that is not full, such as a machine never visited, is counted
        // and keeps the answer from calm.
        let mut never = project("web-1", v1::Presence::Held, true);
        never.question = v1::Question::Machine as i32;
        never.coverage.push(v1::Coverage {
            reader: "servers".to_string(),
            kind: "sweep visit".to_string(),
            reason_text: Some("the server check has never visited this machine".to_string()),
            ..asked(v1::Question::Machine, "")
        });
        let text = known(&never, &Screen::pipe());
        assert!(!text.contains('✓'), "{text}");
        assert!(text.contains("2, 1 not full"), "{text}");
        assert!(
            text.contains(
                r#"Not judged   sweep visit: "the server check has never visited this machine""#
            ),
            "{text}"
        );
    }

    #[test]
    fn a_thing_gone_is_said_gone_and_one_this_build_cannot_read_is_not_known() {
        let text = known(
            &project("~/dev/shop", v1::Presence::Gone, true),
            &Screen::pipe(),
        );
        assert_eq!(
            text.lines().nth(1),
            Some("Gone: it was there, and what was read of it is retracted"),
            "{text}"
        );
        assert!(!text.contains('✓'), "{text}");
        let mut k = project("~/dev/shop", v1::Presence::Held, true);
        k.presence = 99;
        let text = known(&k, &Screen::pipe());
        assert!(text.contains("Not known: this build cannot read"), "{text}");
        assert!(!text.contains('✓'), "{text}");
        // Unknown and nothing by that name: no thing, no calm.
        let text = known(
            &project("~/dev/none", v1::Presence::Unknown, false),
            &Screen::pipe(),
        );
        assert!(
            text.contains("Not known: the store holds nothing by this name"),
            "{text}"
        );
        assert!(!text.contains('✓'), "{text}");
    }

    #[test]
    fn findings_are_grouped_by_rule_with_the_level_words_of_the_status_and_their_ids() {
        let mut k = project("~/dev/shop", v1::Presence::Held, true);
        k.findings = vec![
            finding(
                "f0000000001",
                crate::findings::MALICIOUS_PACKAGE,
                v1::Level::Critical,
                true,
            ),
            finding(
                "f0000000002",
                "autorun.folder-open",
                v1::Level::Medium,
                false,
            ),
            finding("f0000000003", "autorun.folder-open", v1::Level::High, true),
            v1::FindingRef {
                state: v1::FindingState::Seen as i32,
                ..finding("f0000000004", "autorun.folder-open", v1::Level::High, true)
            },
        ];
        let text = known(&k, &Screen::pipe());
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[1], "✗ 3 findings need a look, 2 urgent", "{text}");
        assert!(
            lines[3].starts_with("  critical  Malicious package in a project"),
            "{text}"
        );
        assert!(lines[3].ends_with("1  urgent"), "{text}");
        assert_eq!(lines[4].trim(), "f0000000001", "{text}");
        // A group's level is its worst.
        assert!(lines[5].starts_with("  high      "), "{text}");
        assert!(lines[5].ends_with("2  1 urgent"), "{text}");
        assert_eq!(lines[6].trim(), "f0000000002, f0000000003", "{text}");
        // An answered finding is counted apart, never as one that needs a look.
        assert!(text.contains("Not open   1 seen"), "{text}");
        assert!(
            text.ends_with("→ immunity finding f0000000001   shows one and how to answer it\n"),
            "{text}"
        );
        // No entity id and no raw word of the store.
        for raw in ["checkout:", "component:", "facts in force", "held", "_"] {
            assert!(!text.contains(raw), "{raw}: {text}");
        }
        // Many of one rule: counted, their ids left to the next command.
        k.findings = (0..4)
            .map(|i| finding(&format!("f000000000{i}"), "x.y", v1::Level::Low, false))
            .collect();
        let text = known(&k, &Screen::pipe());
        assert!(text.contains("  low  x.y  4\n"), "{text}");
        assert!(!text.contains("f0000000001,"), "{text}");
    }

    #[test]
    fn rules_past_the_first_few_are_counted_with_how_many_are_urgent() {
        let mut k = project("~/dev/shop", v1::Presence::Held, true);
        for (urgent, said) in [
            (false, "… 2 more in 2 kinds, none urgent"),
            (true, "… 2 more in 2 kinds, 2 urgent"),
        ] {
            k.findings = (0..8)
                .map(|i| {
                    finding(
                        &format!("f{i:010}"),
                        &format!("r.{i}"),
                        v1::Level::High,
                        urgent,
                    )
                })
                .collect();
            let text = known(&k, &Screen::pipe());
            assert!(text.contains(said), "{text}");
        }
        // An urgent one is listed before one that is not, whatever its level.
        k.findings[7].severity = Some(v1::Level::Low as i32);
        k.findings[7].urgent = false;
        k.findings[6].urgent = false;
        k.findings[5].severity = Some(v1::Level::Critical as i32);
        k.findings[5].urgent = false;
        let text = known(&k, &Screen::pipe());
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[3].contains("r.0"), "{text}");
        assert!(
            lines[13].contains("critical") && lines[13].contains("r.5"),
            "{text}"
        );
        assert!(text.contains("… 2 more in 2 kinds, none urgent"), "{text}");
    }

    #[test]
    fn a_place_that_can_run_code_and_is_not_read_is_never_said_to_run_and_is_said_not_read() {
        let mut k = project("~/dev/shop", v1::Presence::Held, true);
        let shop = "checkout:machine:example-host/dev/shop";
        k.facts = [".vscode/tasks.json", ".git/config"]
            .map(|point| fact(shop, crate::autorun::HOLDS, point))
            .to_vec();
        let mut others = reading(
            crate::autorun::OTHERS_KIND,
            v1::Completeness::None,
            Some("not read: .git/config in 1 checkout"),
        );
        others.lacks = vec![
            lack(crate::autorun::OTHER_WAY, Some(".git/config")),
            // A lockfile's lack of the same name says nothing of the place.
            lack("lockfile", Some(".vscode/tasks.json")),
        ];
        k.coverage.push(others);
        let points = |k: &v1::Known| {
            let text = known(k, &Screen::pipe());
            assert!(!text.contains("Runs by itself"), "{text}");
            (text.lines())
                .find_map(|l| l.trim_start().strip_prefix("Can run code"))
                .map(|l| l.trim().to_string())
        };
        assert_eq!(
            points(&k).as_deref(),
            Some(".vscode/tasks.json; not read by this version: .git/config")
        );
        // Only the places no reader reads.
        k.facts.truncate(1);
        assert_eq!(points(&k).as_deref(), Some(".vscode/tasks.json"));
        // A place in the home folder, named by its own reading.
        k.facts[0].object_text = ".codex/config.toml".to_string();
        k.coverage[1].lacks = vec![lack(crate::autorun::OTHER_HOME, Some(".codex/config.toml"))];
        assert_eq!(
            points(&k).as_deref(),
            Some("not read by this version: .codex/config.toml")
        );
    }

    #[test]
    fn a_lockfile_is_named_once_however_many_of_its_packages_are_declared_in_it() {
        let shop = "checkout:machine:example-host/dev/shop";
        let mut k = project("~/dev/shop", v1::Presence::Held, true);
        // Each lockfile found, with the places in it its packages were read at, as the readers
        // write them: a line after `:`, an entry after `#`.
        let found: [(&str, &[&str]); 6] = [
            ("Cargo.lock", &[":3", ":9", ":15"]),
            ("api/go.mod", &[":5", ":6"]),
            ("api/requirements.txt", &[":1", ":2"]),
            (
                "old: #2/pnpm-lock.yaml",
                &["#left-pad@1.3.0", "#quill@1.2.0"],
            ),
            (
                "web/package-lock.json",
                &["#node_modules/a", "#node_modules/b"],
            ),
            // Found, and nothing declared in it.
            ("yarn.lock", &[]),
        ];
        for (file, places) in found {
            k.facts.push(fact(shop, "has_lockfile", file));
            for at in places {
                let part = format!("component:{shop}/npm/p{}", k.parts.len());
                let source = format!("dev/shop/{file}{at}");
                (k.facts).push(declared_fact(&part, "has_version", "1.0.0", &source));
                k.parts.push(entity(part, "component"));
            }
        }
        assert_eq!(
            declared_files(&k, shop, "dev/shop"),
            [
                "Cargo.lock",
                "api/go.mod",
                "api/requirements.txt",
                "old: #2/pnpm-lock.yaml",
                "web/package-lock.json",
            ]
        );
    }

    #[test]
    fn what_the_store_holds_is_said_in_a_person_s_words() {
        fn field<'a>(text: &'a str, label: &str) -> Option<&'a str> {
            let mut values = text.lines().filter_map(|line| {
                line.trim_start()
                    .strip_prefix(label)
                    .filter(|value| value.starts_with(char::is_whitespace))
                    .map(str::trim)
            });
            let value = values.next();
            assert!(values.next().is_none(), "{text}");
            value
        }

        let mut k = project("~/dev/shop/web", v1::Presence::Held, true);
        let part = "component:checkout:machine:example-host/dev/shop/npm/@scope/left-pad";
        let file = "file:machine:example-host/dev/shop/.vscode/tasks.json";
        k.parts = vec![entity(part, "component"), entity(file, "file")];
        let df = |s: &str, p: &str, o: &str| {
            declared_fact(
                s,
                p,
                o,
                "dev/shop/package-lock.json#node_modules/@scope/left-pad",
            )
        };
        let shop = "checkout:machine:example-host/dev/shop";
        let task = "task run when the project folder is opened";
        k.facts = vec![
            df(part, "has_version", "1.3.0"),
            df(part, "part_of", shop),
            df(file, "watched_as", task),
            fact(shop, "located_on", "machine:example-host"),
            fact(shop, "part_of", "machine:example-host"),
            fact(shop, "holds_autorun_point", ".vscode/tasks.json"),
            fact(shop, "has_lockfile", "package-lock.json"),
            declared_fact(shop, "has_digest", "sha256:0", "dev/shop/README.md"),
        ];
        let text = known(&k, &Screen::pipe());
        for (label, value) in [
            ("Where", "~/dev/shop"),
            ("On", "example-host"),
            ("Can run code", ".vscode/tasks.json"),
            ("Packages", r#"1: "@scope/left-pad" "1.3.0""#),
            ("Files", &format!(r#"1: ".vscode/tasks.json" ({task})"#)),
            ("Declared in", "package-lock.json"),
        ] {
            assert_eq!(field(&text, label), Some(value), "{text}");
        }
        assert!(!text.contains("sha256"), "{text}");
        // Past the first few, a kind is counted.
        k.parts = (0..8)
            .map(|i| entity(format!("component:{shop}/npm/p{i}"), "component"))
            .collect();
        let text = known(&k, &Screen::pipe());
        let packages = field(&text, "Packages").unwrap_or_else(|| panic!("{text}"));
        assert_eq!(packages.split_whitespace().next(), Some("8:"), "{text}");
        let names: Vec<_> = packages.split('"').skip(1).step_by(2).collect();
        assert_eq!(names, ["p0", "p1", "p2", "p3", "p4", "p5"], "{text}");
        assert!(packages.ends_with("+2"), "{text}");
        // This Mac, asked with no name, is named by the store's name for it, and a program
        // asked by its id by its name.
        let mut mac = project("", v1::Presence::Held, true);
        mac.question = v1::Question::Machine as i32;
        mac.thing = Some(entity("machine:example-host", "machine"));
        mac.same_as = vec![entity("machine:web-1", "machine")];
        let text = known(&mac, &Screen::pipe());
        let (heading, body) = text.split_once('\n').unwrap();
        assert!(heading.contains(r#""example-host""#), "{text}");
        assert!(
            heading.contains(&figures::utc(mac.latest_run_at.unwrap())),
            "{text}"
        );
        assert!(!body.contains("example-host"), "{text}");
        assert!(
            body.lines()
                .any(|l| l.split_whitespace().last() == Some("web-1")),
            "{text}"
        );
        let program = "component:machine:example-host/macos-app/org.example.editor";
        let mut app = project(program, v1::Presence::Held, true);
        app.question = v1::Question::Program as i32;
        app.thing = Some(entity(program, "component"));
        let text = known(&app, &Screen::pipe());
        let (heading, body) = text.split_once('\n').unwrap();
        assert!(heading.contains(&format!("\"{program}\"")), "{text}");
        assert!(
            body.lines()
                .any(|l| l.split_whitespace().last() == Some("org.example.editor")),
            "{text}"
        );
    }

    #[test]
    fn text_from_a_source_cannot_style_hide_or_pose_as_immunity_s_own_lines() {
        let h = whole(HOSTILE);
        let mut k = project(&h, v1::Presence::Unknown, true);
        let thing = format!("checkout:machine:example-host/dev/{h}");
        k.thing = Some(entity(thing.clone(), "checkout"));
        k.same_as = vec![entity(format!("machine:{h}"), "machine")];
        k.parts = vec![entity(format!("component:{thing}/npm/{h}"), "component")];
        k.facts = vec![fact(&thing, "known_as", h.clone())];
        let mut c = reading(&h, v1::Completeness::Partial, Some(&h));
        c.reader = h.clone();
        c.scope_text = h.clone();
        c.lacks = vec![lack("lockfile kind", Some(&h))];
        k.coverage = vec![c, asked(v1::Question::Project, &h)];
        k.findings = vec![v1::FindingRef {
            state: v1::FindingState::Seen as i32,
            ..finding("f0000000001", &h, v1::Level::High, false)
        }];
        let m = v1::Vulnerabilities {
            totals: Some(v1::VulnerabilityTotals {
                projects_not_read: 1,
                feeds: vec![feed_freshness(&h, false, None, Some(&h))],
                ..Default::default()
            }),
            affected: Some(v1::AffectedPackages {
                items: vec![affected_pkg(
                    h.clone(),
                    h.clone(),
                    "",
                    vec![release(h.clone(), h.clone())],
                    pkg_record(h.clone(), h.clone(), "", None, &[&h]),
                )],
                total: 1,
            }),
            unknown: Some(v1::UnknownPackages {
                items: vec![v1::UnknownPackage {
                    project_text: h.clone(),
                    ecosystem: h.clone(),
                    package_text: h.clone(),
                    reason: h.clone(),
                }],
                total: 1,
            }),
            unread: Some(v1::UnreadPlaces {
                items: vec![unread_place(h.clone(), &h, "partial", Some(&h))],
                total: 1,
            }),
            declared_note: h.clone(),
            ..Default::default()
        };
        let place = v1::PlaceAnswer {
            packages: vec![v1::PackageAnswerOf {
                package_text: h.clone(),
                answer: v1::PackageAnswer::Unknown as i32,
                entries: vec![v1::DeclaredRelease {
                    version_text: Some(h.clone()),
                    ..Default::default()
                }],
                reason: Some(h.clone()),
                ..Default::default()
            }],
            ..place_answer(h.clone(), &h, None)
        };
        let one = v1::Vulnerability {
            id_text: h.clone(),
            data: Some(v1::RecordData::Held as i32),
            records: vec![v1::RecordAnswers {
                record_text: h.clone(),
                record_source: h.clone(),
                ecosystem: h.clone(),
                modified_text: h.clone(),
                summary_text: Some(h.clone()),
                answered: true,
                answers: vec![place],
                ..Default::default()
            }],
            declared_note: h.clone(),
            ..Default::default()
        };
        let no_record = v1::Vulnerability {
            id_text: h.clone(),
            data: Some(v1::RecordData::NoRecord as i32),
            said: Some("No record names it.".to_string()),
            records: vec![v1::RecordAnswers {
                record_text: h.clone(),
                answered: false,
                said: Some("The record was withdrawn.".to_string()),
                ..Default::default()
            }],
            ..Default::default()
        };
        for screen in screens() {
            for (name, text) in [
                ("project", known(&k, &screen)),
                ("vulnerabilities", vulnerabilities(&m, false, &screen)),
                ("vulnerability", vulnerability(&one, &screen)),
                (
                    "vulnerability without a record",
                    vulnerability(&no_record, &screen),
                ),
            ] {
                assert_styles_own(&text, screen.colour, &format!("{name} {screen:?}"));
                let shown = visible(&text);
                assert!(shown.contains(r"x\u{1b}"), "{name} {screen:?}: {shown}");
                // No line of text from a source stands where Immunity Core's own words stand.
                for line in shown.lines() {
                    for own in ["✓", "✗", "→ immunity run", "x\\u{1b}", "Nothing needs"] {
                        assert!(!line.starts_with(own), "{own}: {line:?}\n{text}");
                    }
                }
            }
        }
    }

    #[test]
    fn no_line_is_wider_than_the_terminal_and_ids_levels_and_counts_are_never_cut() {
        let long = format!("~/dev/{}", "a-very-long-folder-name/".repeat(6));
        let mut k = project(&long, v1::Presence::Held, true);
        k.findings = vec![finding(
            "f0123456789",
            crate::findings::EXPLOITED_VULNERABILITY,
            v1::Level::Critical,
            true,
        )];
        k.coverage.push(reading(
            "lockfile dependencies",
            v1::Completeness::Partial,
            Some(&"a reason that goes on ".repeat(8)),
        ));
        k.coverage
            .push(asked(v1::Question::Project, &"inside ".repeat(20)));
        let one = vulnerability_of(&long);
        let list = v1::Vulnerabilities {
            totals: Some(v1::VulnerabilityTotals {
                affected_records: 1,
                affected_projects: 1,
                projects_compared: 1_234_567,
                projects_not_read: 1_234_567,
                projects_without_lockfile: 1_234_567,
                unknown_packages: 1_234_567,
                ..Default::default()
            }),
            ..Default::default()
        };
        for width in [120, 80, 40, 20] {
            let screen = Screen::terminal(width, true);
            let text = known(&k, &screen);
            assert!(
                text.contains("f0123456789") && text.contains("critical"),
                "{text}"
            );
            let words = vulnerability(&one, &screen);
            assert!(words.contains("GHSA-0000-0000-0000"), "{words}");
            let counts = vulnerabilities(&list, false, &screen);
            assert!(counts.contains("1,234,567 not wholly read"), "{counts}");
            if width < 40 {
                continue;
            }
            for text in [&text, &words, &counts] {
                assert_lines_fit(text, width, |_| false, "answers_text");
            }
        }
    }

    /// An answer for one record: one project affected, one that cannot be told for one of its
    /// ecosystems and is not affected in the other, and one not affected.
    fn vulnerability_of(project: &str) -> v1::Vulnerability {
        let package = |answer: v1::PackageAnswer| v1::PackageAnswerOf {
            package_text: "dset".to_string(),
            answer: answer as i32,
            entries: vec![
                v1::DeclaredRelease {
                    version_text: Some("3.1.1".to_string()),
                    affected: answer == v1::PackageAnswer::Affected,
                    ..Default::default()
                },
                v1::DeclaredRelease {
                    version_text: Some("3.1.2".to_string()),
                    ..Default::default()
                },
            ],
            fixed_text: vec!["3.1.2".to_string()],
            reason: (answer == v1::PackageAnswer::Unknown)
                .then(|| crate::vulnerabilities::NOT_COMPARABLE.to_string()),
            certainty: (answer == v1::PackageAnswer::NotAffected).then(|| "known".to_string()),
            openvex: (answer == v1::PackageAnswer::NotAffected).then(|| "fixed".to_string()),
            ..Default::default()
        };
        let place = |p: &str, eco: &str, answer: v1::PackageAnswer| v1::PlaceAnswer {
            packages: vec![package(answer)],
            ..place_answer(p, eco, None)
        };
        v1::Vulnerability {
            format: 1,
            id_text: "GHSA-0000-0000-0000".to_string(),
            in_catalogue: Some(false),
            data: Some(v1::RecordData::Held as i32),
            projects_found: projects_found_all(),
            records: vec![v1::RecordAnswers {
                record_text: "GHSA-0000-0000-0000".to_string(),
                record_source: "GitHub Advisory Database".to_string(),
                ecosystem: "npm".to_string(),
                summary_text: Some("Prototype pollution".to_string()),
                answered: true,
                answers: vec![
                    place(project, "npm", v1::PackageAnswer::Affected),
                    place("~/dev/odd", "npm", v1::PackageAnswer::Unknown),
                    place("~/dev/odd", "crates.io", v1::PackageAnswer::NotAffected),
                    place("~/dev/blog", "npm", v1::PackageAnswer::NotAffected),
                ],
                ..Default::default()
            }],
            declared_note: "This speaks for what the lockfiles declare.".to_string(),
            ..Default::default()
        }
    }

    #[test]
    fn a_release_with_no_fix_named_above_it_is_said_so_and_never_in_the_green_of_a_fix() {
        // The record names 3.1.2 as a fix: it is the first fix of 3.1.1 and below 3.2.0.
        let release = |v: &str, fix: Option<&str>| v1::DeclaredRelease {
            version_text: Some(v.to_string()),
            affected: true,
            first_fixed_text: fix.map(str::to_string),
            first_fixed_known: true,
            ..Default::default()
        };
        let none = release("3.2.0", None);
        let fixed = release("3.1.1", Some("3.1.2"));
        // An answer kept by a core before 1.60.0: the first fix is not known.
        let not_known = v1::DeclaredRelease {
            first_fixed_known: false,
            ..release("3.1.1", None)
        };
        for (entries, fixes, said, green) in [
            (
                vec![none.clone()],
                &["3.1.2"][..],
                "no fix named above \"3.2.0\"",
                false,
            ),
            (
                vec![fixed.clone(), none],
                &["3.1.2"],
                "\"3.2.0\" with no fix named above it, \"3.1.1\" fixed in \"3.1.2\"",
                false,
            ),
            (vec![fixed], &["3.1.2"], "fixed in \"3.1.2\"", true),
            // Every fix the record names, plain, and never as the fix of the release declared.
            (
                vec![not_known.clone()],
                &["3.0.1", "3.1.2"],
                "fixes the record names: \"3.0.1\", \"3.1.2\"",
                false,
            ),
            (vec![not_known], &[], "no fix named", false),
        ] {
            let mut m = vulnerability_of("~/dev/shop");
            let package = &mut m.records[0].answers[0].packages[0];
            package.entries = entries;
            package.fixed_text = fixes.iter().map(|f| f.to_string()).collect();
            let row = |screen: &Screen| {
                let text = vulnerability(&m, screen);
                let row = text.lines().find(|l| l.contains("~/dev/shop"));
                row.unwrap_or_else(|| panic!("{text}"))
                    .trim_end()
                    .to_string()
            };
            // The whole cell, the last of the row: one release is told apart from several.
            let plain = row(&Screen::pipe());
            assert_eq!(plain.rsplit("  ").next(), Some(said), "{plain}");
            let coloured = row(&Screen::terminal(200, true));
            assert_eq!(coloured.contains("\u{1b}[32m"), green, "{coloured:?}");
            // On a terminal one release is said whole, never with "+0" more.
            assert!(!coloured.contains(" +0"), "{coloured:?}");
        }
    }

    #[test]
    fn of_several_releases_a_missing_fix_comes_first_so_a_terminal_never_cuts_it_away() {
        // 0.5.0 is fixed in 1.0.0; the record names no fix above 2.1.0 or 3.0.0; the first fix of
        // 1.5.0 is not known.
        let releases = ["0.5.0", "2.1.0", "1.5.0", "3.0.0"];
        let fix_of = |v: &str| match v {
            "0.5.0" => Some(Some("1.0.0")),
            "1.5.0" => None,
            _ => Some(None),
        };
        let whole = "\"2.1.0\" with no fix named above it, \"3.0.0\" with no fix named above it, \
                     \"1.5.0\" with its fix not known, \"0.5.0\" fixed in \"1.0.0\"";
        let cut = "\"2.1.0\" with no fix named above it +3";
        // In `immunity vulnerability`.
        let mut one = vulnerability_of("~/dev/shop");
        one.records[0].answers[0].packages[0].entries = (releases.iter())
            .map(|v| v1::DeclaredRelease {
                version_text: Some(v.to_string()),
                affected: true,
                first_fixed_text: fix_of(v).flatten().map(str::to_string),
                first_fixed_known: fix_of(v).is_some(),
                ..Default::default()
            })
            .collect();
        // In `immunity vulnerabilities`.
        let record = v1::PackageRecord {
            release_fixes: (releases.iter())
                .filter_map(|v| {
                    fix_of(v).map(|fix| v1::ReleaseFix {
                        version_text: v.to_string(),
                        first_fixed_text: fix.map(str::to_string),
                    })
                })
                .collect(),
            ..pkg_record("GHSA-0000-0000-0004", "high", "", None, &["1.0.0"])
        };
        let list = v1::Vulnerabilities {
            totals: Some(v1::VulnerabilityTotals {
                affected_records: 1,
                affected_packages: 1,
                affected_projects: 1,
                projects_compared: 1,
                ..Default::default()
            }),
            affected: Some(v1::AffectedPackages {
                items: vec![affected_pkg(
                    "~/dev/shop",
                    "quill",
                    "npm",
                    (releases.iter())
                        .map(|v| release(*v, "~/dev/shop/package-lock.json"))
                        .collect(),
                    record,
                )],
                total: 1,
            }),
            ..Default::default()
        };
        let pipe = Screen::pipe();
        let terminal = Screen::terminal(120, false);
        for (text, screen) in [
            (vulnerability(&one, &pipe), &pipe),
            (vulnerabilities(&list, false, &pipe), &pipe),
            (vulnerability(&one, &terminal), &terminal),
            (vulnerabilities(&list, false, &terminal), &terminal),
        ] {
            // In a pipe every release; on a terminal the first, a missing fix, and how many more.
            let said = if screen.fits().is_some() { cut } else { whole };
            assert!(text.contains(said), "{said}\n{text}");
        }
    }

    #[test]
    fn an_answer_that_cannot_be_told_is_never_said_as_not_affected_and_comes_before_them() {
        let text = vulnerability(&vulnerability_of("~/dev/shop"), &Screen::pipe());
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[0],
            "Vulnerability \"GHSA-0000-0000-0000\"   not on the list of those used in attacks"
        );
        // ~/dev/odd cannot be told in npm: it is counted as cannot be told, though it is not
        // affected in crates.io.
        assert_eq!(
            lines[1], "✗ Affects 1 project; cannot be told for 1",
            "{text}"
        );
        let affected = text
            .find("    Affected\n")
            .unwrap_or_else(|| panic!("{text}"));
        let untold = text
            .find("    Cannot be told\n")
            .unwrap_or_else(|| panic!("{text}"));
        let calm = text
            .find("    Not affected\n")
            .unwrap_or_else(|| panic!("{text}"));
        assert!(affected < untold && untold < calm, "{text}");
        assert!(
            text.contains(r#"~/dev/odd   "dset" "3.1.1", "3.1.2"  its version cannot be compared"#),
            "{text}"
        );
        // An affected row names the releases the record affects and, with their first fix not
        // known, every fix the record names.
        assert!(
            text.contains(
                r#"~/dev/shop  "dset" "3.1.1"           fixes the record names: "3.1.2""#
            ),
            "{text}"
        );
        assert!(
            text.contains(r#""dset" "3.1.1", "3.1.2"  at or above a fix"#),
            "{text}"
        );
        // Without the affected project, the opening says what cannot be told first.
        let mut m = vulnerability_of("~/dev/shop");
        m.records[0].answers.remove(0);
        let text = vulnerability(&m, &Screen::pipe());
        assert_eq!(
            text.lines().nth(1),
            Some("Cannot be told for 1 project; 1 not affected"),
            "{text}"
        );
        assert!(!text.contains('✓'), "{text}");
        // Every one not affected, as known: the one calm sentence.
        m.records[0].answers.remove(0);
        let text = vulnerability(&m, &Screen::pipe());
        assert_eq!(
            text.lines().nth(1),
            Some("✓ Affects none of the 2 projects whose lockfiles were compared"),
            "{text}"
        );
        // No raw word of the store reaches a person.
        for raw in [
            "not_affected",
            "component_not_present",
            "place_not_read",
            "_",
        ] {
            assert!(!text.contains(raw), "{raw}: {text}");
        }
        // No project compared: cannot be told, never calm.
        m.records[0].answers.clear();
        let text = vulnerability(&m, &Screen::pipe());
        assert!(
            text.contains("Cannot be told: no project's lockfiles were compared with it"),
            "{text}"
        );
        // A record that is not answered says why, in the core's words.
        m.records[0].answered = false;
        m.records[0].said = Some("The record was withdrawn.".to_string());
        let text = vulnerability(&m, &Screen::pipe());
        assert!(text.contains("    The record was withdrawn.\n"), "{text}");
    }

    #[test]
    fn a_vulnerability_says_whether_it_is_used_in_attacks_and_what_no_record_and_no_store_mean() {
        let mut m = vulnerability_of("~/dev/shop");
        m.in_catalogue = None;
        let text = vulnerability(&m, &Screen::pipe());
        assert!(
            text.contains("whether it is used in attacks is not known"),
            "{text}"
        );
        m.in_catalogue = Some(true);
        let text = vulnerability(&m, &Screen::pipe());
        assert!(
            text.starts_with("Vulnerability \"GHSA-0000-0000-0000\"   used in attacks\n"),
            "{text}"
        );
        assert!(
            text.ends_with(
                "→ immunity vulnerabilities   every known vulnerability in your projects\n"
            ),
            "{text}"
        );
        // On a narrow terminal the word goes on a line of its own, whole.
        let text = vulnerability(&m, &Screen::terminal(40, false));
        assert!(text.starts_with("Vulnerability \"GHSA-0000-0000-0000\"\n  used in attacks\n"));
        // An id no record names: the core's sentence, and each place's answer with how sure.
        let place = |p: &str, answer: v1::PackageAnswer| place_answer(p, "npm", Some(answer));
        let mut no_record = v1::Vulnerability {
            data: Some(v1::RecordData::NoRecord as i32),
            said: Some("The catalogue holds this id, and no record names it.".to_string()),
            in_catalogue: Some(true),
            answers: vec![
                v1::PlaceAnswer {
                    certainty: Some("no_signs".to_string()),
                    ..place("~/dev/blog", v1::PackageAnswer::NotAffected)
                },
                v1::PlaceAnswer {
                    reason: Some(crate::vulnerabilities::PLACE_NOT_READ.to_string()),
                    ..place("~/dev/yarn", v1::PackageAnswer::Unknown)
                },
                place("~/dev/what", v1::PackageAnswer::Unspecified),
            ],
            ..Default::default()
        };
        let text = vulnerability(&no_record, &Screen::pipe());
        assert!(
            text.lines().nth(1) == Some("The catalogue holds this id, and no record names it."),
            "{text}"
        );
        assert!(
            text.contains("~/dev/blog  npm  no signs: no record names it\n"),
            "{text}"
        );
        assert!(
            text.contains("~/dev/yarn  npm  its lockfiles were not all read"),
            "{text}"
        );
        assert!(text.contains("~/dev/what  npm  cannot be told"), "{text}");
        assert!(
            text.find("Cannot be told").unwrap() < text.find("Not affected").unwrap(),
            "{text}"
        );
        // Its style follows the worst answer: yellow while one cannot be told, plain when
        // none does.
        let painted = vulnerability(&no_record, &Screen::terminal(200, true));
        assert!(painted.contains("\u{1b}[1;33mThe catalogue"), "{painted}");
        no_record.answers.truncate(1);
        let painted = vulnerability(&no_record, &Screen::terminal(200, true));
        assert!(painted.contains("\u{1b}[1mThe catalogue"), "{painted}");
        no_record.answers[0] = place("~/dev/shop", v1::PackageAnswer::Affected);
        let painted = vulnerability(&no_record, &Screen::terminal(200, true));
        assert!(painted.contains("\u{1b}[1;31mThe catalogue"), "{painted}");
        // No store: nothing is known, and never "not on the list".
        let text = vulnerability(&v1::Vulnerability::default(), &Screen::pipe());
        assert!(text.contains("\nThere is no store here yet.\n"), "{text}");
        assert!(text.contains("is not known"), "{text}");
        assert!(text.contains("immunity run makes one"), "{text}");
        // Nor is anything said of which projects were found, which is about none.
        assert!(!text.contains("was found"), "{text}");
    }

    #[test]
    fn why_a_record_does_not_affect_or_cannot_be_told_is_said_in_words() {
        use crate::vulnerabilities as v;
        let mut reasons = std::collections::BTreeSet::new();
        for (openvex, certainty) in [
            (Some("fixed"), Some("known")),
            (Some("vulnerable_code_not_present"), Some("known")),
            (Some("component_not_present"), Some("known")),
            (None, Some("no_signs")),
            (None, None),
        ] {
            let reason = answer_said(Said::NotAffected, openvex, certainty, None);
            assert!(
                !reason.trim().is_empty() && !reason.contains('_'),
                "{reason}"
            );
            if let Some(code) = openvex {
                assert_ne!(reason, code.replace('_', " "), "untranslated: {code}");
            }
            assert!(reasons.insert(reason), "{openvex:?} {certainty:?}");
        }
        for code in [
            v::PLACE_NOT_READ,
            v::FEED_NOT_READ,
            v::NOT_COMPARABLE,
            v::NOT_FROM_REGISTRY,
            v::NOT_COVERED,
            v::INDEX_NOT_RECORDED,
            v::NO_MATCHER,
        ] {
            let reason = answer_said(Said::Untold, None, None, Some(code));
            assert!(
                !reason.trim().is_empty() && !reason.contains('_'),
                "{reason}"
            );
            assert_ne!(reason, code.replace('_', " "), "untranslated: {code}");
            assert!(reasons.insert(reason), "{code}");
        }
        assert_eq!(
            not_affected_said(Some("a_new_word"), Some("known")),
            "a new word"
        );
        assert_eq!(reason_said("a_new_reason"), "a new reason");
    }

    fn totals(t: v1::VulnerabilityTotals) -> String {
        let m = v1::Vulnerabilities {
            totals: Some(t),
            ..Default::default()
        };
        vulnerabilities(&m, false, &Screen::pipe())
    }

    #[test]
    fn the_list_is_calm_only_when_its_totals_allow_it_and_counts_what_was_not_read() {
        let calm = totals(v1::VulnerabilityTotals {
            projects_compared: 3,
            projects_found: projects_found_all(),
            ..Default::default()
        });
        assert!(
            calm.starts_with("✓ No known vulnerability affects your projects\n"),
            "{calm}"
        );
        // Every dependency is of npm, whose data is current: that PyPI's is not says nothing here.
        // Nor does the mark stand once a package cannot be told, as one of a feed not current.
        for (unknown_packages, calm) in [(0, true), (1, false)] {
            let text = totals(v1::VulnerabilityTotals {
                projects_compared: 3,
                projects_found: projects_found_all(),
                unknown_packages,
                feeds: vec![
                    feed_freshness("npm", true, Some(NOW - 60), None),
                    v1::FeedFreshness {
                        used_here: Some(false),
                        ..feed_freshness("PyPI", true, None, Some("it has never been read"))
                    },
                ],
                ..Default::default()
            });
            assert_eq!(text.contains('✓'), calm, "{text}");
        }
        // Nor while data a project uses is not current, with no package to be told for it.
        let stale = totals(v1::VulnerabilityTotals {
            projects_compared: 3,
            projects_found: projects_found_all(),
            feeds: vec![feed_freshness("npm", true, None, Some("invented: old"))],
            ..Default::default()
        });
        assert!(!stale.contains('✓'), "{stale}");
        // From an older core, whether every project was found is not known: never the mark.
        let older = totals(v1::VulnerabilityTotals {
            projects_compared: 3,
            ..Default::default()
        });
        assert!(
            older.starts_with("No known vulnerability affects the projects that were looked at\n")
                && older.contains("Whether every project was found is not known."),
            "{older}"
        );
        assert!(
            calm.contains("\n  3 projects compared · 0 not wholly read · 0 with no lockfile\n"),
            "{calm}"
        );
        for (t, first) in [
            (
                v1::VulnerabilityTotals::default(),
                "No project's lockfiles were compared",
            ),
            // None compared because a lockfile was not read: the lockfiles are the reason.
            (
                v1::VulnerabilityTotals {
                    projects_not_read: 1,
                    unknown_packages: 2,
                    ..Default::default()
                },
                "No project's lockfiles were compared",
            ),
            // None compared only because packages cannot be told, as when the data of every
            // package is not current: nothing was compared, so nothing is said of it.
            (
                v1::VulnerabilityTotals {
                    unknown_packages: 2,
                    ..Default::default()
                },
                "No project's lockfiles were compared",
            ),
            // None compared and projects with no lockfile this version reads: the same.
            (
                v1::VulnerabilityTotals {
                    projects_without_lockfile: 2,
                    ..Default::default()
                },
                "No project's lockfiles were compared",
            ),
            (
                v1::VulnerabilityTotals {
                    projects_compared: 3,
                    projects_not_read: 1,
                    ..Default::default()
                },
                "None of the known vulnerabilities affects what could be compared",
            ),
            (
                v1::VulnerabilityTotals {
                    projects_compared: 3,
                    projects_without_lockfile: 2,
                    ..Default::default()
                },
                "None of the known vulnerabilities affects what could be compared",
            ),
            (
                v1::VulnerabilityTotals {
                    projects_compared: 3,
                    unknown_packages: 1,
                    ..Default::default()
                },
                "None of the known vulnerabilities affects what could be compared",
            ),
        ] {
            let text = totals(t.clone());
            assert!(text.starts_with(first), "{text}");
            assert_eq!(calm_in(&text), Vec::<&str>::new(), "{text}");
            assert!(!text.contains('✓'), "{text}");
            let second = text.lines().nth(1).unwrap_or_default();
            assert!(
                second.contains(&format!("{} not wholly read", t.projects_not_read))
                    && second
                        .contains(&format!("{} with no lockfile", t.projects_without_lockfile)),
                "{text}"
            );
            assert_eq!(
                second.contains("cannot be told"),
                t.unknown_packages > 0,
                "{text}"
            );
        }
        // A feed a project uses that is not current is said, and one no project uses is not. At
        // the right is the time of the oldest reading among those used.
        let text = totals(v1::VulnerabilityTotals {
            projects_compared: 1,
            feeds: vec![
                feed_freshness("crates.io", true, None, Some("it has never been read")),
                v1::FeedFreshness {
                    used_here: Some(false),
                    ..feed_freshness("PyPI", true, Some(1_794_700_000), Some("invented: old"))
                },
                feed_freshness("Go", true, Some(1_794_850_000), None),
                feed_freshness("npm", true, Some(1_794_800_000), None),
                feed_freshness("", false, Some(1_794_600_000), None),
            ],
            ..Default::default()
        });
        assert!(
            text.contains("it has never been read") && !text.contains("PyPI"),
            "{text}"
        );
        assert!(
            text.lines()
                .next()
                .unwrap()
                .ends_with(&format!("data read {}", figures::utc(1_794_800_000))),
            "{text}"
        );
        // Nothing counted: why, and never a 0.
        let m = v1::Vulnerabilities {
            not_computed: vec![v1::NotComputed {
                section: "totals".to_string(),
                reason: "the lockfiles were never matched".to_string(),
            }],
            declared_note: "What the lockfiles declare.".to_string(),
            ..Default::default()
        };
        let text = vulnerabilities(&m, false, &Screen::pipe());
        assert!(
            text.starts_with("Nothing is known yet: the lockfiles were never matched\n"),
            "{text}"
        );
        assert!(!text.contains('0'), "{text}");
        // What every answer speaks for is still said.
        assert!(
            text.contains("\n  Speaks for   What the lockfiles declare.\n"),
            "{text}"
        );
        // No store, in the one wording every command gives it, and nothing after it to run.
        let text = vulnerabilities(&v1::Vulnerabilities::default(), false, &Screen::pipe());
        assert_eq!(
            text,
            "There is no store here yet.\nimmunity run makes one, or immunity on, which also keeps it checked.\n"
        );
    }

    #[test]
    fn a_row_that_does_not_fit_whole_takes_two_lines_and_the_id_and_package_stay_whole() {
        let m = v1::Vulnerabilities {
            totals: Some(v1::VulnerabilityTotals {
                affected_records: 1,
                affected_packages: 1,
                affected_projects: 1,
                projects_compared: 1,
                ..Default::default()
            }),
            affected: Some(v1::AffectedPackages {
                items: vec![affected_pkg(
                    "~/dev/a-project-with-a-rather-long-name",
                    "react-server-dom-webpack",
                    "npm",
                    vec![release("19.0.0", "~/dev/x/package-lock.json")],
                    v1::PackageRecord {
                        release_fixes: vec![v1::ReleaseFix {
                            version_text: "19.0.0".to_string(),
                            first_fixed_text: Some("19.0.1".to_string()),
                        }],
                        ..pkg_record(
                            "GHSA-fv66-9v8q-g76r",
                            "critical",
                            "",
                            None,
                            &["19.0.1", "19.1.2", "19.2.1"],
                        )
                    },
                )],
                total: 1,
            }),
            ..Default::default()
        };
        let text = vulnerabilities(&m, false, &Screen::terminal(80, false));
        let lines: Vec<&str> = text.lines().collect();
        let at = lines
            .iter()
            .position(|l| l.contains("GHSA-fv66-9v8q-g76r"))
            .unwrap_or_else(|| panic!("{text}"));
        // The level, the id and the package with its version, whole, on the first line.
        let first = lines[at];
        assert!(
            first
                .trim_end()
                .ends_with(r#"GHSA-fv66-9v8q-g76r  "react-server-dom-webpack" "19.0.0""#),
            "{text}"
        );
        // The project and the fix on the second, under the package.
        let second = lines[at + 1];
        let under = first.find("\"react-server").unwrap();
        assert_eq!(&second[..under], " ".repeat(under), "{text}");
        // The project gives way, in its middle, only to what is left of the second line.
        assert!(
            second.contains("~/dev/a-project") && second.contains("ng-name"),
            "{text}"
        );
        assert!(second.contains(r#"fixed in "19.0.1""#), "{text}");
        assert!(lines.iter().all(|l| screen::columns(l) <= 80), "{text}");
        // Where the row fits whole, one line.
        let wide = vulnerabilities(&m, false, &Screen::terminal(140, false));
        let row = wide
            .lines()
            .find(|l| l.contains("GHSA-fv66-9v8q-g76r"))
            .unwrap();
        assert!(
            row.contains("a-project-with-a-rather-long-name") && row.contains("fixed in"),
            "{wide}"
        );
    }

    #[test]
    fn rows_of_two_lines_stay_under_their_own_group_used_in_attacks_or_other() {
        let item = |id: &str, exploited: bool| {
            affected_pkg(
                "~/dev/a-project-with-a-rather-long-name",
                "react-server-dom-webpack",
                "npm",
                vec![release("19.0.0", "~/dev/x/package-lock.json")],
                v1::PackageRecord {
                    release_fixes: vec![v1::ReleaseFix {
                        version_text: "19.0.0".to_string(),
                        first_fixed_text: Some("19.0.1".to_string()),
                    }],
                    ..pkg_record(id, "critical", "", Some(exploited), &["19.0.1"])
                },
            )
        };
        let m = v1::Vulnerabilities {
            totals: Some(v1::VulnerabilityTotals {
                affected_records: 2,
                affected_packages: 1,
                affected_projects: 1,
                projects_compared: 1,
                ..Default::default()
            }),
            affected: Some(v1::AffectedPackages {
                items: vec![
                    item("GHSA-aaaa-aaaa-aaaa", true),
                    item("GHSA-bbbb-bbbb-bbbb", false),
                ],
                total: 2,
            }),
            ..Default::default()
        };
        let text = vulnerabilities(&m, false, &Screen::terminal(80, false));
        let lines: Vec<&str> = text.lines().collect();
        let at = |w: &str| lines.iter().position(|l| l.contains(w)).unwrap();
        // Each group's head, its row's first line, then its second line.
        assert_eq!(at("GHSA-aaaa"), at("Used in attacks") + 1, "{text}");
        assert!(
            lines[at("GHSA-aaaa") + 1].contains(r#"fixed in "19.0.1""#),
            "{text}"
        );
        assert_eq!(at("GHSA-bbbb"), at("Other") + 1, "{text}");
        assert!(
            lines[at("GHSA-bbbb") + 1].contains(r#"fixed in "19.0.1""#),
            "{text}"
        );
    }

    #[test]
    fn the_list_names_what_affects_with_its_fix_and_what_cannot_be_told_in_words() {
        let item = |id: &str, exploited: Option<bool>, fixed: &[&str]| {
            affected_pkg(
                "~/dev/shop",
                "react-server-dom-webpack",
                "npm",
                vec![release("19.0.0", "~/dev/shop/package-lock.json")],
                pkg_record(id, "critical", "", exploited, fixed),
            )
        };
        let unknown: Vec<v1::UnknownPackage> = (0..12)
            .map(|i| v1::UnknownPackage {
                project_text: "~/dev/odd".to_string(),
                ecosystem: "npm".to_string(),
                package_text: format!("pkg-{i:02}"),
                reason: crate::vulnerabilities::NOT_COMPARABLE.to_string(),
            })
            .collect();
        let mut m = v1::Vulnerabilities {
            totals: Some(v1::VulnerabilityTotals {
                affected_records: 2,
                affected_projects: 1,
                projects_compared: 1,
                unknown_packages: 12,
                unknown_packages_by_reason: vec![v1::Count {
                    name: crate::vulnerabilities::NOT_COMPARABLE.to_string(),
                    count: 12,
                }],
                ..Default::default()
            }),
            affected: Some(v1::AffectedPackages {
                items: vec![
                    item("MAL-0002", Some(false), &[]),
                    item("GHSA-0001", Some(true), &["19.0.1", "19.1.2"]),
                    item("GHSA-0001", Some(true), &["19.0.1", "19.1.2"]),
                ],
                total: 4,
            }),
            unknown: Some(v1::UnknownPackages {
                items: unknown,
                total: 12,
            }),
            ..Default::default()
        };
        let text = vulnerabilities(&m, false, &Screen::pipe());
        assert!(
            text.starts_with(
                "✗ 2 known vulnerabilities affect 1 project, 1 of those listed used in attacks"
            ),
            "{text}"
        );
        let attacks = text
            .find("\n  Used in attacks\n")
            .unwrap_or_else(|| panic!("{text}"));
        let other = text.find("\n  Other\n").unwrap_or_else(|| panic!("{text}"));
        let first = text.find("GHSA-0001").unwrap();
        assert!(attacks < first && first < other, "{text}");
        // With no release's first fix known, every fix the record names, never as the fix of
        // the release declared.
        assert!(
            text.contains(r#"fixes the record names: "19.0.1", "19.1.2""#),
            "{text}"
        );
        assert!(!text.contains("fixed in"), "{text}");
        assert!(text.contains("no fix named"), "{text}");
        assert!(text.contains("    … 1 more not listed here\n"), "{text}");
        // On a terminal the first fix and how many more.
        let wide = vulnerabilities(&m, false, &Screen::terminal(120, false));
        assert!(
            wide.contains(r#"fixes the record names: "19.0.1" +1"#),
            "{wide}"
        );
        // The first ten that cannot be told are named, the rest counted with every reason, in
        // words.
        assert!(text.contains("Cannot be told  12 packages\n"), "{text}");
        assert!(text.contains("pkg-09"), "{text}");
        assert!(!text.contains("pkg-10"), "{text}");
        assert!(
            text.contains(
                "… 2 more not listed here; all of them by reason: its version cannot be compared 12"
            ),
            "{text}"
        );
        assert!(
            !text.contains(crate::vulnerabilities::NOT_COMPARABLE),
            "{text}"
        );
        // With `--all`, every package the message carries is named.
        let all = vulnerabilities(&m, true, &Screen::pipe());
        assert!(
            all.contains("pkg-11") && !all.contains("all of them by reason"),
            "{all}"
        );
        assert!(
            text.ends_with("→ immunity vulnerability GHSA-0001   one record in every project\n"),
            "{text}"
        );
        // With every row listed and none used in attacks: one section, and no "of those listed".
        m.affected = Some(v1::AffectedPackages {
            items: vec![item("MAL-0002", None, &[])],
            total: 1,
        });
        let text = vulnerabilities(&m, false, &Screen::pipe());
        assert!(text.contains("\n  Affected\n    critical"), "{text}");
        assert!(
            !text.contains("Other") && !text.contains("used in attacks"),
            "{text}"
        );
        assert!(!text.contains("more not listed here\n"), "{text}");
        m.affected = Some(v1::AffectedPackages {
            items: vec![item("GHSA-0001", Some(true), &["1"])],
            total: 1,
        });
        let text = vulnerabilities(&m, false, &Screen::pipe());
        assert!(text.contains(", 1 used in attacks"), "{text}");
        assert!(!text.contains("\n  Other\n"), "{text}");
    }

    #[test]
    fn a_place_not_read_and_a_project_with_no_lockfile_are_named_with_why() {
        let mut items = vec![
            unread_place(
                "~/dev/notes",
                "any",
                "none_found",
                Some("no lockfile was found"),
            ),
            unread_place(
                "~/dev/yarn",
                "npm",
                "partial",
                Some("not supported yet: yarn.lock"),
            ),
            unread_place("~/dev/go", "go", "no_reader", None),
            unread_place("~/dev/shut", "any", "not_read", None),
            unread_place("~/dev/new", "npm", "some_new_word", None),
        ];
        items.extend((0..8).map(|i| unread_place(format!("~/dev/p{i}"), "npm", "partial", None)));
        let m = v1::Vulnerabilities {
            totals: Some(v1::VulnerabilityTotals {
                projects_not_read: 12,
                projects_without_lockfile: 1,
                projects_compared: 1,
                ..Default::default()
            }),
            unread: Some(v1::UnreadPlaces { items, total: 13 }),
            ..Default::default()
        };
        let text = vulnerabilities(&m, false, &Screen::pipe());
        for said in [
            "  Not read  13 places\n",
            "    ~/dev/notes       no lockfile this version reads\n",
            "    ~/dev/yarn   npm  some lockfiles not read: \"not supported yet: yarn.lock\"\n",
            "    ~/dev/go     go   lockfiles of a kind this version does not read\n",
            "    ~/dev/shut        lockfiles not read\n",
            "    ~/dev/new    npm  some new word\n",
            "    ~/dev/p4     npm  some lockfiles not read\n",
            "    … 3 more not listed here\n",
        ] {
            assert!(text.contains(said), "{said}{text}");
        }
        assert!(!text.contains("~/dev/p5"), "{text}");
        assert_eq!(calm_in(&text), Vec::<&str>::new(), "{text}");
        // With `--all`, every place the message carries is named.
        let all = vulnerabilities(&m, true, &Screen::pipe());
        assert!(
            all.contains("~/dev/p7") && !all.contains("more not listed here"),
            "{all}"
        );
    }

    #[test]
    fn a_finding_in_a_state_this_build_does_not_know_needs_a_look() {
        let mut k = project("~/dev/shop", v1::Presence::Held, true);
        for state in [v1::FindingState::Unspecified as i32, 99] {
            k.findings = vec![v1::FindingRef {
                state,
                ..finding("f0000000001", "x.y", v1::Level::High, false)
            }];
            let open = groups(&k.findings);
            assert_eq!(open.len(), 1, "{state}");
            assert_eq!(open[0].ids, ["f0000000001"], "{state}");
            // The answer carries the mark of what needs a look, and never the calm one.
            let text = known(&k, &Screen::pipe());
            assert!(text.contains('✗') && !text.contains('✓'), "{text}");
        }
    }

    #[test]
    fn a_failure_is_red_a_limit_yellow_and_a_level_coloured_as_the_status_colours_it() {
        const RED: &str = "\u{1b}[31m";
        const YELLOW: &str = "\u{1b}[33m";
        const RESET: &str = "\u{1b}[0m";

        let screen = Screen::terminal(200, true);
        let mut k = project("~/dev/shop", v1::Presence::Held, true);
        let readings = [
            ("lockfiles", "permission denied", v1::Cause::Failed, RED),
            (
                "task files",
                "unsupported format",
                v1::Cause::NoReader,
                YELLOW,
            ),
        ];
        k.coverage = readings
            .map(|(kind, reason, cause, _)| v1::Coverage {
                cause: Some(cause as i32),
                ..reading(kind, v1::Completeness::Partial, Some(reason))
            })
            .to_vec();
        let text = known(&k, &screen);
        for (kind, reason, _, colour) in readings {
            assert!(
                text.lines()
                    .filter_map(|line| line.split_once(colour))
                    .filter_map(|(_, rest)| rest.split_once(RESET))
                    .any(|(span, _)| span.starts_with(kind) && span.contains(reason)),
                "{text:?}"
            );
        }
        let item = |label: &str| {
            affected_pkg(
                "~/dev/shop",
                "p",
                "",
                Vec::new(),
                pkg_record(format!("ID-{label}"), label, "", None, &[]),
            )
        };
        let levels = [
            ("malicious", RED),
            ("critical", RED),
            ("high", YELLOW),
            ("moderate", ""),
        ];
        let m = v1::Vulnerabilities {
            totals: Some(v1::VulnerabilityTotals {
                affected_records: 4,
                projects_not_read: 1,
                ..Default::default()
            }),
            affected: Some(v1::AffectedPackages {
                items: levels.map(|(label, _)| item(label)).to_vec(),
                total: 4,
            }),
            ..Default::default()
        };
        let text = vulnerabilities(&m, false, &screen);
        for (label, colour) in levels {
            let id = format!("ID-{label}");
            let row = text
                .lines()
                .find(|line| line.split_whitespace().any(|word| word == id))
                .unwrap_or_else(|| panic!("{text}"));
            let cell = row.split_whitespace().next().unwrap_or_default();
            let expected = if colour.is_empty() { "" } else { RESET };
            assert_eq!(cell, format!("{colour}{label}{expected}"), "{row:?}");
        }
        // What was not read is yellow in the opening counts; a zero is plain.
        let counts = text
            .lines()
            .find(|line| line.contains("not wholly read"))
            .unwrap_or_else(|| panic!("{text}"));
        assert!(
            counts.contains(&format!("{YELLOW}1 not wholly read{RESET}")),
            "{counts:?}"
        );
        assert!(
            counts
                .split('·')
                .any(|part| part.trim() == "0 with no lockfile"),
            "{counts:?}"
        );
    }

    #[test]
    fn past_the_first_readings_not_full_the_rest_are_counted() {
        let mut k = project("~/dev/shop", v1::Presence::Held, true);
        k.coverage = (0..10)
            .map(|i| reading(&format!("kind {i}"), v1::Completeness::Partial, Some("z")))
            .collect();
        let text = known(&k, &Screen::pipe());
        assert!(text.contains("kind 7: in part, \"z\""), "{text}");
        assert!(!text.contains("kind 8:"), "{text}");
        assert!(text.contains("    … 2 more not full\n"), "{text}");
    }

    #[test]
    fn on_a_terminal_a_long_name_is_cut_in_the_middle_and_the_time_stays_on_the_first_line() {
        let long = format!("~/dev/{}end", "a-long-folder-name/".repeat(5));
        let mut k = project(&long, v1::Presence::Held, true);
        k.parts = vec![entity(
            format!(
                "file:machine:example-host/elsewhere/{}x.json",
                "n/".repeat(30)
            ),
            "file",
        )];
        let screen = Screen::terminal(80, false);
        let text = known(&k, &screen);
        let first = text.lines().next().unwrap();
        let (prefix, suffix) = first.split_once('…').unwrap();
        assert!(
            prefix.contains(r#""~/dev/a-long"#) && suffix.contains("end\""),
            "{text}"
        );
        assert!(
            first.contains(&screen.time(k.latest_run_at.unwrap(), k.answered_at)),
            "{text}"
        );
        let files = text
            .lines()
            .find(|l| l.contains("1: \"~/elsewhere/n/n/"))
            .unwrap_or_else(|| panic!("{text}"));
        assert!(files.contains('…') && files.ends_with("x.json\""), "{text}");
        // In a pipe, whole.
        let text = known(&k, &Screen::pipe());
        assert!(
            text.contains(&long) && text.contains("n/n/n/n/n/x.json"),
            "{text}"
        );
    }

    #[test]
    fn up_to_three_ids_of_a_rule_are_listed_and_answered_ones_are_counted_by_state() {
        let mut k = project("~/dev/shop", v1::Presence::Held, true);
        k.findings = (1..=3)
            .map(|i| finding(&format!("f000000000{i}"), "x.y", v1::Level::Low, false))
            .collect();
        for i in 4..=5 {
            k.findings.push(v1::FindingRef {
                state: v1::FindingState::Seen as i32,
                ..finding(&format!("f000000000{i}"), "x.y", v1::Level::Low, false)
            });
        }
        let text = known(&k, &Screen::pipe());
        assert!(
            text.contains("f0000000001, f0000000002, f0000000003\n"),
            "{text}"
        );
        assert!(text.contains("Not open   2 seen"), "{text}");
    }

    #[test]
    fn what_this_version_has_no_reader_for_is_named_beside_the_reason() {
        let mut c = reading(
            "lockfile dependencies",
            v1::Completeness::Partial,
            Some("one was skipped"),
        );
        c.lacks = vec![
            lack("lockfile kind", Some("bun.lockb")),
            lack("ecosystem", None),
        ];
        let said = why_said(&c);
        for given in ["one was skipped", "lockfile kind", "bun.lockb", "ecosystem"] {
            assert!(said.contains(given), "{given}: {said}");
        }
    }

    #[test]
    fn a_machine_asked_by_an_alias_shows_the_query_and_explains_the_resolved_name_once() {
        let mut k = project("web-1", v1::Presence::Held, true);
        k.question = v1::Question::Machine as i32;
        k.thing = Some(entity("machine:example-host", "machine"));
        k.coverage
            .push(asked(v1::Question::Machine, "asked by another name"));
        let text = known(&k, &Screen::pipe());
        assert!(
            text.lines().next().unwrap().contains(r#""web-1""#),
            "{text}"
        );
        let explanation = text
            .lines()
            .find(|l| l.contains("asked by another name"))
            .unwrap();
        assert!(explanation.contains(r#""example-host""#), "{text}");
        assert_eq!(text.matches("asked by another name").count(), 1, "{text}");
        // A reading that was observed is never the one made by rule, whatever its reader.
        let mut observed = asked(v1::Question::Machine, "an observed reading");
        observed.observed_at = Some(1_794_800_000);
        k.coverage = vec![observed];
        let text = known(&k, &Screen::pipe());
        assert!(!text.contains(r#""example-host""#), "{text}");
        assert!(text.contains("an observed reading"), "{text}");
    }

    /// A machine other than this Mac, all of whose readings are full, whose visit of the server
    /// check is at `at`.
    fn server_read_at(at: Option<i64>) -> v1::Known {
        let mut k = project("web-1", v1::Presence::Held, true);
        k.question = v1::Question::Machine as i32;
        k.thing = Some(entity("machine:web-1", "machine"));
        k.coverage = vec![v1::Coverage {
            reader: crate::servers::READER.into(),
            kind: crate::servers::VISIT.into(),
            scope_text: "machine:web-1".into(),
            completeness: v1::Completeness::Full as i32,
            observed_at: at,
            last_full_at: at,
            ..Default::default()
        }];
        // Another reading of the server and a visit-named reading of another reader, both of
        // now: neither is the server check's visit.
        for (reader, kind) in [
            (crate::servers::READER, "packages"),
            ("ssh config", crate::servers::VISIT),
        ] {
            k.coverage.push(v1::Coverage {
                reader: reader.into(),
                kind: kind.into(),
                scope_text: "machine:web-1".into(),
                completeness: v1::Completeness::Full as i32,
                observed_at: Some(NOW),
                last_full_at: Some(NOW),
                ..Default::default()
            });
        }
        k
    }

    /// Every run reads a server's file again, so the time of the latest run says nothing of when
    /// a server was read: its answer says when the server check last left a complete file of it
    /// and how long ago. A complete visit says its own time, whatever an earlier one was, and a
    /// failed one says the last complete one.
    #[test]
    fn a_servers_answer_says_when_the_server_check_was_last_complete_and_how_long_ago() {
        let weeks = NOW - 21 * 86_400;
        let text = known(&server_read_at(Some(weeks)), &Screen::pipe());
        let visit = format!("{} · 21 days ago", figures::utc(weeks));
        let mut lines = text.lines();
        lines.next().unwrap();
        assert!(lines.next().unwrap().starts_with('✓'), "{text}");
        assert!(lines.next().unwrap().contains(&visit), "{text}");
        for (at, said) in [
            (
                NOW - 86_400,
                format!("{} · 1 day ago", figures::utc(NOW - 86_400)),
            ),
            (
                NOW - 7200,
                format!("{} · 0 days ago", figures::utc(NOW - 7200)),
            ),
            (
                NOW + 3600,
                format!("{} · ahead of this Mac's clock", figures::utc(NOW + 3600)),
            ),
        ] {
            let text = known(&server_read_at(Some(at)), &Screen::pipe());
            assert!(text.contains(&said), "{text}");
        }
        // On a terminal a time less than a day old already says how long ago; an older one is
        // given with its days.
        let terminal = Screen::terminal(120, false);
        let text = known(&server_read_at(Some(NOW - 7200)), &terminal);
        assert!(
            text.lines().skip(1).any(|l| l.ends_with("2 h ago")),
            "{text}"
        );
        let text = known(&server_read_at(Some(weeks)), &terminal);
        assert!(text.contains(" · 21 days ago\n"), "{text}");
        // A file put back from three weeks ago is the reading that stands: its own time is
        // said, never that of a newer one the store remembers.
        let mut restored = server_read_at(Some(weeks));
        restored.coverage[0].last_full_at = Some(NOW - 60);
        assert!(known(&restored, &Screen::pipe()).contains(&visit));
        // A visit that failed today says the last complete one.
        let mut failed = server_read_at(Some(NOW - 60));
        failed.coverage[0].completeness = v1::Completeness::None as i32;
        failed.coverage[0].last_full_at = Some(weeks);
        assert!(known(&failed, &Screen::pipe()).contains(&visit));
        // With no complete visit there is no such line, and never one under this Mac, which
        // the server check does not visit.
        let unseen = known(&server_read_at(None), &Screen::pipe());
        assert_eq!(unseen.matches(" UTC").count(), 1, "{unseen}");
        let mut mac = server_read_at(Some(weeks));
        mac.asked_text.clear();
        let text = known(&mac, &Screen::pipe());
        assert!(!text.contains(&figures::utc(weeks)), "{text}");
    }
}
