//! The table of findings on the summary, drawn from what `immunity findings` answers and, for
//! each finding a row opens, what `immunity finding <id>` answers (`view::Answers`): nothing here
//! reads the store or decides again what the messages say. A finding of the core and the
//! responder's own finding about the same rule and thing are one row, joined by what the
//! messages name: the rule a `verdict.suspicious` finding's verdicts were about
//! (`VerdictGiven.rule`) and the thing (`about_text`). Findings of one rule about one thing, a
//! package in several projects or a folder of hooks, are one row by one key (`Key`), each on a
//! line of its own with its id. Every finding open or answered is in exactly one row. The tabs
//! count findings as the status does, each finding of a pair or a row of several one.
//! Text from the Mac or a source in a row is printed through `secrets::Name` and
//! `secrets::Said`.

use super::COPY;
use super::masthead::GLYPH_FOLDER_GONE;
use crate::contract::v1;
use crate::escaped::esc;
use crate::figures::{capital, counted};
use crate::secrets::{Name, Said};
use crate::view::{self, Answers};
use std::collections::HashMap;
use std::error::Error;
use std::fmt::Write;

/// At most this many things that need a look are shown in full, so the summary stays small.
const ITEMS_SHOWN: usize = 100;
/// What the inline tag of a deleted project carries in its `title` and `aria-label`.
const PROJECT_GONE_LABEL: &str = "The project's folder is no longer on this Mac";

/// A finding as the table takes it: as the list gives it, its reference, and whether it is open,
/// else answered with its answer in force. Any other finding, cleared or no longer hidden by an
/// answer while not open, is not in the table.
#[derive(Clone, Copy)]
struct Listed<'a> {
    l: &'a v1::ListedFinding,
    r: &'a v1::FindingRef,
    open: bool,
}

/// Whether a finding in this state is open: any state but expected, seen and cleared, so a state
/// the reader does not know is read as open (`common.proto`). One predicate for every page.
pub(crate) fn is_open(state: i32) -> bool {
    use v1::FindingState as S;
    !matches!(S::try_from(state), Ok(S::Expected | S::Seen | S::Cleared))
}

impl<'a> Listed<'a> {
    fn of(l: &'a v1::ListedFinding) -> Option<Listed<'a>> {
        let r = l.finding.as_ref()?;
        let open = is_open(r.state);
        let in_force = l.answer.as_ref().is_some_and(|a| a.in_force);
        (open || in_force).then_some(Listed { l, r, open })
    }

    /// Its id on the page: as it is while open, and after `answered-` while answered.
    fn anchor(&self) -> String {
        match self.open {
            true => esc(&self.r.id),
            false => format!("answered-{}", esc(&self.r.id)),
        }
    }
}

/// One row of the table: one thing. Its finding, the responder's own findings about the same
/// thing, and the other findings with its key (`Key`) drawn in it.
struct FindingRow<'a> {
    item: Listed<'a>,
    under: Vec<Listed<'a>>,
    /// The other findings with the item's key, none with a verdict or a pair: each is drawn in
    /// the row on a line of its own, by its id.
    siblings: Vec<Listed<'a>>,
}

/// What joins findings into one row, the one rule for every kind of finding: the same rule, about
/// the same thing, in the same state, as severe, as sure and as urgent, and, once answered, with
/// the same answer, so what the row's summary says of one finding it says truly of each. The
/// thing is the folder of a group the core names (`ListedFinding.group`, one rule, machine,
/// change and folder: a folder of git hooks), or a package by its ecosystem and name, its source
/// said in the name (`view::component_name`), with the releases the list gives. A finding with
/// neither is a row of its own. So is one the responder gave a word on, and one with the
/// responder's own finding inside its row: the summary says that word, and it would stand
/// for findings it was not said of. The key decides only what is drawn together: every finding
/// keeps its id, its line in the row and its count in the tabs.
#[derive(PartialEq, Eq, Hash)]
struct Key<'a> {
    rule: Option<&'a str>,
    thing: Thing<'a>,
    state: i32,
    severity: Option<i32>,
    confidence: Option<i32>,
    urgent: bool,
    /// Which answer, how it came and until when, for a finding not open.
    answer: Option<(i32, i32, Option<i64>)>,
}

/// The thing of a key: a folder by its group, or a package by ecosystem, name and releases.
#[derive(PartialEq, Eq, Hash)]
enum Thing<'a> {
    Folder(&'a str),
    Package(&'a str, &'a str, &'a [String]),
}

impl<'a> FindingRow<'a> {
    /// Its key, `None` for a row that is joined with no other.
    fn key(&self) -> Option<Key<'a>> {
        let (l, r) = (self.item.l, self.item.r);
        if !self.under.is_empty() || verdict_word(l).is_some() {
            return None;
        }
        let thing = match (&l.group, &l.package_text) {
            (Some(group), _) => Thing::Folder(group),
            (None, Some(_)) => {
                let (ecosystem, name) = view::component_name(&r.about_text);
                Thing::Package(ecosystem, name, &l.releases_text)
            }
            (None, None) => return None,
        };
        Some(Key {
            rule: r.rule.as_deref(),
            thing,
            state: r.state,
            severity: r.severity,
            confidence: r.confidence,
            urgent: r.urgent,
            answer: (l.answer.as_ref())
                .filter(|_| !self.item.open)
                .map(|a| (a.given, a.via, a.until_at)),
        })
    }

    /// The findings drawn on lines of their own: the item and the others with its key.
    fn members(&self) -> Vec<Listed<'a>> {
        std::iter::once(self.item)
            .chain(self.siblings.iter().copied())
            .collect()
    }
}

impl FindingRow<'_> {
    /// How many findings the row holds.
    fn weight(&self) -> usize {
        1 + self.siblings.len() + self.under.len()
    }

    /// The row is in Open while any finding in it is open, and in Answered while any is
    /// answered: a verdict never takes a finding out of Open.
    fn open(&self) -> bool {
        self.item.open || self.under.iter().any(|u| u.open)
    }

    fn answered(&self) -> bool {
        !self.item.open || self.under.iter().any(|u| !u.open)
    }

    /// It needs the person now: an open finding in it, the core's or the responder's,
    /// is one Immunity Core marks urgent.
    fn urgent(&self) -> bool {
        let urgent = |f: &Listed| f.open && f.r.urgent;
        urgent(&self.item) || self.under.iter().any(urgent)
    }
}

/// The rule a finding of `verdict.suspicious` is about, by the finding's id.
type Subject<'s> = dyn FnMut(&str) -> Result<Option<String>, Box<dyn Error>> + 's;

/// The rows, open first in the list's order, then the answered, the latest answer first. A
/// finding of `verdict.suspicious` is drawn in the row of the core's finding of the rule its
/// verdicts were about and of the same thing, once, and is not a row of its own; one with no
/// such partner is a row of its own, so every finding is in exactly one row. `subject` gives
/// that rule for a finding of `verdict.suspicious`.
fn finding_rows<'a>(
    all: &[Listed<'a>],
    subject: &mut Subject,
) -> Result<Vec<FindingRow<'a>>, Box<dyn Error>> {
    let verdict = |f: &Listed| f.r.rule.as_deref() == Some(crate::verdict::RULE);
    // First non-verdict finding per `(rule, about_text)`: never a finding of the responder
    // as the core's, or one about the verdict rule would pair with itself and be folded out of sight.
    let mut core_index: HashMap<(&str, &str), usize> = HashMap::new();
    for (n, core) in all.iter().enumerate() {
        if !verdict(core)
            && let Some(rule) = core.r.rule.as_deref()
        {
            core_index
                .entry((rule, core.r.about_text.as_str()))
                .or_insert(n);
        }
    }
    let mut nested = std::collections::BTreeSet::new();
    let mut under: std::collections::BTreeMap<usize, Vec<usize>> = Default::default();
    for (k, own) in all.iter().enumerate().filter(|(_, f)| verdict(f)) {
        let Some(rule) = subject(&own.r.id)? else {
            continue;
        };
        if let Some(&n) = core_index.get(&(rule.as_str(), own.r.about_text.as_str())) {
            nested.insert(k);
            under.entry(n).or_default().push(k);
        }
    }
    let rows = (all.iter().enumerate())
        .filter(|(n, _)| !nested.contains(n))
        .map(|(n, f)| FindingRow {
            item: *f,
            under: (under.get(&n).into_iter().flatten())
                .map(|k| all[*k])
                .collect(),
            siblings: Vec::new(),
        });
    // A row with the key of an earlier row goes into it, at the earlier row's place; a row with
    // no key goes into none, so every finding stays in exactly one row.
    let mut out: Vec<FindingRow> = Vec::new();
    let mut at: std::collections::HashMap<Key, usize> = Default::default();
    for row in rows {
        match row.key() {
            Some(key) => match at.get(&key) {
                Some(&n) => out[n].siblings.push(row.item),
                None => {
                    at.insert(key, out.len());
                    out.push(row);
                }
            },
            None => out.push(row),
        }
    }
    Ok(out)
}

/// The findings as a table with three tabs, Open, Answered and All, each with its count of
/// findings, a pair two, as the status counts them. The tabs are links within the page, and the
/// stylesheet shows the rows of the one in the address (`:target`), Open when none is; a browser
/// that cannot select by what an element holds shows every row, so nothing is hidden by a
/// browser's age. The open rows are in two tiers, as the panel has them: what needs the person
/// now, then what is to look at; then the answered. Each tier's head says its name and how many
/// findings it holds in how many rows. Each row opens in place to its facts and who said what.
pub(super) fn table(out: &mut String, a: &Answers, now: i64) -> Result<(), Box<dyn Error>> {
    let mut listed: Vec<Listed> = a.findings.findings.iter().filter_map(Listed::of).collect();
    let at = |f: &Listed| f.l.answer.as_ref().map_or(0, |a| a.given_at);
    listed.sort_by(|x, y| {
        (y.open.cmp(&x.open)).then_with(|| match x.open || y.open {
            true => std::cmp::Ordering::Equal,
            false => at(y).cmp(&at(x)).then_with(|| x.r.id.cmp(&y.r.id)),
        })
    });
    let mut fetched: HashMap<String, Option<v1::Finding>> = HashMap::new();
    let mut subject = |id: &str| -> Result<Option<String>, Box<dyn Error>> {
        use v1::evidence::Body;
        let whole = match fetched.get(id) {
            Some(cached) => cached.as_ref(),
            None => {
                let loaded = (a.finding)(id)?;
                fetched.entry(id.to_string()).or_insert(loaded).as_ref()
            }
        };
        Ok(
            whole.and_then(|f| match f.evidence.as_ref()?.body.as_ref()? {
                Body::VerdictGiven(v) => Some(v.rule.clone()),
                _ => None,
            }),
        )
    };
    let rows = finding_rows(&listed, &mut subject)?;
    let open = listed.iter().filter(|f| f.open).count();
    let answered = listed.len() - open;
    writeln!(
        out,
        "<section id=\"findings\" class=\"findings\">\n<div class=\"wsh\"><h2>Findings</h2><nav class=\"tabs\" aria-label=\"Findings\"><a id=\"open\" href=\"#open\">Open <span class=\"tn\">{}</span></a><a id=\"answered\" href=\"#answered\">Answered <span class=\"tn\">{}</span></a><a id=\"all\" href=\"#all\">All <span class=\"tn\">{}</span></a></nav></div>",
        counted(open as i64, "", "").trim_end(),
        counted(answered as i64, "", "").trim_end(),
        counted(listed.len() as i64, "", "").trim_end(),
    )?;
    if open == 0 {
        out.push_str("<p class=\"empty open\">Nothing is open. A change in what is watched shows here when it is found.</p>\n");
    }
    if answered == 0 {
        out.push_str("<p class=\"empty answered\">Nothing is marked seen or expected now.</p>\n");
    }
    let (now_rows, rest): (Vec<&FindingRow>, Vec<&FindingRow>) =
        rows.iter().partition(|r| r.urgent());
    let (look, done): (Vec<&FindingRow>, Vec<&FindingRow>) =
        rest.into_iter().partition(|r| r.open());
    // The open rows drawn, the urgent first, and the answered, each cut at `ITEMS_SHOWN`.
    let open_cut = now_rows.len().min(ITEMS_SHOWN);
    let look_cut = look.len().min(ITEMS_SHOWN - open_cut);
    let weight = |rows: &[&FindingRow]| rows.iter().map(|r| r.weight()).sum::<usize>();
    for (group, class, tier, cut) in [
        // The one place on the page in the colour of what needs the person now.
        ("Needs you now", "open now", &now_rows, open_cut),
        ("To look at", "open", &look, look_cut),
        ("Answered", "answered", &done, done.len().min(ITEMS_SHOWN)),
    ] {
        if cut == 0 {
            continue;
        }
        // The head counts every finding of the tier and, where rows hold several, its rows; what
        // the cut leaves out of it is counted under the list.
        let held = counted(weight(tier) as i64, "finding", "findings");
        let held = match weight(tier) == tier.len() {
            true => held,
            false => format!("{held} in {}", counted(tier.len() as i64, "row", "rows")),
        };
        writeln!(
            out,
            "<p class=\"fg {class}\"><span>{group}</span><span class=\"gn\">{held}</span></p>"
        )?;
        for row in &tier[..cut] {
            finding_row(out, a, &mut fetched, row, now)?;
        }
    }
    // What is not drawn, in findings as the tabs count them.
    let urgent = weight(&now_rows[open_cut..]);
    let hidden = urgent + weight(&look[look_cut..]);
    if hidden > 0 {
        // Urgent ones come first, so the rest are the mildest unless urgent ones overflow.
        let which = match urgent {
            0 => "the mildest".to_string(),
            u => format!("{} of them urgent", counted(u as i64, "", "").trim_end()),
        };
        writeln!(
            out,
            "<p class=\"meta more open\">{} more, {which}; <span class=\"mono\">immunity findings</span> lists them.</p>",
            counted(hidden as i64, "", "").trim_end()
        )?;
    }
    let answered_hidden = weight(&done[done.len().min(ITEMS_SHOWN)..]);
    if answered_hidden > 0 {
        writeln!(
            out,
            "<p class=\"meta more answered\">{} more answered; <span class=\"mono\">immunity findings --all</span> lists them.</p>",
            counted(answered_hidden as i64, "", "").trim_end()
        )?;
    }
    out.push_str("</section>\n");
    Ok(())
}

/// The responder's verdict as one word: suspicious when any of its verdicts is, harmless
/// when every one is harmless; `None` with no verdict.
fn verdict_word(l: &v1::ListedFinding) -> Option<&'static str> {
    let v = l.verdicts.as_ref()?;
    let rule = l.finding.as_ref().and_then(|r| r.rule.as_deref());
    if rule == Some(crate::verdict::RULE) || v.suspicious > 0 {
        Some("Suspicious")
    } else if v.total > 0 {
        Some("Harmless")
    } else {
        None
    }
}

/// A name from the Mac as data, in an element of its own (`Name::html`).
fn named(s: &str) -> String {
    format!("<span class=\"mono\">{}</span>", Name::given(s).html())
}

/// The thing a finding is about, as HTML: in the program's words for a finding whose thing no
/// name from the Mac says, the item of places read for the first time; else the package and its
/// releases, the program or file a rule matched, else where it is, each a name that may break
/// only after a separator (`Name::html_path`).
fn thing_of(l: &v1::ListedFinding, f: Option<&v1::Finding>) -> String {
    if let Some(thing) = &l.thing {
        return esc(thing);
    }
    let name = |s: &str| Name::given(s).html_path();
    use v1::evidence::Body;
    let events: &[v1::Event] = match f.and_then(|f| f.evidence.as_ref()?.body.as_ref()) {
        Some(Body::VulnerablePackage(p)) => {
            if let Some(package) = &p.package_text {
                let releases: Vec<String> =
                    p.releases.iter().map(|r| name(&r.version_text)).collect();
                return match releases.is_empty() {
                    true => name(package),
                    false => format!(
                        "{} <span class=\"v\">{}</span>",
                        name(package),
                        releases.join(", ")
                    ),
                };
            }
            &[]
        }
        Some(Body::PublishedRuleMatched(p)) => &p.events,
        Some(Body::VerdictGiven(v)) => &v.events,
        _ => &[],
    };
    use v1::event::Body as E;
    match events.first().and_then(|e| e.body.as_ref()) {
        Some(E::ProgramStart(s)) => {
            if let Some(p) = &s.process {
                return name(&p.executable_text);
            }
        }
        Some(E::FileEvent(e)) => return name(&e.path_text),
        // It names no file: where the finding is says who came in, or this Mac.
        Some(E::SshSignIn(_)) | None => {}
        Some(E::Connection(c)) => return name(&c.remote_address_text),
    }
    let about = l.finding.as_ref().map_or("", |r| r.about_text.as_str());
    name(
        Some(l.where_text.as_str())
            .filter(|w| !w.is_empty())
            .unwrap_or(about),
    )
}

/// What happened, in the words a person reads: the kind and the change for a place that changed,
/// the same as the app's; else the rule's short title. A part the list does not give is left out
/// with its separator, so the words never begin with one.
pub(crate) fn happened(l: &v1::ListedFinding) -> String {
    match l.change {
        Some(change) => {
            let said = crate::finding_text::change_said(change);
            match l.kind_title.is_empty() {
                true => capital(said),
                false => format!("{} · {said}", l.kind_title),
            }
        }
        None if !l.short_title.is_empty() => l.short_title.clone(),
        None => l.kind_title.clone(),
    }
}

/// One row, one thing, read from what happened: on its first line the mark of its tier (the
/// stylesheet's, by the row's classes), what happened, and the thing as data; under them the
/// responder's word and the answer, where the row has either; on the right in how many
/// places it is and when it was last seen. A row of one finding opens to its facts and voices and
/// the command that reads it. A row of several opens to what every one of them says alike, said
/// once, then each finding on a line of its own (`group_body`).
fn finding_row(
    out: &mut String,
    a: &Answers,
    fetched: &mut HashMap<String, Option<v1::Finding>>,
    row: &FindingRow,
    now: i64,
) -> Result<(), Box<dyn Error>> {
    let i = row.item;
    let members = row.members();
    let mut load = |id: &str| -> Result<Option<v1::Finding>, Box<dyn Error>> {
        match fetched.remove(id) {
            Some(cached) => Ok(cached),
            None => (a.finding)(id),
        }
    };
    let wholes = (members.iter())
        .map(|m| load(&m.r.id))
        .collect::<Result<Vec<_>, _>>()?;
    let kind = happened(i.l);
    // In how many places: projects for a package, files for a folder that holds several.
    let n = members.len() as i64;
    let places = match (&i.l.package_text, &i.l.folder_text) {
        (Some(_), _) => counted(n, "project", "projects"),
        (None, Some(_)) if n > 1 => counted(n, "file", "files"),
        _ => String::new(),
    };
    // A row of several in one folder is the folder.
    let thing = match i.l.folder_text.as_deref().filter(|_| n > 1) {
        Some(folder) => Name::given(folder).html_path(),
        None => thing_of(i.l, wholes[0].as_ref()),
    };
    let same_check = if i.l.group.is_some() && n > 1 {
        "<span>Seen changed in the same check</span>"
    } else {
        ""
    };
    let gone = members
        .iter()
        .all(|m| crate::finding_text::project_gone(m.l.no_longer_found));
    let gone_tag = match gone {
        true => format!(
            " <span class=\"fgone\" title=\"{PROJECT_GONE_LABEL}\" aria-label=\"{PROJECT_GONE_LABEL}\">{GLYPH_FOLDER_GONE}deleted</span>"
        ),
        false => String::new(),
    };
    let verdict = verdict_word(i.l).map_or(String::new(), |w| {
        // The verdict that says the word, as a record: when it was given.
        let given = (wholes[0].as_ref())
            .and_then(|f| f.verdicts.as_ref())
            .and_then(|v| {
                v.listed.iter().rev().find(|r| {
                    let suspicious = |v: &v1::Verdict| v.kind() == v1::VerdictKind::Suspicious;
                    r.verdict.as_ref().is_some_and(suspicious) == (w == "Suspicious")
                })
            })
            .map_or(String::new(), |r| {
                format!(", {}", view::when(r.recorded_at, now))
            });
        format!("<span class=\"fv\"><span class=\"src\">Responder: </span>{w}{given}</span>")
    });
    // The answer is the row's only while no finding in it is open, the responder's own
    // included: a row with an open finding is not answered, whatever its first one says.
    let answer = i.l.answer.as_ref().filter(|_| !row.open()).map(|a| {
        let said = match a.until_at {
            Some(u) => format!("expected until {}", view::when(u, now)),
            None => "seen".to_string(),
        };
        format!(
            "<span class=\"ans\">Answered: {said} {}</span>",
            esc(crate::finding_text::given_by(a.via))
        )
    });
    let under = format!("{same_check}{verdict}{}", answer.unwrap_or_default());
    let under = match under.is_empty() {
        true => under,
        false => format!("<span class=\"fl\">{under}</span>"),
    };
    let last = (members.iter().map(|m| m.l.last_seen_at).max()).unwrap_or(i.l.last_seen_at);
    writeln!(
        out,
        "<details class=\"fr{}{}{}{}{}\" id=\"{}\">\n<summary><span class=\"fk\">{} <span class=\"fw\">{thing}</span>{gone_tag}{under}</span><span class=\"fc\">{places}</span><span class=\"fs\">{}</span><span class=\"fch\" aria-hidden=\"true\"></span></summary>\n<div class=\"fx\">",
        if row.open() { " open" } else { "" },
        if row.answered() { " answered" } else { "" },
        if row.urgent() { " urgent" } else { "" },
        if gone { " gone" } else { "" },
        // The mark of the responder's word, the word's own colour (`.fr.suspicious .fv`).
        match verdict_word(i.l) {
            Some("Suspicious") => " suspicious",
            Some("Harmless") => " harmless",
            _ => "",
        },
        i.anchor(),
        esc(&kind),
        view::when(last, now),
    )?;
    match members.len() {
        1 => finding_body(out, i, wholes[0].as_ref(), now)?,
        _ => group_body(out, &members, &wholes, now)?,
    }
    for c in &row.under {
        writeln!(
            out,
            "<div class=\"also\" id=\"{}\">\n<p class=\"wsh2\">The responder's own finding about it</p>",
            c.anchor()
        )?;
        let whole = load(&c.r.id)?;
        finding_body(out, *c, whole.as_ref(), now)?;
        out.push_str("</div>\n");
    }
    out.push_str("</div>\n</details>\n");
    Ok(())
}

/// A fact of an opened row: its term and its value, already safe.
type Fact = (&'static str, String);

/// What one finding says, but for where it is: its facts, the evidence as `immunity finding <id>`
/// gives it, then who said what, each voice named: the rule's authors, the responder, the
/// person's answer, Immunity Core's own words, and what to do.
fn said(i: Listed, f: Option<&v1::Finding>, now: i64) -> (Vec<Fact>, Vec<Voice>) {
    let mut facts: Vec<Fact> = Vec::new();
    // A finding of a rule this build does not have names the rule as the store keeps it: the
    // one thing beside where it is that says what found it.
    if i.l.kind == crate::findings::KEPT_KIND {
        facts.push(("Rule", named(i.r.rule.as_deref().unwrap_or_default())));
    }
    let (mut evidenced, mut voices) = (Vec::new(), Vec::new());
    let set_out = f.is_some_and(|f| evidence(f, &mut evidenced, &mut voices, now));
    // What the source said, as data beside the sentences, cut as it is printed; said once, by the
    // evidence, where the evidence sets out every part of it.
    if let Some(value) = f.and_then(|f| f.value_text.as_deref()).filter(|_| !set_out) {
        let said = Said::of(&crate::contract::unescape(value)).html();
        facts.push(("Source said", format!("<span class=\"said\">{said}</span>")));
    }
    facts.extend(evidenced);
    if let Some(t) = f.and_then(|f| f.technique_text.as_deref()) {
        facts.push(("ATT&amp;CK", named(t)));
    }
    // A release declared where the finding is, is said once, as where it is.
    let here = named(&i.l.where_text);
    facts.retain(|(k, v)| !(*k == "Declared at" && *v == here));
    voices.push(Voice {
        name: "Immunity Core".to_string(),
        said: esc(f.map_or(&i.l.title, |f| &f.title)),
        detail: esc(f.map_or("", |f| &f.meaning)),
        quote: None,
    });
    voices.push(Voice {
        name: "What to do".to_string(),
        said: format!(
            "<span class=\"advice\">{}</span>",
            esc(f.map_or("", |f| &f.advice))
        ),
        detail: String::new(),
        quote: None,
    });
    (facts, voices)
}

/// What one finding says in an opened row: on the left where it is, then its facts; on the right
/// who said what. Under them, when it was seen and the command an agent reads it with.
fn finding_body(
    out: &mut String,
    i: Listed,
    f: Option<&v1::Finding>,
    now: i64,
) -> Result<(), Box<dyn Error>> {
    let (mut facts, voices) = said(i, f, now);
    facts.insert(0, ("Where", named(&i.l.where_text)));
    out.push_str("<div>");
    dl(out, &facts);
    out.push_str("</div>\n<div><p class=\"wsh2\">Who said what</p>");
    voices_of(out, voices.iter())?;
    out.push_str("</div>\n");
    writeln!(
        out,
        "<div class=\"fxb\"><span>{}</span><span>For your agent {}</span></div>",
        seen(i.l.first_seen_at, i.l.last_seen_at, now),
        command(&i.r.id)
    )?;
    Ok(())
}

/// What the findings of a row of several say. What every one of them says alike, once: its facts
/// on the left, its voices on the right. Then each finding on a line of its own, every one, in the
/// order of where they are, so a person finds a project or a file: where it is, the command that
/// reads it by its id, and what it says that the others do not, its answer through an agent or its
/// time to expect among them. Under them, when the first was first seen and the last last seen.
fn group_body(
    out: &mut String,
    members: &[Listed],
    wholes: &[Option<v1::Finding>],
    now: i64,
) -> Result<(), Box<dyn Error>> {
    let all: Vec<(Vec<Fact>, Vec<Voice>)> = (members.iter().zip(wholes))
        .map(|(m, f)| said(*m, f.as_ref(), now))
        .collect();
    let facts: Vec<&Fact> = (all[0].0.iter())
        .filter(|f| all.iter().all(|(of, _)| of.contains(f)))
        .collect();
    let voices: Vec<&Voice> = (all[0].1.iter())
        .filter(|v| all.iter().all(|(_, of)| of.contains(v)))
        .collect();
    out.push_str("<div>");
    dl(out, facts.iter().copied());
    out.push_str("</div>\n<div><p class=\"wsh2\">Who said what</p>");
    voices_of(out, voices.iter().copied())?;
    out.push_str("</div>\n");
    let (one, many) = match members[0].l.package_text {
        Some(_) => ("project", "projects"),
        None => ("file", "files"),
    };
    writeln!(
        out,
        "<div class=\"in\"><p class=\"wsh2\">In {}, one finding each</p>\n<ul>",
        counted(members.len() as i64, one, many)
    )?;
    let place = |m: &Listed<'_>| -> String {
        let place = Some(m.l.where_text.as_str()).filter(|w| !w.is_empty());
        place.unwrap_or(&m.r.about_text).to_string()
    };
    let mut lines: Vec<_> = members.iter().zip(&all).collect();
    lines.sort_by_key(|(m, _)| (place(m), m.r.id.as_str()));
    for (m, (own_facts, own_voices)) in lines {
        // The row's own finding is reached by the row's id.
        let id = match m.r.id == members[0].r.id {
            true => String::new(),
            false => format!(" id=\"{}\"", m.anchor()),
        };
        let place = place(m);
        write!(
            out,
            "<li{id}><span class=\"p\">{}</span>{}",
            Name::given(&place).html(),
            command(&m.r.id)
        )?;
        let own_facts: Vec<&Fact> = (own_facts.iter()).filter(|f| !facts.contains(f)).collect();
        let own_voices: Vec<&Voice> = (own_voices.iter())
            .filter(|v| !voices.contains(v))
            .collect();
        if !own_facts.is_empty() || !own_voices.is_empty() {
            out.push_str("<div class=\"own\">");
            dl(out, own_facts.iter().copied());
            if !own_voices.is_empty() {
                voices_of(out, own_voices.iter().copied())?;
            }
            out.push_str("</div>");
        }
        out.push_str("</li>\n");
    }
    out.push_str("</ul></div>\n");
    let first = members.iter().map(|m| m.l.first_seen_at).min();
    let last = members.iter().map(|m| m.l.last_seen_at).max();
    writeln!(
        out,
        "<div class=\"fxb\"><span>{}</span></div>",
        seen(first.unwrap_or_default(), last.unwrap_or_default(), now)
    )?;
    Ok(())
}

/// When a finding, or the findings of a row, were seen: the first and the last time, or the one.
fn seen(first: i64, last: i64, now: i64) -> String {
    match first != last {
        true => format!(
            "First seen {} · last seen {}",
            view::when(first, now),
            view::when(last, now)
        ),
        false => format!("Seen {}", view::when(last, now)),
    }
}

/// The command an agent reads a finding with, escaped, and the fixed copy button after it, the
/// two never wrapped apart.
fn command(id: &str) -> String {
    format!(
        "<span class=\"cmd\"><span class=\"mono\">{}</span>{COPY}</span>",
        esc(&format!("immunity finding {id} --json"))
    )
}

/// Voices as "Who said what" draws them: each its name, what it said, a quieter line, and a
/// quote of its own words when it has one.
fn voices_of<'v>(out: &mut String, voices: impl Iterator<Item = &'v Voice>) -> std::fmt::Result {
    out.push_str("<div class=\"voices\">");
    for v in voices {
        write!(
            out,
            "<div class=\"voice\"><div class=\"vn\">{}</div><div class=\"vs\">{}</div>",
            v.name, v.said
        )?;
        if !v.detail.is_empty() {
            write!(out, "<div class=\"vd\">{}</div>", v.detail)?;
        }
        if let Some(q) = &v.quote {
            write!(
                out,
                "\n<blockquote class=\"quote\">{}</blockquote>\n",
                Said::given(q).html()
            )?;
        }
        out.push_str("</div>");
    }
    out.push_str("</div>");
    Ok(())
}

/// One voice of "Who said what": who, what they said and a quieter line, all safe HTML, and a
/// quote of their own words, cut as the message gives it, printed when it is written. Two voices
/// are alike when every part is (`group_body`).
#[derive(PartialEq)]
struct Voice {
    name: String,
    said: String,
    detail: String,
    quote: Option<String>,
}

/// What a source said as data, as a field of the message gives it cut, in an element of its own.
fn said_data(s: &str) -> String {
    format!("<span class=\"mono\">{}</span>", Said::given(s).html())
}

/// A number of the core's as data.
fn number(n: impl std::fmt::Display) -> String {
    format!("<span class=\"mono\">{n}</span>")
}

/// Arguments as they come cut, each apart.
fn arguments(args: &[String]) -> String {
    let args: Vec<String> = args
        .iter()
        .map(|a| format!("<span class=\"arg\">{}</span>", Said::given(a).html()))
        .collect();
    format!("<span class=\"mono\">{}</span>", args.join(" "))
}

/// One event a rule matched: for a program start its program, each argument apart, its folder
/// and the program that started it; for a file event the file, what was done, from where and by
/// which program. Arguments come cut, as `immunity finding` prints them (`matches::event_cut`).
fn event_facts(e: &v1::Event, now: i64) -> Vec<(&'static str, String)> {
    use v1::event::Body;
    let mut facts = Vec::new();
    match e.body.as_ref() {
        Some(Body::ProgramStart(s)) => {
            if let Some(at) = s.happened_at {
                facts.push(("When", view::when(at, now)));
            }
            if let Some(p) = &s.process {
                facts.push(("Program", named(&p.executable_text)));
            }
            if !s.args_text.is_empty() {
                facts.push(("Arguments", arguments(&s.args_text)));
            }
            if let Some(wd) = &s.working_directory_text {
                facts.push(("Folder", named(wd)));
            }
            if let Some(p) = &s.instigator {
                facts.push(("Started by", named(&p.executable_text)));
            }
        }
        Some(Body::FileEvent(f)) => {
            if let Some(at) = f.happened_at {
                facts.push(("When", view::when(at, now)));
            }
            if let Some(item) = &f.launch_item {
                let (what, given) = crate::finding_text::launch_item(item, &f.path_text);
                facts.push(("What", what.to_string()));
                facts.extend(given.into_iter().map(|(label, text)| (label, named(text))));
                return facts;
            }
            facts.push(("File", named(&f.path_text)));
            let action = match v1::FileAction::try_from(f.action) {
                Ok(v1::FileAction::Create) => "created",
                Ok(v1::FileAction::Rename) => "renamed",
                Ok(v1::FileAction::Deleteextattr) => "extended attribute removed",
                Ok(v1::FileAction::GatekeeperUserOverride) => "Gatekeeper override",
                _ => "not known",
            };
            facts.push(("Done", action.to_string()));
            if let Some(from) = &f.source_text {
                facts.push(("From", named(from)));
            }
            if let Some(attr) = &f.attribute_text {
                facts.push(("Attribute", named(attr)));
            }
            if let Some(p) = &f.instigator {
                facts.push(("By", named(&p.executable_text)));
            }
        }
        Some(Body::SshSignIn(s)) => {
            if let Some(at) = s.happened_at {
                facts.push(("When", view::when(at, now)));
            }
            let (what, given) = crate::finding_text::ssh_sign_in(s);
            facts.push(("What", what.to_string()));
            facts.extend(given.map(|(label, text)| (label, named(text))));
        }
        Some(Body::Connection(c)) => {
            if let Some(at) = c.happened_at {
                facts.push(("When", view::when(at, now)));
            }
            let (what, given) = crate::finding_text::connection(c);
            facts.push(("What", what.to_string()));
            facts.extend(given.map(|(label, text)| (label, named(&text))));
        }
        None => {}
    }
    facts
}

/// Facts as a list of terms and values; each value is already safe.
fn dl<'f>(out: &mut String, facts: impl IntoIterator<Item = &'f Fact>) {
    let mut facts = facts.into_iter().peekable();
    if facts.peek().is_none() {
        return;
    }
    out.push_str("<dl class=\"facts\">");
    for (k, v) in facts {
        let _ = write!(out, "<dt>{k}</dt><dd>{v}</dd>");
    }
    out.push_str("</dl>\n");
}

/// A process a sample saw, as `DetachedProcess` gives it, each fact only where the finding has
/// it.
fn process_facts(p: &v1::DetachedProcess, facts: &mut Vec<(&str, String)>, now: i64) {
    if let Some(pid) = p.pid {
        facts.push(("Process id", number(pid)));
    }
    if let Some(start) = p.start_micros {
        facts.push(("Started", view::when(start.div_euclid(1_000_000), now)));
    }
    if !p.args_text.is_empty() {
        facts.push(("Arguments", arguments(&p.args_text)));
    }
    if let Some(wd) = &p.working_directory_text {
        facts.push(("Folder", named(wd)));
    }
    for (label, l) in [
        ("Parent", &p.parent),
        ("Session led by", &p.session_leader),
        ("Group led by", &p.process_group_leader),
    ] {
        if let Some(l) = l {
            let signed = l
                .signed_by_text
                .as_deref()
                .map_or("signer not known".to_string(), |s| {
                    format!("signed by {}", named(s))
                });
            let said = format!("{}, pid {}, {signed}", named(&l.executable_text), l.pid);
            facts.push((label, said));
        }
    }
}

/// A finding's evidence as `immunity finding <id>` gives it, from the same message: what it rests
/// on by its kind as facts, and as voices the rule's authors, the responder's verdicts with
/// their reasons quoted, and the person's answer with who gave it and why. Every value from the
/// Mac is escaped and set apart. True when it sets out every word of what the finding's source
/// said (`Finding.value_text`, `sets_out`).
fn evidence(
    f: &v1::Finding,
    facts: &mut Vec<(&str, String)>,
    voices: &mut Vec<Voice>,
    now: i64,
) -> bool {
    use v1::evidence::Body;
    let mut set_out = false;
    let word = |s: &str| format!("<span class=\"w\">{}</span>", esc(s));
    match f.evidence.as_ref().and_then(|e| e.body.as_ref()) {
        Some(Body::PlaceChanged(p)) => {
            facts.push((
                "What happened",
                word(crate::finding_text::change_said(p.change)),
            ));
            if let Some(at) = p.read_as_before_at {
                let (before, after) = crate::finding_text::READ_AS_BEFORE;
                let said = format!("{} {} {}", word(before), view::when(at, now), word(after));
                facts.push(("Read back", said));
            }
            if let Some(proxy) = &p.proxy {
                let said = crate::finding_text::proxy_said(proxy).into_iter();
                facts.extend(said.map(|(label, value)| (label, value.html())));
            }
            if let Some(at) = crate::finding_text::became_executable(f) {
                let said = word(crate::finding_text::NOW_EXECUTABLE);
                facts.push(("Executable", format!("{said} {}", view::when(at, now))));
            }
            if p.presence_only == Some(true) {
                facts.push((
                    "Watched",
                    word(&format!(
                        "only for presence: {}",
                        crate::watched::PRESENCE_ONLY
                    )),
                ));
            }
            if p.attributes_only == Some(true) {
                facts.push((
                    "Watched",
                    word(&format!(
                        "by attributes alone: {}",
                        crate::watched::ATTRIBUTES_ONLY
                    )),
                ));
            }
            if p.change == v1::Change::NotRead as i32 {
                facts.push((
                    "Why",
                    crate::finding_text::unread(f)
                        .map_or(word("the store gives no reason"), said_data),
                ));
            }
            let runs = p.runs.iter().map(|t| ("Runs", t));
            for (label, t) in runs.chain(p.started_by.iter().map(|t| ("Run by", t))) {
                let said = word(crate::finding_text::tie_said(t.state));
                let when = view::when(t.recorded_at, now);
                facts.push((label, format!("{} {said} {when}", named(&t.path_text))));
                if let Some(signer) = &t.signed_by_text {
                    facts.push(("Signer", said_data(signer)));
                }
            }
            if let Some(b) = crate::finding_text::signer_entry(f) {
                let (until, from) = crate::finding_text::SIGNER_SAID;
                let when = view::when(b.recorded_at, now);
                for (label, said, value) in [
                    ("Signer before", until, &b.old_value_text),
                    ("Signer after", from, &b.new_value_text),
                ] {
                    if let Some(value) = value {
                        let value = said_data(value);
                        facts.push((label, format!("{value} {} {when}", word(said))));
                    }
                }
            }
            for b in f.rests_on.iter().filter(|b| b.entry == "place_first_read") {
                if let Some(place) = &b.subject_text {
                    facts.push(("First read", named(place)));
                }
            }
        }
        Some(Body::ChangedInPlace(p)) => {
            match (&p.became_text, &p.files) {
                (Some(value), _) => facts.push(("It became", named(value))),
                // The files that changed, as the text names them; where a folder changed whole,
                // its path is from the Mac and its number of files is Immunity Core's.
                (None, Some(files)) => {
                    let (counts, entries) = crate::finding_text::files_said(files);
                    facts.push(("Files", word(&counts)));
                    for (label, x) in entries {
                        let shown = match x.folder {
                            true => {
                                let n = i64::try_from(x.files).unwrap_or(i64::MAX);
                                let n = word(&format!("({})", counted(n, "file", "files")));
                                format!("{} {n}", named(&format!("{}/", x.path_text)))
                            }
                            false => named(&x.path_text),
                        };
                        facts.push((label, shown));
                    }
                }
                (None, None) => {
                    if let Some(b) = f.rests_on.iter().rev().find(|b| {
                        b.entry == "changed" && b.predicate.as_deref() == Some("has_digest")
                    }) {
                        facts.push((
                            "Digest before",
                            (b.old_value_text.as_deref()).map_or(word("not known"), named),
                        ));
                        facts.push((
                            "Digest after",
                            (b.new_value_text.as_deref()).map_or(word("not known"), named),
                        ));
                    }
                }
            }
        }
        Some(Body::IndicatorMatched(p)) => {
            if let Some(value) = &p.indicators_text {
                facts.push(("Matched", named(value)));
            }
            if let Some(port) = p.port {
                facts.push(("Port", number(port)));
            }
            if let Some(transport) = &p.transport {
                facts.push(("Transport", word(transport)));
            }
            if let Some(p) = &p.process {
                process_facts(p, facts, now);
            }
        }
        Some(Body::DetachedProcess(p)) => process_facts(p, facts, now),
        Some(Body::VulnerablePackage(p)) => {
            for new in crate::finding_text::new_since_answer(f, p) {
                facts.push(("New since you answered", named(new)));
            }
            if let Some(why) = p.no_longer_found {
                let said = crate::finding_text::no_longer_found_said(why);
                let as_then = crate::finding_text::as_then(p);
                facts.push(("No longer found", word(&format!("{said}{as_then}"))));
                if let Some(at) = p.no_longer_found_at {
                    facts.push(("Since", view::when(at, now)));
                }
            }
            if let Some(name) = &p.package_text {
                facts.push(("Package", named(name)));
            }
            for r in &p.releases {
                facts.push(("Version", named(&r.version_text)));
                facts.push(("Declared at", named(&r.at_text)));
            }
            set_out = sets_out(f, p);
            // Each record's words under its source and its id, so two records keep theirs apart.
            for r in &p.records {
                facts.push(("Record", named(&r.id_text)));
                // Each release with its own first fix, as `immunity finding <id>` says it. Every
                // fix the record names only where no release's first fix is known, and never as
                // the fix of a release, since one of them may be below it.
                if r.release_fixes.is_empty() && !r.fixed_text.is_empty() {
                    let fixed = super::names(&r.fixed_text);
                    facts.push((
                        "Fixes named",
                        format!("<span class=\"mono\">{fixed}</span>"),
                    ));
                }
                for fix in &r.release_fixes {
                    let said = crate::finding_text::release_fix_said(fix, named);
                    facts.push(("Fix", said));
                }
                voices.push(Voice {
                    name: format!("{} · {}", esc(&r.source), Name::given(&r.id_text).html()),
                    said: r.summary_text.as_deref().map_or(String::new(), said_data),
                    detail: String::new(),
                    quote: None,
                });
            }
        }
        Some(Body::PublishedRuleMatched(p)) => {
            let empty_rule = Default::default();
            let rule = p.rule.as_ref().unwrap_or(&empty_rule);
            if let Some(n) = p.matches {
                facts.push(("Matched", word(&counted(n as i64, "time", "times"))));
            }
            for (i, e) in p.events.iter().enumerate() {
                // Beside the latest, the first is the event that raised the finding: for a
                // sequence rule, the last event of the sequence that raised it.
                if i == 0 && p.events.len() > crate::events::EVIDENCE {
                    let raised = match rule.steps {
                        0 => "the event below",
                        _ => "the event below, the last of the sequence that raised it",
                    };
                    facts.push(("Raised by", raised.to_string()));
                }
                facts.extend(event_facts(e, now));
            }
            voices.push(Voice {
                name: format!("Published rule · {}", esc(&rule.set)),
                said: Name::given(&rule.title_text).html(),
                detail: if rule.level == v1::Level::NotStated as i32 {
                    String::new()
                } else {
                    format!(
                        "its authors rate it {}",
                        esc(&crate::text::word::<v1::Level>(rule.level))
                    )
                },
                quote: None,
            });
        }
        Some(Body::AccountChanged(a)) => {
            facts.push(("Entry", named(&a.entry_text)));
            if !a.lists.is_empty() {
                facts.push(("Administrators' lists", word(&a.lists.join(", "))));
            }
        }
        Some(Body::VerdictGiven(v)) => {
            facts.push((
                "About the rule",
                format!("<span class=\"mono\">{}</span>", Name::of(&v.rule).html()),
            ));
            for e in &v.events {
                facts.extend(event_facts(e, now));
            }
        }
        None => {}
    }
    if let Some(v) = &f.verdicts {
        let empty_verdict = v1::Verdict::default();
        for listed in &v.listed {
            let verdict = listed.verdict.as_ref().unwrap_or(&empty_verdict);
            let mut said = capital(&crate::text::word::<v1::VerdictKind>(verdict.kind));
            if let Some(c) = verdict.confidence {
                let _ = write!(said, ", how sure: {}", crate::text::word::<v1::Level>(c));
            }
            if listed.event_gone {
                said.push_str(
                    ". Its event was no longer in the log, so Immunity Core could not check that the rule matched it",
                );
            }
            voices.push(Voice {
                name: "Responder".to_string(),
                said: esc(&said),
                detail: view::when(listed.recorded_at, now),
                quote: Some(verdict.reason_text.clone()),
            });
        }
    }
    // The earlier occurrence by its id, answered or not; the person's answer, then its answer.
    let earlier = (f.earlier.as_ref()).and_then(|e| Some((e.answer.as_ref(), e.finding.as_ref()?)));
    if let Some((_, r)) = earlier {
        facts.push(("Earlier", esc(&r.id)));
    }
    let then = earlier.and_then(|(a, r)| Some((a?, r)));
    let answers = f.answer.as_ref().map(|a| (a, None));
    for (a, before) in answers.into_iter().chain(then.map(|(a, r)| (a, Some(r)))) {
        let said = match a.until_at {
            Some(u) => format!("Expected until {}", view::when(u, now)),
            None => "Seen".to_string(),
        };
        let name = match v1::Via::try_from(a.via) {
            Ok(v1::Via::Agent) => "Your agent",
            _ => "Your answer",
        };
        voices.push(Voice {
            name: match before {
                Some(r) => format!("{name} before, to {}", esc(&r.id)),
                None => name.to_string(),
            },
            said,
            detail: format!(
                "answered {} {}",
                view::when(a.given_at, now),
                esc(crate::finding_text::given_by(a.via))
            ),
            quote: a.reason_text.clone(),
        });
    }
    set_out
}

/// Whether a vulnerable package's evidence sets out every word of its finding's value: only when
/// the value is what the evidence's package, releases and records make of it, by the one writer
/// of it (`vulnerabilities::package_value`), each part drawn as a fact or a voice named by its
/// record. A value they do not make, such as one kept from when the package was found, stays. The
/// contract escapes each character on its own (`contract::escape`), so the value as given is what
/// the parts as given make.
fn sets_out(f: &v1::Finding, p: &v1::VulnerablePackage) -> bool {
    use crate::vulnerabilities::{RecordSaid, package_value};
    let (Some(package), Some(value)) = (&p.package_text, &f.value_text) else {
        return false;
    };
    let records: Vec<RecordSaid> = (p.records.iter())
        .map(|r| RecordSaid {
            id: &r.id_text,
            source: &r.source,
            summary: r.summary_text.as_deref(),
            fixed: &r.fixed_text,
        })
        .collect();
    let releases: std::collections::BTreeSet<&str> =
        p.releases.iter().map(|r| r.version_text.as_str()).collect();
    let releases: Vec<&str> = releases.into_iter().collect();
    *value == package_value(package, &releases, &records)
}

#[cfg(test)]
mod tests;
