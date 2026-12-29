//! What a finding rests on, as blocks of labelled rows: the one place that walks a finding's
//! evidence (`Finding.evidence`). The text of `immunity finding <id>` (`finding_text.rs`) and the
//! page (`pages/findings_table.rs`) each print the blocks and are never given the evidence, so an
//! item stands in both or in neither. An event of `immunity history` is a block of the same kind.
//!
//! A part of a row is either the core's own words, a time, or text from a source. Which one it is
//! stays with it to the printer, which escapes and marks it in its own way.

use crate::contract::v1;
use crate::figures::count;
use crate::finding_text::{change_said, project_gone, state_of};
use crate::findings;
use crate::secrets::{Name, Said};
use std::borrow::Cow;

/// Rows under a head, or with no head: what a finding rests on begins with a block of none, and
/// each event is a block of its own.
#[derive(Debug, Default)]
pub struct Block {
    /// What the block is and when it happened; empty for a block with no head.
    pub head: Vec<Part>,
    /// Whether it is a step of the sequence whose head stands before it.
    pub step: bool,
    pub rows: Vec<Row>,
}

/// A label and its value. A row with no label goes on with the label of the row before.
#[derive(Debug)]
pub struct Row {
    pub label: &'static str,
    /// How the parts that have no tone of their own are said.
    pub tone: Tone,
    pub parts: Vec<Part>,
}

/// One part of a value.
#[derive(Debug)]
pub enum Part {
    /// The core's own words.
    Own(Cow<'static, str>, Tone),
    /// A name from outside: alone in its row bare, beside other parts quoted.
    Name(Name),
    /// A name from outside quoted also when alone, where the core's own words can stand in its
    /// place or it is one of a list.
    Quoted(Name),
    /// What a source said: alone in its row bare, beside other parts quoted.
    Said(Said),
    /// A command line, each argument as the contract gives it.
    Args(Vec<String>),
    /// A time, in seconds since the epoch.
    At(i64),
}

/// How the core's words are said.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    Plain,
    Quiet,
    Strong,
    /// What is bad news in itself: a place that could not be read.
    Bad,
    /// What to do.
    Good,
}

fn own(text: impl Into<Cow<'static, str>>) -> Part {
    Part::Own(text.into(), Tone::Plain)
}

/// A name as a `_text` field of the contract gives it.
fn name(text: &str) -> Part {
    Part::Name(Name::given(text))
}

fn quoted(text: &str) -> Part {
    Part::Quoted(Name::given(text))
}

fn row(label: &'static str, parts: Vec<Part>) -> Row {
    Row {
        label,
        tone: Tone::Plain,
        parts,
    }
}

/// `row` for a name that may be absent.
fn named(label: &'static str, text: &Option<String>) -> Option<Row> {
    Some(row(label, vec![name(text.as_deref()?)]))
}

/// What stands before the evidence: the project a finding belongs to, as a person recognises it,
/// since when it is no longer on this Mac, and the tool that runs what its place says.
pub fn belongs(f: &v1::Finding) -> Vec<Row> {
    let project = f.project_text.as_deref();
    let project = project.map(|id| vec![name(&findings::place(id, None))]);
    let gone = project_gone(f.no_longer_found).then(|| {
        let since = f
            .no_longer_found_at
            .map(|at| [own(", since "), Part::At(at)]);
        let said = std::iter::once(own("deleted"));
        said.chain(since.into_iter().flatten()).collect()
    });
    let labels = ["Project", ""].into_iter();
    let mut out: Vec<Row> = (labels.zip(project.into_iter().chain(gone)))
        .map(|(label, said)| row(label, said))
        .collect();
    out.extend(f.tool.clone().map(|tool| row("Tool", vec![own(tool)])));
    out
}

/// What stands after the evidence: the rule (a published rule's is named in the evidence, once),
/// how sure it is and the technique.
pub fn found_by(f: &v1::Finding) -> Vec<Row> {
    use v1::evidence::Body;
    let r = f.finding.clone().unwrap_or_default();
    let body = f.evidence.as_ref().and_then(|e| e.body.as_ref());
    let published = matches!(body, Some(Body::PublishedRuleMatched(_)));
    let rule = r.rule.filter(|_| !published);
    let sure = r.confidence.map(crate::overview::words::<v1::Level>);
    let technique = f.technique_text.as_deref();
    [
        rule.map(|rule| row("Rule", vec![Part::Name(Name::of(&rule))])),
        sure.map(|sure| row("Confidence", vec![own(sure)])),
        technique.map(|t| row("ATT&CK", vec![quoted(t)])),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// What the finding rests on, by its kind; nothing for a kind this build does not shape.
pub fn evidence(f: &v1::Finding) -> Vec<Block> {
    use v1::evidence::Body;
    let (mut rows, headed) = match f.evidence.as_ref().and_then(|e| e.body.as_ref()) {
        Some(Body::PlaceChanged(p)) => (place(f, p), Vec::new()),
        Some(Body::ChangedInPlace(p)) => (changed_in_place(p), Vec::new()),
        Some(Body::IndicatorMatched(p)) => (indicator(p), Vec::new()),
        Some(Body::DetachedProcess(p)) => (process(p), Vec::new()),
        Some(Body::VulnerablePackage(p)) => (package(f, p), Vec::new()),
        Some(Body::PublishedRuleMatched(p)) => (published(p), matches(p)),
        Some(Body::VerdictGiven(v)) => {
            let about = row("About rule", vec![Part::Name(Name::of(&v.rule))]);
            (vec![about], events(&v.events).collect())
        }
        // The name or identifier as the directory gives it, and the lists it is in, by their
        // names in the directory.
        Some(Body::AccountChanged(a)) => {
            let mut rows = vec![row("Entry", vec![Part::Said(Said::given(&a.entry_text))])];
            if !a.lists.is_empty() {
                rows.push(row("Administrators", vec![own(a.lists.join(", "))]));
            }
            (rows, Vec::new())
        }
        None => Default::default(),
    };
    rows.extend(source_said(f));
    let first = (!rows.is_empty()).then(|| Block {
        rows,
        ..Default::default()
    });
    first.into_iter().chain(headed).collect()
}

/// What the finding's source said (`Finding.value_text`), as data, cut as it is printed; `None`
/// when the rows of the evidence say every word of it.
fn source_said(f: &v1::Finding) -> Option<Row> {
    use v1::evidence::Body;
    let value = f.value_text.as_deref()?;
    let said = Said::of(&crate::contract::unescape(value));
    let same = |text: &Option<String>| {
        (text.as_deref()).is_some_and(|t| Said::given(t).bare() == said.bare())
    };
    let set_out = match f.evidence.as_ref().and_then(|e| e.body.as_ref()) {
        Some(Body::ChangedInPlace(p)) => same(&p.became_text),
        Some(Body::IndicatorMatched(p)) => same(&p.indicators_text),
        Some(Body::VulnerablePackage(p)) => value == package_value(p),
        Some(Body::PublishedRuleMatched(p)) => p.rule.as_ref().is_some_and(|r| {
            let by = r.author_text.as_ref().map(|a| format!(", by {a}"));
            value == format!("{}{}", r.title_text, by.unwrap_or_default())
        }),
        _ => false,
    };
    (!set_out).then(|| row("Source said", vec![Part::Said(said)]))
}

/// The value of a finding whose package, releases and records are these, by the one writer of it
/// (`vulnerabilities::package_value`); empty with no package. The contract escapes each character
/// on its own (`contract::escape`), so the parts as given make the value as given.
fn package_value(p: &v1::VulnerablePackage) -> String {
    let Some(package) = &p.package_text else {
        return String::new();
    };
    let records: Vec<_> = (p.records.iter())
        .map(|r| crate::vulnerabilities::RecordSaid {
            id: &r.id_text,
            source: &r.source,
            summary: r.summary_text.as_deref(),
            fixed: &r.fixed_text,
        })
        .collect();
    let releases: std::collections::BTreeSet<&str> =
        p.releases.iter().map(|r| r.version_text.as_str()).collect();
    let releases: Vec<&str> = releases.into_iter().collect();
    crate::vulnerabilities::package_value(package, &releases, &records)
}

/// The reason the latest occurrence of a watched place could not be read, as its `not_read`
/// journal entry gives it.
fn unread(f: &v1::Finding) -> Option<&str> {
    let latest = f.rests_on.last()?;
    f.rests_on
        .iter()
        .rev()
        .take_while(|b| b.run_id == latest.run_id)
        .find(|b| b.entry == "not_read")
        .and_then(|b| b.new_value_text.as_deref())
}

/// How the store holds a tie between a startup item and its program, before the time of its
/// journal entry: never whether the program is there now. A value this build does not know is
/// `retracted`, as the schema says.
fn tie_said(state: i32) -> &'static str {
    match v1::TieState::try_from(state) {
        Ok(v1::TieState::InForce) => "held since the reading of ",
        Ok(v1::TieState::SetAside) => "set aside, not read again, by the reading of ",
        _ => "held until the reading of ",
    }
}

/// A watched place: what happened to it, and when; why it could not be read; how it is watched;
/// the other side of each tie; who signed it before and after; the places read for the first time.
fn place(f: &v1::Finding, p: &v1::PlaceChanged) -> Vec<Row> {
    let change = v1::Change::try_from(p.change).unwrap_or(v1::Change::Unspecified);
    let not_read = change == v1::Change::NotRead;
    let tone = if not_read { Tone::Bad } else { Tone::Plain };
    let mut out = vec![row(
        "Change",
        vec![
            Part::Own(change_said(p.change).into(), tone),
            own(", "),
            Part::At(f.last_seen_at),
        ],
    )];
    if not_read {
        let why = unread(f).map_or(own("the store gives no reason"), |why| {
            Part::Said(Said::given(why))
        });
        out.push(row("Why", vec![why]));
    }
    // The finding's latest entry on whether a git hook may be run, when it says that it now may.
    let latest = |predicate: &str| {
        (f.rests_on.iter().rev()).find(|b| b.predicate.as_deref() == Some(predicate))
    };
    if let Some(b) = latest(crate::watched::EXECUTABLE).filter(|b| {
        b.entry == "changed" && b.new_value_text.as_deref() == Some(crate::watched::YES)
    }) {
        let said =
            "it became executable, as a hook has to be for Git to run it, from the reading of ";
        out.push(row("Executable", vec![own(said), Part::At(b.recorded_at)]));
    }
    // What the finding's two entries say of that reading, and nothing of the file since.
    if let Some(at) = p.read_as_before_at {
        let after = " read the content with the checksum it had before the first change of content this finding rests on";
        let said = vec![own("the reading of "), Part::At(at), own(after)];
        out.push(row("Read back", said));
    }
    if let Some(proxy) = &p.proxy {
        let kind = crate::proxies::kind_name(proxy.kind);
        out.extend(named("Service", &proxy.service_text));
        out.push(row("Kind", vec![own(kind)]));
        out.extend(named("Server", &proxy.server_text));
        out.extend((proxy.port).map(|n| row("Port", vec![own(n.to_string())])));
        out.extend(named("Address", &proxy.url_text));
    }
    if p.presence_only == Some(true) {
        out.push(row("Watched", vec![own(crate::watched::PRESENCE_ONLY)]));
    } else if p.attributes_only == Some(true) {
        out.push(row("Watched", vec![own(crate::watched::ATTRIBUTES_ONLY)]));
    } else if p.proxy.is_none() && matches!(change, v1::Change::New | v1::Change::Changed) {
        out.push(row("Content", vec![own("checksum only")]));
    }
    // The other side of each tie last, so no path reads as the core's words.
    let runs = p.runs.iter().map(|t| ("Runs", t));
    for (label, t) in runs.chain(p.started_by.iter().map(|t| ("Run by", t))) {
        let said = vec![
            own(tie_said(t.state)),
            Part::At(t.recorded_at),
            own(": "),
            name(&t.path_text),
        ];
        out.push(row(label, said));
        if let Some(signer) = &t.signed_by_text {
            out.push(row("Signer", vec![Part::Said(Said::given(signer))]));
        }
    }
    // The one statement of who signed a startup program: the latest entry's value before and its
    // value after, each with that entry's time and nothing of an earlier entry.
    if let Some(b) = latest("signed_by") {
        let mut label = "Signer";
        for (said, value) in [
            ("until the reading of ", &b.old_value_text),
            ("from the reading of ", &b.new_value_text),
        ] {
            if let Some(value) = value {
                let value = Part::Said(Said::given(value));
                let said = vec![own(said), Part::At(b.recorded_at), own(": "), value];
                out.push(row(label, said));
                label = "";
            }
        }
    }
    for b in f.rests_on.iter().filter(|b| b.entry == "place_first_read") {
        let place = (b.subject_text.as_deref())
            .map_or(own("not known"), |id| name(&findings::place(id, None)));
        let things = (b.new_value_text.as_deref())
            .and_then(|n| n.parse::<u64>().ok())
            .map(|n| count(n, "thing runs by itself", "things run by themselves"))
            .map(|n| own(format!(", {n}")));
        let said = std::iter::once(place).chain(things).collect();
        out.push(row("First read", said));
    }
    out
}

/// Installed software changed in place: what its seal or signer became, or its files and who
/// wrote them.
fn changed_in_place(p: &v1::ChangedInPlace) -> Vec<Row> {
    match (&p.became_text, &p.files) {
        (Some(became), _) => vec![row("Became", vec![Part::Said(Said::given(became))])],
        (None, Some(changed)) => {
            let mut out = files(changed);
            out.extend(written(p.written.as_ref()));
            out
        }
        (None, None) => vec![row("Files", vec![own("which ones changed is not known")])],
    }
}

/// How many files of an installed thing changed, with how many of each kind the entries leave
/// out when they do. No row of its own says how many are left out: an entry stands at the same
/// place and could be made to read like one.
pub(crate) fn counts_said(p: &v1::FilesChanged) -> String {
    let n = crate::overview::grouped;
    let counts: Vec<String> = [
        ("added", p.added, &p.added_paths),
        ("removed", p.removed, &p.removed_paths),
        ("changed", p.changed, &p.changed_paths),
    ]
    .into_iter()
    .map(|(word, total, paths)| {
        let listed = (paths.iter()).fold(0u64, |sum, x| sum.saturating_add(x.files));
        match total.saturating_sub(listed) {
            0 => format!("{} {word}", n(total)),
            left => format!("{} {word} ({} not listed)", n(total), n(left)),
        }
    })
    .collect();
    format!(
        "changed while the version stayed the same, since the reading before: {}",
        counts.join(", ")
    )
}

/// The files that changed: the counts, then every entry the message holds, the first of each kind
/// with the kind's label, a folder with a trailing `/` and its number of files.
fn files(p: &v1::FilesChanged) -> Vec<Row> {
    let mut out = vec![row("Files", vec![own(counts_said(p))])];
    for (label, paths) in [
        ("Added", &p.added_paths),
        ("Removed", &p.removed_paths),
        ("Changed", &p.changed_paths),
    ] {
        let labels = std::iter::once(label).chain(std::iter::repeat(""));
        out.extend(labels.zip(paths).map(|(label, x)| {
            let said = match x.folder {
                true => vec![
                    name(&format!("{}/", x.path_text)),
                    own(format!(" ({})", count(x.files, "file", "files"))),
                ],
                false => vec![name(&x.path_text)],
            };
            row(label, said)
        }));
    }
    out
}

/// Who the event log says created or renamed the files added and changed: the time asked and how
/// far back the log reached, with how many writers are not listed; each writer; then the files no
/// writer is named for. Absent, one row says it is not known, never that nobody wrote them.
fn written(w: Option<&v1::FilesWritten>) -> Vec<Row> {
    let Some(w) = w else {
        let said = own("who created or renamed them is not known");
        return vec![row("Written", vec![said])];
    };
    let n = crate::overview::grouped;
    let mut said = vec![own("by the event log since "), Part::At(w.since_at)];
    match w.log_from_at {
        None => said.push(own("; it held no file event")),
        Some(from) if from > w.since_at => {
            said.extend([own("; it reaches back only to "), Part::At(from)]);
        }
        Some(_) => {}
    }
    if w.writers_left_out > 0 {
        let left = count(w.writers_left_out, "writer", "writers");
        said.push(own(format!("; {left} not listed")));
    }
    let mut out = vec![row("Written", said)];
    for (i, writer) in w.writers.iter().enumerate() {
        let mut counts = format!("{} created or renamed", n(writer.created));
        if writer.moved_into_place > 0 {
            let moved = n(writer.moved_into_place);
            counts += &format!(", {moved} came with a folder it renamed into place");
        }
        let program = writer.program.clone().unwrap_or_default();
        let mut said = vec![own(counts + ": "), name(&program.executable_text)];
        let signed = signer(&program);
        if !signed.is_empty() {
            said.push(own(" ("));
            said.extend(signed);
            said.push(own(")"));
        }
        said.extend(writer.application_team.map(|own_team| match own_team {
            true => own(", the application's team"),
            false => own(", not the application's team"),
        }));
        out.push(row(if i == 0 { "By" } else { "" }, said));
    }
    let nobody: Vec<String> = [
        (w.from_outside, "came with a folder renamed in from outside"),
        (w.no_record, "no record names"),
    ]
    .into_iter()
    .filter(|(files, _)| *files > 0)
    .map(|(files, why)| format!("{} {why}", n(files)))
    .collect();
    if !nobody.is_empty() {
        out.push(row("No writer", vec![own(nobody.join(", "))]));
    }
    out
}

/// A match of the indicator list: the indicators, and the connection with the process that held
/// it.
fn indicator(p: &v1::IndicatorMatched) -> Vec<Row> {
    let matched = p.indicators_text.as_deref();
    let gone = own("not known: the entry that held it is gone");
    let matched = matched.map_or(gone, |m| Part::Said(Said::given(m)));
    let mut out = vec![row("Matched", vec![matched])];
    let port = p.port.map(|n| format!("port {n}"));
    let said: Vec<String> = port.into_iter().chain(p.transport.clone()).collect();
    if !said.is_empty() {
        out.push(row("Connection", vec![own(said.join(", "))]));
    }
    out.extend(p.process.iter().flat_map(process));
    out
}

/// A process a sample saw: its identity, its command line, its folder, the processes tied to it,
/// and its ancestor chain when the message holds one.
fn process(p: &v1::DetachedProcess) -> Vec<Row> {
    let mut said: Vec<Part> = Vec::new();
    if let Some(pid) = p.pid {
        said.push(own(format!("pid {pid}")));
    }
    if let Some(start) = p.start_micros {
        let started = if said.is_empty() {
            "started "
        } else {
            ", started "
        };
        said.extend([own(started), Part::At(start.div_euclid(1_000_000))]);
    }
    if said.is_empty() {
        said.push(own("not known"));
    }
    let mut out = vec![row("Process", said)];
    if !p.args_text.is_empty() {
        out.push(row("Command", vec![Part::Args(p.args_text.clone())]));
    }
    out.extend(named("Folder", &p.working_directory_text));
    for (label, l, led) in [
        ("Parent", &p.parent, ""),
        ("Session", &p.session_leader, "led by "),
        ("Group", &p.process_group_leader, "led by "),
    ] {
        let Some(l) = l else { continue };
        let mut said = vec![own(format!("{led}pid {}, ", l.pid))];
        match &l.signed_by_text {
            Some(signer) => said.extend([own("signed by "), Part::Said(Said::given(signer))]),
            None => said.push(own("signer not known")),
        }
        // Its path after the core's words, so a name cannot claim a signer.
        said.extend([own(": "), name(&l.executable_text)]);
        out.push(row(label, said));
    }
    out.extend(ancestors(&p.ancestors, p.ancestors_cause));
    out
}

/// The ancestor chain, nearest first, and why it ends where it ends. A chain ending at launchd is
/// never called whole: macOS gives a process whose parent has exited to launchd.
pub(crate) fn ancestors(chain: &[v1::ProgramStart], cause: Option<i32>) -> Vec<Row> {
    use v1::AncestorsCause as C;
    let mut said: Vec<Vec<Part>> = (chain.iter())
        .map(|a| {
            let process = a.process.as_ref();
            let pid = process.and_then(|p| p.pid);
            let mut parts: Vec<Part> = pid.map(|n| own(format!("pid {n}: "))).into_iter().collect();
            parts.push(process.map_or(own("not known"), |p| quoted(&p.executable_text)));
            if !a.args_text.is_empty() {
                parts.push(Part::Own(" · ".into(), Tone::Quiet));
                parts.push(Part::Args(a.args_text.clone()));
            }
            parts
        })
        .collect();
    said.extend(cause.map(|cause| {
        let why = match C::try_from(cause) {
            Ok(C::ReachedLaunchd) => "",
            Ok(C::ParentNotFound) => "no start line in the event log can be taken as the parent's",
            Ok(C::ProcessNotInLog) => "no start line for this process was found in the event log",
            Ok(C::ProcessAmbiguous) => "more than one start in the event log could be this process",
            Ok(C::NoEventLog) => "there is no event log",
            Ok(C::EventLogUnreadable) => "the event log could not be read",
            Ok(C::ChainTooLong) => "the chain is longer than is kept",
            Ok(C::EventLogNotReadInTime) => "the event log could not be read in time",
            _ => "not known why (a cause this build does not know)",
        };
        let said = match (why, chain.is_empty()) {
            ("", _) => "ends at launchd (macOS also gives orphans to launchd)".to_string(),
            (why, false) => format!("ends here: {why}"),
            (why, true) => format!("not shown: {why}"),
        };
        vec![Part::Own(said.into(), Tone::Quiet)]
    }));
    let labels = std::iter::once("Ancestors").chain(std::iter::repeat(""));
    (labels.zip(said))
        .map(|(label, parts)| row(label, parts))
        .collect()
}

/// Names of a list, with a comma between them.
fn listed<'a>(names: impl IntoIterator<Item = &'a String>) -> Vec<Part> {
    let names = names.into_iter().flat_map(|n| [own(", "), quoted(n)]);
    names.skip(1).collect()
}

/// A package a project depends on: what is new since an earlier answer, why it is no longer
/// found, the package and its releases, where they are declared when that is not the place the
/// finding names, each record, and the release each is fixed in.
fn package(f: &v1::Finding, p: &v1::VulnerablePackage) -> Vec<Row> {
    let mut out = Vec::new();
    let state = state_of(f);
    // Only while this finding waits for an answer of its own.
    if state == v1::FindingState::Open && !p.new_since_answer_text.is_empty() {
        let new = listed(&p.new_since_answer_text);
        out.push(row("New since you answered", new));
    }
    // Why it is no longer found, before the rest: what follows is then what the finding was about.
    if let Some(why) = p.no_longer_found {
        let mut said = vec![own(match v1::NoLongerFound::try_from(why) {
            Ok(v1::NoLongerFound::NotDeclared) => "the project's lockfiles no longer declare it",
            Ok(v1::NoLongerFound::ProjectGone) => "the project is no longer on this Mac",
            Ok(v1::NoLongerFound::NotNamed) => {
                "its project's lockfiles still declare it and this rule no longer finds it"
            }
            _ => "no longer found, for a reason this version does not know",
        })];
        if let Some(at) = p.no_longer_found_at {
            said.extend([own(", since "), Part::At(at)]);
        }
        let then = match p.package_text {
            Some(_) => "; what follows is what the finding was about then",
            None => "; nothing of what it was about then was kept",
        };
        said.push(Part::Own(then.into(), Tone::Quiet));
        let cleared = state == v1::FindingState::Cleared;
        out.push(row(if cleared { "Cleared" } else { "Now" }, said));
    }
    if let Some(name) = &p.package_text {
        let mut said = vec![quoted(name)];
        if !p.releases.is_empty() {
            said.push(own(" "));
            said.extend(listed(p.releases.iter().map(|r| &r.version_text)));
        }
        said.extend(p.ecosystem.as_ref().map(|eco| own(format!(" ({eco})"))));
        out.push(row("Package", said));
    }
    // Where each release is declared, said once: the finding already names its own place.
    for r in p.releases.iter().filter(|r| r.at_text != f.where_text) {
        let mut said = vec![name(&r.at_text)];
        if p.releases.len() > 1 {
            said = vec![name(&r.version_text), own(" at "), name(&r.at_text)];
        }
        out.push(row("Declared", said));
    }
    out.extend(p.records.iter().flat_map(record));
    out
}

/// One record that names a package: its id, label, source and other names, whether it is used in
/// attacks, its summary, and the release each release is fixed in.
fn record(r: &v1::PackageRecord) -> Vec<Row> {
    let label = match r.label.as_str() {
        "" => String::new(),
        label => format!(", {label}"),
    };
    let mut said = vec![
        quoted(&r.id_text),
        own(format!("{label}, from {}", r.source)),
    ];
    if !r.aliases_text.is_empty() {
        said.push(own("; also "));
        said.extend(listed(&r.aliases_text));
    }
    let mut out = vec![row("Record", said)];
    if r.exploited == Some(true) {
        let said = Part::Own("CISA lists it as used in attacks".into(), Tone::Bad);
        out.push(row("", vec![said]));
    }
    if let Some(summary) = &r.summary_text {
        out.push(row("", vec![Part::Said(Said::given(summary))]));
    }
    // Every fix the record names only when no release's first fix is known, as in an answer of a
    // core before 1.60.0, and never as the fix of a release, since one of them may be below it.
    if r.release_fixes.is_empty() && !r.fixed_text.is_empty() {
        out.push(row("Fixes named", listed(&r.fixed_text)));
    }
    // Each release with its own first fix, or that the record names none above it.
    let labels = std::iter::once("Fix").chain(std::iter::repeat(""));
    out.extend(labels.zip(&r.release_fixes).map(|(label, f)| {
        let release = name(&f.version_text);
        match &f.first_fixed_text {
            Some(fix) => Row {
                tone: Tone::Good,
                ..row(label, vec![name(fix), own(" for "), release])
            },
            None => row(label, vec![own("no fix named above "), release]),
        }
    }));
    out
}

/// A published rule: its own title with its name, its author, how its authors rate it, its set
/// and its file in the set, and how many times it matched.
fn published(p: &v1::PublishedRuleMatched) -> Vec<Row> {
    let rule = p.rule.clone().unwrap_or_default();
    let title = vec![
        quoted(&rule.title_text),
        own("  "),
        Part::Own(rule.name.into(), Tone::Quiet),
    ];
    let mut out = vec![row("Rule", title)];
    out.extend(named("Author", &rule.author_text));
    if let Ok(level) = v1::Level::try_from(rule.level)
        && !matches!(level, v1::Level::Unspecified | v1::Level::NotStated)
    {
        let level = crate::text::word::<v1::Level>(rule.level);
        out.push(row("Rated", vec![own(format!("{level} by its authors"))]));
    }
    let licence = (crate::sigma::SOURCES.iter())
        .find(|s| s.name == rule.source)
        .map_or(p.licence.as_str(), |s| s.licence_name);
    let set = format!("{}, under the {licence}", rule.set);
    out.push(row("Set", vec![own(set)]));
    if !rule.file.is_empty() {
        out.push(row("File", vec![Part::Name(Name::of(&rule.file))]));
    }
    let matched = match p.matches {
        Some(n) => format!("{} since it was raised", count(n, "time", "times")),
        None => "the store keeps no count of its matches".to_string(),
    };
    let mut matched = vec![own(matched)];
    // Of a sequence only the completion that raised the finding is shown, so this says when the
    // latest was.
    if p.occurrences.len() > 1
        && let Some(at) = p.events.get(apart(p.events.len())).and_then(happened_at)
    {
        matched.extend([own(", last "), Part::At(at)]);
    }
    out.push(row("Matched", matched));
    out
}

/// How many of the kept matches stand before the latest: one, the one that raised the finding, when
/// the message holds more than the latest, else none (`events::raised_first`).
fn apart(kept: usize) -> usize {
    usize::from(kept > crate::events::EVIDENCE)
}

/// What a published rule matched, as far as it is kept: for a rule over one event the events, the
/// one that raised the finding first and marked when the message holds it beside the latest, and
/// last how many more there are; for a sequence rule the completion that raised the finding, each
/// of its steps in order, and no later one, which the rule's row `Matched` counts.
fn matches(p: &v1::PublishedRuleMatched) -> Vec<Block> {
    const RAISED: &str = ", the one that raised the finding";
    let strong = |said: String| Part::Own(said.into(), Tone::Strong);
    let headed = |head: Vec<Part>, step: bool| Block {
        head,
        step,
        ..Default::default()
    };
    let kept = p.occurrences.len();
    let raising = match apart(kept) {
        0 => p.occurrences.last(),
        _ => p.occurrences.first(),
    };
    if let Some(o) = raising {
        let raised = if kept > 1 { RAISED } else { "" };
        let head = strong(format!("Completed sequence{raised}"));
        let n = o.steps.len();
        let steps = (1..).zip(&o.steps).map(|(k, step)| match &step.event {
            Some(e) => Block {
                step: true,
                ..event(&[e], &format!(", step {k} of {n}"))
            },
            None => {
                let gone = own(" · its line had left the log when the sequence was recorded");
                headed(vec![strong(format!("Step {k} of {n}")), gone], true)
            }
        });
        let head = headed(vec![head], false);
        return std::iter::once(head).chain(steps).collect();
    }
    let (first, latest) = p.events.split_at(apart(p.events.len()));
    let mut out: Vec<Block> = first.iter().map(|e| event(&[e], RAISED)).collect();
    out.extend(events(latest));
    let more = p.matches.unwrap_or_default();
    let more = more.saturating_sub(p.events.len() as u64);
    if more > 0 {
        let said = format!("… {} more, not kept", crate::overview::grouped(more));
        out.push(headed(vec![own(said)], false));
    }
    out
}

/// Who signed a process's program, as far as the event says; empty when it says nothing.
pub(crate) fn signer(p: &v1::Process) -> Vec<Part> {
    let mut out: Vec<Part> = p.signing_id_text.iter().map(|id| quoted(id)).collect();
    let comma = |out: &Vec<Part>| if out.is_empty() { "" } else { ", " };
    if let Some(team) = &p.team_id_text {
        out.extend([own(format!("{}team ", comma(&out))), name(team)]);
    }
    if p.platform_binary == Some(true) {
        out.push(own(format!("{}part of macOS", comma(&out))));
    }
    out
}

/// The pids and users of the processes of a group of program starts or file events, and their
/// parents' pids, each value said once in the order met: `pid 4242, user 501, parent pid 1` for one
/// event.
fn process_ids(group: &[&v1::Event]) -> Option<Row> {
    use v1::event::Body;
    let (mut pids, mut users, mut parents) = (Vec::new(), Vec::new(), Vec::new());
    for e in group {
        let (process, parent) = match &e.body {
            Some(Body::ProgramStart(p)) => (p.process.as_ref(), p.parent_pid),
            Some(Body::FileEvent(f)) => (f.instigator.as_ref(), None),
            _ => (None, None),
        };
        for (value, met) in [
            (process.and_then(|p| p.pid), &mut pids),
            (process.and_then(|p| p.user_id), &mut users),
            (parent, &mut parents),
        ] {
            met.extend(value.filter(|v| !met.contains(v)));
        }
    }
    let said: Vec<String> = [("pid", pids), ("user", users), ("parent pid", parents)]
        .into_iter()
        .filter(|(_, values)| !values.is_empty())
        .map(|(what, values)| {
            let plural = if values.len() > 1 { "s" } else { "" };
            let values: Vec<String> = values.iter().map(i64::to_string).collect();
            format!("{what}{plural} {}", values.join(", "))
        })
        .collect();
    (!said.is_empty()).then(|| row("Process", vec![own(said.join(", "))]))
}

/// An event with what differs between two runs of the same thing cleared: when it happened, and
/// the ids of its processes (pids, pid versions, start times, the parent, the responsible
/// process and the process group).
fn without_ids(e: &v1::Event) -> v1::Event {
    use v1::event::Body;
    let clear = |p: &mut v1::Process| {
        (
            p.pid,
            p.pid_version,
            p.started_at,
            p.started_nanos,
            p.instance,
        ) = (None, None, None, None, None);
    };
    let mut e = e.clone();
    match &mut e.body {
        Some(Body::ProgramStart(p)) => {
            (p.happened_at, p.happened_nanos) = (None, None);
            (p.parent_pid, p.parent, p.responsible, p.process_group_id) = (None, None, None, None);
            p.process.as_mut().map(clear);
            p.instigator.as_mut().map(clear);
        }
        Some(Body::FileEvent(f)) => {
            (f.happened_at, f.happened_nanos) = (None, None);
            f.instigator.as_mut().map(clear);
        }
        Some(Body::SshSignIn(s)) => {
            (s.happened_at, s.happened_nanos) = (None, None);
            s.instigator.as_mut().map(clear);
        }
        Some(Body::Connection(c)) => {
            (c.happened_at, c.happened_nanos, c.local_port) = (None, None, None);
            c.process.as_mut().map(clear);
        }
        None => {}
    }
    e
}

/// The events of a finding in groups, each the events equal but for their times and process
/// ids, in the order the first of each was met. Every event is in exactly one group.
fn grouped(events: &[v1::Event]) -> Vec<Vec<&v1::Event>> {
    let mut keys: Vec<v1::Event> = Vec::new();
    let mut out: Vec<Vec<&v1::Event>> = Vec::new();
    for e in events {
        let key = without_ids(e);
        match keys.iter().position(|k| *k == key) {
            Some(i) => out[i].push(e),
            None => {
                keys.push(key);
                out.push(vec![e]);
            }
        }
    }
    out
}

/// The blocks of a finding's events, repeated events one block.
pub(crate) fn events(events: &[v1::Event]) -> impl Iterator<Item = Block> {
    grouped(events).into_iter().map(|group| event(&group, ""))
}

/// When an event happened, in seconds since the epoch, where the log says.
pub(crate) fn happened_at(e: &v1::Event) -> Option<i64> {
    use v1::event::Body;
    match e.body.as_ref()? {
        Body::ProgramStart(p) => p.happened_at,
        Body::FileEvent(f) => f.happened_at,
        Body::SshSignIn(s) => s.happened_at,
        Body::Connection(c) => c.happened_at,
    }
}

/// A group of events equal but for their times and process ids, as one block: what they are and
/// when, with how many times and the first and the last when there are more than one, then the
/// fields of the first and the process ids of all of them. `mark` follows what they are.
pub(crate) fn event(group: &[&v1::Event], mark: &str) -> Block {
    use v1::event::Body;
    let times = group.iter().filter_map(|e| happened_at(e));
    let when = match (group.len(), times.clone().min(), times.max()) {
        (1, Some(at), _) => vec![Part::At(at)],
        (1, None, _) => vec![own("time not known")],
        (n, Some(first), Some(last)) => vec![
            own(format!("{n} times, first ")),
            Part::At(first),
            own(", last "),
            Part::At(last),
        ],
        (n, _, _) => vec![own(format!("{n} times, time not known"))],
    };
    let ids = process_ids(group);
    let (what, rows) = match group.first().and_then(|e| e.body.as_ref()) {
        Some(Body::ProgramStart(p)) => {
            let rows = program_start(p).into_iter().chain(ids).collect();
            ("Program start", rows)
        }
        Some(Body::FileEvent(e)) => match &e.launch_item {
            Some(item) => ("Set to start by itself", launch_item(item, &e.path_text)),
            None => ("File event", file_event(e).into_iter().chain(ids).collect()),
        },
        Some(Body::SshSignIn(e)) => ("Sign-in over SSH", ssh_sign_in(e)),
        Some(Body::Connection(e)) => ("Network connection", connection(e)),
        None => {
            return Block {
                head: vec![own("An event of a kind this build does not know.")],
                ..Default::default()
            };
        }
    };
    let what = Part::Own(format!("{what}{mark}").into(), Tone::Strong);
    Block {
        head: [what, own(" · ")].into_iter().chain(when).collect(),
        rows,
        ..Default::default()
    }
}

/// A program start: the program, its command line and what it ran, where, by whom, and who
/// signed it.
fn program_start(p: &v1::ProgramStart) -> Vec<Row> {
    let process = p.process.as_ref();
    let program = process.map_or(own("not known"), |p| name(&p.executable_text));
    let mut out = vec![row("Program", vec![program])];
    if !p.args_text.is_empty() {
        out.push(row("Command", vec![Part::Args(p.args_text.clone())]));
    }
    out.extend(named("Script", &p.script_text));
    out.extend(named("Folder", &p.working_directory_text));
    let by = p.instigator.as_ref().map(|by| &by.executable_text);
    out.extend(by.map(|by| row("Started by", vec![name(by)])));
    // The program macOS holds responsible, unless it is the one that started it.
    if p.responsible_program_text.as_ref() != by {
        out.extend(named("Responsible", &p.responsible_program_text));
    }
    out.extend(process.and_then(signer_row));
    out
}

fn signer_row(p: &v1::Process) -> Option<Row> {
    let said = signer(p);
    (!said.is_empty()).then(|| row("Signer", said))
}

/// A file event: the file, what was done to it and by which program.
fn file_event(e: &v1::FileEvent) -> Vec<Row> {
    let mut out = vec![row("File", vec![name(&e.path_text)])];
    let done = match v1::FileAction::try_from(e.action) {
        Ok(v1::FileAction::Create) => "created",
        Ok(v1::FileAction::Rename) => "renamed",
        Ok(v1::FileAction::Deleteextattr) => "extended attribute removed",
        Ok(v1::FileAction::GatekeeperUserOverride) => "Gatekeeper override",
        _ => "an action this build does not know",
    };
    out.push(row("Action", vec![own(done)]));
    match v1::FileAction::try_from(e.action) {
        Ok(v1::FileAction::Rename) => {
            let from = e.source_text.as_deref().map_or(own("not known"), name);
            out.push(row("From", vec![from]));
        }
        Ok(v1::FileAction::Deleteextattr) => out.extend(named("Attribute", &e.attribute_text)),
        _ => {}
    }
    if let Some(by) = &e.instigator {
        out.push(row("Program", vec![name(&by.executable_text)]));
        out.extend(signer_row(by));
    }
    out
}

/// An item added to what starts by itself: what it is, where, what it starts, and the app that
/// registered it, or, where macOS names none, the program that asked. The program that asked is
/// otherwise a service of macOS.
fn launch_item(i: &v1::LaunchItem, path: &str) -> Vec<Row> {
    use v1::LaunchItemType as T;
    let what = match T::try_from(i.r#type) {
        Ok(T::App) => "an app opened at login",
        Ok(T::UserItem | T::LoginItem) => "an item opened at login",
        Ok(T::Agent) => "a background helper that runs while you are logged in (an agent)",
        Ok(T::Daemon) => "a background helper that runs for the whole Mac (a daemon)",
        _ => "something that starts by itself",
    };
    let mut out = vec![row("What", vec![own(what)]), row("Where", vec![name(path)])];
    out.extend(named("Starts", &i.program_text));
    if let Some(by) = i.app.as_ref().or(i.instigator.as_ref()) {
        out.push(row("Added by", vec![name(&by.executable_text)]));
        out.extend(named("Signed by", &by.team_id_text));
    }
    out
}

/// A sign-in over SSH: how it ended, the account or the name asked for, and where from.
fn ssh_sign_in(s: &v1::SshSignIn) -> Vec<Row> {
    use v1::SshSignInResult as R;
    let what = match R::try_from(s.result) {
        _ if s.accepted => "accepted",
        Ok(R::LoginExceedMaxtries) => "refused: too many attempts",
        Ok(R::LoginRootDenied) => "refused: root may not sign in this way",
        Ok(R::AuthFailNone) => "refused: nothing was given to prove who it was",
        Ok(R::AuthFailPasswd) => "refused: the password was not accepted",
        Ok(R::AuthFailKbdint) => "refused: what was typed was not accepted",
        Ok(R::AuthFailPubkey) => "refused: the key was not accepted",
        Ok(R::AuthFailHostbased) => "refused: the other computer was not accepted",
        Ok(R::AuthFailGssapi) => "refused: the Kerberos sign-in was not accepted",
        Ok(R::InvalidUser) => "refused: no account has this name",
        _ => "refused",
    };
    let label = if s.accepted { "Account" } else { "Name given" };
    let mut out = vec![row("What", vec![own(what)])];
    out.extend(named(label, &s.account_text));
    out.extend(named("From", &s.source_address_text));
    out
}

/// A connection: which way it went, the other side, the program and its command line.
fn connection(c: &v1::Connection) -> Vec<Row> {
    let what = match v1::ConnectionDirection::try_from(c.direction) {
        Ok(v1::ConnectionDirection::In) => "came in",
        Ok(v1::ConnectionDirection::Out) => "went out",
        _ => "not known which way it went",
    };
    let mut out = vec![
        row("What", vec![own(what)]),
        row("Address", vec![name(&c.remote_address_text)]),
        row("Port", vec![own(c.remote_port.to_string())]),
    ];
    out.extend(named("Name", &c.remote_name_text));
    let program = c.process.as_ref().map(|p| &p.executable_text);
    if let Some(program) = program.filter(|p| !p.is_empty()) {
        out.push(row("Program", vec![name(program)]));
    }
    if !c.args_text.is_empty() {
        out.push(row("Command", vec![Part::Args(c.args_text.clone())]));
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use v1::evidence::Body;

    /// A value with each part seen for what it is: the core's words as they are, what came from
    /// outside in `<>`, a command line in `[]` and a time after `@`.
    pub(crate) fn seen(parts: &[Part]) -> String {
        (parts.iter())
            .map(|p| match p {
                Part::Own(text, _) => text.to_string(),
                Part::Name(n) | Part::Quoted(n) => format!("<{}>", n.bare()),
                Part::Said(t) => format!("<{}>", t.bare()),
                Part::Args(args) => format!("[{}]", args.join("|")),
                Part::At(at) => format!("@{at}"),
            })
            .collect()
    }

    /// The rows of these blocks, each with its label.
    fn rows_of(blocks: &[Block]) -> Vec<(&'static str, String)> {
        let rows = blocks.iter().flat_map(|b| &b.rows);
        rows.map(|r| (r.label, seen(&r.parts))).collect()
    }

    /// The values of the rows of `f` under `label`.
    fn under(f: &v1::Finding, label: &str) -> Vec<String> {
        let rows = rows_of(&evidence(f)).into_iter();
        rows.filter(|(l, _)| *l == label).map(|(_, v)| v).collect()
    }

    /// A finding whose evidence is `body`, resting on `rests_on`.
    fn finding(body: Body, rests_on: Vec<v1::JournalEntry>) -> v1::Finding {
        v1::Finding {
            evidence: Some(v1::Evidence { body: Some(body) }),
            rests_on,
            ..Default::default()
        }
    }

    /// A journal entry of the reading `run`, written at `at`: `entry` about `predicate`, from
    /// `old` to `new`.
    fn entry(
        (run, at): (&str, i64),
        entry: &str,
        predicate: &str,
        old: &str,
        new: &str,
    ) -> v1::JournalEntry {
        v1::JournalEntry {
            run_id: run.to_string(),
            recorded_at: at,
            entry: entry.to_string(),
            predicate: Some(predicate.to_string()),
            old_value_text: Some(old.to_string()),
            new_value_text: Some(new.to_string()),
            ..Default::default()
        }
    }

    fn place_of(change: v1::Change) -> Body {
        Body::PlaceChanged(v1::PlaceChanged {
            change: change as i32,
            ..Default::default()
        })
    }

    fn s(all: &[&str]) -> Vec<String> {
        all.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn a_place_not_read_says_why_by_the_latest_reading_s_own_entry() {
        // Why a place could not be read is what the latest reading wrote of it, never what an
        // earlier one wrote, nor another entry of the latest.
        let f = finding(
            place_of(v1::Change::NotRead),
            vec![
                entry(
                    ("run-1", 1),
                    "not_read",
                    "has_content",
                    "",
                    "an earlier reason",
                ),
                entry(
                    ("run-2", 2),
                    "not_read",
                    "has_content",
                    "",
                    "the latest reason",
                ),
                entry(("run-2", 2), "changed", "has_content", "", "a change"),
            ],
        );
        assert_eq!(under(&f, "Why"), ["<the latest reason>"]);
    }

    #[test]
    fn a_finding_with_two_signer_entries_says_the_latest_entry_s_two_values_with_its_time_and_nothing_of_the_first()
     {
        let f = finding(
            place_of(v1::Change::Changed),
            vec![
                entry(
                    ("run-1", 1),
                    "changed",
                    "signed_by",
                    "apple",
                    "first signer",
                ),
                // The mark the core made where it cut a secret stays its own.
                entry(
                    ("run-2", 2),
                    "changed",
                    "signed_by",
                    "second before",
                    "second after \\cut{gitleaks:github-pat 40}",
                ),
            ],
        );
        let rows = rows_of(&evidence(&f));
        let at = rows.iter().position(|(l, _)| *l == "Signer").unwrap();
        assert_eq!(
            rows[at..],
            [
                (
                    "Signer",
                    "until the reading of @2: <second before>".to_string()
                ),
                (
                    "",
                    "from the reading of @2: <second after \\cut{gitleaks:github-pat 40}>"
                        .to_string()
                ),
            ]
        );
        // The same of a hook: it became executable only when the latest entry says so.
        let hook = |latest| {
            let of = |run, new| entry((run, 2), "changed", crate::watched::EXECUTABLE, "", new);
            let earlier = of("run-1", crate::watched::YES);
            let f = finding(
                place_of(v1::Change::Changed),
                vec![earlier, of("run-2", latest)],
            );
            under(&f, "Executable").len()
        };
        assert_eq!(hook(crate::watched::YES), 1);
        assert_eq!(hook(crate::watched::NO), 0);
    }

    #[test]
    fn what_a_source_said_has_a_row_only_where_no_other_row_says_it() {
        let with = |body: Option<Body>, value: &str| {
            let f = v1::Finding {
                evidence: body.map(|body| v1::Evidence { body: Some(body) }),
                value_text: Some(value.to_string()),
                ..Default::default()
            };
            under(&f, "Source said")
        };
        let none = Vec::<String>::new();
        let became = Body::ChangedInPlace(v1::ChangedInPlace {
            became_text: Some("does not verify".to_string()),
            ..Default::default()
        });
        let matched = Body::IndicatorMatched(v1::IndicatorMatched {
            indicators_text: Some("[url:value = 'x']".to_string()),
            ..Default::default()
        });
        assert_eq!(with(Some(became.clone()), "does not verify"), none);
        assert_eq!(with(Some(matched), "[url:value = 'x']"), none);
        let rule = Body::PublishedRuleMatched(v1::PublishedRuleMatched {
            rule: Some(v1::Rule {
                title_text: "Invented rule".to_string(),
                author_text: Some("A, B".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert_eq!(with(Some(rule.clone()), "Invented rule, by A, B"), none);
        assert_eq!(with(Some(rule), "Invented rule"), ["<Invented rule>"]);
        // A verdict's finding names the rule judged by its id alone, so its title has a row.
        let verdict = Body::VerdictGiven(v1::VerdictGiven::default());
        assert_eq!(with(Some(verdict), "Invented rule"), ["<Invented rule>"]);
        // Anything it does not say, as of a rule this build does not have, has its own.
        assert_eq!(with(Some(became), "another word"), ["<another word>"]);
        assert_eq!(with(None, "the one thing kept"), ["<the one thing kept>"]);
    }

    #[test]
    fn files_whose_list_is_not_known_are_said_so_and_each_writer_has_its_signer_and_counts() {
        let changed = |files, written| {
            finding(
                Body::ChangedInPlace(v1::ChangedInPlace {
                    became_text: None,
                    files,
                    written,
                }),
                vec![entry(("run-1", 1), "changed", "has_digest", "aa11", "bb22")],
            )
        };
        let unknown = changed(None, None);
        assert_eq!(under(&unknown, "Files").len(), 1);
        let program = v1::Process {
            executable_text: "/usr/local/bin/tool".to_string(),
            team_id_text: Some("ABCDE12345".to_string()),
            ..Default::default()
        };
        let known = changed(
            Some(v1::FilesChanged {
                added: 13,
                ..Default::default()
            }),
            Some(v1::FilesWritten {
                writers: vec![v1::Writer {
                    program: Some(program),
                    created: 12,
                    ..Default::default()
                }],
                no_record: 1,
                since_at: 5,
                log_from_at: Some(7),
                ..Default::default()
            }),
        );
        assert_eq!(
            under(&known, "Written"),
            ["by the event log since @5; it reaches back only to @7"]
        );
        assert_eq!(
            under(&known, "By"),
            ["12 created or renamed: </usr/local/bin/tool> (team <ABCDE12345>)"]
        );
        assert_eq!(under(&known, "No writer"), ["1 no record names"]);
        // Writers left out of the list, and files that came with a renamed folder, are said.
        let with = |writers_left_out, moved_into_place| {
            changed(
                Some(v1::FilesChanged::default()),
                Some(v1::FilesWritten {
                    writers: vec![v1::Writer {
                        created: 12,
                        moved_into_place,
                        ..Default::default()
                    }],
                    writers_left_out,
                    ..Default::default()
                }),
            )
        };
        let plain = with(0, 0);
        assert_ne!(under(&with(2, 0), "Written"), under(&plain, "Written"));
        assert_ne!(under(&with(0, 3), "By"), under(&plain, "By"));
    }

    #[test]
    fn an_item_set_to_start_by_itself_names_the_app_that_added_it_and_not_the_service_that_asked() {
        let process = |path: &str| {
            Some(v1::Process {
                executable_text: path.into(),
                ..Default::default()
            })
        };
        let mut item = v1::LaunchItem {
            r#type: v1::LaunchItemType::App as i32,
            instigator: process("/invented/service"),
            app: process("/invented/app"),
            ..Default::default()
        };
        let added_by = |item: &v1::LaunchItem| {
            let e = v1::Event {
                body: Some(v1::event::Body::FileEvent(v1::FileEvent {
                    path_text: "/Applications/Invented.app".into(),
                    instigator: process("/invented/daemon"),
                    launch_item: Some(item.clone()),
                    ..Default::default()
                })),
            };
            rows_of(&[event(&[&e], "")])[1..].to_vec()
        };
        let app = |by: &str| {
            [
                ("Where", "</Applications/Invented.app>".to_string()),
                ("Added by", format!("<{by}>")),
            ]
        };
        assert_eq!(added_by(&item), app("/invented/app"));
        item.app = None;
        assert_eq!(added_by(&item), app("/invented/service"));
    }

    #[test]
    fn a_sign_in_and_a_connection_say_how_they_ended_and_the_other_side() {
        let of = |body| rows_of(&[event(&[&v1::Event { body: Some(body) }], "")]);
        let sign_in = of(v1::event::Body::SshSignIn(v1::SshSignIn {
            result: v1::SshSignInResult::InvalidUser as i32,
            account_text: Some("invented".into()),
            source_address_text: Some("192.0.2.10".into()),
            ..Default::default()
        }));
        let row = |label, value: &str| (label, value.to_string());
        assert_eq!(
            sign_in,
            [
                row("What", "refused: no account has this name"),
                row("Name given", "<invented>"),
                row("From", "<192.0.2.10>"),
            ]
        );
        // Whether it was accepted is a field of its own, and the result never says otherwise.
        let accepted = of(v1::event::Body::SshSignIn(v1::SshSignIn {
            accepted: true,
            result: v1::SshSignInResult::InvalidUser as i32,
            ..Default::default()
        }));
        assert_eq!(accepted, [row("What", "accepted")]);
        let connection = of(v1::event::Body::Connection(v1::Connection {
            direction: v1::ConnectionDirection::Out as i32,
            remote_address_text: "192.0.2.11".into(),
            remote_port: 443,
            args_text: s(&["tool", "a b"]),
            ..Default::default()
        }));
        assert_eq!(
            connection,
            [
                row("What", "went out"),
                row("Address", "<192.0.2.11>"),
                row("Port", "443"),
                row("Command", "[tool|a b]"),
            ]
        );
    }

    #[test]
    fn a_package_s_value_has_a_row_of_its_own_unless_its_records_say_every_word_of_it() {
        // A value that names what the evidence does not, such as a record it no longer holds,
        // stays.
        let (a, b) = ("an invented flaw", "GitHub Advisory Database");
        let value =
            format!("left-pad 1.0.0; GHSA-a from {b}: {a} (fixed in 1.0.1); GHSA-b from {b}");
        let record = |id: &str, summary: Option<&str>, fixed: &[&str]| v1::PackageRecord {
            id_text: id.to_string(),
            source: b.to_string(),
            label: "high".to_string(),
            summary_text: summary.map(str::to_string),
            fixed_text: s(fixed),
            ..Default::default()
        };
        let (first, second) = (
            record("GHSA-a", Some(a), &["1.0.1"]),
            record("GHSA-b", None, &[]),
        );
        for (records, beside) in [
            (vec![first.clone(), second], 0),
            (vec![first], 1),
            (vec![], 1),
        ] {
            let mut f = finding(
                Body::VulnerablePackage(v1::VulnerablePackage {
                    package_text: Some("left-pad".to_string()),
                    ecosystem: Some("npm".to_string()),
                    releases: vec![v1::PackageRelease {
                        version_text: "1.0.0".to_string(),
                        ..Default::default()
                    }],
                    records: records.clone(),
                    ..Default::default()
                }),
                Vec::new(),
            );
            f.value_text = Some(value.clone());
            assert_eq!(under(&f, "Source said").len(), beside);
            assert_eq!(under(&f, "Record").len(), records.len());
            assert_eq!(under(&f, "Package"), ["<left-pad> <1.0.0> (npm)"]);
        }
    }

    #[test]
    fn a_record_says_its_other_names_that_it_is_used_in_attacks_and_each_release_s_own_fix() {
        // The record names 6.0.7 and 7.1.0; the project declares 7.0.6, whose first fix is 7.1.0,
        // and 8.0.0, above which it names none. 6.0.7 is never shown as a fix of either.
        let fix = |v: &str, fix: Option<&str>| v1::ReleaseFix {
            version_text: v.to_string(),
            first_fixed_text: fix.map(str::to_string),
        };
        let mut r = v1::PackageRecord {
            id_text: "GHSA-a".to_string(),
            aliases_text: s(&["CVE-2099-0001", "CVE-2099-0002"]),
            source: "GitHub Advisory Database".to_string(),
            label: "high".to_string(),
            exploited: Some(true),
            fixed_text: s(&["6.0.7", "7.1.0"]),
            release_fixes: vec![fix("7.0.6", Some("7.1.0")), fix("8.0.0", None)],
            ..Default::default()
        };
        let of = |r: &v1::PackageRecord| -> Vec<(&'static str, String)> {
            let rows = record(r).into_iter();
            rows.map(|r| (r.label, seen(&r.parts))).collect()
        };
        let row = |label, value: &str| (label, value.to_string());
        assert_eq!(
            of(&r),
            [
                row(
                    "Record",
                    "<GHSA-a>, high, from GitHub Advisory Database; also <CVE-2099-0001>, <CVE-2099-0002>"
                ),
                row("", "CISA lists it as used in attacks"),
                row("Fix", "<7.1.0> for <7.0.6>"),
                row("", "no fix named above <8.0.0>"),
            ]
        );
        // No release's first fix known: every fix the record names, never as a release's.
        r.release_fixes.clear();
        assert_eq!(of(&r)[2..], [row("Fixes named", "<6.0.7>, <7.1.0>")]);
        r.fixed_text.clear();
        assert_eq!(of(&r).len(), 2);
    }

    #[test]
    fn a_release_is_said_declared_only_where_the_finding_does_not_name_the_place_already() {
        let release = |v: &str, at: &str| v1::PackageRelease {
            version_text: v.to_string(),
            at_text: at.to_string(),
        };
        let mut f = finding(
            Body::VulnerablePackage(v1::VulnerablePackage {
                releases: vec![release("1.0.0", "~/cart"), release("2.0.0", "~/shop")],
                ..Default::default()
            }),
            Vec::new(),
        );
        f.where_text = "~/cart".to_string();
        assert_eq!(under(&f, "Declared"), ["<2.0.0> at <~/shop>"]);
    }

    #[test]
    fn a_published_rule_says_its_authors_level_only_when_they_state_one() {
        let rated = |level: v1::Level| {
            let rule = v1::Rule {
                level: level as i32,
                ..Default::default()
            };
            let matched = v1::PublishedRuleMatched {
                rule: Some(rule),
                ..Default::default()
            };
            under(
                &finding(Body::PublishedRuleMatched(matched), Vec::new()),
                "Rated",
            )
        };
        assert_eq!(rated(v1::Level::High), ["high by its authors"]);
        assert!(rated(v1::Level::NotStated).is_empty());
    }

    #[test]
    fn the_rule_that_found_it_is_named_beside_the_evidence_unless_the_evidence_names_it() {
        let labels = |body: Body| {
            let mut f = finding(body, Vec::new());
            f.finding = Some(v1::FindingRef {
                rule: Some("invented.rule".to_string()),
                confidence: Some(v1::Level::Low as i32),
                ..Default::default()
            });
            let rows = found_by(&f).into_iter();
            rows.map(|r| (r.label, seen(&r.parts))).collect::<Vec<_>>()
        };
        let (rule, sure) = (
            ("Rule", "<invented.rule>".to_string()),
            ("Confidence", "low".to_string()),
        );
        assert_eq!(labels(place_of(v1::Change::New)), [rule, sure.clone()]);
        let published = Body::PublishedRuleMatched(v1::PublishedRuleMatched::default());
        assert_eq!(labels(published), [sure]);
    }

    #[test]
    fn a_sequence_s_finding_shows_the_completion_that_raised_it_and_says_when_the_latest_was() {
        let start = |at: i64| v1::Event {
            body: Some(v1::event::Body::ProgramStart(v1::ProgramStart {
                happened_at: Some(at),
                ..Default::default()
            })),
        };
        // Completions as the message gives them, each of two steps, its last at the time given.
        let of = |times: &[i64], matches: u64| {
            let step = |at: i64| v1::OccurrenceStep {
                event: Some(start(at)),
                gone: false,
            };
            let occurrences = times.iter().map(|at| v1::Occurrence {
                steps: vec![step(at - 1), step(*at)],
            });
            let matched = v1::PublishedRuleMatched {
                matches: Some(matches),
                events: times.iter().map(|at| start(*at)).collect(),
                occurrences: occurrences.collect(),
                ..Default::default()
            };
            let f = finding(Body::PublishedRuleMatched(matched), Vec::new());
            let heads = evidence(&f).iter().skip(1).map(|b| seen(&b.head)).collect();
            (heads, under(&f, "Matched").remove(0))
        };
        let shown = |raised: &str, at: i64| -> Vec<String> {
            vec![
                format!("Completed sequence{raised}"),
                format!("Program start, step 1 of 2 · @{}", at - 1),
                format!("Program start, step 2 of 2 · @{at}"),
            ]
        };
        let raised = ", the one that raised the finding";
        // More than the latest are kept: the one that raised it is the first.
        assert_eq!(
            of(&[10, 90, 80, 70, 60, 50], 9),
            (
                shown(raised, 10),
                "9 times since it was raised, last @90".to_string()
            )
        );
        // No more than the latest, newest first: it is the last.
        assert_eq!(
            of(&[30, 20, 10], 3),
            (
                shown(raised, 10),
                "3 times since it was raised, last @30".to_string()
            )
        );
        assert_eq!(
            of(&[10], 1),
            (shown("", 10), "1 time since it was raised".to_string())
        );
    }

    #[test]
    fn the_responsible_program_has_a_row_only_when_another_program_started_it() {
        let labels = |responsible: &str| -> Vec<&'static str> {
            let rows = program_start(&v1::ProgramStart {
                instigator: Some(v1::Process {
                    executable_text: "/opt/tools/agent".to_string(),
                    ..Default::default()
                }),
                responsible_program_text: Some(responsible.to_string()),
                ..Default::default()
            });
            rows[1..].iter().map(|r| r.label).collect()
        };
        assert_eq!(labels("/opt/tools/agent"), ["Started by"]);
        assert_eq!(labels("/opt/tools/other"), ["Started by", "Responsible"]);
    }
}
