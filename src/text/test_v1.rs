//! Shared `v1::*` test builders and terminal assertion helpers for the text-renderer unit tests
//! (`after_run`, `answers_text`, `finding_text`, `lists`).

use crate::contract::v1;
use crate::screen::{self, Screen, visible};

/// When the invented answers in text tests were made.
pub const NOW: i64 = 1_794_807_960;

/// Text from a source made to break out: a style, a title sequence, a C1 control, a bidi
/// override, a zero-width space, line breaks, and lines shaped like Immunity Core's own.
pub const HOSTILE: &str =
    "x\u{1b}[31my\u{1b}]0;t\u{7}\u{9b}2J\u{202e}\u{200b}\n✓ Nothing needs a look\n→ immunity run";

/// A secret cut out, as the contract marks it.
pub const MARK: &str = r"\cut{immunity:flag-value 18}";

/// Text as the contract carries it from a source: escaped one to one.
pub fn src(s: &str) -> String {
    crate::escaped::whole(s)
}

/// The numbers of a text in their order, so that a test holds what is counted and leaves the words
/// around it free. A thousands separator parts a number in two.
pub fn numbers(text: &str) -> Vec<u64> {
    text.split(|c: char| !c.is_ascii_digit())
        .filter_map(|digits| digits.parse().ok())
        .collect()
}

/// Every screen a text is checked on: a pipe, and terminals of widths 20, 40, 80, and 120,
/// with and without colour.
pub fn screens() -> Vec<Screen> {
    let mut out = vec![Screen::pipe()];
    for width in [20, 40, 80, 120] {
        out.push(Screen::terminal(width, true));
        out.push(Screen::terminal(width, false));
    }
    out
}

/// Every line of `text` with this module's style sequences stripped.
pub fn visible_lines(text: &str) -> Vec<String> {
    text.lines().map(visible).collect()
}

/// Asserts that no hidden character reaches the screen raw, no escape byte is written without
/// colour, and every escape sequence is a style of `screen.rs`'s own that closes on its line.
pub fn assert_styles_own(text: &str, colour: bool, ctx: &str) {
    for c in text.chars() {
        assert!(
            c == '\n' || c == '\u{1b}' || !crate::icu::hidden(c),
            "{ctx}: {c:?} reached the screen in {text:?}"
        );
    }
    if !colour {
        assert!(
            !text.contains('\u{1b}'),
            "{ctx}: unexpected ESC in {text:?}"
        );
    }
    let own = |seq: &str| {
        seq.strip_prefix("\u{1b}[")
            .and_then(|s| s.strip_suffix('m'))
            .is_some_and(|codes| {
                codes
                    .split(';')
                    .all(|c| ["0", "1", "2", "31", "32", "33", "36"].contains(&c))
            })
    };
    for line in text.lines() {
        let mut opened = 0i32;
        let mut rest = line;
        while let Some(at) = rest.find('\u{1b}') {
            let after = &rest[at..];
            let end = after
                .find('m')
                .unwrap_or_else(|| panic!("{ctx}: unclosed ESC in {line:?}"));
            let seq = &after[..=end];
            assert!(own(seq), "{ctx}: foreign style {seq:?} in {line:?}");
            opened += if seq == "\u{1b}[0m" { -1 } else { 1 };
            rest = &after[end + 1..];
        }
        assert_eq!(opened, 0, "{ctx}: unbalanced style in {line:?}");
    }
}

/// Asserts that every visible line of `text` fits in `width` columns unless `allow` permits it.
pub fn assert_lines_fit(text: &str, width: usize, allow: impl Fn(&str) -> bool, ctx: &str) {
    for line in text.lines().map(visible) {
        assert!(
            screen::columns(&line) <= width || allow(&line),
            "{ctx} at {width}: {line:?}\n{text}"
        );
    }
}

// ---- Findings ----

pub fn finding_ref(
    id: &str,
    rule: Option<&str>,
    state: v1::FindingState,
    severity: Option<v1::Level>,
    urgent: bool,
) -> v1::FindingRef {
    v1::FindingRef {
        id: id.into(),
        rule: rule.map(str::to_string),
        state: state as i32,
        severity: severity.map(|l| l as i32),
        urgent,
        ..Default::default()
    }
}

pub fn open_finding(id: &str, rule: &str, severity: v1::Level, urgent: bool) -> v1::FindingRef {
    v1::FindingRef {
        about_text: "component:checkout:machine:example-host/dev/shop/npm/ansi-regex".into(),
        confidence: Some(v1::Level::High as i32),
        ..finding_ref(
            id,
            Some(rule),
            v1::FindingState::Open,
            Some(severity),
            urgent,
        )
    }
}

// ---- Rules, processes, events, matches ----

pub fn rule(id: &str, title: impl Into<String>, level: v1::Level) -> v1::Rule {
    v1::Rule {
        name: format!("sigma:{id}"),
        file: format!("macos/{id}.yml"),
        id_text: id.into(),
        title_text: title.into(),
        level: level as i32,
        source: "sigma".into(),
        set: "SigmaHQ's rule set".into(),
        ..Default::default()
    }
}

pub fn process(exe: impl Into<String>) -> v1::Process {
    v1::Process {
        executable_text: exe.into(),
        ..Default::default()
    }
}

pub fn program_start(at: Option<i64>, process: v1::Process, args: Vec<String>) -> v1::Event {
    v1::Event {
        body: Some(v1::event::Body::ProgramStart(v1::ProgramStart {
            happened_at: at,
            process: Some(process),
            args_text: args,
            ..Default::default()
        })),
    }
}

pub fn rule_match(r: &v1::Rule, at: i64, exe: &str, args: Vec<String>) -> v1::RuleMatch {
    v1::RuleMatch {
        position: format!("20261116T04-330625740-{at}"),
        rule: Some(r.clone()),
        event: Some(program_start(Some(at), process(src(exe)), args)),
        raised: v1::Raised::BelowHigh as i32,
        ..Default::default()
    }
}

pub fn unevaluated(reason: i32, starts: Option<u64>) -> v1::Unevaluated {
    v1::Unevaluated {
        reason,
        starts,
        ..Default::default()
    }
}

// ---- Entities, facts, coverage, Known ----

pub fn entity(id: impl Into<String>, kind: &str) -> v1::Entity {
    v1::Entity {
        id_text: id.into(),
        r#type: kind.into(),
        parts_total: None,
    }
}

pub fn fact(subject: &str, predicate: &str, object: impl Into<String>) -> v1::Fact {
    v1::Fact {
        subject_text: subject.into(),
        predicate: predicate.into(),
        object_text: object.into(),
        assertions: Vec::new(),
    }
}

pub fn declared_fact(subject: &str, predicate: &str, object: &str, source_ref: &str) -> v1::Fact {
    v1::Fact {
        assertions: vec![v1::Assertion {
            basis: v1::Basis::Declared as i32,
            source_ref_text: source_ref.into(),
            ..Default::default()
        }],
        ..fact(subject, predicate, object)
    }
}

pub fn lack(what: &str, name: Option<&str>) -> v1::Lack {
    v1::Lack {
        what: what.into(),
        name_text: name.map(str::to_string),
    }
}

pub fn reading(kind: &str, completeness: v1::Completeness, reason: Option<&str>) -> v1::Coverage {
    v1::Coverage {
        reader: "lockfiles".into(),
        kind: kind.into(),
        scope_text: "checkout:machine:example-host/dev/shop".into(),
        completeness: completeness as i32,
        reason_text: reason.map(str::to_string),
        cause: (completeness != v1::Completeness::Full).then_some(v1::Cause::NoReader as i32),
        observed_at: Some(1_794_800_000),
        ..Default::default()
    }
}

pub fn asked_coverage(question: v1::Question, reason: &str) -> v1::Coverage {
    v1::Coverage {
        reader: crate::known::RULE_READER.into(),
        kind: crate::known::unread_kind(question).into(),
        scope_text: "machine:example-host".into(),
        completeness: v1::Completeness::None as i32,
        reason_text: Some(reason.into()),
        cause: Some(v1::Cause::NotGiven as i32),
        observed_at: None,
        ..Default::default()
    }
}

pub fn known_project(asked: &str, presence: v1::Presence, thing: bool) -> v1::Known {
    v1::Known {
        format: 1,
        asked_text: asked.into(),
        answered_at: NOW,
        presence: presence as i32,
        thing: thing.then(|| entity("checkout:machine:example-host/dev/shop", "checkout")),
        question: v1::Question::Project as i32,
        latest_run_at: Some(1_794_800_000),
        coverage: vec![reading(
            "lockfile dependencies",
            v1::Completeness::Full,
            None,
        )],
        ..Default::default()
    }
}

// ---- Packages & vulnerabilities ----

pub fn release(version: impl Into<String>, at: impl Into<String>) -> v1::PackageRelease {
    v1::PackageRelease {
        version_text: version.into(),
        at_text: at.into(),
    }
}

pub fn pkg_record(
    id: impl Into<String>,
    label: impl Into<String>,
    source: &str,
    exploited: Option<bool>,
    fixed: &[&str],
) -> v1::PackageRecord {
    v1::PackageRecord {
        id_text: id.into(),
        label: label.into(),
        source: source.into(),
        exploited,
        fixed_text: fixed.iter().map(|s| (*s).to_string()).collect(),
        ..Default::default()
    }
}

pub fn affected_pkg(
    project: impl Into<String>,
    pkg: impl Into<String>,
    eco: &str,
    releases: Vec<v1::PackageRelease>,
    record: v1::PackageRecord,
) -> v1::AffectedPackage {
    v1::AffectedPackage {
        project_text: project.into(),
        ecosystem: eco.into(),
        package_text: pkg.into(),
        releases,
        record: Some(record),
        ..Default::default()
    }
}

pub fn unread_place(
    project: impl Into<String>,
    eco: &str,
    lockfiles: &str,
    why: Option<&str>,
) -> v1::UnreadPlace {
    v1::UnreadPlace {
        project_text: project.into(),
        ecosystem: eco.into(),
        lockfiles: lockfiles.into(),
        why_text: why.map(str::to_string),
    }
}

pub fn place_answer(
    project: impl Into<String>,
    eco: &str,
    answer: Option<v1::PackageAnswer>,
) -> v1::PlaceAnswer {
    v1::PlaceAnswer {
        project_text: project.into(),
        ecosystem: eco.into(),
        answer: answer.map(|a| a as i32),
        ..Default::default()
    }
}
