//! The text for a person of `immunity history`, rendered from the `History` message alone for a
//! screen (`screen.rs`).
//!
//! Text from the event log lives in `_text` fields (already escaped one to one by
//! `escaped::whole`) and is rendered through `Name`, `finding_text::command_line`,
//! `finding_text::ancestors_lines`, `finding_text::event_lines`, and `Screen`, never raw and never
//! at column 0.

use crate::contract::v1;
use crate::finding_text::{ancestors_lines, command_line, event_lines, signer};
use crate::overview::grouped;
use crate::screen::{self, BOLD, DIM, PLAIN, Screen, Style, YELLOW};
use crate::secrets::Name;

const LABEL: usize = 10;
const BESIDE: usize = 24;
const FORK_LIMIT_NOTE: &str = "A copy of a process made by fork that never starts a program has no line in the event log, and what it wrote is not listed.";

fn head(s: &Screen, text: &str) -> String {
    format!("  {}", s.paint(BOLD, text))
}

fn field(s: &Screen, indent: usize, label: &str, parts: &[(&str, Style)]) -> Vec<String> {
    s.field(indent, LABEL, BESIDE, indent + 2, label, parts)
}

fn empty_said(reason: i32) -> &'static str {
    use v1::HistoryEmpty as E;
    match E::try_from(reason) {
        Ok(E::NoEventLog) => "No history: the event level is not installed or has no log folder",
        Ok(E::LogBeginsAfter) => "No process history: the event log begins after that time",
        Ok(E::ProcessNotInLog) => {
            "No process history: no start of this process is in the event log"
        }
        Ok(E::ProcessAmbiguous) => {
            "No process history: one process could not be established in the event log"
        }
        Ok(E::NotReadInTime) => "No history: the event log could not be read in time",
        Ok(E::PathNotInLog) => "No file event about this path is in the event log",
        _ => "No history: not read for a reason this version does not know",
    }
}

const ASK_DESCENDANT: &str =
    "; ask for the history of a listed descendant by its instance to read more of its tree";

/// Why the answer was cut, with the advice to ask for a descendant only when one is listed with
/// its instance.
fn cut_said(cut: i32, descendant_listed: bool) -> String {
    use v1::HistoryCut as C;
    let said = match C::try_from(cut) {
        Ok(C::Limit) => "cut at the limit of this answer",
        Ok(C::TimeLimit) => "cut at the reading time limit",
        _ => "cut before the end of the log",
    };
    match descendant_listed {
        true => format!("{said}{ASK_DESCENDANT}"),
        false => said.to_string(),
    }
}

/// The instance of the process that did a file event, by which its history is asked for.
fn actor_of(e: &v1::Event) -> Option<&str> {
    match &e.body {
        Some(v1::event::Body::FileEvent(f)) => f.instigator.as_ref()?.instance.as_deref(),
        _ => None,
    }
}

/// The instance of a listed descendant's start, by which its own history is asked for.
fn instance_of(e: &v1::Event) -> Option<&str> {
    match &e.body {
        Some(v1::event::Body::ProgramStart(p)) => p.process.as_ref()?.instance.as_deref(),
        _ => None,
    }
}

fn gap_said(reason: i32) -> &'static str {
    use v1::HistoryGap as G;
    match G::try_from(reason) {
        Ok(G::ProgramStartsLost) => "program starts were lost",
        Ok(G::FileEventsLost) => "file events were lost",
        Ok(G::LinesNotRead) => "lines in the event log could not be read",
        Ok(G::LogBeginsAfterStart) => {
            "the event log begins after this process started, or a start time is not known"
        }
        Ok(G::CollectorRestarted) => "the collector restarted",
        Ok(G::EarlierImagesNotKnown) => "earlier images of this process are not known",
        Ok(G::MembershipNotKnown) => "some events could not be placed in or outside the tree",
        Ok(G::FileEventsNotCollected) => {
            "the collector is not established to record every kind of file event"
        }
        Ok(G::LogFilesRemoved) => "log files were removed inside what was read",
        _ => "a gap for a reason this version does not know",
    }
}

fn gaps_lines(s: &Screen, m: &v1::History) -> Vec<String> {
    if m.gaps.is_empty() {
        return Vec::new();
    }
    let reasons: Vec<&str> = m.gaps.iter().map(|&r| gap_said(r)).collect();
    s.labelled(2, LABEL, "Gaps", &reasons.join("; "), YELLOW, None, 0)
}

fn process_image_lines(s: &Screen, img: &v1::ProgramStart, index: usize, now: i64) -> Vec<String> {
    let mut out = Vec::new();
    let when = img
        .happened_at
        .map_or("time not known".to_string(), |at| s.time(at, now));
    let title = format!("Image {}", index + 1);
    out.extend(s.parts_line(4, &[(&title, BOLD), (" · ", PLAIN), (&when, DIM)]));
    let indent = 6;
    let proc = img.process.as_ref();
    let exe = proc.map_or("not known".to_string(), |p| {
        Name::given(&p.executable_text).bare()
    });
    out.extend(field(s, indent, "Program", &[(&exe, PLAIN)]));
    if !img.args_text.is_empty() {
        out.extend(field(
            s,
            indent,
            "Command",
            &[(&command_line(&img.args_text), PLAIN)],
        ));
    }
    if let Some(script) = &img.script_text {
        out.extend(field(
            s,
            indent,
            "Script",
            &[(&Name::given(script).bare(), PLAIN)],
        ));
    }
    if let Some(folder) = &img.working_directory_text {
        out.extend(field(
            s,
            indent,
            "Folder",
            &[(&Name::given(folder).bare(), PLAIN)],
        ));
    }
    if let Some(signed) = proc.and_then(signer) {
        out.extend(field(s, indent, "Signer", &[(&signed, PLAIN)]));
    }
    let mut ids = Vec::new();
    if let Some(pid) = proc.and_then(|p| p.pid) {
        ids.push(format!("pid {pid}"));
    }
    if let Some(uid) = proc.and_then(|p| p.user_id) {
        ids.push(format!("user {uid}"));
    }
    if let Some(ppid) = img.parent_pid {
        ids.push(format!("parent pid {ppid}"));
    }
    if !ids.is_empty() {
        out.extend(field(s, indent, "Process", &[(&ids.join(", "), PLAIN)]));
    }
    out
}

/// Renders `History` as plain text for a person.
pub fn history(m: &v1::History, screen: &Screen) -> String {
    let mut out: Vec<String> = Vec::new();
    if let Some(empty) = m.empty_reason {
        out.extend(screen.headline(empty_said(empty), BOLD, None));
        out.extend(gaps_lines(screen, m));
        return screen::joined(&out);
    }

    // An answer about a process always gives its image.
    let by_path = m.process.is_empty();
    let title = if by_path {
        "File history"
    } else {
        "Process history"
    };
    out.extend(screen.headline(title, BOLD, None));
    let listed = |starts: bool| {
        let n = (m.events.iter())
            .filter(|e| matches!(e.body, Some(v1::event::Body::ProgramStart(_))) == starts)
            .count();
        grouped(n as u64)
    };
    if !by_path {
        out.extend(field(
            screen,
            2,
            "Listed",
            &[(&format!("descendant starts: {}", listed(true)), PLAIN)],
        ));
    }
    out.extend(field(
        screen,
        2,
        if by_path { "Listed" } else { "" },
        &[(&format!("file events: {}", listed(false)), PLAIN)],
    ));

    if !m.process.is_empty() {
        out.push(String::new());
        out.push(head(screen, "Process"));
        for (i, img) in m.process.iter().enumerate() {
            out.extend(process_image_lines(screen, img, i, m.answered_at));
        }
    }

    if !m.ancestors.is_empty() || m.ancestors_cause.is_some() {
        out.push(String::new());
        out.push(head(screen, "Ancestors"));
        out.extend(ancestors_lines(screen, &m.ancestors, m.ancestors_cause));
    }

    if !m.events.is_empty() {
        out.push(String::new());
        out.push(head(screen, "Events"));
        for event in &m.events {
            out.push(String::new());
            let asked_by = if by_path { actor_of } else { instance_of };
            let mark = asked_by(event).map_or(String::new(), |w| format!(", instance {w}"));
            out.extend(event_lines(screen, &[event], m.answered_at, &mark));
        }
    }

    out.push(String::new());
    if let Some(cut) = m.cut {
        let listed = m.events.iter().any(|e| instance_of(e).is_some());
        let mut said = cut_said(cut, listed);
        if by_path {
            said += "; earlier events may be left out";
        }
        out.extend(screen.labelled(2, LABEL, "Cut", &said, YELLOW, None, 0));
    }
    out.extend(gaps_lines(screen, m));
    if !by_path {
        out.extend(screen.labelled(2, LABEL, "Note", FORK_LIMIT_NOTE, PLAIN, None, 0));
    }

    screen::joined(&out)
}
