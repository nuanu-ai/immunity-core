//! The text for a person of `immunity history`, rendered from the `History` message alone for a
//! screen (`screen.rs`).
//!
//! Text from the event log lives in `_text` fields (already escaped one to one by
//! `escaped::whole`) and is rendered through `Name`, `finding_text::command_line`,
//! `finding_text::event_lines`, and `Screen`, never raw and never at column 0.

use crate::contract::v1;
use crate::figures::count;
use crate::finding_text::{ancestors_cause_said, command_line, event_lines, signer};
use crate::overview::grouped;
use crate::screen::{self, BOLD, DIM, PLAIN, Screen, Style, YELLOW};
use crate::secrets::Name;

const LABEL: usize = 10;
const BESIDE: usize = 24;
const TREE_LIMIT_NOTE: &str =
    "The tree may be larger than shown: a process started without a recorded start is not seen.";

fn head(s: &Screen, text: &str) -> String {
    format!("  {}", s.paint(BOLD, text))
}

fn field(s: &Screen, indent: usize, label: &str, parts: &[(&str, Style)]) -> Vec<String> {
    s.field(indent, LABEL, BESIDE, indent + 2, label, parts)
}

fn empty_said(reason: i32) -> &'static str {
    use v1::HistoryEmpty as E;
    match E::try_from(reason) {
        Ok(E::NoEventLog) => {
            "No process history: the event level is not installed or is paused with no log"
        }
        Ok(E::LogBeginsAfter) => "No process history: the event log begins after that time",
        Ok(E::ProcessNotInLog) => {
            "No process history: no start of this process is in the event log"
        }
        Ok(E::ProcessAmbiguous) => {
            "No process history: one process could not be established in the event log"
        }
        Ok(E::NotReadInTime) => "No process history: the event log could not be read in time",
        _ => "No process history: not read for a reason this version does not know",
    }
}

fn cut_said(cut: i32) -> &'static str {
    use v1::HistoryCut as C;
    match C::try_from(cut) {
        Ok(C::Limit) => {
            "cut at the limit of this answer; pass --after with continue_after to read on"
        }
        Ok(C::TimeLimit) => {
            "cut at the reading time limit; pass --after with continue_after to read on"
        }
        _ => "cut before the end of the segment; pass --after with continue_after to read on",
    }
}

fn not_whole_said(reason: i32) -> &'static str {
    use v1::HistoryNotWhole as N;
    match N::try_from(reason) {
        Ok(N::ProgramStartsLost) => "program starts were lost",
        Ok(N::FileEventsLost) => "file events were lost",
        Ok(N::LinesNotRead) => "lines in the event log could not be read",
        Ok(N::LogBeginsAfterStart) => "the event log begins after this process started",
        Ok(N::CollectorRestarted) => "stopped at a restart of the collector",
        Ok(N::EarlierImagesNotKnown) => "earlier images of this process are not known",
        Ok(N::MembershipNotKnown) => "some events could not be placed in or outside the tree",
        Ok(N::FileEventsNotCollected) => "the collector is not established to record file events",
        Ok(N::LogFilesRemoved) => "log files were removed inside what was read",
        _ => "not whole for a reason this version does not know",
    }
}

fn process_image_lines(
    s: &Screen,
    img: &v1::ProgramStart,
    index: usize,
    total: usize,
    now: i64,
) -> Vec<String> {
    let mut out = Vec::new();
    let when = img
        .happened_at
        .map_or("time not known".to_string(), |at| s.time(at, now));
    if total > 1 {
        let title = format!("Image {} of {total}", index + 1);
        out.extend(s.parts_line(4, &[(&title, BOLD), (" · ", PLAIN), (&when, DIM)]));
    }
    let indent = if total > 1 { 6 } else { 4 };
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
    if total == 1 {
        ids.push(format!("logged {when}"));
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
        return screen::joined(&out);
    }

    let (mut starts, mut files, mut other) = (0u64, 0u64, 0u64);
    for e in &m.events {
        match &e.body {
            Some(v1::event::Body::ProgramStart(_)) => starts += 1,
            Some(v1::event::Body::FileEvent(_)) => files += 1,
            None => other += 1,
        }
    }
    let mut headline = match (starts, files, other) {
        (0, 0, 0) if m.after.is_some() => "No further events of this process tree".to_string(),
        (0, 0, 0) => "No descendant starts or file events recorded for this process".to_string(),
        _ => {
            let mut parts = Vec::new();
            if starts > 0 {
                parts.push(count(starts, "descendant start", "descendant starts"));
            }
            if files > 0 {
                parts.push(count(files, "file event", "file events"));
            }
            if other > 0 {
                parts.push(format!("{} other events", grouped(other)));
            }
            let joined = match parts.as_slice() {
                [one] => one.clone(),
                [a, b] => format!("{a} and {b}"),
                [a, b, c] => format!("{a}, {b} and {c}"),
                _ => String::new(),
            };
            if m.after.is_some() {
                format!("{joined} after the place given")
            } else {
                joined
            }
        }
    };
    if m.cut.is_some() {
        headline.push_str(" (more left)");
    }
    out.extend(screen.headline(&headline, BOLD, None));

    if !m.process.is_empty() {
        out.push(String::new());
        out.push(head(screen, "Process"));
        let total = m.process.len();
        for (i, img) in m.process.iter().enumerate() {
            if i > 0 {
                out.push(String::new());
            }
            out.extend(process_image_lines(screen, img, i, total, m.answered_at));
        }
    }

    if !m.ancestors.is_empty() || m.ancestors_cause.is_some() {
        out.push(String::new());
        out.push(head(screen, "Ancestors"));
        let mut label = "Ancestors";
        for a in &m.ancestors {
            let proc = a.process.as_ref();
            let pid_prefix = proc
                .and_then(|pr| pr.pid)
                .map_or(String::new(), |pid| format!("pid {pid}: "));
            let exe = proc.map_or("not known".to_string(), |pr| {
                Name::given(&pr.executable_text).quoted()
            });
            let cmd = (!a.args_text.is_empty()).then(|| command_line(&a.args_text));
            let mut parts: Vec<(&str, Style)> = Vec::new();
            if !pid_prefix.is_empty() {
                parts.push((&pid_prefix, PLAIN));
            }
            parts.push((&exe, PLAIN));
            if let Some(cmd) = &cmd {
                parts.push((" · ", DIM));
                parts.push((cmd, PLAIN));
            }
            out.extend(field(screen, 4, label, &parts));
            label = "";
        }
        if let Some(cause) = m.ancestors_cause {
            let said = ancestors_cause_said(cause, !m.ancestors.is_empty());
            out.extend(field(screen, 4, label, &[(&said, DIM)]));
        }
    }

    if !m.events.is_empty() {
        out.push(String::new());
        out.push(head(screen, "Events"));
        for event in &m.events {
            out.push(String::new());
            out.extend(event_lines(screen, &[event], m.answered_at, ""));
        }
    }

    out.push(String::new());
    if let Some(cut) = m.cut {
        out.extend(screen.labelled(2, LABEL, "Cut", cut_said(cut), YELLOW, None, 0));
    }
    if let Some(place) = &m.continue_after {
        out.extend(screen.labelled(2, LABEL, "Continue", place, PLAIN, None, 0));
    }
    if m.not_whole.is_empty() {
        out.extend(screen.labelled(2, LABEL, "Whole", "yes", PLAIN, None, 0));
    } else {
        let reasons: Vec<&str> = m.not_whole.iter().map(|&r| not_whole_said(r)).collect();
        out.extend(screen.labelled(2, LABEL, "Not whole", &reasons.join("; "), YELLOW, None, 0));
    }
    out.extend(screen.labelled(2, LABEL, "Note", TREE_LIMIT_NOTE, PLAIN, None, 0));

    screen::joined(&out)
}
