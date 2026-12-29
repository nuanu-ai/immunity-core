//! The text for a person of `immunity run`, `immunity on`, `immunity off` and `immunity
//! sample`, rendered from the command's message alone for a screen (`screen.rs`), in the layout
//! `overview.rs` set for `immunity status`: the answer first, in one line; then what needs the
//! person; then context, one labelled line each; last, the next command after `→`.
//!
//! `immunity run` answers with the status the check left, read back from the store (`Status`), so
//! its text is made from that message too, by the status's own function (`overview::answer`): the
//! same headline by the status's own rule (`Status.headline`), the same findings and the same
//! faults, so a run is never calmer than `immunity status`. Its own are how long the check took,
//! how many findings it first saw, and on the first check that what it found is the baseline.
//!
//! Text from a source (a path, a name, what a source said of a failure) is escaped as it reaches
//! the screen, before it is measured, cut or styled (`screen.rs`), and is set in a column or
//! beside a label, where its place says it is data.

use crate::contract::v1;
use crate::escaped;
use crate::overview;
use crate::screen::{self, BOLD, DIM, PLAIN, RED, Screen, Style, YELLOW};
use crate::secrets::Name;
use std::io::{IsTerminal, Write};

/// A span of seconds as a person reads it: "12 s", "3 min 5 s", "2 h 10 min".
fn duration(seconds: i64) -> String {
    let s = seconds.max(0);
    match s {
        s if s < 60 => format!("{s} s"),
        s if s < 3600 => format!("{} min {} s", s / 60, s % 60),
        s => format!("{} h {} min", s / 3600, s % 3600 / 60),
    }
}

/// The fewest columns a value is given beside its label before it goes under it.
const VALUE_ROOM: usize = 12;

/// A labelled line as the status sets one, each part in its own style: the value beside the
/// label, or on a screen too narrow for that, under it and set in further, so a count is never
/// broken into pieces of a few columns.
fn beside(screen: &Screen, width: usize, label: &str, parts: &[(String, Style)]) -> Vec<String> {
    let parts: Vec<(&str, Style)> = parts.iter().map(|(t, st)| (t.as_str(), *st)).collect();
    screen.field(2, width, VALUE_ROOM, 7, label, &parts)
}

/// `immunity run` for a person, from the status the check left: the status's own text, with how
/// long the check took at the right and the run's own tail after the headline's words.
pub fn run(s: &v1::Status, screen: &Screen) -> String {
    if !s.store.as_ref().is_some_and(|f| f.exists) {
        return overview::status(s, screen, false);
    }
    let finished = s.last_finished_run.as_ref();
    let check = finished.and_then(|f| f.check.as_ref());
    let first = finished.is_some_and(|f| f.first_run);
    let took = check
        .and_then(|c| c.finished_at.map(|end| end - c.started_at))
        .map(|t| format!("took {}", duration(t)));
    // What this check raised: the findings first seen since it began, among those listed. The
    // message lists at most some of them and carries no count of those this check opened, so a
    // number of new findings is said only when every finding is listed, and never "none new": a
    // finding opened again keeps the day it was first seen.
    let look = s.needs_a_look.as_ref();
    let new = match (look, check) {
        (Some(n), Some(c)) => n
            .items
            .iter()
            .filter_map(|i| i.finding.as_ref())
            .filter(|l| l.first_seen_at >= c.started_at)
            .count() as u64,
        _ => 0,
    };
    let listed_whole = look.is_some_and(|n| n.items.len() as u64 >= n.total);
    // A run that finished after the latest full check is not one: on this build, a run given a
    // checkouts root other than the home folder (`store::FULL_CHECKS`).
    let full = s.this_mac.as_ref().and_then(|m| m.checked_at);
    let narrowed = check
        .and_then(|c| c.finished_at)
        .is_some_and(|end| full.is_none_or(|at| at < end));
    // The first run is the first check of this Mac only when it is a full check.
    let tail = if first && !narrowed {
        " · the first check of this Mac".to_string()
    } else if new > 0 && listed_whole {
        format!(" · {} new in this check", overview::grouped(new))
    } else {
        String::new()
    };
    // What the run adds of its own: that the first check is the baseline, and what it set aside.
    let mut own = Vec::new();
    if first {
        own.push(
            "What it found is kept as the baseline: a change from now on is a finding".to_string(),
        );
    }
    if narrowed {
        own.push(format!(
            "Not a full check: projects were looked for only in the folder given, {}",
            match full {
                Some(_) => "so this answer is as fresh as the latest full check",
                None => "and no full check has finished",
            }
        ));
    }
    if let Some(f) = finished.filter(|f| f.set_aside > 0) {
        own.push(format!(
            "{} set aside as no longer read by this version, not counted as removed",
            crate::figures::count(f.set_aside, "fact", "facts")
        ));
    }
    screen::joined(&overview::answer(s, screen, &tail, took, &own))
}

/// The dim line on standard error that says a check is running, while it runs: written only
/// when standard error is a terminal and the screen takes colour, and cleared when this goes.
pub struct Running(bool);

impl Running {
    pub fn start(screen: &Screen) -> Running {
        let on = Running::shown(screen, std::io::stderr().is_terminal());
        if on {
            let mut err = std::io::stderr();
            let _ = write!(err, "{}", screen.paint(DIM, "Checking this Mac…"));
            let _ = err.flush();
        }
        Running(on)
    }

    /// Whether the line is written: standard output a terminal in colour, and standard error a
    /// terminal too, so nothing of it reaches a pipe or a screen without colour.
    fn shown(screen: &Screen, stderr_terminal: bool) -> bool {
        screen.colour && stderr_terminal
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if self.0 {
            // Back to the start of the line, and the line cleared.
            let mut err = std::io::stderr();
            let _ = write!(err, "\r\u{1b}[2K");
            let _ = err.flush();
        }
    }
}

/// A home folder's path written `~` where a path starts with it, alone beside its label.
fn tilde(path: &str, home: Option<&str>) -> String {
    match home.and_then(|h| path.strip_prefix(h)) {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => {
            Name::given(&format!("~{rest}")).bare()
        }
        _ => Name::given(path).bare(),
    }
}

/// One step of what a command did: whether it is done, its label, its value and the value's
/// style.
type Step<'a> = (bool, &'a str, &'a str, Style);

/// Steps, each a line: the green mark before a step done, the label bold, the value beside it in a
/// column as wide as the widest label.
fn steps(screen: &Screen, out: &mut Vec<String>, list: &[Step]) {
    let width = list
        .iter()
        .map(|(_, label, ..)| screen::columns(label))
        .max()
        .unwrap_or(0);
    for (done, label, value, style) in list {
        out.extend(step(screen, width, *done, label, value, *style));
    }
}

/// A step's line, see `steps`.
fn step(
    screen: &Screen,
    width: usize,
    done: bool,
    label: &str,
    value: &str,
    style: Style,
) -> Vec<String> {
    // On a screen too narrow for a column of values beside the labels, or for a value that does
    // not fit beside its label, such as a path, the value goes under the label, set in further: a
    // path is never broken at a space inside it where it can be helped.
    let shown = screen::columns(&escaped::shown(value));
    let under = screen
        .fits()
        .is_some_and(|w| w < 4 + width + 3 + VALUE_ROOM || shown > w.saturating_sub(4 + width + 3));
    let mut lines = if under {
        let room = screen.fits().map(|w| w.saturating_sub(6));
        let mut lines: Vec<String> = screen::wrap(&escaped::shown(label), room)
            .iter()
            .map(|l| format!("    {}", screen.paint(BOLD, l)))
            .collect();
        for l in screen::wrap(&escaped::shown(value), room) {
            lines.push(format!("      {}", screen.paint(style, &l)));
        }
        lines
    } else {
        screen.labelled(4, width, label, value, style, None, 0)
    };
    if done && let Some(first) = lines.first_mut() {
        *first = format!("  {} {}", screen.step_done(), &first[4..]);
    }
    lines
}

/// That turning Immunity Core off was not recorded in the store, and why, from the closed set the
/// message gives it in; `None` when it was, or there was nothing to record.
fn not_recorded(m: &v1::Service) -> Option<String> {
    use v1::NotRecorded::*;
    let why = match v1::NotRecorded::try_from(m.not_recorded?) {
        Ok(NoStore) => "there is no store yet",
        Ok(StoreRefused) => {
            "the store was made by another build of Immunity Core or cannot be written"
        }
        Ok(Busy) => "a check held the store",
        _ => "the core does not say why",
    };
    Some(format!(
        "The store does not record that this turned Immunity Core off: {why}."
    ))
}

/// What became of the event collector's recording, as its own step line; `None` when absent
/// (an answer from a build before 1.64.0). Ticked only when the switch did what was asked or found
/// it done; a line says no more than the switch's answer: whether events arrive is the status's
/// to say.
fn recording_step(m: &v1::Service) -> Option<Step<'static>> {
    use v1::Recording::*;
    let code = v1::Recording::try_from(m.recording?).ok();
    Some(if m.installed {
        match code {
            // The switch confirms the collector's jobs are loaded, which is all it knows: with
            // no Full Disk Access for eslogger they are loaded and nothing is recorded.
            Some(Started) => (
                true,
                "Recording",
                "collector started (immunity status says whether it records)",
                PLAIN,
            ),
            Some(AlreadyRecording) => (
                true,
                "Recording",
                "collector already started (immunity status says whether it records)",
                PLAIN,
            ),
            Some(LeftPaused) => (
                false,
                "Recording",
                "left paused (paused with uninstall --keep-log)",
                PLAIN,
            ),
            Some(NoCollector) => (false, "Recording", "no event collector installed", PLAIN),
            Some(OlderCollector) => (
                false,
                "Recording",
                "untouched (collector installed before this version; reinstall to switch it)",
                YELLOW,
            ),
            Some(NotPermitted) => (
                false,
                "Recording",
                "untouched (another user of this Mac is the collector's reader)",
                YELLOW,
            ),
            Some(Busy) => (
                false,
                "Recording",
                "may not be running: the collector switch was busy (run immunity on again)",
                YELLOW,
            ),
            Some(Failed) => (
                false,
                "Recording",
                "may not be running: the collector switch failed (see scripts.err in the event log folder)",
                RED,
            ),
            _ => (
                false,
                "Recording",
                "not known whether it was turned on: the collector switch gave no answer that says (run immunity on again)",
                YELLOW,
            ),
        }
    } else {
        match code {
            Some(Stopped) => (
                true,
                "Recording",
                "stopped; the log is kept and old files are still cleaned up",
                PLAIN,
            ),
            Some(NothingRecording) => (false, "Recording", "nothing was recording", PLAIN),
            Some(NoCollector) => (false, "Recording", "no event collector installed", PLAIN),
            Some(OlderCollector) => (
                false,
                "Recording",
                "not stopped: the collector installed before this version has no switch (reinstall to add it, or pause with sudo /bin/sh scripts/event-level/uninstall --keep-log)",
                YELLOW,
            ),
            Some(NotPermitted) => (
                false,
                "Recording",
                "not stopped: this user of this Mac may not ask the collector (another user is its reader)",
                YELLOW,
            ),
            Some(Busy) => (
                false,
                "Recording",
                "may still be running: the collector switch was busy (run immunity off again)",
                YELLOW,
            ),
            Some(Failed) => (
                false,
                "Recording",
                "not known whether program starts are still recorded: the collector switch failed (see scripts.err in the event log folder; run immunity off again)",
                RED,
            ),
            _ => (
                false,
                "Recording",
                "not known whether it stopped: the collector switch gave no answer that says (run immunity off again)",
                YELLOW,
            ),
        }
    })
}

/// `immunity on` and `immunity off` for a person: what the command left, as steps,
/// each only as the message says it.
pub fn service(m: &v1::Service, screen: &Screen) -> String {
    // The home folder is where the job's property list is, `~/Library/LaunchAgents`.
    let home = m
        .plist_path_text
        .strip_suffix(&format!("/Library/LaunchAgents/{}.plist", m.label));
    let program = tilde(&m.program_path_text, home);
    let plist = tilde(&m.plist_path_text, home);
    let in_place = m.in_place == Some(true);
    let out = if m.installed {
        turned_on(m, screen, in_place, &program, &plist)
    } else if m.replaced {
        turned_off(m, screen, in_place, &program, &plist)
    } else {
        was_not_on(m, screen, &program, &plist)
    };
    screen::joined(&out)
}

/// The headline of `immunity on`, from whether launchd loaded the job and what became of its
/// watcher.
fn on_headline(m: &v1::Service, screen: &Screen) -> Vec<String> {
    // The calm mark only when a watcher was seen watching live; a watcher that started and
    // runs its first check is a plain success of turning on; one that never started is a
    // failure; unknown is never said as no.
    let live = crate::calm::calm(&crate::calm::Grounds {
        fresh: m.watching == Some(true),
        whole: m.loaded,
    });
    match (m.loaded, m.started, live) {
        (_, _, Some(leave)) => {
            let (said, style) = screen::calm(leave, "Immunity Core is on: watching");
            screen.headline(&said, style, None)
        }
        (true, Some(true), _) => screen.headline(
            "Immunity Core is on: started, the first check is running",
            BOLD,
            None,
        ),
        (true, Some(false), _) => screen.headline(
            "Immunity Core is on, but its watcher has not started: check the job and turn it on again",
            RED.bold(),
            None,
        ),
        (true, None, _) => screen.headline(
            "Immunity Core is on; whether its watcher started is not known",
            YELLOW.bold(),
            None,
        ),
        (false, ..) => screen.headline(
            "Immunity Core is on, but launchd has not loaded its login job",
            YELLOW.bold(),
            None,
        ),
    }
}

/// The lines of `immunity on`: the headline, the steps done, what was replaced and when checks run,
/// and the next command.
fn turned_on(
    m: &v1::Service,
    screen: &Screen,
    in_place: bool,
    program: &str,
    plist: &str,
) -> Vec<String> {
    let mut out = on_headline(m, screen);
    out.push(String::new());
    let core: Step = if in_place {
        (true, "Core run where it is", program, PLAIN)
    } else {
        (true, "Core in place", program, PLAIN)
    };
    let mut list = vec![core, (true, "Login job written", plist, PLAIN)];
    if m.loaded {
        list.push((true, "Loaded by launchd", &m.label, PLAIN));
        let note = m.watcher_note.as_deref().unwrap_or("");
        match (m.started, m.watching) {
            (_, Some(true)) => {
                list.push((true, "Started", "the watcher holds the store", PLAIN));
                list.push((true, "Watching", "live", PLAIN));
            }
            (Some(true), _) => {
                list.push((true, "Started", "the watcher holds the store", PLAIN));
                list.push((false, "Not watching yet", note, PLAIN));
            }
            (Some(false), _) => list.push((false, "Not started", note, RED)),
            (None, _) => list.push((false, "Started", "not known", YELLOW)),
        }
    } else {
        list.push((false, "Not loaded", &m.label, YELLOW));
    }
    if let Some(rec) = recording_step(m) {
        list.push(rec);
    }
    steps(screen, &mut out, &list);
    out.push(String::new());
    let mut said = Vec::new();
    if m.replaced {
        said.push("Immunity Core was on before, and this replaced its job.");
    }
    if in_place {
        said.push(
            "The core is run where the package put it, which only an administrator can change, so nothing was copied.",
        );
    }
    said.push(
        "The job is set to start a full check when the core starts and every hour after that.",
    );
    let not_started = m.loaded && m.started == Some(false);
    if not_started {
        said.push(
            "launchd loaded the job and no watcher took the store within 5 seconds. launchctl print gui/$(id -u)/ai.nuanu.immunity.core.watch shows the job's state and its last exit.",
        );
    }
    out.extend(screen.para(2, &said.join(" "), PLAIN));
    out.push(String::new());
    match (m.loaded, m.started, m.watching) {
        (true, _, Some(true)) => {
            out.push(screen.next("immunity status", "what has been read so far"));
        }
        (true, Some(true), _) => out.push(screen.next("immunity status", "when watching begins")),
        (true, None, _) => {
            out.push(screen.next("immunity status", "whether the watcher has started"));
        }
        _ => out.push(screen.next("immunity on", "registers the job again")),
    }
    out
}

/// The lines of `immunity off` when a login job was there: what was removed, what stays, and what
/// the store does not record.
fn turned_off(
    m: &v1::Service,
    screen: &Screen,
    in_place: bool,
    program: &str,
    plist: &str,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let (said, style) = screen::done("Immunity Core is off for this user of this Mac");
    out.extend(screen.headline(&said, style, None));
    out.push(String::new());
    let loaded: Step = if m.loaded {
        (false, "Still loaded", &m.label, YELLOW)
    } else {
        (true, "Job not loaded", &m.label, PLAIN)
    };
    // A core run where it is was not put there by `immunity on`, and stays.
    let core: Step = if in_place {
        (false, "Core stays at", program, PLAIN)
    } else {
        (true, "No installed core", program, PLAIN)
    };
    let mut list = vec![loaded, (true, "No property list", plist, PLAIN), core];
    if let Some(rec) = recording_step(m) {
        list.push(rec);
    }
    steps(screen, &mut out, &list);
    out.push(String::new());
    let kept = "The store was kept.";
    let said: Vec<String> = std::iter::once(kept.to_string())
        .chain(not_recorded(m))
        .collect();
    out.extend(screen.para(2, &said.join(" "), PLAIN));
    out.push(String::new());
    out.push(screen.next("immunity on", "turns it on again"));
    out
}

/// The lines of `immunity off` when there was no login job, by what became of the recording.
fn was_not_on(m: &v1::Service, screen: &Screen, program: &str, plist: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    // No login job was there to turn off. "Nothing was turned off" is said only when the
    // recording is known unchanged too; when it was stopped, that is said, and when what
    // became of it is not known, the headline speaks of the login job alone.
    use v1::Recording::*;
    let recording = m.recording.map(v1::Recording::try_from);
    let (headline, style) = match recording {
        Some(Ok(Stopped)) => {
            screen::done("Immunity Core was not on; the event collector's recording was stopped")
        }
        None | Some(Ok(NothingRecording | NoCollector | OlderCollector | NotPermitted)) => (
            "Immunity Core was not on, so nothing was turned off".to_string(),
            BOLD,
        ),
        _ => (
            "Immunity Core was not on: there was no login job to turn off".to_string(),
            BOLD,
        ),
    };
    out.extend(screen.headline(&headline, style, None));
    out.push(String::new());
    let mut list: Vec<Step<'_>> = vec![
        (false, "No login job", &m.label, PLAIN),
        (false, "No property list", plist, PLAIN),
        (false, "No installed core", program, PLAIN),
    ];
    if let Some(rec) = recording_step(m) {
        list.push(rec);
    }
    steps(screen, &mut out, &list);
    out.push(String::new());
    out.push(screen.next("immunity on", "turns it on"));
    out
}

/// `immunity sample` for a person: what it opened, then what it read, counted.
pub fn sample(m: &v1::Sample, screen: &Screen) -> String {
    let p = m.processes.unwrap_or_default();
    let i = m.interpreters.unwrap_or_default();
    let c = m.connections.unwrap_or_default();
    let count = crate::figures::count;
    let unread = p.unreadable + i.arguments_unreadable + c.unreadable;
    // The answer is about this sample alone, taken as it is given.
    let read = crate::calm::calm(&crate::calm::Grounds {
        fresh: true,
        whole: unread == 0,
    });
    let (answer, style) = match (m.findings_opened, read) {
        (0, None) => (
            "No findings opened in what this sample could read".to_string(),
            YELLOW.bold(),
        ),
        (0, Some(leave)) => screen::calm(leave, "No findings opened by this sample"),
        (n, _) => (
            format!(
                "✗ {} opened by this sample",
                count(n, "finding", "findings")
            ),
            RED.bold(),
        ),
    };
    let mut out: Vec<String> = Vec::new();
    let took = format!("took {} ms", overview::grouped(m.took_ms));
    out.extend(screen.headline(&answer, style, Some(&took)));
    out.push(String::new());
    let lines = sample_counts(m);
    let width = lines
        .iter()
        .map(|(l, _)| screen::columns(l))
        .max()
        .unwrap_or(0);
    for (label, parts) in &lines {
        out.extend(beside(screen, width, label, parts));
    }
    out.push(String::new());
    if m.findings_opened > 0 {
        out.push(screen.next("immunity findings", "lists every one, most urgent first"));
    } else {
        out.push(screen.next("immunity status", "what is watched and what was not read"));
    }
    screen::joined(&out)
}

/// What a sample read, a labelled line for each kind of thing: its counts and what it cannot see.
fn sample_counts(m: &v1::Sample) -> Vec<(&'static str, Vec<(String, Style)>)> {
    let p = m.processes.unwrap_or_default();
    let i = m.interpreters.unwrap_or_default();
    let c = m.connections.unwrap_or_default();
    let count = crate::figures::count;
    type Parts = Vec<(String, Style)>;
    let mut lines: Vec<(&str, Parts)> = Vec::new();
    // Each part after the first, put after a comma, only when it counts something.
    let with = |parts: &mut Parts, n: u64, said: String, style: Style| {
        if n > 0 {
            parts.push((", ".to_string(), PLAIN));
            parts.push((said, style));
        }
    };
    let mut processes = vec![(format!("{} read", overview::grouped(p.read)), PLAIN)];
    with(
        &mut processes,
        p.unreadable,
        format!("{} unreadable", overview::grouped(p.unreadable)),
        YELLOW,
    );
    with(
        &mut processes,
        p.ended_while_read,
        format!("{} ended while read", overview::grouped(p.ended_while_read)),
        PLAIN,
    );
    with(
        &mut processes,
        p.other_users,
        format!(
            "{} of other users not read",
            overview::grouped(p.other_users)
        ),
        PLAIN,
    );
    lines.push(("Processes", processes));
    let mut interpreters = vec![(
        format!(
            "{} seen, {} given code on the command line, {} of them detached",
            overview::grouped(i.seen),
            overview::grouped(i.inline_code),
            overview::grouped(i.inline_code_detached)
        ),
        PLAIN,
    )];
    with(
        &mut interpreters,
        i.arguments_unreadable,
        format!(
            "{} whose arguments could not be read",
            overview::grouped(i.arguments_unreadable)
        ),
        YELLOW,
    );
    lines.push(("Interpreters", interpreters));
    let mut connections = vec![(format!("{} read", overview::grouped(c.read)), PLAIN)];
    with(
        &mut connections,
        c.matched_indicators,
        format!(
            "{} matched indicators",
            overview::grouped(c.matched_indicators)
        ),
        RED,
    );
    with(
        &mut connections,
        c.unreadable,
        format!("{} unreadable", overview::grouped(c.unreadable)),
        YELLOW,
    );
    lines.push(("Connections", connections));
    lines.push((
        "Tracked",
        vec![(
            format!(
                "{}, {} of them for the first time",
                count(m.tracked_new + m.tracked_again, "process", "processes"),
                overview::grouped(m.tracked_new)
            ),
            PLAIN,
        )],
    ));
    if !m.cannot_see.is_empty() {
        lines.push(("Cannot see", vec![(m.cannot_see.join("; "), PLAIN)]));
    }
    lines
}

/// `immunity reset` for a person: the new store id, what the old store was moved to, and the
/// refusal that led to it.
pub fn reset(m: &v1::Reset, screen: &Screen) -> String {
    let mut out: Vec<String> = Vec::new();
    let when = screen.time(m.at, m.answered_at);
    let (said, style) = screen::done("Started a new store");
    out.extend(screen.headline(&said, style, Some(&when)));
    out.push(String::new());
    let refused = match m.cause.as_deref() {
        Some(cause) => format!("{} ({cause})", m.outcome),
        None => m.outcome.clone(),
    };
    let set_aside = Name::given(&m.set_aside_text).bare();
    let store_id = m.store_id.as_deref().unwrap_or_default();
    let list: [Step; 3] = [
        (true, "Set aside", &set_aside, PLAIN),
        (true, "New store id", store_id, PLAIN),
        (false, "Refused as", &refused, PLAIN),
    ];
    steps(screen, &mut out, &list);
    out.push(String::new());
    out.extend(screen.para(
        2,
        "The earlier store was set aside and nothing was deleted. This store starts with no history.",
        PLAIN,
    ));
    out.push(String::new());
    out.push(screen.next("immunity run", "runs the first check on the new store"));
    screen::joined(&out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::visible;
    use crate::text::test_v1::{
        HOSTILE, NOW, assert_lines_fit, assert_styles_own, finding_ref, visible_lines,
    };

    /// The text of a run's status made by hand, with the headline `status::message` would give
    /// it, computed from the message as it stands.
    fn run(s: &v1::Status, screen: &Screen) -> String {
        super::run(&crate::headline::headed(s.clone()), screen)
    }

    const STARTED: i64 = NOW - 40;
    const MALICIOUS: &str = "Malicious package in a project";
    const CHANGED: &str = "Program files changed in place";
    const PROFILE: &str = "Shell startup file changed";

    fn look_finding(
        id: &str,
        rule: &str,
        short: &str,
        level: v1::Level,
        urgent: bool,
        first_seen_at: i64,
    ) -> v1::LookFinding {
        v1::LookFinding {
            finding: Some(v1::ListedFinding {
                finding: Some(finding_ref(
                    id,
                    Some(rule),
                    v1::FindingState::Unspecified,
                    Some(level),
                    urgent,
                )),
                short_title: short.into(),
                title: format!("{short}."),
                first_seen_at,
                last_seen_at: NOW,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn rule_count(
        rule: &str,
        short: &str,
        level: v1::Level,
        count: u64,
        urgent: u64,
    ) -> v1::RuleCount {
        v1::RuleCount {
            rule: rule.into(),
            short_title: short.into(),
            severity: Some(level as i32),
            count,
            urgent,
            ..Default::default()
        }
    }

    /// A status after a second check, fresh, nothing failed, with three findings it raised and
    /// one from before it.
    fn status() -> v1::Status {
        let items = vec![
            look_finding(
                "f1",
                "lockfiles.malicious",
                MALICIOUS,
                v1::Level::Critical,
                true,
                STARTED + 5,
            ),
            look_finding(
                "f2",
                "integrity.changed",
                CHANGED,
                v1::Level::High,
                false,
                STARTED + 6,
            ),
            look_finding(
                "f3",
                "integrity.changed",
                CHANGED,
                v1::Level::High,
                false,
                STARTED,
            ),
            look_finding(
                "f4",
                "watched.shell-profile",
                PROFILE,
                v1::Level::Medium,
                false,
                STARTED - 1,
            ),
        ];
        v1::Status {
            answered_at: NOW,
            store: Some(v1::StoreFile {
                path_text: "/Users/example/.immunity/store.db".to_string(),
                exists: true,
                ..Default::default()
            }),
            this_mac: Some(v1::ThisMac {
                state: v1::ThisMacState::Watched as i32,
                fresh: true,
                checked_at: Some(NOW),
                ..Default::default()
            }),
            last_finished_run: Some(v1::FinishedCheck {
                check: Some(v1::CheckMark {
                    id: "run".to_string(),
                    started_at: STARTED,
                    finished_at: Some(STARTED + 12),
                    ..Default::default()
                }),
                first_run: false,
                since_previous_run: Some(v1::SinceCheck {
                    added: 9,
                    changed: 4,
                    removed: 1,
                }),
                ..Default::default()
            }),
            estate: Some(v1::Estate {
                checkouts: 15,
                components: 70,
                servers: 9,
                servers_read: 7,
                ..Default::default()
            }),
            watched: Some(v1::WatchedPlaces {
                files: 31,
                ..Default::default()
            }),
            needs_a_look: Some(v1::NeedsALook {
                total: 4,
                urgent_total: 1,
                by_rule: vec![
                    rule_count("lockfiles.malicious", MALICIOUS, v1::Level::Critical, 1, 1),
                    rule_count("integrity.changed", CHANGED, v1::Level::High, 2, 0),
                    rule_count("watched.shell-profile", PROFILE, v1::Level::Medium, 1, 0),
                ],
                items,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn failed_cause(name: &str, reason: &str) -> v1::Uncovered {
        v1::Uncovered {
            id: "watched-not-read".into(),
            who: "you".into(),
            scope: "this_mac".into(),
            title: "A watched place could not be read".into(),
            count: 1,
            examples_text: vec![name.into()],
            examples: vec![v1::UncoveredExample {
                name_text: name.into(),
                reason_text: Some(reason.into()),
            }],
            class: v1::Cause::Failed as i32,
            fault: true,
            holds_on: v1::HoldsOn::ThisMac as i32,
            ..Default::default()
        }
    }

    fn service_installed() -> v1::Service {
        v1::Service {
            label: crate::status::LABEL.into(),
            program_path_text:
                "/Users/example/Library/Application Support/ai.nuanu.immunity.core/bin/immunity"
                    .into(),
            plist_path_text:
                "/Users/example/Library/LaunchAgents/ai.nuanu.immunity.core.watch.plist".into(),
            installed: true,
            loaded: true,
            replaced: true,
            in_place: Some(false),
            started: Some(true),
            watching: Some(true),
            ..Default::default()
        }
    }

    /// The class of the false calm, over each text that gives the mark: with nothing open it
    /// stands on both its grounds, and with either missing it is not printed. The pages hold the
    /// same of "read in full" (`pages::read`), and one vulnerability's text of its own projects.
    #[test]
    fn no_text_gives_the_calm_mark_with_nothing_open_while_a_ground_of_it_is_missing() {
        let pipe = &Screen::pipe();
        let status = |fresh: bool, whole: bool| {
            let mut s = crate::headline::tests::calm();
            s.store = Some(v1::StoreFile {
                exists: true,
                ..Default::default()
            });
            s.answered_at = 1_800_000_060;
            s.this_mac.as_mut().unwrap().fresh = fresh;
            if !whole {
                s.not_covered = vec![v1::Uncovered {
                    id: "could-not-read".to_string(),
                    fault: true,
                    ..Default::default()
                }];
            }
            // The mark of an answer in part is of another colour, and is no calm one.
            let in_part = screen::in_part(crate::overview::IN_PART).0;
            crate::overview::status(&crate::headline::headed(s), pipe, false).replace(&in_part, "")
        };
        let known = |fresh: bool, whole: bool| {
            let mut read = crate::text::test_v1::reading(
                "lockfile dependencies",
                [v1::Completeness::Partial, v1::Completeness::Full][usize::from(whole)],
                None,
            );
            if !fresh {
                read.observed_at = Some(NOW - crate::store::FRESH_FOR - 1);
            }
            let k = v1::Known {
                presence: v1::Presence::Held as i32,
                answered_at: NOW,
                coverage: vec![read],
                ..Default::default()
            };
            crate::answers_text::known(&k, pipe)
        };
        let vulnerabilities = |fresh: bool, whole: bool| {
            let m = v1::Vulnerabilities {
                totals: Some(v1::VulnerabilityTotals {
                    projects_compared: u64::from(whole),
                    projects_found: Some(v1::ProjectsFound {
                        all: true,
                        ..Default::default()
                    }),
                    // A package of a feed that is not current cannot be told.
                    unknown_packages: u64::from(!fresh),
                    ..Default::default()
                }),
                ..Default::default()
            };
            crate::answers_text::vulnerabilities(&m, false, pipe)
        };
        let matches = |fresh: bool, whole: bool| {
            let m = v1::Matches {
                evaluated: Some(v1::Evaluated {
                    state: if fresh {
                        v1::EvaluatorState::Current as i32
                    } else {
                        v1::EvaluatorState::Behind as i32
                    },
                    ..Default::default()
                }),
                collector: Some(v1::Collector {
                    state: v1::CollectorState::Running as i32,
                    file_events_collected: whole,
                    ..Default::default()
                }),
                ..Default::default()
            };
            crate::lists::matches(&m, false, pipe)
        };
        let on = |fresh: bool, whole: bool| {
            let m = v1::Service {
                watching: Some(fresh),
                loaded: whole,
                ..service_installed()
            };
            // The steps below carry marks of their own: what was done, not that all is well.
            let text = service(&m, pipe);
            text.lines().next().unwrap().to_string()
        };
        type Text<'a> = &'a dyn Fn(bool, bool) -> String;
        let texts: [(&str, Text); 5] = [
            ("status", &status),
            ("known", &known),
            ("vulnerabilities", &vulnerabilities),
            ("matches", &matches),
            ("on", &on),
        ];
        for (name, text) in texts {
            for (fresh, whole) in [(true, true), (true, false), (false, true), (false, false)] {
                let said = text(fresh, whole);
                assert_eq!(
                    said.contains('✓'),
                    fresh && whole,
                    "{name}, fresh {fresh}, whole {whole}: {said}"
                );
            }
        }
    }

    /// A sample speaks of itself alone, so it is always of now, and whole only when it could read
    /// everything: processes, the arguments of interpreters and connections, alone or together.
    #[test]
    fn a_sample_gives_the_calm_mark_only_when_none_of_its_three_counts_of_unread_is_above_zero() {
        for unread in [[0, 0, 0], [1, 0, 0], [1, 1, 0], [1, 0, 1], [0, 1, 1]] {
            let mut m = sample_msg(9, 0);
            m.processes.as_mut().unwrap().unreadable = unread[0];
            m.interpreters.as_mut().unwrap().arguments_unreadable = unread[1];
            m.connections.as_mut().unwrap().unreadable = unread[2];
            let said = sample(&m, &Screen::pipe());
            assert_eq!(
                said.contains('✓'),
                unread == [0, 0, 0],
                "{unread:?}: {said}"
            );
        }
    }

    fn sample_msg(read: u64, opened: u64) -> v1::Sample {
        v1::Sample {
            took_ms: 3,
            processes: Some(v1::SampleProcesses {
                read,
                unreadable: 0,
                ended_while_read: 0,
                other_users: 7,
            }),
            interpreters: Some(v1::SampleInterpreters {
                seen: 4,
                arguments_unreadable: 0,
                inline_code: 3,
                inline_code_detached: 2,
            }),
            connections: Some(v1::SampleConnections {
                read: 2,
                ..Default::default()
            }),
            tracked_new: 1,
            tracked_again: 2,
            findings_opened: opened,
            cannot_see: vec!["processes of other users".into()],
            ..Default::default()
        }
    }

    /// The text of a run and of the status of the same store, each without its headline lines
    /// (including a right-edge time wrapped onto a second line on a narrow screen).
    fn after_headline(s: &v1::Status, screen: &Screen) -> (String, String) {
        let s = crate::headline::headed(s.clone());
        let rest = |t: String| {
            t.lines()
                .skip(1)
                .skip_while(|l| visible(l).starts_with("   "))
                .collect::<Vec<_>>()
                .join("\n")
        };
        (
            rest(run(&s, screen)),
            rest(overview::status(&s, screen, false)),
        )
    }

    #[test]
    fn a_run_never_says_less_than_the_status_of_the_same_store() {
        let calm = || {
            let mut s = status();
            s.needs_a_look = Some(v1::NeedsALook::default());
            s.this_mac.as_mut().unwrap().live = true;
            s.watching = Some(v1::Watcher::default());
            s
        };
        let mut states = vec![("calm", calm()), ("findings", status())];
        let mut s = calm();
        s.not_covered = vec![failed_cause("~/.zshrc", "Permission denied")];
        states.push(("a failed reading", s));
        let mut s = calm();
        s.vulnerability_data = Some(v1::VulnerabilityData {
            feeds: vec![v1::FeedState {
                ecosystem: "npm".to_string(),
                outcome: v1::FeedOutcome::Failed as i32,
                ..Default::default()
            }],
            ..Default::default()
        });
        states.push(("a failed download", s));
        let mut s = calm();
        s.this_mac.as_mut().unwrap().fresh = false;
        states.push(("not fresh", s));
        for (name, s) in &states {
            for screen in [
                Screen::pipe(),
                Screen::terminal(80, true),
                Screen::terminal(100, false),
            ] {
                let (ran, said) = after_headline(s, &screen);
                assert_eq!(ran, said, "{name}");
            }
            if *name != "findings" {
                assert_eq!(run_tail(s), "", "{name}");
            }
        }
    }

    // In a pipe the timing is on the right. Only the run can add a count to the left.
    fn run_tail(s: &v1::Status) -> String {
        let s = crate::headline::headed(s.clone());
        let screen = Screen::pipe();
        let ran = run(&s, &screen);
        let said = overview::status(&s, &screen, false);
        fn left(text: &str) -> &str {
            let line = text.lines().next().unwrap();
            line.split_once("   ").map_or(line, |(summary, _)| summary)
        }
        left(&ran).strip_prefix(left(&said)).unwrap().to_string()
    }

    #[test]
    fn a_run_counts_as_new_only_what_this_check_first_saw_and_no_number_it_cannot_know() {
        let mut s = status();
        let tail = run_tail(&s);
        assert!(tail.split_whitespace().any(|w| w == "3"), "{tail}");
        let mut cut = s.clone();
        cut.needs_a_look.as_mut().unwrap().total = 400;
        // With a partial list we cannot tell how many are new.
        assert_eq!(run_tail(&cut), "");
        for i in &mut s.needs_a_look.as_mut().unwrap().items {
            i.finding.as_mut().unwrap().first_seen_at = STARTED - 1;
        }
        // A finding may have reopened, so do not report zero new findings.
        assert_eq!(run_tail(&s), "");
    }

    #[test]
    fn a_first_run_says_it_is_the_first_and_that_what_it_found_is_the_baseline() {
        let mut s = status();
        s.needs_a_look = Some(v1::NeedsALook::default());
        let f = s.last_finished_run.as_mut().unwrap();
        (f.first_run, f.since_previous_run) = (true, None);
        let text = run(&s, &Screen::terminal(80, false));
        assert_eq!(
            text,
            "✓ No finding is open in what was read · the first check of this Mac    took 12 s\n  What it found is kept as the baseline: a change from now on is a finding\n  ! No watcher runs: changes are seen only at a check you run        immunity on\n"
        );
        // A first run that is not a full check is not called the first check of this Mac.
        let full = s.this_mac.as_mut().unwrap().checked_at.take();
        let narrowed = run(&s, &Screen::pipe());
        assert!(
            narrowed.contains("baseline")
                && narrowed.contains("Not a full check")
                && !narrowed.contains("the first check of this Mac"),
            "{narrowed}"
        );
        s.this_mac.as_mut().unwrap().checked_at = full;
        // Not the first: no word of a baseline.
        s.last_finished_run.as_mut().unwrap().first_run = false;
        assert!(!run(&s, &Screen::pipe()).contains("baseline"));
    }

    #[test]
    fn a_run_that_finished_after_the_latest_full_check_says_it_was_not_one() {
        let mut s = status();
        let end = STARTED + 12;
        let said = |s: &v1::Status| {
            let text = run(s, &Screen::pipe());
            let line = text.lines().find(|l| l.contains("Not a full check"));
            line.map(|l| l.trim().to_string())
        };
        for (checked, words) in [
            (
                Some(end - 1),
                Some("so this answer is as fresh as the latest full check"),
            ),
            (None, Some("and no full check has finished")),
            (Some(end), None),
        ] {
            s.this_mac.as_mut().unwrap().checked_at = checked;
            let expected = words.map(|w| {
                format!("Not a full check: projects were looked for only in the folder given, {w}")
            });
            assert_eq!(said(&s), expected, "{checked:?}");
        }
    }

    #[test]
    fn a_run_says_what_it_set_aside_and_nothing_else_of_what_it_counted() {
        let mut s = status();
        s.needs_a_look = Some(v1::NeedsALook::default());
        s.this_mac.as_mut().unwrap().live = true;
        s.watching = Some(v1::Watcher::default());
        let before = run(&s, &Screen::pipe());
        assert!(before.lines().next().unwrap().ends_with("12 s"), "{before}");
        let f = s.last_finished_run.as_mut().unwrap();
        f.unknown = vec!["unrelated reading detail".to_string()];
        f.set_aside = 2;
        let text = run(&s, &Screen::pipe());
        let extra = text.strip_prefix(&before).unwrap();
        assert_eq!(extra.lines().count(), 1);
        assert!(
            extra.contains("2 facts") && extra.contains("not counted as removed"),
            "{extra}"
        );
        assert!(!text.contains("unrelated reading detail"), "{text}");
        // Without a finished check, no time is made up.
        s.last_finished_run = None;
        let after = run(&s, &Screen::pipe());
        assert!(!after.lines().next().unwrap().contains("12 s"), "{after}");
    }

    /// No hidden character, no control and no style of a source's reaches the screen: every
    /// escape sequence is one the screen wrote, and no line from a source reads as Immunity Core's own.
    fn assert_inert(text: &str, colour: bool) {
        assert_styles_own(text, colour, "after_run");
        for line in visible_lines(text) {
            assert!(!line.trim_start().starts_with("→ immunity run"), "{line}");
            assert!(!line.trim_start().starts_with("✓ Nothing"), "{line}");
        }
    }

    #[test]
    fn source_text_in_a_run_cannot_style_hide_or_start_a_line_of_its_own() {
        let mut s = status();
        s.needs_a_look.as_mut().unwrap().items[0]
            .finding
            .as_mut()
            .unwrap()
            .rule_title_text = Some(HOSTILE.to_string());
        s.not_covered = vec![
            failed_cause(HOSTILE, HOSTILE),
            v1::Uncovered {
                who: "nothing".to_string(),
                title: "Not judged".to_string(),
                class: v1::Cause::NoReader as i32,
                examples_text: vec![HOSTILE.to_string()],
                holds_on: v1::HoldsOn::ThisMac as i32,
                value_text: Some(HOSTILE.to_string()),
                ..Default::default()
            },
        ];
        s.coverage = Some(v1::CoverageSummary {
            failed: 1,
            unreached_total: 1,
            unreached: vec![v1::Unreached {
                scope_text: HOSTILE.to_string(),
                since_at: NOW - 600,
                reason_text: Some(HOSTILE.to_string()),
            }],
            ..Default::default()
        });
        s.vulnerability_data = Some(v1::VulnerabilityData {
            feeds: vec![v1::FeedState {
                ecosystem: "npm".to_string(),
                outcome: v1::FeedOutcome::Failed as i32,
                reason_text: Some(HOSTILE.to_string()),
                ..Default::default()
            }],
            ..Default::default()
        });
        for screen in [
            Screen::pipe(),
            Screen::terminal(80, true),
            Screen::terminal(80, false),
        ] {
            let text = run(&s, &screen);
            assert_inert(&text, screen.colour);
            assert!(text.contains(r"\u{1b}[31m"), "{text}");
        }
    }

    #[test]
    fn source_text_in_on_and_off_cannot_style_hide_or_start_a_line_of_its_own() {
        for installed in [true, false] {
            let m = v1::Service {
                label: crate::status::LABEL.to_string(),
                // The home the property list names is not where the core is: both shown whole.
                program_path_text: format!("/Users/example/{HOSTILE}/bin/immunity"),
                plist_path_text: format!(
                    "/Users/{HOSTILE}/Library/LaunchAgents/ai.nuanu.immunity.core.watch.plist"
                ),
                installed,
                loaded: installed,
                replaced: true,
                ..Default::default()
            };
            for screen in [Screen::pipe(), Screen::terminal(80, true)] {
                let text = service(&m, &screen);
                assert_inert(&text, screen.colour);
                assert!(text.contains(r"\u{202e}"), "{text}");
            }
        }
    }

    /// Turning off that the store does not record says so, with why, in its own words for each
    /// reason; recorded, nothing is said of it.
    #[test]
    fn off_not_recorded_says_so_and_why() {
        use v1::NotRecorded::*;
        let said = |not_recorded: Option<v1::NotRecorded>| {
            let m = v1::Service {
                installed: false,
                not_recorded: not_recorded.map(|n| n as i32),
                ..service_installed()
            };
            service(&m, &Screen::pipe())
        };
        for (code, why) in [
            (NoStore, "there is no store yet"),
            (
                StoreRefused,
                "the store was made by another build of Immunity Core or cannot be written",
            ),
            (Busy, "a check held the store"),
            (Unspecified, "the core does not say why"),
        ] {
            let text = said(Some(code));
            let words =
                format!("The store does not record that this turned Immunity Core off: {why}.");
            assert!(text.contains(&words), "{text}");
        }
        assert!(!said(None).contains("does not record"));
    }

    /// A live watcher alone gets the calm mark. A first check, an unknown start
    /// and a failed start need different signals and next commands.
    #[test]
    fn on_distinguishes_live_starting_unknown_and_failed_watchers() {
        let installed = service_installed();
        let first = crate::watcher::STARTING_WORDS;
        let failure = "invented watcher failure";
        for (started, watching, note, style, next) in [
            (
                Some(true),
                Some(true),
                None,
                "\u{1b}[1;32m",
                "immunity status",
            ),
            (
                Some(true),
                Some(false),
                Some(first),
                "\u{1b}[1m",
                "immunity status",
            ),
            (None, None, None, "\u{1b}[1;33m", "immunity status"),
            (
                Some(false),
                Some(false),
                Some(failure),
                "\u{1b}[1;31m",
                "immunity on",
            ),
        ] {
            let m = v1::Service {
                started,
                watching,
                watcher_note: note.map(str::to_string),
                ..installed.clone()
            };
            let text = service(&m, &Screen::pipe());
            let headline = text.lines().next().unwrap();
            assert_eq!(headline.starts_with('✓'), watching == Some(true), "{text}");
            assert!(
                text.lines()
                    .last()
                    .unwrap()
                    .starts_with(&format!("→ {next} ")),
                "{text}"
            );
            let coloured = service(&m, &Screen::terminal(200, true));
            assert!(coloured.starts_with(style), "{coloured:?}");
            if let Some(reason) = note {
                let line = text.lines().find(|l| l.contains(reason)).unwrap();
                assert!(!line.contains('✓'), "{line}");
            }
            let steps = text.lines().skip(1).map(str::trim_start);
            for (label, done) in [("Started", started), ("Watching", watching)] {
                let marked = format!("✓ {label} ");
                assert_eq!(
                    steps.clone().any(|row| row.starts_with(&marked)),
                    done == Some(true),
                    "{text}"
                );
            }
            match started {
                Some(true) if watching == Some(false) => {
                    assert!(headline.contains("first check"), "{text}");
                }
                Some(true) => {}
                Some(false) => {
                    assert!(headline.contains("not started"), "{text}");
                    let step = steps.clone().find(|line| line.contains(failure)).unwrap();
                    assert!(step.starts_with("Not started "), "{step}");
                    assert!(
                        text.contains(&format!("launchctl print gui/$(id -u)/{}", m.label)),
                        "{text}"
                    );
                }
                None => {
                    assert!(headline.contains("not known"), "{text}");
                    assert!(
                        steps
                            .clone()
                            .any(|row| row.starts_with("Started ") && row.ends_with("not known")),
                        "{text}"
                    );
                    assert!(
                        !steps
                            .clone()
                            .any(|row| row.starts_with("Not started")
                                || row.starts_with("Not watching")),
                        "{text}"
                    );
                }
            }
        }
    }

    /// A core run where it is is named as such after `on`, and after `off` it is said to stay
    /// where it is, never to be gone; no command to remove it is printed.
    #[test]
    fn a_core_run_where_it_is_is_named_and_off_says_it_stays() {
        let in_place = v1::Service {
            program_path_text: "/usr/local/bin/immunity".to_string(),
            in_place: Some(true),
            ..service_installed()
        };
        let text = service(&in_place, &Screen::pipe());
        assert!(
            text.contains("\n  ✓ Core run where it is   /usr/local/bin/immunity\n")
                && text.contains("so nothing was copied"),
            "{text}"
        );
        let removed = v1::Service {
            installed: false,
            loaded: false,
            watching: None,
            ..in_place
        };
        let text = service(&removed, &Screen::pipe());
        assert!(
            text.contains("\n    Core stays at      /usr/local/bin/immunity\n")
                && !text.contains("No installed core")
                && !text.contains("sudo")
                && !text.contains("rm "),
            "{text}"
        );
    }

    #[test]
    fn nothing_is_wider_than_the_terminal_and_no_width_panics() {
        let mut s = status();
        s.not_covered = vec![failed_cause(
            &"~/dev/a-very-long-project-name/".repeat(4),
            &"Permission denied ".repeat(6),
        )];
        s.needs_a_look.as_mut().unwrap().items[0]
            .finding
            .as_mut()
            .unwrap()
            .rule_title_text =
            Some("A published rule whose own title is a great deal longer than forty-four".into());
        let off = v1::Service {
            installed: false,
            loaded: false,
            ..service_installed()
        };
        let sample_m = sample_msg(1_234_567, 3);
        for width in [120, 80, 40, 20] {
            let screen = Screen::terminal(width, true);
            for text in [
                run(&s, &screen),
                service(&service_installed(), &screen),
                service(&off, &screen),
                sample(&sample_m, &screen),
            ] {
                // At 20 columns a row of what is never cut, a level, a count and the word
                // urgent with the room between them, is wider than the screen; it stays
                // whole, and so do the count of a rule's findings and a command.
                assert_lines_fit(
                    &text,
                    width,
                    |line| {
                        width == 20
                            && ["urgent", "findings", "immunity "]
                                .iter()
                                .any(|w| line.contains(w))
                    },
                    "after_run",
                );
            }
            // Counts and levels are never cut.
            let text = run(&s, &screen);
            assert!(
                text.contains("critical") && text.contains("urgent"),
                "{width}: {text}"
            );
            assert!(sample(&sample_m, &screen).contains("1,234,567"), "{width}");
        }
    }

    #[test]
    fn on_says_only_the_steps_the_message_says_were_done() {
        let installed = service_installed();
        let not_loaded = v1::Service {
            loaded: false,
            replaced: false,
            ..installed.clone()
        };
        let text = service(&not_loaded, &Screen::pipe());
        let job = text
            .lines()
            .find(|line| line.ends_with(&not_loaded.label))
            .unwrap();
        assert!(
            text.lines().next().unwrap().contains("not loaded"),
            "{text}"
        );
        assert!(!job.contains('✓') && !text.starts_with('✓'), "{text}");
        let replaced = v1::Service {
            replaced: true,
            ..not_loaded.clone()
        };
        assert!(job.trim_start().starts_with("Not loaded "), "{job}");
        assert!(!text.contains("replaced"), "{text}");
        assert!(service(&replaced, &Screen::pipe()).contains("replaced"));
        assert!(
            text.lines().last().unwrap().starts_with("→ immunity on "),
            "{text}"
        );

        let program = "~/Library/Application Support/ai.nuanu.immunity.core/bin/immunity";
        let plist = "~/Library/LaunchAgents/ai.nuanu.immunity.core.watch.plist";
        // The two paths stay whole in the same order, beside their labels or below.
        for (width, below) in [(74, true), (120, false)] {
            let text = service(&installed, &Screen::terminal(width, false));
            let lines: Vec<_> = text.lines().collect();
            let row = |value: &str, below: bool| {
                let i = lines.iter().position(|l| l.ends_with(value)).expect(value);
                assert_eq!(lines[i].trim() == value, below, "{text}");
                assert!(
                    lines[i - usize::from(below)].trim_start().starts_with('✓'),
                    "{text}"
                );
                i
            };
            let core = row(program, below);
            let job = row(plist, below);
            let loaded = row(&installed.label, false);
            assert!(core < job && job < loaded, "{text}");
        }
        let coloured = service(&installed, &Screen::terminal(100, true));
        let core = coloured.lines().find(|l| l.contains(program)).unwrap();
        assert!(
            core.contains("\u{1b}[32m✓\u{1b}[0m") && core.contains("\u{1b}[1m"),
            "{core:?}"
        );

        // At a fixed label width, exercise both the minimum room for a value
        // and the exact fit of a longer path without depending on label copy.
        for (value, fits) in [("live", 29), (plist, 4 + 10 + 3 + screen::columns(plist))] {
            for (width, line_count) in [(fits - 1, 2), (fits, 1)] {
                let screen = Screen::terminal(width, false);
                let lines = step(&screen, 10, true, "Step", value, PLAIN);
                assert_eq!(lines.len(), line_count, "{lines:?}");
                assert!(
                    lines[0].contains("✓ Step") && lines.last().unwrap().ends_with(value),
                    "{lines:?}"
                );
            }
        }
    }

    #[test]
    fn off_says_what_is_left_and_kept_and_nothing_removed_when_nothing_was_there() {
        let removed = v1::Service {
            installed: false,
            loaded: false,
            ..service_installed()
        };
        let text = service(&removed, &Screen::pipe());
        let job = |s: &str| {
            s.lines()
                .find(|line| line.ends_with(&removed.label))
                .unwrap()
                .trim_start()
                .to_owned()
        };
        assert!(
            text.starts_with('✓') && job(&text).starts_with('✓'),
            "{text}"
        );
        assert!(
            text.lines().any(|line| line.trim_start().starts_with('✓')
                && line.ends_with("~/Library/LaunchAgents/ai.nuanu.immunity.core.watch.plist")),
            "{text}"
        );
        assert!(
            text.lines()
                .any(|line| line.contains("store") && line.contains("kept")),
            "{text}"
        );
        let still = service(
            &v1::Service {
                loaded: true,
                ..removed.clone()
            },
            &Screen::pipe(),
        );
        assert!(job(&still).starts_with("Still loaded "), "{still}");
        let nothing = service(
            &v1::Service {
                replaced: false,
                ..removed.clone()
            },
            &Screen::pipe(),
        );
        assert!(
            nothing.lines().next().unwrap().contains("was not on")
                && !nothing.contains('✓')
                && !nothing.contains("kept")
                && !job(&nothing).starts_with('✓'),
            "{nothing}"
        );
    }

    #[test]
    fn a_path_outside_the_home_is_shown_whole() {
        let home = Some("/Users/example");
        assert_eq!(tilde("/Users/examplex/a", home), "/Users/examplex/a");
        assert_eq!(tilde("/Users/example/a", home), "~/a");
        assert_eq!(tilde("/Users/example", home), "~");
        assert_eq!(tilde("/Users/example/a", None), "/Users/example/a");
    }

    #[test]
    fn a_sample_says_first_what_it_opened_with_the_plural_right() {
        let one = sample(&sample_msg(5, 1), &Screen::pipe());
        let l = visible_lines(&one);
        assert_eq!(l[0], "✗ 1 finding opened by this sample   took 3 ms");
        assert_eq!(l[2], "  Processes      5 read, 7 of other users not read");
        assert_eq!(
            l[3],
            "  Interpreters   4 seen, 3 given code on the command line, 2 of them detached"
        );
        assert_eq!(l[4], "  Connections    2 read");
        assert_eq!(
            l[5],
            "  Tracked        3 processes, 1 of them for the first time"
        );
        assert_eq!(l[6], "  Cannot see     processes of other users");
        assert_eq!(
            l.last().map(String::as_str),
            Some("→ immunity findings   lists every one, most urgent first")
        );
        assert!(sample(&sample_msg(5, 2), &Screen::pipe()).starts_with("✗ 2 findings opened"));
        let none = sample(&sample_msg(5, 0), &Screen::pipe());
        assert!(
            none.starts_with("✓ No findings opened by this sample"),
            "{none}"
        );
        assert!(none.ends_with("→ immunity status   what is watched and what was not read\n"));
        // What could not be read keeps its word, and the headline is not calm.
        let mut unread = sample_msg(5, 0);
        unread.processes.as_mut().unwrap().unreadable = 2;
        unread.processes.as_mut().unwrap().ended_while_read = 1;
        unread.interpreters.as_mut().unwrap().arguments_unreadable = 1;
        unread.connections.as_mut().unwrap().unreadable = 1;
        unread.connections.as_mut().unwrap().matched_indicators = 1;
        let text = sample(&unread, &Screen::pipe());
        assert!(
            text.starts_with("No findings opened in what this sample could read"),
            "{text}"
        );
        assert!(
            text.contains("5 read, 2 unreadable, 1 ended while read, 7 of other users not read"),
            "{text}"
        );
        assert!(
            text.contains("2 of them detached, 1 whose arguments could not be read"),
            "{text}"
        );
        assert!(
            text.contains("2 read, 1 matched indicators, 1 unreadable"),
            "{text}"
        );
        // One connection that could not be read is enough to keep the headline from calm.
        let mut one = sample_msg(5, 0);
        one.connections.as_mut().unwrap().unreadable = 1;
        assert!(
            sample(&one, &Screen::pipe()).starts_with("No findings opened in what this sample")
        );
        let coloured = sample(&unread, &Screen::terminal(120, true));
        assert!(
            coloured.contains("\u{1b}[33m2 unreadable\u{1b}[0m"),
            "{coloured:?}"
        );
    }

    #[test]
    fn the_running_line_is_only_for_a_terminal_in_colour() {
        assert!(Running::shown(&Screen::terminal(80, true), true));
        assert!(!Running::shown(&Screen::terminal(80, true), false));
        assert!(!Running::shown(&Screen::terminal(80, false), true));
        assert!(!Running::shown(&Screen::pipe(), true));
    }

    #[test]
    fn a_duration_is_said_in_the_largest_units_that_fit() {
        assert_eq!(duration(12), "12 s");
        assert_eq!(duration(60), "1 min 0 s");
        assert_eq!(duration(185), "3 min 5 s");
        assert_eq!(duration(3599), "59 min 59 s");
        assert_eq!(duration(3600), "1 h 0 min");
        assert_eq!(duration(3600 + 600), "1 h 10 min");
        assert_eq!(duration(-3), "0 s");
    }

    #[test]
    fn reset_says_what_was_set_aside_and_escapes_hostile_text() {
        let m = v1::Reset {
            format: 1,
            answered_at: 1_795_000_000,
            store_id: Some("0123456789abcdef0123456789abcdef".to_string()),
            at: 1_795_000_000,
            set_aside_text: format!("store.db.aside-{HOSTILE}"),
            outcome: "older_format".to_string(),
            cause: Some("rollback_journal_present".to_string()),
        };
        for screen in [Screen::pipe(), Screen::terminal(80, true)] {
            let text = reset(&m, &screen);
            assert_styles_own(&text, screen.colour, "reset");
            assert_eq!(
                visible_lines(&text)
                    .into_iter()
                    .filter(|l| l.trim_start().starts_with("→ immunity run"))
                    .count(),
                1,
                "{text}"
            );
            assert!(
                !visible_lines(&text)
                    .into_iter()
                    .any(|l| l.trim_start().starts_with("✓ Nothing")),
                "{text}"
            );
            assert!(text.contains("Started a new store"), "{text}");
            assert!(text.contains("older_format"), "{text}");
            assert!(text.contains("rollback_journal_present"), "{text}");
            assert!(text.contains(r"\u{1b}[31m"), "{text}");
        }
    }

    #[test]
    fn the_recording_line_is_ticked_only_when_the_switch_did_what_was_asked_and_marks_what_is_not_known()
     {
        use v1::Recording::*;
        // One outcome of each kind for each verb, done, unchanged, not known and failed: whether
        // its step is ticked, and its style.
        let off = v1::Service {
            installed: false,
            loaded: false,
            ..service_installed()
        };
        let on = service_installed();
        for (base, code, ticked, style) in [
            (&off, Stopped, true, PLAIN),
            (&off, NothingRecording, false, PLAIN),
            (&off, NotKnown, false, YELLOW),
            (&off, Failed, false, RED),
            (&on, Started, true, PLAIN),
            (&on, AlreadyRecording, true, PLAIN),
            (&on, LeftPaused, false, PLAIN),
            (&on, NotKnown, false, YELLOW),
            (&on, Failed, false, RED),
        ] {
            let step = recording_step(&v1::Service {
                recording: Some(code as i32),
                ..base.clone()
            })
            .expect("an answer with the switch's word has its step");
            assert_eq!((step.0, step.3), (ticked, style), "{code:?}");
        }
    }

    #[test]
    fn off_with_no_login_job_says_nothing_was_turned_off_only_when_the_recording_is_known_unchanged()
     {
        let not_on = v1::Service {
            installed: false,
            loaded: false,
            replaced: false,
            ..service_installed()
        };
        let headline = |r: v1::Recording| {
            service(
                &v1::Service {
                    recording: Some(r as i32),
                    ..not_on.clone()
                },
                &Screen::pipe(),
            )
            .lines()
            .next()
            .unwrap()
            .to_string()
        };
        use v1::Recording::*;
        let stopped = headline(Stopped);
        assert!(stopped.starts_with('✓'), "{stopped}");
        let unchanged = headline(NothingRecording);
        assert_eq!(unchanged, headline(NoCollector));
        // Failed, busy or not known: the headline is of the login job alone, one for all three,
        // and neither the stopped one nor the unchanged one.
        let unsure = headline(NotKnown);
        assert_eq!(unsure, headline(Failed));
        assert_eq!(unsure, headline(Busy));
        assert!(unsure != stopped && unsure != unchanged, "{unsure}");
    }
}
