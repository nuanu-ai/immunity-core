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
use crate::screen::{self, BOLD, DIM, GREEN, PLAIN, RED, Screen, Style, YELLOW};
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
    // checkouts root other than the home folder (`status::FULL_CHECKS`).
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

/// Steps, each a line: `✓` green before a step done, the label bold, the value beside it in a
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
        *first = format!("  {} {}", screen.paint(GREEN, "✓"), &first[4..]);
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

/// `immunity on` and `immunity off` for a person: what the command left, as steps,
/// each only as the message says it.
pub fn service(m: &v1::Service, screen: &Screen) -> String {
    // The home folder is where the job's property list is, `~/Library/LaunchAgents`.
    let home = m
        .plist_path_text
        .strip_suffix(&format!("/Library/LaunchAgents/{}.plist", m.label));
    let program = tilde(&m.program_path_text, home);
    let plist = tilde(&m.plist_path_text, home);
    let mut out: Vec<String> = Vec::new();
    let in_place = m.in_place == Some(true);
    if m.installed {
        // The calm mark only when a watcher was seen watching live; a watcher that started and
        // runs its first check is a plain success of turning on; one that never started is a
        // failure; unknown is never said as no.
        let headline = match (m.loaded, m.started, m.watching) {
            (true, _, Some(true)) => {
                screen.headline("✓ Immunity Core is on: watching", GREEN.bold(), None)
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
        };
        out.extend(headline);
        out.push(String::new());
        let core: Step = if in_place {
            (true, "Core run where it is", &program, PLAIN)
        } else {
            (true, "Core in place", &program, PLAIN)
        };
        let mut list = vec![core, (true, "Login job written", &plist, PLAIN)];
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
            (true, Some(true), _) => {
                out.push(screen.next("immunity status", "when watching begins"))
            }
            (true, None, _) => {
                out.push(screen.next("immunity status", "whether the watcher has started"));
            }
            _ => out.push(screen.next("immunity on", "registers the job again")),
        }
    } else if m.replaced {
        out.extend(screen.headline(
            "✓ Immunity Core is off for this account",
            GREEN.bold(),
            None,
        ));
        out.push(String::new());
        let loaded: Step = if m.loaded {
            (false, "Still loaded", &m.label, YELLOW)
        } else {
            (true, "Job not loaded", &m.label, PLAIN)
        };
        // A core run where it is was not put there by `immunity on`, and stays.
        let core: Step = if in_place {
            (false, "Core stays at", &program, PLAIN)
        } else {
            (true, "No installed core", &program, PLAIN)
        };
        steps(
            screen,
            &mut out,
            &[loaded, (true, "No property list", &plist, PLAIN), core],
        );
        out.push(String::new());
        let kept = "The store and the optional event collector were kept.";
        let said: Vec<String> = std::iter::once(kept.to_string())
            .chain(not_recorded(m))
            .collect();
        out.extend(screen.para(2, &said.join(" "), PLAIN));
        out.push(String::new());
        out.push(screen.next("immunity on", "turns it on again"));
    } else {
        out.extend(screen.headline(
            "Immunity Core was not on, so nothing was turned off",
            BOLD,
            None,
        ));
        out.push(String::new());
        steps(
            screen,
            &mut out,
            &[
                (false, "No login job", &m.label, PLAIN),
                (false, "No property list", &plist, PLAIN),
                (false, "No installed core", &program, PLAIN),
            ],
        );
        out.push(String::new());
        out.push(screen.next("immunity on", "turns it on"));
    }
    screen::joined(&out)
}

/// `immunity sample` for a person: what it opened, then what it read, counted.
pub fn sample(m: &v1::Sample, screen: &Screen) -> String {
    let p = m.processes.unwrap_or_default();
    let i = m.interpreters.unwrap_or_default();
    let c = m.connections.unwrap_or_default();
    let count = crate::figures::count;
    let unread = p.unreadable + i.arguments_unreadable + c.unreadable;
    let (answer, style) = match m.findings_opened {
        0 if unread > 0 => (
            "No findings opened in what this sample could read".to_string(),
            YELLOW.bold(),
        ),
        0 => (
            "✓ No findings opened by this sample".to_string(),
            GREEN.bold(),
        ),
        n => (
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

/// `immunity reset` for a person: the new store id, what the old store was moved to, and the
/// refusal that led to it.
pub fn reset(m: &v1::Reset, screen: &Screen) -> String {
    let mut out: Vec<String> = Vec::new();
    let when = screen.time(m.at, m.answered_at);
    out.extend(screen.headline("✓ Started a new store", GREEN.bold(), Some(&when)));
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
    use crate::screen::test_v1::{
        HOSTILE, NOW, assert_lines_fit, assert_styles_own, finding_ref, visible_lines,
    };
    use crate::screen::visible;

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

    #[test]
    fn a_run_says_the_status_with_how_long_it_took_and_how_many_findings_it_first_saw() {
        let text = run(&status(), &Screen::pipe());
        assert_eq!(
            visible_lines(&text),
            [
                "● 4 things need a look · 1 urgent · 3 new in this check   took 12 s",
                "  critical  Malicious package in a project",
                "            urgent   immunity finding f1",
                "  high      Program files changed in place",
                "            2 findings   immunity findings",
                "  medium    Shell startup file changed",
                "            immunity finding f4",
                "  ! No watcher runs: changes are seen only at a check you run   immunity on",
            ]
        );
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
                // And the same headline, but for how long it took.
                let s = crate::headline::headed(s.clone());
                let head = |t: &str| t.lines().next().unwrap_or_default().to_string();
                let words = |t: &str| visible(&head(t)).split("   ").next().unwrap().to_string();
                assert_eq!(
                    words(&run(&s, &Screen::pipe())).replace(" · 3 new in this check", ""),
                    words(&overview::status(&s, &Screen::pipe(), false)),
                    "{name}"
                );
            }
        }
    }

    #[test]
    fn a_run_counts_as_new_only_what_this_check_first_saw_and_no_number_it_cannot_know() {
        let mut s = status();
        for i in &mut s.needs_a_look.as_mut().unwrap().items {
            i.finding.as_mut().unwrap().first_seen_at = STARTED - 1;
        }
        // None first seen in this check is not "none new": one may have been opened again.
        let text = run(&s, &Screen::pipe());
        assert!(
            text.starts_with("● 4 things need a look · 1 urgent   took 12 s\n"),
            "{text}"
        );
        assert!(!text.contains("new"), "{text}");
        // More findings than the message lists: no count of new ones.
        let mut cut = status();
        cut.needs_a_look.as_mut().unwrap().total = 400;
        let text = run(&cut, &Screen::pipe());
        assert!(
            text.starts_with("● 400 things need a look · 1 urgent   took 12 s\n"),
            "{text}"
        );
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
        let f = s.last_finished_run.as_mut().unwrap();
        f.unknown = vec!["removals unknown where a reading was partial".to_string()];
        f.set_aside = 2;
        let text = run(&s, &Screen::pipe());
        assert_eq!(
            text,
            "✓ Nothing needs a look   took 12 s\n  Watching live · this Mac and 15 projects\n  2 facts set aside as no longer read by this version, not counted as removed\n"
        );
        // Without a finished check, no time is made up.
        s.last_finished_run = None;
        assert!(!run(&s, &Screen::pipe()).contains("took"));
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

    /// The calm mark heads the text only when a watcher was seen watching live.
    #[test]
    fn on_is_calm_only_when_a_watcher_watches() {
        let text = service(&service_installed(), &Screen::pipe());
        assert!(
            text.starts_with("✓ Immunity Core is on: watching\n")
                && text.contains("\n  ✓ Started             the watcher holds the store\n")
                && text.contains("\n  ✓ Watching            live\n")
                && text.ends_with("→ immunity status   what has been read so far\n"),
            "{text}"
        );
    }

    /// A watcher that started and runs its first check is a plain success of turning on: not
    /// the calm mark of a watched Mac, and not a warning; where to look next is said.
    #[test]
    fn a_started_watcher_on_its_first_check_is_a_plain_success_of_turning_on() {
        let first_check = v1::Service {
            watching: Some(false),
            watcher_note: Some(crate::watcher::STARTING_WORDS.to_string()),
            ..service_installed()
        };
        let text = service(&first_check, &Screen::pipe());
        assert!(
            text.starts_with("Immunity Core is on: started, the first check is running\n")
                && text.contains("\n  ✓ Started             the watcher holds the store\n")
                && text.contains(&format!(
                    "\n    Not watching yet    {}\n",
                    crate::watcher::STARTING_WORDS
                ))
                && text.ends_with("→ immunity status   when watching begins\n"),
            "{text}"
        );
        let coloured = service(&first_check, &Screen::terminal(200, true));
        assert!(
            coloured.starts_with("\u{1b}[1mImmunity Core is on: started"),
            "{coloured:?}"
        );
    }

    /// A job launchd loaded whose watcher never started is said as a failure, in red, with what
    /// to do; it is never said to have started.
    #[test]
    fn a_job_whose_watcher_never_started_is_a_failure_with_what_to_do() {
        let never = v1::Service {
            started: Some(false),
            watching: Some(false),
            watcher_note: Some("no watcher runs on the store now".to_string()),
            ..service_installed()
        };
        let text = service(&never, &Screen::pipe());
        assert!(
            text.starts_with("Immunity Core is on, but its watcher has not started: check the job and turn it on again\n")
                && text.contains("\n    Not started         no watcher runs on the store now\n")
                && !text.contains("Started ")
                && text.contains("launchctl print gui/$(id -u)/ai.nuanu.immunity.core.watch")
                && text.ends_with("→ immunity on   registers the job again\n"),
            "{text}"
        );
        let coloured = service(&never, &Screen::terminal(200, true));
        assert!(
            coloured.starts_with("\u{1b}[1;31mImmunity Core is on, but"),
            "{coloured:?}"
        );
    }

    /// One that could not be told is said as not known, never as not started.
    #[test]
    fn on_says_unknown_as_not_known_and_never_as_no() {
        let unknown = v1::Service {
            started: None,
            watching: None,
            ..service_installed()
        };
        let text = service(&unknown, &Screen::pipe());
        assert!(
            text.starts_with("Immunity Core is on; whether its watcher started is not known\n")
                && text.contains("\n    Started             not known\n")
                && !text.contains("Not started")
                && !text.contains("Not watching"),
            "{text}"
        );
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
        let not_loaded = v1::Service {
            loaded: false,
            replaced: false,
            ..service_installed()
        };
        let text = service(&not_loaded, &Screen::pipe());
        assert!(
            text.starts_with("Immunity Core is on, but launchd has not loaded its login job\n"),
            "{text}"
        );
        assert!(
            !text.contains("Loaded by launchd") && !text.contains("replaced"),
            "{text}"
        );
        assert!(
            text.contains("\n    Not loaded          ai.nuanu.immunity.core.watch\n"),
            "{text}"
        );
        assert!(
            text.ends_with("→ immunity on   registers the job again\n"),
            "{text}"
        );
        let text = service(&service_installed(), &Screen::pipe());
        assert_eq!(
            visible_lines(&text)[..5],
            [
                "✓ Immunity Core is on: watching",
                "",
                "  ✓ Core in place       ~/Library/Application Support/ai.nuanu.immunity.core/bin/immunity",
                "  ✓ Login job written   ~/Library/LaunchAgents/ai.nuanu.immunity.core.watch.plist",
                "  ✓ Loaded by launchd   ai.nuanu.immunity.core.watch",
            ]
        );
        // A path that does not fit beside its label goes whole under it; one that fits stays.
        let narrow = visible_lines(&service(&service_installed(), &Screen::terminal(80, false)));
        assert_eq!(narrow[2], "  ✓ Core in place");
        assert_eq!(
            narrow[3],
            "      ~/Library/Application Support/ai.nuanu.immunity.core/bin/immunity"
        );
        assert_eq!(narrow[4], "  ✓ Login job written");
        assert_eq!(
            narrow[5],
            "      ~/Library/LaunchAgents/ai.nuanu.immunity.core.watch.plist"
        );
        let fits = visible_lines(&service(&service_installed(), &Screen::terminal(81, false)));
        assert_eq!(fits[2], "  ✓ Core in place");
        assert_eq!(
            fits[4],
            "  ✓ Login job written   ~/Library/LaunchAgents/ai.nuanu.immunity.core.watch.plist"
        );
        assert!(
            text.contains("Immunity Core was on before, and this replaced its job."),
            "{text}"
        );
        // The mark of a step done is green beside words that say it.
        let coloured = service(&service_installed(), &Screen::terminal(100, true));
        assert!(
            coloured.contains("  \u{1b}[32m✓\u{1b}[0m \u{1b}[1mCore in place\u{1b}[0m"),
            "{coloured:?}"
        );
        // Even a short value goes under its label once the terminal leaves fewer than VALUE_ROOM
        // columns beside the label column (4 + 10 + 3 + 12 = 29).
        assert_eq!(
            step(
                &Screen::terminal(27, false),
                10,
                true,
                "Watching",
                "live",
                PLAIN
            ),
            ["  ✓ Watching", "      live"]
        );
        assert_eq!(
            step(
                &Screen::terminal(28, false),
                10,
                true,
                "Watching",
                "live",
                PLAIN
            ),
            ["  ✓ Watching", "      live"]
        );
        assert_eq!(
            step(
                &Screen::terminal(29, false),
                10,
                true,
                "Watching",
                "live",
                PLAIN
            ),
            ["  ✓ Watching     live"]
        );
    }

    #[test]
    fn off_says_what_is_left_and_kept_and_nothing_removed_when_nothing_was_there() {
        let removed = v1::Service {
            installed: false,
            loaded: false,
            ..service_installed()
        };
        let text = service(&removed, &Screen::pipe());
        assert!(
            text.starts_with("✓ Immunity Core is off for this account\n"),
            "{text}"
        );
        assert!(
            text.contains("  ✓ Job not loaded      ai.nuanu.immunity.core.watch\n")
                && text.contains("  ✓ No property list    ~/Library/LaunchAgents/")
                && text.contains("The store and the optional event collector were kept."),
            "{text}"
        );
        let still = service(
            &v1::Service {
                loaded: true,
                ..removed.clone()
            },
            &Screen::pipe(),
        );
        assert!(
            still.contains("\n    Still loaded ") && !still.contains("Job not loaded"),
            "{still}"
        );
        let nothing = service(
            &v1::Service {
                replaced: false,
                ..removed
            },
            &Screen::pipe(),
        );
        assert!(
            nothing.starts_with("Immunity Core was not on, so nothing was turned off\n")
                && !nothing.contains('✓')
                && !nothing.contains("kept")
                && nothing.contains("\n    No login job        ai.nuanu.immunity.core.watch\n"),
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
}
