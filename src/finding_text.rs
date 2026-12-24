//! The text for a person of `immunity finding <id>` and of an answer to a finding, rendered from
//! the message alone (`Finding`) for a screen (`screen.rs`), in
//! the layout of the core's language for a person (`docs/how-it-works.md`).
//!
//! One finding answers "what is this, is it bad, what do I do": its level and short title with
//! its id, the thing it is about and its state; the core's three sentences; the evidence by its
//! kind; the verdicts and the person's answer when there are any; the rule, the confidence and
//! the technique in one dim line; last, the next commands that apply to its state. An answer says
//! first that it took and what it does. A refusal of either is told as every command tells one
//! (`text::refusal`), with the command typed in its right form (`usage::finding_next`).
//!
//! Text from a source is in a message's `_text` fields, already escaped one to one
//! (`escaped::whole`), and every piece is escaped again as it reaches the screen, before it is
//! measured, cut, broken into lines or styled (`screen.rs`). It is never placed at the start of
//! a line: every line that holds it is indented, so it cannot pass for a line of Immunity Core's own
//! (`✓`, `→ immunity …`, `error:`). Alone beside a label it goes without quotes (`Name::bare`);
//! after the core's words or in a list it is quoted, each name by itself (`Name::quoted`).

use crate::contract::v1;
use crate::figures::{count, unstopped};
use crate::overview::{level, words};
use crate::screen::{self, BOLD, CYAN, DIM, GREEN, PLAIN, RED, Screen, Style};
use crate::secrets::{Name, Said};
use crate::{escaped, findings, store, view};

/// The labels beside the core's words and the person's answer: "Your answer" is the widest.
const LABEL: usize = 11;
/// The labels of the evidence: "First read" and "About rule" fill it. "Fixes named" is one column
/// wider, so its value, in the same column as the others', starts two spaces after it.
const EVIDENCE_LABEL: usize = 10;
/// The labels of an event's fields and of a verdict's: "Responsible" is the widest.
const EVENT_LABEL: usize = 11;
/// The fewest columns a value is given beside its label. On a terminal narrower than that, the
/// label is on a line of its own and the value under it.
const BESIDE: usize = 24;
/// The fewest columns a short title keeps on the first line before it goes to a line of its own.
const TITLE_KEPT: usize = 12;
/// The fewest columns the thing a finding is about keeps beside its state, at least, before the
/// state goes to a line of its own: half the terminal's width when that is more.
const WHERE_KEPT: usize = 20;

/// A labelled field: the label bold after `indent`, the value in its parts' styles beside it,
/// broken into lines under itself on a terminal and never cut. On a terminal too narrow for a
/// value beside its label, the label is on a line of its own and the value under it, two
/// columns in. Each part is escaped before it is measured (`Screen::labelled_parts`).
fn field(
    s: &Screen,
    indent: usize,
    label_width: usize,
    label: &str,
    parts: &[(&str, Style)],
) -> Vec<String> {
    s.field(indent, label_width, BESIDE, indent + 2, label, parts)
}

/// A section's head, bold, two columns in.
fn head(s: &Screen, text: &str) -> String {
    format!("  {}", s.paint(BOLD, text))
}

/// The state a finding's reference gives, a value this build does not know read as open, as the
/// schema says.
fn state_of(f: &v1::Finding) -> v1::FindingState {
    match f
        .finding
        .as_ref()
        .and_then(|r| v1::FindingState::try_from(r.state).ok())
    {
        Some(v1::FindingState::Unspecified) | None => v1::FindingState::Open,
        Some(s) => s,
    }
}

/// Whether the finding is the responder's, raised by a `suspicious` verdict.
fn of_the_responder(f: &v1::Finding) -> bool {
    f.finding
        .as_ref()
        .and_then(|r| r.rule.as_deref())
        .is_some_and(|r| r == crate::verdict::RULE || r.starts_with(crate::verdict::PREFIX))
}

/// What a finding is called on its first line: its short title, or its title from a core that
/// gives no short one.
fn short_of(f: &v1::Finding) -> &str {
    if f.short_title.is_empty() {
        unstopped(&f.title)
    } else {
        &f.short_title
    }
}

/// The first line: the mark and the level in the level's colour, `urgent` in red when it is, the
/// short title bold, and the id dim at the right. On a terminal the title is cut to keep the id
/// in sight, and goes to lines of its own, under them, when too little of it would be left; the
/// level and the id are never cut. In a pipe the id follows the title.
fn first_line(s: &Screen, f: &v1::Finding) -> Vec<String> {
    let r = f.finding.clone().unwrap_or_default();
    let (said, style) = match r.severity {
        None => ("severity not known".to_string(), PLAIN),
        Some(_) => level(r.severity),
    };
    let marked = escaped::shown(&format!("● {said}"));
    let mut fixed = s.paint(style, &marked);
    let mut fixed_w = screen::columns(&marked);
    if r.urgent {
        fixed.push_str(" · ");
        fixed.push_str(&s.paint(RED, "urgent"));
        fixed_w += screen::columns(" · urgent");
    }
    let title = escaped::shown(short_of(f));
    let id = escaped::shown(&r.id);
    let (title_w, id_w) = (screen::columns(&title), screen::columns(&id));
    let Some(width) = s.fits() else {
        return vec![format!(
            "{fixed}  {}   {}",
            s.paint(BOLD, &title),
            s.paint(DIM, &id)
        )];
    };
    let room = width.saturating_sub(fixed_w + 2 + 3 + id_w);
    if title_w <= room || room >= TITLE_KEPT {
        let title = screen::cut_end(&title, room);
        let pad = width - fixed_w - 2 - screen::columns(&title) - id_w;
        return vec![format!(
            "{fixed}  {}{}{}",
            s.paint(BOLD, &title),
            " ".repeat(pad),
            s.paint(DIM, &id)
        )];
    }
    let mut out = Vec::new();
    if fixed_w + 3 + id_w <= width {
        out.push(format!(
            "{fixed}{}{}",
            " ".repeat(width - fixed_w - id_w),
            s.paint(DIM, &id)
        ));
    } else {
        out.push(fixed);
        out.push(format!(
            "{}{}",
            " ".repeat(width.saturating_sub(id_w)),
            s.paint(DIM, &id)
        ));
    }
    out.extend(s.para(2, &title, BOLD));
    out
}

/// Where a finding stands, with its times as the screen shows them.
fn state_said(s: &Screen, f: &v1::Finding) -> String {
    let now = f.answered_at;
    let answer = f.answer.as_ref();
    match state_of(f) {
        v1::FindingState::Expected => match answer.and_then(|a| a.until_at) {
            Some(until) => format!("expected until {}", s.time(until, now)),
            None => "expected".to_string(),
        },
        v1::FindingState::Seen => match answer {
            Some(a) => format!("seen {}", s.time(a.given_at, now)),
            None => "seen".to_string(),
        },
        v1::FindingState::Cleared => {
            format!("cleared, last seen {}", s.time(f.last_seen_at, now))
        }
        _ => {
            let (first, last) = (s.time(f.first_seen_at, now), s.time(f.last_seen_at, now));
            if last == first {
                format!("open, first seen {first}")
            } else {
                format!("open, first seen {first}, last seen {last}")
            }
        }
    }
}

/// The second line: the thing the finding is about, two columns in, cut in the middle on a
/// terminal to keep its state in sight, and its state at the right. Where that would leave the
/// thing less than half the line, the state is on a line of its own, at the right.
fn second_line(s: &Screen, f: &v1::Finding) -> Vec<String> {
    let place = Name::given(&f.where_text).quoted();
    let thing = escaped::shown(&match &f.thing {
        Some(t) => format!("{t} on {place}"),
        None => place,
    });
    let state = escaped::shown(&state_said(s, f));
    let Some(width) = s.fits() else {
        return vec![format!("  {thing}   {state}")];
    };
    let (thing_w, state_w) = (screen::columns(&thing), screen::columns(&state));
    let room = width.saturating_sub(2 + 3 + state_w);
    if thing_w <= room || room >= WHERE_KEPT.max(width / 2) {
        let thing = screen::cut_middle(&thing, room);
        let pad = width - 2 - screen::columns(&thing) - state_w;
        return vec![format!(
            "  {}{}{}",
            s.paint(PLAIN, &thing),
            " ".repeat(pad),
            s.paint(PLAIN, &state)
        )];
    }
    let mut out = vec![format!(
        "  {}",
        s.paint(PLAIN, &screen::cut_middle(&thing, width.saturating_sub(2)))
    )];
    if 2 + state_w <= width {
        out.push(format!(
            "{}{}",
            " ".repeat(width - state_w),
            s.paint(PLAIN, &state)
        ));
    } else {
        out.extend(s.para(2, &state, PLAIN));
    }
    out
}

/// What a finding of a project that is no longer on this Mac says in lists.
pub const PROJECT_GONE: &str = "project deleted";

/// Whether a finding's `no_longer_found` field says its project is no longer on this Mac.
pub fn project_gone(why: Option<i32>) -> bool {
    why == Some(v1::NoLongerFound::ProjectGone as i32)
}

/// The project a finding belongs to, as a person recognises it, and whether it is no longer on
/// this Mac with when, when the message holds them.
fn project_lines(s: &Screen, f: &v1::Finding) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(project) = &f.project_text {
        let place = Name::given(&findings::place(project, None)).bare();
        out.extend(field(s, 2, LABEL, "Project", &[(&place, PLAIN)]));
    }
    if project_gone(f.no_longer_found) {
        let label = if out.is_empty() { "Project" } else { "" };
        let since = f
            .no_longer_found_at
            .map(|at| format!(", since {}", s.time(at, f.answered_at)))
            .unwrap_or_default();
        out.extend(field(
            s,
            2,
            LABEL,
            label,
            &[("deleted", PLAIN), (&since, PLAIN)],
        ));
    }
    out
}

/// The core's three sentences: what happened, when it is normal, what to do. A title that only
/// says again what the short title said is not said twice.
fn words_lines(s: &Screen, f: &v1::Finding) -> Vec<String> {
    let mut out = project_lines(s, f);
    if let Some(tool) = &f.tool {
        out.extend(field(s, 2, LABEL, "Tool", &[(tool, PLAIN)]));
    }
    let same = unstopped(&f.title).eq_ignore_ascii_case(short_of(f));
    for (label, text) in [
        ("What it is", if same { "" } else { f.title.as_str() }),
        ("Meaning", f.meaning.as_str()),
        ("What to do", f.advice.as_str()),
    ] {
        if !text.is_empty() {
            out.extend(field(s, 2, LABEL, label, &[(text, PLAIN)]));
        }
    }
    out
}

/// A command line from its arguments, each escaped as the contract gives it: an argument that
/// holds a space outside a mark, a double quote, or nothing, is set in double quotes with a quote
/// inside written `\"`, so where one argument ends is always seen. A mark (`\cut{…}`) stays as
/// it is.
pub(crate) fn command_line(args: &[String]) -> String {
    args.iter()
        .map(|a| {
            let marks = crate::secrets::marks(a);
            let inside = |i: usize| marks.iter().any(|(start, end, ..)| *start <= i && i < *end);
            let spaced = a.char_indices().any(|(i, c)| c == ' ' && !inside(i));
            if a.is_empty() || spaced || a.contains('"') {
                Said::given(a).quoted()
            } else {
                a.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Who signed a process's program, as far as the event says.
pub(crate) fn signer(p: &v1::Process) -> Option<String> {
    let mut said: Vec<String> = Vec::new();
    if let Some(id) = &p.signing_id_text {
        said.push(Name::given(id).quoted());
    }
    if let Some(team) = &p.team_id_text {
        said.push(format!("team {}", Name::given(team).quoted()));
    }
    if p.platform_binary == Some(true) {
        said.push("part of macOS".to_string());
    }
    (!said.is_empty()).then(|| said.join(", "))
}

/// The pids and users of the processes of a group of events, and their parents' pids, each value
/// said once in the order met: `pid 4242, user 501, parent pid 1` for one event.
fn process_ids(of: &[(Option<&v1::Process>, Option<i64>)]) -> Option<String> {
    let distinct = |values: Vec<i64>| {
        let mut out: Vec<i64> = Vec::new();
        for v in values {
            if !out.contains(&v) {
                out.push(v);
            }
        }
        out
    };
    let said = |name: &str, values: Vec<i64>| -> Option<String> {
        let values = distinct(values);
        let listed = values
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        match values.len() {
            0 => None,
            1 => Some(format!("{name} {listed}")),
            _ => Some(format!("{name}s {listed}")),
        }
    };
    let said: Vec<String> = [
        said(
            "pid",
            of.iter()
                .filter_map(|(p, _)| p.and_then(|p| p.pid))
                .collect(),
        ),
        said(
            "user",
            of.iter()
                .filter_map(|(p, _)| p.and_then(|p| p.user_id))
                .collect(),
        ),
        said(
            "parent pid",
            of.iter().filter_map(|(_, parent)| *parent).collect(),
        ),
    ]
    .into_iter()
    .flatten()
    .collect();
    (!said.is_empty()).then(|| said.join(", "))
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

/// What a person is told of an item added to what starts by itself, in the text and on the pages:
/// what it is, in the core's words, and, as the event gives them, where, what it starts, and the app that registered it, or, where macOS names none,
/// the program that asked. The program that asked is otherwise a service of macOS.
pub(crate) fn launch_item<'a>(
    i: &'a v1::LaunchItem,
    path: &'a str,
) -> (&'static str, Vec<(&'static str, &'a str)>) {
    use v1::LaunchItemType as T;
    let what = match T::try_from(i.r#type) {
        Ok(T::App) => "an app opened at login",
        Ok(T::UserItem | T::LoginItem) => "an item opened at login",
        Ok(T::Agent) => "a background helper that runs while you are logged in (an agent)",
        Ok(T::Daemon) => "a background helper that runs for the whole Mac (a daemon)",
        _ => "something that starts by itself",
    };
    let mut out = vec![("Where", path)];
    if let Some(program) = &i.program_text {
        out.push(("Starts", program.as_str()));
    }
    let by = i.app.as_ref().or(i.instigator.as_ref());
    if let Some(by) = by {
        out.push(("Added by", by.executable_text.as_str()));
        if let Some(team) = &by.team_id_text {
            out.push(("Signed by", team.as_str()));
        }
    }
    (what, out)
}

/// What a person is told of a sign-in over SSH, in the text and on the pages: how it ended, in the
/// core's words, and, as the event gives them, the account or the name asked for and where from.
pub(crate) fn ssh_sign_in(
    s: &v1::SshSignIn,
) -> (&'static str, impl Iterator<Item = (&'static str, &str)>) {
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
    let name = if s.accepted { "Account" } else { "Name given" };
    let given = [(name, &s.account_text), ("From", &s.source_address_text)];
    let given = (given.into_iter()).filter_map(|(label, text)| Some((label, text.as_deref()?)));
    (what, given)
}

/// What a person is told of a connection, in the text and on the pages: which way it went, in the
/// core's words, and, as the event gives them, the other side, the program and its command line.
pub(crate) fn connection(
    c: &v1::Connection,
) -> (&'static str, impl Iterator<Item = (&'static str, String)>) {
    let what = match v1::ConnectionDirection::try_from(c.direction) {
        Ok(v1::ConnectionDirection::In) => "came in",
        Ok(v1::ConnectionDirection::Out) => "went out",
        _ => "not known which way it went",
    };
    let program = c.process.as_ref().map(|p| p.executable_text.clone());
    let given = [
        ("Address", Some(c.remote_address_text.clone())),
        ("Port", Some(c.remote_port.to_string())),
        ("Name", c.remote_name_text.clone()),
        ("Program", program.filter(|p| !p.is_empty())),
        (
            "Command",
            (!c.args_text.is_empty()).then(|| c.args_text.join(" ")),
        ),
    ];
    let given = (given.into_iter()).filter_map(|(label, text)| Some((label, text?)));
    (what, given)
}

/// The blocks of a finding's events, a blank line before each, repeated events one block.
fn events_lines(s: &Screen, events: &[v1::Event], now: i64) -> Vec<String> {
    let mut out = Vec::new();
    for group in grouped(events) {
        out.push(String::new());
        out.extend(event_lines(s, &group, now, ""));
    }
    out
}

/// A group of events equal but for their times and process ids, as one block: what they are and
/// when, with how many times and the first and the last when there are more than one, then the
/// fields of the first, one a line, and the process ids of all of them in one line. `mark` follows
/// what they are, in the same style.
pub(crate) fn event_lines(s: &Screen, group: &[&v1::Event], now: i64, mark: &str) -> Vec<String> {
    use v1::event::Body;
    let when = |at: Option<i64>| at.map_or("time not known".to_string(), |at| s.time(at, now));
    let times: Vec<i64> = group
        .iter()
        .filter_map(|e| match &e.body {
            Some(Body::ProgramStart(p)) => p.happened_at,
            Some(Body::FileEvent(f)) => f.happened_at,
            Some(Body::SshSignIn(s)) => s.happened_at,
            Some(Body::Connection(c)) => c.happened_at,
            None => None,
        })
        .collect();
    let said_when = match (group.len(), times.iter().min(), times.iter().max()) {
        (1, at, _) => when(at.copied()),
        (n, Some(first), Some(last)) => format!(
            "{n} times, first {}, last {}",
            s.time(*first, now),
            s.time(*last, now)
        ),
        (n, _, _) => format!("{n} times, time not known"),
    };
    let headed = |what: &str| {
        let what = format!("{what}{mark}");
        s.parts_line(4, &[(&what, BOLD), (" · ", PLAIN), (&said_when, DIM)])
    };
    let f = |label: &str, value: &str| field(s, 6, EVENT_LABEL, label, &[(value, PLAIN)]);
    // A value from a source alone beside its label.
    let from = |label: &str, value: &str| f(label, &Name::given(value).bare());
    let mut out = Vec::new();
    let Some(e) = group.first() else {
        return out;
    };
    match &e.body {
        Some(Body::ProgramStart(p)) => {
            out.extend(headed("Program start"));
            let process = p.process.as_ref();
            out.extend(f(
                "Program",
                &process.map_or("not known".to_string(), |p| {
                    Name::given(&p.executable_text).bare()
                }),
            ));
            if !p.args_text.is_empty() {
                out.extend(f("Command", &command_line(&p.args_text)));
            }
            if let Some(script) = &p.script_text {
                out.extend(from("Script", script));
            }
            if let Some(folder) = &p.working_directory_text {
                out.extend(from("Folder", folder));
            }
            if let Some(by) = &p.instigator {
                out.extend(from("Started by", &by.executable_text));
            }
            if let Some(responsible) = &p.responsible_program_text {
                out.extend(from("Responsible", responsible));
            }
            if let Some(signed) = process.and_then(signer) {
                out.extend(f("Signer", &signed));
            }
            let ids: Vec<_> = group
                .iter()
                .filter_map(|e| match &e.body {
                    Some(Body::ProgramStart(p)) => Some((p.process.as_ref(), p.parent_pid)),
                    _ => None,
                })
                .collect();
            if let Some(ids) = process_ids(&ids) {
                out.extend(f("Process", &ids));
            }
        }
        Some(Body::FileEvent(e)) if let Some(item) = &e.launch_item => {
            out.extend(headed("Set to start by itself"));
            let (what, given) = launch_item(item, &e.path_text);
            out.extend(f("What", what));
            for (label, text) in given {
                out.extend(from(label, text));
            }
        }
        Some(Body::SshSignIn(e)) => {
            out.extend(headed("Sign-in over SSH"));
            let (what, given) = ssh_sign_in(e);
            out.extend(f("What", what));
            for (label, text) in given {
                out.extend(from(label, text));
            }
        }
        Some(Body::Connection(e)) => {
            out.extend(headed("Network connection"));
            let (what, given) = connection(e);
            out.extend(f("What", what));
            for (label, text) in given {
                out.extend(from(label, &text));
            }
        }
        Some(Body::FileEvent(e)) => {
            out.extend(headed("File event"));
            out.extend(from("File", &e.path_text));
            match v1::FileAction::try_from(e.action) {
                Ok(v1::FileAction::Create) => out.extend(f("Action", "created")),
                Ok(v1::FileAction::Rename) => {
                    out.extend(f("Action", "renamed"));
                    match e.source_text.as_deref() {
                        Some(source) => out.extend(from("From", source)),
                        None => out.extend(f("From", "not known")),
                    }
                }
                Ok(v1::FileAction::Deleteextattr) => {
                    out.extend(f("Action", "extended attribute removed"));
                    if let Some(attr) = e.attribute_text.as_deref() {
                        out.extend(from("Attribute", attr));
                    }
                }
                Ok(v1::FileAction::GatekeeperUserOverride) => {
                    out.extend(f("Action", "Gatekeeper override"));
                }
                _ => out.extend(f("Action", "an action this build does not know")),
            }
            if let Some(by) = &e.instigator {
                out.extend(from("Program", &by.executable_text));
                if let Some(signed) = signer(by) {
                    out.extend(f("Signer", &signed));
                }
            }
            let ids: Vec<_> = group
                .iter()
                .filter_map(|e| match &e.body {
                    Some(Body::FileEvent(f)) => Some((f.instigator.as_ref(), None)),
                    _ => None,
                })
                .collect();
            if let Some(ids) = process_ids(&ids) {
                out.extend(f("Process", &ids));
            }
        }
        None => out.push("    An event of a kind this build does not know.".to_string()),
    }
    out
}

/// The reason the latest occurrence of a watched place could not be read, as its `not_read`
/// journal entry gives it.
pub fn unread(f: &v1::Finding) -> Option<&str> {
    let latest = f.rests_on.last()?;
    f.rests_on
        .iter()
        .rev()
        .take_while(|b| b.run_id == latest.run_id)
        .find(|b| b.entry == "not_read")
        .and_then(|b| b.new_value_text.as_deref())
}

/// What happened to a watched place, in the words a person reads wherever the core says it: the
/// list, the finding and the pages. A value this build does not know is `changed`, as the schema
/// says.
pub fn change_said(change: i32) -> &'static str {
    match v1::Change::try_from(change) {
        Ok(v1::Change::New) => "added",
        Ok(v1::Change::Gone) => "removed",
        Ok(v1::Change::FirstRead) => "read for the first time",
        Ok(v1::Change::NotRead) => "could not be read",
        _ => "changed",
    }
}

/// What `PlaceChanged.read_as_before_at` says, in the text and on the page, before and after its
/// time: what the finding's two entries say of that reading, and nothing of the file since.
pub const READ_AS_BEFORE: (&str, &str) = (
    "the reading of",
    "read the content with the checksum it had before the first change of content this finding rests on",
);

/// How the store holds a tie between a startup item and its program, in the text and on the
/// page, before the time of its journal entry: never whether the program is there now. A value
/// this build does not know is `retracted`, as the schema says.
pub fn tie_said(state: i32) -> &'static str {
    match v1::TieState::try_from(state) {
        Ok(v1::TieState::InForce) => "held since the reading of",
        Ok(v1::TieState::SetAside) => "set aside, not read again, by the reading of",
        _ => "held until the reading of",
    }
}

/// The finding's latest `signed_by` entry in `rests_on`: the one statement of who signed a
/// startup program that the text and the page make, its value before and its value after, each
/// with that entry's time and nothing of an earlier entry.
pub fn signer_entry(f: &v1::Finding) -> Option<&v1::JournalEntry> {
    (f.rests_on.iter())
        .rev()
        .find(|b| b.predicate.as_deref() == Some("signed_by"))
}

/// When the finding's latest `executable` entry in `rests_on` says a git hook became executable;
/// `None` when it says anything else, or there is none.
pub fn became_executable(f: &v1::Finding) -> Option<i64> {
    (f.rests_on.iter())
        .rev()
        .find(|b| b.predicate.as_deref() == Some(crate::watched::EXECUTABLE))
        .filter(|b| {
            b.entry == "changed" && b.new_value_text.as_deref() == Some(crate::watched::YES)
        })
        .map(|b| b.recorded_at)
}

/// What the text and the page say of a hook that became executable, before when.
pub const NOW_EXECUTABLE: &str =
    "it became executable, as a hook has to be for Git to run it, from the reading of";

/// What the signer's entry says of its value before and of its value after, before its time.
pub const SIGNER_SAID: (&str, &str) = ("until the reading of", "from the reading of");

/// What a proxy is, each with its label, in the text and on the page: the service it is set on,
/// its kind by its name in System Settings, and its server and port or its URL.
pub fn proxy_said(p: &v1::ProxySet) -> Vec<(&'static str, Name)> {
    let given = |text: &Option<String>| text.as_deref().map(Name::given);
    let known = [
        ("Service", given(&p.service_text)),
        ("Kind", Some(Name::of(crate::proxies::kind_name(p.kind)))),
        ("Server", given(&p.server_text)),
        ("Port", p.port.map(|n| Name::of(&n.to_string()))),
        ("Address", given(&p.url_text)),
    ];
    (known.into_iter())
        .filter_map(|(label, value)| Some((label, value?)))
        .collect()
}

/// The evidence of a watched place: what happened to it in words, and when; how it is watched;
/// that its content is not kept; why it could not be read; the places read for the first time.
fn place_lines(s: &Screen, f: &v1::Finding, p: &v1::PlaceChanged) -> Vec<String> {
    let e = |label: &str, parts: &[(&str, Style)]| field(s, 4, EVIDENCE_LABEL, label, parts);
    let change = v1::Change::try_from(p.change).unwrap_or(v1::Change::Unspecified);
    let said = change_said(p.change);
    let at = format!(", {}", s.time(f.last_seen_at, f.answered_at));
    // What could not be read keeps its word, in red, and is never dim.
    let style = if change == v1::Change::NotRead {
        RED
    } else {
        PLAIN
    };
    let mut out = e("Change", &[(said, style), (&at, PLAIN)]);
    if change == v1::Change::NotRead {
        match unread(f) {
            Some(why) => out.extend(e("Why", &[(&Said::given(why).bare(), PLAIN)])),
            None => out.extend(e("Why", &[("the store gives no reason", PLAIN)])),
        }
    }
    if let Some(at) = became_executable(f) {
        let at = format!(" {}", s.time(at, f.answered_at));
        out.extend(e("Executable", &[(NOW_EXECUTABLE, PLAIN), (&at, PLAIN)]));
    }
    if let Some(at) = p.read_as_before_at {
        let at = format!(" {} ", s.time(at, f.answered_at));
        let (before, after) = READ_AS_BEFORE;
        out.extend(e(
            "Read back",
            &[(before, PLAIN), (&at, PLAIN), (after, PLAIN)],
        ));
    }
    for (label, value) in p.proxy.iter().flat_map(proxy_said) {
        out.extend(e(label, &[(&value.bare(), PLAIN)]));
    }
    if p.presence_only == Some(true) {
        out.extend(e("Watched", &[(crate::watched::PRESENCE_ONLY, PLAIN)]));
    } else if p.attributes_only == Some(true) {
        out.extend(e("Watched", &[(crate::watched::ATTRIBUTES_ONLY, PLAIN)]));
    } else if p.proxy.is_none() && matches!(change, v1::Change::New | v1::Change::Changed) {
        out.extend(e(
            "Content",
            &[(
                "not kept: Immunity Core keeps a checksum of it, so the change itself is not shown here",
                PLAIN,
            )],
        ));
    }
    // The other side of each tie last, so no path reads as the core's words.
    for (label, t) in
        (p.runs.iter().map(|t| ("Runs", t))).chain(p.started_by.iter().map(|t| ("Run by", t)))
    {
        let said = format!(
            "{} {}: ",
            tie_said(t.state),
            s.time(t.recorded_at, f.answered_at)
        );
        let path = Name::given(&t.path_text).quoted();
        out.extend(e(label, &[(&said, PLAIN), (&path, PLAIN)]));
        if let Some(signer) = &t.signed_by_text {
            out.extend(e("Signer", &[(&Said::given(signer).bare(), PLAIN)]));
        }
    }
    if let Some(b) = signer_entry(f) {
        let at = s.time(b.recorded_at, f.answered_at);
        let mut label = "Signer";
        for (said, value) in [
            (SIGNER_SAID.0, &b.old_value_text),
            (SIGNER_SAID.1, &b.new_value_text),
        ] {
            if let Some(value) = value {
                let said = format!("{said} {at}: ");
                let value = Said::given(value).quoted();
                out.extend(e(label, &[(&said, PLAIN), (&value, PLAIN)]));
                label = "";
            }
        }
    }
    for b in f.rests_on.iter().filter(|b| b.entry == "place_first_read") {
        let place = b
            .subject_text
            .as_deref()
            .map_or("not known".to_string(), |id| findings::place(id, None));
        let things = b
            .new_value_text
            .as_deref()
            .and_then(|n| n.parse::<u64>().ok())
            .map(|n| {
                format!(
                    ", {}",
                    count(n, "thing runs by itself", "things run by themselves")
                )
            })
            .unwrap_or_default();
        out.extend(e("First read", &[(&place, PLAIN), (&things, PLAIN)]));
    }
    out
}

/// Why a finding about a package no longer finds it, in the words a person reads in the finding
/// and on the pages. A value this build does not know is said to be one.
pub fn no_longer_found_said(why: i32) -> &'static str {
    match v1::NoLongerFound::try_from(why) {
        Ok(v1::NoLongerFound::NotDeclared) => "the project's lockfiles no longer declare it",
        Ok(v1::NoLongerFound::ProjectGone) => "the project is no longer on this Mac",
        Ok(v1::NoLongerFound::NotNamed) => {
            "its project's lockfiles still declare it and this rule no longer finds it"
        }
        _ => "no longer found, for a reason this version does not know",
    }
}

/// What the evidence of a package no longer found is: what the finding was about then, or
/// nothing when nothing of it was kept.
pub fn as_then(p: &v1::VulnerablePackage) -> &'static str {
    if p.package_text.is_some() {
        "; what follows is what the finding was about then"
    } else {
        "; nothing of what it was about then was kept"
    }
}

/// The evidence of a package a project depends on: the package and its releases, where they are
/// declared when that is not the place the finding names, each record, and the release each is
/// fixed in, set apart as the thing to do.
fn package_lines(s: &Screen, f: &v1::Finding, p: &v1::VulnerablePackage) -> Vec<String> {
    let e = |label: &str, parts: &[(&str, Style)]| field(s, 4, EVIDENCE_LABEL, label, parts);
    let mut out = Vec::new();
    // Why it is no longer found, first: what follows is then what the finding was about.
    if let Some(why) = p.no_longer_found {
        let label = match state_of(f) {
            v1::FindingState::Cleared => "Cleared",
            _ => "Now",
        };
        let since = (p.no_longer_found_at)
            .map(|at| format!(", since {}", s.time(at, f.answered_at)))
            .unwrap_or_default();
        let said = no_longer_found_said(why);
        out.extend(e(
            label,
            &[(said, PLAIN), (&since, PLAIN), (as_then(p), DIM)],
        ));
    }
    if let Some(name) = &p.package_text {
        let mut said = Name::given(name).quoted();
        let versions: Vec<&str> = p.releases.iter().map(|r| r.version_text.as_str()).collect();
        if !versions.is_empty() {
            said = format!("{said} {}", crate::text::names(&versions, ", "));
        }
        if let Some(eco) = &p.ecosystem {
            said = format!("{said} ({eco})");
        }
        out.extend(e("Package", &[(&said, PLAIN)]));
    }
    // Where each release is declared, said once: the place the finding names is on its second
    // line already.
    for r in p.releases.iter().filter(|r| r.at_text != f.where_text) {
        let at = if p.releases.len() > 1 {
            format!(
                "{} at {}",
                Name::given(&r.version_text).quoted(),
                Name::given(&r.at_text).quoted()
            )
        } else {
            Name::given(&r.at_text).bare()
        };
        out.extend(e("Declared", &[(&at, PLAIN)]));
    }
    for r in &p.records {
        let mut said = Name::given(&r.id_text).quoted();
        if !r.label.is_empty() {
            said = format!("{said}, {}", r.label);
        }
        said = format!("{said}, from {}", r.source);
        if !r.aliases_text.is_empty() {
            said = format!("{said}; also {}", crate::text::names(&r.aliases_text, ", "));
        }
        out.extend(e("Record", &[(&said, PLAIN)]));
        if r.exploited == Some(true) {
            out.extend(e("", &[("CISA lists it as used in attacks", RED.bold())]));
        }
        if let Some(summary) = &r.summary_text {
            out.extend(e("", &[(&Said::given(summary).bare(), PLAIN)]));
        }
        // Each release with its own first fix, never a lower one, or that the record names none
        // above it. Every fix the record names only when no release's first fix is known, as in
        // an answer of a core before 1.60.0: plain, and never as the fix of a release, since one
        // of them may be below it.
        if r.release_fixes.is_empty() && !r.fixed_text.is_empty() {
            let fixed = crate::text::names(&r.fixed_text, ", ");
            out.extend(e("Fixes named", &[(&fixed, PLAIN)]));
        }
        for (n, f) in r.release_fixes.iter().enumerate() {
            let label = if n == 0 { "Fix" } else { "" };
            let style = if f.first_fixed_text.is_some() {
                GREEN
            } else {
                PLAIN
            };
            let said = release_fix_said(f, |s| Name::given(s).quoted());
            out.extend(e(label, &[(&said, style)]));
        }
    }
    out
}

/// One release's first fix in words, each name as `name` gives it: the fix for the release, or
/// that the record names no fix above it.
pub(crate) fn release_fix_said(f: &v1::ReleaseFix, name: impl Fn(&str) -> String) -> String {
    let release = name(&f.version_text);
    match &f.first_fixed_text {
        Some(fix) => format!("{} for {release}", name(fix)),
        None => format!("no fix named above {release}"),
    }
}

/// The evidence of a published rule's finding: the rule by its own title with its name dim, its
/// author, its set and its file in the set, how many events it matched, and the events kept:
/// the one that raised it on its own and marked, when the message holds it beside the latest,
/// then the latest, newest first, with how many more there are. For a sequence rule, the same of
/// its completions, each with its steps in order and a step whose line left said so.
fn published_lines(s: &Screen, f: &v1::Finding, p: &v1::PublishedRuleMatched) -> Vec<String> {
    let e = |label: &str, parts: &[(&str, Style)]| field(s, 4, EVIDENCE_LABEL, label, parts);
    let rule = p.rule.clone().unwrap_or_default();
    let mut out = e(
        "Rule",
        &[
            (&Name::given(&rule.title_text).quoted(), PLAIN),
            ("  ", PLAIN),
            (&rule.name, DIM),
        ],
    );
    if let Some(author) = &rule.author_text {
        out.extend(e("Author", &[(&Name::given(author).bare(), PLAIN)]));
    }
    let licence = crate::sigma::SOURCES
        .iter()
        .find(|s| s.name == rule.source)
        .map_or(p.licence.as_str(), |s| s.licence_name);
    let set = format!("{}, under the {licence}", rule.set);
    out.extend(e("Set", &[(&set, PLAIN)]));
    if !rule.file.is_empty() {
        out.extend(e("File", &[(&crate::escaped::whole(&rule.file), PLAIN)]));
    }
    let (one, many) = match (rule.steps, f.kind == findings::PUBLISHED_FILE_KIND) {
        (0, true) => ("file event", "file events"),
        (0, false) => ("program start", "program starts"),
        _ => ("completed sequence", "completed sequences"),
    };
    let matched = match p.matches {
        Some(n) => format!("{} since it was raised", count(n, one, many)),
        None => "the store keeps no count of its matches".to_string(),
    };
    out.extend(e("Matched", &[(&matched, PLAIN)]));
    const RAISED: &str = ", the one that raised the finding";
    let raised = |kept: usize, i: usize| match i == 0 && kept > crate::events::EVIDENCE {
        true => RAISED,
        false => "",
    };
    // A sequence rule's completions, each with its steps in order.
    for (i, o) in p.occurrences.iter().enumerate() {
        out.push(String::new());
        let heading = format!("Completed sequence{}", raised(p.occurrences.len(), i));
        out.extend(s.parts_line(4, &[(&heading, BOLD)]));
        let n = o.steps.len();
        for (k, step) in o.steps.iter().enumerate() {
            let at = format!(", step {} of {n}", k + 1);
            out.extend(match &step.event {
                Some(event) => event_lines(s, &[event], f.answered_at, &at),
                None => {
                    let gone = "its line had left the log when the sequence was recorded";
                    let step = format!("Step {} of {n}", k + 1);
                    s.parts_line(4, &[(&step, BOLD), (" · ", PLAIN), (gone, DIM)])
                }
            });
        }
    }
    let shown = match p.occurrences.is_empty() {
        true => &p.events[..],
        false => &[],
    };
    let latest = match shown.split_first() {
        Some((first, latest)) if !raised(shown.len(), 0).is_empty() => {
            out.push(String::new());
            out.extend(event_lines(s, &[first], f.answered_at, RAISED));
            latest
        }
        _ => shown,
    };
    out.extend(events_lines(s, latest, f.answered_at));
    let kept = p.events.len() as u64;
    if let Some(more) = p.matches.filter(|n| *n > kept).map(|n| n - kept) {
        out.push(String::new());
        let said = format!("… {} more, not kept", count(more, "", "").trim_end());
        out.extend(s.para(4, &said, PLAIN));
    }
    out
}

/// Why the ancestor chain of a detached process ends where it ends, in plain words for a person,
/// after the ancestors shown (`shown`) or in place of them. A chain ending at launchd is never
/// called whole: macOS gives a process whose parent has exited to launchd.
pub fn ancestors_cause_said(cause: i32, shown: bool) -> String {
    use v1::AncestorsCause as C;
    let why = match C::try_from(cause) {
        Ok(C::ReachedLaunchd) => {
            return "ends at launchd (macOS also gives orphans to launchd)".into();
        }
        Ok(C::ParentNotFound) => "no start line in the event log can be taken as the parent's",
        Ok(C::ProcessNotInLog) => "no start line for this process was found in the event log",
        Ok(C::ProcessAmbiguous) => "more than one start in the event log could be this process",
        Ok(C::NoEventLog) => "there is no event log",
        Ok(C::EventLogUnreadable) => "the event log could not be read",
        Ok(C::ChainTooLong) => "the chain is longer than is kept",
        Ok(C::EventLogNotReadInTime) => "the event log could not be read in time",
        _ => "not known why (a cause this build does not know)",
    };
    match shown {
        true => format!("ends here: {why}"),
        false => format!("not shown: {why}"),
    }
}

/// The ancestor chain and its ending cause, as labelled lines under `"Ancestors"`.
pub(crate) fn ancestors_lines(
    s: &Screen,
    ancestors: &[v1::ProgramStart],
    cause: Option<i32>,
) -> Vec<String> {
    let e = |label: &str, parts: &[(&str, Style)]| field(s, 4, EVIDENCE_LABEL, label, parts);
    let mut out = Vec::new();
    let mut label = "Ancestors";
    for a in ancestors {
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
        out.extend(e(label, &parts));
        label = "";
    }
    if let Some(cause) = cause {
        let said = ancestors_cause_said(cause, !ancestors.is_empty());
        out.extend(e(label, &[(&said, DIM)]));
    }
    out
}

/// A process a sample saw, as `DetachedProcess` gives it: its identity, its command line, its
/// folder, the processes tied to it, and its ancestor chain when known, each line only where the
/// finding has it.
fn process_lines(s: &Screen, f: &v1::Finding, p: &v1::DetachedProcess) -> Vec<String> {
    let e = |label: &str, parts: &[(&str, Style)]| field(s, 4, EVIDENCE_LABEL, label, parts);
    let mut said: Vec<String> = Vec::new();
    if let Some(pid) = p.pid {
        said.push(format!("pid {pid}"));
    }
    if let Some(start) = p.start_micros {
        said.push(format!(
            "started {}",
            s.time(start.div_euclid(1_000_000), f.answered_at)
        ));
    }
    if said.is_empty() {
        said.push("not known".to_string());
    }
    let mut out = e("Process", &[(&said.join(", "), PLAIN)]);
    if !p.args_text.is_empty() {
        out.extend(e("Command", &[(&command_line(&p.args_text), PLAIN)]));
    }
    if let Some(folder) = &p.working_directory_text {
        out.extend(e("Folder", &[(&Name::given(folder).bare(), PLAIN)]));
    }
    for (label, l, led) in [
        ("Parent", &p.parent, ""),
        ("Session", &p.session_leader, "led by "),
        ("Group", &p.process_group_leader, "led by "),
    ] {
        if let Some(l) = l {
            let signed = l
                .signed_by_text
                .as_ref()
                .map_or("signer not known".to_string(), |s| {
                    format!("signed by {}", Said::given(s).quoted())
                });
            let said = format!(
                "{led}pid {}, {signed}: {}",
                l.pid,
                Name::given(&l.executable_text).quoted()
            );
            out.extend(e(label, &[(&said, PLAIN)]));
        }
    }
    out.extend(ancestors_lines(s, &p.ancestors, p.ancestors_cause));
    out
}

/// Which files of a package or of an app's code outside its bundle changed: the counts on one
/// line, with how many of each the entries leave out when they do, then the entries, each kind
/// under its word, a folder with a trailing `/` and its number of files, a file by its path. No
/// line of its own says how many are left out: an entry sits at the same indent and could be
/// made to read like one.
fn files_lines(s: &Screen, p: &v1::FilesChanged) -> Vec<String> {
    let e = |label: &str, parts: &[(&str, Style)]| field(s, 4, EVIDENCE_LABEL, label, parts);
    let (counts, entries) = files_said(p);
    let mut out = e("Files", &[(&counts, PLAIN)]);
    for (label, x) in entries {
        let shown = match x.folder {
            true => format!(
                "{} ({})",
                Name::given(&format!("{}/", x.path_text)).quoted(),
                count(x.files, "file", "files")
            ),
            false => Name::given(&x.path_text).bare(),
        };
        out.extend(e(label, &[(&shown, PLAIN)]));
    }
    out
}

/// Who the event log says created or renamed the files added and changed, under the files: what
/// it rests on on one line, the time asked and how far back the log reached, with how many
/// writers are not listed; then one line a writer, its counts in the core's words and
/// its program and signer quoted as data; then the files no writer is named for. Absent, one line
/// says it is not known, never that nobody wrote them.
fn written_lines(s: &Screen, w: Option<&v1::FilesWritten>, now: i64) -> Vec<String> {
    let e = |label: &str, parts: &[(&str, Style)]| field(s, 4, EVIDENCE_LABEL, label, parts);
    let Some(w) = w else {
        return e(
            "Written",
            &[("who created or renamed them is not known", PLAIN)],
        );
    };
    let n = crate::overview::grouped;
    let mut said = vec![format!(
        "by the event log since {}",
        s.time(w.since_at, now)
    )];
    match w.log_from_at {
        None => said.push("it held no file event".to_string()),
        Some(from) if from > w.since_at => {
            said.push(format!("it reaches back only to {}", s.time(from, now)));
        }
        Some(_) => {}
    }
    if w.writers_left_out > 0 {
        said.push(format!(
            "{} not listed",
            count(w.writers_left_out, "writer", "writers")
        ));
    }
    let mut out = e("Written", &[(&said.join("; "), PLAIN)]);
    for (i, writer) in w.writers.iter().enumerate() {
        let mut counts = vec![format!("{} created or renamed", n(writer.created))];
        if writer.moved_into_place > 0 {
            counts.push(format!(
                "{} came with a folder it renamed into place",
                n(writer.moved_into_place)
            ));
        }
        let program = writer.program.clone().unwrap_or_default();
        let mut who = Name::given(&program.executable_text).quoted();
        if let Some(signed) = signer(&program) {
            who.push_str(&format!(" ({signed})"));
        }
        let team = match writer.application_team {
            Some(true) => ", the application's team",
            Some(false) => ", not the application's team",
            None => "",
        };
        let counts = format!("{}: ", counts.join(", "));
        let label = if i == 0 { "By" } else { "" };
        out.extend(e(label, &[(&counts, PLAIN), (&who, PLAIN), (team, PLAIN)]));
    }
    let mut nobody = Vec::new();
    if w.from_outside > 0 {
        nobody.push(format!(
            "{} came with a folder renamed in from outside",
            n(w.from_outside)
        ));
    }
    if w.no_record > 0 {
        nobody.push(format!("{} no record names", n(w.no_record)));
    }
    if !nobody.is_empty() {
        out.extend(e("No writer", &[(&nobody.join(", "), PLAIN)]));
    }
    out
}

/// The files of an installed thing that changed, as the text and the page say them: the line of
/// counts, with how many of each kind the entries leave out, and every entry the message holds,
/// in its order, the first of each kind with the kind's label.
pub fn files_said(p: &v1::FilesChanged) -> (String, Vec<(&'static str, &v1::ChangedPath)>) {
    let n = crate::overview::grouped;
    let kinds = [
        ("added", "Added", p.added, &p.added_paths),
        ("removed", "Removed", p.removed, &p.removed_paths),
        ("changed", "Changed", p.changed, &p.changed_paths),
    ];
    let counts: Vec<String> = kinds
        .iter()
        .map(|(word, _, total, paths)| {
            let listed = paths
                .iter()
                .fold(0u64, |sum, x| sum.saturating_add(x.files));
            match total.saturating_sub(listed) {
                0 => format!("{} {word}", n(*total)),
                left => format!("{} {word} ({} not listed)", n(*total), n(left)),
            }
        })
        .collect();
    let counts = format!(
        "changed while the version stayed the same, since the reading before: {}",
        counts.join(", ")
    );
    let entries = kinds
        .into_iter()
        .flat_map(|(_, label, _, paths)| {
            let labels = std::iter::once(label).chain(std::iter::repeat(""));
            labels.zip(paths)
        })
        .collect();
    (counts, entries)
}

/// What the finding rests on, by its kind; none for a kind this build does not shape.
fn evidence_lines(s: &Screen, f: &v1::Finding) -> Vec<String> {
    use v1::evidence::Body;
    let e = |label: &str, parts: &[(&str, Style)]| field(s, 4, EVIDENCE_LABEL, label, parts);
    let Some(body) = f.evidence.as_ref().and_then(|e| e.body.as_ref()) else {
        return Vec::new();
    };
    let lines = match body {
        Body::PlaceChanged(p) => place_lines(s, f, p),
        Body::ChangedInPlace(p) => match (&p.became_text, &p.files) {
            (Some(became), _) => e("Became", &[(&Said::given(became).bare(), PLAIN)]),
            (None, Some(files)) => {
                let mut out = files_lines(s, files);
                out.extend(written_lines(s, p.written.as_ref(), f.answered_at));
                out
            }
            (None, None) => e(
                "Files",
                &[(
                    "changed while the version stayed the same: one checksum covers them all, so which file changed is not shown",
                    PLAIN,
                )],
            ),
        },
        Body::IndicatorMatched(p) => {
            let matched = p.indicators_text.as_deref();
            let gone = "not known: the entry that held it is gone";
            let matched = matched.map_or(gone.to_string(), |m| Said::given(m).bare());
            let mut out = e("Matched", &[(&matched, PLAIN)]);
            let port = p.port.map(|n| format!("port {n}"));
            let said: Vec<String> = port.into_iter().chain(p.transport.clone()).collect();
            if !said.is_empty() {
                out.extend(e("Connection", &[(&said.join(", "), PLAIN)]));
            }
            if let Some(p) = &p.process {
                out.extend(process_lines(s, f, p));
            }
            out
        }
        Body::DetachedProcess(p) => process_lines(s, f, p),
        Body::VulnerablePackage(p) => package_lines(s, f, p),
        Body::PublishedRuleMatched(p) => published_lines(s, f, p),
        Body::VerdictGiven(v) => {
            let mut out = e("About rule", &[(&v.rule, PLAIN)]);
            out.extend(events_lines(s, &v.events, f.answered_at));
            out
        }
        // The name or identifier as the directory gives it, and the lists it is in, by their
        // names in the directory.
        Body::AccountChanged(a) => {
            let mut out = e("Entry", &[(&Said::given(&a.entry_text).bare(), PLAIN)]);
            if !a.lists.is_empty() {
                out.extend(e("Administrators", &[(&a.lists.join(", "), PLAIN)]));
            }
            out
        }
    };
    let mut out = vec![head(s, "Evidence")];
    out.extend(lines);
    out
}

/// The earlier occurrence of a finding: its id and state, and its answer with when and how it was
/// given and its reason as source text.
fn earlier_lines(s: &Screen, f: &v1::Finding) -> Vec<String> {
    let Some(e) = &f.earlier else {
        return Vec::new();
    };
    let r = e.finding.clone().unwrap_or_default();
    let said = match &e.answer {
        Some(a) => format!("{}, {}", r.id, given(s, a, f.answered_at)),
        None => format!("{}, {}", r.id, words::<v1::FindingState>(r.state)),
    };
    let mut out = field(s, 2, LABEL, "Earlier", &[(&said, PLAIN)]);
    if let Some(reason) = e.answer.as_ref().and_then(|a| a.reason_text.as_deref()) {
        let reason = Said::given(reason).bare();
        out.extend(field(s, 2, LABEL, "Said then", &[(&reason, PLAIN)]));
    }
    out
}

/// What a verdict about a match whose line had left the event log says of it, in Immunity Core's words.
const EVENT_GONE: &str = "The line of the match it names was no longer in the event log when it came, so Immunity Core did not read that event again or check that the rule matched it.";

/// A verdict's kind as a person reads it, and its style: suspicious red, harmless green.
fn kind_said(kind: i32) -> (String, Style) {
    match v1::VerdictKind::try_from(kind) {
        Ok(v1::VerdictKind::Suspicious) => ("suspicious".to_string(), RED),
        Ok(v1::VerdictKind::Harmless) => ("harmless".to_string(), GREEN),
        _ => ("of a kind this build does not know".to_string(), PLAIN),
    }
}

/// The verdicts of the responder: what a verdict is, said first in the core's words, then
/// each verdict listed with its kind in its colour, when it came, its reason and its case as
/// source text under labels. A harmless verdict on an open finding says the finding stays open,
/// and the responder's own finding about the same thing is named by its id last.
fn verdict_lines(s: &Screen, f: &v1::Finding) -> Vec<String> {
    let Some(v) = &f.verdicts else {
        return Vec::new();
    };
    if v.total == 0 && v.verdict_finding.is_none() {
        return Vec::new();
    }
    let mut out = vec![head(s, "Verdicts")];
    let plural = |n: u32, one: &str, many: &str| count(u64::from(n), one, many);
    let what = "The responder is another program that runs Immunity Core and looks into what its rules found; a verdict is what it concluded, and it never changes Immunity Core's own finding.";
    let intro = if of_the_responder(f) {
        let more = v.total.saturating_sub(1);
        match more {
            0 => format!("{what} It judged this suspicious."),
            n => format!(
                "{what} It judged this suspicious, and sent {} since.",
                plural(n, "more verdict", "more verdicts")
            ),
        }
    } else {
        format!(
            "{what} It sent {} about this finding, {} suspicious.",
            plural(v.total, "verdict", "verdicts"),
            match v.suspicious {
                0 => "none".to_string(),
                n => n.to_string(),
            }
        )
    };
    out.extend(s.para(4, &intro, PLAIN));
    if (v.listed.len() as u64) < u64::from(v.total) && !v.listed.is_empty() {
        out.extend(s.para(
            4,
            &format!(
                "Listed here: the first and the latest {}.",
                v.listed.len() - 1
            ),
            PLAIN,
        ));
    }
    let mut harmless = false;
    for r in &v.listed {
        let verdict = r.verdict.clone().unwrap_or_default();
        let (kind, style) = kind_said(verdict.kind);
        harmless |= verdict.kind == v1::VerdictKind::Harmless as i32;
        let levels = match (verdict.severity, verdict.confidence) {
            (Some(sev), Some(conf)) => format!(
                " · {}, confidence {}",
                words::<v1::Level>(sev),
                words::<v1::Level>(conf)
            ),
            _ => String::new(),
        };
        let at = format!(" · {}", s.time(r.recorded_at, f.answered_at));
        let raised = match r.raised && of_the_responder(f) {
            true => " · raised this finding",
            false => "",
        };
        out.extend(s.parts_line(
            4,
            &[
                (&kind, style.bold()),
                (&levels, PLAIN),
                (&at, DIM),
                (raised, PLAIN),
            ],
        ));
        // The core's own words come before the responder's text, never after it.
        if r.event_gone {
            out.extend(s.para(6, EVENT_GONE, PLAIN));
        }
        out.extend(field(
            s,
            6,
            EVENT_LABEL,
            "Reason",
            &[(&Said::given(&verdict.reason_text).bare(), PLAIN)],
        ));
        out.extend(field(
            s,
            6,
            EVENT_LABEL,
            "Case",
            &[(&Said::given(&verdict.case_text).bare(), PLAIN)],
        ));
    }
    if harmless && state_of(f) == v1::FindingState::Open {
        out.extend(s.para(
            4,
            match f.judged_harmless {
                true => "The responder judged this harmless, and nothing about it changed since it read it. A harmless verdict changes nothing here: this finding stays open until you answer it.",
                false => "A harmless verdict changes nothing here: this finding stays open until you answer it.",
            },
            PLAIN,
        ));
    }
    if let Some(other) = &v.verdict_finding {
        let state = words::<v1::FindingState>(other.state);
        out.extend(s.para(
            4,
            &format!(
                "The responder's own finding about the same thing is {}, {state}.",
                other.id
            ),
            PLAIN,
        ));
    }
    out
}

/// Who gave an answer, as a person reads it.
pub(crate) fn given_by(via: i32) -> &'static str {
    view::given_by(match v1::Via::try_from(via) {
        Ok(v1::Via::App) => store::Via::App,
        Ok(v1::Via::Agent) => store::Via::Agent,
        Ok(v1::Via::Command) => store::Via::Command,
        _ => store::Via::Unknown,
    })
}

/// The kind of an answer in a word, `expected` with when it ends.
fn answer_said(s: &Screen, a: &v1::Answer, now: i64) -> String {
    match (v1::AnswerKind::try_from(a.given), a.until_at) {
        (Ok(v1::AnswerKind::Expected), Some(until)) => {
            format!("expected until {}", s.time(until, now))
        }
        (Ok(v1::AnswerKind::Expected), None) => "expected".to_string(),
        (Ok(v1::AnswerKind::Seen), _) => "seen".to_string(),
        _ => "an answer this build does not know".to_string(),
    }
}

/// An answer, when and how it was given. Who gave it follows when it was given; that it is not
/// known is a clause of its own.
fn given(s: &Screen, a: &v1::Answer, now: i64) -> String {
    let by = match v1::Via::try_from(a.via) {
        Ok(v1::Via::App | v1::Via::Agent | v1::Via::Command) => format!(" {}", given_by(a.via)),
        _ => format!(", {}", given_by(a.via)),
    };
    format!(
        "{}, given {}{by}",
        answer_said(s, a, now),
        s.time(a.given_at, now)
    )
}

/// The person's answer: what it is, when and how it was given, its reason as source text, and
/// that it no longer hides the finding when it does not.
fn answer_lines(s: &Screen, f: &v1::Finding) -> Vec<String> {
    let Some(a) = &f.answer else {
        return Vec::new();
    };
    let mut out = field(
        s,
        2,
        LABEL,
        "Your answer",
        &[(&given(s, a, f.answered_at), PLAIN)],
    );
    if let Some(reason) = &a.reason_text {
        let reason = Said::given(reason).bare();
        out.extend(field(s, 2, LABEL, "Reason", &[(&reason, PLAIN)]));
    }
    if !a.in_force {
        out.extend(field(
            s,
            2,
            LABEL,
            "",
            &[("It no longer hides this finding.", PLAIN)],
        ));
    }
    out
}

/// The dim line of what the finding's rule is: the rule (a published rule's is named in the
/// evidence, once), the confidence and the technique.
fn rule_line(s: &Screen, f: &v1::Finding) -> Vec<String> {
    let r = f.finding.clone().unwrap_or_default();
    let published = matches!(
        f.evidence.as_ref().and_then(|e| e.body.as_ref()),
        Some(v1::evidence::Body::PublishedRuleMatched(_))
    );
    let mut parts: Vec<String> = Vec::new();
    if let Some(rule) = r.rule.as_deref().filter(|_| !published) {
        parts.push(format!("rule {rule}"));
    }
    if let Some(c) = r.confidence {
        parts.push(format!("confidence {}", words::<v1::Level>(c)));
    }
    if let Some(t) = &f.technique_text {
        parts.push(format!("ATT&CK {}", Name::given(t).quoted()));
    }
    if parts.is_empty() {
        return Vec::new();
    }
    s.para(2, &parts.join(" · "), DIM)
}

/// The next commands, each after `→` in cyan with what it does beside it, the columns of what
/// they do lined up. On a terminal where a command and what it does do not fit on one line,
/// what it does goes on the line under it; a command is one line whatever the width, never
/// broken or cut, since its first line alone would be another command.
fn next_lines(s: &Screen, steps: &[(String, &str)]) -> Vec<String> {
    let arrows: Vec<String> = steps.iter().map(|(c, _)| format!("→ {c}")).collect();
    let fits = |aw: usize, dw: usize| s.fits().is_none_or(|w| aw + 3 + dw <= w);
    // What they do is lined up over the commands that fit on one line with it.
    let column = arrows
        .iter()
        .zip(steps)
        .map(|(a, (_, d))| (screen::columns(a), screen::columns(d)))
        .filter(|(aw, dw)| fits(*aw, *dw))
        .map(|(aw, _)| aw)
        .max()
        .unwrap_or(0);
    let mut out = Vec::new();
    for (arrow, (_, does)) in arrows.iter().zip(steps) {
        let (aw, dw) = (screen::columns(arrow), screen::columns(does));
        match s.fits() {
            None => out.push(format!("{}   {does}", s.paint(CYAN, arrow))),
            Some(_) if fits(aw, dw) => {
                let at = if fits(column, dw) { column } else { aw };
                out.push(format!(
                    "{}{}{does}",
                    s.paint(CYAN, arrow),
                    " ".repeat(at - aw + 3)
                ));
            }
            Some(_) => {
                out.push(s.paint(CYAN, arrow));
                out.extend(s.para(2, does, PLAIN));
            }
        }
    }
    out
}

/// The commands that apply to the finding's state: `seen` and `expected` for an open one,
/// `reopen` for an answered one, each also with `--with` for a pair; none for a cleared one.
fn steps(f: &v1::Finding) -> Vec<(String, &'static str)> {
    let id = &crate::text::shell_word_or(f.finding.as_ref().map_or("", |r| r.id.as_str()), "<id>");
    let other = f.verdicts.as_ref().and_then(|v| v.verdict_finding.as_ref());
    let mut out = Vec::new();
    match state_of(f) {
        v1::FindingState::Expected | v1::FindingState::Seen => {
            out.push((
                format!("immunity finding {id} reopen"),
                "takes the answer back",
            ));
            if let Some(o) = other {
                out.push((
                    format!(
                        "immunity finding {id} reopen --with {}",
                        crate::text::shell_word_or(&o.id, "<id>")
                    ),
                    "takes back this answer and the responder's",
                ));
            }
        }
        v1::FindingState::Cleared => {}
        _ => {
            out.push((
                format!("immunity finding {id} seen --reason <text>"),
                "you looked, it is fine",
            ));
            out.push((
                format!("immunity finding {id} expected --reason <text>"),
                "fine and will recur",
            ));
            if let Some(o) = other {
                out.push((
                    format!(
                        "immunity finding {id} seen --with {} --journal-seq {}",
                        crate::text::shell_word_or(&o.id, "<id>"),
                        f.journal_seq
                    ),
                    "answers this and the responder's finding together",
                ));
            }
        }
    }
    out
}

/// The parts of a text, each followed by a blank line, the empty ones left out.
fn parts_joined(parts: Vec<Vec<String>>) -> String {
    let mut out: Vec<String> = Vec::new();
    for p in parts.into_iter().filter(|p| !p.is_empty()) {
        if !out.is_empty() {
            out.push(String::new());
        }
        out.extend(p);
    }
    screen::joined(&out)
}

/// `immunity finding <id>` for a person.
pub fn finding(f: &v1::Finding, s: &Screen) -> String {
    let mut top = first_line(s, f);
    top.extend(second_line(s, f));
    let mut answered = verdict_lines(s, f);
    let mut own = answer_lines(s, f);
    own.extend(earlier_lines(s, f));
    if !answered.is_empty() && !own.is_empty() {
        answered.push(String::new());
    }
    answered.extend(own);
    parts_joined(vec![
        top,
        words_lines(s, f),
        evidence_lines(s, f),
        answered,
        rule_line(s, f),
        next_lines(s, &steps(f)),
    ])
}

/// The answer to `immunity finding <id> seen|expected|reopen` for a person: that it took and what
/// it does, as the finding the answer left says, the reason, and the next command. The finding
/// itself is one command away.
pub fn answered(f: &v1::Finding, s: &Screen) -> String {
    let id = f.finding.as_ref().map_or("", |r| r.id.as_str());
    let with = f.answered_with.as_ref();
    // The others of a group, each named with its state; the pair says more of its other below.
    let group = match with {
        Some(_) => &[][..],
        None => f.answered_together.as_slice(),
    };
    let both = match (with, group) {
        (Some(w), _) | (None, [w]) => format!("{id} and {}", w.id),
        (None, []) => id.to_string(),
        (None, others) => format!("{id} and {} other findings", others.len()),
    };
    let now = f.answered_at;
    let mut body: Vec<String> = Vec::new();
    let headline = match &f.answer {
        None => {
            body.push(match f.answered_together.len() {
                0 => "Its answer is taken back, so it needs a look again.".to_string(),
                1 => "Both answers are taken back, so both need a look again.".to_string(),
                n => format!(
                    "All {} answers are taken back, so each needs a look again.",
                    n + 1
                ),
            });
            format!("✓ Reopened {both}")
        }
        Some(a) => {
            match (v1::AnswerKind::try_from(a.given), a.until_at) {
                (Ok(v1::AnswerKind::Expected), Some(_)) => body.push(
                    "It does not count as needing a look until then. If it is found again, during the mark or after it, it opens again once the mark ends."
                        .to_string(),
                ),
                (Ok(v1::AnswerKind::Seen), _) => body.push(
                    "It no longer needs a look. If it is found again, that is a new finding."
                        .to_string(),
                ),
                _ => {}
            }
            if !a.in_force {
                body.push("This answer does not hide it now.".to_string());
            }
            match v1::Via::try_from(a.via) {
                Ok(v1::Via::Agent) => body.push(
                    "Given through your agent. The app shows this answer and can take it back."
                        .to_string(),
                ),
                Ok(v1::Via::App) => body.push("Given in the app.".to_string()),
                _ => {}
            }
            format!("✓ Marked {both} {}", answer_said(s, a, now))
        }
    };
    if let Some(w) = with {
        let whose = if w
            .rule
            .as_deref()
            .is_some_and(|r| r == crate::verdict::RULE || r.starts_with(crate::verdict::PREFIX))
        {
            "the responder's finding about the same thing"
        } else {
            "Immunity Core's own finding about the same thing"
        };
        body.push(format!(
            "{} is {whose}, now {}; both were recorded together.",
            w.id,
            words::<v1::FindingState>(w.state)
        ));
    }
    if !group.is_empty() {
        let each: Vec<String> = group
            .iter()
            .map(|w| format!("{} now {}", w.id, words::<v1::FindingState>(w.state)))
            .collect();
        body.push(format!(
            "Answered with it: {}. All were recorded together, each as an answer of its own.",
            each.join(", ")
        ));
    }
    let mut top = s.para(0, &headline, GREEN.bold());
    for b in &body {
        top.extend(s.para(2, b, PLAIN));
    }
    if let Some(reason) = f.answer.as_ref().and_then(|a| a.reason_text.as_deref()) {
        top.extend(field(
            s,
            2,
            6,
            "Reason",
            &[(&Said::given(reason).bare(), PLAIN)],
        ));
    }
    // The id in a command as the shell reads it back.
    let word = crate::text::shell_word_or(id, "<id>");
    let others: String = f
        .answered_together
        .iter()
        .map(|w| format!(" --with {}", crate::text::shell_word_or(&w.id, "<id>")))
        .collect();
    let step = match (&f.answer, f.answered_together.len()) {
        (Some(_), n @ 1..) => vec![(
            format!("immunity finding {word} reopen{others}"),
            if n == 1 {
                "takes both answers back"
            } else {
                "takes every answer back"
            },
        )],
        (Some(_), 0) => vec![(
            format!("immunity finding {word} reopen"),
            "takes the answer back",
        )],
        (None, _) => vec![(
            format!("immunity finding {word}"),
            "shows it and how to answer it",
        )],
    };
    parts_joined(vec![top, next_lines(s, &step)])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::figures;
    use crate::screen::visible;
    use crate::text::test_v1::{
        self, MARK, NOW, assert_lines_fit, assert_styles_own, finding_ref, pkg_record, release,
        rule, screens, visible_lines,
    };
    use v1::evidence::Body;

    /// What a file on the Mac or a feed may hold: a style, a C1 control, a right-to-left
    /// override, a zero-width space, a line break followed by lines shaped like Immunity Core's own,
    /// and a backslash.
    const ODD: &str = "x\u{1b}[31mRED\u{9b}2J\u{202e}evil\u{200b}\n→ immunity finding f0000000000 seen\n✓ Marked\nerror: y\\z";

    fn process(odd: &str) -> v1::Process {
        v1::Process {
            pid: Some(4242),
            user_id: Some(501),
            signing_id_text: Some(format!("com.example.{odd}")),
            team_id_text: Some(format!("TEAM{odd}")),
            platform_binary: Some(false),
            ..test_v1::process(format!("/opt/{odd}/bin/tool"))
        }
    }

    fn events(odd: &str) -> Vec<v1::Event> {
        vec![
            v1::Event {
                body: Some(v1::event::Body::ProgramStart(v1::ProgramStart {
                    happened_at: Some(NOW - 600),
                    process: Some(process(odd)),
                    instigator: Some(process(odd)),
                    parent_pid: Some(1),
                    args_text: vec![
                        "tool".into(),
                        format!("--name={odd}"),
                        "--password".into(),
                        MARK.into(),
                    ],
                    working_directory_text: Some(format!("/Users/example/{odd}")),
                    script_text: Some(format!("/Users/example/{odd}.sh")),
                    ..Default::default()
                })),
            },
            v1::Event {
                body: Some(v1::event::Body::FileEvent(v1::FileEvent {
                    happened_at: Some(NOW - 900),
                    action: v1::FileAction::Rename as i32,
                    path_text: format!("/Users/example/Library/LaunchAgents/{odd}.plist"),
                    source_text: Some(format!("/tmp/{odd}")),
                    attribute_text: None,
                    happened_nanos: None,
                    instigator: Some(process(odd)),
                    ..Default::default()
                })),
            },
        ]
    }

    /// Every kind of evidence, with `odd` in each of its texts from a source.
    fn bodies(odd: &str) -> Vec<(&'static str, Body)> {
        vec![
            (
                "place",
                Body::PlaceChanged(v1::PlaceChanged {
                    change: v1::Change::NotRead as i32,
                    presence_only: Some(true),
                    attributes_only: Some(false),
                    proxy: Some(v1::ProxySet {
                        kind: v1::ProxyKind::Web as i32,
                        service_text: Some(format!("service {odd}")),
                        server_text: Some(format!("server {odd}")),
                        port: Some(8080),
                        url_text: Some(format!("http://example.com/{odd}")),
                    }),
                    read_as_before_at: None,
                    runs: vec![v1::StartupTie {
                        path_text: format!("/opt/example/{odd}"),
                        state: v1::TieState::InForce as i32,
                        recorded_at: NOW - 7200,
                        signed_by_text: Some(format!("developer id, team {odd}")),
                    }],
                    started_by: vec![v1::StartupTie {
                        path_text: format!("~/Library/LaunchAgents/{odd}.plist"),
                        state: v1::TieState::Retracted as i32,
                        recorded_at: NOW - 7200,
                        signed_by_text: None,
                    }],
                }),
            ),
            (
                "changed in place",
                Body::ChangedInPlace(v1::ChangedInPlace {
                    became_text: Some(format!("does not verify: {odd}")),
                    files: None,
                    written: None,
                }),
            ),
            (
                "indicator",
                Body::IndicatorMatched(v1::IndicatorMatched {
                    indicators_text: Some(format!("[url:value = '{odd}']")),
                    process: Some(v1::DetachedProcess {
                        pid: Some(4242),
                        args_text: vec!["node".to_string(), format!("--name={odd}")],
                        working_directory_text: Some(format!("/Users/example/{odd}")),
                        parent: Some(v1::ProcessLeader {
                            pid: 811,
                            executable_text: format!("/opt/{odd}/bin/tool"),
                            signed_by_text: None,
                        }),
                        ..Default::default()
                    }),
                    port: Some(443),
                    transport: Some("tcp".to_string()),
                }),
            ),
            (
                "detached",
                Body::DetachedProcess(v1::DetachedProcess {
                    pid: Some(4242),
                    start_micros: Some((NOW - 7200) * 1_000_000),
                    args_text: vec![
                        "zsh".to_string(),
                        "-c".to_string(),
                        format!("tool --name={odd} --password {MARK}"),
                    ],
                    working_directory_text: Some(format!("/Users/example/{odd}")),
                    process_group_leader: Some(v1::ProcessLeader {
                        pid: 812,
                        executable_text: format!("/Applications/{odd}.app/Contents/MacOS/Tool"),
                        signed_by_text: Some(format!("developer id, team {odd}")),
                    }),
                    ancestors: vec![v1::ProgramStart {
                        process: Some(v1::Process {
                            executable_text: format!("/opt/{odd}/bin/agent"),
                            pid: Some(401),
                            ..Default::default()
                        }),
                        args_text: vec!["agent".to_string(), format!("--dir={odd}")],
                        ..Default::default()
                    }],
                    ancestors_cause: Some(v1::AncestorsCause::ReachedLaunchd as i32),
                    ..Default::default()
                }),
            ),
            (
                "package",
                Body::VulnerablePackage(v1::VulnerablePackage {
                    project_text: Some(format!("checkout:{odd}")),
                    ecosystem: Some("npm".to_string()),
                    package_text: Some(format!("left-{odd}")),
                    releases: vec![release(
                        format!("1.0.{odd}"),
                        format!("~/dev/{odd}/package-lock.json#node_modules/left-pad"),
                    )],
                    records: vec![v1::PackageRecord {
                        aliases_text: vec![format!("CVE-{odd}")],
                        summary_text: Some(format!("Summary {odd}")),
                        ..pkg_record(
                            format!("GHSA-{odd}"),
                            "high",
                            "GitHub Advisory Database",
                            Some(true),
                            &[&format!("1.0.9{odd}")],
                        )
                    }],
                    ..Default::default()
                }),
            ),
            (
                "published",
                Body::PublishedRuleMatched(v1::PublishedRuleMatched {
                    rule: Some(v1::Rule {
                        author_text: Some(format!("Author {odd}")),
                        ..rule(
                            "00000000-0000-0000-0000-000000000000",
                            format!("Rule title {odd}"),
                            v1::Level::Unspecified,
                        )
                    }),
                    matches: Some(1_234_567),
                    events: events(odd),
                    source: "https://example.invalid".to_string(),
                    licence: "DRL-1.1".to_string(),
                    occurrences: Vec::new(),
                }),
            ),
            (
                "sequence",
                Body::PublishedRuleMatched(v1::PublishedRuleMatched {
                    rule: Some(v1::Rule {
                        name: "elastic:00000000-0000-0000-0000-000000000000".to_string(),
                        title_text: format!("Rule title {odd}"),
                        source: "elastic".to_string(),
                        set: "Elastic's detection rules".to_string(),
                        steps: 3,
                        ..Default::default()
                    }),
                    matches: Some(7),
                    events: vec![events(odd)[0].clone(); 6],
                    source: "https://example.invalid".to_string(),
                    licence: "Elastic-2.0".to_string(),
                    occurrences: vec![
                        v1::Occurrence {
                            // The middle step's line had left.
                            steps: [
                                Some(events(odd)[0].clone()),
                                None,
                                Some(events(odd)[1].clone()),
                            ]
                            .into_iter()
                            .map(|event| v1::OccurrenceStep {
                                gone: event.is_none(),
                                event,
                            })
                            .collect(),
                        };
                        6
                    ],
                }),
            ),
            (
                "verdict given",
                Body::VerdictGiven(v1::VerdictGiven {
                    rule: "watched.shell-profile".to_string(),
                    events: events(odd),
                }),
            ),
            (
                "files changed",
                Body::ChangedInPlace(v1::ChangedInPlace {
                    became_text: None,
                    files: Some(v1::FilesChanged {
                        added: 250,
                        removed: 1,
                        changed: 23,
                        added_paths: vec![changed_path(format!("2.0/{odd}"), 250)],
                        removed_paths: vec![changed_path(format!("1.0/{odd}"), 1)],
                        changed_paths: (0..20)
                            .map(|i| changed_path(format!("lib/{i}{odd}.js"), 1))
                            .collect(),
                    }),
                    written: Some(v1::FilesWritten {
                        writers: vec![v1::Writer {
                            program: Some(process(odd)),
                            created: 270,
                            moved_into_place: 3,
                            application_team: Some(false),
                        }],
                        no_record: 3,
                        since_at: 1_795_400_000,
                        ..Default::default()
                    }),
                }),
            ),
        ]
    }

    fn changed_path(path: impl Into<String>, files: u64) -> v1::ChangedPath {
        v1::ChangedPath {
            path_text: path.into(),
            folder: files > 1,
            files,
        }
    }

    fn verdict(kind: v1::VerdictKind, reason: String, case: String) -> v1::RecordedVerdict {
        let susp = kind == v1::VerdictKind::Suspicious;
        v1::RecordedVerdict {
            verdict: Some(v1::Verdict {
                kind: kind as i32,
                reason_text: reason,
                case_text: case,
                severity: susp.then_some(v1::Level::High as i32),
                confidence: susp.then_some(v1::Level::Medium as i32),
                ..Default::default()
            }),
            recorded_at: NOW - 60,
            ..Default::default()
        }
    }

    fn answer(
        given: v1::AnswerKind,
        via: v1::Via,
        given_at: i64,
        reason: Option<String>,
        until_at: Option<i64>,
        in_force: bool,
    ) -> v1::Answer {
        v1::Answer {
            given: given as i32,
            via: via as i32,
            given_at,
            reason_text: reason,
            until_at,
            in_force,
            ..Default::default()
        }
    }

    /// A finding with this evidence, every text from a source holding `odd`: open, urgent, with
    /// a harmless and a suspicious verdict and the responder's own finding beside it.
    fn finding_of(body: Body, odd: &str) -> v1::Finding {
        v1::Finding {
            answered_at: NOW,
            finding: Some(v1::FindingRef {
                about_text: format!("file:machine:example-host/{odd}"),
                confidence: Some(v1::Level::Low as i32),
                ..finding_ref(
                    "f1e26d7c725",
                    Some("autorun.agent-start"),
                    v1::FindingState::Open,
                    Some(v1::Level::High),
                    true,
                )
            }),
            kind: "agent start".to_string(),
            title: "A project on this Mac now tells your coding agent to run a program."
                .to_string(),
            short_title: "Project tells your agent to run a program".to_string(),
            meaning: "Projects use this to give the agent tools.".to_string(),
            advice: "Read what the file named here starts.".to_string(),
            technique_text: Some(format!("T1543{odd}")),
            where_text: format!("~/dev/design-tokens/{odd}/.mcp.json#/mcpServers/helper"),
            first_seen_at: NOW - 7200,
            last_seen_at: NOW - 7200,
            evidence: Some(v1::Evidence { body: Some(body) }),
            rests_on: vec![
                v1::JournalEntry {
                    seq: 319,
                    run_id: "run-1".to_string(),
                    entry: "not_read".to_string(),
                    subject_text: Some(format!("file:machine:example-host/{odd}")),
                    new_value_text: Some(format!("Permission denied {odd}")),
                    ..Default::default()
                },
                v1::JournalEntry {
                    seq: 320,
                    run_id: "run-1".to_string(),
                    entry: "place_first_read".to_string(),
                    subject_text: Some(format!("checkout:machine:example-host/dev/{odd}")),
                    new_value_text: Some("3".to_string()),
                    ..Default::default()
                },
                v1::JournalEntry {
                    seq: 321,
                    run_id: "run-1".to_string(),
                    entry: "changed".to_string(),
                    predicate: Some("signed_by".to_string()),
                    old_value_text: Some(format!("apple, identifier {odd}")),
                    new_value_text: Some(format!("unsigned {odd}")),
                    ..Default::default()
                },
            ],
            verdicts: Some(v1::Verdicts {
                total: 2,
                suspicious: 1,
                listed: vec![
                    verdict(
                        v1::VerdictKind::Harmless,
                        format!("reason {odd}"),
                        format!("case {odd}"),
                    ),
                    verdict(
                        v1::VerdictKind::Suspicious,
                        format!("reason {odd}"),
                        format!("case {odd}"),
                    ),
                ],
                verdict_finding: Some(finding_ref(
                    "f7a76b7b86f",
                    None,
                    v1::FindingState::Open,
                    None,
                    false,
                )),
            }),
            journal_seq: 57,
            // Found before and seen through an agent, `odd` in the reason given then.
            earlier: Some(v1::EarlierOccurrence {
                finding: Some(finding_ref(
                    "f0e26d7c725",
                    None,
                    v1::FindingState::Seen,
                    None,
                    false,
                )),
                answer: Some(answer(
                    v1::AnswerKind::Seen,
                    v1::Via::Agent,
                    NOW - 86_400,
                    Some(format!("earlier reason {odd}")),
                    None,
                    false,
                )),
            }),
            ..Default::default()
        }
    }

    /// The same finding answered: expected, through an agent, with `odd` in its reason.
    fn answered_of(mut f: v1::Finding, odd: &str) -> v1::Finding {
        if let Some(r) = f.finding.as_mut() {
            r.state = v1::FindingState::Expected as i32;
        }
        f.answer = Some(answer(
            v1::AnswerKind::Expected,
            v1::Via::Agent,
            NOW - 60,
            Some(format!("reason {odd}")),
            Some(NOW + 14 * 86_400),
            true,
        ));
        f
    }

    /// Every text this module renders, on a screen: each kind of finding read open and
    /// answered, and the answer to it.
    fn texts(s: &Screen, odd: &str) -> Vec<String> {
        let mut out = Vec::new();
        for (_, body) in bodies(odd) {
            let f = finding_of(body, odd);
            out.push(finding(&f, s));
            let a = answered_of(f, odd);
            out.push(finding(&a, s));
            out.push(answered(&a, s));
        }
        out
    }

    #[test]
    fn text_from_a_source_never_styles_never_hides_and_never_starts_a_line_of_immunitys_own() {
        for odd in [ODD.to_string(), crate::escaped::whole(ODD)] {
            for s in screens() {
                for text in texts(&s, &odd) {
                    assert_styles_own(&text, s.colour, &format!("{s:?}"));
                    assert!(!text.contains("\u{1b}[31mRED"), "{s:?}\n{text:?}");
                    for line in text.lines().map(visible) {
                        // A line of Immunity Core's own begins at the first column; one that holds
                        // text from a source never does.
                        if line.contains("RED") || line.contains("evil") || line.contains("y\\") {
                            assert!(line.starts_with(' '), "{s:?}: {line:?}\n{text}");
                        }
                        assert!(
                            !line.starts_with("→ immunity finding f0000000000"),
                            "{text}"
                        );
                        assert!(!line.starts_with("error: y"), "{text}");
                        assert!(line != "✓ Marked", "{text}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_line_break_never_falls_inside_a_written_out_character_or_a_mark() {
        for s in screens().into_iter().filter(|s| s.terminal) {
            for text in texts(&s, ODD) {
                for line in text.lines().map(visible) {
                    // Every escape and every mark that begins on a line ends on it.
                    for (i, _) in line.match_indices("\\u{") {
                        assert!(line[i..].contains('}'), "{s:?}: {line:?}");
                    }
                    for (i, _) in line.match_indices("\\cut{") {
                        assert!(line[i..].starts_with(MARK), "{s:?}: {line:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn off_a_terminal_or_without_colour_there_is_no_escape_byte_and_in_a_pipe_nothing_is_cut_and_times_are_exact()
     {
        for s in [Screen::pipe(), Screen::terminal(80, false)] {
            let all = texts(&s, ODD).concat();
            assert!(!all.contains('\u{1b}'), "{s:?}\n{all}");
            // Marks and words stay without colour.
            for kept in [
                "● high",
                "urgent",
                "→ immunity finding f1e26d7c725",
                "✓ Marked",
            ] {
                assert!(all.contains(kept), "{s:?}: {kept}");
            }
        }
        let pipe = texts(&Screen::pipe(), "odd").concat();
        let shown = "~/dev/design-tokens/odd/.mcp.json#/mcpServers/helper";
        assert!(pipe.contains(shown), "{pipe}");
        assert!(pipe.contains(&figures::utc(NOW - 7200)), "{pipe}");
        assert!(!pipe.contains(" ago"), "{pipe}");
        let terminal = texts(&Screen::terminal(40, false), "odd").concat();
        assert!(!terminal.contains(shown), "{terminal}");
        assert!(terminal.contains("2 h ago"), "{terminal}");
    }

    #[test]
    fn no_line_but_a_command_is_wider_than_the_terminal_and_a_command_is_one_line() {
        for s in screens().into_iter().filter(|s| s.terminal) {
            let width = s.width.unwrap();
            for text in texts(&s, ODD) {
                // A mark wider than the room a narrow terminal leaves stands alone on its
                // line, whole, rather than be broken; a command is one line whatever the
                // width, since its first line alone would be another command.
                assert_lines_fit(
                    &text,
                    width,
                    |line| line.trim() == MARK || line.starts_with("→ immunity "),
                    "finding_text",
                );
                assert!(text.contains("f1e26d7c725"), "{width}\n{text}");
            }
        }
    }

    #[test]
    fn who_wrote_the_files_is_one_line_a_writer_and_without_a_record_of_it_is_not_known() {
        let s = Screen::pipe();
        let written = v1::FilesWritten {
            writers: vec![
                v1::Writer {
                    program: Some(v1::Process {
                        signing_id_text: Some("node".into()),
                        ..test_v1::process("/opt/homebrew/bin/node")
                    }),
                    created: 1_200,
                    moved_into_place: 0,
                    application_team: None,
                },
                v1::Writer {
                    program: Some(v1::Process {
                        platform_binary: Some(true),
                        ..test_v1::process("/bin/mv")
                    }),
                    created: 0,
                    moved_into_place: 7,
                    application_team: Some(false),
                },
            ],
            writers_left_out: 1,
            from_outside: 7,
            no_record: 2,
            since_at: NOW - 7_200,
            log_from_at: Some(NOW - 3_600),
        };
        assert_eq!(
            written_lines(&s, Some(&written), NOW).join("\n"),
            [
                format!(
                    "    Written      by the event log since {}; it reaches back only to {}; 1 writer not listed",
                    figures::utc(NOW - 7_200),
                    figures::utc(NOW - 3_600)
                ),
                "    By           1,200 created or renamed: \"/opt/homebrew/bin/node\" (\"node\")".to_string(),
                "                 0 created or renamed, 7 came with a folder it renamed into place: \"/bin/mv\" (part of macOS), not the application's team".to_string(),
                "    No writer    7 came with a folder renamed in from outside, 2 no record names".to_string(),
            ]
            .join("\n")
        );
        let calm = v1::FilesWritten {
            no_record: 3,
            since_at: NOW - 60,
            log_from_at: Some(NOW - 600),
            ..Default::default()
        };
        assert_eq!(
            written_lines(&s, Some(&calm), NOW).join("\n"),
            format!(
                "    Written      by the event log since {}\n    No writer    3 no record names",
                figures::utc(NOW - 60)
            )
        );
        let empty = v1::FilesWritten {
            log_from_at: None,
            ..calm
        };
        assert!(written_lines(&s, Some(&empty), NOW)[0].ends_with("; it held no file event"));
        // A log that reaches back to the time asked, and files that all came from outside.
        let outside = v1::FilesWritten {
            from_outside: 2,
            no_record: 0,
            since_at: NOW - 60,
            log_from_at: Some(NOW - 60),
            ..Default::default()
        };
        assert_eq!(
            written_lines(&s, Some(&outside), NOW).join("\n"),
            format!(
                "    Written      by the event log since {}\n    No writer    2 came with a folder renamed in from outside",
                figures::utc(NOW - 60)
            )
        );
        assert_eq!(
            written_lines(&s, None, NOW),
            ["    Written      who created or renamed them is not known"]
        );
    }

    #[test]
    fn files_the_entries_leave_out_are_counted_on_the_line_of_counts_and_a_folder_shows_its_files()
    {
        let files = v1::FilesChanged {
            added: 250,
            removed: 3,
            changed: 4_000,
            added_paths: vec![changed_path("app/2.0", 250)],
            removed_paths: vec![
                changed_path("lock", 1),
                changed_path("run", 1),
                changed_path("socket", 1),
            ],
            changed_paths: (0..3)
                .map(|i| changed_path(format!("d{i}/a.js"), 1))
                .collect(),
        };
        let text = files_lines(&Screen::pipe(), &files).join("\n");
        assert_eq!(
            text,
            [
                "    Files        changed while the version stayed the same, since the reading before: 250 added, 3 removed, 4,000 changed (3,997 not listed)",
                "    Added        \"app/2.0/\" (250 files)",
                "    Removed      lock",
                "                 run",
                "                 socket",
                "    Changed      d0/a.js",
                "                 d1/a.js",
                "                 d2/a.js",
            ]
            .join("\n")
        );
    }

    /// Where each of `wanted` first begins a line of a text.
    fn order_of(text: &str, wanted: &[&str]) -> Vec<usize> {
        wanted
            .iter()
            .map(|w| {
                text.lines()
                    .position(|l| l.trim_start().starts_with(w))
                    .unwrap_or_else(|| panic!("{w} is missing\n{text}"))
            })
            .collect()
    }

    #[test]
    fn one_finding_reads_what_it_is_then_the_evidence_of_its_kind_then_verdicts_and_the_next_commands()
     {
        let s = Screen::terminal(80, false);
        let evidence: &[(&str, &[&str])] = &[
            (
                "place",
                &[
                    "Change",
                    "Why",
                    "Watched",
                    "Runs",
                    "Signer",
                    "Run by",
                    "First read",
                ],
            ),
            ("changed in place", &["Became"]),
            (
                "indicator",
                &[
                    "Matched",
                    "Connection",
                    "Process",
                    "Command",
                    "Folder",
                    "Parent",
                ],
            ),
            ("detached", &["Process", "Command", "Folder", "Group"]),
            (
                "package",
                &[
                    "Package",
                    "Declared",
                    "Record",
                    "CISA",
                    "Summary",
                    "Fixes named",
                ],
            ),
            (
                "published",
                &[
                    "Rule",
                    "Author",
                    "Set",
                    "Matched",
                    "Program start",
                    "Command",
                    "File event",
                    "… 1,234,565 more",
                ],
            ),
            (
                "sequence",
                &[
                    "Rule",
                    "Set",
                    "Matched",
                    "Completed sequence, the one that raised the finding",
                    "Program start, step 1 of 3",
                    "Step 2 of 3 · its line had left the log",
                    "File event, step 3 of 3",
                    "… 1 more",
                ],
            ),
            (
                "verdict given",
                &[
                    "About rule",
                    "Program start",
                    "Started by",
                    "File event",
                    "From",
                ],
            ),
            ("files changed", &["Files", "Added", "Removed", "Changed"]),
        ];
        for ((kind, body), (name, labels)) in bodies("odd").into_iter().zip(evidence) {
            assert_eq!(kind, *name);
            let text = finding(&finding_of(body, "odd"), &s);
            let mut wanted = vec![
                "● high · urgent",
                "\"~/dev/design-tokens",
                "What it is",
                "Meaning",
                "What to do",
                "Evidence",
            ];
            wanted.extend(labels.iter());
            wanted.extend([
                "Verdicts",
                "harmless · 1 min ago",
                "suspicious · high, confidence medium · 1 min ago",
                "A harmless verdict",
                "The responder's own finding",
                // A published rule is named once, in the evidence.
                if kind == "published" || kind == "sequence" {
                    "confidence low"
                } else {
                    "rule autorun.agent-start"
                },
                "→ immunity finding f1e26d7c725 seen",
                "→ immunity finding f1e26d7c725 expected",
                "→ immunity finding f1e26d7c725 seen --with f7a76b7b86f --journal-seq 57",
            ]);
            if kind == "sequence" {
                assert!(
                    text.contains("7 completed sequences since it was raised"),
                    "{text}"
                );
            }
            let at = order_of(&text, &wanted);
            assert!(
                at.windows(2).all(|w| w[0] < w[1]),
                "{kind}: {wanted:?} {at:?}\n{text}"
            );
            assert!(
                text.lines().next().unwrap().ends_with("f1e26d7c725"),
                "{text}"
            );
        }
    }

    #[test]
    fn nothing_is_said_that_the_message_does_not_hold() {
        let s = Screen::terminal(80, false);
        // A finding with no evidence, no verdict, no answer, no levels and no technique.
        let bare = v1::Finding {
            answered_at: NOW,
            finding: Some(finding_ref(
                "f1e26d7c725",
                None,
                v1::FindingState::Cleared,
                None,
                false,
            )),
            title: "A title.".to_string(),
            where_text: "~/x".to_string(),
            first_seen_at: NOW - 60,
            last_seen_at: NOW - 60,
            ..Default::default()
        };
        let text = finding(&bare, &s);
        for absent in [
            "Evidence",
            "Verdicts",
            "Your answer",
            "ATT&CK",
            "confidence",
            "rule ",
            "→",
            "What it is",
        ] {
            assert!(!text.contains(absent), "{absent}\n{text}");
        }
        // A severity not known is said so, never as a level, and the title stands in for the
        // short title the message lacks.
        assert!(text.starts_with("● severity not known  A title"), "{text}");
        assert!(text.contains("cleared, last seen 1 min ago"), "{text}");
        // No store vocabulary: no journal entries, no entity ids, no enum words with underscores.
        for (_, body) in bodies("odd") {
            let text = finding(&finding_of(body, "odd"), &s);
            for absent in [
                "journal entr",
                "319",
                "file:machine",
                "checkout:machine",
                "not_read",
                "place_first_read",
            ] {
                assert!(!text.contains(absent), "{absent}\n{text}");
            }
        }
    }

    #[test]
    fn a_package_finding_gives_each_release_its_own_fix_or_says_none_is_named_above_it() {
        let at = "~/dev/shop/package-lock.json#node_modules/quill";
        let fix = |v: &str, fix: Option<&str>| v1::ReleaseFix {
            version_text: v.to_string(),
            first_fixed_text: fix.map(str::to_string),
        };
        let body = Body::VulnerablePackage(v1::VulnerablePackage {
            project_text: Some("checkout:machine:example-host/dev/shop".to_string()),
            ecosystem: Some("npm".to_string()),
            package_text: Some("quill".to_string()),
            releases: vec![release("0.5.0", at), release("2.1.0", at)],
            records: vec![v1::PackageRecord {
                // 1.0.0 closes the first interval and nothing closes the second, at 2.0.0.
                release_fixes: vec![fix("0.5.0", Some("1.0.0")), fix("2.1.0", None)],
                ..pkg_record(
                    "GHSA-0000-0000-0004",
                    "high",
                    "GitHub Advisory Database",
                    None,
                    &["1.0.0"],
                )
            }],
            ..Default::default()
        });
        let f = finding_of(body, "");
        let text = finding(&f, &Screen::pipe());
        let lines = "\n    Fix          \"1.0.0\" for \"0.5.0\"\n                 no fix named above \"2.1.0\"\n";
        assert!(text.contains(lines), "{text}");
        let coloured = finding(&f, &Screen::terminal(200, true));
        let line = |said: &str| {
            let line = coloured.lines().find(|l| l.contains(said));
            line.unwrap_or_else(|| panic!("{coloured}")).to_string()
        };
        assert!(line("\"1.0.0\" for").contains("\u{1b}[32m"), "{coloured:?}");
        assert!(
            !line("no fix named above").contains("\u{1b}[32m"),
            "{coloured:?}"
        );

        // No release's first fix known, as in evidence kept by a core before 1.60.0: every fix
        // the record names, plain, and never as the fix of the release declared.
        let mut f = f;
        let Some(Body::VulnerablePackage(p)) = f.evidence.as_mut().and_then(|e| e.body.as_mut())
        else {
            panic!("{f:?}")
        };
        (p.records[0].release_fixes, p.records[0].fixed_text) =
            (Vec::new(), vec!["1.0.0".to_string(), "2.0.1".to_string()]);
        let text = finding(&f, &Screen::pipe());
        assert!(
            text.contains("\n    Fixes named  \"1.0.0\", \"2.0.1\"\n"),
            "{text}"
        );
        assert!(!text.contains("\n    Fix "), "{text}");
        let coloured = finding(&f, &Screen::terminal(200, true));
        let line = coloured.lines().find(|l| l.contains("Fixes named"));
        let line = line.unwrap_or_else(|| panic!("{coloured}"));
        assert!(!line.contains("\u{1b}[32m"), "{coloured:?}");
        // Where the record names none, nothing is said of a fix.
        if let Some(Body::VulnerablePackage(p)) = f.evidence.as_mut().and_then(|e| e.body.as_mut())
        {
            p.records[0].fixed_text.clear();
        }
        let text = finding(&f, &Screen::pipe());
        assert!(
            !text.contains("Fixes named") && !text.contains("\n    Fix "),
            "{text}"
        );
    }

    #[test]
    fn a_package_no_longer_found_says_why_and_that_what_follows_is_what_it_was_about_then() {
        let s = Screen::terminal(200, false);
        let at = "~/dev/shop/package-lock.json#node_modules/left-pad";
        let of = |state: v1::FindingState, why: Option<i32>| {
            let body = Body::VulnerablePackage(v1::VulnerablePackage {
                project_text: Some("checkout:machine:example-host/dev/shop".to_string()),
                ecosystem: Some("npm".to_string()),
                package_text: Some("left-pad".to_string()),
                releases: vec![release("1.0.7", at)],
                records: vec![v1::PackageRecord {
                    summary_text: Some("Malicious code in left-pad (npm)".to_string()),
                    ..pkg_record(
                        "MAL-2099-0001",
                        "malicious",
                        "OpenSSF malicious packages",
                        None,
                        &[],
                    )
                }],
                no_longer_found: why,
                no_longer_found_at: why.map(|_| NOW - 3600),
            });
            let rule = (findings::rules().into_iter())
                .find(|r| r.id == findings::MALICIOUS_PACKAGE)
                .unwrap();
            let mut f = finding_of(body, "");
            let r = f.finding.as_mut().unwrap();
            (r.state, r.rule) = (state as i32, Some(rule.id.to_string()));
            (r.severity, r.confidence) = (Some(v1::Level::Critical as i32), None);
            (f.title, f.short_title) =
                (rule.words.title.into_owned(), rule.words.short.into_owned());
            (f.meaning, f.advice) = (
                rule.words.meaning.into_owned(),
                rule.words.advice.into_owned(),
            );
            (f.where_text, f.technique_text) = (at.to_string(), None);
            (f.verdicts, f.rests_on) = (None, Vec::new());
            finding(&f, &s)
        };
        let open = of(v1::FindingState::Open, None);
        let gone = of(
            v1::FindingState::Open,
            Some(v1::NoLongerFound::NotDeclared as i32),
        );
        let cleared = of(
            v1::FindingState::Cleared,
            Some(v1::NoLongerFound::NotNamed as i32),
        );
        let unknown = of(v1::FindingState::Open, Some(99));
        assert!(!open.contains("what the finding was about then"), "{open}");
        for (text, label, said) in [
            (&gone, "Now", "the project's lockfiles no longer declare it"),
            (&cleared, "Cleared", "this rule no longer finds it"),
            (&unknown, "Now", "for a reason this version does not know"),
        ] {
            let line = text
                .lines()
                .find(|l| l.contains(said))
                .unwrap_or_else(|| panic!("{text}"));
            assert!(line.trim_start().starts_with(label), "{text}");
            assert!(line.contains("since 1 h ago;"), "{text}");
            assert!(text.contains("the finding was about then"), "{text}");
            // The kept package, release and record are still shown under it.
            assert!(text.contains(r#""left-pad" "1.0.7" (npm)"#), "{text}");
            assert!(text.contains(r#""MAL-2099-0001", malicious"#), "{text}");
        }
    }

    #[test]
    fn a_failed_read_keeps_its_reason_or_says_it_is_missing() {
        let mut f = finding_of(bodies("odd").remove(0).1, "odd");
        let text = finding(&f, &Screen::pipe());
        assert!(text.contains("could not be read"), "{text}");
        assert!(text.contains("Permission denied odd"), "{text}");

        f.rests_on.clear();
        let text = finding(&f, &Screen::pipe());
        assert!(text.contains("could not be read"), "{text}");
        assert!(text.contains("gives no reason"), "{text}");
        assert!(!text.contains("Permission denied odd"), "{text}");
    }

    fn commands(text: &str) -> Vec<String> {
        visible_lines(text)
            .into_iter()
            .filter(|l| l.starts_with('→'))
            .map(|l| l.split("   ").next().unwrap().to_string())
            .collect()
    }

    #[test]
    fn the_next_commands_are_whole_and_are_those_the_state_of_the_finding_allows() {
        let open = finding_of(bodies("odd").remove(1).1, "odd");
        let answered = answered_of(open.clone(), "odd");
        let mut cleared = open.clone();
        cleared.finding.as_mut().unwrap().state = v1::FindingState::Cleared as i32;
        for s in screens() {
            assert_eq!(
                commands(&finding(&open, &s)),
                [
                    "→ immunity finding f1e26d7c725 seen --reason <text>",
                    "→ immunity finding f1e26d7c725 expected --reason <text>",
                    "→ immunity finding f1e26d7c725 seen --with f7a76b7b86f --journal-seq 57",
                ],
                "{s:?}"
            );
            assert_eq!(
                commands(&finding(&answered, &s)),
                [
                    "→ immunity finding f1e26d7c725 reopen",
                    "→ immunity finding f1e26d7c725 reopen --with f7a76b7b86f",
                ],
                "{s:?}"
            );
            assert!(commands(&finding(&cleared, &s)).is_empty(), "{s:?}");
        }
    }

    #[test]
    fn an_answer_says_first_that_it_took_then_what_it_does_and_how_to_take_it_back() {
        let s = Screen::pipe();
        let base = finding_of(bodies("odd").remove(1).1, "odd");
        // Expected, through an agent.
        let text = answered(&answered_of(base.clone(), "odd"), &s);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[0],
            format!(
                "✓ Marked f1e26d7c725 expected until {}",
                figures::utc(NOW + 14 * 86_400)
            )
        );
        assert!(
            lines[1].starts_with("  It does not count as needing a look until then."),
            "{text}"
        );
        assert!(
            text.contains(
                "  Given through your agent. The app shows this answer and can take it back."
            ),
            "{text}"
        );
        assert!(text.contains("  Reason   reason odd"), "{text}");
        assert_eq!(commands(&text), ["→ immunity finding f1e26d7c725 reopen"]);
        assert!(
            !text.contains("What it is") && !text.contains("Evidence"),
            "{text}"
        );
        // Seen, from the command line, with no reason.
        let mut seen = answered_of(base.clone(), "odd");
        let a = seen.answer.as_mut().unwrap();
        (a.given, a.via, a.until_at, a.reason_text) = (
            v1::AnswerKind::Seen as i32,
            v1::Via::Command as i32,
            None,
            None,
        );
        let text = answered(&seen, &s);
        assert!(
            text.starts_with(
                "✓ Marked f1e26d7c725 seen\n  It no longer needs a look. If it is found again, that is a new finding."
            ),
            "{text}"
        );
        assert_eq!(commands(&text), ["→ immunity finding f1e26d7c725 reopen"]);
        // Reopened.
        let text = answered(&base, &s);
        assert!(
            text.starts_with(
                "✓ Reopened f1e26d7c725\n  Its answer is taken back, so it needs a look again."
            ),
            "{text}"
        );
        assert_eq!(commands(&text), ["→ immunity finding f1e26d7c725"]);
        // A pair: both named, the other said whose it is, both taken back by one command.
        let mut pair = seen.clone();
        pair.answered_with = Some(finding_ref(
            "f7a76b7b86f",
            Some(crate::verdict::RULE),
            v1::FindingState::Seen,
            None,
            false,
        ));
        pair.answered_together = pair.answered_with.iter().cloned().collect();
        let text = answered(&pair, &s);
        assert!(
            text.starts_with("✓ Marked f1e26d7c725 and f7a76b7b86f seen\n"),
            "{text}"
        );
        assert!(
            text.contains("f7a76b7b86f is the responder's finding about the same thing, now seen"),
            "{text}"
        );
        assert_eq!(
            commands(&text),
            ["→ immunity finding f1e26d7c725 reopen --with f7a76b7b86f"]
        );
        assert!(!text.contains("Answered with it"), "{text}");
        let mut reopened = pair;
        reopened.answer = None;
        assert!(
            answered(&reopened, &s)
                .starts_with("✓ Reopened f1e26d7c725 and f7a76b7b86f\n  Both answers")
        );
        // A group: the others counted, each named with its state, all taken back by one command
        // that names each.
        let mut group = seen.clone();
        group.answered_together = ["f7a76b7b86f", "f00000000b2"]
            .map(|id| {
                finding_ref(
                    id,
                    Some("watched.git-hook"),
                    v1::FindingState::Seen,
                    None,
                    false,
                )
            })
            .to_vec();
        let text = answered(&group, &s);
        assert!(
            text.starts_with("✓ Marked f1e26d7c725 and 2 other findings seen\n"),
            "{text}"
        );
        assert!(
            text.contains("Answered with it: f7a76b7b86f now seen, f00000000b2 now seen."),
            "{text}"
        );
        assert!(!text.contains("same thing"), "{text}");
        assert_eq!(
            commands(&text),
            ["→ immunity finding f1e26d7c725 reopen --with f7a76b7b86f --with f00000000b2"]
        );
        // Two of one group read as two, with no pair said.
        group.answered_together.truncate(1);
        let text = answered(&group, &s);
        assert!(
            text.starts_with("✓ Marked f1e26d7c725 and f7a76b7b86f seen\n"),
            "{text}"
        );
        assert!(!text.contains("same thing"), "{text}");
        // An answer that does not hide the finding says so.
        let mut stale = answered_of(base, "odd");
        stale.answer.as_mut().unwrap().in_force = false;
        assert!(answered(&stale, &s).contains("This answer does not hide it now."));
    }

    #[test]
    fn a_command_line_shows_where_each_argument_ends_and_keeps_a_mark_whole() {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            command_line(&args(&[
                "osascript",
                "-e",
                "do shell script \"x\"",
                "",
                MARK
            ])),
            format!(r#"osascript -e "do shell script \"x\"" "" {MARK}"#)
        );
    }

    #[test]
    fn the_first_lines_keep_the_level_the_id_and_half_the_place_and_cut_only_the_title_and_the_place()
     {
        let mut f = finding_of(bodies("odd").remove(1).1, "odd");
        // On 50 columns the title is cut, and the level and the id stay whole on line one.
        let text = finding(&f, &Screen::terminal(50, false));
        let first = text.lines().next().unwrap();
        assert!(
            first.starts_with("● high · urgent  Project tells your…  "),
            "{text}"
        );
        assert!(first.ends_with(" f1e26d7c725"), "{text}");
        assert_eq!(screen::columns(first), 50, "{text}");
        // A state seen once is said once.
        assert!(
            text.contains(
                "open, first seen 2 h ago
"
            ),
            "{text}"
        );
        assert!(!text.contains("last seen"), "{text}");
        // A long state leaves the place less than half the line: the state goes under it, at
        // the right, and the place keeps the whole line.
        f.first_seen_at = NOW - 3 * 86_400;
        f.last_seen_at = NOW - 60;
        let s = Screen::terminal(80, false);
        let text = finding(&f, &s);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[1],
            "  \"~/dev/design-tokens/odd/.mcp.json#/mcpServers/helper\""
        );
        assert!(lines[2].ends_with(", last seen 1 min ago"), "{text}");
        assert_eq!(screen::columns(lines[2]), 80, "{text}");
        // What they do is lined up over the commands that fit with it on one line.
        let at = |l: &str, does: &str| l.find(does).unwrap_or_else(|| panic!("{does}\n{text}"));
        let seen = lines.iter().find(|l| l.contains("seen --reason")).unwrap();
        let expected = lines
            .iter()
            .find(|l| l.contains("expected --reason"))
            .unwrap();
        assert_eq!(
            at(seen, "you looked"),
            at(expected, "fine and will recur"),
            "{text}"
        );
    }

    #[test]
    fn each_detail_is_said_where_the_message_holds_it_and_only_there() {
        let s = Screen::terminal(200, false);
        let with = |body: Body| finding(&finding_of(body, "odd"), &s);
        // An added place: its content is not kept, and is said not to be; a removed one says
        // nothing of content.
        let place = |change: v1::Change, presence_only| {
            with(Body::PlaceChanged(v1::PlaceChanged {
                change: change as i32,
                presence_only,
                ..Default::default()
            }))
        };
        let added = place(v1::Change::New, Some(false));
        assert!(
            added.contains("    Change       added, 2 h ago\n"),
            "{added}"
        );
        assert!(added.contains("    Content      not kept"), "{added}");
        assert!(!added.contains("    Why "), "{added}");
        let gone = place(v1::Change::Gone, None);
        assert!(
            gone.contains("    Change       removed, 2 h ago\n"),
            "{gone}"
        );
        assert!(
            !gone.contains("Content") && !gone.contains("Watched"),
            "{gone}"
        );
        // A program start: who signed it, its process and its parent.
        let published = with(bodies("odd").remove(5).1);
        for said in [
            "      Signer        \"com.example.odd\", team \"TEAModd\"\n",
            "      Process       pid 4242, user 501, parent pid 1\n",
            "      Script        /Users/example/odd.sh\n",
        ] {
            assert!(published.contains(said), "{said}\n{published}");
        }
        assert!(!published.contains("      Responsible "), "{published}");
        let mut with_responsible = bodies("odd").remove(5).1;
        if let Body::PublishedRuleMatched(p) = &mut with_responsible
            && let Some(v1::event::Body::ProgramStart(start)) = &mut p.events[0].body
        {
            start.responsible_program_text =
                Some("/Applications/Example.app/Contents/MacOS/Example".to_string());
        }
        let with_responsible = with(with_responsible);
        assert!(
            with_responsible.contains(
                "      Started by    /opt/odd/bin/tool\n      Responsible   /Applications/Example.app/Contents/MacOS/Example\n"
            ),
            "{with_responsible}"
        );
        assert_eq!(
            signer(&v1::Process {
                platform_binary: Some(true),
                ..Default::default()
            }),
            Some("part of macOS".to_string())
        );
        // A process the message does not name is said not to be known.
        let unknown = with(Body::DetachedProcess(v1::DetachedProcess::default()));
        assert!(
            unknown.contains("    Process      not known\n"),
            "{unknown}"
        );
        // A leader's path comes after the core's words, so a name cannot claim a signer.
        let unsigned = with(Body::DetachedProcess(v1::DetachedProcess {
            session_leader: Some(v1::ProcessLeader {
                pid: 812,
                executable_text: "/opt/tools/Tool, signed by apple".to_string(),
                signed_by_text: None,
            }),
            ..Default::default()
        }));
        assert!(
            unsigned.contains(
                "    Session      led by pid 812, signer not known: \"/opt/tools/Tool, signed by apple\"\n"
            ),
            "{unsigned}"
        );
        // Ancestors print nearest first, then why the chain ends.
        let with_chain = with(Body::DetachedProcess(v1::DetachedProcess {
            pid: Some(4242),
            ancestors: vec![
                v1::ProgramStart {
                    process: Some(v1::Process {
                        executable_text: "/bin/sh".to_string(),
                        pid: Some(402),
                        ..Default::default()
                    }),
                    args_text: vec!["sh".to_string(), "-c".to_string(), "bg".to_string()],
                    ..Default::default()
                },
                v1::ProgramStart {
                    process: Some(v1::Process {
                        executable_text: "/opt/tools/bin/agent".to_string(),
                        pid: Some(401),
                        ..Default::default()
                    }),
                    args_text: vec!["agent".to_string()],
                    ..Default::default()
                },
            ],
            ancestors_cause: Some(v1::AncestorsCause::ReachedLaunchd as i32),
            ..Default::default()
        }));
        let sh_at = with_chain.find("/bin/sh").expect(&with_chain);
        let agent_at = with_chain.find("/opt/tools/bin/agent").expect(&with_chain);
        assert!(sh_at < agent_at, "{with_chain}");
        // Then the cause the chain ends with.
        assert!(with_chain[agent_at..].contains("launchd"), "{with_chain}");
        // Releases declared in two places name each by its version.
        let mut package = bodies("odd").remove(4).1;
        if let Body::VulnerablePackage(p) = &mut package {
            p.releases
                .push(release("2.0.0", "~/dev/b/package-lock.json"));
        }
        let package = with(package);
        assert!(
            package.contains(r#"    Declared     "2.0.0" at "~/dev/b/package-lock.json""#),
            "{package}"
        );
        // Verdicts: how many are listed when not all are; a verdict that raised the
        // responder's finding says so only there; a harmless one keeps an open finding open, and
        // says so only while it is open.
        let mut f = finding_of(bodies("odd").remove(1).1, "odd");
        assert!(!finding(&f, &s).contains("Listed here:"));
        // On a narrow terminal, a labelled field puts the value two columns deeper than its label.
        assert_eq!(
            field(
                &Screen::terminal(20, false),
                4,
                10,
                "Label",
                &[("val", PLAIN)]
            ),
            ["    Label", "      val"]
        );
        let v = f.verdicts.as_mut().unwrap();
        v.total = 30;
        v.listed[1].raised = true;
        let text = finding(&f, &s);
        assert!(
            text.contains("    Listed here: the first and the latest 1.\n"),
            "{text}"
        );
        assert!(!text.contains("raised this finding"), "{text}");
        assert!(
            text.replace(
                "
    ", " "
            )
            .contains("It sent 30 verdicts about this finding"),
            "{text}"
        );
        let mut own = f.clone();
        own.finding.as_mut().unwrap().rule = Some(crate::verdict::RULE.to_string());
        let text = finding(&own, &s);
        assert!(text.contains(" · raised this finding\n"), "{text}");
        assert!(
            text.replace(
                "
    ", " "
            )
            .contains("It judged this suspicious, and sent 29 more verdicts since."),
            "{text}"
        );
        let answered_text = finding(&answered_of(f.clone(), "odd"), &s);
        assert!(
            !answered_text.contains("A harmless verdict"),
            "{answered_text}"
        );
        // An answer that no longer hides the finding says so.
        let mut stale = answered_of(f.clone(), "odd");
        stale.answer.as_mut().unwrap().in_force = false;
        assert!(finding(&stale, &s).contains("It no longer hides this finding."));
        assert!(
            !answered_text.contains("no longer hides"),
            "{answered_text}"
        );
        // An answer given in the app says so.
        let mut app = answered_of(f.clone(), "odd");
        app.answer.as_mut().unwrap().via = v1::Via::App as i32;
        assert!(answered(&app, &s).contains("\n  Given in the app.\n"));
        assert!(finding(&app, &s).contains("given 1 min ago in the app"));
        // A verdict about a match whose line had left the log says, in Immunity Core's words and
        // before the responder's reason, that the event was not read again; only that one.
        let mut late = f.clone();
        late.verdicts.as_mut().unwrap().listed[1].event_gone = true;
        let text = finding(&late, &s);
        let lines: Vec<&str> = text.lines().collect();
        let at = lines
            .iter()
            .position(|l| l.starts_with("      The line of the match it names was no longer"))
            .unwrap_or_else(|| panic!("{text}"));
        assert!(lines[at - 1].starts_with("    suspicious"), "{text}");
        assert!(lines[at + 1].starts_with("      Reason"), "{text}");
        assert_eq!(
            text.matches("no longer in the event log").count(),
            1,
            "{text}"
        );
        assert!(!finding(&f, &s).contains("no longer in the event log"));
        // Verdicts the message holds none of are not a section.
        f.verdicts = Some(v1::Verdicts::default());
        assert!(!finding(&f, &s).contains("Verdicts"));
    }

    #[test]
    fn repeated_events_are_one_block_and_no_event_the_message_holds_is_dropped() {
        // Five starts of the same program, apart only in their times and process ids, one with
        // another argument, and two file events by the same program, apart in their times and
        // the program's pid.
        let mut events: Vec<v1::Event> = Vec::new();
        for i in 0..5i64 {
            let mut e = events_of_kind(0, &format!("x{i}"));
            if let Some(v1::event::Body::ProgramStart(p)) = &mut e.body {
                p.happened_at = Some(NOW - 600 - i * 60);
                p.process.as_mut().unwrap().pid = Some(4000 + i);
                p.process.as_mut().unwrap().started_at = Some(NOW - 600 - i * 60);
                p.process.as_mut().unwrap().instance = Some(format!("p{i:032x}"));
                p.instigator.as_mut().unwrap().pid = Some(3000 + i);
                p.parent_pid = Some(3000 + i);
                p.parent = Some(v1::Identity {
                    pid: Some(3000 + i),
                    pid_version: Some(i),
                    instance: Some(format!("p{:032x}", i + 100)),
                });
            }
            events.push(e);
        }
        let mut other = events_of_kind(0, "y");
        if let Some(v1::event::Body::ProgramStart(p)) = &mut other.body {
            p.args_text.push("--other".to_string());
        }
        events.insert(2, other);
        for (tag, pid) in [("z", 5000), ("zz", 5001)] {
            let mut e = events_of_kind(1, tag);
            if let Some(v1::event::Body::FileEvent(f)) = &mut e.body {
                f.instigator.as_mut().unwrap().pid = Some(pid);
            }
            events.push(e);
        }
        let groups = grouped(&events);
        assert_eq!(
            groups.iter().map(Vec::len).collect::<Vec<_>>(),
            [5, 1, 2],
            "{groups:?}"
        );
        assert_eq!(groups.iter().map(Vec::len).sum::<usize>(), events.len());
        let mut f = finding_of(bodies("odd").remove(5).1, "odd");
        if let Some(Body::PublishedRuleMatched(p)) =
            f.evidence.as_mut().and_then(|e| e.body.as_mut())
        {
            // Before the latest, the start that raised the finding, told alone and as such
            // however like the others it is.
            p.events = [events[0].clone()]
                .into_iter()
                .chain(events.clone())
                .collect();
            p.matches = Some(11);
        }
        let text = finding(&f, &Screen::pipe());
        assert_eq!(text.matches("    Program start · ").count(), 2, "{text}");
        assert!(
            text.contains(&format!(
                "    Program start, the one that raised the finding · {}\n",
                figures::utc(NOW - 600)
            )),
            "{text}"
        );
        // An event alone keeps its own time.
        assert!(
            text.contains(&format!(
                "    Program start · {}\n",
                figures::utc(NOW - 601)
            )),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "    File event · 2 times, first {}, last {}\n",
                figures::utc(NOW - 602),
                figures::utc(NOW - 601)
            )),
            "{text}"
        );
        assert!(
            text.contains("      Process       pids 5000, 5001, user 501\n"),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "    Program start · 5 times, first {}, last {}\n",
                figures::utc(NOW - 840),
                figures::utc(NOW - 600)
            )),
            "{text}"
        );
        assert!(
            text.contains(
                "      Process       pids 4000, 4001, 4002, 4003, 4004, user 501, parent pids 3000, 3001, 3002, 3003, 3004\n"
            ),
            "{text}"
        );
        // The count of what is not kept is still the matches less the events the message holds.
        assert!(text.contains("    … 2 more, not kept\n"), "{text}");
        // A verdict's finding groups its events the same way.
        let verdict = finding(
            &finding_of(
                Body::VerdictGiven(v1::VerdictGiven {
                    rule: "watched.shell-profile".to_string(),
                    events,
                }),
                "odd",
            ),
            &Screen::pipe(),
        );
        assert!(verdict.contains("Program start · 5 times"), "{verdict}");
        // Repeated events of which none has a time say so.
        let mut timeless = events_of_kind(1, "z");
        if let Some(v1::event::Body::FileEvent(f)) = &mut timeless.body {
            f.happened_at = None;
        }
        let both = [timeless.clone(), timeless];
        let lines = event_lines(&Screen::pipe(), &grouped(&both)[0], NOW, "");
        assert_eq!(lines[0], "    File event · 2 times, time not known");
    }

    /// One invented event: a program start (0) or a file event (1), the same for every `tag`
    /// but in its time.
    fn events_of_kind(kind: usize, tag: &str) -> v1::Event {
        let mut e = events("odd").remove(kind);
        let at = Some(NOW - 600 - tag.len() as i64);
        match &mut e.body {
            Some(v1::event::Body::ProgramStart(p)) => p.happened_at = at,
            Some(v1::event::Body::FileEvent(f)) => f.happened_at = at,
            Some(v1::event::Body::SshSignIn(s)) => s.happened_at = at,
            Some(v1::event::Body::Connection(c)) => c.happened_at = at,
            None => {}
        }
        e
    }

    #[test]
    fn a_published_finding_counts_in_its_own_unit_and_marks_the_one_that_raised_it_once_and_only_beside_the_latest_five()
     {
        let s = Screen::terminal(80, false);
        let count = |text: &str| text.matches("the one that raised the finding").count();
        let ([(_, published), (_, sequence)], kind) = (
            ["published", "sequence"]
                .map(|name| (bodies("odd").into_iter().find(|(n, _)| *n == name)).unwrap()),
            findings::PUBLISHED_FILE_KIND,
        );
        let Body::PublishedRuleMatched(mut p) = published else {
            panic!("a published rule's evidence");
        };
        // Two events: none is marked; a rule about file events counts file events.
        let mut f = finding_of(Body::PublishedRuleMatched(p.clone()), "odd");
        f.kind = kind.to_string();
        let text = finding(&f, &s);
        assert_eq!(count(&text), 0, "{text}");
        assert!(
            text.contains("1,234,567 file events since it was raised"),
            "{text}"
        );
        // Exactly the latest five: still none is marked.
        p.events = vec![p.events[0].clone(); crate::events::EVIDENCE];
        let text = finding(&finding_of(Body::PublishedRuleMatched(p), "odd"), &s);
        assert_eq!(count(&text), 0, "{text}");
        assert!(
            text.contains("1,234,567 program starts since it was raised"),
            "{text}"
        );
        // Six completions: the first alone is marked.
        let Body::PublishedRuleMatched(mut q) = sequence else {
            panic!("a published rule's evidence");
        };
        let text = finding(
            &finding_of(Body::PublishedRuleMatched(q.clone()), "odd"),
            &s,
        );
        assert_eq!(count(&text), 1, "{text}");
        q.occurrences.truncate(crate::events::EVIDENCE);
        let text = finding(&finding_of(Body::PublishedRuleMatched(q), "odd"), &s);
        assert_eq!(count(&text), 0, "{text}");
    }

    #[test]
    fn a_finding_says_its_project_and_whether_it_is_gone_with_when() {
        let base = || v1::Finding {
            answered_at: NOW,
            finding: Some(finding_ref(
                "f0000000001",
                Some("autorun.package-install"),
                v1::FindingState::Open,
                Some(v1::Level::High),
                false,
            )),
            short_title: "Project package install script or hook".to_string(),
            title:
                "A project file that can run code during package installation was added or changed."
                    .to_string(),
            where_text: "~/dev/shop/package.json#/scripts/postinstall".to_string(),
            first_seen_at: NOW - 3600,
            last_seen_at: NOW - 3600,
            ..Default::default()
        };

        // Present project: named once, never said deleted.
        let mut present = base();
        present.project_text = Some("checkout:machine:mac/dev/shop".to_string());
        let text = finding(&present, &Screen::pipe());
        assert!(text.contains("\n  Project       ~/dev/shop\n"), "{text}");
        assert!(!text.contains("deleted"), "{text}");

        // Gone project with time: names project, then deleted with when on the next line.
        let gone_at = NOW - 1200;
        let mut gone = present.clone();
        gone.no_longer_found = Some(v1::NoLongerFound::ProjectGone as i32);
        gone.no_longer_found_at = Some(gone_at);
        let text = finding(&gone, &Screen::pipe());
        let expected_since = format!(
            "  Project       ~/dev/shop\n                deleted, since {}\n",
            Screen::pipe().time(gone_at, NOW)
        );
        assert!(text.contains(&expected_since), "{text}");

        // Gone project without a recorded time: omits `, since`.
        let mut gone_no_time = gone.clone();
        gone_no_time.no_longer_found_at = None;
        let text = finding(&gone_no_time, &Screen::pipe());
        assert!(
            text.contains("  Project       ~/dev/shop\n                deleted\n"),
            "{text}"
        );
        assert!(!text.contains(", since"), "{text}");

        // Gone without `project_text`: still carries the `Project` label.
        let mut gone_no_name = gone.clone();
        gone_no_name.project_text = None;
        let text = finding(&gone_no_name, &Screen::pipe());
        assert!(text.contains("  Project       deleted, since "), "{text}");

        // Another NoLongerFound cause is not treated as project gone.
        let mut other_why = present.clone();
        other_why.no_longer_found = Some(v1::NoLongerFound::NotDeclared as i32);
        let text = finding(&other_why, &Screen::pipe());
        assert!(text.contains("\n  Project       ~/dev/shop\n"), "{text}");
        assert!(!text.contains("deleted"), "{text}");

        // Neither project nor gone: no `Project` line.
        let text = finding(&base(), &Screen::pipe());
        assert!(!text.contains("\n  Project"), "{text}");
        assert!(!text.contains("deleted"), "{text}");

        // Source text in `project_text` is escaped and stays within width on a terminal.
        let mut odd = gone;
        odd.project_text = Some(format!("checkout:machine:mac/dev/{ODD}"));
        for width in [40, 80] {
            let text = finding(&odd, &Screen::terminal(width, false));
            assert!(!text.contains('\x1b'), "{text}");
            assert!(!text.contains('\u{202e}'), "{text}");
            for l in text.lines().filter(|l| !l.starts_with('→')) {
                assert!(
                    screen::columns(l) <= width,
                    "width {width}, got {}: {l:?}",
                    screen::columns(l)
                );
            }
        }
    }

    #[test]
    fn rare_file_event_actions_render_their_own_words_and_attribute_as_data() {
        let del = finding_of(
            Body::PublishedRuleMatched(v1::PublishedRuleMatched {
                rule: Some(v1::Rule {
                    name: "elastic:invented-del".into(),
                    id_text: "invented-del".into(),
                    title_text: "Invented Extattr".into(),
                    level: v1::Level::High as i32,
                    source: "elastic".into(),
                    set: "Elastic's detection rules".into(),
                    ..Default::default()
                }),
                matches: Some(1),
                events: vec![v1::Event {
                    body: Some(v1::event::Body::FileEvent(v1::FileEvent {
                        happened_at: Some(NOW - 60),
                        happened_nanos: Some(0),
                        action: v1::FileAction::Deleteextattr as i32,
                        path_text: "/Users/example/Downloads/tool.dmg".into(),
                        source_text: None,
                        attribute_text: Some("com.apple.quarantine".into()),
                        instigator: Some(test_v1::process("/usr/bin/xattr")),
                        ..Default::default()
                    })),
                }],
                ..Default::default()
            }),
            "odd",
        );
        let text = finding(&del, &Screen::pipe());
        assert!(text.contains("extended attribute removed"), "{text}");
        assert!(
            text.contains("Attribute     com.apple.quarantine"),
            "{text}"
        );

        let gk = finding_of(
            Body::PublishedRuleMatched(v1::PublishedRuleMatched {
                rule: Some(v1::Rule {
                    name: "elastic:invented-gk".into(),
                    id_text: "invented-gk".into(),
                    title_text: "Invented Gatekeeper".into(),
                    level: v1::Level::High as i32,
                    source: "elastic".into(),
                    set: "Elastic's detection rules".into(),
                    ..Default::default()
                }),
                matches: Some(1),
                events: vec![v1::Event {
                    body: Some(v1::event::Body::FileEvent(v1::FileEvent {
                        happened_at: Some(NOW - 60),
                        happened_nanos: Some(0),
                        action: v1::FileAction::GatekeeperUserOverride as i32,
                        path_text: "/Applications/Invented.app".into(),
                        source_text: None,
                        attribute_text: None,
                        instigator: Some(test_v1::process("/usr/sbin/spctl")),
                        ..Default::default()
                    })),
                }],
                ..Default::default()
            }),
            "odd",
        );
        let text = finding(&gk, &Screen::pipe());
        assert!(text.contains("Gatekeeper override"), "{text}");
        assert!(!text.contains("Attribute"), "{text}");
    }
}
