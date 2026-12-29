//! The steps of the lists' texts: what `matches` says first and beside its labels, the tables of
//! `rules` and `replay`, and the sections of `servers`.

use super::*;

/// The first line of `immunity matches`: how many matches the message holds, where it starts, and
/// how many of them are of a high level.
pub(super) fn matches_answer(m: &v1::Matches) -> String {
    let n = m.matches.len() as u64;
    let rank = |r: &v1::RuleMatch| screen::rule_level(r.rule.as_ref().map_or(0, |x| x.level)).0;
    let high = m.matches.iter().filter(|r| rank(r) >= 4).count() as u64;
    let critical = m.matches.iter().any(|r| rank(r) == 5);
    // Without a place given the answer starts at the oldest match kept, and a match is kept as
    // long as its log file is: the message carries no span of time, so the heading says none, and
    // a page with more to come says it holds the oldest.
    let what = count(n, "rule match", "rule matches");
    let (none, held) = match (m.after.is_some(), m.more) {
        (true, _) => (
            "No rule matched after the place given",
            format!("{what} after the place given"),
        ),
        (false, false) => ("No rule matches kept", format!("{what} kept")),
        (false, true) => (
            "No rule matches among the oldest kept",
            format!("The oldest {what} kept"),
        ),
    };
    match (n, high) {
        (0, _) => none.to_string(),
        (_, 0) => held,
        (_, h) => format!(
            "{held}, {} of them of a {} level",
            grouped(h),
            if critical { "high or critical" } else { "high" }
        ),
    }
}

/// How often a rule could not judge an event, by reason, in a person's words; none when every one
/// could.
pub(super) fn undecided_said(s: &v1::Evaluated) -> Option<String> {
    if s.not_judged_by_reason.is_empty() {
        return None;
    }
    use v1::NotJudgedReason as Why;
    // One for each event and rule, so never told as a number of events.
    let parts: Vec<String> = (s.not_judged_by_reason.iter())
        .map(|n| {
            let why = match n.reason() {
                Why::ParentNotKnown => "a rule read a field of the parent that is not known",
                Why::EffectiveParentNotKnown => {
                    "the responsible process standing in for the effective parent did not settle a rule"
                }
                Why::SignerNotKnown => {
                    "a rule read whether the process is signed or trusted, which is not known"
                }
                Why::ConnectionNotKnown => {
                    "a rule read something of the connection that is not known"
                }
                Why::Unspecified => {
                    "a rule could not judge an event for a reason this version does not name"
                }
            };
            format!("{} {why}", count(n.count, "time", "times"))
        })
        .collect();
    Some(parts.join("; "))
}

/// The rules not evaluated or only in part, counted, with the reasons that count most; none when
/// every rule is evaluated.
pub(super) fn not_judged_said(m: &v1::Matches) -> Option<String> {
    if m.unevaluated.is_empty() {
        return None;
    }
    let in_part = (m.unevaluated)
        .iter()
        .filter(|u| u.reason == v1::UnevaluatedReason::InPart as i32)
        .count() as u64;
    let not = m.unevaluated.len() as u64 - in_part;
    let in_part_reason = v1::UnevaluatedReason::InPart as i32;
    let reasons = by_reason(
        (m.unevaluated.iter())
            .map(|u| u.reason)
            .filter(|r| *r != in_part_reason),
    );
    // The three reasons that count most; the rest are counted, and `immunity rules` names them.
    let mut said: Vec<String> = reasons
        .iter()
        .take(REASONS_SHOWN)
        .map(|(n, w)| format!("{} {w}", grouped(*n)))
        .collect();
    let rest = reasons.len().saturating_sub(REASONS_SHOWN) as u64;
    if rest > 0 {
        said.push(count(rest, "other reason", "other reasons"));
    }
    Some(format!(
        "{} not evaluated and {} only in part: {}",
        count(not, "rule is", "rules are"),
        grouped(in_part),
        said.join(", ")
    ))
}

/// The sources of the published rules, each with how many of its rules are evaluated in full, in
/// part and not.
pub(super) fn sources_table(m: &v1::Rules, screen: &Screen) -> Vec<String> {
    let rows: Vec<Vec<Cell>> = m
        .sources
        .iter()
        .map(|s| {
            let t = s.totals.unwrap_or_default();
            vec![
                Cell::plain(s.set.clone()),
                Cell::plain(grouped(t.evaluated)),
                Cell::plain(grouped(t.in_part)),
                Cell::plain(grouped(t.not_evaluated)),
            ]
        })
        .collect();
    screen.table(
        2,
        &[
            Column::new(Cut::End),
            Column::right(Cut::Never),
            Column::right(Cut::Never),
            Column::right(Cut::Never),
        ],
        Some(&["Source", "In full", "In part", "Not evaluated"]),
        &rows,
    )
}

/// The tables of a replay, each after an empty line and only when it has a row: the rules that
/// matched, and those that could not judge an event.
pub(super) fn replay_tables(m: &v1::Replay, screen: &Screen) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    if !m.matched.is_empty() {
        out.push(String::new());
        let none = v1::Rule::default();
        let among: Vec<&v1::Rule> = m.matched.iter().filter_map(|h| h.rule.as_ref()).collect();
        let rows: Vec<Vec<Cell>> = m
            .matched
            .iter()
            .map(|h| {
                let rule = h.rule.as_ref().unwrap_or(&none);
                let (_, word, style) = screen::rule_level(rule.level);
                vec![
                    Cell::new(word, style),
                    Cell::plain(title(screen, rule, &among)),
                    Cell::new(grouped(h.matches), BOLD),
                ]
            })
            .collect();
        out.extend(screen.table(
            2,
            &[
                Column::new(Cut::Never),
                Column::new(Cut::End),
                Column::right(Cut::Never),
            ],
            Some(&["Level", "Rule", "Matches"]),
            &rows,
        ));
    }
    if !m.not_judged.is_empty() {
        out.push(String::new());
        out.push(screen.paint(BOLD, "Not judged"));
        let none = v1::Rule::default();
        let among: Vec<&v1::Rule> = m
            .not_judged
            .iter()
            .filter_map(|h| h.rule.as_ref())
            .collect();
        let rows: Vec<Vec<Cell>> = m
            .not_judged
            .iter()
            .map(|h| {
                let rule = h.rule.as_ref().unwrap_or(&none);
                let (_, word, style) = screen::rule_level(rule.level);
                vec![
                    Cell::new(word, style),
                    Cell::plain(title(screen, rule, &among)),
                    Cell::new(grouped(h.starts + h.file_events), BOLD),
                ]
            })
            .collect();
        out.extend(screen.table(
            2,
            &[
                Column::new(Cut::Never),
                Column::new(Cut::End),
                Column::right(Cut::Never),
            ],
            Some(&["Level", "Rule", "Events"]),
            &rows,
        ));
    }
    out
}

/// One section of `immunity servers`: its title after an empty line, then its table, or `none`.
fn section(
    screen: &Screen,
    title: String,
    head: &[&str],
    cols: &[Column],
    rows: Vec<Vec<Cell>>,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    out.push(String::new());
    out.push(screen.paint(BOLD, &title));
    if rows.is_empty() {
        out.push("  none".to_string());
    } else {
        out.extend(screen.table(2, cols, Some(head), &rows));
    }
    out
}

/// The servers by section: those offered for the sweep, those known and not offered, and the
/// machines the owner set aside, when there are any.
pub(super) fn server_sections(s: &Servers, screen: &Screen) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let server_cols = [
        Column::new(Cut::Middle),
        Column::new(Cut::End),
        Column::new(Cut::End),
        Column::new(Cut::End),
        Column::new(Cut::End).giving(1),
    ];
    let server_rows = |list: &[Server]| -> Vec<Vec<Cell>> {
        list.iter()
            .map(|r| {
                vec![
                    Cell::plain(r.name.clone()),
                    Cell::plain(r.known_from.clone()),
                    Cell::plain(r.sweep.clone()),
                    Cell::plain(r.last_file.clone()),
                    Cell::plain(r.others.clone()),
                ]
            })
            .collect()
    };
    let server_head = [
        "Server",
        "Known from",
        "Sweep",
        "Last file",
        "Also known as",
    ];
    out.extend(section(
        screen,
        format!(
            "Offered for the sweep: {}",
            count(s.offered.len() as u64, "server", "servers")
        ),
        &server_head,
        &server_cols,
        server_rows(&s.offered),
    ));
    out.extend(section(
        screen,
        format!(
            "Known and not offered: {}",
            count(s.rest.len() as u64, "server", "servers")
        ),
        &server_head,
        &server_cols,
        server_rows(&s.rest),
    ));
    if !s.set_aside.is_empty() {
        let rows = s
            .set_aside
            .iter()
            .map(|w| {
                vec![
                    Cell::plain(w.machine.clone()),
                    Cell::plain(w.said.clone()),
                    Cell::new(figures::utc(w.at), DIM),
                    Cell::plain(w.reason.clone()),
                    Cell::plain(w.others.clone()),
                ]
            })
            .collect();
        out.extend(section(
            screen,
            format!(
                "Retired or disowned by the owner, not counted as servers: {}",
                count(s.set_aside.len() as u64, "machine", "machines")
            ),
            &["Machine", "Said", "Since", "Reason", "Also known as"],
            &[
                Column::new(Cut::Middle),
                Column::new(Cut::Never),
                Column::new(Cut::Never),
                Column::new(Cut::End).giving(1),
                Column::new(Cut::End).giving(2),
            ],
            rows,
        ));
    }
    out
}

/// The devices on the tailnet that are not counted as servers: the owner's own, and other users'.
pub(super) fn device_sections(s: &Servers, screen: &Screen) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    // Shown with a count, so that nothing the tailnet holds disappears silently.
    out.extend(section(
        screen,
        format!(
            "Your other devices on the tailnet, not counted as servers: {}",
            count(s.own.len() as u64, "device", "devices")
        ),
        &["Device", "System", "Also known as"],
        &[
            Column::new(Cut::Middle),
            Column::new(Cut::End),
            Column::new(Cut::End).giving(1),
        ],
        s.own
            .iter()
            .map(|r| r.iter().map(|c| Cell::plain(c.clone())).collect())
            .collect(),
    ));
    out.extend(section(
        screen,
        format!(
            "Other users' devices on the tailnet, not counted as servers: {}",
            count(s.theirs.len() as u64, "device", "devices")
        ),
        &["Device", "Also known as"],
        &[Column::new(Cut::Middle), Column::new(Cut::End).giving(1)],
        s.theirs
            .iter()
            .map(|r| r.iter().map(|c| Cell::plain(c.clone())).collect())
            .collect(),
    ));
    out
}
