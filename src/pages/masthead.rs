//! The summary's masthead: the status's headline named and in the panel's words, the line under
//! it, the chart of program starts beside them, and each fault under both (`state`). Every word of
//! it is the status's, as the default status decides it (`overview::told`).

use super::{COPY, NOT_READ, grouped, not_read};
use crate::contract::v1;
use crate::overview::Of;
use crate::secrets::Name;
use crate::view::{self, Out, esc};
use std::fmt::Write;

/// The state's glyph, one shape for each state, as the panel draws it, so colour is never the
/// only sign: a disc with an exclamation mark in `--now` when something needs the person now; a
/// disc with an eye in `--look` when there are things to look at and none is urgent; a disc with
/// a tick in `--calm` for nothing to look at; a ring with three dots in `--quiet` when catching
/// up; a ring with a tick in `--look` for nothing to look at while a fault stands (`in_part`); a
/// ring with a clock in `--quiet` for an answer that is old; a dashed ring with a question mark in
/// `--quiet` when it is not known. The glyph's class names its state. The colours are the
/// stylesheet's, defined once.
pub(super) const GLYPH_NOW: &str = "<svg class=\"glyph now\" viewBox=\"0 0 40 40\" aria-hidden=\"true\"><circle cx=\"20\" cy=\"20\" r=\"20\" style=\"fill:var(--now)\"/><path d=\"M20 10.5v11\" style=\"stroke:var(--on);stroke-width:3.2;stroke-linecap:round\"/><circle cx=\"20\" cy=\"28.5\" r=\"2\" style=\"fill:var(--on)\"/></svg>";
pub(super) const GLYPH_LOOK: &str = "<svg class=\"glyph look\" viewBox=\"0 0 40 40\" aria-hidden=\"true\"><circle cx=\"20\" cy=\"20\" r=\"20\" style=\"fill:var(--look)\"/><path d=\"M9.5 20c2.8-4.6 6.3-6.9 10.5-6.9s7.7 2.3 10.5 6.9c-2.8 4.6-6.3 6.9-10.5 6.9S12.3 24.6 9.5 20z\" style=\"fill:none;stroke:var(--on);stroke-width:2.4;stroke-linejoin:round\"/><circle cx=\"20\" cy=\"20\" r=\"3.2\" style=\"fill:var(--on)\"/></svg>";
pub(super) const GLYPH_CALM: &str = "<svg class=\"glyph calm\" viewBox=\"0 0 40 40\" aria-hidden=\"true\"><circle cx=\"20\" cy=\"20\" r=\"20\" style=\"fill:var(--calm)\"/><path d=\"M12.5 20.5l5 5 10-11\" style=\"fill:none;stroke:var(--on);stroke-width:3.2;stroke-linecap:round;stroke-linejoin:round\"/></svg>";
pub(super) const GLYPH_CATCHING_UP: &str = "<svg class=\"glyph\" viewBox=\"0 0 40 40\" aria-hidden=\"true\"><circle cx=\"20\" cy=\"20\" r=\"19.25\" style=\"fill:none;stroke:var(--quiet);stroke-width:1.5\"/><circle cx=\"13\" cy=\"20\" r=\"2\" style=\"fill:var(--quiet)\"/><circle cx=\"20\" cy=\"20\" r=\"2\" style=\"fill:var(--quiet)\"/><circle cx=\"27\" cy=\"20\" r=\"2\" style=\"fill:var(--quiet)\"/></svg>";
pub(super) const GLYPH_PART: &str = "<svg class=\"glyph look\" viewBox=\"0 0 40 40\" aria-hidden=\"true\"><circle cx=\"20\" cy=\"20\" r=\"19.25\" style=\"fill:none;stroke:var(--look);stroke-width:1.5\"/><path d=\"M12.5 20.5l5 5 10-11\" style=\"fill:none;stroke:var(--look);stroke-width:3;stroke-linecap:round;stroke-linejoin:round\"/></svg>";
pub(super) const GLYPH_STALE: &str = "<svg class=\"glyph\" viewBox=\"0 0 40 40\" aria-hidden=\"true\"><circle cx=\"20\" cy=\"20\" r=\"19.25\" style=\"fill:none;stroke:var(--quiet);stroke-width:1.5\"/><circle cx=\"20\" cy=\"20\" r=\"10\" style=\"fill:none;stroke:var(--quiet);stroke-width:2.4\"/><path d=\"M20 14v6.5l4 2.5\" style=\"fill:none;stroke:var(--quiet);stroke-width:2.4;stroke-linecap:round;stroke-linejoin:round\"/></svg>";
pub(super) const GLYPH_UNKNOWN: &str = "<svg class=\"glyph\" viewBox=\"0 0 40 40\" aria-hidden=\"true\"><circle cx=\"20\" cy=\"20\" r=\"19.25\" style=\"fill:none;stroke:var(--quiet);stroke-width:1.5;stroke-dasharray:4 3\"/><path d=\"M15.8 16a4.3 4.3 0 1 1 6.1 3.9c-1.3.6-1.9 1.5-1.9 2.9v.7\" style=\"fill:none;stroke:var(--quiet);stroke-width:2.6;stroke-linecap:round\"/><circle cx=\"20\" cy=\"28.2\" r=\"1.7\" style=\"fill:var(--quiet)\"/></svg>";
/// A folder with a cross, in `currentColor`, for the inline tag of a finding whose project is no
/// longer on this Mac.
pub(super) const GLYPH_FOLDER_GONE: &str = "<svg class=\"gi\" viewBox=\"0 0 16 16\" aria-hidden=\"true\"><path d=\"M1.75 4.25A1.5 1.5 0 0 1 3.25 2.75h3.1l1.4 1.5h5a1.5 1.5 0 0 1 1.5 1.5v6.5a1.5 1.5 0 0 1-1.5 1.5h-9.5a1.5 1.5 0 0 1-1.5-1.5z\" style=\"fill:none;stroke:currentColor;stroke-width:1.4;stroke-linejoin:round\"/><path d=\"M6.2 7.2l3.6 3.6M9.8 7.2l-3.6 3.6\" style=\"fill:none;stroke:currentColor;stroke-width:1.4;stroke-linecap:round\"/></svg>";

/// "1 needs you now · 2 to look at": the findings Immunity Core marked urgent, and the rest of its
/// total, in the panel's words (`Panel.headline`).
pub(super) fn needs_you(urgent: u64, total: u64) -> String {
    let rest = total.saturating_sub(urgent);
    let mut parts = Vec::new();
    if urgent > 0 {
        parts.push(if urgent == 1 {
            "1 needs you now".to_string()
        } else {
            format!("{} need you now", grouped(urgent as i64))
        });
    }
    if rest > 0 {
        parts.push(format!("{} to look at", grouped(rest as i64)));
    }
    parts.join(" · ")
}

/// The masthead: a line with the program's name and when the page was made; then, on the left,
/// the status's headline named (`kicker`) beside its glyph, the headline in the panel's words and
/// one short line: this Mac's name as data, why the headline cannot say more when it cannot, the
/// state the terminal says under its headline, the last full check and whether a check was
/// running; on the right, the chart of program starts (`happens::chart`); and under both, the
/// width of the page, each fault of Immunity Core's own work and, while something could not be
/// read, one line that counts it and leads to where each is told (`band`). All of it is the
/// status's: the findings counted as it counts them, each of a pair one. A state the page cannot
/// work out is said as not known, never as calm.
pub(super) fn state(out: &mut String, r: &v1::Status, now: i64) -> Out {
    let m = r.this_mac.clone().unwrap_or_default();
    let not_computed: Vec<&v1::NotComputed> = r
        .not_computed
        .iter()
        .filter(|n| n.section == "needs_a_look")
        .collect();
    let (total, urgent, grouped_total, grouped_urgent) =
        r.needs_a_look.as_ref().map_or((0, 0, 0, 0), |n| {
            (
                n.total,
                n.urgent_total,
                n.grouped_total.unwrap_or(n.total),
                n.urgent_grouped_total.unwrap_or(n.urgent_total),
            )
        });
    // Why the headline cannot say more, in the program's own words, set beside the name.
    let mut why: Vec<String> = not_computed.iter().map(|n| esc(&n.reason)).collect();
    // The glyph and the words by the status's own headline: calm only when it is calm.
    use v1::Headline as H;
    let headline = H::try_from(r.headline);
    let (glyph, words) = match headline {
        // Red only for urgent ones; orange for things to look at, none urgent.
        Ok(H::NeedsALook) if urgent > 0 => {
            (GLYPH_NOW, esc(&needs_you(grouped_urgent, grouped_total)))
        }
        Ok(H::NeedsALook) => (GLYPH_LOOK, esc(&needs_you(grouped_urgent, grouped_total))),
        Ok(H::NotChecked) if m.state == v1::ThisMacState::NotChecked as i32 => {
            (GLYPH_UNKNOWN, "Nothing has been checked yet.".to_string())
        }
        // Why it is not fresh is the state under it, as the terminal says it.
        Ok(H::NotChecked | H::Stale) => (
            GLYPH_STALE,
            match m.checked_at {
                Some(t) => format!("Not checked since {}", view::when(t, now)),
                None => "No full check has finished".to_string(),
            },
        ),
        Ok(H::Calm) => (GLYPH_CALM, "Nothing needs you".to_string()),
        Ok(H::CatchingUp) => (GLYPH_CATCHING_UP, "Nothing needs you".to_string()),
        Ok(H::InPart) => (GLYPH_PART, crate::overview::IN_PART.to_string()),
        _ => {
            if why.is_empty() {
                why.push(match r.needs_a_look {
                    None => "what needs a look is not known yet".to_string(),
                    Some(_) => "whether this Mac is watched is not known".to_string(),
                });
            }
            (GLYPH_UNKNOWN, "I can't tell".to_string())
        }
    };
    let (tone, named) = kicker(headline.ok(), urgent);
    // When a group joins several findings, the count of findings sits on the quiet line under
    // the headline, followed by this Mac's name now, which can differ from the one in its id.
    let mut parts: Vec<String> = Vec::new();
    if matches!(headline, Ok(H::NeedsALook)) && grouped_total != total {
        parts.push(view::counted(total as i64, "finding", "findings"));
    }
    parts.extend(m.name_text.iter().map(|n| Name::given(n).html()));
    parts.extend(why);
    let Band {
        state,
        faults,
        unread,
    } = band(r);
    parts.extend(state);
    parts.push(match m.checked_at {
        Some(t) => format!("last check {}", view::when(t, now)),
        None => "no full check yet".to_string(),
    });
    if r.running {
        parts.push("a check was running".to_string());
    }
    let lines: String = (faults.into_iter().chain(unread))
        .map(|line| format!("{line}\n"))
        .collect();
    let lines = match lines.is_empty() {
        true => String::new(),
        false => format!("<div class=\"faults\">\n{lines}</div>\n"),
    };
    writeln!(
        out,
        "<section id=\"this-mac\">\n<div class=\"colophon\"><span class=\"brand\">Immunity Core</span><span>page made {}</span></div>\n<div class=\"mast\">\n<div>\n<p class=\"kicker{tone}\">{glyph}<span>{named}</span></p>\n<h1>{words}</h1>\n<p class=\"sub\">{}</p>\n</div>",
        view::when(now, now),
        parts.join(" · ")
    )?;
    crate::happens::chart(out, r)?;
    write!(out, "</div>\n{lines}</section>\n")?;
    Ok(())
}

/// The status's headline named above the headline's words, and the colour of its words, as the
/// glyph beside it takes its own: red while a finding needs the person now, orange for things to
/// look at or a fault, green only for calm, grey for the rest. Each value has its own words, and
/// one this build does not know is not known, never calm.
pub(super) fn kicker(headline: Option<v1::Headline>, urgent: u64) -> (&'static str, &'static str) {
    use v1::Headline as H;
    match headline {
        Some(H::NeedsALook) if urgent > 0 => (" now", "Needs a look"),
        Some(H::NeedsALook) => (" look", "Needs a look"),
        Some(H::NotChecked) => ("", "Not checked"),
        Some(H::Stale) => ("", "Not fresh"),
        Some(H::CatchingUp) => ("", "Catching up"),
        Some(H::InPart) => (" look", "In part"),
        Some(H::Calm) => (" calm", "Calm"),
        _ => ("", "Not known"),
    }
}

/// The terminal's times for the band's words: a page says them as `immunity status` does.
pub(super) const TERMINAL: crate::screen::Screen = crate::screen::Screen {
    terminal: true,
    colour: false,
    width: None,
};

/// What the band says under its headline: the state, for the line under it; each fault of
/// Immunity Core's own work, a line of its own; and the line that counts what could not be read,
/// while something could not.
pub(crate) struct Band {
    pub(crate) state: Option<String>,
    pub(crate) faults: Vec<String>,
    pub(crate) unread: Option<String>,
}

/// What the band says under its headline, as the default status decides it for the message
/// (`overview::told`), and nothing of its own. The state is on the line under the headline. Each
/// fault the text lists is placed by what it is about (`overview::Of`), one rule for every one:
/// - a fault of Immunity Core's own work (a check that did not finish, a watcher that is off or
///   a failure of it that stands, an answer that is not fresh) stays in the band as it was, a
///   line of its own, `!` and the text's words, what its source said and its command;
/// - a reading that failed (a cause the status calls a fault, the event level and what it lost,
///   a download) is counted on one line, `!` and a link to "Could not be read", which tells each
///   whole (`not_read::line`): as many as the things it is about, a cause of a hundred servers a
///   hundred, with how many of them the person can fix.
///
/// So the band says less than the text of nothing and reads no calmer than a line for each: every
/// state and fault of its own work in its words, every reading that failed in the count, each
/// under the mark and in the ink a fault had.
pub(crate) fn band(r: &v1::Status) -> Band {
    let told = crate::overview::told(r, &TERMINAL);
    let state = (told.state.as_ref()).map(|(w, c)| fault_html(w, None, "", *c));
    // Only a cause carries advice (`overview::cause_fault`), and a cause is never a state.
    let faults = (told.faults.iter())
        .filter(|f| f.about() == Of::State || (f.about() == Of::Reading && f.is_activity()))
        .map(|f| {
            let (words, said, tail, c, _) = f.parts();
            let said = said.map(|s| (s, f.said_is_ours()));
            let (class, mark) = match f.is_activity() {
                true => ("sub", "…"),
                false => ("sub fault", "!"),
            };
            format!(
                "<p class=\"{class}\">{mark} {}</p>",
                fault_html(words, said, tail, c)
            )
        })
        .collect();
    let unread = not_read::line(r, &format!("#{NOT_READ}")).map(|(standing, line)| {
        let class = if standing { "sub fault" } else { "sub" };
        format!("<p class=\"{class}\">{line}</p>")
    });
    Band {
        state,
        faults,
        unread,
    }
}

/// A line of the default status on a page, as safe HTML: the core's words, what the source said
/// as data (or the core's own words in its place, `ours`), the words after it, and its command
/// after a middle dot.
pub(super) fn fault_html(
    words: &str,
    said: Option<(&str, bool)>,
    tail: &str,
    command: Option<&str>,
) -> String {
    // What a source said, through the printer; the core's own words in its place as words.
    let said = said.map_or(String::new(), |(s, ours)| {
        let s = match ours {
            true => esc(s),
            false => crate::secrets::quoted_html(s),
        };
        format!(": <span class=\"said\">{s}</span>")
    });
    let command = command.map_or(String::new(), |c| {
        format!(
            " · <span class=\"cmd\"><span class=\"mono\">{}</span>{COPY}</span>",
            esc(c)
        )
    });
    format!("{}{said}{}{command}", esc(words), esc(tail))
}
