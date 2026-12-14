//! The check's one-line report written to the journal.

use crate::{
    covered, escaped, figures, integrity, lockfiles, osv, overview, secrets, status, text,
    vulnerabilities, watched,
};

fn not_full_words(completeness: &str) -> &'static str {
    if completeness == "partial" {
        "partial"
    } else {
        "nothing read"
    }
}

/// One sentence about watched places for the report line. Paths are never in it.
fn watched_sentence(w: Option<&status::Watched>) -> String {
    let Some(w) = w else {
        return "Watched places: never read.".to_string();
    };
    let mut not_full: Vec<String> = w
        .kinds_not_full
        .iter()
        .map(|(kind, completeness)| format!("{kind} ({})", not_full_words(completeness)))
        .collect();
    for (completeness, n) in &w.hooks_not_full {
        not_full.push(format!(
            "hooks in {} ({})",
            figures::counted(*n as i64, "checkout", "checkouts"),
            not_full_words(completeness)
        ));
    }
    if w.unread > 0 {
        not_full.push(format!(
            "the content of {}",
            figures::counted(w.unread as i64, "file", "files")
        ));
    }
    let presence = (w.presence_only > 0).then(|| {
        format!(
            "; {} watched only for presence: {}",
            figures::counted(w.presence_only, "entry", "entries"),
            watched::PRESENCE_ONLY
        )
    });
    let files = figures::counted(w.files, "file", "files");
    let mut s = if w.first {
        format!("Watched places: {files}, first reading, kept as the baseline")
    } else {
        format!(
            "Watched places: {files}, {} new, {} changed, {} gone since the last reading",
            w.new, w.changed, w.gone
        )
    };
    if !not_full.is_empty() {
        s.push_str(&format!("; not read in full: {}", not_full.join(", ")));
    }
    if let Some(presence) = presence {
        s.push_str(&presence);
    }
    s.push('.');
    s
}

/// One sentence about the vulnerability data for the report line, with what matching found. It
/// speaks for the projects found, `projects` of them held: whether those are all of them is the
/// status's to say.
fn feeds_sentence(
    states: &[osv::State],
    run_id: &str,
    t: &vulnerabilities::Totals,
    projects: i64,
) -> String {
    let clauses: Vec<String> = states.iter().map(|s| feed_clause(s, run_id)).collect();
    let matched =
        text::Matched::of_totals(t).said(covered::Found::NotEntered, u64::try_from(projects).ok());
    format!(
        "Vulnerability data from OSV: {}; {matched}.",
        clauses.join("; ")
    )
}

fn feed_clause(s: &osv::State, run_id: &str) -> String {
    let ecosystem = s.feed.ecosystem;
    let held = format!(
        "{}, {} of them on malicious packages",
        figures::counted(s.records as i64, "record", "records"),
        grouped(s.malicious as i64)
    );
    let Some((_, _, outcome, reason)) = &s.latest else {
        return format!("{ecosystem} never read");
    };
    let since = figures::utc_or(s.changed_at.or(s.good_at), "an unknown time");
    let said = match outcome.as_str() {
        "failed" => {
            // What the download said: cut on its own, as every source's text in the run's line.
            let reason = secrets::said(reason.as_deref().unwrap_or_default());
            match s.good_at {
                Some(at) => format!(
                    "{ecosystem} not read: {reason}; the {held}, read {}, are kept",
                    figures::utc(at)
                ),
                None => format!("{ecosystem} not read: {reason}; nothing of it is known yet"),
            }
        }
        // Not asked in this run: its last good reading is recent enough.
        _ if !s.asked_in(run_id) => format!(
            "{ecosystem}: {held}, unchanged since {since}, asked for {}",
            s.feed.asked
        ),
        "unchanged" => format!("{ecosystem}: {held}, unchanged since {since}"),
        _ => match &s.counts {
            Some(c) if c.first => {
                format!("{ecosystem}: {held}, first reading, kept as the baseline")
            }
            Some(c) => {
                let mut said = format!(
                    "{ecosystem}: {held}, {} new and {} changed since the last reading",
                    grouped(c.new as i64),
                    grouped(c.changed as i64)
                );
                if c.withdrawn > 0 {
                    said.push_str(&format!(", {} withdrawn", grouped(c.withdrawn as i64)));
                }
                if c.gone > 0 {
                    said.push_str(&format!(", {} left it", grouped(c.gone as i64)));
                }
                said
            }
            None => format!("{ecosystem}: {held}"),
        },
    };
    let matched = lockfiles::has_reader(ecosystem);
    format!("{said}{}", osv::not_compared(ecosystem, matched))
}

/// One sentence about the threat catalogue for the report line. What its entries are
/// compared with follows the store, `vulnerabilities::catalogue_compared`: nothing in the
/// report may read as "does not affect me" where they are not compared.
fn catalogue_sentence(c: Option<&status::Catalogue>, compared: &[&str]) -> String {
    use status::Catalogue;
    let judged = vulnerabilities::catalogue_said(compared);
    let Some(c) = c else {
        return "CISA catalogue: never read; the program knows no exploited vulnerability yet, so whether any affects this estate is unknown.".to_string();
    };
    let held = |n: usize| {
        figures::counted(
            n as i64,
            "exploited vulnerability",
            "exploited vulnerabilities",
        )
    };
    match c {
        Catalogue::Read {
            total, first: true, ..
        } => format!(
            "CISA catalogue: {}, first reading, kept as the baseline; {judged}.",
            held(*total)
        ),
        Catalogue::Read {
            total, new, gone, ..
        } => {
            let mut s = format!(
                "CISA catalogue: {}, {} new since the last reading",
                held(*total),
                grouped(*new as i64)
            );
            if *gone > 0 {
                s.push_str(&format!(", {} left the catalogue", grouped(*gone as i64)));
            }
            format!("{s}; {judged}.")
        }
        Catalogue::Unchanged { total, .. } => format!(
            "CISA catalogue: {}, unchanged, 0 new since the last reading; {judged}.",
            held(*total)
        ),
        // What the download said: cut on its own, as every source's text in the run's line.
        Catalogue::Failed {
            reason,
            last: Some((at, total)),
            ..
        } => format!(
            "CISA catalogue not read: {}; what is new is unknown, and the {} it held at its last reading, {}, are {judged}.",
            secrets::said(reason),
            held(*total),
            figures::utc(*at)
        ),
        Catalogue::Failed {
            reason, last: None, ..
        } => format!(
            "CISA catalogue not read: {}; the program knows no exploited vulnerability yet, so whether any affects this estate is unknown.",
            secrets::said(reason)
        ),
    }
}

/// The one line: how many readers had input, what the run left, and its notes. It never says
/// "no changes" unless every reading this run was full and every scope read before was read
/// again.
/// How many things need a look, the number `immunity status` and the app show, and how many
/// findings this run opened.
pub(super) fn needs_sentence(total: usize, opened: usize) -> String {
    if total == 0 {
        return "Nothing needs a look.".to_string();
    }
    let new = if opened == 0 {
        "none new in this run".to_string()
    } else {
        format!("{} new in this run", grouped(opened as i64))
    };
    format!(
        "{} a look, {new}.",
        figures::counted(total as i64, "thing needs", "things need")
    )
}

/// The run's line: the core's words and the notes, each put together from the core's words and
/// pieces of what sources said cut on their own (`secrets::said`). It is kept and printed as it
/// is and never cut whole, which could take the core's words with it.
pub(super) fn report(readers: usize, notes: &[String], s: &status::Summary, needs: &str) -> String {
    let mut line = format!(
        "{}, {} {needs}",
        figures::counted(readers as i64, "reader", "readers"),
        summary_sentences(s)
    );
    for note in notes {
        line.push(' ');
        line.push_str(note);
    }
    line
}

/// What a finished run left, in the words of the report line; `immunity status` says the same.
fn summary_sentences(s: &status::Summary) -> String {
    let (t, servers) = (&s.totals, &s.servers);
    // Servers and other devices are counted apart, never as one number of machines.
    let mut line = format!(
        "{}, {}.",
        figures::counted(t.checkouts, "checkout", "checkouts"),
        figures::counted(t.components, "component", "components"),
    );
    if servers.known == 0 {
        line.push_str(" No servers known");
    } else {
        line.push_str(&format!(
            " {} known, {} offered for the sweep, {} read",
            figures::counted(servers.known as i64, "server", "servers"),
            grouped(servers.offered as i64),
            grouped(servers.read as i64)
        ));
    }
    if servers.own_devices > 0 {
        line.push_str(&format!(
            "; {} of your other devices seen in the private network, not read",
            grouped(servers.own_devices as i64)
        ));
    }
    if servers.other_devices > 0 {
        line.push_str(&format!(
            "; {} seen in the private network, not read",
            figures::counted(
                servers.other_devices as i64,
                "other person's device",
                "other people's devices"
            )
        ));
    }
    if servers.set_aside > 0 {
        line.push_str(&format!(
            "; {} retired or disowned by the owner",
            grouped(servers.set_aside as i64)
        ));
    }
    line.push('.');
    if !servers.seen.is_empty() {
        line.push_str(&format!(
            " Seen alive after the owner's word: {}.",
            escaped::whole(&servers.seen.join(", "))
        ));
    }
    let mut gaps = Vec::new();
    if t.machines_unread > 0 {
        gaps.push(format!(
            "{} could not be read",
            figures::counted(t.machines_unread, "machine", "machines")
        ));
    }
    if t.partial > 0 {
        gaps.push(format!(
            "{} partial",
            figures::counted(t.partial, "reading was", "readings were")
        ));
    }
    if t.none > 0 {
        gaps.push(format!(
            "{} nothing",
            figures::counted(t.none, "reading read", "readings read")
        ));
    }
    if t.not_repeated > 0 {
        gaps.push(overview::not_repeated(t.not_repeated as u64));
    }
    if !gaps.is_empty() {
        let gaps = gaps.join("; ");
        line.push(' ');
        line.push_str(&gaps[..1].to_uppercase());
        line.push_str(&gaps[1..]);
        line.push('.');
    }
    line.push(' ');
    line.push_str(&if s.first_run {
        "First run.".to_string()
    } else {
        since_last_run(&s.since, t)
    });
    line.push(' ');
    line.push_str(&watched_sentence(s.watched.as_ref()));
    line.push(' ');
    line.push_str(&integrity::sentence(s.integrity.as_ref()));
    line.push(' ');
    line.push_str(&catalogue_sentence(
        s.catalogue.as_ref(),
        &s.vulnerabilities.catalogue_compared,
    ));
    line.push(' ');
    line.push_str(&feeds_sentence(
        &s.feeds,
        &s.run.id,
        &s.vulnerabilities,
        s.totals.checkouts,
    ));
    // What this build cannot read here is part of every report: in the clause of what is not
    // covered, and named by `immunity status`.
    line
}

fn since_last_run(since: &status::Since, t: &status::Totals) -> String {
    let (added, changed, removed) = (since.added, since.changed, since.removed);
    let counts = format!(
        "+{} added, {} changed, {} removed",
        grouped(added as i64),
        grouped(changed as i64),
        grouped(removed as i64)
    );
    let unknown = status::unknown(t);
    if !unknown.is_empty() {
        return format!("Since last run: {counts}; {}.", unknown.join(", "));
    }
    if added + changed + removed == 0 {
        return "Since last run: no changes.".to_string();
    }
    format!("Since last run: {counts}.")
}

/// `17204` as `17,204`.
fn grouped(n: i64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) && c.is_ascii_digit() {
            out.push(',');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::machines::visit_note;
    use super::super::not_read_note;
    use super::super::projects::unlisted_note;
    use super::*;
    use crate::trace_failed;
    use crate::{common, servers, store};

    #[test]
    fn no_reason_a_source_gave_takes_a_word_of_the_core_s_from_the_run_s_line() {
        // A reason that leaves a quote open after `password:`, one over the cap the patterns read
        // and one cut while the patterns did not load each become a mark in their own place:
        // the counts, what needs a look, the name of every other server that failed, the advice
        // about a host key and the folders that could not be listed all stay, and the run prints
        // its line as it keeps it.
        let scratch = common::Scratch::new("run-line-pieces");
        let conn = store::open_or_make(&scratch.0.join("store.db")).unwrap();
        let mark = store::RunMark {
            id: "1767412800-000000000".to_string(),
            started_at: 1_767_412_800,
            finished_at: None,
        };
        let summary = status::summary(&conn, mark, &scratch.0, 1_767_412_800).unwrap();
        let failed = |reason: String| servers::Failure {
            at: 1_767_412_800, // 2026-01-03 04:00:00 UTC
            reason,
        };
        let long = format!("refused {}", "x".repeat(secrets::LINE_CAP));
        let host_key = "Host key verification failed.".to_string();
        let notes = [
            visit_note("db-1", None, &failed("it's down, password: x".to_string())),
            visit_note("db-2", None, &failed(long.clone())),
            secrets::without_patterns(|| visit_note("db-3", None, &failed(host_key.clone()))),
            visit_note("db-4", Some(1_767_323_045), &failed(host_key.clone())),
            not_read_note("Homebrew", "it's down, password: x"),
            unlisted_note(&[
                "/Users/example/a".to_string(),
                "/Users/example/b\\c".to_string(),
            ]),
        ];
        let needs = needs_sentence(2, 1);
        let line = report(1, &notes, &summary, &needs);
        let advice = "Connect to this server once by hand and check its host key: the sweep never accepts a key for you.";
        let failed_at = "the latest visit failed 2026-01-03 04:00 UTC:";
        for words in [
            "1 reader, 0 checkouts, 0 components. No servers known. ".to_string(),
            format!(" {needs} db-1 "),
            format!("db-1 was never read; {failed_at} it's down, password:"),
            format!(
                "db-2 was never read; {failed_at} {}. db-3 ",
                secrets::mark(secrets::TOO_LONG, long.chars().count())
            ),
            format!(
                "db-3 was never read; {failed_at} {}. {advice} db-4 ",
                secrets::mark(secrets::NO_PATTERNS, 28)
            ),
            format!(
                "db-4 was last read 2026-01-02 03:04 UTC; {failed_at} Host key verification failed. {advice} Homebrew"
            ),
            format!(
                "Homebrew could not be read: it's down, password:{}. Folders",
                secrets::mark(secrets::FLAG_VALUE, 2)
            ),
            // Names are never cut, and a backslash in one is written as a source's.
            "Folders that could not be listed: /Users/example/a, /Users/example/b\\u{5c}c."
                .to_string(),
        ] {
            assert!(line.contains(&words), "{words}\n{line}");
        }
        assert!(needs.contains("2 things need a look"), "{needs}");
        assert_eq!(
            trace_failed("ssh known hosts", "it's down, password: x"),
            format!(
                "ssh known hosts: could not be read, it's down, password:{}",
                secrets::mark(secrets::FLAG_VALUE, 2)
            )
        );
        let named = visit_note("db\\5", None, &failed(host_key.clone()));
        assert!(named.starts_with("db\\u{5c}5 was never read; "), "{named}");
    }

    #[test]
    fn what_a_download_said_is_cut_in_the_run_s_line_and_the_core_s_words_around_it_stay() {
        // The catalogue's and a feed's reason is what curl or a parser said: a token in a URL is
        // cut, a mark it wrote stays its text, a password's value is cut, and the sentence
        // around each is the core's, whole.
        let token = format!(
            "{}{}",
            ["gh", "p_"].concat(),
            "Q7mZ2xK9pL4vR8nT3wY6bH1cJ5dF0gS2aE7u"
        );
        let reason =
            format!("curl: (22) https://example.invalid/?t={token} \\cut{{x 1}} password: x");
        let cut = format!(
            "curl: (22) https://example.invalid/?t={} \\u{{5c}}cut{{x 1}} password:{}",
            secrets::mark("gitleaks:github-pat", 40),
            secrets::mark(secrets::FLAG_VALUE, 2)
        );
        let catalogue = status::Catalogue::Failed {
            reason: reason.clone(),
            last: None,
            at: 1_767_412_800,
        };
        assert_eq!(
            catalogue_sentence(Some(&catalogue), &[]),
            format!(
                "CISA catalogue not read: {cut}; the program knows no exploited vulnerability yet, so whether any affects this estate is unknown."
            )
        );
        let feed = osv::State {
            feed: &osv::FEEDS[0],
            latest: Some((
                "run".to_string(),
                1_767_412_800,
                "failed".to_string(),
                Some(reason),
            )),
            good_at: None,
            changed_at: None,
            records: 0,
            malicious: 0,
            withdrawn: 0,
            counts: None,
        };
        assert_eq!(
            feed_clause(&feed, "run"),
            format!(
                "{} not read: {cut}; nothing of it is known yet",
                osv::FEEDS[0].ecosystem
            )
        );
    }
}
