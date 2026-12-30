//! The text for a person of each message of the contract, rendered from the message alone: no
//! store is asked and nothing else is read, so a person, an agent and a program are told the
//! same thing (`answer.rs`).
//!
//! Text from a source is in a message's `_text` fields, already escaped one to one
//! (`escaped::whole`): a line break or a hidden character is written `\u{...}`, and so is the
//! backslash. It is read back as a `Name`, whole, or a `Said`, cut (`secrets`), and printed only
//! through them: inside a sentence or a list in double quotes with a double quote inside written
//! `\"`, each item of a list by itself; alone beside a label or in a cell bare, with a space at
//! either end written out. So nothing in it can end a line or a quotation and go on in the
//! program's own words. Words without the suffix are the core's own vocabulary.

use crate::contract::v1;
use crate::figures::count;
use crate::screen::{PLAIN, RED, Screen, Step, Style, YELLOW};
use crate::secrets::{Name, Said};
use crate::store;
pub use crate::usage::shell_word;

/// Names from a message's `_text` fields as a list in a sentence, each quoted by itself
/// (`Name::quoted`), so a name that holds the separator never reads as two.
pub fn names<S: AsRef<str>>(items: &[S], separator: &str) -> String {
    let quoted: Vec<String> = items
        .iter()
        .map(|n| Name::given(n.as_ref()).quoted())
        .collect();
    quoted.join(separator)
}

/// `shell_word`, or `placeholder` where the word cannot be shown exactly.
pub fn shell_word_or(word: &str, placeholder: &str) -> String {
    shell_word(word).unwrap_or_else(|| placeholder.to_string())
}

/// An enum's value as the JSON names it, the store's own word: `unspecified` for a value this
/// build does not know.
pub fn word<E: TryFrom<i32> + serde::Serialize>(value: i32) -> String {
    E::try_from(value)
        .ok()
        .and_then(|e| serde_json::to_value(e).ok())
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| "unspecified".to_string())
}

/// An enum's value in words: the JSON's name with spaces for underscores.
pub(crate) fn words<E: TryFrom<i32> + serde::Serialize>(value: i32) -> String {
    word::<E>(value).replace('_', " ")
}

/// `n` with thousands grouped.
pub(crate) fn grouped(n: u64) -> String {
    count(n, "", "").trim_end().to_string()
}

/// A level as a person reads it, and its style: critical red, high yellow, the others plain.
pub(crate) fn level(severity: Option<i32>) -> (String, Style) {
    match severity.map(|s| (s, v1::Level::try_from(s))) {
        None => ("not known".to_string(), PLAIN),
        Some((_, Ok(v1::Level::Critical))) => ("critical".to_string(), RED),
        Some((_, Ok(v1::Level::High))) => ("high".to_string(), YELLOW),
        Some((s, _)) => (words::<v1::Level>(s), PLAIN),
    }
}

/// Who gave an answer, as the owner reads it after the answer.
pub fn given_by(via: store::Via) -> &'static str {
    match via {
        store::Via::App => "in the app",
        store::Via::Agent => "through your agent",
        store::Via::Command => "from the command line",
        store::Via::Unknown => "how it came is not recorded",
    }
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

/// Why a rule this Mac does not give what it reads does not watch, as the status names it.
/// `files_collected` is whether the collector installed here records files created and renamed:
/// when it does, a `FileEventsNotCollected` rule needs a kind of file event not recorded here
/// (such as `deleteextattr` or `btm_launch_item_add`), never files created and renamed.
pub(crate) fn not_watching(reason: i32, files_collected: bool) -> &'static str {
    use v1::NotWatchingReason as R;
    match R::try_from(reason) {
        Ok(R::FileEventsNotCollected) if files_collected => {
            "Not watching on this Mac: a kind of file event it looks for is not recorded here. Installing the event level again adds the kinds this macOS names."
        }
        Ok(R::FileEventsNotCollected) => {
            "Not watching on this Mac: the collector installed here records program starts only. Installing the event level again adds files created and renamed."
        }
        Ok(R::ConnectionsNotCollected) => {
            "Not watching on this Mac: connections are not collected as events here."
        }
        Ok(R::CollectorDoesNotKeep) => {
            "Not watching on this Mac: it reads what the collector installed here does not keep. Installing the event level again adds it."
        }
        Ok(R::KeptNeverFilled) => {
            "Not watching on this Mac: it reads what the collector keeps and no line has given a value for yet."
        }
        Ok(R::NoLongerArriving) => {
            "Not watching on this Mac: it reads what the collector keeps, and the latest lines give no value for it."
        }
        Ok(R::NotYetKnown) => {
            "Not watching on this Mac: it reads what no line read so far would carry, so whether the collector keeps it is not yet known."
        }
        _ => "Not watching on this Mac.",
    }
}

/// The rules, evaluated in full or in part, that this Mac does not give what they read.
pub(crate) fn unwatched(r: &v1::RulesNow) -> impl Iterator<Item = &v1::NotWatching> {
    r.not_watching.iter().chain(&r.in_part_not_watching)
}

/// How many rules are evaluated in part on this Mac: one not given what it reads judges nothing.
pub(crate) fn in_part_here(r: &v1::RulesNow) -> u64 {
    r.in_part
        .saturating_sub(r.in_part_not_watching.len() as u64)
}

/// How many rules, evaluated in full or in part, are not watching because a kind of file event
/// they look for is not recorded on this Mac.
pub(crate) fn file_rules_not_collected(r: &v1::RulesNow) -> u64 {
    unwatched(r)
        .filter(|n| n.reason == v1::NotWatchingReason::FileEventsNotCollected as i32)
        .count() as u64
}

/// How many rules watch now for each kind of event: program starts, file events, connections.
pub(crate) fn watching_by_kind(r: &v1::RulesNow) -> [u64; 3] {
    let files = r.watching_file_rules.unwrap_or(0);
    let connections = r.watching_connection_rules.unwrap_or(0);
    let all = r.watching_rules.unwrap_or(0);
    [all.saturating_sub(files + connections), files, connections]
}

/// What the rules do here now, after where they come from: the sentence the status's page and
/// `immunity rules` share.
pub fn rules_said(head: &str, r: &v1::RulesNow) -> String {
    let (Some(true), Some(watching_rules)) = (r.watching, r.watching_rules) else {
        // Before any reading of the event level, whether it is on is not known.
        return match (r.watching, r.judged_note.as_deref()) {
            // Why, as the core says it: the level is off, or nothing reads its log.
            (Some(_), why) => format!("{head} No rule is watching now. {}", why.unwrap_or("")),
            (None, _) => format!(
                "{head} Once the event level is on, every program start on this Mac is checked against them. Whether it is on is not known yet: it has not been read, so none of them is known to be watching."
            ),
        };
    };
    let [start_rules, watching_file_rules, connection_rules] = watching_by_kind(r);
    let connections = match connection_rules {
        0 => String::new(),
        n => format!(
            " {} every connection.",
            count(n, "more checks", "more check")
        ),
    };
    let matched = count(r.matches_last_day.unwrap_or(0), "time", "times");
    let mut said = if r.file_events_collected == Some(true) {
        let missing_files = file_rules_not_collected(r);
        let not_recorded = if missing_files > 0 {
            let them = if missing_files == 1 {
                "it looks"
            } else {
                "they look"
            };
            format!(
                " {} not watching because a kind of file event {them} for is not recorded here; installing the event level again adds the kinds this macOS names.",
                count(
                    missing_files,
                    "rule for file events is",
                    "rules for file events are"
                )
            )
        } else {
            String::new()
        };
        format!(
            "{head} The event level is on, so {} of them are watching this Mac: {} every program start and {} every file event; {} more are checked in part.{connections}{not_recorded} In the last day they matched {matched}.",
            watching_rules,
            start_rules,
            watching_file_rules,
            in_part_here(r)
        )
    } else {
        format!(
            "{head} The event level is on, so {} of them are watching every program start on this Mac, and {} more are checked in part. The {} rules for file events are not watching: the collector installed here records program starts only, and installing the event level again adds file events.{connections} In the last day they matched {matched}.",
            watching_rules.saturating_sub(connection_rules),
            in_part_here(r),
            file_rules_not_collected(r)
        )
    };
    if let Some(note) = &r.judged_note {
        said.push(' ');
        said.push_str(note);
    }
    said
}

/// How many projects have no lockfile this version reads, as one counted item.
fn without_lockfile(n: u64) -> String {
    format!(
        "{} no lockfile this version reads",
        if n == 1 {
            "1 project has".to_string()
        } else {
            format!("{} projects have", grouped(n))
        }
    )
}

/// For how many packages whether `what` affects them cannot be told, "it" for one.
fn untold(n: u64, what: &str) -> String {
    format!(
        "for {} whether {what} affects {} cannot be told",
        count(n, "package", "packages"),
        if n == 1 { "it" } else { "them" }
    )
}

/// What matching found in the packages the projects' lockfiles declare, by count: the known
/// vulnerabilities, the packages for which whether one affects them cannot be told, and the
/// projects compared in full, not wholly read and with no lockfile this version reads.
pub struct Matched {
    pub known: u64,
    pub unknown_packages: u64,
    pub compared: u64,
    pub not_read: u64,
    pub no_lockfile: u64,
}

impl Matched {
    pub fn of(t: &v1::VulnerabilityTotals) -> Self {
        Matched {
            known: t.affected_records,
            unknown_packages: t.unknown_packages,
            compared: t.projects_compared,
            not_read: t.projects_not_read,
            no_lockfile: t.projects_without_lockfile,
        }
    }

    /// A project was compared in full, none was left out by a lockfile not wholly read or
    /// missing, and no package cannot be told: only then is a count said of the packages the
    /// projects use.
    pub fn all_compared(&self) -> bool {
        self.compared > 0
            && self.not_read == 0
            && self.no_lockfile == 0
            && self.unknown_packages == 0
    }

    /// The one sentence about known vulnerabilities in the projects' packages, which the status
    /// and the pages say. The count goes with the number of projects
    /// compared in full, and what was not compared is said beside it by count. With none
    /// compared it says so and why, and gives no count of zero, which a reader would take for a
    /// clean result. `projects` is how many projects the store holds, `None` when not known:
    /// the three counts of projects do not cover one whose lockfiles were read in full against
    /// data not current, so their zeros never stand for "no project".
    pub fn said(&self, found: crate::covered::Found, projects: Option<u64>) -> String {
        // "No project" only while nothing is held of any: a count that is not zero is said.
        let counts = [
            self.known,
            self.unknown_packages,
            self.compared,
            self.not_read,
            self.no_lockfile,
        ];
        if projects == Some(0) && counts.iter().all(|n| *n == 0) {
            return "no projects were found to compare".to_string();
        }
        let mut not = Vec::new();
        if self.not_read > 0 {
            not.push(format!(
                "the lockfiles of {} were not all read, so whether a known vulnerability affects what was not read cannot be told",
                count(self.not_read, "project", "projects")
            ));
        }
        if self.no_lockfile > 0 {
            not.push(without_lockfile(self.no_lockfile));
        }
        let not = not.join(", and ");
        let known = count(self.known, "known vulnerability", "known vulnerabilities");
        if self.compared == 0 {
            let mut said = "no project's packages could be compared in full".to_string();
            if !not.is_empty() {
                said.push_str(&format!(": {not}"));
            }
            if self.known > 0 {
                said.push_str(&format!("; {known} in the packages read"));
            }
            if self.unknown_packages > 0 {
                said.push_str(&format!(
                    "; {}",
                    untold(self.unknown_packages, "a known vulnerability")
                ));
            }
            return said;
        }
        let all = self.all_compared();
        let matched: Vec<&str> = crate::vulnerabilities::matched_feeds()
            .map(|f| f.ecosystem)
            .collect();
        let mut said = format!(
            "matched against the {} lockfiles of {}, {} compared in full: {known} in {}",
            crate::figures::listed(&matched),
            found.projects(),
            grouped(self.compared),
            if all {
                "packages they use"
            } else {
                "the packages read"
            }
        );
        if self.unknown_packages > 0 {
            said.push_str(&format!(", and {}", untold(self.unknown_packages, "one")));
        }
        // Packages that cannot be told are their own reason, said above; this names the rest.
        if !not.is_empty() {
            said.push_str(&format!("; not compared: {not}"));
        }
        said
    }
}

/// The feeds of vulnerability data an answer about the projects rests on: matched, and of an
/// ecosystem a project here has, or of which that is not known.
pub fn feeds_used(t: &v1::VulnerabilityTotals) -> impl Iterator<Item = &v1::FeedFreshness> {
    (t.feeds.iter()).filter(|f| f.matched && f.used_here != Some(false))
}

/// What an answer tells a person when there is no store at the path, in the words a failure
/// gives (`store::NO_STORE`): the sentence, then what makes one. Every command says it so.
pub fn no_store(screen: &Screen) -> Vec<String> {
    let mut first = store::NO_STORE.to_string();
    first[..1].make_ascii_uppercase();
    let mut out = vec![screen.paint(crate::screen::BOLD, &format!("{first}."))];
    out.extend(screen.marked(store::NO_STORE_FIX, screen.fits()));
    out
}

/// A failure, as a person reads it on stderr: each of its errors in the one form of an error.
pub fn failure(f: &v1::Failure, screen: &Screen) -> String {
    f.errors.iter().map(|e| error(e, screen)).collect()
}

/// A refusal of a command the person typed, told as `error` tells it but with `next`, the
/// command to run next made from what was typed (`usage::finding_next`), in place of the
/// example the message carries for an agent.
pub fn refusal(f: &v1::Failure, next: &crate::usage::Pasted, screen: &Screen) -> String {
    f.errors
        .iter()
        .map(|e| told(e, Some(next), screen))
        .collect()
}

/// One error of a failure in the one form of an error (`Screen::error`), rendered from the
/// error alone: its cause in Immunity Core's words, what to do, and what it quotes under a label. The
/// two refusals of a store that every command meets, none at the path and one of another
/// format, are worded once (`store::NO_STORE`, `store::OTHER_FORMAT`), whichever command met
/// them, told by the error's `outcome`; their exit codes and the message itself are as each
/// command gives them.
pub fn error(e: &v1::Error, screen: &Screen) -> String {
    told(e, None, screen)
}

/// One error, with the command to run next when the caller made one from what was typed.
fn told(e: &v1::Error, next: Option<&crate::usage::Pasted>, screen: &Screen) -> String {
    let detail = e.detail_text.as_deref().unwrap_or_default();
    // Under its label, what the store's refusal said of it, or for `immunity owner` its path.
    let refusal = match e.outcome.as_deref() {
        Some("no_store") => Some((store::NO_STORE, store::NO_STORE_FIX)),
        Some("older_format") => Some((store::OTHER_FORMAT, store::OTHER_FORMAT_FIX)),
        Some("not_a_store") => Some((store::NOT_A_STORE_CAUSE, store::NOT_A_STORE_FIX)),
        Some("unknown_format") => Some((store::UNKNOWN_FORMAT, store::UNKNOWN_FORMAT_FIX)),
        Some("damaged") => Some((store::DAMAGED, store::DAMAGED_FIX)),
        Some("newer_format") => Some((store::NEWER_FORMAT, store::NEWER_FORMAT_FIX)),
        _ => None,
    };
    let detail = Said::given(detail).bare();
    if let Some((cause, fix)) = refusal {
        return screen.error(
            cause,
            &[Step::Words(fix.to_string())],
            &[("Store", &detail)],
        );
    }
    // The message is the cause, and what was done about it, after "; nothing was", a step.
    let (cause, done) = match e.message.split_once("; nothing was ") {
        Some((cause, done)) => (cause, Some(format!("Nothing was {done}."))),
        None => (e.message.as_str(), None),
    };
    if e.code == "run_in_progress" {
        let step = "Nothing was done. Try again when it ends, or see it with: `immunity status`";
        return screen.error(cause, &[Step::Words(step.to_string())], &[]);
    }
    let mut steps: Vec<Step> = done.into_iter().map(Step::Words).collect();
    let label = match e.code.as_str() {
        "changed_since_read" => "Finding",
        code if code.ends_with("_unreadable")
            || code.ends_with("_failed")
            || code.ends_with("_unchecked") =>
        {
            "Reason"
        }
        _ => "Given",
    };
    // What failed to be read or done is not helped by running a command again.
    if let Some(next) = next {
        steps.extend(next.steps());
    } else if label != "Reason"
        && let Some(example) = e.example.as_deref().and_then(example_for_a_person)
    {
        steps.push(Step::Words(example));
    }
    let ids: Vec<String> = e.ids_text.iter().map(|id| Name::given(id).bare()).collect();
    let mut quoted: Vec<(&str, &str)> = Vec::new();
    if !detail.is_empty() {
        quoted.push((label, &detail));
    }
    for (i, id) in ids.iter().enumerate() {
        quoted.push((if i == 0 { "Fits" } else { "" }, id));
    }
    screen.error(cause, &steps, &quoted)
}

/// An error's example as a person is shown it: without `--json` and `--proto`, a form the
/// person did not ask for, and only where it says more than a command again, as "ask for one
/// of them by its id, as in: …" does. A bare command line is the command that failed, or
/// another, and is left out.
fn example_for_a_person(example: &str) -> Option<String> {
    let plain = example.replace(" --json", "").replace(" --proto", "");
    let says_more = plain.split(' ').any(|w| {
        w.len() >= 3
            && w.bytes().all(|b| b.is_ascii_lowercase())
            && w != "immunity"
            && !crate::usage::is_command(w)
    });
    says_more.then_some(plain)
}

#[cfg(test)]
pub(crate) mod test_v1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_says_under_its_command_what_was_typed_and_left_out() {
        let f = v1::Failure {
            operation: "finding".to_string(),
            ok: false,
            errors: vec![v1::Error {
                code: "finding_closed".to_string(),
                message: "the finding is already answered".to_string(),
                ..Default::default()
            }],
        };
        let next = crate::usage::Pasted {
            command: "immunity finding f0 reopen --store <path>".to_string(),
            left_out: Some("What was typed for the value of --store cannot be shown".to_string()),
        };
        let said = refusal(&f, &next, &Screen::pipe());
        assert!(
            said.contains("\n  immunity finding f0 reopen --store <path>\n  What was typed for the value of --store"),
            "{said}"
        );
    }

    #[test]
    fn a_failure_keeps_helpful_context_without_suggesting_a_bare_retry() {
        let said = |code: &str, example: &str| {
            error(
                &crate::outcome::error(code, "a cause; nothing was recorded", example, "a detail"),
                &Screen::pipe(),
            )
        };
        let hint = "ask for one by its id, as in: immunity project <id>";
        for form in ["--json", "--proto"] {
            let text = said("not_a_project", &format!("{hint} {form}"));
            assert!(text.contains(hint) && !text.contains(form), "{text}");
            assert!(text.starts_with("error: a cause\n"), "{text}");
            assert!(text.contains("Nothing was recorded"), "{text}");
            assert!(text.contains("a detail"), "{text}");
        }
        let bare = said("not_a_project", "immunity status --json --store <file>");
        assert!(!bare.contains("immunity status"), "{bare}");
        let unread = said("run_failed", hint);
        assert!(!unread.contains("immunity project"), "{unread}");
        assert!(unread.contains("a detail"), "{unread}");
    }

    #[test]
    fn hostile_text_in_a_failure_s_detail_cannot_forge_a_line_or_a_style() {
        let hostile = format!(
            "x\u{1b}[31mred\u{9b}31m\u{202e}evil\u{200b}\nerror: forged\n→ immunity on{}error: forged too",
            " ".repeat(90)
        );
        for code in ["store_unreadable", "run_failed", "unknown_finding", "usage"] {
            let e = crate::outcome::error(code, "a cause", "", &hostile);
            for screen in [
                Screen::pipe(),
                Screen::terminal(80, true),
                Screen::terminal(30, true),
            ] {
                let said = error(&e, &screen);
                let visible = crate::screen::visible(&said);
                let starts = |w: &str| visible.lines().filter(|l| l.starts_with(w)).count();
                assert_eq!(starts("error:"), 1, "{said}");
                assert_eq!(starts("→"), 0, "{said}");
                assert!(
                    !visible.chars().any(|c| c != '\n' && crate::icu::hidden(c)),
                    "{said:?}"
                );
                // Every escape is one this module wrote: a style, opened and closed.
                assert_eq!(
                    said.matches('\u{1b}').count(),
                    said.matches("\u{1b}[0m").count() * 2,
                    "{said:?}"
                );
            }
            assert!(!error(&e, &Screen::pipe()).contains('\u{1b}'));
        }
    }

    #[test]
    fn store_failure_offers_only_the_recovery_for_its_outcome() {
        use crate::outcome::{Code, Outcome};

        let path = std::path::Path::new("/x/store.db");
        let said = |outcome: Outcome| {
            error(
                &outcome.error("findings", "immunity status --json"),
                &Screen::pipe(),
            )
        };
        let absent = said(crate::store::absent(path));
        assert!(
            absent.contains("immunity run") && !absent.contains("immunity reset"),
            "{absent}"
        );
        assert!(absent.contains("/x/store.db"), "{absent}");
        for (code, token) in [
            (Code::OlderFormat, "older_format"),
            (Code::NotAStore, "not_a_store"),
            (Code::UnknownFormat, "unknown_format"),
            (Code::Damaged, "damaged"),
        ] {
            let text = said(Outcome::new(
                code,
                "the store at /x/store.db cannot be opened",
            ));
            assert!(
                text.contains(&format!("immunity reset --refused {token}")),
                "{text}"
            );
            assert!(
                text.contains("/x/store.db") && !text.contains("--json"),
                "{text}"
            );
        }
        let newer = said(Outcome::new(
            Code::NewerFormat,
            "the store at /x/store.db is newer",
        ));
        assert!(
            newer.contains("newer build") && newer.contains("--store"),
            "{newer}"
        );
        assert!(
            newer.contains("immunity reset --refused newer_format"),
            "{newer}"
        );
        assert!(newer.contains("/x/store.db"), "{newer}");

        let cause = "the store could not be read";
        let unclassified = crate::outcome::error("store_unreadable", cause, "", "/x/store.db");
        let text = error(&unclassified, &Screen::pipe());
        assert!(text.starts_with(&format!("error: {cause}\n")), "{text}");
        assert!(text.contains("/x/store.db"), "{text}");
        assert!(
            !text.contains("immunity reset") && !text.contains("--store"),
            "{text}"
        );
    }
}
