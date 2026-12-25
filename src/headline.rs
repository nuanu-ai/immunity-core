//! The conditions that stand between this Mac and watched whole (`Status.conditions`), the
//! answer in one word (`Status.headline`) and the parts that hold it (`Status.headline_because`):
//! one rule, the schema's (`Headline` and `Condition` in `status.proto`), computed once at the
//! end of `status::message` from the message alone, so it rests on exactly what is printed. The
//! terminal (`overview::answer`) and the pages (`pages::state`) render from `conditions` and
//! `headline` and decide nothing of their own.

use crate::contract::v1::{
    self, BehindReason, CollectorState, Condition, Course, EvaluatorState, FeedOutcome, Headline,
    HeadlineBecause as B, Status, ThisMacState,
};
use std::collections::BTreeSet;

/// Stable reason words for `Condition.reason`, in the order a person acts on them.
pub(crate) mod reason {
    pub const CHECK_DIED: &str = "check_died";
    pub const WATCHER_FAILED: &str = "watcher_failed";
    pub const WATCHER_RESTARTING: &str = "watcher_restarting";
    pub const WATCHER_STARTING: &str = "watcher_starting";
    pub const WATCHER_OFF: &str = "watcher_off";
    pub const TURNED_OFF: &str = "turned_off";
    pub const COLLECTOR_REFUSED: &str = "collector_refused";
    pub const COLLECTOR_NOT_RECORDING: &str = "collector_not_recording";
    pub const EVENTS_LOST_SINCE_CHECK: &str = "events_lost_since_check";
    pub const EVALUATOR_STORE_HELD: &str = "evaluator_store_held";
    pub const EVALUATOR_CATCHING_UP: &str = "evaluator_catching_up";
    pub const EVALUATOR_NO_WATCHER: &str = "evaluator_no_watcher";
    pub const EVALUATOR_NOT_ADVANCING: &str = "evaluator_not_advancing";
    pub const EVALUATOR_UNKNOWN: &str = "evaluator_unknown";
    pub const EVALUATOR_FAILED: &str = "evaluator_failed";
    pub const NOT_READ: &str = "not_read";
    pub const DOWNLOAD_FAILED: &str = "download_failed";
    pub const READING_FAILED: &str = "reading_failed";

    #[cfg(test)]
    pub const ALL: [&str; 18] = [
        CHECK_DIED,
        WATCHER_FAILED,
        WATCHER_RESTARTING,
        WATCHER_STARTING,
        WATCHER_OFF,
        TURNED_OFF,
        COLLECTOR_REFUSED,
        COLLECTOR_NOT_RECORDING,
        EVENTS_LOST_SINCE_CHECK,
        EVALUATOR_STORE_HELD,
        EVALUATOR_CATCHING_UP,
        EVALUATOR_NO_WATCHER,
        EVALUATOR_NOT_ADVANCING,
        EVALUATOR_UNKNOWN,
        EVALUATOR_FAILED,
        NOT_READ,
        DOWNLOAD_FAILED,
        READING_FAILED,
    ];
}

/// Stable recovery words for `Condition.recovery`.
pub(crate) mod recovery {
    pub const CHECK_NOW: &str = "check_now";
    pub const TURN_ON: &str = "turn_on";
    pub const GRANT_ACCESS: &str = "grant_access";
    pub const TURN_ON_EVENTS: &str = "turn_on_events";
    pub const FOLLOW_ADVICE: &str = "follow_advice";

    #[cfg(test)]
    pub const ALL: [&str; 5] = [
        CHECK_NOW,
        TURN_ON,
        GRANT_ACCESS,
        TURN_ON_EVENTS,
        FOLLOW_ADVICE,
    ];
}

/// The causes of `not_covered` that describe the event level when it is not recording.
const EVENT_CAUSES: [&str; 3] = [
    crate::covered::EVENTS_REFUSED.id,
    crate::covered::EVENTS_FAILING.id,
    crate::covered::EVENTS_SILENT.id,
];

/// The causes of `not_covered` that say the vulnerability data answers rest on is not current.
const DATA_CAUSES: [&str; 2] = [
    crate::covered::VULNERABILITY_DATA_OLD.id,
    crate::covered::VULNERABILITY_DATA_FIXABLE.id,
];

/// Whether a condition's course is passing. `UNSPECIFIED`, or any value this build does not know,
/// is read as standing, never as passing.
pub(crate) fn is_passing(c: &Condition) -> bool {
    c.course == Course::Passing as i32
}

/// The message with its conditions, headline and reasons, computed from the message alone.
pub(crate) fn headed(mut out: Status) -> Status {
    let conds = conditions(&out);
    let (headline, because) = headline_of(&out, &conds);
    out.conditions = conds;
    out.headline = headline as i32;
    out.headline_because = because.into_iter().map(|b| b as i32).collect();
    out
}

/// The headline and its reasons by the schema's rule, derived from `conditions(s)`.
#[cfg(test)]
pub(crate) fn headline(s: &Status) -> (Headline, Vec<B>) {
    let conds = conditions(s);
    headline_of(s, &conds)
}

/// The headline and its reasons from the status and its computed conditions, in the schema's
/// order: no `needs_a_look` is `unknown`; a finding is `needs_a_look`; no finished full check is
/// `not_checked`; not fresh is `stale`; a `this_mac.state` neither `watched` nor `watched_in_part`
/// is `unknown`; any standing condition is `in_part`; any passing condition is `catching_up`; none
/// is `calm`. `headline_because` holds the distinct `because` values of `conditions`, in enum
/// order, when `headline` is `in_part` or `catching_up`, and is empty otherwise.
pub(crate) fn headline_of(s: &Status, conds: &[Condition]) -> (Headline, Vec<B>) {
    let Some(look) = &s.needs_a_look else {
        return (Headline::Unknown, Vec::new());
    };
    if look.total > 0 {
        return (Headline::NeedsALook, Vec::new());
    }
    let Some(m) = s.this_mac.as_ref().filter(|m| m.checked_at.is_some()) else {
        return (Headline::NotChecked, Vec::new());
    };
    if !m.fresh {
        return (Headline::Stale, Vec::new());
    }
    match ThisMacState::try_from(m.state) {
        Ok(ThisMacState::Watched | ThisMacState::WatchedInPart) => {}
        _ => return (Headline::Unknown, Vec::new()),
    }
    if conds.is_empty() {
        return (Headline::Calm, Vec::new());
    }
    let headline = if conds.iter().any(|c| !is_passing(c)) {
        Headline::InPart
    } else {
        Headline::CatchingUp
    };
    let mut set: BTreeSet<B> = BTreeSet::new();
    for c in conds {
        set.insert(B::try_from(c.because).unwrap_or(B::Unspecified));
    }
    (headline, set.into_iter().collect())
}

/// Everything that stands between this Mac and watched whole, in the order a person acts on them,
/// computed from the message alone. Filled whatever `headline` is, also while a finding is open or
/// the answer is not fresh. A limit of this version is never a condition.
pub(crate) fn conditions(s: &Status) -> Vec<Condition> {
    let mut out = Vec::new();

    let watch_case = crate::watcher::case(s);
    if let Some(l) = s
        .last_run
        .as_ref()
        .filter(|l| l.finished_at.is_none() && !s.running)
    {
        let watcher_live = matches!(
            watch_case,
            crate::watcher::Case::Live
                | crate::watcher::Case::LiveFailed
                | crate::watcher::Case::Failing
        );
        out.push(Condition {
            because: B::LastRun as i32,
            reason: reason::CHECK_DIED.to_string(),
            // Passing under a live watcher because it starts the next check, and when checks stop
            // finishing the status stops being fresh and the headline is stale.
            course: if watcher_live {
                Course::Passing as i32
            } else {
                Course::Standing as i32
            },
            since_at: Some(l.started_at),
            recovery: Some(recovery::CHECK_NOW.to_string()),
            words: "The latest check did not finish".to_string(),
            said_text: None,
            not_covered_id: None,
        });
    }

    watcher_conditions(s, watch_case, &mut out);

    let failed: Vec<&v1::Uncovered> = s.not_covered.iter().filter(|u| u.fault).collect();
    let handled_event_cause = match &s.event_level {
        Some(l) => event_conditions(l, watch_case, &failed, &mut out),
        None => None,
    };

    let cov_failed = s.coverage.as_ref().is_some_and(|c| c.failed > 0);
    let cov_unreached = s.coverage.as_ref().is_some_and(|c| c.unreached_total > 0);
    for u in &failed {
        if handled_event_cause == Some(u.id.as_str()) {
            continue;
        }
        let because = cause_because(u, cov_failed, cov_unreached);
        let rec = (u.who == crate::covered::YOU).then_some(if !u.advice.is_empty() {
            recovery::FOLLOW_ADVICE
        } else {
            recovery::CHECK_NOW
        });
        out.push(Condition {
            because: because as i32,
            reason: reason::NOT_READ.to_string(),
            course: Course::Standing as i32,
            since_at: None,
            recovery: rec.map(str::to_string),
            words: crate::figures::unstopped(&u.title).to_string(),
            said_text: non_empty(u.value_text.as_deref()),
            not_covered_id: Some(u.id.clone()),
        });
    }

    let data_said = failed.iter().any(|u| DATA_CAUSES.contains(&u.id.as_str()));
    for words in downloads_failed(s, data_said) {
        out.push(Condition {
            because: B::NotCovered as i32,
            reason: reason::DOWNLOAD_FAILED.to_string(),
            course: Course::Standing as i32,
            since_at: None,
            recovery: None,
            words,
            said_text: None,
            not_covered_id: None,
        });
    }

    // Disagreements where `coverage` or `this_mac` holds a fault with no line above: never drop a
    // standing fault into calm or catching up.
    if (cov_failed || cov_unreached) && !out.iter().any(|c| c.because == B::Coverage as i32) {
        let words = if cov_failed {
            "A reading failed at the last check"
        } else {
            "A machine could not be reached at the last check"
        };
        out.push(Condition {
            because: B::Coverage as i32,
            reason: reason::READING_FAILED.to_string(),
            course: Course::Standing as i32,
            since_at: None,
            recovery: Some(recovery::CHECK_NOW.to_string()),
            words: words.to_string(),
            said_text: None,
            not_covered_id: None,
        });
    }
    let explained_this_mac = out.iter().any(|c| {
        matches!(
            c.reason.as_str(),
            reason::EVENTS_LOST_SINCE_CHECK
                | reason::WATCHER_FAILED
                | reason::COLLECTOR_REFUSED
                | reason::COLLECTOR_NOT_RECORDING
                | reason::EVALUATOR_FAILED
                | reason::NOT_READ
                | reason::READING_FAILED
        )
    });
    if s.this_mac
        .as_ref()
        .is_some_and(|m| m.state == ThisMacState::WatchedInPart as i32)
        && !explained_this_mac
    {
        out.push(Condition {
            because: B::ThisMac as i32,
            reason: reason::READING_FAILED.to_string(),
            course: Course::Standing as i32,
            since_at: None,
            recovery: Some(recovery::CHECK_NOW.to_string()),
            words: "Something on this Mac was not read in full".to_string(),
            said_text: None,
            not_covered_id: None,
        });
    }

    // Restarting the watcher would also stop its check.
    if s.running && s.watching.is_some() {
        for c in &mut out {
            if c.recovery.as_deref() == Some(recovery::TURN_ON) {
                c.recovery = None;
            }
        }
    }
    out
}

/// Conditions for the watcher: each standing failure, or why no watcher watches live.
fn watcher_conditions(s: &Status, watch_case: crate::watcher::Case, out: &mut Vec<Condition>) {
    for f in s.watching.iter().flat_map(|w| &w.failed) {
        // Passing for a failed full check because the watcher starts the next check, and when
        // checks stop finishing the status stops being fresh and the headline is stale.
        let (course, rec) = if f.what == crate::watcher::FULL_CHECK {
            (Course::Passing, recovery::CHECK_NOW)
        } else {
            (Course::Standing, recovery::TURN_ON)
        };
        out.push(Condition {
            because: B::Watcher as i32,
            reason: reason::WATCHER_FAILED.to_string(),
            course: course as i32,
            since_at: Some(f.at),
            recovery: Some(rec.to_string()),
            words: format!(
                "The watcher's latest {} failed",
                crate::watcher::failed_words(&f.what)
            ),
            said_text: non_empty(Some(f.detail_text.as_str())),
            not_covered_id: None,
        });
    }
    use crate::watcher::Case;
    let cond = match watch_case {
        Case::Live | Case::LiveFailed | Case::Failing => return,
        Case::Restarting => Condition {
            because: B::Watcher as i32,
            reason: reason::WATCHER_RESTARTING.to_string(),
            course: Course::Passing as i32,
            since_at: s.watcher_restarting_since_at,
            recovery: None,
            words: sentence(crate::watcher::RESTARTING_WORDS),
            said_text: None,
            not_covered_id: None,
        },
        Case::Starting => Condition {
            because: B::Watcher as i32,
            reason: reason::WATCHER_STARTING.to_string(),
            course: Course::Passing as i32,
            since_at: s.watching.as_ref().and_then(|w| w.since_at),
            recovery: None,
            words: sentence(crate::watcher::STARTING_WORDS),
            said_text: None,
            not_covered_id: None,
        },
        Case::OffNotByCommand { job, .. } => Condition {
            because: B::Watcher as i32,
            reason: reason::WATCHER_OFF.to_string(),
            course: Course::Standing as i32,
            since_at: None,
            recovery: Some(recovery::TURN_ON.to_string()),
            words: match job {
                Some(false) => {
                    "Immunity Core is off: its job is gone, and immunity off did not turn it off"
                }
                Some(true) => {
                    "Immunity Core is off: its job is in place and not running, and immunity off did not turn it off"
                }
                None => "Immunity Core is off, and immunity off did not turn it off",
            }
            .to_string(),
            said_text: None,
            not_covered_id: None,
        },
        Case::OffByCommand { off } => Condition {
            because: B::Watcher as i32,
            reason: reason::TURNED_OFF.to_string(),
            course: Course::Standing as i32,
            since_at: Some(off),
            recovery: Some(recovery::TURN_ON.to_string()),
            words: "Immunity Core is off: turned off with immunity off".to_string(),
            said_text: None,
            not_covered_id: None,
        },
        Case::JobInPlace => Condition {
            because: B::Watcher as i32,
            reason: reason::WATCHER_OFF.to_string(),
            course: Course::Standing as i32,
            since_at: None,
            recovery: Some(recovery::TURN_ON.to_string()),
            words: "The watcher is not running: its login job is in place".to_string(),
            said_text: None,
            not_covered_id: None,
        },
        Case::NotInstalled | Case::NoWatcher => Condition {
            because: B::Watcher as i32,
            reason: reason::WATCHER_OFF.to_string(),
            course: Course::Standing as i32,
            since_at: None,
            recovery: Some(recovery::TURN_ON.to_string()),
            words: "No watcher runs: changes are seen only at a check you run".to_string(),
            said_text: None,
            not_covered_id: None,
        },
    };
    out.push(cond);
}

/// Conditions for the event level and its evaluator. Returns the id of any cause in `failed`
/// already represented by the collector condition so it is not emitted again as `not_read`.
fn event_conditions<'a>(
    l: &v1::EventLevel,
    watch_case: crate::watcher::Case,
    failed: &[&'a v1::Uncovered],
    out: &mut Vec<Condition>,
) -> Option<&'a str> {
    match CollectorState::try_from(l.state) {
        // A limit the person can lift, as is a pause they made: no condition.
        Ok(CollectorState::NotInstalled | CollectorState::Paused) => return None,
        Ok(CollectorState::Running) => {}
        other => {
            let (reason_word, rec) = match other {
                Ok(CollectorState::Refused) => (reason::COLLECTOR_REFUSED, recovery::GRANT_ACCESS),
                // The core's own reading failed, which does not say the recorder stopped.
                Ok(CollectorState::Failed) => (reason::EVALUATOR_FAILED, recovery::CHECK_NOW),
                _ => (reason::COLLECTOR_NOT_RECORDING, recovery::TURN_ON_EVENTS),
            };
            let cause = failed
                .iter()
                .copied()
                .find(|u| EVENT_CAUSES.contains(&u.id.as_str()));
            let (words, said_text, not_covered_id) = match cause {
                Some(u) => (
                    crate::figures::unstopped(&u.title).to_string(),
                    non_empty(u.value_text.as_deref()).or_else(|| event_level_said(l)),
                    Some(u.id.clone()),
                ),
                None => {
                    let state = l.in_words.as_ref().map_or("", |w| w.state.as_str());
                    let state = if state.is_empty() {
                        "not running"
                    } else {
                        state
                    };
                    (
                        format!("Events are not seen; event level: {state}"),
                        event_level_said(l),
                        None,
                    )
                }
            };
            out.push(Condition {
                because: B::EventLevel as i32,
                reason: reason_word.to_string(),
                course: Course::Standing as i32,
                since_at: None,
                recovery: Some(rec.to_string()),
                words,
                said_text,
                not_covered_id,
            });
            return cause.map(|u| u.id.as_str());
        }
    }

    let losses = event_losses(l);
    if !losses.is_empty() {
        let standing = event_loss_before_check(l);
        out.push(Condition {
            because: B::ThisMac as i32,
            reason: reason::EVENTS_LOST_SINCE_CHECK.to_string(),
            course: if standing {
                Course::Standing as i32
            } else {
                Course::Passing as i32
            },
            since_at: None,
            recovery: (!standing).then(|| recovery::CHECK_NOW.to_string()),
            words: losses.join("; "),
            said_text: None,
            not_covered_id: None,
        });
    }

    if let Some(c) = evaluator_condition(l, watch_case) {
        out.push(c);
    }
    None
}

/// Whether any worded loss span holds a loss of the last day before the latest check
/// (`last_day > since_check`), including losses before a change in collection.
fn event_loss_before_check(l: &v1::EventLevel) -> bool {
    let before = |s: &Option<v1::Span>| s.as_ref().is_some_and(|s| s.last_day > s.since_check);
    let file_events = l.file_events.as_ref();
    before(&l.lost)
        || before(&l.unknown_losses)
        || before(&l.unreadable_lines)
        || before(&l.files_removed_unread)
        || file_events.is_some_and(|f| {
            before(&f.lost) || before(&f.unreadable_events) || before(&f.unknown_losses)
        })
}

/// Each non-zero loss since the latest full check, in the terminal's present wording.
fn event_losses(l: &v1::EventLevel) -> Vec<String> {
    let since = |s: &Option<v1::Span>| s.as_ref().map_or(0, |s| s.since_check);
    let file_events = l.file_events.as_ref();
    let unreadable = l.unreadable_lines.unwrap_or_default();
    let counted = |n: u64, one: &str, many: &str| {
        format!(
            "{} since the latest check",
            crate::figures::count(n, one, many)
        )
    };
    let restarted = |n: u64, what: &str, after: &str| {
        format!("{what} {} since the latest check{after}", times(n))
    };
    let file_missed = file_events.map_or(0, |f| since(&f.lost) + since(&f.unreadable_events));
    let file_restarted = file_events.map_or(0, |f| since(&f.unknown_losses));
    [
        (
            since(&l.lost),
            counted(
                since(&l.lost),
                "program start was missed",
                "program starts were missed",
            ),
        ),
        (
            since(&l.unknown_losses),
            restarted(
                since(&l.unknown_losses),
                "The collector restarted",
                ", and program starts in those moments were not seen",
            ),
        ),
        (
            unreadable.since_check,
            counted(
                unreadable.since_check,
                "line of the event log could not be read",
                "lines of the event log could not be read",
            ),
        ),
        (
            since(&l.files_removed_unread),
            counted(
                since(&l.files_removed_unread),
                "file of the event log was deleted before it was read",
                "files of the event log were deleted before they were read",
            ),
        ),
        (
            file_missed,
            counted(
                file_missed,
                "file event was missed",
                "file events were missed",
            ),
        ),
        (
            file_restarted,
            restarted(
                file_restarted,
                "The numbering of file events started again",
                "",
            ),
        ),
    ]
    .into_iter()
    .filter(|(n, _)| *n > 0)
    .map(|(_, said)| said)
    .collect()
}

/// The evaluator condition while the event level runs and the evaluator is not current.
fn evaluator_condition(l: &v1::EventLevel, watch_case: crate::watcher::Case) -> Option<Condition> {
    let state = l.evaluator_state?;
    let (reason_word, course, rec, words, said_text) = match EvaluatorState::try_from(state) {
        Ok(EvaluatorState::Current) => return None,
        Ok(EvaluatorState::Behind) => match l
            .evaluator_behind
            .and_then(|b| BehindReason::try_from(b).ok())
        {
            Some(BehindReason::StoreHeld) => (
                reason::EVALUATOR_STORE_HELD,
                Course::Passing,
                None,
                "A check is running and events wait for it to finish".to_string(),
                None,
            ),
            Some(BehindReason::CatchingUp) => (
                reason::EVALUATOR_CATCHING_UP,
                Course::Passing,
                None,
                sentence(behind_reason(BehindReason::CatchingUp as i32)),
                None,
            ),
            Some(BehindReason::NoWatcher) => {
                let passing = matches!(
                    watch_case,
                    crate::watcher::Case::Restarting | crate::watcher::Case::Starting
                );
                (
                    reason::EVALUATOR_NO_WATCHER,
                    if passing {
                        Course::Passing
                    } else {
                        Course::Standing
                    },
                    (!passing).then_some(recovery::TURN_ON),
                    sentence(behind_reason(BehindReason::NoWatcher as i32)),
                    None,
                )
            }
            Some(BehindReason::NotAdvancing) => (
                reason::EVALUATOR_NOT_ADVANCING,
                Course::Standing,
                Some(recovery::TURN_ON),
                sentence(behind_reason(BehindReason::NotAdvancing as i32)),
                None,
            ),
            _ => (
                reason::EVALUATOR_UNKNOWN,
                Course::Standing,
                Some(recovery::TURN_ON),
                "The evaluator is behind for a reason this version cannot judge".to_string(),
                None,
            ),
        },
        Ok(EvaluatorState::Failed) => (
            reason::EVALUATOR_FAILED,
            Course::Standing,
            Some(recovery::CHECK_NOW),
            "The event log could not be read".to_string(),
            non_empty(l.evaluator_reason_text.as_deref()),
        ),
        _ => (
            reason::EVALUATOR_UNKNOWN,
            Course::Standing,
            Some(recovery::TURN_ON),
            "The evaluator is in a state this version cannot judge".to_string(),
            None,
        ),
    };
    Some(Condition {
        because: B::Evaluator as i32,
        reason: reason_word.to_string(),
        course: course as i32,
        since_at: None,
        recovery: rec.map(str::to_string),
        words,
        said_text,
        not_covered_id: None,
    })
}

/// The `because` value for a fault cause of `not_covered`: `coverage` when it names a reading
/// failure or unreached machine that `coverage` counts, and `not_covered` otherwise.
fn cause_because(u: &v1::Uncovered, cov_failed: bool, cov_unreached: bool) -> B {
    let reading =
        u.id == crate::covered::NOT_PERMITTED.id || u.id == crate::covered::READING_FAILED.id;
    let unreached = u.id == crate::covered::SERVERS_NOT_CHECKED.id
        || u.id == crate::covered::SERVERS_NOT_OPENED.id;
    if (cov_failed && reading) || (cov_unreached && unreached) {
        B::Coverage
    } else {
        B::NotCovered
    }
}

/// Vulnerability feeds whose latest download failed and whose data is not current, as judged by
/// `vulnerabilities.feeds`; a feed with no freshness is taken as not current. A matched feed never
/// read is left out while a cause of `not_covered` already says the data is not current. An
/// outcome this build does not know is read as failed.
fn downloads_failed(s: &Status, data_said: bool) -> Vec<String> {
    let failed = |outcome: i32| {
        !matches!(
            FeedOutcome::try_from(outcome),
            Ok(FeedOutcome::Read | FeedOutcome::Unchanged | FeedOutcome::NeverRead)
        )
    };
    let current = |source: &str| {
        s.vulnerabilities
            .iter()
            .flat_map(|v| &v.feeds)
            .any(|f| f.source == source && f.current)
    };
    let (kept, none): (Vec<&v1::FeedState>, Vec<&v1::FeedState>) = s
        .vulnerability_data
        .iter()
        .flat_map(|d| &d.feeds)
        .filter(|f| failed(f.outcome) && !current(&f.source))
        .filter(|f| !(data_said && f.matched && f.read_at.is_none()))
        .partition(|f| f.read_at.is_some());
    let named = |feeds: &[&v1::FeedState]| {
        let ecosystems: Vec<&str> = feeds.iter().map(|f| f.ecosystem.as_str()).collect();
        format!("OSV data for {}", ecosystems.join(", "))
    };
    let mut said = Vec::new();
    if !kept.is_empty() {
        said.push(format!(
            "{} not downloaded at the last check, the data read before is not current",
            named(&kept)
        ));
    }
    if !none.is_empty() {
        said.push(format!(
            "{} not downloaded, nothing of it is known yet",
            named(&none)
        ));
    }
    said
}

fn event_level_said(l: &v1::EventLevel) -> Option<String> {
    non_empty(l.said_text.as_deref()).or_else(|| non_empty(l.reason_text.as_deref()))
}

fn non_empty(s: Option<&str>) -> Option<String> {
    s.filter(|t| !t.is_empty()).map(str::to_string)
}

/// A sentence of the core's own with its first letter a capital.
pub(crate) fn sentence(s: &str) -> String {
    let mut chars = s.chars();
    chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

/// Why the evaluator is behind the log, in a person's words (`BehindReason`).
pub(crate) fn behind_reason(behind: i32) -> &'static str {
    use v1::BehindReason as Why;
    match Why::try_from(behind) {
        Ok(Why::NoWatcher) => {
            "no watcher runs, so lines written since the latest full check are not read"
        }
        Ok(Why::StoreHeld) => "a full check holds the store, and the evaluator waits for it",
        Ok(Why::CatchingUp) => {
            "the watcher started a moment ago and is reading what was written while none read"
        }
        Ok(Why::NotAdvancing) => "lines have waited in the log and the evaluator has not read them",
        _ => "for a reason this version cannot judge",
    }
}

/// How often, in words: once, twice, or a count of times.
fn times(n: u64) -> String {
    match n {
        1 => "once".to_string(),
        2 => "twice".to_string(),
        n => crate::figures::count(n, "time", "times"),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// One change to a status.
    type Change = fn(&mut Status);

    /// A fresh status with nothing to look at, this Mac watched by a live watcher, and no fault:
    /// the one calm is for.
    pub(crate) fn calm() -> Status {
        Status {
            needs_a_look: Some(v1::NeedsALook::default()),
            this_mac: Some(v1::ThisMac {
                state: ThisMacState::Watched as i32,
                live: true,
                checked_at: Some(1_800_000_000),
                fresh: true,
                ..Default::default()
            }),
            watching: Some(v1::Watcher::default()),
            coverage: Some(v1::CoverageSummary::default()),
            event_level: Some(v1::EventLevel {
                state: CollectorState::Running as i32,
                ..Default::default()
            }),
            last_run: Some(v1::CheckMark {
                finished_at: Some(1_800_000_000),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    fn mac(s: &mut Status) -> &mut v1::ThisMac {
        s.this_mac.as_mut().unwrap()
    }

    /// Every reason the code can produce follows the course and recovery rules: `passing` only
    /// where the core's own work ends it and the status holds what bounds that, `standing` for
    /// everything else, and `recovery` present only where a step by the person ends it or ends a
    /// passing one sooner. Walks the whole vocabulary, including each variant of `not_read`,
    /// `events_lost_since_check`, `check_died` and `watcher_failed`.
    #[test]
    fn every_condition_reason_follows_the_course_rule_and_carries_a_documented_recovery() {
        let now = 1_800_000_000;
        let span = Some(v1::Span {
            since_check: 2,
            last_day: 2,
        });
        type Expected = (&'static str, Course, Option<&'static str>);
        let cases: Vec<(&str, Status, Vec<Expected>)> = vec![
            (
                "check_died with live watcher (Live)",
                {
                    let mut s = calm();
                    s.last_run = Some(v1::CheckMark {
                        started_at: now - 300,
                        finished_at: None,
                        ..Default::default()
                    });
                    s
                },
                vec![(
                    reason::CHECK_DIED,
                    Course::Passing,
                    Some(recovery::CHECK_NOW),
                )],
            ),
            (
                "check_died with live watcher (LiveFailed)",
                {
                    let mut s = calm();
                    s.last_run = Some(v1::CheckMark {
                        started_at: now - 300,
                        finished_at: None,
                        ..Default::default()
                    });
                    s.watching.as_mut().unwrap().failed = vec![v1::WatcherFailure {
                        what: crate::watcher::FULL_CHECK.to_string(),
                        at: now - 120,
                        detail_text: "timeout".to_string(),
                    }];
                    s
                },
                vec![
                    (
                        reason::CHECK_DIED,
                        Course::Passing,
                        Some(recovery::CHECK_NOW),
                    ),
                    (
                        reason::WATCHER_FAILED,
                        Course::Passing,
                        Some(recovery::CHECK_NOW),
                    ),
                ],
            ),
            (
                "check_died with live watcher (Failing)",
                {
                    let mut s = calm();
                    mac(&mut s).live = false;
                    s.last_run = Some(v1::CheckMark {
                        started_at: now - 300,
                        finished_at: None,
                        ..Default::default()
                    });
                    s.watching.as_mut().unwrap().failed = vec![v1::WatcherFailure {
                        what: crate::watcher::READ.to_string(),
                        at: now - 120,
                        detail_text: "busy".to_string(),
                    }];
                    s
                },
                vec![
                    (
                        reason::CHECK_DIED,
                        Course::Passing,
                        Some(recovery::CHECK_NOW),
                    ),
                    (
                        reason::WATCHER_FAILED,
                        Course::Standing,
                        Some(recovery::TURN_ON),
                    ),
                ],
            ),
            (
                "check_died without live watcher (NoWatcher)",
                {
                    let mut s = calm();
                    s.watching = None;
                    mac(&mut s).live = false;
                    s.last_run = Some(v1::CheckMark {
                        started_at: now - 300,
                        finished_at: None,
                        ..Default::default()
                    });
                    s
                },
                vec![
                    (
                        reason::CHECK_DIED,
                        Course::Standing,
                        Some(recovery::CHECK_NOW),
                    ),
                    (
                        reason::WATCHER_OFF,
                        Course::Standing,
                        Some(recovery::TURN_ON),
                    ),
                ],
            ),
            (
                "check_died without live watcher (Starting)",
                {
                    let mut s = calm();
                    mac(&mut s).live = false;
                    s.last_run = Some(v1::CheckMark {
                        started_at: now - 300,
                        finished_at: None,
                        ..Default::default()
                    });
                    s
                },
                vec![
                    (
                        reason::CHECK_DIED,
                        Course::Standing,
                        Some(recovery::CHECK_NOW),
                    ),
                    (reason::WATCHER_STARTING, Course::Passing, None),
                ],
            ),
            (
                "watcher_failed for every failure kind",
                {
                    let mut s = calm();
                    s.watching.as_mut().unwrap().failed = [
                        crate::watcher::FULL_CHECK,
                        crate::watcher::READ,
                        crate::watcher::SAMPLED,
                        crate::watcher::RESUBSCRIBE,
                        crate::watcher::PLACES,
                        crate::watcher::EVENTS,
                        crate::watcher::STORE,
                        "added_later",
                    ]
                    .into_iter()
                    .enumerate()
                    .map(|(i, what)| v1::WatcherFailure {
                        what: what.to_string(),
                        at: now - 60 * (i as i64 + 1),
                        detail_text: "invented".to_string(),
                    })
                    .collect();
                    s
                },
                std::iter::once((
                    reason::WATCHER_FAILED,
                    Course::Passing,
                    Some(recovery::CHECK_NOW),
                ))
                .chain(
                    [(
                        reason::WATCHER_FAILED,
                        Course::Standing,
                        Some(recovery::TURN_ON),
                    ); 7],
                )
                .collect(),
            ),
            (
                reason::WATCHER_RESTARTING,
                {
                    let mut s = calm();
                    s.watching = None;
                    mac(&mut s).live = false;
                    s.watcher_restarting_since_at = Some(now - 30);
                    s
                },
                vec![(reason::WATCHER_RESTARTING, Course::Passing, None)],
            ),
            (
                reason::WATCHER_STARTING,
                {
                    let mut s = calm();
                    mac(&mut s).live = false;
                    s.watching.as_mut().unwrap().since_at = Some(now - 10);
                    s
                },
                vec![(reason::WATCHER_STARTING, Course::Passing, None)],
            ),
            (
                reason::WATCHER_OFF,
                {
                    let mut s = calm();
                    s.watching = None;
                    mac(&mut s).live = false;
                    s
                },
                vec![(
                    reason::WATCHER_OFF,
                    Course::Standing,
                    Some(recovery::TURN_ON),
                )],
            ),
            (
                reason::TURNED_OFF,
                {
                    let mut s = calm();
                    s.watching = None;
                    mac(&mut s).live = false;
                    s.turned_off_at = Some(now - 600);
                    s.login_job_installed = Some(false);
                    s
                },
                vec![(
                    reason::TURNED_OFF,
                    Course::Standing,
                    Some(recovery::TURN_ON),
                )],
            ),
            (
                reason::COLLECTOR_REFUSED,
                {
                    let mut s = calm();
                    s.event_level.as_mut().unwrap().state = CollectorState::Refused as i32;
                    s
                },
                vec![(
                    reason::COLLECTOR_REFUSED,
                    Course::Standing,
                    Some(recovery::GRANT_ACCESS),
                )],
            ),
            (
                reason::COLLECTOR_NOT_RECORDING,
                {
                    let mut s = calm();
                    s.event_level.as_mut().unwrap().state = CollectorState::Failing as i32;
                    s
                },
                vec![(
                    reason::COLLECTOR_NOT_RECORDING,
                    Course::Standing,
                    Some(recovery::TURN_ON_EVENTS),
                )],
            ),
            (
                "events_lost_since_check without earlier loss",
                {
                    let mut s = calm();
                    s.event_level.as_mut().unwrap().lost = span;
                    s
                },
                vec![(
                    reason::EVENTS_LOST_SINCE_CHECK,
                    Course::Passing,
                    Some(recovery::CHECK_NOW),
                )],
            ),
            (
                "events_lost_since_check with earlier loss in last day",
                {
                    let mut s = calm();
                    s.event_level.as_mut().unwrap().lost = Some(v1::Span {
                        since_check: 2,
                        last_day: 5,
                    });
                    s
                },
                vec![(reason::EVENTS_LOST_SINCE_CHECK, Course::Standing, None)],
            ),
            (
                reason::EVALUATOR_STORE_HELD,
                {
                    let mut s = calm();
                    let l = s.event_level.as_mut().unwrap();
                    l.evaluator_state = Some(EvaluatorState::Behind as i32);
                    l.evaluator_behind = Some(BehindReason::StoreHeld as i32);
                    s
                },
                vec![(reason::EVALUATOR_STORE_HELD, Course::Passing, None)],
            ),
            (
                reason::EVALUATOR_CATCHING_UP,
                {
                    let mut s = calm();
                    let l = s.event_level.as_mut().unwrap();
                    l.evaluator_state = Some(EvaluatorState::Behind as i32);
                    l.evaluator_behind = Some(BehindReason::CatchingUp as i32);
                    s
                },
                vec![(reason::EVALUATOR_CATCHING_UP, Course::Passing, None)],
            ),
            (
                reason::EVALUATOR_NO_WATCHER,
                {
                    let mut s = calm();
                    let l = s.event_level.as_mut().unwrap();
                    l.evaluator_state = Some(EvaluatorState::Behind as i32);
                    l.evaluator_behind = Some(BehindReason::NoWatcher as i32);
                    s
                },
                vec![(
                    reason::EVALUATOR_NO_WATCHER,
                    Course::Standing,
                    Some(recovery::TURN_ON),
                )],
            ),
            (
                reason::EVALUATOR_NOT_ADVANCING,
                {
                    let mut s = calm();
                    let l = s.event_level.as_mut().unwrap();
                    l.evaluator_state = Some(EvaluatorState::Behind as i32);
                    l.evaluator_behind = Some(BehindReason::NotAdvancing as i32);
                    s
                },
                vec![(
                    reason::EVALUATOR_NOT_ADVANCING,
                    Course::Standing,
                    Some(recovery::TURN_ON),
                )],
            ),
            (
                reason::EVALUATOR_UNKNOWN,
                {
                    let mut s = calm();
                    let l = s.event_level.as_mut().unwrap();
                    l.evaluator_state = Some(EvaluatorState::Behind as i32);
                    l.evaluator_behind = Some(99);
                    s
                },
                vec![(
                    reason::EVALUATOR_UNKNOWN,
                    Course::Standing,
                    Some(recovery::TURN_ON),
                )],
            ),
            (
                reason::EVALUATOR_FAILED,
                {
                    let mut s = calm();
                    let l = s.event_level.as_mut().unwrap();
                    l.evaluator_state = Some(EvaluatorState::Failed as i32);
                    l.evaluator_reason_text = Some("unreadable".to_string());
                    s
                },
                vec![(
                    reason::EVALUATOR_FAILED,
                    Course::Standing,
                    Some(recovery::CHECK_NOW),
                )],
            ),
            (
                "not_read: person with advice, person without advice, and nobody",
                {
                    let mut s = calm();
                    s.not_covered = vec![
                        v1::Uncovered {
                            id: crate::covered::NOT_PERMITTED.id.to_string(),
                            who: crate::covered::YOU.to_string(),
                            title: "1 file could not be opened.".to_string(),
                            advice: "Make it readable.".to_string(),
                            fault: true,
                            ..Default::default()
                        },
                        v1::Uncovered {
                            id: crate::covered::SERVERS_NOT_CHECKED.id.to_string(),
                            who: crate::covered::YOU.to_string(),
                            title: "1 server was not checked.".to_string(),
                            advice: String::new(),
                            fault: true,
                            ..Default::default()
                        },
                        v1::Uncovered {
                            id: crate::covered::READING_FAILED.id.to_string(),
                            who: crate::covered::NOTHING.to_string(),
                            title: "1 thing could not be read.".to_string(),
                            advice: "Tried again at every check.".to_string(),
                            fault: true,
                            ..Default::default()
                        },
                    ];
                    s
                },
                vec![
                    (
                        reason::NOT_READ,
                        Course::Standing,
                        Some(recovery::FOLLOW_ADVICE),
                    ),
                    (
                        reason::NOT_READ,
                        Course::Standing,
                        Some(recovery::CHECK_NOW),
                    ),
                    (reason::NOT_READ, Course::Standing, None),
                ],
            ),
            (
                reason::DOWNLOAD_FAILED,
                {
                    let mut s = calm();
                    s.vulnerability_data = Some(v1::VulnerabilityData {
                        feeds: vec![v1::FeedState {
                            source: "osv-npm".to_string(),
                            ecosystem: "npm".to_string(),
                            outcome: FeedOutcome::Failed as i32,
                            read_at: Some(now - 7200),
                            matched: true,
                            ..Default::default()
                        }],
                        ..Default::default()
                    });
                    s
                },
                vec![(reason::DOWNLOAD_FAILED, Course::Standing, None)],
            ),
            (
                reason::READING_FAILED,
                {
                    let mut s = calm();
                    s.coverage.as_mut().unwrap().failed = 1;
                    s
                },
                vec![(
                    reason::READING_FAILED,
                    Course::Standing,
                    Some(recovery::CHECK_NOW),
                )],
            ),
        ];

        // Additional coverage and wording promises: `cause_because` routes reading/server causes
        // under `coverage` when `coverage` counts them and `not_covered` otherwise; `times`
        // formats 3+ restarts; `reading_failed` names unreached machines when no reading failed;
        // `OffNotByCommand` carries distinct words for each login-job state; `WatchedInPart`
        // adds `reading_failed` only when no condition explains it.
        for (id, cov_failed, cov_unreached, expected_because) in [
            (crate::covered::NOT_PERMITTED.id, 1, 0, B::Coverage),
            (crate::covered::READING_FAILED.id, 1, 0, B::Coverage),
            (crate::covered::NOT_PERMITTED.id, 0, 1, B::NotCovered),
            (crate::covered::SERVERS_NOT_CHECKED.id, 0, 1, B::Coverage),
            (crate::covered::SERVERS_NOT_OPENED.id, 0, 1, B::Coverage),
            (crate::covered::SERVERS_NOT_OPENED.id, 1, 0, B::NotCovered),
        ] {
            let mut s = calm();
            let c = s.coverage.as_mut().unwrap();
            (c.failed, c.unreached_total) = (cov_failed, cov_unreached);
            s.not_covered = vec![v1::Uncovered {
                id: id.to_string(),
                title: "Invented.".to_string(),
                fault: true,
                ..Default::default()
            }];
            let cond = conditions(&s)
                .into_iter()
                .find(|c| c.not_covered_id.as_deref() == Some(id))
                .unwrap();
            assert_eq!(cond.because, expected_because as i32, "{id}");
        }
        let mut unreached_only = calm();
        unreached_only.coverage.as_mut().unwrap().unreached_total = 2;
        assert_eq!(
            conditions(&unreached_only)[0].words,
            "A machine could not be reached at the last check"
        );
        let mut thrice = calm();
        thrice.event_level.as_mut().unwrap().unknown_losses = Some(v1::Span {
            since_check: 3,
            last_day: 3,
        });
        assert!(conditions(&thrice)[0].words.contains("3 times"));
        for (job, needle) in [
            (Some(false), "is gone"),
            (Some(true), "is in place and not running"),
            (
                None,
                "Immunity Core is off, and immunity off did not turn it off",
            ),
        ] {
            let mut s = calm();
            s.watching = None;
            mac(&mut s).live = false;
            s.turned_on_latest = Some(true);
            s.turned_on_at = Some(now - 60);
            s.login_job_installed = job;
            assert!(conditions(&s)[0].words.contains(needle), "{job:?}");
        }
        // `WatchedInPart` beside `watcher_off` alone is unexplained and adds `this_mac`
        // `reading_failed`; beside a condition that explains it, it adds none.
        let mut off_in_part = calm();
        off_in_part.watching = None;
        mac(&mut off_in_part).live = false;
        mac(&mut off_in_part).state = ThisMacState::WatchedInPart as i32;
        assert!(
            conditions(&off_in_part)
                .iter()
                .any(|c| c.because == B::ThisMac as i32 && c.reason == reason::READING_FAILED)
        );
        for explain in [
            (|s: &mut Status| {
                s.watching.as_mut().unwrap().failed = vec![v1::WatcherFailure {
                    what: crate::watcher::EVENTS.to_string(),
                    at: 1_800_000_000,
                    ..Default::default()
                }];
            }) as Change,
            |s| s.event_level.as_mut().unwrap().state = CollectorState::Refused as i32,
            |s| s.event_level.as_mut().unwrap().state = CollectorState::Failing as i32,
            |s| {
                s.not_covered = vec![v1::Uncovered {
                    id: "invented".to_string(),
                    title: "Invented.".to_string(),
                    fault: true,
                    ..Default::default()
                }]
            },
            |s| s.coverage.as_mut().unwrap().failed = 1,
        ] {
            let mut s = calm();
            mac(&mut s).state = ThisMacState::WatchedInPart as i32;
            explain(&mut s);
            assert!(
                !conditions(&s)
                    .iter()
                    .any(|c| c.because == B::ThisMac as i32 && c.reason == reason::READING_FAILED),
                "{:?}",
                conditions(&s)
            );
        }

        let mut seen: BTreeSet<String> = BTreeSet::new();
        for (label, s, expected) in cases {
            let conds = conditions(&s);
            let actual: Vec<(&str, i32, Option<&str>)> = conds
                .iter()
                .map(|c| (c.reason.as_str(), c.course, c.recovery.as_deref()))
                .collect();
            let want: Vec<(&str, i32, Option<&str>)> = expected
                .iter()
                .map(|(r, course, rec)| (*r, *course as i32, *rec))
                .collect();
            assert_eq!(actual, want, "{label}: {conds:?}");
            for c in conds {
                assert!(
                    reason::ALL.contains(&c.reason.as_str()),
                    "undocumented reason {}",
                    c.reason
                );
                assert!(
                    c.course == Course::Passing as i32 || c.course == Course::Standing as i32,
                    "missing course on {c:?}"
                );
                assert!(!c.words.is_empty(), "empty words on {c:?}");
                if let Some(rec) = c.recovery.as_deref() {
                    assert!(
                        recovery::ALL.contains(&rec),
                        "undocumented recovery {rec} on {c:?}"
                    );
                }
                seen.insert(c.reason);
            }
        }
        let all: BTreeSet<String> = reason::ALL.iter().map(|r| (*r).to_string()).collect();
        assert_eq!(seen, all, "test did not walk every documented reason");
    }

    /// A status whose latest check died, with a live watcher, is `catching_up` while fresh and
    /// becomes `stale` once it is not; without a live watcher it stands (`in_part`) while fresh.
    #[test]
    fn a_check_that_died_with_a_live_watcher_is_catching_up_while_fresh_and_stale_once_not() {
        let mut s = calm();
        s.last_run = Some(v1::CheckMark {
            started_at: 1_799_999_700,
            finished_at: None,
            ..Default::default()
        });
        let fresh = headed(s.clone());
        assert_eq!(fresh.headline, Headline::CatchingUp as i32);
        assert_eq!(fresh.headline_because, [B::LastRun as i32]);
        assert_eq!(fresh.conditions.len(), 1);
        assert_eq!(fresh.conditions[0].reason, reason::CHECK_DIED);
        assert_eq!(fresh.conditions[0].course, Course::Passing as i32);
        assert_eq!(
            fresh.conditions[0].recovery.as_deref(),
            Some(recovery::CHECK_NOW)
        );

        let mut old = s.clone();
        mac(&mut old).fresh = false;
        let old = headed(old);
        assert_eq!(old.headline, Headline::Stale as i32);
        assert!(old.headline_because.is_empty());
        assert_eq!(old.conditions, fresh.conditions);

        let mut no_watcher = s;
        no_watcher.watching = None;
        mac(&mut no_watcher).live = false;
        let no_watcher = headed(no_watcher);
        assert_eq!(no_watcher.headline, Headline::InPart as i32);
        assert_eq!(
            no_watcher.headline_because,
            [B::Watcher as i32, B::LastRun as i32]
        );
        assert_eq!(no_watcher.conditions[0].reason, reason::CHECK_DIED);
        assert_eq!(no_watcher.conditions[0].course, Course::Standing as i32);
    }

    /// The headline is never calmer than its conditions: calm only with none, `catching_up` only
    /// with passing ones alone, `in_part` with any standing one; and the precedence order holds:
    /// no `needs_a_look` is unknown, a finding wins over no check, no check over stale, stale over
    /// unknown state, unknown state over in part and catching up.
    #[test]
    fn calm_only_when_no_condition_holds_and_headline_is_never_calmer_than_its_conditions() {
        assert_eq!(headline(&calm()), (Headline::Calm, vec![]));
        assert!(conditions(&calm()).is_empty());

        let standing: [(B, Change); 12] = [
            (B::Watcher, |s| {
                s.watching.as_mut().unwrap().failed = vec![v1::WatcherFailure {
                    what: crate::watcher::READ.to_string(),
                    at: 1_800_000_000,
                    ..Default::default()
                }]
            }),
            // Live, and no watcher the status describes: it left between the two reads.
            (B::Watcher, |s| s.watching = None),
            (B::ThisMac, |s| {
                mac(s).state = ThisMacState::WatchedInPart as i32
            }),
            (B::ThisMac, |s| {
                s.event_level.as_mut().unwrap().lost = Some(v1::Span {
                    since_check: 1,
                    last_day: 2,
                });
                mac(s).state = ThisMacState::WatchedInPart as i32;
            }),
            (B::Coverage, |s| s.coverage.as_mut().unwrap().failed = 1),
            (B::Coverage, |s| {
                s.coverage.as_mut().unwrap().unreached_total = 1
            }),
            // A fault the person can act on, whatever its class says.
            (B::NotCovered, |s| {
                s.not_covered = vec![v1::Uncovered {
                    id: "invented-fault".to_string(),
                    who: crate::covered::YOU.to_string(),
                    title: "Invented fault.".to_string(),
                    class: v1::Cause::NotGiven as i32,
                    fault: true,
                    ..Default::default()
                }]
            }),
            // A fault nobody can act on stands too, with no recovery.
            (B::NotCovered, |s| {
                s.not_covered = vec![v1::Uncovered {
                    id: "invented-fault".to_string(),
                    who: crate::covered::NOTHING.to_string(),
                    title: "Invented fault.".to_string(),
                    class: v1::Cause::NotGiven as i32,
                    fault: true,
                    ..Default::default()
                }]
            }),
            // A failed download whose data is not current stands, with no recovery.
            (B::NotCovered, |s| {
                s.vulnerability_data = Some(v1::VulnerabilityData {
                    feeds: vec![v1::FeedState {
                        source: "osv-npm".to_string(),
                        ecosystem: "npm".to_string(),
                        outcome: FeedOutcome::Failed as i32,
                        matched: true,
                        ..Default::default()
                    }],
                    ..Default::default()
                });
            }),
            (B::EventLevel, |s| {
                s.event_level.as_mut().unwrap().state = CollectorState::Failing as i32
            }),
            (B::EventLevel, |s| {
                s.event_level.as_mut().unwrap().state = CollectorState::Refused as i32
            }),
            (B::Evaluator, |s| {
                let l = s.event_level.as_mut().unwrap();
                l.evaluator_state = Some(EvaluatorState::Behind as i32);
                l.evaluator_behind = Some(BehindReason::NotAdvancing as i32);
            }),
        ];
        for (i, (because, change)) in standing.iter().enumerate() {
            let mut s = calm();
            change(&mut s);
            let s = headed(s);
            assert_eq!(
                (s.headline, s.headline_because.clone()),
                (Headline::InPart as i32, vec![*because as i32]),
                "{i}: {:?}",
                s.conditions
            );
            assert!(s.conditions.iter().any(|c| !is_passing(c)), "{i}");
        }

        let passing: [(B, Change); 6] = [
            (B::Watcher, |s| mac(s).live = false),
            (B::Watcher, |s| {
                s.watching.as_mut().unwrap().failed = vec![v1::WatcherFailure {
                    what: crate::watcher::FULL_CHECK.to_string(),
                    at: 1_800_000_000,
                    ..Default::default()
                }]
            }),
            (B::ThisMac, |s| {
                s.event_level.as_mut().unwrap().lost = Some(v1::Span {
                    since_check: 1,
                    last_day: 1,
                });
                mac(s).state = ThisMacState::WatchedInPart as i32;
            }),
            (B::LastRun, |s| {
                s.last_run.as_mut().unwrap().finished_at = None
            }),
            (B::Evaluator, |s| {
                let l = s.event_level.as_mut().unwrap();
                l.evaluator_state = Some(EvaluatorState::Behind as i32);
                l.evaluator_behind = Some(BehindReason::StoreHeld as i32);
            }),
            (B::Evaluator, |s| {
                let l = s.event_level.as_mut().unwrap();
                l.evaluator_state = Some(EvaluatorState::Behind as i32);
                l.evaluator_behind = Some(BehindReason::CatchingUp as i32);
            }),
        ];
        for (i, (because, change)) in passing.iter().enumerate() {
            let mut s = calm();
            change(&mut s);
            let s = headed(s);
            assert_eq!(
                (s.headline, s.headline_because.clone()),
                (Headline::CatchingUp as i32, vec![*because as i32]),
                "{i}: {:?}",
                s.conditions
            );
            assert!(
                !s.conditions.is_empty() && s.conditions.iter().all(is_passing),
                "{i}"
            );
            // Adding any standing condition, also one with no recovery, turns `catching_up` into `in_part`.
            let mut mixed = s.clone();
            mixed.not_covered.push(v1::Uncovered {
                id: "could-not-read".to_string(),
                who: crate::covered::NOTHING.to_string(),
                title: "Invented.".to_string(),
                fault: true,
                ..Default::default()
            });
            let mixed = headed(mixed);
            assert_eq!(mixed.headline, Headline::InPart as i32, "{i}");
        }

        // Every `because` value at once is named in the schema's enum order.
        let mut all = calm();
        all.watching = None;
        all.coverage.as_mut().unwrap().failed = 1;
        all.not_covered = vec![v1::Uncovered {
            id: "invented-fault".to_string(),
            title: "Invented fault.".to_string(),
            fault: true,
            ..Default::default()
        }];
        all.last_run.as_mut().unwrap().finished_at = None;
        all.event_level.as_mut().unwrap().lost = Some(v1::Span {
            since_check: 1,
            last_day: 1,
        });
        all.event_level.as_mut().unwrap().evaluator_state = Some(EvaluatorState::Behind as i32);
        all.event_level.as_mut().unwrap().evaluator_behind =
            Some(BehindReason::NotAdvancing as i32);
        assert_eq!(
            headline(&all),
            (
                Headline::InPart,
                vec![
                    B::Watcher,
                    B::ThisMac,
                    B::Coverage,
                    B::NotCovered,
                    B::LastRun,
                    B::Evaluator,
                ]
            )
        );
        // Precedence order: unknown state > in_part; stale > unknown state; not_checked > stale;
        // needs_a_look > not_checked; no needs_a_look > needs_a_look.
        mac(&mut all).state = ThisMacState::Unspecified as i32;
        assert_eq!(headline(&all), (Headline::Unknown, vec![]));
        mac(&mut all).state = 99;
        assert_eq!(headline(&all).0, Headline::Unknown);
        mac(&mut all).fresh = false;
        assert_eq!(headline(&all), (Headline::Stale, vec![]));
        mac(&mut all).checked_at = None;
        assert_eq!(headline(&all), (Headline::NotChecked, vec![]));
        all.this_mac = None;
        assert_eq!(headline(&all).0, Headline::NotChecked);
        all.needs_a_look.as_mut().unwrap().total = 1;
        assert_eq!(headline(&all), (Headline::NeedsALook, vec![]));
        all.needs_a_look = None;
        assert_eq!(headline(&all), (Headline::Unknown, vec![]));

        // A condition with an unknown or unspecified course is treated as standing, never passing.
        for unknown_course in [Course::Unspecified as i32, 99] {
            let cond = Condition {
                because: B::Watcher as i32,
                reason: "added_later".to_string(),
                course: unknown_course,
                words: "Added later".to_string(),
                ..Default::default()
            };
            assert_eq!(
                headline_of(&calm(), &[cond]),
                (Headline::InPart, vec![B::Watcher])
            );
        }
    }

    /// A limit of this version gives no condition and leaves the headline calm.
    #[test]
    fn a_limit_of_this_version_gives_no_condition() {
        let limits: [Change; 5] = [
            |s| s.event_level.as_mut().unwrap().state = CollectorState::NotInstalled as i32,
            |s| {
                s.not_covered = vec![v1::Uncovered {
                    id: "not-understood".to_string(),
                    class: v1::Cause::NoReader as i32,
                    fault: false,
                    ..Default::default()
                }]
            },
            |s| {
                s.not_covered = vec![v1::Uncovered {
                    id: "limit-failed-class".to_string(),
                    class: v1::Cause::Failed as i32,
                    fault: false,
                    ..Default::default()
                }]
            },
            |s| {
                s.not_covered = vec![v1::Uncovered {
                    id: "limit-unknown-class".to_string(),
                    class: 99,
                    fault: false,
                    ..Default::default()
                }]
            },
            |s| {
                s.last_run.as_mut().unwrap().finished_at = None;
                s.running = true;
            },
        ];
        for (i, change) in limits.iter().enumerate() {
            let mut s = calm();
            change(&mut s);
            let s = headed(s);
            assert!(s.conditions.is_empty(), "{i}: {:?}", s.conditions);
            assert_eq!(s.headline, Headline::Calm as i32, "{i}");
            assert!(s.headline_because.is_empty(), "{i}");
        }
    }

    /// An open finding does not empty `conditions`, and neither does an answer that is not fresh.
    #[test]
    fn open_findings_and_stale_answers_keep_their_conditions() {
        let mut base = calm();
        base.watching = None;
        mac(&mut base).live = false;
        let expected = conditions(&base);
        assert_eq!(expected.len(), 1);
        assert_eq!(expected[0].reason, reason::WATCHER_OFF);

        let mut finding = base.clone();
        finding.needs_a_look.as_mut().unwrap().total = 2;
        let finding = headed(finding);
        assert_eq!(finding.headline, Headline::NeedsALook as i32);
        assert!(finding.headline_because.is_empty());
        assert_eq!(finding.conditions, expected);

        let mut stale = base.clone();
        mac(&mut stale).fresh = false;
        let stale = headed(stale);
        assert_eq!(stale.headline, Headline::Stale as i32);
        assert!(stale.headline_because.is_empty());
        assert_eq!(stale.conditions, expected);
    }

    /// A watcher that is starting or restarting, with nothing else wrong, gives `catching_up` and
    /// never `calm` or `in_part`; a watcher that is off gives `in_part` with `turn_on`.
    #[test]
    fn a_starting_or_restarting_watcher_is_catching_up_and_an_off_watcher_is_in_part_with_turn_on()
    {
        let now = 1_800_000_000;
        // Starting watcher alone: passing, catching_up.
        let mut starting = calm();
        mac(&mut starting).live = false;
        starting.watching.as_mut().unwrap().since_at = Some(now - 15);
        let starting = headed(starting);
        assert_eq!(starting.headline, Headline::CatchingUp as i32);
        assert_eq!(starting.headline_because, [B::Watcher as i32]);
        assert_eq!(starting.conditions.len(), 1);
        assert_eq!(starting.conditions[0].reason, reason::WATCHER_STARTING);
        assert_eq!(starting.conditions[0].course, Course::Passing as i32);
        assert_eq!(starting.conditions[0].since_at, Some(now - 15));
        assert_eq!(starting.conditions[0].recovery, None);

        // Restarting watcher alone: passing, catching_up.
        let mut restarting = calm();
        restarting.watching = None;
        mac(&mut restarting).live = false;
        restarting.watcher_restarting_since_at = Some(now - 20);
        let restarting = headed(restarting);
        assert_eq!(restarting.headline, Headline::CatchingUp as i32);
        assert_eq!(restarting.headline_because, [B::Watcher as i32]);
        assert_eq!(restarting.conditions.len(), 1);
        assert_eq!(restarting.conditions[0].reason, reason::WATCHER_RESTARTING);
        assert_eq!(restarting.conditions[0].course, Course::Passing as i32);
        assert_eq!(restarting.conditions[0].since_at, Some(now - 20));
        assert_eq!(restarting.conditions[0].recovery, None);

        // Restarting watcher while evaluator reports `no_watcher`: both passing -> catching_up.
        let mut both = restarting.clone();
        let l = both.event_level.as_mut().unwrap();
        l.evaluator_state = Some(EvaluatorState::Behind as i32);
        l.evaluator_behind = Some(BehindReason::NoWatcher as i32);
        let both = headed(both);
        assert_eq!(both.headline, Headline::CatchingUp as i32);
        assert_eq!(
            both.headline_because,
            [B::Watcher as i32, B::Evaluator as i32]
        );
        assert_eq!(both.conditions.len(), 2);
        assert_eq!(both.conditions[1].reason, reason::EVALUATOR_NO_WATCHER);
        assert_eq!(both.conditions[1].course, Course::Passing as i32);
        assert_eq!(both.conditions[1].recovery, None);

        // Watcher off (not by command, turned off, job in place, no watcher): in_part with turn_on.
        for (label, off_status, expected_reason, expected_since) in [
            (
                "no watcher",
                {
                    let mut s = calm();
                    s.watching = None;
                    mac(&mut s).live = false;
                    s
                },
                reason::WATCHER_OFF,
                None,
            ),
            (
                "job in place",
                {
                    let mut s = calm();
                    s.watching = None;
                    mac(&mut s).live = false;
                    s.login_job_installed = Some(true);
                    s
                },
                reason::WATCHER_OFF,
                None,
            ),
            (
                "off not by command",
                {
                    let mut s = calm();
                    s.watching = None;
                    mac(&mut s).live = false;
                    s.turned_on_latest = Some(true);
                    s.turned_on_at = Some(now - 3600);
                    s.login_job_installed = Some(false);
                    s
                },
                reason::WATCHER_OFF,
                None,
            ),
            (
                "turned off",
                {
                    let mut s = calm();
                    s.watching = None;
                    mac(&mut s).live = false;
                    s.turned_off_at = Some(now - 600);
                    s.login_job_installed = Some(false);
                    s
                },
                reason::TURNED_OFF,
                Some(now - 600),
            ),
        ] {
            let s = headed(off_status);
            assert_eq!(s.headline, Headline::InPart as i32, "{label}");
            assert_eq!(s.headline_because, [B::Watcher as i32], "{label}");
            assert_eq!(s.conditions.len(), 1, "{label}");
            assert_eq!(s.conditions[0].reason, expected_reason, "{label}");
            assert_eq!(s.conditions[0].course, Course::Standing as i32, "{label}");
            assert_eq!(
                s.conditions[0].recovery.as_deref(),
                Some(recovery::TURN_ON),
                "{label}"
            );
            assert_eq!(s.conditions[0].since_at, expected_since, "{label}");
        }
    }

    /// A check that has written its end and still holds its lock while it tidies the store is not
    /// said to run, and every status carries the headline the rule gives its own message.
    #[test]
    fn a_finished_check_is_not_running_and_a_status_carries_its_own_headline() {
        let dir = crate::common::Scratch::new("headline-running");
        let store = dir.join("store.db");
        let conn = crate::store::open_or_make(&store).unwrap();
        let at = 1_800_000_000;
        let said = |now: i64| {
            let st = crate::status::state(&conn, &dir, &dir, now).unwrap();
            crate::status::message(Some(&conn), Some(&st), true, &store, now).unwrap()
        };
        crate::store::journal_note(&conn, at, "run-1", "run_started", "").unwrap();
        let running = said(at + 1);
        assert!(running.running);
        assert_eq!(running.headline, Headline::NotChecked as i32);
        crate::store::journal_note(&conn, at + 2, "run-1", "run_finished", "").unwrap();
        let finished = said(at + 3);
        assert!(!finished.running);
        let (headline, because) = headline(&finished);
        assert_eq!(
            (finished.headline, finished.headline_because),
            (headline as i32, because.iter().map(|b| *b as i32).collect())
        );
        let none = crate::status::message(None, None, false, &dir.join("none.db"), at).unwrap();
        assert_eq!(none.headline, Headline::Unknown as i32);
    }

    #[test]
    fn stopped_in_on_last_run_changes_neither_headline_nor_conditions() {
        let cases: [Change; 9] = [
            |_| {},
            |s| s.last_run.as_mut().unwrap().finished_at = None,
            |s| {
                s.last_run.as_mut().unwrap().finished_at = None;
                s.running = true;
            },
            |s| s.needs_a_look.as_mut().unwrap().total = 1,
            |s| mac(s).checked_at = None,
            |s| mac(s).fresh = false,
            |s| mac(s).state = ThisMacState::WatchedInPart as i32,
            |s| mac(s).live = false,
            |s| s.needs_a_look = None,
        ];
        for (i, change) in cases.iter().enumerate() {
            let mut base = calm();
            change(&mut base);
            let mut with_stop = base.clone();
            let last = with_stop.last_run.as_mut().unwrap();
            last.stopped_in = Some(v1::CheckStage::Lockfiles as i32);
            last.stopped_in_since = Some(1_800_000_010);
            assert_eq!(headline(&with_stop), headline(&base), "{i}");
            assert_eq!(conditions(&with_stop), conditions(&base), "{i}");
        }
    }

    /// While the event level runs, only a current or absent evaluator stays calm; routine waits
    /// (`store_held`, `catching_up`, and `no_watcher` while the watcher starts or restarts) give
    /// `catching_up`; and `not_advancing`, `no_watcher` with the watcher off, `failed`, or an
    /// unknown reason or state give `in_part` with reason `evaluator`.
    #[test]
    fn a_running_event_level_is_calm_only_while_its_evaluator_is_current() {
        use v1::{BehindReason as Why, EvaluatorState as State};
        let with = |state: Option<i32>, behind: Option<i32>, reason: Option<&str>| {
            let mut s = calm();
            let l = s.event_level.as_mut().unwrap();
            l.evaluator_state = state;
            l.evaluator_behind = behind;
            l.evaluator_reason_text = reason.map(str::to_string);
            s
        };
        assert_eq!(
            headline(&with(Some(State::Current as i32), None, None)),
            (Headline::Calm, vec![])
        );
        for (behind, expected_headline) in [
            (Some(Why::StoreHeld as i32), Headline::CatchingUp),
            (Some(Why::CatchingUp as i32), Headline::CatchingUp),
            (Some(Why::NoWatcher as i32), Headline::InPart),
            (Some(Why::NotAdvancing as i32), Headline::InPart),
            (Some(Why::Unspecified as i32), Headline::InPart),
            (Some(99), Headline::InPart),
            (None, Headline::InPart),
        ] {
            assert_eq!(
                headline(&with(Some(State::Behind as i32), behind, None)),
                (expected_headline, vec![B::Evaluator]),
                "{behind:?}"
            );
        }
        // `no_watcher` beside an absent watcher keeps its `watcher` reason too, in schema order.
        let mut no_watcher = with(
            Some(State::Behind as i32),
            Some(Why::NoWatcher as i32),
            None,
        );
        no_watcher.watching = None;
        mac(&mut no_watcher).live = false;
        assert_eq!(
            headline(&no_watcher),
            (Headline::InPart, vec![B::Watcher, B::Evaluator])
        );
        assert_eq!(
            headline(&with(Some(State::Failed as i32), None, Some("invented"))),
            (Headline::InPart, vec![B::Evaluator])
        );
        for unknown in [State::Unspecified as i32, 99] {
            assert_eq!(
                headline(&with(Some(unknown), None, None)),
                (Headline::InPart, vec![B::Evaluator]),
                "{unknown}"
            );
        }
        // Added only where the event level's state is `running`.
        let mut not_installed = with(
            Some(State::Behind as i32),
            Some(Why::StoreHeld as i32),
            None,
        );
        not_installed.event_level.as_mut().unwrap().state = CollectorState::NotInstalled as i32;
        assert_eq!(headline(&not_installed), (Headline::Calm, vec![]));
        // A pause the person made is the same limit: calm, with no condition.
        let mut paused = not_installed.clone();
        paused.event_level.as_mut().unwrap().state = CollectorState::Paused as i32;
        assert_eq!(headline(&paused), (Headline::Calm, vec![]));
        let mut failing = with(Some(State::Failed as i32), None, Some("invented"));
        failing.event_level.as_mut().unwrap().state = CollectorState::Failing as i32;
        assert_eq!(headline(&failing), (Headline::InPart, vec![B::EventLevel]));
        // Precedence stays: stale and findings win over `evaluator`, while keeping `conditions`.
        let mut stale = with(
            Some(State::Behind as i32),
            Some(Why::StoreHeld as i32),
            None,
        );
        mac(&mut stale).fresh = false;
        assert_eq!(headline(&stale), (Headline::Stale, vec![]));
        stale.needs_a_look.as_mut().unwrap().total = 1;
        assert_eq!(headline(&stale), (Headline::NeedsALook, vec![]));
    }

    /// Events lost since the latest check pass with `check_now` only when no worded loss span of
    /// the last day lies before the latest check (`last_day <= since_check`), and stand with no
    /// recovery when any does, even after a change in collection. Cap deletions after
    /// reading do not count as losses.
    #[test]
    fn events_lost_since_check_passes_when_no_loss_lies_before_check_and_stands_when_one_does() {
        fn span(since_check: u64, last_day: u64) -> Option<v1::Span> {
            Some(v1::Span {
                since_check,
                last_day,
            })
        }
        let mut base = calm();
        let l = base.event_level.as_mut().unwrap();
        l.lost = span(2, 2);
        l.files_removed_by_cap = span(0, 5);
        l.file_events = Some(v1::FileEvents::default());
        let passing = headed(base.clone());
        assert_eq!(passing.headline, Headline::CatchingUp as i32);
        assert_eq!(passing.conditions[0].course, Course::Passing as i32);
        assert_eq!(
            passing.conditions[0].recovery.as_deref(),
            Some(recovery::CHECK_NOW)
        );
        // `last_day < since_check` also has no loss before the check and stays passing.
        let mut less = base.clone();
        less.event_level.as_mut().unwrap().lost = span(2, 0);
        assert_eq!(headed(less).conditions[0].course, Course::Passing as i32);
        // Any worded span with `last_day > since_check` stands with no recovery.
        let mut cases: Vec<v1::EventLevel> = Vec::new();
        for set in [
            (|l| l.lost = span(2, 3)) as fn(&mut v1::EventLevel),
            |l| l.unknown_losses = span(0, 1),
            |l| l.unreadable_lines = span(0, 1),
            |l| l.files_removed_unread = span(0, 1),
        ] {
            let mut l = base.event_level.clone().unwrap();
            set(&mut l);
            cases.push(l);
        }
        for set in [
            (|f| f.lost = span(0, 1)) as fn(&mut v1::FileEvents),
            |f| f.unreadable_events = span(0, 1),
            |f| f.unknown_losses = span(0, 1),
        ] {
            for collected in [false, true] {
                let mut f = v1::FileEvents {
                    collected,
                    ..Default::default()
                };
                set(&mut f);
                let mut l = base.event_level.clone().unwrap();
                l.file_events = Some(f);
                cases.push(l);
            }
        }
        for (i, l) in cases.into_iter().enumerate() {
            let mut s = base.clone();
            s.event_level = Some(l);
            let s = headed(s);
            assert_eq!(s.headline, Headline::InPart as i32, "{i}");
            assert_eq!(s.conditions[0].course, Course::Standing as i32, "{i}");
            assert_eq!(s.conditions[0].recovery, None, "{i}");
        }
    }
}
