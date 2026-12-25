//! The step a person is offered, decided in one place: what each step is called in
//! `Condition.recovery`, the command that takes it, and the facts that make it useless for now.
//! The conditions (`headline.rs`) and the text (`overview.rs`) say which step they want and take
//! what this gives. A step that is withheld leaves its condition standing.

/// What a person can do about a condition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    CheckNow,
    TurnOn,
    GrantAccess,
    TurnOnEvents,
    FollowAdvice,
}

const ALL: [Step; 5] = [
    Step::CheckNow,
    Step::TurnOn,
    Step::GrantAccess,
    Step::TurnOnEvents,
    Step::FollowAdvice,
];

/// What can make a step useless now, as the status holds it (`headline::facts`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Facts {
    /// A check is in progress, whoever started it.
    pub check_runs: bool,
    /// A check is in progress and a watcher runs, whose own check it can be.
    pub watcher_checks: bool,
    /// The store did not take the watcher's latest write.
    pub store_refuses: bool,
    /// The volume of the event log has no room for one write.
    pub log_full: bool,
}

/// The step to offer: the one wanted, or none while a fact makes it useless.
pub fn offered(wanted: Option<Step>, facts: &Facts) -> Option<Step> {
    // Taken apart by name and matched whole: a new fact or a new step does not compile until it
    // is weighed here.
    let Facts {
        check_runs,
        watcher_checks,
        store_refuses,
        log_full,
    } = *facts;
    wanted.filter(|step| match step {
        // A second check stops at once while one runs, and a check begins with a write of its
        // start to the store.
        Step::CheckNow => !check_runs && !store_refuses,
        // Turning on again restarts the watcher, which stops the check it runs; and the new
        // watcher writes to the same store.
        Step::TurnOn => !watcher_checks && !store_refuses,
        // A recorder installed again writes to the same volume.
        Step::TurnOnEvents => !log_full,
        // Nothing the status holds makes these useless.
        Step::GrantAccess | Step::FollowAdvice => true,
    })
}

/// `Condition.recovery` for the step wanted.
pub fn recovery(wanted: Option<Step>, facts: &Facts) -> Option<String> {
    offered(wanted, facts).map(|s| s.word().to_string())
}

/// The command to show for the step wanted; none where the step is withheld or has no command.
pub fn command(wanted: Step, facts: &Facts) -> Option<&'static str> {
    offered(Some(wanted), facts).and_then(Step::command)
}

/// The command of a step a condition already carries, by its `recovery` word; none for a word
/// this build does not know.
pub fn command_of(recovery: Option<&str>) -> Option<&'static str> {
    let step = ALL.into_iter().find(|s| Some(s.word()) == recovery);
    step.and_then(Step::command)
}

impl Step {
    /// The stable word of the contract. Private, so that no condition names a step without
    /// `recovery`.
    fn word(self) -> &'static str {
        match self {
            Step::CheckNow => "check_now",
            Step::TurnOn => "turn_on",
            Step::GrantAccess => "grant_access",
            Step::TurnOnEvents => "turn_on_events",
            Step::FollowAdvice => "follow_advice",
        }
    }

    fn command(self) -> Option<&'static str> {
        match self {
            Step::CheckNow => Some("immunity run"),
            Step::TurnOn => Some("immunity on"),
            Step::GrantAccess | Step::TurnOnEvents | Step::FollowAdvice => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::contract::v1::{CollectorState, Status, Uncovered, WatcherFailure};
    use crate::headline::{conditions, tests::calm};

    fn failure(what: &str) -> WatcherFailure {
        WatcherFailure {
            what: what.to_string(),
            ..Default::default()
        }
    }

    /// A Mac whose conditions ask for a check, for turning on, for `events` by the state of the
    /// event level, and for following advice, in this order.
    fn asking(events: CollectorState) -> Status {
        let mut s = calm();
        s.watching.as_mut().unwrap().failed = vec![
            failure(crate::watcher::FULL_CHECK),
            failure(crate::watcher::READ),
        ];
        s.event_level.as_mut().unwrap().state = events as i32;
        s.not_covered = vec![Uncovered {
            id: "invented".to_string(),
            who: crate::covered::YOU.to_string(),
            title: "Invented.".to_string(),
            advice: "Do something.".to_string(),
            fault: true,
            ..Default::default()
        }];
        s
    }

    #[test]
    fn a_fact_withholds_only_the_steps_it_makes_useless_and_leaves_every_condition() {
        const REFUSED_AT: i64 = 1_800_000_000;
        const CHECK: Option<&str> = Some("check_now");
        const ON: Option<&str> = Some("turn_on");
        const ADVICE: Option<&str> = Some("follow_advice");
        const EVENTS: Option<&str> = Some("turn_on_events");
        const GRANT: Option<&str> = Some("grant_access");
        type Case = (&'static str, fn(&mut Status), [Option<&'static str>; 4]);
        let cases: [Case; 4] = [
            ("no fact", |_| {}, [CHECK, ON, EVENTS, ADVICE]),
            (
                "a check runs beside the watcher",
                |s| s.running = true,
                [None, None, EVENTS, ADVICE],
            ),
            (
                "the store refuses writes",
                |s| {
                    let mut refused = failure(crate::watcher::STORE);
                    refused.at = REFUSED_AT;
                    s.watching.as_mut().unwrap().failed.push(refused);
                },
                [None, None, EVENTS, ADVICE],
            ),
            (
                "the volume of the event log is full",
                |s| s.event_level.as_mut().unwrap().log_free_bytes = Some(0),
                [CHECK, ON, None, ADVICE],
            ),
        ];
        let seen = |s: &Status| -> Vec<_> {
            (conditions(s).into_iter())
                // The refused write is a condition of its own, which never has a step.
                .filter(|c| {
                    let refused = c.since_at == Some(REFUSED_AT);
                    assert!(!refused || c.recovery.is_none());
                    !refused
                })
                .map(|c| ((c.reason, c.course), c.recovery))
                .collect()
        };
        for (events, granted) in [
            (CollectorState::Failing, false),
            (CollectorState::Refused, true),
        ] {
            let base: Vec<_> = seen(&asking(events)).into_iter().map(|(c, _)| c).collect();
            for (fact, set, steps) in cases {
                let mut s = asking(events);
                set(&mut s);
                let (conds, offered): (Vec<_>, Vec<_>) = seen(&s).into_iter().unzip();
                assert_eq!(conds, base, "{fact}");
                let mut want = steps;
                if granted {
                    want[2] = GRANT;
                }
                let offered: Vec<_> = offered.iter().map(|r| r.as_deref()).collect();
                assert_eq!(offered, want, "{fact}, {events:?}");
            }
        }
    }

    #[test]
    fn a_check_without_a_watcher_leaves_turning_on_offered() {
        let mut s = calm();
        s.watching = None;
        s.this_mac.as_mut().unwrap().live = false;
        s.coverage.as_mut().unwrap().failed = 1;
        let steps =
            |s: &Status| -> Vec<_> { conditions(s).into_iter().map(|c| c.recovery).collect() };
        let [on, check] = ["turn_on", "check_now"].map(|w| Some(w.to_string()));
        assert_eq!(steps(&s), [on.clone(), check]);
        s.running = true;
        assert_eq!(steps(&s), [on, None]);
    }
}
