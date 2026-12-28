//! The stand's rule profile, built only with the feature `rule-profile`, never into the shipped
//! program. When `IMMUNITY_RULE_PROFILE` names a file, the rules count what judging costs: how
//! many times an event was put to them, the time spent choosing which rules to ask (the
//! prefilter) and building the event those read, and for each rule or step how often it was
//! asked, how often it matched and how long its answers took. A rule's first answer holds the
//! compiling of its evaluator (`Rules::shipped`). The file is written whole by a rename, so a
//! reader never sees half of it, when a second has passed since it was last written and an event
//! is judged. Ids, files and numbers only: nothing of an event. Without the variable nothing is
//! counted and no clock is read.
//!
//! Suricata and YARA profile their rules the same way, in a build of their own: a clock read
//! around every answer is a cost the shipped program does not pay.

use super::{Need, Rules};
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const EVERY: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Default)]
struct Tally {
    asked: u64,
    matched: u64,
    ns: u64,
}

struct State {
    to: PathBuf,
    written: Instant,
    /// Times an event was put to the rules: once, or twice for a program start whose parent's
    /// line was read before it was judged again (`Rules::judge_start`).
    passes: u64,
    choose_ns: u64,
    build_ns: u64,
    /// By a rule's place among the rules and then the steps (`Rules::loaded`).
    rules: Vec<Tally>,
}

static STATE: OnceLock<Option<Mutex<State>>> = OnceLock::new();

fn state() -> Option<&'static Mutex<State>> {
    STATE
        .get_or_init(|| {
            let to = PathBuf::from(std::env::var_os("IMMUNITY_RULE_PROFILE")?);
            Some(Mutex::new(State {
                to,
                written: Instant::now(),
                passes: 0,
                choose_ns: 0,
                build_ns: 0,
                rules: Vec::new(),
            }))
        })
        .as_ref()
}

fn with(count: impl FnOnce(&mut State)) {
    if let Some(state) = state()
        && let Ok(mut state) = state.lock()
    {
        count(&mut state);
    }
}

fn since(began: Option<Instant>) -> u64 {
    began.map_or(0, |b| b.elapsed().as_nanos() as u64)
}

/// The clock, read only while a profile is kept.
pub(super) fn now() -> Option<Instant> {
    state().map(|_| Instant::now())
}

/// An event is put to the rules. The file is written here when its second is over.
pub(super) fn pass(rules: &Rules) {
    with(|s| {
        if s.written.elapsed() >= EVERY {
            write(s, rules);
            s.written = Instant::now();
        }
        s.passes += 1;
    });
}

/// The rules to ask were chosen.
pub(super) fn chose(began: Option<Instant>) {
    with(|s| s.choose_ns += since(began));
}

/// The event the asked rules read was built.
pub(super) fn built(began: Option<Instant>) {
    with(|s| s.build_ns += since(began));
}

/// The rule at place `i` answered.
pub(super) fn asked(began: Option<Instant>, i: usize, matched: bool) {
    let took = since(began);
    with(|s| {
        if s.rules.len() <= i {
            s.rules.resize(i + 1, Tally::default());
        }
        let tally = &mut s.rules[i];
        tally.asked += 1;
        tally.matched += u64::from(matched);
        tally.ns += took;
    });
}

fn write(s: &State, rules: &Rules) {
    let asked: Vec<serde_json::Value> = (s.rules.iter().enumerate())
        .filter(|(_, tally)| tally.asked > 0)
        .map(|(i, tally)| {
            let rule = rules.loaded(i);
            serde_json::json!({
                "rule": rule.meta.as_ref().map(|m| m.name.as_str()),
                "file": rule.file,
                "step": i >= rules.rules.len(),
                // Nothing of an event can leave it out: it is asked of every event of its kind.
                "always": rule.need == Need::Any,
                "asked": tally.asked,
                "matched": tally.matched,
                "ns": tally.ns,
            })
        })
        .collect();
    let whole = serde_json::json!({
        "passes": s.passes,
        "choose_ns": s.choose_ns,
        "build_ns": s.build_ns,
        "rules": asked,
    });
    let part = s.to.with_extension("part");
    if std::fs::write(&part, whole.to_string()).is_ok() {
        let _ = std::fs::rename(&part, &s.to);
    }
}
