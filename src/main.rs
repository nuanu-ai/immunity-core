//! Immunity Core: read what is installed, keep it as facts, report what changed. One line.
//! `immunity view` writes a page that shows what is in the store. `immunity servers` shows which
//! servers this machine knows and writes the read-only sweep for the owner to run.
//! `immunity owner` keeps the owner's word: that a machine is retired or not theirs. `immunity status`
//! says what the last finished run left, read-only. Every command but `servers`, `view` and
//! `watch` answers with one message of the contract: text for a person, `--json` or `--proto`.
//!
//! The program never connects to a server and never runs ssh. Its requests to the network
//! are the threat list and the vulnerability data of each ecosystem in `osv::FEEDS`, each
//! fetched whole with the system curl.

mod account;
mod after_run;
mod agent_folders;
mod answer;
mod answers_text;
mod autorun;
mod background;
mod baseline;
mod beyond;
mod brew;
mod checkouts;
mod closed;
mod codesign;
mod command_output;
mod contract;
mod covered;
mod escaped;
mod evaluator;
mod event_log;
mod events;
mod fault;
mod figures;
mod finding_answer;
mod finding_text;
mod findings;
mod fsevents;
mod gate;
mod git_hooks;
mod guarded;
mod happens;
mod headline;
mod icu;
mod indicators;
mod integrity;
mod jsonc;
mod known;
mod known_hosts;
mod lifecycle;
mod lists;
mod lockfiles;
mod look;
mod machine;
mod managers;
mod matches;
mod matches_command;
mod not_read_here;
mod observed;
mod open;
mod osv;
mod outcome;
mod overview;
mod owner;
mod pages;
mod parents;
mod plist;
mod processes;
mod program;
mod project;
mod resolver;
mod rules_answer;
mod screen;
mod secrets;
mod sequences;
mod servers;
mod service;
mod sha256;
mod sigma;
mod spelling;
mod ssh_config;
mod status;
mod store;
mod sweep;
mod tailnet;
mod targets;
mod text;
mod threats;
mod tools;
mod traces;
mod unchanged;
mod unit;
mod usage;
mod verdict;
mod verdict_command;
mod view;
mod view_paths;
mod vulnerabilities;
mod vulnerability_answer;
mod watch;
mod watched;
mod watcher;
mod worktrees;
mod yarn1;

/// The tests' own folders under the temporary folder, removed when a test ends; shared with
/// the integration tests.
#[cfg(test)]
#[path = "../tests/common/mod.rs"]
mod common;

use baseline::Verdict;
use contract::v1::CheckStage;
use figures::now_secs;
use outcome::{Code, EXIT_STORE, EXIT_USAGE, Outcome};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};
use store::{Cause, Event, Gap, Lack, Reading, Statement, default_store, home, user_home};
use unit::Unit;

enum Cmd {
    Run(Box<Args>),
    Status(StatusArgs),
    Servers(ServersArgs),
    View(ViewArgs),
    Owner(OwnerArgs),
    Findings(FindingsArgs),
    Finding(FindingArgs),
    Watch(watch::WatchArgs),
    Sample(SampleArgs),
    Vulnerabilities(VulnerabilityArgs),
    Rules(RulesArgs),
    Project(project::ProjectArgs),
    Program(program::ProgramArgs),
    Machine(machine::MachineArgs),
    Matches(matches::MatchesArgs),
    Verdict(verdict_command::VerdictArgs),
    Service(service::ServiceArgs),
    Reset(ResetArgs),
}

/// `immunity reset`: sets a refused store aside and makes a new empty store at the path.
struct ResetArgs {
    store: PathBuf,
    refused: String,
    via: store::Via,
    reason: Option<String>,
    form: answer::Form,
}

/// `immunity rules`: the shipped rules with what the store says they did, or with `over_log` a
/// replay of the event log under that system root.
struct RulesArgs {
    store: PathBuf,
    form: answer::Form,
    over_log: Option<PathBuf>,
    /// Every rule one per line in the text for a person, in place of the summary.
    all: bool,
}

/// `immunity vulnerabilities`, and `immunity vulnerability <id>` with the id.
struct VulnerabilityArgs {
    store: PathBuf,
    form: answer::Form,
    id: Option<String>,
    /// `--all`: every answer, unknown package and unread place, not the first `SHOWN` of each.
    all: bool,
}

/// `immunity findings`: every finding as the contract's message, in the form named; for a person
/// the open findings, or every one with `--all`. `--whole` fills `Findings.whole` with every
/// listed finding; `--id <id>` leaves the list unchanged and puts only those findings in
/// `Findings.whole` (with or without `--whole`).
struct FindingsArgs {
    store: PathBuf,
    form: answer::Form,
    all: bool,
    whole: bool,
    ids: Vec<String>,
}

/// `immunity finding <id>`: one finding with what it rests on, or the owner's answer to it.
struct FindingArgs {
    store: PathBuf,
    /// The form of the contract's `Finding`, read or as an answer left it.
    form: answer::Form,
    id: String,
    act: Option<findings::Act>,
    via: store::Via,
    /// The other findings named with `--with`, in the order given: the other finding of the pair,
    /// or findings of one group, given the same answer in the same transaction
    /// (`findings::together`).
    with: Vec<String>,
    /// The `journal_seq` of the answer the findings were read in, `--journal-seq`: the answer is
    /// refused when anything joined them after it (`findings::unchanged`).
    journal_seq: Option<i64>,
    /// The words typed after `finding`, for the command a refusal gives a person to run next
    /// (`usage::finding_next`).
    typed: Vec<String>,
}

enum FindingVerb {
    Expected,
    Seen,
    Reopen,
}

/// How long an `expected` mark lasts unless the owner says otherwise.
const EXPECTED_DAYS: i64 = 30;

struct Args {
    store: PathBuf,
    /// The name of this machine in ids.
    machine: String,
    /// The one place to look for brew instead of the standard places.
    brew: Option<PathBuf>,
    brew_input: Option<PathBuf>,
    /// Files the owner's read-only sweep wrote, one per server. `None`: the `sweep`
    /// folder next to the store.
    servers_input: Option<PathBuf>,
    /// The home folder: checkout ids are relative to it, and the ssh files are in it.
    home: PathBuf,
    /// The one folder to look for checkouts in instead of the home folder.
    checkouts_root: Option<PathBuf>,
    /// A folder of Claude Code's sessions instead of its own; other agents' stay in the home.
    sessions_root: Option<PathBuf>,
    /// The one place to look for tailscale instead of the usual ones.
    tailscale: Option<PathBuf>,
    /// A saved copy of the threat catalogue to read instead of fetching it.
    threats_input: Option<PathBuf>,
    /// Saved archives of the vulnerability data to read instead of fetching them: crates.io's,
    /// npm's and PyPI's.
    osv_crates_input: Option<PathBuf>,
    osv_npm_input: Option<PathBuf>,
    osv_pypi_input: Option<PathBuf>,
    /// The curl to fetch the catalogue and the vulnerability data with instead of the system's.
    curl: Option<PathBuf>,
    /// The folder that `/Library` and `/etc` are resolved under for watched places: `/`
    /// unless a test gives another.
    system_root: PathBuf,
    /// The list of indicators. `None`: `indicators.json` next to the store.
    indicators: Option<PathBuf>,
    /// The form of the status it answers with once the check finished; the report line and
    /// the table of watched places for a person.
    form: answer::Form,
    /// Debug-only gate (`--test-gate <point>=<dir>`), absent in release builds.
    #[cfg(debug_assertions)]
    test_gate: Option<gate::Gate>,
}

/// `immunity status`: what the last finished run left, read without writing anything.
struct StatusArgs {
    store: PathBuf,
    form: answer::Form,
    /// For a person, what was read and what was not, whole; a message is the same with it.
    coverage: bool,
}

struct ServersArgs {
    store: PathBuf,
    home: PathBuf,
    tailscale: Option<PathBuf>,
}

/// `immunity owner`: without a statement, lists those that stand. Making or withdrawing one
/// writes the sweep script again, so it needs what `immunity servers` needs.
struct OwnerArgs {
    servers: ServersArgs,
    act: Option<(String, Act)>,
    /// Who makes or withdraws the statement: in the app, the owner's agent, or the command
    /// line when neither is named.
    via: store::Via,
    form: answer::Form,
}

enum Act {
    Say(&'static str, String),
    Withdraw,
}

struct ViewArgs {
    store: PathBuf,
    open: bool,
    /// Write only when the pages are not current (`--if-stale`).
    if_stale: bool,
}

fn parse_args(
    cmd: Option<&str>,
    it: impl Iterator<Item = String>,
    options: &mut answer::Options,
    finding_write: &mut bool,
) -> Result<Cmd, String> {
    parse_args_with(cmd, it, options, finding_write, cfg!(debug_assertions))
}

fn parse_args_with(
    cmd: Option<&str>,
    mut it: impl Iterator<Item = String>,
    options: &mut answer::Options,
    finding_write: &mut bool,
    allow_test_gate: bool,
) -> Result<Cmd, String> {
    let cmd = cmd.ok_or("no command given")?;
    // The commands are those the help lists, so none can be added without its line there.
    if !usage::is_command(cmd) {
        return Err(format!("unknown command: {cmd}"));
    }
    #[cfg(not(debug_assertions))]
    let _ = allow_test_gate;
    let mut store = None;
    match cmd {
        "run" => {
            let (mut machine, mut brew, mut brew_input) = (None, None, None);
            let (mut servers_input, mut checkouts_root, mut tailscale) = (None, None, None);
            let (mut sessions_root, mut threats_input, mut curl) = (None, None, None);
            let (mut system_root, mut indicators) = (None, None);
            let (mut osv_crates_input, mut osv_npm_input, mut osv_pypi_input) = (None, None, None);
            #[cfg(debug_assertions)]
            let mut test_gate = None;
            options.read(it, |arg, it| {
                match arg.as_str() {
                    "--osv-crates-input" => {
                        osv_crates_input = Some(answer::value(it, &arg)?.into())
                    }
                    "--osv-npm-input" => osv_npm_input = Some(answer::value(it, &arg)?.into()),
                    "--osv-pypi-input" => osv_pypi_input = Some(answer::value(it, &arg)?.into()),
                    "--tailscale" => tailscale = Some(answer::value(it, &arg)?.into()),
                    "--machine-name" => machine = Some(answer::value(it, &arg)?),
                    "--brew" => brew = Some(answer::value(it, &arg)?.into()),
                    "--brew-input" => brew_input = Some(answer::value(it, &arg)?.into()),
                    "--servers-input" => servers_input = Some(answer::value(it, &arg)?.into()),
                    "--checkouts-root" => checkouts_root = Some(answer::value(it, &arg)?.into()),
                    "--sessions-root" => sessions_root = Some(answer::value(it, &arg)?.into()),
                    "--threats-input" => threats_input = Some(answer::value(it, &arg)?.into()),
                    "--curl" => curl = Some(answer::value(it, &arg)?.into()),
                    "--system-root" => system_root = Some(answer::value(it, &arg)?.into()),
                    "--indicators" => indicators = Some(answer::value(it, &arg)?.into()),
                    #[cfg(debug_assertions)]
                    "--test-gate" if allow_test_gate => {
                        test_gate = Some(gate::Gate::parse(&answer::value(it, &arg)?)?);
                    }
                    _ => return Err(format!("unexpected argument: {arg}")),
                }
                Ok(())
            })?;
            if machine.as_deref() == Some("") {
                return Err("--machine-name needs a name".to_string());
            }
            Ok(Cmd::Run(Box::new(Args {
                store: options.store()?,
                machine: machine.unwrap_or_else(machine_name),
                brew,
                brew_input,
                servers_input,
                checkouts_root,
                sessions_root,
                home: user_home()?,
                tailscale,
                threats_input,
                osv_crates_input,
                osv_npm_input,
                osv_pypi_input,
                curl,
                // Made real, since every place is opened by a path with no link in it.
                system_root: watched::real(system_root.unwrap_or_else(|| PathBuf::from("/"))),
                indicators,
                form: options.form(),
                #[cfg(debug_assertions)]
                test_gate,
            })))
        }
        "status" => {
            let mut coverage = false;
            options.read(it, |arg, _| match arg.as_str() {
                "--coverage" => {
                    coverage = true;
                    Ok(())
                }
                _ => Err(format!("unexpected argument: {arg}")),
            })?;
            Ok(Cmd::Status(StatusArgs {
                store: options.store()?,
                form: options.form(),
                coverage,
            }))
        }
        "servers" => {
            let mut tailscale = None;
            while let Some(arg) = it.next() {
                match arg.as_str() {
                    "--store" => store = Some(answer::value(&mut it, &arg)?.into()),
                    "--tailscale" => tailscale = Some(answer::value(&mut it, &arg)?.into()),
                    _ => return Err(format!("unexpected argument: {arg}")),
                }
            }
            Ok(Cmd::Servers(ServersArgs {
                store: store.map_or_else(default_store, Ok)?,
                home: user_home()?,
                tailscale,
            }))
        }
        "view" => {
            let (mut open, mut if_stale) = (true, false);
            while let Some(arg) = it.next() {
                match arg.as_str() {
                    "--store" => store = Some(answer::value(&mut it, &arg)?.into()),
                    "--no-open" => open = false,
                    "--if-stale" => if_stale = true,
                    _ => return Err(format!("unexpected argument: {arg}")),
                }
            }
            let store = store.map_or_else(default_store, Ok)?;
            Ok(Cmd::View(ViewArgs {
                store,
                open,
                if_stale,
            }))
        }
        "owner" => {
            let (mut tailscale, mut reason, mut words, mut via) = (None, None, Vec::new(), None);
            options.read(it, |arg, it| {
                match arg.as_str() {
                    "--tailscale" => tailscale = Some(answer::value(it, &arg)?.into()),
                    "--reason" => reason = Some(answer::value(it, &arg)?),
                    "--via" => via = Some(via_once(via, it, &arg)?),
                    _ if arg.starts_with("--") => {
                        return Err(format!("unexpected argument: {arg}"));
                    }
                    _ => words.push(arg),
                }
                Ok(())
            })?;
            let act = match (words.as_slice(), reason) {
                ([], None) if via.is_none() => None,
                ([], _) => {
                    return Err(
                        "--reason and --via go with a statement: <name> retired, not-mine or withdraw"
                            .to_string(),
                    );
                }
                ([name, verb], None) if verb == "withdraw" => Some((name.clone(), Act::Withdraw)),
                ([_, verb], Some(_)) if verb == "withdraw" => {
                    return Err("a withdrawal takes no reason".to_string());
                }
                ([name, verb], reason) => {
                    let said = match verb.as_str() {
                        "retired" => owner::RETIRED,
                        "not-mine" => owner::NOT_MINE,
                        other => {
                            return Err(format!(
                                "the owner can say retired or not-mine, or withdraw, not {other}"
                            ));
                        }
                    };
                    // Whoever gives it, and an agent above all, a statement says why.
                    let reason = reason.unwrap_or_default();
                    if reason.trim().is_empty() {
                        return Err("a statement needs a reason: --reason <text>".to_string());
                    }
                    Some((name.clone(), Act::Say(said, reason)))
                }
                _ => return Err("immunity owner takes a name and what the owner says".to_string()),
            };
            Ok(Cmd::Owner(OwnerArgs {
                servers: ServersArgs {
                    store: options.store()?,
                    home: user_home()?,
                    tailscale,
                },
                act,
                via: via.unwrap_or(store::Via::Command),
                form: options.form(),
            }))
        }
        "findings" => {
            let (mut all, mut whole, mut ids) = (false, false, Vec::new());
            options.read(it, |arg, it| match arg.as_str() {
                "--all" => {
                    all = true;
                    Ok(())
                }
                "--whole" => {
                    whole = true;
                    Ok(())
                }
                "--id" => {
                    ids.push(answer::value(it, &arg)?);
                    Ok(())
                }
                _ => Err(format!("unexpected argument: {arg}")),
            })?;
            Ok(Cmd::Findings(FindingsArgs {
                store: options.store()?,
                form: options.form(),
                all,
                whole,
                ids,
            }))
        }
        "finding" => {
            let typed: Vec<String> = it.collect();
            let (mut reason, mut days, mut via, mut words) = (None, None, None, Vec::new());
            let (mut with, mut seq) = (Vec::new(), None);
            let parsed = options.read(typed.clone().into_iter(), |arg, it| {
                match arg.as_str() {
                    "--reason" => reason = Some(answer::value(it, &arg)?),
                    "--days" => days = Some(answer::value(it, &arg)?),
                    // Each names one thing, so a second is a misuse: the last would win, and
                    // the first named would be left as it was without a word. A second `--via`
                    // would turn an agent's answer into the app's, which needs no read.
                    "--via" => via = Some(via_once(via, it, &arg)?),
                    // Given once for the pair, or once for each other finding of a group.
                    "--with" => {
                        let mut other = None;
                        once(&mut other, it, &arg)?;
                        with.extend(other);
                    }
                    "--journal-seq" => once(&mut seq, it, &arg)?,
                    _ if arg.starts_with("--") => {
                        return Err(format!("unexpected argument: {arg}"));
                    }
                    _ => words.push(arg),
                }
                Ok(())
            });
            let verb = match words.get(1).map(String::as_str) {
                Some("expected") => Some(FindingVerb::Expected),
                Some("seen") => Some(FindingVerb::Seen),
                Some("reopen") => Some(FindingVerb::Reopen),
                _ => None,
            };
            *finding_write = verb.is_some();
            parsed?;
            let verb = match words.as_slice() {
                [_] => None,
                [_, word] => Some(verb.ok_or_else(|| {
                    format!("the owner can answer expected or seen, or reopen, not {word}")
                })?),
                _ => {
                    return Err(
                        "immunity finding takes an id, as in: immunity finding f0123456789 seen"
                            .to_string(),
                    );
                }
            };
            // An agent answers only with the reason the owner agreed to, so that what was
            // quieted through it always says why.
            let blank = reason.as_deref().is_none_or(|r| r.trim().is_empty());
            if via == Some(store::Via::Agent)
                && matches!(verb, Some(FindingVerb::Expected | FindingVerb::Seen))
                && blank
            {
                return Err(
                    "an answer through an agent needs the reason the owner agreed to: --reason <text>"
                        .to_string(),
                );
            }
            // Where an answer must name the read it rests on (`--journal-seq`), so that nothing
            // that joined since is quieted unseen. Required for an answer to two findings, for
            // any answer through an agent, which always reads before it answers and whose read
            // and answer are a conversation apart, and for any answer from the app, which answers
            // on a card drawn from a read. Still optional from the command line. `reopen` quiets
            // nothing and needs none.
            let quiets = matches!(verb, Some(FindingVerb::Expected | FindingVerb::Seen));
            if !with.is_empty() && quiets && seq.is_none() {
                return Err(
                    "an answer with --with needs --journal-seq <n>, the journal_seq of the answer in which the findings were read"
                        .to_string(),
                );
            }
            if via == Some(store::Via::Agent) && quiets && seq.is_none() {
                return Err(
                    "an answer through an agent needs --journal-seq <n>, the journal_seq of the answer (immunity finding <id> --json) in which the owner was shown the finding"
                        .to_string(),
                );
            }
            if via == Some(store::Via::App) && quiets && seq.is_none() {
                return Err(
                    "an answer from the app needs --journal-seq <n>, the journal_seq of the answer (immunity finding <id> --json or immunity status --json) the person answered on"
                        .to_string(),
                );
            }
            let journal_seq = match seq.as_deref() {
                None => None,
                Some(s) => Some(
                    s.parse::<i64>()
                        .ok()
                        .filter(|s| *s >= 0)
                        .ok_or("--journal-seq takes the journal_seq an answer gave, a number")?,
                ),
            };
            let act = match (verb, reason, days) {
                (None, None, None) if via.is_none() && with.is_empty() && seq.is_none() => None,
                (None, ..) => {
                    return Err(
                        "--reason, --days, --via, --with and --journal-seq go with an answer: expected, seen or reopen"
                            .to_string(),
                    );
                }
                (Some(FindingVerb::Expected), Some(reason), days) if !blank => {
                    let days = match days {
                        None => EXPECTED_DAYS,
                        Some(d) => d
                            .parse::<i64>()
                            .ok()
                            .filter(|d| (1..=3650).contains(d))
                            .ok_or("--days takes a number of days from 1 to 3650")?,
                    };
                    Some(findings::Act::Answer(findings::Answer::Expected {
                        reason,
                        days,
                    }))
                }
                (Some(FindingVerb::Expected), ..) => {
                    return Err("expected needs a reason: --reason <text>".to_string());
                }
                (Some(FindingVerb::Seen), reason, None) => {
                    let reason = reason.filter(|r| !r.trim().is_empty());
                    Some(findings::Act::Answer(findings::Answer::Seen { reason }))
                }
                (Some(FindingVerb::Seen), ..) => {
                    return Err("seen takes no days".to_string());
                }
                (Some(FindingVerb::Reopen), None, None) => Some(findings::Act::Reopen),
                (Some(FindingVerb::Reopen), ..) => {
                    return Err("reopen takes no reason and no days".to_string());
                }
            };
            Ok(Cmd::Finding(FindingArgs {
                store: options.store()?,
                form: options.form(),
                id: words[0].clone(),
                act,
                via: via.unwrap_or(store::Via::Command),
                with,
                journal_seq,
                typed,
            }))
        }
        "vulnerabilities" | "vulnerability" => {
            let mut words = Vec::new();
            let mut all = false;
            options.read(it, |arg, _| {
                if arg == "--all" && cmd == "vulnerabilities" {
                    all = true;
                } else if arg.starts_with("--") {
                    return Err(format!("unexpected argument: {arg}"));
                } else {
                    words.push(arg);
                }
                Ok(())
            })?;
            let (store, form) = (options.store()?, options.form());
            match (cmd, words.as_slice()) {
                ("vulnerabilities", []) => Ok(Cmd::Vulnerabilities(VulnerabilityArgs {
                    store,
                    form,
                    id: None,
                    all,
                })),
                ("vulnerability", [id]) => Ok(Cmd::Vulnerabilities(VulnerabilityArgs {
                    store,
                    form,
                    id: Some(id.clone()),
                    all: false,
                })),
                ("vulnerability", _) => Err(
                    "immunity vulnerability takes one record id or CVE id, as in: immunity vulnerability CVE-2023-4863"
                        .to_string(),
                ),
                _ => Err("immunity vulnerabilities takes no id; immunity vulnerability <id> does".to_string()),
            }
        }
        "watch" => watch::parse(it).map(Cmd::Watch),
        "project" => project::parse(it, options).map(Cmd::Project),
        "program" => program::parse(it, options).map(Cmd::Program),
        "machine" => machine::parse(it, options).map(Cmd::Machine),
        "matches" => matches::parse(it, options).map(Cmd::Matches),
        "verdict" => verdict_command::parse(it, options).map(Cmd::Verdict),
        "on" => service::parse(service::Verb::On, it, options).map(Cmd::Service),
        "off" => service::parse(service::Verb::Off, it, options).map(Cmd::Service),
        "rules" => {
            let (mut over_log, mut system_root, mut all) = (false, None, false);
            options.read(it, |arg, it| {
                match arg.as_str() {
                    "--over-log" => over_log = true,
                    "--all" => all = true,
                    "--system-root" => system_root = Some(answer::value(it, &arg)?.into()),
                    _ => return Err(format!("unexpected argument: {arg}")),
                }
                Ok(())
            })?;
            if system_root.is_some() && !over_log {
                return Err("--system-root is for immunity rules --over-log".to_string());
            }
            if all && over_log {
                return Err(
                    "--all lists the shipped rules and does not go with --over-log".to_string(),
                );
            }
            Ok(Cmd::Rules(RulesArgs {
                store: options.store()?,
                form: options.form(),
                over_log: over_log.then(|| system_root.unwrap_or_else(|| PathBuf::from("/"))),
                all,
            }))
        }
        "sample" => {
            let mut input = None;
            options.read(it, |arg, it| {
                match arg.as_str() {
                    "--sample-input" => input = Some(answer::value(it, &arg)?.into()),
                    _ => return Err(format!("unexpected argument: {arg}")),
                }
                Ok(())
            })?;
            Ok(Cmd::Sample(SampleArgs {
                store: options.store()?,
                form: options.form(),
                input,
            }))
        }
        "reset" => {
            let (mut refused, mut via, mut reason) = (None, None, None);
            options.read(it, |arg, it| {
                match arg.as_str() {
                    "--refused" => once(&mut refused, it, &arg)?,
                    "--via" => via = Some(via_reset_once(via, it, &arg)?),
                    "--reason" => reason = Some(answer::value(it, &arg)?),
                    _ => return Err(format!("unexpected argument: {arg}")),
                }
                Ok(())
            })?;
            let Some(refused) = refused else {
                return Err(
                    "immunity reset needs the refusal outcome: --refused <outcome>".to_string(),
                );
            };
            let blank = reason.as_deref().is_none_or(|r| r.trim().is_empty());
            if via == Some(store::Via::Agent) && blank {
                return Err(
                    "a reset through an agent needs the reason the person agreed to: --reason <text>"
                        .to_string(),
                );
            }
            let reason = reason.filter(|r| !r.trim().is_empty());
            Ok(Cmd::Reset(ResetArgs {
                store: options.store()?,
                refused,
                via: via.unwrap_or(store::Via::Command),
                reason,
                form: options.form(),
            }))
        }
        _ => Err(format!("unknown command: {cmd}")),
    }
}

/// The machine the store's readings of this Mac are scoped to, and on a store no full run or
/// watcher has read yet, this Mac by its name as a run names it. A sample, the watcher's
/// reading of the event level and a verdict that raises a finding of a match all take it from
/// here, so what they record is about one Mac.
pub fn this_machine_or_named(conn: &rusqlite::Connection) -> rusqlite::Result<String> {
    Ok(covered::this_machine(conn)?.unwrap_or_else(|| format!("machine:{}", machine_name())))
}

/// The name this Mac gives itself on the local network, else its short host name.
fn machine_name() -> String {
    // Local host-name lookups take milliseconds; 5 s each stays well inside the watcher's 180 s
    // limit. A DNS host name is at most 255 bytes; 4 KiB bounds stdout with margin.
    const LIMIT: std::time::Duration = std::time::Duration::from_secs(5);
    const STDOUT_CAP: u64 = 4 * 1024;
    let asks: [(&str, &[&str]); 2] = [
        (tools::SCUTIL, &["--get", "LocalHostName"]),
        (tools::HOSTNAME, &["-s"]),
    ];
    for (program, args) in asks {
        if let Ok(out) = tools::Run::new(program, LIMIT)
            .args(args)
            .stdout(STDOUT_CAP)
            .output()
            && out.status.success()
        {
            let name = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !name.is_empty() {
                return name;
            }
        }
    }
    "this-mac".to_string()
}

/// The value of a flag that may be given once, with a value that is not empty.
fn once(
    slot: &mut Option<String>,
    it: &mut impl Iterator<Item = String>,
    arg: &str,
) -> Result<(), String> {
    let v = answer::value(it, arg)?;
    if v.is_empty() {
        return Err(format!("{arg} needs a value that is not empty"));
    }
    if slot.replace(v).is_some() {
        return Err(format!("{arg} is given once"));
    }
    Ok(())
}

/// The value of `--via`: who gives an answer or a statement.
fn via_value(it: &mut impl Iterator<Item = String>, arg: &str) -> Result<store::Via, String> {
    match answer::value(it, arg)?.as_str() {
        "app" => Ok(store::Via::App),
        "agent" => Ok(store::Via::Agent),
        _ => Err("--via takes app or agent".to_string()),
    }
}

/// The value of `--via`, given once: a second says two things of who gave it.
fn via_once(
    before: Option<store::Via>,
    it: &mut impl Iterator<Item = String>,
    arg: &str,
) -> Result<store::Via, String> {
    let via = via_value(it, arg)?;
    if before.is_some() {
        return Err(format!("{arg} is given once"));
    }
    Ok(via)
}

/// The value of `--via` for `immunity reset`, given once: `app`, `agent` or `command`.
fn via_reset_once(
    before: Option<store::Via>,
    it: &mut impl Iterator<Item = String>,
    arg: &str,
) -> Result<store::Via, String> {
    let via = match answer::value(it, arg)?.as_str() {
        "app" => store::Via::App,
        "agent" => store::Via::Agent,
        "command" => store::Via::Command,
        _ => return Err("--via takes app, agent or command".to_string()),
    };
    if before.is_some() {
        return Err(format!("{arg} is given once"));
    }
    Ok(via)
}

/// Prints one machine-readable envelope on stdout, the only thing on stdout in that form.
fn print_json(v: &serde_json::Value) {
    println!("{v}");
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    // Asked for, the help is the answer: on stdout, with exit 0. The whole of it alone, or one
    // command's as `immunity help <command>` or `immunity <command> --help`.
    let help = match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["--help" | "-h" | "help"] => Some(usage::help(&screen::Screen::of_stdout())),
        ["help", name] | [name, "--help" | "-h"] => {
            usage::command_help(name, &screen::Screen::of_stdout())
        }
        _ => None,
    };
    if let Some(help) = help {
        print!("{help}");
        return ExitCode::SUCCESS;
    }
    // Help asked for a word that is not a command: that word is named, not `help`.
    if let ["help", name] = args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        eprint!(
            "{}",
            usage::unknown(Some(name), &screen::Screen::of_stderr())
        );
        return ExitCode::from(EXIT_USAGE);
    }
    if args.first().is_some_and(|arg| arg == background::CHECK_ARG) {
        let [_, parent, op, ..] = args.as_slice() else {
            return ExitCode::from(EXIT_USAGE);
        };
        if op != "run" {
            return ExitCode::from(EXIT_USAGE);
        }
        if let Err(e) = background::supervise(parent) {
            eprintln!("immunity: {e}");
            return ExitCode::FAILURE;
        }
        args.drain(..2);
    }
    let op = args.first().map(String::as_str);
    let mut options = answer::Options::default();
    let mut finding_write = false;
    let cmd = match parse_args(
        op,
        args.iter().skip(1).cloned(),
        &mut options,
        &mut finding_write,
    ) {
        Ok(cmd) => cmd,
        Err(e) => {
            // Every command but `immunity servers`, `immunity view` and `immunity watch` answers with a
            // message of the contract, and is refused with `Failure` in the form named.
            let contract = match op {
                Some("project") => Some("immunity project ~/<folder> --json"),
                Some("program") => Some("immunity program /Applications/<name>.app --json"),
                Some("machine") => Some("immunity machine --json"),
                Some("matches") => Some("immunity matches --json"),
                Some("findings") => Some("immunity findings --json"),
                Some("finding") if !finding_write => Some("immunity finding f0123456789 --json"),
                Some("finding") => Some("immunity finding f0123456789 seen --json"),
                Some("verdict") => Some("immunity verdict --json < verdict.json"),
                Some("status") => Some("immunity status --json"),
                Some("run") => Some("immunity run --json"),
                Some("rules") => Some("immunity rules --json"),
                Some("vulnerabilities") => Some("immunity vulnerabilities --json"),
                Some("vulnerability") => Some("immunity vulnerability CVE-2023-4863 --json"),
                Some("owner") => Some("immunity owner --json"),
                Some("sample") => Some("immunity sample --json"),
                Some("on") => Some("immunity on --json"),
                Some("off") => Some("immunity off --json"),
                Some("reset") => Some("immunity reset --refused <outcome> --json"),
                _ => None,
            };
            // For a person, the cause and the command as typed in its right form, never the whole
            // usage; no command, or a word that is none, also lists the commands in one line each.
            let screen = screen::Screen::of_stderr();
            let Some(op) = op.filter(|op| usage::is_command(op)) else {
                eprint!("{}", usage::unknown(op, &screen));
                return ExitCode::from(EXIT_USAGE);
            };
            let typed = &args[1..];
            let text = || usage::misuse(op, typed, &e, &screen);
            if let Some(example) = contract {
                let error = outcome::error(
                    "usage",
                    "the command line is not one Immunity Core understands; the usage is on stderr",
                    example,
                    &e,
                );
                let form = options.form();
                let exit = command_output::fail_as(op, form, error, EXIT_USAGE, |_| text());
                // In a machine form the message says the usage is on stderr, and it is: what was
                // wrong with the command typed, then the command's own help.
                if form != answer::Form::Text {
                    eprint!("{}", text());
                    if let Some(help) = usage::command_help(op, &screen) {
                        eprint!("\n{help}");
                    }
                }
                return exit;
            }
            // `immunity watch` answers only in machine-readable lines.
            if op == "watch" {
                print_json(&status::failure(
                    Some(op),
                    "usage",
                    "the command line is not one Immunity Core understands; the usage is on stderr",
                    "immunity watch",
                    &e,
                ));
            }
            eprint!("{}", text());
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let result = match cmd {
        Cmd::Run(args) => return run_cmd(&args),
        Cmd::Status(args) => return status_cmd(&args),
        Cmd::Watch(args) => return watch::watch(&args),
        Cmd::Servers(args) => servers_cmd(&args),
        Cmd::View(args) => view(&args),
        Cmd::Owner(args) => return owner_cmd(&args),
        Cmd::Findings(args) => return findings_cmd(&args),
        Cmd::Finding(args) => return finding_cmd(&args),
        Cmd::Sample(args) => return sample_cmd(&args),
        Cmd::Vulnerabilities(args) => return vulnerabilities_cmd(&args),
        Cmd::Rules(args) => return rules_cmd(&args),
        Cmd::Project(args) => return project::project_cmd(&args),
        Cmd::Program(args) => return program::program_cmd(&args),
        Cmd::Machine(args) => return machine::machine_cmd(&args),
        Cmd::Matches(args) => return matches_command::matches_cmd(&args),
        Cmd::Verdict(args) => return verdict_command::verdict_cmd(&args),
        Cmd::Service(args) => return service::service_cmd(&args),
        Cmd::Reset(args) => return reset_cmd(&args),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // `immunity servers` and `immunity view` fail in the one form of an error, with the
            // outcome of an access to the store as every command gives it; what the failure
            // repeats of what it was given is cut.
            let o = top_outcome(&*e);
            let mut error = o.error(op.unwrap_or_default(), "");
            error.detail_text = error
                .detail_text
                .map(|d| secrets::said(&contract::unescape(&d)));
            eprint!("{}", text::error(&error, &screen::Screen::of_stderr()));
            ExitCode::from(o.exit())
        }
    }
}

// ---- `immunity sample`: one sample of this user's processes and connections, see
// `processes.rs`. ----

/// `immunity sample`.
struct SampleArgs {
    store: PathBuf,
    form: answer::Form,
    /// A reading made of invented processes instead of the system's.
    input: Option<PathBuf>,
}

/// Makes the store's folder, or says which folder could not be made: the error alone names
/// no path.
fn store_folder(folder: &Path) -> Result<(), String> {
    std::fs::create_dir_all(folder)
        .map_err(|e| format!("cannot make the store's folder {}: {e}", folder.display()))
}

/// Takes one sample, a short write (`store::write`), records what the rule tracks and raises
/// what it finds. Returns its report and the store's id, read in the same transaction.
fn sample(args: &SampleArgs) -> Result<(processes::Report, String), Box<dyn Error>> {
    store_folder(&home(&args.store))?;
    // `immunity sample` makes the store where there is none; a watcher's sample only opens it.
    store::write(&args.store, store::LOCK_WAIT, store::open_or_make, |tx| {
        let id = store::id(tx).map_err(Outcome::from)?;
        let input = args.input.as_deref();
        let (report, _) = sample_held(tx, &args.store, input, &mut Default::default())?;
        Ok((report, id))
    })
}

/// One sample in the transaction `tx`, under the run lock: of the system, or of the reading in
/// `input`. `processes::take` records the sample and returns what it saw, and this function calls
/// `findings::detect` in the same transaction, for every sample and also when it saw nothing: that
/// opens again a finding whose `expected` mark has ended and whose thing happened again, and
/// raises what the rules find. Returns its report and how many things need a look after it.
/// `immunity sample` and the watcher both take their samples here.
pub fn sample_held(
    tx: &rusqlite::Transaction,
    path: &Path,
    input: Option<&Path>,
    signers: &mut processes::Signers,
) -> Result<(processes::Report, usize), Box<dyn Error>> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let run_id = format!(
        "{}{}-{:09}",
        store::SAMPLE_RUN,
        now.as_secs(),
        now.subsec_nanos()
    );
    let took = std::time::Instant::now();
    let reading = match input {
        Some(file) => {
            let bytes = open::read(file, open::Reach::Given, open::UNCAPPED)?;
            processes::Reading::from_json(&String::from_utf8(bytes)?)?
        }
        None => processes::read_system(now.as_secs() as i64),
    };
    // The machine the readings of this Mac are scoped to, so the sample is of the same one.
    let machine = this_machine_or_named(tx)?;
    store::put_entity(tx, &machine)?;
    let at = processes::At {
        run_id: &run_id,
        machine: &machine,
        home: &user_home()?,
        folder: &home(path),
    };
    let taken = processes::take(tx, &at, reading, took, signers)?;
    let opened = findings::detect(tx, &run_id, taken.sample.at, &taken.seen)?;
    let report = taken.report(opened);
    let needs = status::needs(tx, report.sample.at)?.items.len();
    Ok((report, needs))
}

fn sample_cmd(args: &SampleArgs) -> ExitCode {
    match sample(args) {
        Ok((report, id)) => {
            let mut m = report.message();
            m.answered_at = now_secs();
            m.store_id = Some(id);
            command_output::print("sample", args.form, &m, |m| {
                after_run::sample(m, &screen::Screen::of_stdout())
            })
        }
        Err(e) => {
            // As `not_run`: an outcome the write made itself, and a skip wherever it was met, its
            // transaction's start and commit included, are said as that outcome.
            let o = outcome::of(&*e);
            let (error, exit) = if e.is::<Outcome>() || o.kind == outcome::Kind::Skip {
                (o.error("sample", "immunity sample --json"), o.exit())
            } else {
                let error = outcome::error(
                    "sample_failed",
                    "the sample failed and nothing was committed to the store",
                    "immunity sample --json",
                    &e.to_string(),
                );
                (error, 1)
            };
            command_output::fail("sample", args.form, error, exit)
        }
    }
}

// ---- End of `immunity sample`. ----

/// The example command for an outcome failure from `immunity reset`: its own form
/// when the outcome's recovery is `review_replacement`, and `immunity status --json` otherwise.
fn reset_outcome_example(code: Code) -> &'static str {
    match code.recovery() {
        Some(outcome::Recovery::ReviewReplacement) => "immunity reset --refused <outcome> --json",
        _ => "immunity status --json",
    }
}

/// Formats a failure after `immunity reset` moved the store file aside: the message names
/// that the store was set aside, what did not happen and what to do next, and the set-aside name
/// stays in `detail_text`.
fn after_set_aside_error(
    set_aside: &str,
    step: &store::reset::AfterSetAside,
    outcome: &Outcome,
) -> contract::v1::Error {
    let (example, message, what) = match step {
        store::reset::AfterSetAside::Sidecar(file) => (
            "immunity reset --refused <outcome> --json",
            "the store was set aside, and a file beside it could not be moved; \
             run the same command again to finish",
            format!("could not move {}", file.display()),
        ),
        store::reset::AfterSetAside::MakeStore => (
            "immunity run --json",
            "the store was set aside, and a new store could not be made; \
             the next check makes a new store, and it will not carry the record of the reset",
            "could not make a new store".to_string(),
        ),
        store::reset::AfterSetAside::Record => (
            "immunity status --json",
            "the store was set aside and a new store was made, and the reset record \
             could not be written; the new store opens without that record",
            "could not write the reset record".to_string(),
        ),
    };
    let mut err = outcome.error("reset", example);
    err.message = message.to_string();
    let detail = format!("set aside as {set_aside}; {what}: {}", outcome.detail);
    err.detail_text = Some(escaped::whole(&detail));
    err
}

fn reset_cmd(args: &ResetArgs) -> ExitCode {
    let req = store::reset::Request {
        path: &args.store,
        refused: &args.refused,
        via: args.via,
        reason: args.reason.as_deref(),
    };
    let example = "immunity reset --refused <outcome> --json";
    match store::reset::run(&req) {
        Ok(done) => {
            let m = contract::v1::Reset {
                format: 1,
                answered_at: now_secs(),
                store_id: Some(done.store_id),
                at: done.at,
                set_aside_text: escaped::whole(&done.set_aside),
                outcome: done.outcome.literal().to_string(),
                cause: done.cause.map(|c| c.literal().to_string()),
            };
            command_output::print("reset", args.form, &m, |m| {
                after_run::reset(m, &screen::Screen::of_stdout())
            })
        }
        Err(store::reset::Error::StoreReadable) => command_output::fail(
            "reset",
            args.form,
            outcome::error(
                "store_readable",
                "the store is readable; nothing was set aside",
                "immunity status --json",
                &args.store.display().to_string(),
            ),
            EXIT_USAGE,
        ),
        Err(store::reset::Error::NameTaken(taken)) => command_output::fail(
            "reset",
            args.form,
            outcome::error(
                "command_failed",
                "the set-aside name is already taken; nothing was moved",
                example,
                &taken.display().to_string(),
            ),
            1,
        ),
        Err(store::reset::Error::AfterSetAside {
            set_aside,
            step,
            outcome,
        }) => {
            let err = after_set_aside_error(&set_aside, &step, &outcome);
            command_output::fail("reset", args.form, err, outcome.exit())
        }
        Err(store::reset::Error::Outcome(o)) => command_output::fail(
            "reset",
            args.form,
            o.error("reset", reset_outcome_example(o.code)),
            o.exit(),
        ),
        #[cfg(test)]
        Err(store::reset::Error::Stopped) => ExitCode::FAILURE,
    }
}

/// The event level at a full run: program starts as Apple's eslogger recorded them, judged by
/// the published rules, see `events.rs`. A reading that failed is coverage with its reason,
/// never a failed run. Returns how many findings the rules opened. It is read and judged at the
/// time it is read, not when the check began: the downloads before it can take minutes, and the
/// collector writes meanwhile. What is since the check goes by the journal (`Since::Check`).
fn read_events(run: &mut Run, args: &Args) -> Result<usize, Box<dyn Error>> {
    let root = &args.system_root;
    let outcome = events::read(run.tx, run.run_id, run.machine, root, now_secs())?;
    if outcome.state != events::NOT_INSTALLED {
        run.readers += 1;
    }
    Ok(outcome.opened)
}

// ---- `immunity rules`: the published rules, what they did, and a replay over the log. ----

/// `immunity rules`: the shipped rules, placed, with whether they watch and how many times each
/// matched, from the store read without writing, and the catalogue: the core's own rules and the
/// causes of what is not covered, with their words. A store that is not there, or holds no
/// reading of the event level, gives no counts and says why in `not_computed`.
fn rules_cmd(args: &RulesArgs) -> ExitCode {
    if let Some(root) = &args.over_log {
        return replay_cmd(root, args.form);
    }
    let now = now_secs();
    let present = match store::exists(&args.store) {
        Ok(present) => present,
        Err(o) => {
            let error = o.error("rules", "immunity rules --json");
            return command_output::fail("rules", args.form, error, o.exit());
        }
    };
    let read = match present {
        false => Ok((None, None)),
        true => store::read(&args.store, |c| {
            Ok((events::level(c, now)?, Some(store::id(c)?)))
        }),
    };
    let (level, store_id) = match read {
        Ok(read) => read,
        Err(o) => {
            let error = o.error("rules", "immunity rules --json");
            return command_output::fail("rules", args.form, error, o.exit());
        }
    };
    let m = rules_answer::rules_answer(level.as_ref(), store_id, present, now);
    command_output::print("rules", args.form, &m, |m| {
        lists::rules(m, args.all, &screen::Screen::of_stdout())
    })
}

/// `immunity rules --over-log`: the rules evaluated over the event log on disk now, from the start
/// of every file, the store neither read nor written. Per rule that matched, its level and how
/// many starts matched; never a command line, a path or an argument. A level that is not
/// installed is not applicable, not a failure.
fn replay_cmd(root: &Path, form: answer::Form) -> ExitCode {
    use contract::v1;
    let mut m = v1::Replay {
        format: 1,
        answered_at: now_secs(),
        ..Default::default()
    };
    match events::replay(root, now_secs()) {
        events::Replay::NotInstalled => {
            m.outcome = v1::ReplayOutcome::NotApplicable as i32;
            m.reason = Some("the event level is not installed".to_string());
        }
        events::Replay::Failed(why) => {
            let error = outcome::error(
                "log_unreadable",
                "the event log could not be read, so nothing was evaluated",
                "immunity rules --over-log --json",
                &why,
            );
            return command_output::fail("rules", form, error, 1);
        }
        events::Replay::Read {
            tally,
            file_tally,
            matched,
            not_judged,
        } => {
            // From the most severe down, then by count; the rules of a set that states no level
            // after them as a group of their own, by count, never ranked among the levels.
            let order = |meta: &'static sigma::Meta, count: u64| {
                (
                    meta.level.is_none(),
                    std::cmp::Reverse(meta.level),
                    std::cmp::Reverse(count),
                    meta.id.as_str(),
                )
            };
            let n = |x: i64| x.max(0) as u64;
            let mut hits: Vec<(&'static sigma::Meta, u64)> = matched
                .into_values()
                .map(|(meta, count)| (meta, n(count)))
                .collect();
            hits.sort_by_key(|(meta, count)| order(meta, *count));
            let mut undecided: Vec<(&'static sigma::Meta, u64)> =
                not_judged.into_values().collect();
            undecided.sort_by_key(|(meta, c)| order(meta, *c));
            let file_of = |meta: &sigma::Meta| {
                sigma::Rules::shipped()
                    .by_name(&meta.name)
                    .map_or("", |l| l.file)
            };
            m.outcome = v1::ReplayOutcome::Read as i32;
            m.program_starts = Some(n(tally.starts));
            m.unreadable_lines = Some(n(tally.unreadable));
            m.lost = Some(n(tally.lost));
            m.unknown_losses = Some(n(tally.unknown_gaps));
            m.file_events = Some(n(file_tally.files));
            m.file_events_lost = Some(n(file_tally.lost));
            m.unreadable_file_events = Some(n(file_tally.unreadable));
            m.matches_total = Some(hits.iter().map(|(_, c)| *c).sum());
            m.matched = hits
                .iter()
                .map(|(meta, count)| v1::ReplayMatch {
                    rule: Some(sigma::rule(file_of(meta), meta)),
                    status: meta.status.as_str().to_string(),
                    matches: *count,
                })
                .collect();
            m.not_judged_total = Some(undecided.iter().map(|(_, c)| *c).sum());
            m.not_judged = undecided
                .iter()
                .map(|(meta, starts)| v1::ReplayNotJudged {
                    rule: Some(sigma::rule(file_of(meta), meta)),
                    status: meta.status.as_str().to_string(),
                    starts: *starts,
                })
                .collect();
        }
    }
    command_output::print("rules", form, &m, |m| {
        lists::replay(m, &screen::Screen::of_stdout())
    })
}

// ---- End of `immunity rules`. ----

/// The contract's `Status` for `store` at `now`, read in one read transaction, so that every
/// number is of one state of the store: a run that commits meanwhile waits for it, and it never
/// sees half a run. Without a store it is the answer that there is none; a store that cannot be
/// read, or that a newer build wrote, is a failure.
fn status_answer(store: &Path, now: i64) -> Result<contract::v1::Status, Outcome> {
    if !store::exists(store)? {
        // No journal holds a start, so no check of this store is said to be running.
        let path = std::path::absolute(store).unwrap_or_else(|_| store.to_path_buf());
        return Ok(status::message(None, None, false, &path, now)?);
    }
    let home = home(store);
    status_answer_with(store, now, |id| osv::check_in_progress(&home, id))
}

/// `status_answer` on a store that exists, with `in_progress` looking at a run's lock. A check
/// is told as stopped, with the stage it noted last, only by a read begun after its lock was
/// seen free: one that committed its end between a read of the store and the look at its lock
/// is then seen finished, and one that started meanwhile is looked at the same way in its turn.
/// When that further read fails, the read before it stands, as it would have alone.
fn status_answer_with(
    store: &Path,
    now: i64,
    mut in_progress: impl FnMut(&str) -> std::io::Result<bool>,
) -> Result<contract::v1::Status, Outcome> {
    let mut free: Option<String> = None;
    let mut before = None;
    loop {
        let read = store::read(store, |tx| {
            status_read_with(tx, store, now, &mut in_progress, free.as_deref())
        });
        let m = match (read, before.take()) {
            (Ok((_, m)), _) => m,
            (Err(_), Some(earlier)) => return Ok(earlier),
            (Err(e), None) => return Err(e),
        };
        let ended = (m.last_run.as_ref())
            .filter(|l| !m.running && l.finished_at.is_none())
            .map(|l| l.id.clone());
        match ended {
            Some(id) if free.as_deref() != Some(id.as_str()) => {
                free = Some(id);
                before = Some(m);
            }
            _ => return Ok(m),
        }
    }
}

/// What the store holds and the contract's `Status` built from it, read in `tx`, a read of
/// `store` (`store::read`).
fn status_read(
    tx: &rusqlite::Connection,
    store: &Path,
    now: i64,
) -> Result<(status::State, contract::v1::Status), Box<dyn Error>> {
    let home = home(store);
    status_read_with(
        tx,
        store,
        now,
        &mut |id| osv::check_in_progress(&home, id),
        None,
    )
}

fn status_read_with(
    tx: &rusqlite::Connection,
    store: &Path,
    now: i64,
    in_progress: &mut dyn FnMut(&str) -> std::io::Result<bool>,
    free: Option<&str>,
) -> Result<(status::State, contract::v1::Status), Box<dyn Error>> {
    let path = std::path::absolute(store).unwrap_or_else(|_| store.to_path_buf());
    let st = status::state(tx, &home(store), now)?;
    // Running is said only of the latest start this state of the store holds, by its own lock.
    let running = match &st.last {
        Some(l) => in_progress(&l.id)?,
        None => false,
    };
    let mut m = status::message(Some(tx), Some(&st), running, &path, now)?;
    // The stage is read only of the check its lock says runs, and changes nothing else.
    if let Some((stage, at)) = st
        .last
        .as_ref()
        .filter(|_| m.running)
        .and_then(|l| osv::check_stage(&home(store), &l.id, false))
    {
        m.check_stage = Some(stage as i32);
        m.check_stage_started_at = Some(at);
    }
    // Where a check stopped is said only of the run whose lock the caller saw free before this
    // state of the store was read (`status_answer_with`).
    if free.is_some() && free == st.last.as_ref().map(|l| l.id.as_str()) {
        status::stopped_in(&mut m, &home(store));
    }
    Ok((st, m))
}

/// `immunity status`: the contract's `Status` in the form asked.
fn status_cmd(args: &StatusArgs) -> ExitCode {
    match status_answer(&args.store, now_secs()) {
        Ok(m) => command_output::print("status", args.form, &m, |m| {
            overview::status(m, &screen::Screen::of_stdout(), args.coverage)
        }),
        Err(o) => {
            let error = o.error("status", "immunity status --json --store <file>");
            command_output::fail("status", args.form, error, o.exit())
        }
    }
}

/// `immunity run`: the check, then the same answer as `immunity status`, read back from the store it
/// committed, so the two cannot differ; for a person that answer told as the run's
/// (`after_run::run`), with a line on standard error while the check runs.
fn run_cmd(args: &Args) -> ExitCode {
    let text = args.form == answer::Form::Text;
    let running = text.then(|| after_run::Running::start(&screen::Screen::of_stdout()));
    let done = run(args);
    drop(running);
    match done {
        Ok(()) => match status_answer(&args.store, now_secs()) {
            Ok(m) => command_output::print("run", args.form, &m, |m| {
                after_run::run(m, &screen::Screen::of_stdout())
            }),
            Err(o) => {
                let (error, exit) = unread(&o);
                command_output::fail("run", args.form, error, exit)
            }
        },
        Err(e) => {
            let (error, exit) = not_run(&*e);
            command_output::fail("run", args.form, error, exit)
        }
    }
}

/// Classifies a failure of `immunity servers` or `immunity view`: an `Outcome` already made,
/// a full disk reported as an `io::Error`, or a general failure of the work.
fn top_outcome(e: &(dyn Error + 'static)) -> Outcome {
    if let Some(o) = e.downcast_ref::<Outcome>() {
        return o.clone();
    }
    if e.downcast_ref::<std::io::Error>()
        .is_some_and(outcome::is_disk_full)
    {
        return Outcome::new(Code::DiskFull, e.to_string());
    }
    Outcome::new(Code::Failed, e.to_string())
}

/// The failure of `immunity run` whose check did not commit. An outcome the run made itself, a
/// skip, or a full disk wherever in the run it was met (`outcome::of`), its commit included, are
/// said as that outcome with its exit code, so a store held past the check's wait is asked again
/// soon and a full disk is named `disk_full`. Anything else is a failed run.
fn not_run(e: &(dyn Error + 'static)) -> (contract::v1::Error, u8) {
    let o = outcome::of(e);
    if e.is::<Outcome>() || o.kind == outcome::Kind::Skip || o.code == Code::DiskFull {
        return (o.error("run", "immunity run --json"), o.exit());
    }
    let error = outcome::error(
        "run_failed",
        "the run failed and nothing it read was committed to the store",
        "immunity run --json",
        &e.to_string(),
    );
    (error, 1)
}

/// The failure of `immunity run` whose check committed and whose answer could not be read back
/// after it: the check stands, so it is neither a skip, which a caller asks again by running a
/// second check, nor a failure of the check. The outcome says why the read failed.
fn unread(o: &Outcome) -> (contract::v1::Error, u8) {
    let mut error = o.error("run", "immunity status --json");
    error.code = "answer_unreadable".to_string();
    // The outcome's hint is to try the command again, and the command here is the check, which
    // stands: what is tried again is the reading named as the example.
    error.recovery = None;
    error.message = "the check finished and what it read was committed, but its answer could not \
                     be read back; nothing was run again"
        .to_string();
    (error, 1)
}

/// `immunity findings`: every finding as the contract's `Findings`; for a person the open
/// findings, or every one, with when each was last seen and where, followed by any findings in
/// `whole`.
fn findings_cmd(args: &FindingsArgs) -> ExitCode {
    let next = usage::Pasted::own("immunity findings --all");
    command_output::command_told(
        "findings",
        &args.store,
        args.form,
        |conn, now| finding_answer::list_with(conn, &args.ids, args.whole, now),
        |m| {
            overview::findings(
                m,
                args.all,
                !args.ids.is_empty(),
                &screen::Screen::of_stdout(),
            )
        },
        |f| text::refusal(f, &next, &screen::Screen::of_stderr()),
    )
}

/// `immunity vulnerabilities` and `immunity vulnerability <id>`: the answers matching gave, read
/// only, as the contract's `Vulnerabilities` and `Vulnerability`. Without a store there is
/// nothing to count, and the answer says so.
fn vulnerabilities_cmd(args: &VulnerabilityArgs) -> ExitCode {
    let op = if args.id.is_some() {
        "vulnerability"
    } else {
        "vulnerabilities"
    };
    let failed = |o: Outcome| {
        let error = o.error(op, "immunity vulnerabilities --json");
        command_output::fail(op, args.form, error, o.exit())
    };
    let now = now_secs();
    match &args.id {
        None => match read_or_none(&args.store, |c| {
            vulnerability_answer::list(c, args.all, now)
        }) {
            Ok(m) => command_output::print(op, args.form, &m, |m| {
                answers_text::vulnerabilities(m, args.all, &screen::Screen::of_stdout())
            }),
            Err(o) => failed(o),
        },
        Some(id) => match read_or_none(&args.store, |c| vulnerability_answer::one(c, id, now)) {
            Ok(m) => command_output::print(op, args.form, &m, |m| {
                answers_text::vulnerability(m, &screen::Screen::of_stdout())
            }),
            Err(o) => failed(o),
        },
    }
}

/// What `ask` answers from one read of the store, or without a store where there is none.
fn read_or_none<T>(
    store: &Path,
    ask: impl FnOnce(Option<&rusqlite::Connection>) -> rusqlite::Result<T>,
) -> Result<T, Outcome> {
    match store::exists(store)? {
        false => Ok(ask(None)?),
        true => store::read(store, |c| Ok(ask(Some(c))?)),
    }
}

/// `immunity finding <id>`: one finding with what it rests on; after the owner's answer to it, the
/// same finding as it stands then. A refusal and a failure are the contract's `Failure`.
fn finding_cmd(args: &FindingArgs) -> ExitCode {
    let not_an_id = !findings::is_finding_id(&args.id);
    let read = || {
        let next = usage::finding_next(&args.typed, usage::FindingNext::List);
        command_output::command_told(
            "finding",
            &args.store,
            args.form,
            |conn, now| finding_answer::one(conn, &args.id, &[], false, now),
            |m| finding_text::finding(m, &screen::Screen::of_stdout()),
            |f| text::refusal(f, &next, &screen::Screen::of_stderr()),
        )
    };
    let Some(act) = &args.act else {
        return read();
    };
    let store_failed = |o: &Outcome| {
        let error = o.error("finding", "immunity finding <id> seen");
        command_output::fail("finding", args.form, error, o.exit())
    };
    // No store is told as every command of the contract tells it, with exit code 3.
    match store::exists(&args.store) {
        Ok(true) => {}
        Ok(false) => return store_failed(&store::absent(&args.store)),
        Err(o) => return store_failed(&o),
    }
    let now = now_secs();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let run_id = format!("owner-{now}-{nanos:09}");
    // A short write, as every command that writes a little writes. Everything that can refuse
    // is decided in the transaction, and the answer printed is read in it too, before the
    // commit: a command that is refused, by a check or by the read, has written nothing, and one
    // that wrote cannot be refused afterwards.
    let answered = store::write(&args.store, store::LOCK_WAIT, store::open, |tx| {
        // With `--with`, the same answer to every named finding in the same transaction: all are
        // recorded or none is. Each keeps its own answer, as one given alone; the shared run id
        // says they were given together. The whole set is read once and checked before anything is
        // written.
        let mut ids = vec![args.id.as_str()];
        ids.extend(args.with.iter().map(String::as_str));
        let all = findings::all(tx, now)?;
        let (named, pair) = findings::together(&all, &ids, act)?;
        // An answer that names what it was read at is refused when anything joined a finding it
        // names since that the answer did not already take in, before it writes anything.
        if let Some(seq) = args.journal_seq {
            findings::unchanged(tx, &all, &ids, seq, act)?;
        }
        for (n, f) in named.into_iter().enumerate() {
            let done = match act {
                findings::Act::Answer(a) => findings::answer(tx, f, a, args.via, now, &run_id),
                findings::Act::Reopen => findings::reopen(tx, f, args.via, now, &run_id),
            };
            done.map_err(|e| {
                if n == 0 {
                    e
                } else {
                    findings::of_with(e, &f.id)
                }
            })?;
        }
        // The answer names the other findings as the command left them. It is read before the
        // commit, and a read that refuses commits nothing. No test reaches that branch: the
        // write and the read take a finding by the same predicate (`findings::shown`), so a
        // finding the write accepts the read shows. The branch stays so that a later difference
        // between the two refuses with nothing written, never after a commit.
        let left = finding_answer::one(tx, &args.id, &ids[1..], pair, now)?;
        left.map_err(Box::<dyn Error>::from)
    });
    // A refusal about a finding named by `--with` quotes its id, and has the code it would
    // have about the finding the answer is for.
    let refusal = |r: findings::Refused| {
        let message = match r {
            findings::Refused::Unknown if not_an_id => finding_answer::NOT_AN_ID.to_string(),
            _ => format!("{r}; nothing was changed"),
        };
        let (about, detail) = match &r {
            findings::Refused::With(id, about) => (&**about, Some(id.as_str())),
            findings::Refused::NotTogether(id)
            | findings::Refused::Twice(id)
            | findings::Refused::ChangedSinceRead(id) => (&r, Some(id.as_str())),
            _ => (&r, None),
        };
        // For a person, the command to run next is the one typed in its right form: the
        // finding read again where what changed has to be seen first, the answer taken back
        // where it was given, and the finding named by that `--with` left for the person to
        // name where that one was refused (`usage::finding_next`).
        use usage::FindingNext as Next;
        let with_refused = detail.and_then(|id| args.with.iter().position(|w| w == id));
        let other = |or: Next| with_refused.map_or(or, Next::OtherId);
        let (code, example, next) = match about {
            findings::Refused::ChangedSinceRead(_) => (
                "changed_since_read",
                "immunity finding <id> --json, then answer with its journal_seq: immunity finding <id> seen --with <other id> --journal-seq <n>",
                Next::Read,
            ),
            findings::Refused::ReadAhead => (
                "journal_seq_ahead",
                "immunity finding <id> --json gives the journal_seq to answer with",
                Next::Read,
            ),
            findings::Refused::Unknown => (
                "unknown_finding",
                "immunity findings --all lists every finding with its id; then: immunity finding <id> seen",
                other(Next::List),
            ),
            findings::Refused::Twice(_) => (
                "named_twice",
                "name each finding once: immunity finding <id> seen --with <other id> --journal-seq <n>",
                other(Next::Read),
            ),
            findings::Refused::NotTogether(_) => (
                match args.with.len() {
                    1 => "not_the_pair",
                    _ => "not_one_group",
                },
                "immunity finding <id> --json names the response layer's finding about the same rule and thing in verdicts.verdict_finding, and immunity findings --json gives each finding's group",
                other(Next::Read),
            ),
            findings::Refused::NotAnswered(_) => (
                "finding_not_answered",
                "immunity findings --all lists every finding with its state",
                other(Next::Read),
            ),
            findings::Refused::Closed(state) => (
                "finding_closed",
                "immunity findings lists the open findings",
                other(match state.as_str() {
                    "seen" => Next::Reopen,
                    _ => Next::Read,
                }),
            ),
            findings::Refused::With(_, _) => unreachable!(),
        };
        let error = outcome::error(code, &message, example, detail.unwrap_or_default());
        let next = usage::finding_next(&args.typed, next);
        command_output::fail_as("finding", args.form, error, EXIT_USAGE, |f| {
            text::refusal(f, &next, &screen::Screen::of_stderr())
        })
    };
    match answered {
        Ok(m) => command_output::print("finding", args.form, &m, |m| {
            finding_text::answered(m, &screen::Screen::of_stdout())
        }),
        Err(e) => match e.downcast::<findings::RefusedError>() {
            Ok(r) => refusal(r.0),
            Err(e) => match e.downcast::<known::Refused>() {
                Ok(refused) => {
                    command_output::fail("finding", args.form, refused.error(), EXIT_USAGE)
                }
                Err(e) => store_failed(&outcome::of(&*e)),
            },
        },
    }
}

fn view(args: &ViewArgs) -> Result<(), Box<dyn Error>> {
    let written = write_view(&args.store, args.if_stale)?;
    for path in &written {
        println!("{}", path.display());
    }
    if args.open {
        // LaunchServices dispatch exits right away while launchd owns the browser; 15 s bounds a
        // stuck open call and 64 KiB bounds any diagnostic on stderr. Never run by the watcher.
        const OPEN_LIMIT: std::time::Duration = std::time::Duration::from_secs(15);
        const OPEN_STDERR_CAP: u64 = 64 * 1024;
        let out = tools::Run::new(tools::OPEN, OPEN_LIMIT)
            .arg(&written[0])
            .stderr(OPEN_STDERR_CAP)
            .output()
            .map_err(|e| format!("open failed: {e}"))?;
        if !out.status.success() {
            return Err(open_failed(out.status, &out.stderr).into());
        }
    }
    Ok(())
}

/// Stages inside `write_view` where a test may simulate a crash between two writes or before a
/// rename, as `store::reset::Stage` does.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ViewStop {
    BeforeRename(usize),
    AfterPage(usize),
}

const VIEW_TMP_PREFIX: &str = ".immunity-view-";
const VIEW_TMP_SUFFIX: &str = ".tmp";
static VIEW_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Parses the process id from a temporary file name written by `write_view_file`.
fn parse_view_tmp_pid(name: &str) -> Option<u32> {
    let middle = name
        .strip_prefix(VIEW_TMP_PREFIX)?
        .strip_suffix(VIEW_TMP_SUFFIX)?;
    let (pid, seq) = middle.split_once('-')?;
    seq.parse::<u64>().ok()?;
    pid.parse::<u32>().ok()
}

/// Whether no live process owns `pid`: our own pid (called before this run opens any temporary
/// file, so any match is from an interrupted earlier call in this process), or a positive pid
/// `kill(pid, 0)` reports absent (`ESRCH`).
fn pid_dead(pid: u32) -> bool {
    if pid == std::process::id() {
        return true;
    }
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    if pid <= 0 {
        return false;
    }
    // SAFETY: kill(2) with signal 0 sends no signal and only tests whether `pid` exists.
    let missing = unsafe { libc::kill(pid, 0) != 0 };
    missing && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

/// Removes stray temporary files left in `dir` by interrupted `immunity view` runs whose process is
/// no longer running.
fn clean_view_temps_in(dir: &Path, is_dead: &dyn Fn(u32) -> bool) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if let Some(name) = entry.file_name().to_str()
            && let Some(pid) = parse_view_tmp_pid(name)
            && is_dead(pid)
        {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Writes `content` to a new temporary file in `path`'s folder and renames it over `path`,
/// keeping `path`'s permissions when it already exists. On any write or rename error, removes the
/// temporary file before returning the error.
fn write_view_file(path: &Path, content: &[u8]) -> std::io::Result<()> {
    write_view_file_with(
        path,
        content,
        #[cfg(test)]
        || true,
    )
}

fn write_view_file_with(
    path: &Path,
    content: &[u8],
    #[cfg(test)] before_rename: impl FnOnce() -> bool,
) -> std::io::Result<()> {
    use std::io::Write;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let pid = std::process::id();
    let existing_perms = match std::fs::metadata(path) {
        Ok(m) if m.is_file() => Some(m.permissions()),
        Ok(_) => None,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let tmp = loop {
        let seq = VIEW_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let candidate = dir.join(format!("{VIEW_TMP_PREFIX}{pid}-{seq}{VIEW_TMP_SUFFIX}"));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(mut f) => {
                if let Some(ref perms) = existing_perms
                    && let Err(e) = f.set_permissions(perms.clone())
                {
                    drop(f);
                    let _ = std::fs::remove_file(&candidate);
                    return Err(e);
                }
                if let Err(e) = f.write_all(content) {
                    drop(f);
                    let _ = std::fs::remove_file(&candidate);
                    return Err(e);
                }
                break candidate;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    };
    #[cfg(test)]
    if !before_rename() {
        return Err(std::io::Error::other("stopped before rename in test"));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Formats a failed `open` invocation, carrying the first non-empty line of stderr as data after
/// the exit status, cut to a short length.
fn open_failed(status: std::process::ExitStatus, stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    match text.lines().map(str::trim).find(|l| !l.is_empty()) {
        Some(line) => format!(
            "open failed, {status}: {}",
            secrets::said_within(line, status::TEXT_CAP)
        ),
        None => format!("open failed, {status}"),
    }
}

/// Writes every page of the view, or with `if_stale` only those that are not current, and
/// returns every page's path, the summary first: the path given first is the page to open. Every
/// link of the summary leads to a page written here. The pages and what tells whether they are
/// current are read in one read of the store, so a page set is of one state of it. Each page is
/// written to a new file in its folder and renamed into place, with the manifest written last.
fn write_view(store: &Path, if_stale: bool) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    write_view_with(
        store,
        if_stale,
        #[cfg(test)]
        &mut |_| true,
    )
}

fn write_view_with(
    store: &Path,
    if_stale: bool,
    #[cfg(test)] hook: &mut dyn FnMut(ViewStop) -> bool,
) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let now = now_secs();
    let folder = home(store);
    clean_view_temps_in(&folder, &pid_dead);
    clean_view_temps_in(&folder.join(view_paths::DETAILS), &pid_dead);
    // Where ids name paths, for `immunity machine` (`known::known_of`).
    let home_folder = user_home().unwrap_or_default();
    let (current, pages, basis, events_basis, until) = store::read(store, |tx| {
        let current = match if_stale {
            true => current_view(tx, store, now)?,
            false => Current::No,
        };
        if let Current::Yes(_) = current {
            return Ok((current, Vec::new(), String::new(), String::new(), None));
        }
        // Taken before the pages are read: a basis also names what is not in the store, the
        // watcher's lock, so the pages hold at least what it names and a watcher that stops
        // meanwhile moves the basis of the next look.
        let (basis, events_basis) = (view_basis(tx, &folder)?, events::basis(tx)?);
        // The pages are drawn from what the commands answer, built here from this one read:
        // `immunity status`, `immunity findings` with each finding a page opens as `immunity
        // finding` gives it, and `immunity rules` of the event level the status rests on.
        let (state, result) = status_read(tx, store, now)?;
        let prepared = finding_answer::Prepared::with_affecting(
            tx,
            &state.found,
            Some(&state.affecting),
            now,
        )?;
        let finding_refs = known::all_finding_refs(&state.found);
        let owned_groups;
        let groups = match &state.groups {
            Some(g) => g.as_slice(),
            None => {
                owned_groups = store::machine_groups(tx)?;
                &owned_groups
            }
        };
        let standing_entities: Vec<String> = state
            .standing
            .iter()
            .map(|s| s.word.entity.clone())
            .collect();
        let known_as = store::live_known_as(tx)?;
        let machine_cache = machine::Cache {
            finding_refs: &finding_refs,
            groups,
            standing: &state.standing,
            standing_entities: &standing_entities,
            known_as: &known_as,
        };
        let level = state.event_level.as_ref();
        // Where every page is written, `immunity vulnerabilities --all` too: a page lists every row.
        let all = !matches!(current, Current::Events(_));
        let answers = view::Answers {
            findings: finding_answer::list_of_with_affecting(
                tx,
                &state.found,
                Some(&state.affecting),
                now,
            )?,
            finding: Box::new(|id| Ok(prepared.of(tx, id)?)),
            rules: rules_answer::rules_answer(level, result.store_id.clone(), true, now),
            statements: owner::statements_with(tx, now, Some(groups), Some(&state.standing))?,
            machine: Box::new(|id, files_anywhere| {
                Ok(machine::answer_with_cache(
                    tx,
                    Some(id),
                    &home_folder,
                    files_anywhere,
                    Some(&machine_cache),
                    now,
                )?
                .ok())
            }),
            vulnerabilities: all
                .then(|| {
                    vulnerability_answer::list_with(
                        Some(tx),
                        true,
                        now,
                        Some(vulnerability_answer::ListCache {
                            affecting: &state.affecting,
                            totals: state.summary.as_ref().map(|s| &s.vulnerabilities),
                            latest: &state.coverage,
                            this_machine: state.this_mac.machine.as_deref(),
                        }),
                    )
                })
                .transpose()?,
        };
        let pages = match current {
            Current::Events(_) => view::event_pages(&result, &answers, now)?,
            _ => view::pages(&result, &answers, now)?,
        };
        // The time until which the headline drawn can stand: the status is fresh until the
        // earlier of its check's start and finish is older than `FRESH_FOR`. One already stale
        // stays so.
        let until = (result.this_mac.as_ref())
            .filter(|m| m.fresh)
            .and_then(|_| {
                let finished = state.this_mac.checked_at?;
                let earlier = state
                    .this_mac
                    .checked_started_at
                    .map_or(finished, |s| s.min(finished));
                Some(earlier + status::FRESH_FOR)
            });
        Ok((current, pages, basis, events_basis, until))
    })?;
    std::fs::create_dir_all(folder.join(view_paths::DETAILS))?;
    // The script goes first: a page of this build is never left beside the script of another,
    // which would draw a watcher's file by other rules. A page of another build beside this
    // script draws nothing from the file.
    if matches!(current, Current::No) {
        write_view_file(
            &folder.join(happens::SCRIPT_FILE),
            happens::SCRIPT.as_bytes(),
        )?;
    }
    let mut written = Vec::new();
    let mut names = Vec::new();
    for (rel, html) in pages {
        let path = std::path::absolute(folder.join(&rel))?;
        write_view_file_with(
            &path,
            html.as_bytes(),
            #[cfg(test)]
            || hook(ViewStop::BeforeRename(written.len())),
        )?;
        written.push(path);
        names.push(rel);
        #[cfg(test)]
        if !hook(ViewStop::AfterPage(written.len() - 1)) {
            return Err(std::io::Error::other("stopped after page in test").into());
        }
    }
    match current {
        Current::Yes(all) => return Ok(all),
        // Only the pages that show the event level were written: the rest stand as they are.
        Current::Events(all) => {
            let made = open::read(&folder.join(view::MADE), open::Reach::Own, open::UNCAPPED)?;
            let mut made: serde_json::Value = serde_json::from_slice(&made)?;
            made["events"] = events_basis.into();
            write_view_file(&folder.join(view::MADE), made.to_string().as_bytes())?;
            return Ok(all);
        }
        Current::No => {}
    }
    // Every page is written: what the previous full write listed and this one did not write
    // goes, by the manifest it left; without one, nothing does.
    let previous = open::read(&folder.join(view::MADE), open::Reach::Own, open::UNCAPPED);
    view::remove_stale(&folder, &previous.unwrap_or_default(), &names);
    // Last, so that pages cut short by a failure are never named as current.
    let made = serde_json::json!({
        "basis": basis,
        "events": events_basis,
        "made_at": now,
        "pages": names,
        "until": until,
    });
    write_view_file(&folder.join(view::MADE), made.to_string().as_bytes())?;
    Ok(written)
}

/// Whether the pages are current, see `current_view`.
enum Current {
    /// Current: every page, the summary first.
    Yes(Vec<PathBuf>),
    /// Current but for what the event level counts: the summary and the rules page are written
    /// again. Every page, the summary first.
    Events(Vec<PathBuf>),
    /// Every page must be written.
    No,
}

/// Whether the pages are current at `now`: every one is there, they are younger than
/// `view::CURRENT_FOR` and than the time their headline could stand until (`until` in
/// `view::MADE`), and their basis has not moved since they were made. When only the
/// event level's basis moved, the pages that show it are written again, not every page. `tx` is
/// a read of `store`.
fn current_view(
    tx: &rusqlite::Connection,
    store: &Path,
    now: i64,
) -> Result<Current, Box<dyn Error>> {
    let folder = home(store);
    let Ok(text) = open::read(&folder.join(view::MADE), open::Reach::Own, open::UNCAPPED) else {
        return Ok(Current::No);
    };
    let made: serde_json::Value = serde_json::from_slice(&text).unwrap_or_default();
    let (Some(basis), Some(at), Some(pages)) = (
        made["basis"].as_str(),
        made["made_at"].as_i64(),
        made["pages"].as_array(),
    ) else {
        return Ok(Current::No);
    };
    // None is what pages made on a stale check have; one that is not a time this build did not
    // write, and the pages are not current.
    let outlived = match &made["until"] {
        serde_json::Value::Null => false,
        until => until.as_i64().is_none_or(|until| until < now),
    };
    if !(at..at + view::CURRENT_FOR).contains(&now) || outlived {
        return Ok(Current::No);
    }
    let mut paths = Vec::new();
    for page in pages {
        let path = std::path::absolute(folder.join(page.as_str().unwrap_or_default()))?;
        if !path.is_file() {
            return Ok(Current::No);
        }
        paths.push(path);
    }
    if view_basis(tx, &folder)? != basis {
        return Ok(Current::No);
    }
    if made["events"].as_str() != Some(events::basis(tx)?.as_str()) {
        return Ok(Current::Events(paths));
    }
    Ok(Current::Yes(paths))
}

/// What the pages rest on that changes without the clock: the journal's latest entry (every
/// change, finding raised or answered, owner's word, run and reading of threat data), what
/// each latest reading covered, the watcher that holds the store and what failed in it, and
/// the program that writes the pages. Equal bases make the same pages, but for the time
/// they were made, the latest sample's counts, and what the event level records, which pages
/// show with their time. What the event level records has a basis of its own,
/// `events::basis`, kept beside this one in `view::MADE`: when only it moved, the pages that
/// show it are written again (`view::event_pages`). Cheap: a lookup by key, the latest readings
/// and a lock.
fn view_basis(conn: &rusqlite::Connection, folder: &Path) -> Result<String, Box<dyn Error>> {
    use rusqlite::OptionalExtension;
    use std::hash::{Hash, Hasher};
    // The latest journal entry but a `matched` one, which says a published rule matched in a
    // reading: what it counts is the event level's and moves `events::basis`, and no page shows
    // the entry itself. A match that raises or reopens a finding writes the finding's own entry
    // in the same transaction, which moves this. Walked from the newest, so a run of `matched`
    // entries is skipped, not the journal scanned.
    let journal: i64 = conn
        .query_row(
            "SELECT seq FROM journal WHERE entry != 'matched' ORDER BY seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0);
    // A reading's time and id are new at every reading; what it covered is not.
    let mut covered = std::collections::hash_map::DefaultHasher::new();
    for l in covered::latest_coverage(conn)? {
        (l.reader, l.scope, l.kind, l.completeness, l.reason, l.cause).hash(&mut covered);
    }
    let watcher = watcher::basis(conn, folder)?;
    let program = std::env::current_exe()?;
    let meta = std::fs::metadata(&program)?;
    Ok(format!(
        "journal {journal}; covered {:016x}; watcher {watcher}; program {} {} {:?}",
        covered.finish(),
        program.display(),
        meta.len(),
        meta.modified()?
    ))
}

/// One server as `immunity servers` lists it.
struct ServerRow {
    name: String,
    others: Vec<String>,
    traces: Vec<&'static str>,
    sweep: String,
    file: String,
    /// The aliases the sweep may use, in the order of the ssh configuration. It visits the
    /// first of them that is not in `skip.txt` when it runs.
    offered: Vec<String>,
    read: bool,
}

/// Where `immunity servers` says a machine known only from its sweep file is known from.
const SWEEP_FILE: &str = "sweep file";

/// What `immunity servers` finds: the servers, the devices that are not servers, the machines
/// the owner set aside, and the sweep to write.
struct Survey {
    dir: PathBuf,
    rows: Vec<ServerRow>,
    /// Other users' devices: the name and what else it is known as.
    theirs: Vec<Vec<String>>,
    /// The owner's other devices: the name, the system the tailnet gives and what else it is
    /// known as.
    own: Vec<Vec<String>>,
    /// Every statement that stands. Those not contradicted are not servers.
    standing: Vec<owner::Standing>,
    /// Whether the statements were read from a store: without one, none was applied.
    stored: bool,
    said: Vec<String>,
    third_party: usize,
    several_names: usize,
    /// Each machine the sweep visits, as its aliases.
    machines: Vec<Vec<String>>,
}

/// What `immunity servers` says when there is no store at the path to read statements from.
const NO_WORD: &str = "No store was found, so no statement about a server was applied.";

/// The owner's statements that stand, from the store; `None` when there is no store.
fn owner_word(store: &Path) -> Result<Option<Vec<owner::Standing>>, Box<dyn Error>> {
    if !store::exists(store)? {
        return Ok(None);
    }
    Ok(Some(store::read(store, |c| Ok(owner::standing(c)?))?))
}

/// Whether the tailnet's name for a system is one the server check cannot read at all.
fn device(platform: Option<&str>) -> bool {
    tailnet::system(platform) == tailnet::System::Device
}

/// Finds the servers this machine knows from local files and the owner's word. Never writes
/// and never runs ssh.
fn survey(args: &ServersArgs) -> Result<Survey, Box<dyn Error>> {
    let dir = home(&args.store).join("sweep");
    let word = owner_word(&args.store)?;
    let stored = word.is_some();
    let standing = word.unwrap_or_default();
    let traces = [
        (
            ssh_config::READER,
            ssh_config::KIND,
            ssh_config::BASIS,
            ssh_config::read(&args.home),
        ),
        (
            known_hosts::READER,
            known_hosts::KIND,
            known_hosts::BASIS,
            known_hosts::read(&args.home),
        ),
        (
            tailnet::READER,
            tailnet::KIND,
            tailnet::BASIS,
            tailnet::read(args.tailscale.as_deref(), &args.home),
        ),
    ];
    let mut known = Vec::new();
    let mut traces_of: BTreeMap<String, Vec<&'static str>> = BTreeMap::new();
    let mut names_of: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    // Entities a trace says are another user's device, and those it says are the owner's
    // own with a system the server check cannot read, with that system.
    let mut someone_elses: BTreeSet<String> = BTreeSet::new();
    let mut own_devices: BTreeMap<String, String> = BTreeMap::new();
    // Aliases in the order of the ssh configuration.
    let mut aliases: Vec<String> = Vec::new();
    let (mut said, mut third_party) = (Vec::new(), 0);
    let mut add = |id: &str, reader: &str, kind: &'static str, basis: &str, value: &str| {
        let list = traces_of.entry(id.to_string()).or_default();
        if !list.contains(&kind) {
            list.push(kind);
        }
        if value.is_empty() {
            return;
        }
        known.push(resolver::Known {
            entity: id.to_string(),
            value: value.to_string(),
            basis: basis.to_string(),
            reader: reader.to_string(),
        });
        names_of
            .entry(id.to_string())
            .or_default()
            .insert(value.to_string());
    };
    for (reader, kind, basis, found) in &traces {
        match found {
            traces::Found::Absent(note) => said.push(format!("{kind}: nothing to read, {note}")),
            traces::Found::Failed(reason, _) => said.push(trace_failed(kind, reason)),
            traces::Found::Off(why) => said.push(format!("{kind}: not read, {why}")),
            traces::Found::Guarded(folder) => said.push(format!(
                "{kind}: not read, it leads into {}, which macOS asks permission for",
                escaped::whole(&guarded::shown(folder, &args.home))
            )),
            traces::Found::Read(seen) => {
                let n = seen.hosts.len() as i64;
                let mut line = if *kind == tailnet::KIND {
                    format!("{kind}: {}", figures::counted(n, "peer", "peers"))
                } else {
                    format!("{kind}: {}", figures::counted(n, "server", "servers"))
                };
                let relation = |r: &'static str| {
                    seen.hosts
                        .iter()
                        .filter(move |h| h.relation.map(|x| x.0) == Some(r))
                };
                let theirs = relation(tailnet::OTHER_USER).count();
                if theirs > 0 {
                    line.push_str(&format!(", {theirs} of them other users' devices"));
                }
                let own = relation(tailnet::OWN)
                    .filter(|h| device(h.platform.as_ref().map(|p| p.0.as_str())))
                    .count();
                if own > 0 {
                    line.push_str(&format!(
                        ", {} of them phones, tablets or computers of yours",
                        own
                    ));
                }
                if *kind == tailnet::KIND {
                    let no_system = seen.hosts.iter().filter(|h| h.platform.is_none()).count();
                    if no_system > 0 {
                        line.push_str(&format!(
                            ", {no_system} whose system the tailnet does not give"
                        ));
                    }
                }
                if let Some(partial) = &seen.partial {
                    line.push_str(&format!(", {}", secrets::said(partial)));
                }
                if seen.third_party > 0 {
                    line.push_str(&format!(", {} left out as code hosting", seen.third_party));
                }
                said.push(line);
                third_party += seen.third_party;
                for host in &seen.hosts {
                    let id = format!("machine:{}", host.name);
                    match (host.relation.map(|r| r.0), &host.platform) {
                        (Some(tailnet::OTHER_USER), _) => {
                            someone_elses.insert(id.clone());
                        }
                        (Some(tailnet::OWN), Some((p, _))) if device(Some(p)) => {
                            own_devices.insert(id.clone(), p.clone());
                        }
                        _ => {}
                    }
                    add(&id, reader, kind, basis, "");
                    for (value, _) in &host.known_as {
                        add(&id, reader, kind, basis, value);
                    }
                    if *kind == ssh_config::KIND {
                        aliases.push(host.name.clone());
                    }
                }
            }
        }
    }
    // Servers the sweep has read, each under the name of its file, with the names and
    // addresses it gives itself: the same machines `immunity run` knows from these files.
    if dir.is_dir() {
        match servers::inputs(&dir) {
            Err(e) => said.push(format!(
                "{SWEEP_FILE}s: could not be read, {}",
                secrets::said(&e)
            )),
            Ok(inputs) => {
                said.push(format!(
                    "{SWEEP_FILE}s: {}",
                    figures::counted(inputs.len() as i64, "server", "servers")
                ));
                for input in inputs {
                    let id = format!("machine:{}", input.name);
                    add(&id, servers::READER, SWEEP_FILE, servers::BASIS, "");
                    let raw = input.file.as_ref().and_then(|f| f.raw.as_deref());
                    let text = String::from_utf8_lossy(raw.unwrap_or_default());
                    for o in servers::readings(&id, &text, "") {
                        for s in o.statements.iter().filter(|s| s.predicate == "known_as") {
                            add(&id, servers::READER, SWEEP_FILE, servers::BASIS, &s.object);
                        }
                    }
                }
            }
        }
    }
    let pairs: Vec<(String, String)> = resolver::links(&known)
        .into_iter()
        .map(|l| (l.a, l.b))
        .collect();
    // The owner's word covers a machine under every name: a group that holds any entity of
    // the machine the statement names. One that is not contradicted is set aside.
    let word_of = |group: &[String]| standing.iter().find(|s| group.iter().any(|m| s.covers(m)));
    let set_aside = |group: &Vec<String>| word_of(group).is_some_and(|s| s.seen.is_none());
    // Another user's device known from the tailnet alone is not a server. Known from any
    // other trace as well, it is one the owner uses as a server. `beyond.rs` tells them
    // apart the same way from the store.
    // The owner's own device whose system the server check cannot read is not a server
    // either, on the same condition.
    let tailnet_only = |m: &String| traces_of.get(m).is_some_and(|t| *t == [tailnet::KIND]);
    let (devices, groups): (Vec<Vec<String>>, Vec<Vec<String>>) =
        resolver::groups(traces_of.keys().cloned(), &pairs)
            .into_iter()
            .filter(|g| !set_aside(g))
            .partition(|g| {
                g.iter()
                    .all(|m| someone_elses.contains(m) && tailnet_only(m))
            });
    let (own, groups): (Vec<Vec<String>>, Vec<Vec<String>>) = groups.into_iter().partition(|g| {
        g.iter()
            .all(|m| own_devices.contains_key(m) && tailnet_only(m))
    });
    let skip = sweep::skip_list(&dir);

    let mut rows = Vec::new();
    for group in &groups {
        let members: Vec<&str> = group
            .iter()
            .map(|m| m.strip_prefix("machine:").unwrap_or(m))
            .collect();
        let with_alias: Vec<&str> = aliases
            .iter()
            .map(String::as_str)
            .filter(|a| members.contains(a))
            .collect();
        // A machine seen alive after the owner's word is a server again, and still not
        // visited: the owner said it is not theirs to visit.
        let word = word_of(group);
        let offered: Vec<String> = with_alias
            .iter()
            .filter(|a| word.is_none() && sweep::not_offered(a, &skip).is_none())
            .map(|a| a.to_string())
            .collect();
        let sweep = if let Some(w) = word {
            format!(
                "not offered: {}; seen alive after it: {}",
                w.summary(),
                escaped::whole(&w.contradiction().unwrap_or_default())
            )
        } else if let Some(first) = offered.first() {
            let rest: Vec<String> = with_alias
                .iter()
                .filter(|a| *a != first)
                .map(|a| match sweep::not_offered(a, &skip) {
                    Some(why) => format!("{} ({why})", escaped::whole(a)),
                    None => escaped::whole(a),
                })
                .collect();
            // The alias visited is the server's name in the row, so it is not said again.
            let mut sweep = "visited".to_string();
            if !rest.is_empty() {
                sweep.push_str(&format!("; not again as {}", rest.join(", ")));
            }
            sweep
        } else if let Some(alias) = with_alias.first() {
            format!(
                "not offered: {}",
                sweep::not_offered(alias, &skip).unwrap_or("")
            )
        } else {
            "not offered: no ssh alias".to_string()
        };
        let name = offered
            .first()
            .map(String::as_str)
            .or(with_alias.first().copied())
            .unwrap_or(members[0])
            .to_string();
        let mut others: BTreeSet<String> = group
            .iter()
            .flat_map(|m| names_of.get(m).into_iter().flatten().cloned())
            .collect();
        others.extend(members.iter().map(|m| m.to_string()));
        others.remove(&name);
        let mut traces: Vec<&'static str> = Vec::new();
        for m in group {
            for t in traces_of.get(m).into_iter().flatten() {
                if !traces.contains(t) {
                    traces.push(t);
                }
            }
        }
        let (file, read) = last_file(&dir, &members);
        rows.push(ServerRow {
            name,
            others: others.into_iter().collect(),
            traces,
            sweep,
            file,
            offered,
            read,
        });
    }
    rows.sort_by(|a, b| a.name.cmp(&b.name));

    // Groups come sorted by their first member, which names the device.
    let theirs: Vec<Vec<String>> = devices
        .iter()
        .map(|group| {
            let name = group[0].strip_prefix("machine:").unwrap_or(&group[0]);
            let mut others: BTreeSet<&String> = group
                .iter()
                .flat_map(|m| names_of.get(m).into_iter().flatten())
                .collect();
            others.retain(|o| *o != name);
            let others: Vec<&str> = others.into_iter().map(String::as_str).collect();
            vec![name.to_string(), others.join(", ")]
        })
        .collect();
    let own: Vec<Vec<String>> = own
        .iter()
        .map(|group| {
            let name = group[0].strip_prefix("machine:").unwrap_or(&group[0]);
            let system = own_devices.get(&group[0]).cloned().unwrap_or_default();
            let mut others: BTreeSet<&String> = group
                .iter()
                .flat_map(|m| names_of.get(m).into_iter().flatten())
                .collect();
            others.retain(|o| *o != name);
            let others: Vec<&str> = others.into_iter().map(String::as_str).collect();
            vec![name.to_string(), system, others.join(", ")]
        })
        .collect();
    let machines: Vec<Vec<String>> = rows
        .iter()
        .filter(|r| !r.offered.is_empty())
        .map(|r| r.offered.clone())
        .collect();
    let several_names = groups.iter().filter(|g| g.len() > 1).count();
    Ok(Survey {
        dir,
        rows,
        theirs,
        own,
        standing,
        stored,
        said,
        third_party,
        several_names,
        machines,
    })
}

/// Prints the servers this machine knows, and writes the probe and the sweep script next
/// to the store. Reads local files and the store; never writes to the store and never runs
/// ssh.
fn servers_cmd(args: &ServersArgs) -> Result<(), Box<dyn Error>> {
    // With the lock held by another, what stands on disk is left as it is and never offered to
    // run: a statement that could neither write it again nor remove it leaves it older than the
    // store. The servers are listed either way.
    let (s, written) = write_sweep(args)?;
    let (offered, rest): (Vec<&ServerRow>, Vec<&ServerRow>) =
        s.rows.iter().partition(|r| !r.offered.is_empty());
    // The sweep and the last file are put together with names and cut reasons already shown
    // (`survey`, `last_file`); a name alone is shown here.
    let listed = |rows: &[&ServerRow]| -> Vec<lists::Server> {
        rows.iter()
            .map(|r| lists::Server {
                name: escaped::whole(&r.name),
                known_from: r.traces.join(", "),
                sweep: r.sweep.clone(),
                last_file: r.file.clone(),
                others: escaped::whole(&r.others.join(", ")),
            })
            .collect()
    };
    let shown = lists::Servers {
        offered: listed(&offered),
        rest: listed(&rest),
        set_aside: s
            .standing
            .iter()
            .filter(|w| w.seen.is_none())
            .map(|w| lists::SetAside {
                machine: escaped::whole(w.name()),
                said: w.word.said.clone(),
                at: w.word.made_at,
                reason: w.word.reason.said(),
                others: escaped::whole(&w.names[1..].join(", ")),
            })
            .collect(),
        own: names(&s.own)
            .into_iter()
            .map(|r| [r[0].clone(), r[1].clone(), r[2].clone()])
            .collect(),
        theirs: names(&s.theirs)
            .into_iter()
            .map(|r| [r[0].clone(), r[1].clone()])
            .collect(),
        said: s.said.clone(),
        summary: format!(
            "{} known, {} of them under several names, {} offered for the sweep, {} left out as code hosting, {} as your other devices, {} as other users' devices, {} known and never read.",
            figures::counted(s.rows.len() as i64, "server", "servers"),
            s.several_names,
            offered.len(),
            s.third_party,
            s.own.len(),
            s.theirs.len(),
            s.rows.iter().filter(|r| !r.read).count()
        ),
        // With no store at the path, a wrong `--store` would leave the statements out in silence.
        owner_word: if s.stored {
            word_line(&s.standing)
        } else {
            Some(NO_WORD.to_string())
        },
        spare: s.machines.iter().map(|m| m.len() as u64 - 1).sum(),
        never_read: s.rows.iter().filter(|r| !r.read).count() as u64,
        folder: escaped::whole(&s.dir.display().to_string()),
        // A script not written now is not offered to run (`lists::servers`).
        not_written: (!written).then(|| SWEEP_HELD.to_string()),
        // The script's path as the shell reads it back, or where it is when that cannot be shown.
        sweep_command: format!(
            "sh {}",
            s.dir
                .join("sweep.sh")
                .to_str()
                .and_then(text::shell_word)
                .unwrap_or_else(|| "<folder>/sweep.sh".to_string())
        ),
    };
    print!("{}", lists::servers(&shown, &screen::Screen::of_stdout()));
    Ok(())
}

/// Rows of names alone, as every surface shows a name: a backslash written `\u{5c}`, so none
/// reads as a mark (`escaped::whole`).
fn names(rows: &[Vec<String>]) -> Vec<Vec<String>> {
    rows.iter()
        .map(|row| row.iter().map(|cell| escaped::whole(cell)).collect())
        .collect()
}

/// How many machines the owner set aside, and which of them were seen alive after it.
fn word_line(standing: &[owner::Standing]) -> Option<String> {
    if standing.is_empty() {
        return None;
    }
    let seen: Vec<&str> = standing
        .iter()
        .filter(|s| s.seen.is_some())
        .map(|s| s.name())
        .collect();
    let mut line = format!(
        "The owner's word: {} retired or disowned",
        figures::counted(standing.len() as i64, "machine", "machines")
    );
    if !seen.is_empty() {
        line.push_str(&format!(
            "; seen alive after it and counted again: {}",
            seen.join(", ")
        ));
    }
    line.push('.');
    Some(line)
}

/// Makes or withdraws a statement, or lists those that stand: the contract's `StatementMade` or
/// `Statements`, in the form asked. A refusal and a failure are its `Failure`.
fn owner_cmd(args: &OwnerArgs) -> ExitCode {
    use contract::{v1, value_of};
    // A refusal's message is the core's own words; what was asked, which may hold a secret, is
    // its `detail_text`, cut in every form.
    let refused = outcome::error;
    let failed = |e: &(dyn Error + 'static)| {
        let o = outcome::of(e);
        command_output::fail(
            "owner",
            args.form,
            o.error("owner", "immunity owner --json"),
            o.exit(),
        )
    };
    let store_path = &args.servers.store;
    match store::exists(store_path) {
        Ok(true) => {}
        Ok(false) => {
            // A code and a detail of its own, the path alone, with the outcome every command gives.
            let mut error = outcome::error(
                "no_store",
                "there is no store at the path given; `immunity run` makes it",
                "immunity run --json",
                &store_path.display().to_string(),
            );
            error.outcome = Some(Code::NoStore.literal().to_string());
            return command_output::fail("owner", args.form, error, EXIT_STORE);
        }
        Err(o) => return failed(&o),
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let at = now.as_secs() as i64;
    let Some((name, act)) = &args.act else {
        let m = match store::read(store_path, |c| Ok(owner::statements(c, at)?)) {
            Ok(m) => m,
            Err(e) => return failed(&e),
        };
        return command_output::print("owner", args.form, &m, |m| {
            lists::statements(m, &screen::Screen::of_stdout())
        });
    };
    let run_id = format!("owner-{}-{:09}", now.as_secs(), now.subsec_nanos());
    // A short write, as every command that writes a little writes. A refusal is decided before
    // anything is written.
    let made = store::write(store_path, store::LOCK_WAIT, store::open, |tx| {
        let (entity, machine) = match owner::find(tx, name)? {
            owner::Found::One(entity, machine) => (entity, machine),
            owner::Found::Unknown => {
                return Ok(Err(refused(
                    "unknown_machine",
                    "the store knows no machine by the name asked; nothing was said",
                    "immunity servers lists the machines the store knows",
                    name,
                )));
            }
            owner::Found::Several(groups) => {
                let list: Vec<String> = groups
                    .iter()
                    .map(|g| {
                        let names: Vec<&str> = g.iter().map(|m| owner::bare(m)).collect();
                        names.join(" = ")
                    })
                    .collect();
                return Ok(Err(refused(
                    "several_machines",
                    "the name asked fits several machines that are not known to be one; name one of them; nothing was said",
                    "immunity owner <full machine id> retired --reason <text>",
                    &format!("{name} fits: {}", list.join("; ")),
                )));
            }
        };
        let mut m = v1::StatementMade {
            format: 1,
            answered_at: at,
            store_id: store::id(tx).ok(),
            machine_text: escaped::whole(owner::bare(&entity)),
            names_text: machine
                .iter()
                .map(|n| escaped::whole(owner::bare(n)))
                .collect(),
            via: value_of::<v1::Via>(args.via.literal()),
            ..Default::default()
        };
        m.done = Some(match act {
            Act::Say(said, reason) => {
                let (replaced, reason) =
                    owner::say(tx, &entity, &machine, said, reason, args.via, at, &run_id)?;
                v1::statement_made::Done::Said(v1::Said {
                    said: said.to_string(),
                    at,
                    reason_text: reason.said(),
                    reason_cuts: secrets::reason_cuts(&reason),
                    replaced: replaced as u64,
                })
            }
            Act::Withdraw => {
                let withdrawn = owner::withdraw(tx, &machine, args.via, at, &run_id)?;
                if withdrawn.is_empty() {
                    return Ok(Err(refused(
                        "no_statement",
                        "no statement stands about the machine asked; nothing was withdrawn",
                        "immunity owner --json lists the statements that stand",
                        name,
                    )));
                }
                v1::statement_made::Done::Withdrawn(v1::Withdrawn {
                    statements: withdrawn
                        .iter()
                        .map(|(e, said)| v1::WithdrawnStatement {
                            machine_text: escaped::whole(owner::bare(e)),
                            said: said.clone(),
                        })
                        .collect(),
                })
            }
        });
        Ok::<_, Box<dyn Error>>(Ok(m))
    });
    let mut m = match made {
        Ok(Ok(m)) => m,
        Ok(Err(error)) => return command_output::fail("owner", args.form, error, EXIT_USAGE),
        Err(e) => return failed(&*e),
    };
    m.sweep = Some(match rewrite_sweep(&args.servers) {
        Ok(n) => v1::SweepWritten {
            servers: Some(n as u64),
            problem_text: None,
        },
        Err(e) => v1::SweepWritten {
            servers: None,
            // What the failure said was cut where it was put together (`rewrite_sweep`).
            problem_text: Some(format!("the owner's word was kept, but {e}")),
        },
    });
    // The word is kept either way; a sweep script that could not be written again is a failure
    // a person is told on stderr as well, after what was done.
    let problem = m.sweep.as_ref().and_then(|s| s.problem_text.clone());
    let exit = command_output::print("owner", args.form, &m, |m| {
        lists::statement_made(m, &screen::Screen::of_stdout())
    });
    if let Some(problem) = problem.filter(|_| args.form == answer::Form::Text) {
        eprintln!("immunity: {problem}");
        return ExitCode::FAILURE;
    }
    exit
}

/// Why the sweep script was not written: the run lock was not had.
const SWEEP_HELD: &str = "another check or command holds the store";

/// Finds the servers and writes the probe and the sweep script, the one way every writer of the
/// script writes it: under the run lock, which every statement about a machine is committed under
/// too. Of `immunity servers` and `immunity owner` side by side, or of two `immunity owner`, the
/// script written last was then put together after every statement committed before it, and
/// never visits a machine one of them set aside. While another check or command holds the store
/// nothing is written, and the survey is returned with `false`: each writer decides what to do
/// about the script on disk. The lock is on the store's folder, which is made first, as writing
/// the script would make it.
fn write_sweep(args: &ServersArgs) -> Result<(Survey, bool), Box<dyn Error>> {
    let folder = home(&args.store);
    std::fs::create_dir_all(&folder)?;
    let lock = store::lock_run_waiting(&args.store, store::LOCK_WAIT)?;
    let s = survey(args)?;
    if lock.is_some() {
        sweep::write(&s.dir, &s.machines)?;
    }
    Ok((s, lock.is_some()))
}

/// Writes the sweep script again after the owner's word changed (`write_sweep`), so that no
/// script on disk visits a machine the owner set aside. A script that cannot be written again,
/// the run lock held by another included, is removed: the statement may have just set aside a
/// machine it visits. Returns how many servers it visits. A failure's words are shown as they
/// are: what the failure repeats is cut in them, and the path written as the contract writes a
/// name.
fn rewrite_sweep(args: &ServersArgs) -> Result<usize, Box<dyn Error>> {
    let written = write_sweep(args).and_then(|(s, written)| match written {
        true => Ok(s.machines.len()),
        false => Err(SWEEP_HELD.into()),
    });
    written.map_err(|e| {
        let script = home(&args.store).join("sweep").join("sweep.sh");
        let _ = std::fs::remove_file(&script);
        let left = if script.exists() {
            format!(
                "delete {} before you run it",
                escaped::whole(&script.display().to_string())
            )
        } else {
            "no sweep script is left; run `immunity servers`".to_string()
        };
        format!(
            "the sweep script could not be written again ({}); {left}",
            secrets::said(&e.to_string())
        )
        .into()
    })
}

/// The sweep file of a server under any of its names: when it was taken, or that it is
/// incomplete, and when and why its latest visit failed. And whether it was read.
fn last_file(dir: &Path, names: &[&str]) -> (String, bool) {
    let (said, read) = last_reading(dir, names);
    match names.iter().find_map(|n| servers::failure(dir, n)) {
        Some(f) => (
            format!("{said}; {}", sweep::failed_visit(f.at, &f.reason)),
            read,
        ),
        None => (said, read),
    }
}

fn last_reading(dir: &Path, names: &[&str]) -> (String, bool) {
    let mut seen = None;
    for name in names {
        let path = dir.join(format!("{name}.txt"));
        let Ok(bytes) = open::read(&path, open::Reach::Own, open::UNCAPPED) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        if !text.lines().any(|l| l.trim() == "##end") {
            seen.get_or_insert(("incomplete".to_string(), false));
            continue;
        }
        let at = servers::taken_at(&text).or_else(|| {
            let modified = std::fs::metadata(&path).and_then(|m| m.modified()).ok()?;
            Some(modified.duration_since(UNIX_EPOCH).ok()?.as_secs() as i64)
        });
        return (
            format!(
                "read, taken {}",
                at.map_or("at an unknown time".to_string(), figures::utc)
            ),
            true,
        );
    }
    seen.unwrap_or(("never read".to_string(), false))
}

/// The run lock for a full check, waiting up to `wait` for a reading or a command that holds the
/// store. The check holds the downloads, so whoever still holds the lock after the wait is a
/// reading or a command: the skip `run_lock_held`, asked again soon.
fn take_store(store: &Path, wait: std::time::Duration) -> Result<std::fs::File, Box<dyn Error>> {
    Ok(store::lock_run_waiting(store, wait)?.ok_or(Outcome::new(Code::RunLockHeld, ""))?)
}

/// Checks that `tx`'s store still holds `expected` as its `store_id` (when given) and returns its
/// `store_id`. Refuses with `Code::Moved` when another store stands at the path, so a check writes
/// neither `run_started` nor downloads fetched against an earlier store into a replacement store.
fn same_store(tx: &rusqlite::Transaction, expected: Option<&str>) -> Result<String, Outcome> {
    let actual = store::id(tx).map_err(Outcome::from)?;
    if let Some(expected) = expected
        && actual != expected
    {
        return Err(Outcome::new(
            Code::Moved,
            "the store was replaced while the check ran; run the check again",
        ));
    }
    Ok(actual)
}

/// Verifies `expected` (when the store existed at first open) and records `run_started` in the
/// same transaction, returning the store's id.
fn start_run(
    tx: &rusqlite::Transaction,
    expected: Option<&str>,
    at: i64,
    run_id: &str,
) -> Result<String, Box<dyn Error>> {
    let id = same_store(tx, expected)?;
    store::journal_note(tx, at, run_id, "run_started", "")?;
    Ok(id)
}

/// Runs every reader and commits the run.
fn run(args: &Args) -> Result<(), Box<dyn Error>> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    let at = now.as_secs() as i64;
    let run_id = format!("{}-{:09}", now.as_secs(), now.subsec_nanos());

    // Raw input is kept next to the store so that the store can be rebuilt from it.
    let home = home(&args.store);
    store_folder(&home)?;
    // The vulnerability data and the threat catalogue are asked for before the run lock is
    // taken, so that a download of minutes holds up no watcher's reading and no status. What
    // is asked comes from the feeds' own readings only, read first from the store opened to
    // read. A second run stops here, at the lock on the downloads, and writes nothing.
    // A store this build cannot use is refused before anything is written next to it.
    let (read_only, opened_id) = match store::exists(&args.store)? {
        true => {
            let conn = store::open_read_only(&args.store)?;
            let id = store::id(&conn)?;
            (Some(conn), Some(id))
        }
        false => (None, None),
    };
    let _fetching = osv::lock_fetch(&home)
        .map_err(|e| format!("cannot write in the store's folder {}: {e}", home.display()))?
        .ok_or(Outcome::new(Code::CheckRunning, ""))?;
    let mut check = osv::lock_check(&home, &run_id)?;
    // The check has started, downloads and all: its start is written now, under the run lock
    // for that write alone, so that a status says from the first minute when it started.
    let started_id = store::write(&args.store, store::CHECK_WAIT, store::open_or_make, |tx| {
        start_run(tx, opened_id.as_deref(), at, &run_id)
    })?;
    check.stage(CheckStage::Downloading, now_secs());
    let mut feeds = get_feeds(read_only.as_ref(), args, &home, at)?;
    let catalogue = get_catalogue(read_only.as_ref(), args)?;
    drop(read_only);
    osv::prepare_all(
        &mut feeds,
        &args.store,
        &home,
        osv::PREPARE_BUDGET,
        #[cfg(debug_assertions)]
        args.test_gate.as_ref(),
    )?;
    check.stage(CheckStage::Packages, now_secs());
    let gathered = gather(args)?;
    #[cfg(debug_assertions)]
    if let Some(gate) = &args.test_gate {
        gate.wait("after-gather")?;
    }
    // Held until the run returns. Whoever holds it now is a reading or a command, waited out.
    let _lock = take_store(&args.store, store::CHECK_WAIT)?;
    check.hold_store();
    let mut conn = store::open(&args.store)?;

    let tx = conn.transaction()?;
    same_store(&tx, Some(&started_id))?;
    // The store keeps this Mac's id; its name now is kept beside it.
    let machine = store::this_mac(&tx, &args.machine)?;
    store::put_entity(&tx, &machine)?;
    let mut run = Run {
        tx: &tx,
        home: &home,
        run_id: &run_id,
        at,
        machine: &machine,
        notes: Vec::new(),
        readers: 0,
        settle: Settle::default(),
    };
    apply_brew(&mut run, args, gathered.brew)?;
    let servers = args.servers_input.clone();
    read_servers(&mut run, servers.as_deref())?;
    check.stage(CheckStage::Projects, now_secs());
    // Where the walk starts, made real once: the walk and whether the run is a full check
    // (`narrowed`) both rest on it.
    let start = checkouts::start(args.checkouts_root.as_deref(), &args.home);
    let (walked, walk_failure, not_told) = read_checkouts(&mut run, args, &start)?;
    let from_agents = read_agent_folders(
        &mut run,
        args,
        agent_folders::LOOK_LIMIT,
        gathered.agent_folders,
    )?;
    let any_checkouts = walked.is_some() || !from_agents.is_empty();
    // One checkout found by both readers is read once.
    let mut found = walked.unwrap_or_default();
    let known: BTreeSet<String> = found.iter().map(|c| c.rel.clone()).collect();
    found.extend(from_agents.into_iter().filter(|c| !known.contains(&c.rel)));
    check.stage(CheckStage::Lockfiles, now_secs());
    let used_walks = if any_checkouts {
        read_lockfiles(&mut run, args, &found, gathered.lockfiles)?
    } else {
        BTreeMap::new()
    };
    check.stage(CheckStage::Places, now_secs());
    let parsed = &mut git_hooks::Parsed::default();
    let (mut watched, mut opened) =
        watch_places(&mut run, args, &found, None, walk_failure, parsed)?;
    // What was set aside as no longer read, by this run or by a watcher since the last run's
    // line, is said once, here: a watcher's own line is not where a person is told.
    let set_aside = lifecycle::set_aside(run.tx, run.run_id, Some(watched::READER))?;
    if set_aside > 0 {
        run.notes.push(format!(
            "No longer read by this version: what no row of its table of autorun points \
             names, {} set aside and not counted as removed.",
            figures::counted(set_aside as i64, "fact", "facts")
        ));
    }
    read_other_autoruns(&mut run, &args.home, &found, walk_failure)?;
    check.stage(CheckStage::Software, now_secs());
    let mut changed = read_integrity(&mut run, args)?;
    changed.extend(read_indicators(
        &mut run,
        args,
        &found,
        walk_failure,
        &not_told,
        &used_walks,
    )?);
    opened += findings::detect(run.tx, run.run_id, run.at, &changed)?;
    check.stage(CheckStage::Events, now_secs());
    opened += read_events(&mut run, args)?;
    read_traces(&mut run, args)?;
    opened += settled(&mut run, &mut watched)?;
    check.stage(CheckStage::Saving, now_secs());
    resolve(&mut run)?;
    read_threats(&run, catalogue)?;
    read_feeds(&run, args, feeds)?;
    opened += match_dependencies(&run)?;
    // A mark that ended is judged after the last matcher: one on a package that left in this
    // check opens now, as a read of the finding says it is (`findings::detect`).
    findings::detect(run.tx, run.run_id, run.at, &[])?;
    let narrowed = narrowed(&start);
    if let Some(what) = &narrowed {
        run.notes
            .push(format!("Not a full check: {}.", escaped::whole(what)));
    }

    // What the line counts is read back from what the run wrote, by the code `immunity status`
    // reads it with after the run.
    let mark = store::RunMark {
        id: run_id.clone(),
        started_at: at,
        finished_at: None,
    };
    // The data is judged current or not at one time for the whole line, as an answer judges it.
    let judged = now_secs();
    let latest = covered::latest_coverage(&tx)?;
    let groups = store::machine_groups(&tx)?;
    let standing = owner::standing_with(&tx, Some(&groups), None)?;
    let presence_only = watched::presence_only_by_kind(&tx)?;
    let lacks = covered::lacks_of(&tx, &latest)?;
    let affecting = vulnerabilities::affecting(&tx)?;
    let summary = status::summary_with(
        &tx,
        mark,
        &home,
        judged,
        status::SummaryCache {
            latest: &latest,
            groups: &groups,
            standing: &standing,
            presence_only: &presence_only,
            lacks: &lacks,
            affecting: &affecting,
        },
    )?;
    // What needs a look is counted by the code `immunity status` counts it with, at the run's time.
    let problems = status::problems(&tx, &latest)?;
    let needs = findings::needs(&tx, at)?;
    // What is not covered is one clause, never a count of things to look at, with the event level
    // as `immunity status` serves it.
    let failed = watcher::failures(&tx, &watcher::Lock::read(&home))?;
    let level = events::served(&tx, watcher::events_failed(&failed), at)?;
    let catalogue = summary.catalogue.as_ref();
    let not_covered = covered::not_covered_at_with(
        &tx,
        &latest,
        &problems,
        catalogue,
        level.as_ref(),
        judged,
        covered::NotCoveredCache {
            lacks: Some(&lacks),
            vulnerabilities: Some(&summary.vulnerabilities),
            ..Default::default()
        },
    )?;
    let mut said = needs_sentence(needs.items.len(), opened);
    if let Some(clause) = covered::clause(&not_covered) {
        said.push(' ');
        said.push_str(&clause);
    }
    let line = report(run.readers, &run.notes, &summary, &said);
    store::journal_note(&tx, at, &run_id, "report", &line)?;
    if let Some(what) = &narrowed {
        store::journal_note(&tx, at, &run_id, "run_narrowed", what)?;
    }
    // The time the run finished, so that its start and its end are both in the journal.
    store::journal_note(&tx, now_secs(), &run_id, "run_finished", "")?;
    tx.commit()?;
    // The readings no page or answer asks for one by one any more are folded, under the run
    // lock still held; what the run did is committed, whatever comes of that.
    store::tidy(&conn);
    #[cfg(debug_assertions)]
    if let Some(gate) = &args.test_gate {
        gate.write_counts();
    }
    Ok(())
}

/// What a run was told not to read of what a full check reads, `None` for a full check
/// (`store::FULL_CHECKS`). A checkouts root other than the home folder, made real, leaves the
/// rest of the home folder's projects unlooked for, and what the store knew outside it is kept
/// unread. Every other root and input stands in for a source whole, as an invented home does,
/// and its reader reads all of it.
fn narrowed(start: &checkouts::Start) -> Option<String> {
    (start.root != start.real_home).then(|| {
        format!(
            "projects were looked for only in {}, not in the whole home folder",
            start.root.display()
        )
    })
}

/// One run in progress: where it writes and what it has seen so far.
struct Run<'a> {
    tx: &'a rusqlite::Transaction<'a>,
    home: &'a Path,
    run_id: &'a str,
    at: i64,
    /// This machine's id.
    machine: &'a str,
    /// Sentences for the end of the report line: inputs that were not there.
    notes: Vec<String>,
    /// Readers that had input to read.
    readers: usize,
    /// What the run decides once, after its last reader.
    settle: Settle,
}

/// Every difference a reading made with its verdict, and what it held back (`Run::apply_judged`).
type Judged = (Vec<(Event, Verdict)>, Vec<lifecycle::Held>);

/// What a run decides once, after its last reader (`Run::settle`), kept in memory for that run
/// alone: whether a thing a reading no longer places is gone, with what was read inside it.
#[derive(Default)]
struct Settle {
    /// What the watched places reader placed when the run began, as subject and the kind of
    /// the reading (`lifecycle::placements`).
    at_start: BTreeSet<[String; 2]>,
    /// Each thing whose `located_on` a reading retracted, with that reading's reader, scope and
    /// kind.
    candidates: Vec<([String; 3], String)>,
    /// Each `watched_as` a reading retracted, with that reading: journaled once it is known
    /// whether a reading of its kind still places it.
    departures: Vec<([String; 3], Event)>,
}

impl Run<'_> {
    /// Writes one reading's statements and coverage and moves it through the lifecycle.
    fn apply(
        &mut self,
        r: &Reading,
        basis: &str,
        completeness: &str,
        reason: Option<&str>,
        gap: &Gap,
        statements: &[Statement],
    ) -> rusqlite::Result<()> {
        let with_basis: Vec<(&str, &Statement)> = statements.iter().map(|s| (basis, s)).collect();
        self.apply_each(r, completeness, reason, gap, &with_basis)
    }

    /// The same, for statements that each have their own basis.
    fn apply_each(
        &mut self,
        r: &Reading,
        completeness: &str,
        reason: Option<&str>,
        gap: &Gap,
        statements: &[(&str, &Statement)],
    ) -> rusqlite::Result<()> {
        let reading = Applied {
            completeness,
            reason,
            gap,
            compared: completeness,
        };
        self.apply_judged(r, &reading, statements, &|_| true, &mut |_| {
            Ok(Verdict::Change)
        })?;
        Ok(())
    }

    /// The same, for a reading of where checkouts are: a checkout found is judged as
    /// `baseline::found_checkout` says, and one that is gone is a change.
    fn apply_found(
        &mut self,
        r: &Reading,
        basis: &str,
        reading: &Applied,
        statements: &[Statement],
    ) -> rusqlite::Result<()> {
        let with_basis: Vec<(&str, &Statement)> = statements.iter().map(|s| (basis, s)).collect();
        let (tx, run_id) = (self.tx, r.run_id);
        let prefix = format!("checkout:{}/", self.machine);
        self.apply_judged(r, reading, &with_basis, &|_| true, &mut |e| match (
            e.kind,
            e.subject.strip_prefix(&prefix),
        ) {
            ("added", Some(rel)) => baseline::found_checkout(tx, run_id, rel),
            _ => Ok(Verdict::Change),
        })?;
        Ok(())
    }

    /// The same, judging each difference before it is journaled (`baseline.rs`): one that is
    /// not a change is journaled as a first reading. What was there and `may_go` says the
    /// reading does not cover is held back as it was. Returns every difference with its
    /// verdict, and what was held back.
    fn apply_judged(
        &mut self,
        r: &Reading,
        a: &Applied,
        statements: &[(&str, &Statement)],
        may_go: &dyn Fn(&str) -> bool,
        judge: &mut dyn FnMut(&Event) -> rusqlite::Result<Verdict>,
    ) -> rusqlite::Result<Judged> {
        self.apply_noted(r, a, statements, may_go, judge, &|_| None)
    }

    /// As `apply_judged`, with an optional journal note (`note_for`) for a difference judged as a
    /// change (`Verdict::Change`).
    fn apply_noted(
        &mut self,
        r: &Reading,
        a: &Applied,
        statements: &[(&str, &Statement)],
        may_go: &dyn Fn(&str) -> bool,
        judge: &mut dyn FnMut(&Event) -> rusqlite::Result<Verdict>,
        note_for: &dyn Fn(&Event) -> Option<&'static str>,
    ) -> rusqlite::Result<Judged> {
        if a.compared != "none" {
            for (basis, s) in statements {
                store::put_draft(self.tx, r, basis, s)?;
            }
        }
        store::put_coverage(self.tx, r, a.completeness, a.reason, a.gap)?;
        let of = || [r.reader, r.scope, r.kind].map(str::to_string);
        let (events, held) = lifecycle::promote(self.tx, r, a.compared, may_go)?;
        let mut out = Vec::new();
        for e in events {
            let verdict = judge(&e)?;
            match (e.kind, e.predicate.as_str()) {
                ("removed", "watched_as") => self.settle.departures.push((of(), e.clone())),
                ("added", "watched_as") if self.placed_at_start(r, &e.subject)? => {
                    let note = Some(watched::HOOK_ALREADY_WATCHED);
                    store::journal_event(self.tx, r, &e, note)?;
                }
                _ => {
                    let note = verdict.text().or_else(|| note_for(&e));
                    store::journal_event(self.tx, r, &e, note)?;
                }
            }
            if (e.kind, e.predicate.as_str()) == ("removed", "located_on") {
                self.settle.candidates.push((of(), e.subject.clone()));
            }
            out.push((e, verdict));
        }
        Ok((out, held))
    }

    /// Whether a reading of `r`'s kind placed `subject` when the run began: one of another
    /// scope, as another checkout's reading of a hook, since `r` adds it to its own. Whatever
    /// comes of that placement in this run, the thing is not new. Only with the bytes it had
    /// then: content another reading of this run already found changed is told here.
    fn placed_at_start(&self, r: &Reading, subject: &str) -> rusqlite::Result<bool> {
        let placed = (self.settle.at_start).contains(&[subject, r.kind].map(str::to_string));
        let changed = "SELECT EXISTS (SELECT 1 FROM journal
             WHERE run_id = ?1 AND subject = ?2 AND predicate = 'has_content')";
        let changed = || {
            self.tx
                .query_row(changed, [self.run_id, subject], |r| r.get(0))
        };
        Ok(placed && !changed()?)
    }

    /// Decides once, after the run's last reader, what each reading's retraction of a thing's
    /// place means (`lifecycle.rs`): a thing nothing places any more goes, with what was read
    /// inside it, whatever order the readers came in. A watched entry is gone unless a reading
    /// of its kind still places it, as another checkout's reading of the same hook. Returns the
    /// rows of what is gone and what the rules look at.
    fn settle(&mut self) -> rusqlite::Result<(Rows, Vec<observed::Observed>)> {
        let settle = std::mem::take(&mut self.settle);
        let (tx, run_id, at) = (self.tx, self.run_id, self.at);
        fn of<'a>([reader, scope, kind]: &'a [String; 3], run_id: &'a str, at: i64) -> Reading<'a> {
            let observed_at = at;
            Reading {
                reader,
                scope,
                kind,
                run_id,
                at,
                observed_at,
            }
        }
        let reading = |r| of(r, run_id, at);
        for (of, subject) in &settle.candidates {
            lifecycle::retract_inside(tx, &reading(of), subject)?;
        }
        let (mut rows, mut seen, mut gone) = (Rows::new(), Vec::new(), BTreeSet::new());
        for (of, e) in &settle.departures {
            let r = reading(of);
            let still = lifecycle::placed(tx, &e.subject, Some(r.kind))?;
            store::journal_event(tx, &r, e, still.then_some(watched::HOOK_STILL_ACTIVE))?;
            let place = e.old.clone().unwrap_or_default();
            if still || !gone.insert((&e.subject, place.clone())) {
                continue;
            }
            watched::content_gone(tx, &r, &e.subject)?;
            let file = e.subject.clone();
            seen.push(observed::Observed {
                change: "gone",
                place,
                file,
            });
            rows.push(["gone"]);
        }
        Ok((rows, seen))
    }

    /// Saves raw input unless it equals the last saved copy of the same input, and returns
    /// the path that assertions point at, relative to the store's folder.
    fn keep_raw(&self, reader: &str, input: &str, bytes: &[u8]) -> Result<String, Box<dyn Error>> {
        if let Some(path) = store::last_raw(self.tx, reader, input)?
            && open::read(&self.home.join(&path), open::Reach::Own, open::UNCAPPED)
                .is_ok_and(|saved| saved == bytes)
        {
            return Ok(path);
        }
        let path = format!("raw/{}/{input}", self.run_id);
        let file = self.home.join(&path);
        if let Some(dir) = file.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(&file, bytes)?;
        store::set_raw(self.tx, reader, input, &path, self.run_id)?;
        Ok(path)
    }
}

/// One source's gathered value with the time its gather began (`observed_at`), so every apply
/// writes the observation time of the gather rather than the run's start or commit time.
struct GatheredValue<T> {
    value: T,
    observed_at: i64,
}

impl<T> GatheredValue<T> {
    fn take(read: impl FnOnce() -> T) -> Self {
        let observed_at = now_secs();
        Self {
            value: read(),
            observed_at,
        }
    }
}

/// What a full check gathered from the Mac before taking the store.
struct Gathered {
    brew: GatheredValue<brew::Found>,
    agent_folders: Option<GatheredValue<Vec<agent_folders::Found>>>,
    lockfiles: GatheredValue<BTreeMap<String, lockfiles::Walk>>,
}

/// Maximum entries the lockfile gather keeps in memory across all walked checkouts (about
/// 200 MiB at 100 bytes an entry). Checkouts past this limit are walked under the lock.
const GATHER_LOCKFILE_ENTRIES_LIMIT: usize = 2_000_000;

/// Reads the Mac before the run lock is taken: given `Args` alone, with no write connection,
/// transaction or `Run`, so nothing gathered here can write to the store.
fn gather(args: &Args) -> Result<Gathered, Box<dyn Error>> {
    let brew = GatheredValue::take(|| {
        #[cfg(debug_assertions)]
        if let Some(gate) = &args.test_gate {
            gate.note_gather(brew::READER);
        }
        brew::read(args.brew_input.as_deref(), args.brew.as_deref(), &args.home)
    });
    let start = checkouts::start(args.checkouts_root.as_deref(), &args.home);
    let homes = [args.home.as_path(), start.real_home.as_path()];
    let (stored_agents, held_sessions) = stored_agents_read_only(args);
    let agent_folders = held_sessions
        .as_ref()
        .map(|held| gather_sessions(args, &homes, held));
    let gathered_sessions = agent_folders.as_ref().map_or(&[][..], |g| &g.value);
    let lockfiles = gather_lockfiles(
        args,
        &start,
        &stored_agents,
        gathered_sessions,
        GATHER_LOCKFILE_ENTRIES_LIMIT,
    )?;
    Ok(Gathered {
        brew,
        agent_folders,
        lockfiles,
    })
}

/// Reads this machine's live `agent_folders` checkouts and session cursors over a short read-only
/// connection, closing it before returning. `None` for the cursors means the store could not be
/// opened or read; a new store that holds no cursors returns `Some(empty)`.
fn stored_agents_read_only(
    args: &Args,
) -> (Vec<String>, Option<BTreeMap<PathBuf, agent_folders::Held>>) {
    let exists = match store::exists(&args.store) {
        Ok(exists) => exists,
        Err(_) => return (Vec::new(), None),
    };
    if !exists {
        return (Vec::new(), Some(BTreeMap::new()));
    }
    let Ok(conn) = store::open_read_only(&args.store) else {
        return (Vec::new(), None);
    };
    let held = agent_folders::held(&conn).ok();
    let agents = match covered::this_machine(&conn) {
        Ok(m) => {
            let machine = m.unwrap_or_else(|| format!("machine:{}", args.machine));
            let prefix = format!("checkout:{machine}/");
            store::live_subjects(&conn, agent_folders::READER)
                .unwrap_or_default()
                .into_iter()
                .filter_map(|id| id.strip_prefix(&prefix).map(str::to_string))
                .collect()
        }
        Err(_) => Vec::new(),
    };
    (agents, held)
}

/// Reads each source in `agent_folders::SOURCES` once before the store is taken, using the
/// cursors read from the store, and keeps each `Found` in order beside the time the reading began.
fn gather_sessions(
    args: &Args,
    homes: &[&Path],
    held: &BTreeMap<PathBuf, agent_folders::Held>,
) -> GatheredValue<Vec<agent_folders::Found>> {
    GatheredValue::take(|| {
        agent_folders::SOURCES
            .iter()
            .map(|source| {
                #[cfg(debug_assertions)]
                if let Some(gate) = &args.test_gate {
                    gate.note_gather(agent_folders::READER);
                }
                let dir = session_dir(args, source);
                agent_folders::sessions(
                    source,
                    &dir,
                    homes,
                    held,
                    SystemTime::now(),
                    agent_folders::LOOK_LIMIT,
                )
            })
            .collect()
    })
}

/// Where a source's sessions lie for this run: `--sessions-root` stands in for Claude Code's
/// default folder, and every other source lies under the home folder.
fn session_dir(args: &Args, source: &agent_folders::Source) -> PathBuf {
    match &args.sessions_root {
        Some(dir) if source.dir == agent_folders::SESSIONS => dir.clone(),
        _ => args.home.join(source.dir),
    }
}

enum HeldAgentCheckout {
    Present(PathBuf),
    Absent,
    Guarded(PathBuf),
    Unknown(std::io::Error),
}

/// Checks a held checkout of `agent_folders::READER` on disk without entering a guarded folder,
/// matching `read_agent_folders` (its fallback on `guarded::Real::Failed` included).
fn held_agent_checkout(rel: &str, home: &Path, homes: &[&Path]) -> HeldAgentCheckout {
    let path = if rel.starts_with('/') {
        PathBuf::from(rel)
    } else {
        home.join(rel)
    };
    let there = match guarded::real(&path, homes) {
        guarded::Real::Guarded(g) => return HeldAgentCheckout::Guarded(g),
        guarded::Real::At(real) => agent_folders::still_there(&real),
        guarded::Real::Failed(_) => agent_folders::still_there(&path),
    };
    match there {
        Ok(true) => HeldAgentCheckout::Present(path),
        Ok(false) => HeldAgentCheckout::Absent,
        Err(e) => HeldAgentCheckout::Unknown(e),
    }
}

/// Finds the checkouts to walk for lockfiles before the store is taken: what `checkouts::walk`
/// finds from the check's start folder, the checkouts named by the gathered agent sessions, and
/// the live `agent_folders` checkouts the store holds that pass the same check `read_agent_folders`
/// applies.
fn lockfile_walk_candidates(
    args: &Args,
    start: &checkouts::Start,
    stored_agents: &[String],
    gathered_sessions: &[agent_folders::Found],
) -> BTreeMap<String, PathBuf> {
    let homes = [args.home.as_path(), start.real_home.as_path()];
    let mut candidates = BTreeMap::new();
    if start.root.is_dir() {
        for c in checkouts::walk(&start.root, &start.home).checkouts {
            candidates.insert(c.rel, c.path);
        }
    }
    let mut session_folders = BTreeSet::new();
    for found in gathered_sessions {
        if let agent_folders::Found::Read(s) = found {
            session_folders.extend(s.folders.iter().map(String::as_str));
        }
    }
    for folder in session_folders {
        if let agent_folders::OnDisk::Checkout(path) =
            agent_folders::checkout_of(folder, &start.real_home, &homes)
        {
            candidates
                .entry(checkouts::rel(&start.real_home, &path))
                .or_insert(path);
        }
    }
    for rel in stored_agents {
        if candidates.contains_key(rel) {
            continue;
        }
        if let HeldAgentCheckout::Present(path) = held_agent_checkout(rel, &args.home, &homes) {
            candidates.insert(rel.clone(), path);
        }
    }
    candidates
}

fn gather_lockfiles(
    args: &Args,
    start: &checkouts::Start,
    stored_agents: &[String],
    gathered_sessions: &[agent_folders::Found],
    entry_limit: usize,
) -> Result<GatheredValue<BTreeMap<String, lockfiles::Walk>>, Box<dyn Error>> {
    let observed_at = now_secs();
    let candidates = lockfile_walk_candidates(args, start, stored_agents, gathered_sessions);
    #[cfg(debug_assertions)]
    if let Some(gate) = &args.test_gate {
        gate.wait("before-lockfiles-walk")?;
    }
    let mut walks = BTreeMap::new();
    let mut entries = 0usize;
    for (rel, path) in candidates {
        #[cfg(debug_assertions)]
        if let Some(gate) = &args.test_gate {
            gate.note_gather(lockfiles::READER);
        }
        let walk = lockfiles::walk(&path);
        entries = entries.saturating_add(walk.entries());
        walks.insert(rel, walk);
        if entries > entry_limit {
            break;
        }
    }
    Ok(GatheredValue {
        value: walks,
        observed_at,
    })
}

fn apply_brew(
    run: &mut Run,
    args: &Args,
    gathered: GatheredValue<brew::Found>,
) -> Result<(), Box<dyn Error>> {
    let (found, observed_at) = (gathered.value, gathered.observed_at);
    let (at, run_id, machine) = (run.at, run.run_id.to_string(), run.machine.to_string());
    let reading = Reading {
        reader: brew::READER,
        scope: &machine,
        kind: brew::KIND,
        run_id: &run_id,
        at,
        observed_at,
    };
    match found {
        brew::Found::Output(raw) => {
            run.readers += 1;
            let raw_file = run.keep_raw(brew::READER, brew::RAW, raw.as_bytes())?;
            let (statements, partial) = brew::statements(&raw, &machine, &raw_file);
            let completeness = if partial.is_some() { "partial" } else { "full" };
            // A package Homebrew names no tap for: the source does not give what it is.
            let gap = Gap::when(partial.is_some().then_some(Cause::NotGiven));
            run.apply(
                &reading,
                brew::BASIS,
                completeness,
                partial.as_deref(),
                &gap,
                &statements,
            )?;
        }
        // Not at the places this version looks: lost sight of when an earlier check read it,
        // else not installed, read in full with nothing there.
        brew::Found::NotInstalled => {
            let places = match args.brew.as_deref() {
                Some(at) => vec![at.display().to_string()],
                None => brew::places(),
            };
            if !tool_not_found(
                run,
                &reading,
                brew::BASIS,
                brew::NOT_INSTALLED,
                brew::NAME,
                &places,
            )? {
                run.notes
                    .push("Homebrew is not installed, nothing to read.".to_string());
            }
        }
        brew::Found::Failed(reason, errno) => {
            run.readers += 1;
            let gap = Gap::failed(errno);
            run.apply(&reading, brew::BASIS, "none", Some(&reason), &gap, &[])?;
            run.notes.push(not_read_note("Homebrew", &reason));
        }
    }
    // Homebrew is looked for only at its two places, which no folder macOS asks permission
    // for holds; an earlier reading that met one is closed.
    not_looked_into_when_met_at(run, brew::READER, &[], &args.home, observed_at)?;
    Ok(())
}

/// A tool this version looks for at fixed places and did not find there. With nothing its
/// reader wrote in force in the store, it is not installed: read in full, nothing there. With
/// facts its reader wrote still in force, an earlier check read it from somewhere this version
/// does not look: the reading is `none`, its reason names the places looked and says it was
/// read before, and the facts are kept. The store decides, not the caller's environment, so the
/// answer is the same whoever starts the check. Returns whether it was lost sight of.
fn tool_not_found(
    run: &mut Run,
    reading: &Reading,
    basis: &str,
    absent: &str,
    name: &str,
    places: &[String],
) -> rusqlite::Result<bool> {
    let held: bool = run.tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM assertion
                        WHERE layer = 'live' AND reader = ?1 AND scope = ?2 AND kind = ?3)",
        rusqlite::params![reading.reader, reading.scope, reading.kind],
        |r| r.get(0),
    )?;
    if !held {
        run.apply(reading, basis, "full", Some(absent), &Gap::default(), &[])?;
        return Ok(false);
    }
    let reason = format!("{name}{}{}", tools::READ_BEFORE, places.join(", "));
    run.apply(
        reading,
        basis,
        "none",
        Some(&reason),
        &tools::lost(places),
        &[],
    )?;
    // The places are names of places, never cut: written as the contract writes a name, so no
    // backslash in one reads as a mark in the run's line (`escaped::whole`).
    let shown: Vec<String> = places.iter().map(|p| escaped::whole(p)).collect();
    run.notes.push(format!(
        "{name}{}{}; what was read from it is kept, not counted as removed.",
        tools::READ_BEFORE,
        shown.join(", ")
    ));
    Ok(true)
}

/// Retires the kinds of a reader this version no longer reads (`lifecycle::retire`), and says
/// so once in the run's line, in its own words: never as something removed.
fn retire(run: &mut Run, reader: &'static str, kinds: &[(&str, &str)]) -> rusqlite::Result<()> {
    let run_id = run.run_id.to_string();
    for (kind, why) in kinds {
        let reading = Reading {
            reader,
            scope: "",
            kind,
            run_id: &run_id,
            at: run.at,
            observed_at: run.at,
        };
        let (facts, scopes) = lifecycle::retire(run.tx, &reading, why)?;
        if scopes > 0 {
            run.notes.push(format!(
                "No longer read by this version: {kind}, {} set aside and not counted as removed.",
                figures::counted(facts as i64, "fact", "facts")
            ));
        }
    }
    Ok(())
}

/// `dir` is the folder given on the command line; without one, the sweep folder next to
/// the store, which is there only once a sweep has been run.
fn read_servers(run: &mut Run, dir: Option<&Path>) -> Result<(), Box<dyn Error>> {
    retire(run, servers::READER, &servers::RETIRED)?;
    let default = run.home.join("sweep");
    let Some(dir) = dir.or(Some(&default)).filter(|d| d.is_dir()) else {
        run.notes.push(match dir {
            Some(dir) => format!(
                "No server files: {} is not a folder.",
                escaped::whole(&dir.display().to_string())
            ),
            None => "No server sweep has been run.".to_string(),
        });
        return Ok(());
    };
    run.readers += 1;
    let run_id = run.run_id.to_string();
    for input in servers::inputs(dir)? {
        let machine = format!("machine:{}", input.name);
        store::put_entity(run.tx, &machine)?;
        let raw = input.file.as_ref().and_then(|f| f.raw.as_deref());
        let text = raw.map(String::from_utf8_lossy);
        let complete = text.as_deref().is_some_and(servers::complete);
        let file_at = text
            .as_deref()
            .and_then(servers::taken_at)
            .or(input.file.as_ref().map(|f| f.modified))
            .unwrap_or_default();
        let raw_file = match raw {
            Some(bytes) => Some(run.keep_raw(
                servers::READER,
                &format!("servers/{}.txt", input.name),
                bytes,
            )?),
            None => None,
        };
        // The visit goes first: the latest reading of the server is then what the probe
        // read, which the owner's word takes as a sign of life. A complete reading stands
        // whatever happened later; a failed visit is told beside it.
        let failed = input.failed.as_ref();
        let visit = match (failed, complete) {
            (Some(f), _) => servers::visit(&machine, Some(&f.reason)),
            (None, true) => servers::visit(&machine, None),
            (None, false) => servers::visit(&machine, Some(servers::NOT_COMPLETE)),
        };
        let (found, found_at) = match (&text, failed) {
            (Some(text), f) if complete || f.is_none() => (
                servers::readings(&machine, text, raw_file.as_deref().unwrap_or("")),
                file_at,
            ),
            (_, Some(f)) => (servers::visit_failed(&machine, &f.reason), f.at),
            (_, None) => (servers::unreadable(&machine), file_at),
        };
        let visit_at = failed.map_or(file_at, |f| f.at);
        let readings =
            std::iter::once((visit, visit_at)).chain(found.into_iter().map(|o| (o, found_at)));
        for (o, observed_at) in readings {
            store::put_entity(run.tx, &o.scope)?;
            let reading = Reading {
                reader: servers::READER,
                scope: &o.scope,
                kind: o.kind,
                run_id: &run_id,
                at: run.at,
                observed_at,
            };
            run.apply(
                &reading,
                servers::BASIS,
                o.completeness,
                o.reason.as_deref(),
                &o.gap,
                &o.statements,
            )?;
        }
        if let Some(f) = failed {
            let last = store::last_read(run.tx, servers::READER, &machine)?;
            run.notes.push(visit_note(&input.name, last, f));
        }
    }
    Ok(())
}

/// What the run's line says of a server whose latest visit failed. The reason is cut on its own
/// (`sweep::failed_visit`): the line is put together from cut pieces and never cut whole, which
/// could take the core's words with it. The name is a name, never cut, and written as the
/// contract writes one, so no backslash in it reads as a mark (`escaped::whole`).
fn visit_note(name: &str, last: Option<i64>, f: &servers::Failure) -> String {
    format!(
        "{} {}; {}",
        escaped::whole(name),
        last.map_or("was never read".to_string(), |t| format!(
            "was last read {}",
            figures::utc(t)
        )),
        sweep::failed_visit(f.at, &f.reason)
    )
}

/// What `immunity servers` says of a trace that could not be read: the reason cut on its own.
fn trace_failed(kind: &str, reason: &str) -> String {
    format!("{kind}: could not be read, {}", secrets::said(reason))
}

/// What the run's line says of a source that could not be read: the reason cut on its own.
fn not_read_note(what: &str, reason: &str) -> String {
    format!("{what} could not be read: {}.", secrets::said(reason))
}

/// What the run's line says of folders that could not be listed: their names, never cut, each
/// written as the contract writes a name (`escaped::whole`).
fn unlisted_note(folders: &[String]) -> String {
    let shown: Vec<String> = folders.iter().map(|f| escaped::whole(f)).collect();
    format!("Folders that could not be listed: {}.", shown.join(", "))
}

/// What the walk for checkouts gives the readings over checkouts: the checkouts it found, a
/// reason when it failed, and the checkouts the store holds that it could not look at, by
/// their paths as ids name them.
type CheckoutWalk = (
    Option<Vec<checkouts::Checkout>>,
    Option<&'static str>,
    Vec<String>,
);

/// Which checkouts are on this machine, with a reason if the walk failed. When its root is
/// not a folder its reading failed. A walk closes a checkout the store holds only where it
/// looked: one looked at again under its root and not there (`Walk::look_again`). It leaves
/// the checkouts outside its root as they were. The folder given is made real first
/// (`checkouts::given`), and a walk of a folder outside the home folder meets the home by its
/// real path. Its completeness, cause and reason follow from what it read and did not
/// (`look.rs`): the folders it listed and the checkouts it found are read, a folder it could
/// not list is a unit not read, and what it did not look at that is no unit is said apart.
fn read_checkouts(
    run: &mut Run,
    args: &Args,
    start: &checkouts::Start,
) -> Result<CheckoutWalk, Box<dyn Error>> {
    let root = &start.root;
    let (run_id, machine) = (run.run_id.to_string(), run.machine.to_string());
    let reading = Reading {
        reader: checkouts::READER,
        scope: &machine,
        kind: checkouts::KIND,
        run_id: &run_id,
        at: run.at,
        observed_at: run.at,
    };
    if !root.is_dir() {
        run.notes.push(format!(
            "Could not look for checkouts in {}: not a folder.",
            escaped::whole(&root.display().to_string())
        ));
        let reason = format!(
            "could not look for checkouts in {}: not a folder",
            root.display()
        );
        // It looked at nothing, so what the walk before it failed to read is still not read.
        let mut look = look::Look::default();
        carry_failed(run.tx, &reading, &mut look, |_| true)?;
        let gap = Gap {
            not_read: look.not_read_rows(),
            ..Gap::of(Cause::Failed)
        };
        run.apply(&reading, checkouts::BASIS, "none", Some(&reason), &gap, &[])?;
        // Its root is the unit of the failure (`fault.rs`).
        let unit = Unit::whole(checkouts::rel(&start.home, root));
        baseline::judged_unread(run.tx, checkouts::READER, checkouts::KIND, &unit, &run_id)?;
        return Ok((
            None,
            Some("the checkout walk could not open its root folder"),
            Vec::new(),
        ));
    }
    run.readers += 1;
    let mut walk = checkouts::walk(root, &start.home);
    // A checkout the store holds that the walk did not meet is kept as it was, nothing inside
    // it read, outside the walk's root, and otherwise as looking again says. One the walk met
    // comes back gone, as one the disk names as a checkout the walk met: it is held already.
    let prefix = format!("checkout:{machine}/");
    let (mut kept, mut unknown, mut linked) = (Vec::new(), Vec::new(), Vec::new());
    let mut guarded = Vec::new();
    for rel in store::live_subjects(run.tx, checkouts::READER)?
        .into_iter()
        .filter_map(|id| id.strip_prefix(&prefix).map(str::to_string))
    {
        let path = start.home.join(&rel);
        let Ok(under) = path.strip_prefix(root) else {
            kept.push(rel);
            continue;
        };
        match walk.look_again(under, start) {
            checkouts::Again::Gone => {}
            checkouts::Again::Kept => kept.push(rel),
            checkouts::Again::NotTold => {
                unknown.push(rel.clone());
                kept.push(rel);
            }
            checkouts::Again::Linked => {
                linked.push(rel.clone());
                kept.push(rel);
            }
            checkouts::Again::Guarded(g) => {
                if !walk.guarded.contains(&g) {
                    walk.guarded.push(g);
                }
                guarded.push(rel.clone());
                kept.push(rel);
            }
        }
    }
    // A known checkout there that is not looked into, under a link, in a folder macOS protects
    // or not told by the disk, has its hooks not read now (`fault.rs`). A reading of them that
    // reads them again ends it; none raises a finding.
    for rel in unknown.iter().chain(&linked).chain(&guarded) {
        let hooks = Unit::whole(format!("{rel}/.git/hooks"));
        baseline::judged_unread(run.tx, watched::READER, watched::HOOK_KIND, &hooks, &run_id)?;
    }
    let mut raw = String::new();
    for c in &walk.checkouts {
        raw.push_str(&format!("checkout\t{}\n", c.rel));
    }
    for rel in &kept {
        raw.push_str(&format!("kept, not looked into\t{rel}\n"));
    }
    for (folder, ..) in &walk.unlisted {
        raw.push_str(&format!("not listed\t{folder}\n"));
    }
    let raw_file = run.keep_raw(checkouts::READER, "checkouts.txt", raw.as_bytes())?;
    let statements: Vec<Statement> = walk
        .checkouts
        .iter()
        .map(|c| &c.rel)
        .chain(&kept)
        .enumerate()
        .map(|(i, rel)| Statement {
            subject: format!("{prefix}{rel}"),
            predicate: "located_on",
            object: machine.clone(),
            source_ref: format!("{raw_file}:{}", i + 1),
        })
        .collect();
    not_looked_into(run, checkouts::READER, &walk.guarded, &start.home)?;
    // A folder that could not be listed or a known checkout that could not be looked at
    // failed; a walk limited to the folder given read what it was given, which does not hold
    // the rest of the home folder, and a walk does not go into another file system. The worst
    // is the reading's cause. The root, a folder, is there.
    let mut look = look::Look::default();
    look.present = 1;
    for rel in walk
        .listed
        .iter()
        .chain(walk.checkouts.iter().map(|c| &c.rel))
    {
        look.read(Unit::whole(rel));
    }
    for (folder, why, errno) in &walk.unlisted {
        look.not_looked_at(Unit::whole(folder), *errno, why.clone());
    }
    // A walk of another folder than the home folder did not read what lies outside it: what
    // the walk before it failed to read there is still not read. A walk of the home folder
    // has nothing outside it.
    let outside = |rel: &str| !start.home.join(rel).starts_with(root);
    let carried = carry_failed(run.tx, &reading, &mut look, outside)?;
    if args.checkouts_root.is_some() {
        let given = checkouts::ONLY_GIVEN.to_string();
        look.short_as(Cause::NotGiven, checkouts::GIVEN, given);
    }
    if !walk.mounted.is_empty() {
        let why = format!(
            "{}{}",
            checkouts::ANOTHER_FILE_SYSTEM,
            walk.mounted.join(", ")
        );
        look.short(Cause::NotGiven, why);
    }
    if !unknown.is_empty() {
        let rels = unknown.join(", ");
        let why = format!("known checkouts that could not be looked at, kept as they were: {rels}");
        look.short(Cause::Failed, why);
    }
    // A known checkout there through a link on its path was not walked into, as a folder on
    // another file system is not: nothing in it was read.
    if !linked.is_empty() {
        let why = format!("{}{}", checkouts::UNDER_LINK, linked.join(", "));
        look.short(Cause::NotGiven, why);
    }
    let failure = (!walk.unlisted.is_empty() || carried).then(|| {
        let folders: Vec<String> = walk.unlisted.iter().map(|(f, ..)| f.clone()).collect();
        if !folders.is_empty() {
            run.notes.push(unlisted_note(&folders));
        }
        "the checkout walk could not list some folders"
    });
    let (completeness, reason) = look.completeness_noted(None);
    let gap = Gap {
        not_read: look.not_read_rows(),
        ..Gap::when(look.cause())
    };
    // Every checkout the store holds is in the statements or was looked for and is gone, so
    // the reading is compared whole, whatever its coverage says.
    let applied = Applied {
        completeness,
        reason: reason.as_deref(),
        gap: &gap,
        compared: "full",
    };
    run.apply_found(&reading, checkouts::BASIS, &applied, &statements)?;
    // A folder that could not be listed is a unit not read, and one a listing shows is gone
    // is no longer one (`fault.rs`).
    for (folder, ..) in &walk.unlisted {
        let unit = Unit::whole(folder);
        baseline::judged_unread(run.tx, checkouts::READER, checkouts::KIND, &unit, &run_id)?;
    }
    let met: BTreeSet<&str> = (walk.listed.iter().chain(&walk.seen))
        .chain(walk.unlisted.iter().map(|(folder, ..)| folder))
        .map(String::as_str)
        .collect();
    let listed: Vec<Unit> = walk.listed.iter().map(Unit::whole).collect();
    baseline::found_absent(run.tx, checkouts::READER, checkouts::KIND, &listed, &met)?;
    // The folders the walk listed in full and those it found in them: a checkout found later
    // in a folder listed before is new (`baseline.rs`).
    baseline::record(
        run.tx,
        checkouts::READER,
        checkouts::KIND,
        &run_id,
        run.at,
        &walk.listed.iter().map(Unit::whole).collect::<Vec<_>>(),
        &walk.seen.iter().map(Unit::whole).collect::<Vec<_>>(),
    )?;
    Ok((Some(walk.checkouts), failure, unknown))
}

/// Adds to `look` as failed what the latest earlier reading of `reading`'s reader, scope and kind
/// failed to read at a path `outside` says this run did not look at, with the error and what
/// the source said then; whether there was any. What a reading did not read keeps what was
/// known of it, its failure included. Called before the reading is written, so the latest is
/// an earlier one; the readings it serves name whole files and folders.
fn carry_failed(
    tx: &rusqlite::Connection,
    reading: &Reading,
    look: &mut look::Look,
    outside: impl Fn(&str) -> bool,
) -> rusqlite::Result<bool> {
    let failed: Vec<(String, Option<i32>, Option<String>)> = tx
        .prepare(&format!(
            "SELECT path, errno, said FROM coverage_unread
             WHERE coverage = {}
               AND cause = 'failed' AND path IS NOT NULL",
            store::latest_id_of("?1", "?2", "?3")
        ))?
        .query_map(
            rusqlite::params![reading.reader, reading.scope, reading.kind],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?
        .collect::<rusqlite::Result<_>>()?;
    let mut any = false;
    for (path, errno, said) in failed.into_iter().filter(|(path, ..)| outside(path)) {
        // Kept in the store's form, it is the source's words again (`contract::unescape`).
        let why = said.as_deref().map_or_else(String::new, contract::unescape);
        look.not_looked_at(Unit::whole(path), errno, why);
        any = true;
    }
    Ok(any)
}

/// Checkouts in the folders agents worked in. The candidates are the working folders in the
/// sessions and the checkouts this reader already holds, each checked on disk, so a checkout
/// stays while it is there however long ago its session was deleted. Below the level of a
/// source's sessions at most `look_limit` folders are listed.
fn read_agent_folders(
    run: &mut Run,
    args: &Args,
    look_limit: usize,
    gathered: Option<GatheredValue<Vec<agent_folders::Found>>>,
) -> Result<Vec<checkouts::Checkout>, Box<dyn Error>> {
    let home = std::fs::canonicalize(&args.home).unwrap_or_else(|_| args.home.clone());
    let homes = [args.home.as_path(), home.as_path()];
    // No comparison of cursor maps is made: a full check holds the fetch lock from before the
    // gather to its end and is the only caller of `agent_folders::keep`, and `same_store` refuses
    // a store replaced or reset in between before anything is applied.
    let (found_by_source, observed_at) = match gathered {
        Some(g) => (g.value, g.observed_at),
        None => {
            let held = agent_folders::held(run.tx)?;
            let mut found = Vec::with_capacity(agent_folders::SOURCES.len());
            for source in &agent_folders::SOURCES {
                #[cfg(debug_assertions)]
                if let Some(gate) = &args.test_gate {
                    gate.note_under_lock(agent_folders::READER);
                }
                let dir = session_dir(args, source);
                found.push(agent_folders::sessions(
                    source,
                    &dir,
                    &homes,
                    &held,
                    SystemTime::now(),
                    look_limit,
                ));
            }
            (found, run.at)
        }
    };
    let (run_id, machine) = (run.run_id.to_string(), run.machine.to_string());
    let reading = Reading {
        reader: agent_folders::READER,
        scope: &machine,
        kind: agent_folders::KIND,
        run_id: &run_id,
        at: run.at,
        observed_at,
    };
    // The folders of sessions, each read, not here, failed or not entered, and what was not
    // read in all of them: completeness, cause and reason follow from it.
    let (mut look, mut sessions, mut not_entered) = (look::Look::default(), None, Vec::new());
    for (source, found) in agent_folders::SOURCES.iter().zip(found_by_source) {
        let dir = session_dir(args, source);
        let unit = Unit::whole(dir.display().to_string());
        match found {
            agent_folders::Found::Absent(absent) => look.absent(unit, absent),
            agent_folders::Found::Read(s) => match &mut sessions {
                None => sessions = Some(*s),
                Some(all) => agent_folders::Sessions::add(all, *s),
            },
            agent_folders::Found::Failed(why, errno) => look.not_looked_at(unit, errno, why),
            agent_folders::Found::Guarded(folder) => not_entered.push((unit, folder)),
        }
    }
    let read = sessions.is_some();
    if !read {
        for (unit, folder) in &not_entered {
            look.not_into_as(
                unit.clone(),
                folder.clone(),
                &args.home,
                look::Said::SourceInto,
            );
        }
    }
    if let (false, ("none", reason)) = (read, look.completeness()) {
        // No sessions were read: what was known from them stays as it was. A folder of them
        // that leads into a folder macOS asks permission for was not given.
        run.readers += 1;
        let gap = look.gap();
        run.apply(
            &reading,
            agent_folders::BASIS,
            "none",
            reason.as_deref(),
            &gap,
            &[],
        )?;
        if gap.cause == Some(Cause::NotGiven) {
            let folders: Vec<PathBuf> = not_entered.into_iter().map(|(_, g)| g).collect();
            not_looked_into_at(
                run,
                agent_folders::READER,
                &folders,
                &args.home,
                observed_at,
            )?;
        } else {
            let failed: Vec<String> = (look.not_read())
                .filter(|u| u.cause == Cause::Failed)
                .map(|u| format!("{}: {}", u.unit, u.why))
                .collect();
            run.notes
                .push(not_read_note("Agent sessions", &failed.join("; ")));
        }
        return Ok(Vec::new());
    }
    let mut s = sessions.unwrap_or_default();
    if read {
        run.readers += 1;
        // Where each file was read up to, in the run's transaction: committed with the facts
        // derived from it or not at all.
        agent_folders::keep(run.tx, &s.held)?;
    }
    // What this version has no reader for: sessions of other agents, named only by the agent.
    // A checkout is dropped only when it is gone from disk, so these alone leave what was
    // found compared in full.
    let unread = agent_folders::unread_here(&args.home, &homes);
    if !unread.is_empty() {
        let why = format!("sessions of {} are not read", figures::listed(&unread));
        look.short(Cause::NoReader, why);
    }
    for agent in &unread {
        look.lack(Lack::new(agent_folders::OTHER_AGENT, Some(agent)));
    }
    look.add(std::mem::take(&mut s.look));
    // A folder of sessions that leads into a folder macOS asks permission for is told as a
    // session file that does, last, so that what comes before it names no folder.
    let not_entered: BTreeSet<PathBuf> = not_entered.into_iter().map(|(_, g)| g).collect();
    for folder in not_entered {
        let unit = Unit::whole(folder.display().to_string());
        look.not_into_as(unit, folder, &args.home, look::Said::FilesInto);
    }
    let mut found: BTreeMap<String, PathBuf> = BTreeMap::new();
    // Folders macOS asks permission for are not looked into, as in the walk, whatever name
    // led to them: a working folder or a held checkout is made real without entering one.
    for folder in &s.folders {
        match agent_folders::checkout_of(folder, &home, &homes) {
            agent_folders::OnDisk::Checkout(path) => {
                found.insert(checkouts::rel(&home, &path), path);
            }
            agent_folders::OnDisk::Nothing => {}
            agent_folders::OnDisk::Unknown(errno) => {
                let why = "the disk could not say whether it is there".to_string();
                look.unread_as(Unit::whole(folder), look::Said::WorkingFolder, errno, why);
            }
            agent_folders::OnDisk::Guarded(g) => look.met(g),
        }
    }
    let prefix = format!("checkout:{machine}/");
    // Held checkouts in a guarded folder: kept as they were, nothing inside them read.
    let mut carried = BTreeSet::new();
    for id in store::live_subjects(run.tx, agent_folders::READER)? {
        let Some(rel) = id.strip_prefix(&prefix) else {
            continue;
        };
        if found.contains_key(rel) {
            continue;
        }
        match held_agent_checkout(rel, &args.home, &homes) {
            HeldAgentCheckout::Present(path) => {
                found.insert(rel.to_string(), path);
            }
            HeldAgentCheckout::Absent => {}
            HeldAgentCheckout::Guarded(g) => {
                look.met(g);
                carried.insert(rel.to_string());
            }
            // Not known to be gone: the reading is partial, so it stays as it was.
            HeldAgentCheckout::Unknown(e) => {
                let why = "the disk could not say whether it is there".to_string();
                let unit = Unit::whole(rel);
                look.unread_as(unit, look::Said::Checkout, e.raw_os_error(), why);
            }
        }
    }

    let mut raw = String::new();
    for rel in found.keys() {
        raw.push_str(&format!("checkout\t{rel}\n"));
    }
    for rel in &carried {
        raw.push_str(&format!("kept, not looked into\t{rel}\n"));
    }
    let raw_file = run.keep_raw(agent_folders::READER, "agent-folders.txt", raw.as_bytes())?;
    let mut guarded = look.guarded.clone();
    guarded.sort();
    not_looked_into_at(
        run,
        agent_folders::READER,
        &guarded,
        &args.home,
        observed_at,
    )?;
    let statements: Vec<Statement> = found
        .keys()
        .chain(&carried)
        .enumerate()
        .map(|(i, rel)| Statement {
            subject: format!("{prefix}{rel}"),
            predicate: "located_on",
            object: machine.clone(),
            source_ref: format!("{raw_file}:{}", i + 1),
        })
        .collect();
    let (completeness, reason) = look.completeness_here(agent_folders::NOT_HERE, None);
    let gap = look.gap();
    // A checkout is dropped only when it is gone from disk: what this version has no reader
    // for hides none, so a reading short only of that compares what it found in full.
    let compared = match completeness {
        "none" => "none",
        _ if look.short_of_other_than(Cause::NoReader) => "partial",
        _ => "full",
    };
    let applied = Applied {
        completeness,
        reason: reason.as_deref(),
        gap: &gap,
        compared,
    };
    run.apply_found(&reading, agent_folders::BASIS, &applied, &statements)?;
    Ok(found
        .into_iter()
        .map(|(rel, path)| checkouts::Checkout { rel, path })
        .collect())
}

/// `not_looked_into` for a reader that seldom meets a guarded folder: written when it did,
/// and once more when it no longer does, so that what the latest run did is what is said. Only
/// the reader's latest reading of this machine counts, the one this writes over.
fn not_looked_into_when_met(
    run: &mut Run,
    reader: &'static str,
    folders: &[PathBuf],
    home: &Path,
) -> rusqlite::Result<()> {
    not_looked_into_when_met_at(run, reader, folders, home, run.at)
}

fn not_looked_into_when_met_at(
    run: &mut Run,
    reader: &'static str,
    folders: &[PathBuf],
    home: &Path,
    observed_at: i64,
) -> rusqlite::Result<()> {
    let held: bool = run.tx.query_row(
        &format!(
            "SELECT EXISTS (SELECT 1 FROM coverage WHERE id = {} AND completeness != 'full')",
            store::latest_id_of("?1", "?2", "?3")
        ),
        rusqlite::params![reader, run.machine, guarded::KIND],
        |r| r.get(0),
    )?;
    if folders.is_empty() && !held {
        return Ok(());
    }
    not_looked_into_at(run, reader, folders, home, observed_at)
}

/// The reading of what a reader did not look into because macOS would have asked the owner's
/// permission: none, with the folders named, or full when it entered none of them.
fn not_looked_into(
    run: &mut Run,
    reader: &'static str,
    folders: &[PathBuf],
    home: &Path,
) -> rusqlite::Result<()> {
    not_looked_into_at(run, reader, folders, home, run.at)
}

fn not_looked_into_at(
    run: &mut Run,
    reader: &'static str,
    folders: &[PathBuf],
    home: &Path,
    observed_at: i64,
) -> rusqlite::Result<()> {
    let (run_id, machine) = (run.run_id.to_string(), run.machine.to_string());
    let reading = Reading {
        reader,
        scope: &machine,
        kind: guarded::KIND,
        run_id: &run_id,
        at: run.at,
        observed_at,
    };
    if folders.is_empty() {
        return run.apply(&reading, "observed", "full", None, &Gap::default(), &[]);
    }
    let shown: Vec<String> = folders.iter().map(|g| guarded::shown(g, home)).collect();
    let reason = format!("{}{}", guarded::NOT_LOOKED_INTO, shown.join(", "));
    let gap = guarded::gap(folders, home);
    run.apply(&reading, "observed", "none", Some(&reason), &gap, &[])
}

/// The three local traces of servers, each its own reading of this machine.
fn read_traces(run: &mut Run, args: &Args) -> Result<(), Box<dyn Error>> {
    let traces = [
        (
            ssh_config::READER,
            ssh_config::KIND,
            ssh_config::BASIS,
            ssh_config::read(&args.home),
        ),
        (
            known_hosts::READER,
            known_hosts::KIND,
            known_hosts::BASIS,
            known_hosts::read(&args.home),
        ),
        (
            tailnet::READER,
            tailnet::KIND,
            tailnet::BASIS,
            tailnet::read(args.tailscale.as_deref(), &args.home),
        ),
    ];
    let (run_id, machine) = (run.run_id.to_string(), run.machine.to_string());
    for (reader, kind, basis, found) in traces {
        let reading = Reading {
            reader,
            scope: &machine,
            kind,
            run_id: &run_id,
            at: run.at,
            observed_at: run.at,
        };
        let found_guarded = match &found {
            traces::Found::Read(seen) => seen.guarded.clone(),
            _ => Vec::new(),
        };
        match found {
            // The command is not at the places this version looks: lost sight of when an
            // earlier check read it, else not installed.
            traces::Found::Absent(note) if reader == tailnet::READER => {
                let places = match args.tailscale.as_deref() {
                    Some(at) => vec![at.display().to_string()],
                    None => tailnet::places(&args.home),
                };
                tool_not_found(run, &reading, basis, note, tailnet::NAME, &places)?;
            }
            // Read in full: there is nothing, so what was there before is gone.
            traces::Found::Absent(note) => {
                run.apply(&reading, basis, "full", Some(note), &Gap::default(), &[])?
            }
            traces::Found::Read(seen) => {
                run.readers += 1;
                let input = format!("{reader}.txt");
                let raw_file = run.keep_raw(reader, &input, seen.extract.as_bytes())?;
                let statements = seen.statements(&raw_file);
                let completeness = if seen.partial.is_some() {
                    "partial"
                } else {
                    "full"
                };
                run.apply(
                    &reading,
                    basis,
                    completeness,
                    seen.partial.as_deref(),
                    &seen.gap,
                    &statements,
                )?;
            }
            traces::Found::Failed(reason, errno) => {
                run.readers += 1;
                let gap = Gap::failed(errno);
                run.apply(&reading, basis, "none", Some(&reason), &gap, &[])?;
                run.notes
                    .push(not_read_note(&format!("The {kind}"), &reason));
            }
            // Switched off by the owner: nothing was asked of it, what was known from it stays
            // as it was, and the source does not give it now. Said once, in what is not
            // covered, never as a reading that failed.
            traces::Found::Off(why) => {
                let gap = Gap::of(Cause::NotGiven);
                run.apply(&reading, basis, "none", Some(&why), &gap, &[])?;
            }
            // Its file leads into a folder macOS asks permission for: not read, and what was
            // known from it stays as it was.
            traces::Found::Guarded(folder) => {
                let reason = format!(
                    "{}{}",
                    guarded::NOT_LOOKED_INTO,
                    guarded::shown(&folder, &args.home)
                );
                let gap = guarded::gap(std::slice::from_ref(&folder), &args.home);
                run.apply(&reading, basis, "none", Some(&reason), &gap, &[])?;
                not_looked_into(run, reader, &[folder], &args.home)?;
                continue;
            }
        }
        not_looked_into_when_met(run, reader, &found_guarded, &args.home)?;
    }
    Ok(())
}

/// Links machines that are one machine under several names. The links are a full reading
/// of the live store on every run, so a link whose evidence is gone is retracted.
fn resolve(run: &mut Run) -> Result<(), Box<dyn Error>> {
    let links = resolver::links(&store::live_known_as(run.tx)?);
    let statements: Vec<(&str, Statement)> = links
        .iter()
        .map(|l| {
            (
                l.basis.as_str(),
                Statement {
                    subject: l.a.clone(),
                    predicate: "same_as",
                    object: l.b.clone(),
                    source_ref: format!("known_as {}", l.shared.join(", ")),
                },
            )
        })
        .collect();
    let refs: Vec<(&str, &Statement)> = statements.iter().map(|(b, s)| (*b, s)).collect();
    let (run_id, machine) = (run.run_id.to_string(), run.machine.to_string());
    let reading = Reading {
        reader: resolver::READER,
        scope: &machine,
        kind: resolver::KIND,
        run_id: &run_id,
        at: run.at,
        observed_at: run.at,
    };
    run.apply_each(&reading, "full", None, &Gap::default(), &refs)?;
    Ok(())
}

/// Whether the store holds any live `has_lockfile` fact for `checkout_id` that `walk` did not list.
fn walk_misses_held_lockfile(
    tx: &rusqlite::Connection,
    checkout_id: &str,
    walk: &lockfiles::Walk,
) -> rusqlite::Result<bool> {
    let mut stmt = tx.prepare(
        "SELECT object FROM assertion
         WHERE subject = ?1 AND predicate = ?2 AND reader = ?3 AND scope = ?1 AND +layer = 'live'",
    )?;
    let mut rows = stmt.query(rusqlite::params![
        checkout_id,
        lockfiles::HAS_LOCKFILE,
        lockfiles::READER
    ])?;
    while let Some(row) = rows.next()? {
        let rel: String = row.get(0)?;
        if !walk.has_lockfile(&rel) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn read_lockfiles(
    run: &mut Run,
    args: &Args,
    found: &[checkouts::Checkout],
    gathered: GatheredValue<BTreeMap<String, lockfiles::Walk>>,
) -> Result<BTreeMap<String, lockfiles::Walk>, Box<dyn Error>> {
    run.readers += 1;
    let run_id = run.run_id.to_string();
    let real_home = std::fs::canonicalize(&args.home).unwrap_or_else(|_| args.home.clone());
    let homes = [args.home.as_path(), real_home.as_path()];
    let (mut prewalked, gathered_at) = (gathered.value, gathered.observed_at);
    let mut used_walks = BTreeMap::new();
    // A git folder in a folder macOS asks permission for is not entered: the commit is not
    // known, and the folder is named.
    let mut guarded = BTreeSet::new();
    // Lockfiles are under version control: the raw input is where they are and at which commit.
    let mut manifest = String::new();
    for checkout in found {
        let id = format!("checkout:{}/{}", run.machine, checkout.rel);
        let gathered_walk = match prewalked.remove(&checkout.rel) {
            Some(walk) if !walk_misses_held_lockfile(run.tx, &id, &walk)? => Some(walk),
            _ => None,
        };
        // A walk made under the lock is not kept past its checkout, so what a check holds of
        // walks stays within the gather's limit; the indicators walk such a checkout again.
        let fresh;
        let (walk, observed_at) = match gathered_walk {
            Some(walk) => (
                &*used_walks.entry(checkout.rel.clone()).or_insert(walk),
                gathered_at,
            ),
            None => {
                #[cfg(debug_assertions)]
                if let Some(gate) = &args.test_gate {
                    gate.note_under_lock(lockfiles::READER);
                }
                fresh = lockfiles::walk(&checkout.path);
                (&fresh, run.at)
            }
        };
        let reading = Reading {
            reader: lockfiles::READER,
            scope: &id,
            kind: lockfiles::KIND,
            run_id: &run_id,
            at: run.at,
            observed_at,
        };
        // A checkout opened with no lockfile in it is read in full with a note, so that it is
        // told from one never opened, and what an earlier reading found in it goes.
        let Some(found) = lockfiles::take_walk(checkout, walk) else {
            run.apply(
                &reading,
                lockfiles::BASIS,
                "full",
                Some(lockfiles::NONE_FOUND_NOTE),
                &Gap::default(),
                &[],
            )?;
            continue;
        };
        let commit = lockfiles::commit(&checkout.path, &homes).unwrap_or_else(|g| {
            guarded.insert(g);
            "unknown".to_string()
        });
        for (path, size) in found.lockfiles() {
            manifest.push_str(&format!("{path}\t{size}\t{commit}\n"));
        }
        // Files with the bytes and the build of the last full reading are not parsed again: the
        // reading would write its coverage, full with no note, and nothing else (`unchanged.rs`).
        let files = found.files();
        if let Some(files) = &files
            && unchanged::same(run.tx, &reading, files)?
        {
            store::put_coverage(run.tx, &reading, "full", None, &Gap::default())?;
            unchanged::record(run.tx, &reading, files)?;
            continue;
        }
        let o = found.read(&id);
        run.apply(
            &reading,
            lockfiles::BASIS,
            o.completeness,
            o.reason.as_deref(),
            &o.gap,
            &o.statements,
        )?;
        if let (Some(files), "full") = (&files, o.completeness) {
            unchanged::record(run.tx, &reading, files)?;
        }
    }
    let guarded: Vec<PathBuf> = guarded.into_iter().collect();
    not_looked_into_when_met(run, lockfiles::READER, &guarded, &args.home)?;
    let dir = run.home.join("raw").join(&run_id);
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join("lockfiles.txt"), manifest)?;
    Ok(used_walks)
}

/// How one reading is written: its coverage, and how its statements are compared with what is
/// live. A reading of which entries are there is compared as a whole reading even when some of
/// its units could not be read, since what it knew of those is held back (`may_go`): what is
/// gone from a unit read in full is then gone.
struct Applied<'a> {
    completeness: &'a str,
    reason: Option<&'a str>,
    gap: &'a Gap,
    compared: &'a str,
}

/// Watched-place change tags counted by the watcher (`"new"`, `"changed"`, `"gone"`).
type Rows = Vec<[&'static str; 1]>;

/// One reading of which entries a kind of place holds in one scope.
struct Placed {
    scope: String,
    watched_as: &'static str,
    kind: String,
    look: look::Look,
    /// Why the checkout's hooks were not looked at where they were: its `.git` is a file, or
    /// the checkout itself is no longer a folder there.
    elsewhere: Option<String>,
    /// The completeness, reason and cause the reading says, where its reader gives them.
    coverage: Option<(&'static str, Option<String>, Option<Cause>)>,
    /// The checkouts it looks into, by their paths as ids name them: the one whose hooks it
    /// reads, or every checkout for a reading over checkouts.
    checkouts: Vec<String>,
}

impl Placed {
    /// The checkout whose hooks Git's configuration told, when this reading read what it told,
    /// as only a reading of a checkout's hooks does (`watched::look_checkout`).
    fn told(&self) -> Option<&String> {
        (self.checkouts.first())
            .filter(|c| self.look.read_units().contains(&watched::hooks_told(c)))
    }
}

/// The reading of a checkout's hooks that were not looked at where they are, and why: it read
/// nothing, and covers nothing.
fn elsewhere(cause: Cause, why: String) -> (look::Look, Option<String>) {
    let mut look = look::Look::default();
    look.short(cause, why.clone());
    look.unplaced();
    (look, Some(why))
}

/// A reading of this machine over its checkouts speaks only for the checkouts it looked into.
/// What the store holds about the others, in a folder macOS asks permission for, outside the
/// folder a run was pointed at, or not checked, is kept as it was: read as gone by one
/// reading, it would be read as new by the next, a finding about every project there.
struct Visited {
    /// The checkouts the store holds on this machine, by their path as ids name them.
    held: BTreeSet<String>,
    /// The checkouts the reading looked into.
    looked: BTreeSet<String>,
    /// Whether checkouts were ever looked for on this machine, by this run or before it.
    looked_for: bool,
}

impl Visited {
    fn of(
        tx: &rusqlite::Transaction,
        machine: &str,
        looked: &[checkouts::Checkout],
    ) -> rusqlite::Result<Visited> {
        let prefix = format!("checkout:{machine}/");
        let held = tx
            .prepare(
                "SELECT DISTINCT subject FROM assertion
                 WHERE layer = 'live' AND predicate = 'located_on'
                   AND substr(subject, 1, length(?1)) = ?1",
            )?
            .query_map([&prefix], |r| r.get::<_, String>(0))?
            .map(|id| id.map(|id| id[prefix.len()..].to_string()))
            .collect::<rusqlite::Result<_>>()?;
        let looked_for = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM coverage WHERE scope = ?1 AND reader IN (?2, ?3))",
            rusqlite::params![machine, checkouts::READER, agent_folders::READER],
            |r| r.get(0),
        )?;
        Ok(Visited {
            held,
            looked: looked.iter().map(|c| c.rel.clone()).collect(),
            looked_for,
        })
    }

    /// Why a reading over this machine's checkouts is not whole, with its cause: the walk that
    /// finds them failed, or checkouts the store holds were not looked into.
    fn missed<'a>(&self, walk_failure: Option<&'a str>) -> Option<(&'a str, Cause)> {
        let omitted = !self.held.is_subset(&self.looked);
        walk_failure
            .map(|why| (why, Cause::Failed))
            .or(omitted.then_some(("known checkouts were not looked into", Cause::NotGiven)))
    }

    /// The checkout a path as ids name it belongs to: the deepest one the store holds or the
    /// reading looked into whose folder holds it.
    fn owner(&self, path: &str) -> Option<&String> {
        (self.held.iter().chain(&self.looked))
            .filter(|rel| known::within(path, rel))
            .max_by_key(|rel| rel.len())
    }
}

/// Reads the watched places, moves what they hold through the lifecycle and raises what the
/// rules find, all in the run's transaction. `immunity run` calls it among the other readers; a
/// small run of the watched places alone calls it with nothing else, and with `only` the
/// readings, by scope and kind, that a change touched. Returns the rows printed under the
/// report line and how many findings it opened.
fn watch_places(
    run: &mut Run,
    args: &Args,
    checkouts: &[checkouts::Checkout],
    only: Option<&BTreeSet<watch::Reading>>,
    walk_failure: Option<&str>,
    parsed: &mut git_hooks::Parsed,
) -> Result<(Rows, usize), Box<dyn Error>> {
    let (rows, seen) = read_watched(run, args, checkouts, only, walk_failure, parsed)?;
    let mut opened = findings::detect(run.tx, run.run_id, run.at, &seen)?;
    targets::evidence(run.tx, run.run_id)?;
    opened += usize::from(findings::first_read(
        run.tx,
        run.run_id,
        run.at,
        run.machine,
    )?);
    Ok((rows, opened))
}

/// Settles the run (`Run::settle`): the rows of what is gone join `rows`, and the rules raise
/// what they find in it. Returns how many findings it opened.
fn settled(run: &mut Run, rows: &mut Rows) -> rusqlite::Result<usize> {
    let (gone, seen) = run.settle()?;
    rows.extend(gone);
    findings::detect(run.tx, run.run_id, run.at, &seen)
}

/// Reads the watched places of this machine and the hooks of every checkout the run holds.
/// Which entries a place holds is one reading per kind and scope; the content of each file is
/// a reading of its own, scoped to the file, so a file that cannot be read changes nothing
/// about it and nothing else. Each difference is judged by `baseline.rs`: a change, the
/// baseline, or read for the first time. Returns the rows the run prints after its line:
/// change, kind, path and why, where paths are text from the machine; and what changed, for
/// the rules. What the line counts is read back from the store by `status::summary`.
///
/// With `only`, it makes only those readings, each whole, and writes coverage for them alone:
/// what it did not read keeps the coverage, and the time, of the reading that last read it.
fn read_watched(
    run: &mut Run,
    args: &Args,
    checkouts: &[checkouts::Checkout],
    only: Option<&BTreeSet<watch::Reading>>,
    walk_failure: Option<&str>,
    parsed: &mut git_hooks::Parsed,
) -> Result<(Rows, Vec<observed::Observed>), Box<dyn Error>> {
    let (run_id, machine) = (run.run_id.to_string(), run.machine.to_string());
    let wanted = |scope: &str, kind: &str| {
        only.is_none_or(|o| o.contains(&(scope.to_string(), kind.to_string())))
    };
    let mut rows: Rows = Vec::new();
    let mut seen = Vec::new();
    let mut observe = |change: &'static str, place: &str, file: &str| {
        seen.push(observed::Observed {
            change,
            place: place.to_string(),
            file: file.to_string(),
        });
    };
    let roots = watched::Roots {
        home: &args.home,
        system: &args.system_root,
    };
    let rels: Vec<String> = checkouts.iter().map(|c| c.rel.clone()).collect();
    // The checkouts the store ever knew, read at most once for the whole reading: only the walk
    // and the reading of agents' sessions place one, and what this reading retracts stays known.
    let mut known = None;
    // What an earlier run read and this build has no row for is closed as retired before any
    // reading compares with it: not shown as watched, never told as removed, and said once in
    // the run's line (`run`), the watcher's included. Only a reading of every place does it: a
    // build's rows change between runs, never between two looks of a watcher, which would pay
    // for it at every change.
    if only.is_none() {
        let known = known.insert(baseline::past_checkouts(run.tx)?);
        let r = Reading {
            reader: watched::READER,
            scope: &machine,
            kind: "",
            run_id: &run_id,
            at: run.at,
            observed_at: run.at,
        };
        look::retire_unread(run.tx, &r, known)?;
    }
    // Whether a thing is new where a reading of its kind in another scope placed it is told by
    // what was placed when the run began, whatever order the readings come in.
    run.settle.at_start = lifecycle::placements(run.tx, watched::READER)?;
    let mut placed = Vec::new();
    for (watched_as, kind) in watched::kinds() {
        if kind == watched::HOOK_KIND || kind == targets::KIND || !wanted(&machine, kind) {
            continue;
        }
        placed.push(Placed {
            scope: machine.clone(),
            watched_as,
            kind: kind.to_string(),
            look: watched::look_machine(&roots, kind),
            elsewhere: None,
            coverage: None,
            checkouts: Vec::new(),
        });
    }
    let homes = watched::homes(&args.home);
    let homes = [homes[0].as_path(), homes[1].as_path()];
    let given_root = args.checkouts_root.as_ref().and_then(|root| {
        if homes
            .iter()
            .any(|home| guarded::folder_of(root, home).is_some())
        {
            Some((root, root.canonicalize().ok()?))
        } else {
            None
        }
    });
    let mut git = None;
    for c in checkouts {
        let scope = format!("checkout:{machine}/{}", c.rel);
        if !wanted(&scope, watched::HOOK_KIND) {
            continue;
        }
        let git = git.get_or_insert_with(|| {
            let last = std::mem::take(parsed);
            git_hooks::Config::new(&args.home, &args.system_root, &homes, last)
        });
        // A walk pointed into a guarded folder may read its checkout. The paths in
        // Git config do not extend that permission to another guarded location.
        // The walk names a checkout under the root as given or made real: both names are allowed.
        let names = given_root.as_ref().and_then(|(root, real)| {
            let rest = (c.path.strip_prefix(root))
                .or_else(|_| c.path.strip_prefix(real))
                .ok()?;
            Some([root.join(rest), real.join(rest)])
        });
        let names = names.as_ref().map(|[a, b]| [a.as_path(), b.as_path()]);
        let given = names.as_ref().map_or(&[][..], |names| names.as_slice());
        let folder = git.folder(&c.path, &args.home, &homes, given);
        let (look, elsewhere) = match watched::look_checkout(c, &args.home, homes, folder, given) {
            watched::Hooks::GitFile => elsewhere(Cause::NoReader, watched::GIT_FILE.to_string()),
            watched::Hooks::Looked(look) => (*look, None),
        };
        // Every checkout is read, those with no hooks too: the first hook planted in a
        // checkout the store already held is then new, not the baseline. Hooks kept elsewhere
        // were not looked at.
        placed.push(Placed {
            scope,
            watched_as: watched::HOOK,
            kind: watched::HOOK_KIND.to_string(),
            look,
            elsewhere,
            coverage: None,
            checkouts: vec![c.rel.clone()],
        });
    }
    // A checkout the store holds that is still there in another form, as a link where its
    // folder was: it is not gone, and its hooks are not looked at through the link.
    let start = checkouts::start(args.checkouts_root.as_deref(), &args.home);
    for rel in checkouts::moved(run.tx, &machine, &start)? {
        let scope = format!("checkout:{machine}/{rel}");
        if !wanted(&scope, watched::HOOK_KIND) {
            continue;
        }
        let (look, elsewhere) = elsewhere(Cause::Failed, format!("{rel} {}", checkouts::MOVED));
        placed.push(Placed {
            scope,
            watched_as: watched::HOOK,
            kind: watched::HOOK_KIND.to_string(),
            look,
            elsewhere,
            coverage: None,
            checkouts: vec![rel],
        });
    }
    if let Some(git) = git {
        *parsed = git.kept();
    }
    // Each way code runs by itself that is read here, in every checkout or in the home
    // folder, as one reading of this machine. Before checkouts were ever looked for on this
    // machine a reading over them would look into none and say that it read every checkout,
    // so it is not made then; and what is held about a checkout not looked into is kept as
    // it was: the reading names those checkouts as not looked into (`look::Look::short_of`).
    let visited = Visited::of(run.tx, &machine, checkouts)?;
    for point in autorun::POINTS.iter().filter(|p| p.read_here()) {
        if !wanted(&machine, &point.kind()) {
            continue;
        }
        let (mut looked, over) = match point.scope {
            autorun::Scope::Home => (
                autorun::look_all(point, [(args.home.as_path(), "")].into_iter(), &args.home),
                Vec::new(),
            ),
            _ if !visited.looked_for && walk_failure.is_none() => continue,
            _ => (
                autorun::look_all(
                    point,
                    checkouts.iter().map(|c| (c.path.as_path(), c.rel.as_str())),
                    &args.home,
                ),
                rels.clone(),
            ),
        };
        let missed = visited
            .missed(walk_failure)
            .filter(|_| point.scope == autorun::Scope::Checkout);
        if let Some((why, cause)) = missed {
            let unvisited = visited.held.difference(&visited.looked).map(Unit::whole);
            looked.look.short_of(unvisited, cause, why.to_string());
        }
        let (completeness, reason) = looked.coverage(point);
        let cause = looked.look.cause();
        placed.push(Placed {
            scope: machine.clone(),
            watched_as: point.watched_as().unwrap_or_default(),
            kind: point.kind(),
            coverage: Some((completeness, reason, cause)),
            look: looked.look,
            elsewhere: None,
            checkouts: over,
        });
    }

    // A file that could not be read is weighed by everything this pass read, before any row.
    let mut looks: Vec<&mut look::Look> = placed.iter_mut().map(|p| &mut p.look).collect();
    closed::settle(run.tx, &machine, &roots, &mut looks, &[])?;
    // What the startup items name as the programs they start, read once every other kind is read
    // and settled: a program another kind reads is that kind's alone, and what this pass read is
    // evidence for one that could not be opened (`targets::read`). At a check only, since a
    // watcher neither subscribes to them nor reads them.
    let targets = if only.is_none() && !run_id.starts_with(store::WATCH_RUN) {
        let all: Vec<&look::Look> = placed.iter().map(|p| &p.look).collect();
        let items: Vec<&look::Look> = (placed.iter())
            .filter(|p| targets::runs_of(p.watched_as).is_some())
            .map(|p| &p.look)
            .collect();
        let (look, read) = targets::read(run.tx, &machine, &roots, &items, &all)?;
        // What each startup item runs, told or not, is a unit of its own (`fault.rs`).
        let (tx, kind) = (run.tx, targets::KIND);
        baseline::record(tx, watched::READER, kind, &run_id, run.at, &read.told, &[])?;
        for unit in &read.untold {
            baseline::judged_unread(tx, watched::READER, kind, unit, &run_id)?;
        }
        let (completeness, reason, gap) = read.coverage(&look);
        placed.push(Placed {
            scope: machine.clone(),
            watched_as: targets::TARGET,
            kind: targets::KIND.to_string(),
            look,
            elsewhere: None,
            coverage: Some((completeness, reason, gap.cause)),
            checkouts: Vec::new(),
        });
        Some((read, gap))
    } else {
        None
    };
    // The raw copy: kind, path, checksum and link target, one line per entry; never content.
    let mut raw = String::new();
    let mut lines: Vec<Vec<usize>> = Vec::new();
    let mut n = 0;
    for p in &placed {
        let mut mine = Vec::new();
        for e in &p.look.entries {
            let content = match &e.content {
                watched::Content::Unread(_, why, _) => format!("not read: {why}"),
                other => other.literal().unwrap_or_default(),
            };
            let link = e.link.as_deref().unwrap_or_default();
            raw.push_str(&format!(
                "{}\t{}\t{}\t{}\n",
                e.watched_as,
                watched::field(&e.unit.to_string()),
                watched::field(&content),
                watched::field(link)
            ));
            n += 1;
            mine.push(n);
        }
        lines.push(mine);
    }
    // A reading of some places is kept apart from one of every place, so that neither is saved
    // again only because the other came between.
    let raw_name = if only.is_some() {
        watched::RAW_SOME
    } else {
        watched::RAW
    };
    let raw_file = run.keep_raw(watched::READER, raw_name, raw.as_bytes())?;
    // A place new in a new worktree, the same as in another checkout of its repository as this
    // reading read it, raises no finding (`worktrees.rs`).
    let siblings = worktrees::Siblings::of(run.tx, &machine, &run_id, checkouts, &args.home)?;
    let read: BTreeMap<&Unit, &watched::Entry> = placed
        .iter()
        .flat_map(|p| &p.look.entries)
        .map(|e| (&e.unit, e))
        .collect();
    let first_check = !baseline::checked_before(run.tx, &run_id)?;
    // What was read for the first time, by the place that holds it.
    let mut first_reads: BTreeMap<String, usize> = BTreeMap::new();
    let known = match known {
        Some(known) => known,
        None if placed.iter().any(|p| p.told().is_some()) => baseline::past_checkouts(run.tx)?,
        None => BTreeSet::new(),
    };

    for (p, mine) in placed.iter().zip(&lines) {
        let reading = Reading {
            reader: watched::READER,
            scope: &p.scope,
            kind: &p.kind,
            run_id: &run_id,
            at: run.at,
            observed_at: run.at,
        };
        let tx = run.tx;
        let judge = baseline::Judge {
            tx,
            reader: watched::READER,
            kind: &p.kind,
            run_id: &run_id,
            first_check,
            checkouts: &p.checkouts,
        };
        let file_id = |unit: &Unit| format!("file:{machine}/{unit}");
        let tg = targets.as_ref().filter(|_| p.kind == targets::KIND);
        // A program newly named after its kind was first read is a change, which its item's
        // rule tells; before, what is named is read for the first time.
        let targets_read = tg.is_some()
            && store::read_before(tx, watched::READER, &machine, targets::KIND, &run_id)?;
        let hooks = p
            .checkouts
            .first()
            .filter(|_| p.kind == watched::HOOK_KIND)
            .map(|c| Unit::whole(format!("{c}/.git/hooks")));
        // Whether an earlier run told the folder this checkout's hooks are run from.
        let told_before = match p.checkouts.first() {
            Some(c) => judge.part_read_before(&watched::hooks_told(c))?,
            None => false,
        };
        let verdict_for = |unit: &Unit| -> rusqlite::Result<Verdict> {
            let verdict = judge.verdict(unit)?;
            if verdict == Verdict::FirstRead && targets_read {
                return Ok(Verdict::Change);
            }
            if verdict == Verdict::FirstRead
                && let Some(hooks) = &hooks
            {
                // A hook is judged as if in `.git/hooks`, as a path outside belongs to its
                // checkout too. Only a folder told before shows that Git now runs hooks from
                // another one; a folder told for the first time is new only in a new checkout.
                let there = Unit::whole(format!(
                    "{hooks}/{}",
                    unit.path.rsplit('/').next().unwrap_or_default()
                ));
                if told_before {
                    return judge.verdict(&there);
                }
                if judge.facts(&there)?.in_new_checkout {
                    return Ok(Verdict::Change);
                }
            }
            Ok(verdict)
        };
        // The place a thing read for the first time is told by: its checkout, the folder that
        // was listed, or its file.
        let group = |unit: &Unit| {
            if let Some(c) = judge.checkout_of(&unit.path) {
                return c.to_string();
            }
            let folder = baseline::parent(&unit.path);
            if p.look
                .read_units()
                .iter()
                .any(|r| r.part.is_empty() && r.path == folder)
            {
                folder.to_string()
            } else {
                unit.path.clone()
            }
        };
        let mut statements = Vec::new();
        let mut units = HashMap::new();
        for (e, line) in p.look.entries.iter().zip(mine) {
            let subject = file_id(&e.unit);
            units.insert(subject.clone(), &e.unit);
            let source_ref = format!("{raw_file}:{line}");
            statements.push(Statement {
                subject: subject.clone(),
                predicate: "watched_as",
                object: e.watched_as.to_string(),
                source_ref: source_ref.clone(),
            });
            if let Some((t, _)) = tg {
                statements.extend(t.by(&e.unit, &subject, &source_ref));
            }
            statements.push(Statement {
                subject,
                predicate: "located_on",
                object: p.scope.clone(),
                source_ref,
            });
        }
        // What the reading does not cover keeps what was known of it (`look::Look::covers`), so
        // that the rest of the reading is compared whole: what is gone from a unit read in full
        // is gone, whatever failed elsewhere. A part of a file that could not be read, its
        // neighbours read, keeps only its own. Hooks kept elsewhere keep all of theirs.
        let held = baseline::units_of(tx, &reading)?;
        let may_go = |subject: &str| p.look.covers(held.get(subject));
        baseline::remember_units(tx, &reading, &units)?;
        let (completeness, reason) = if let Some((completeness, reason, _)) = &p.coverage {
            (*completeness, reason.clone())
        } else if p.kind == watched::HOOK_KIND && p.look.entries.is_empty() {
            match p.look.completeness() {
                ("full", _) => ("full", Some(watched::NO_HOOKS.to_string())),
                other => other,
            }
        } else {
            p.look.completeness()
        };
        // A place that could not be looked at failed; one that leads into a folder macOS asks
        // permission for was not given; hooks kept elsewhere have no reader.
        let mut gap = if let Some((_, gap)) = tg {
            gap.clone()
        } else if let Some((_, _, cause)) = &p.coverage {
            Gap::when(*cause)
        } else {
            let mut gap = Gap::when(p.look.cause());
            if p.elsewhere.as_deref() == Some(watched::GIT_FILE) {
                gap.lacks.push(Lack::new(watched::HOOKS_ELSEWHERE, None));
            }
            gap
        };
        gap.not_read = p.look.not_read_rows();
        let with_basis: Vec<(&str, &Statement)> =
            statements.iter().map(|s| (watched::BASIS, s)).collect();
        let applied = Applied {
            completeness,
            reason: reason.as_deref(),
            gap: &gap,
            compared: "full",
        };
        // Collector launch daemons in `/Library/LaunchDaemons` whose read bytes match what this
        // build's `install` writes: journaled with a note and not raised by `watched.autostart`.
        let own_collector: BTreeSet<String> = p
            .look
            .entries
            .iter()
            .filter(|e| events::own_collector_daemon(e))
            .map(|e| file_id(&e.unit))
            .collect();
        let mut judged: HashMap<String, Verdict> = HashMap::new();
        let (events, _) = run.apply_noted(
            &reading,
            &applied,
            &with_basis,
            &may_go,
            &mut |e| {
                if e.kind != "added" {
                    return Ok(Verdict::Change);
                }
                if let Some(v) = judged.get(&e.subject) {
                    return Ok(*v);
                }
                let Some(unit) = units.get(&e.subject) else {
                    return Ok(Verdict::FirstRead);
                };
                let v = verdict_for(unit)?;
                judged.insert(e.subject.clone(), v);
                Ok(v)
            },
            &|e| {
                own_collector
                    .contains(&e.subject)
                    .then_some(events::OWN_DAEMON_NOTE)
            },
        )?;
        let mut new = BTreeSet::new();
        for (e, verdict) in events {
            // A hook another checkout's reading placed when this run began is not new here.
            let elsewhere = run.placed_at_start(&reading, &e.subject)?;
            match (verdict, e.kind, e.predicate.as_str()) {
                (Verdict::Change, "added", "watched_as") => {
                    let Some(unit) = units.get(&e.subject).copied() else {
                        continue;
                    };
                    match siblings.same_as(unit, &read) {
                        Some((checkout, there)) => {
                            let content = read.get(unit).and_then(|e| e.content.literal());
                            let ids = (format!("checkout:{machine}/{checkout}"), file_id(&there));
                            worktrees::journal(
                                run.tx, &reading, &e.subject, content, &ids.0, &ids.1,
                            )?;
                        }
                        None if elsewhere || own_collector.contains(&e.subject) => {}
                        None => {
                            // As it is watched now: a key apart from its row is of its own kind
                            // (`autorun::Apart`).
                            observe("new", e.new.as_deref().unwrap_or_default(), &e.subject);
                        }
                    }
                    rows.push(["new"]);
                    // A hook watched elsewhere keeps its content compared: it is not new here.
                    if !elsewhere {
                        new.insert(e.subject);
                    }
                }
                (Verdict::FirstRead, "added", "watched_as") => {
                    // The same as in another checkout of its repository, which the store
                    // reads: nothing to tell, and the journal says where it is the same.
                    let Some(unit) = units.get(&e.subject).copied() else {
                        continue;
                    };
                    if let Some((checkout, there)) = siblings.same_as(unit, &read) {
                        let content = read.get(unit).and_then(|e| e.content.literal());
                        let ids = (format!("checkout:{machine}/{checkout}"), file_id(&there));
                        worktrees::journal(run.tx, &reading, &e.subject, content, &ids.0, &ids.1)?;
                        continue;
                    }
                    *first_reads.entry(group(unit)).or_default() += 1;
                }
                _ => {}
            }
        }
        // What is there and could not be read, or leads where it is not looked into, is judged
        // by the same three cases as what was read, once while it stays so. Losing sight of a
        // unit read before is a change, and so is a thing new to a listing or in a new
        // checkout: found by the rule of its kind, with why. What was known of it is kept, so
        // reading it again later brings what changed meanwhile as changes. Hooks no longer
        // where they were are lost sight of when they were read there before; a new worktree's
        // hooks were never here.
        let unread_now: Vec<(Unit, String)> = match (&p.elsewhere, &hooks) {
            (Some(why), Some(unit)) if judge.read_before(&unit.path)? => {
                vec![(unit.clone(), why.clone())]
            }
            (Some(_), _) => Vec::new(),
            (None, _) => (p.look.not_read())
                .map(|u| (u.unit.clone(), u.why.clone()))
                .collect(),
        };
        // A part of a file that could not be read is judged as itself, so that losing sight
        // of the whole file later is a change of its own.
        for (unit, why) in &unread_now {
            if baseline::judged_unread(tx, watched::READER, &p.kind, unit, &run_id)? {
                continue;
            }
            let id = file_id(unit);
            match verdict_for(unit)? {
                Verdict::Change => {
                    lost_sight(run.tx, &reading, &id, why)?;
                    observe(findings::NOT_READ, p.watched_as, &id);
                }
                Verdict::FirstRead => {
                    *first_reads.entry(group(unit)).or_default() += 1;
                }
                Verdict::Baseline => {}
            }
        }
        // The units a failure said as a whole names are marked with it and raise nothing.
        for unit in p.look.named_units() {
            baseline::judged_unread(tx, watched::READER, &p.kind, unit, &run_id)?;
        }
        // Told where Git runs the checkout's hooks from, the reading found absent what it did
        // not reach in the checkout, as a folder no longer configured.
        if let Some(c) = p.told() {
            let (reader, kind) = (watched::READER, &p.kind);
            baseline::found_absent_within(tx, reader, kind, &machine, &known, c, &run_id)?;
        }

        for (e, line) in p.look.entries.iter().zip(mine) {
            if tg.is_some_and(|(t, _)| t.judged_elsewhere(&e.unit)) {
                continue;
            }
            let id = file_id(&e.unit);
            let source_ref = format!("{raw_file}:{line}");
            let mut statements = Vec::new();
            if let Some(literal) = e.content.literal() {
                statements.push(Statement {
                    subject: id.clone(),
                    predicate: "has_content",
                    object: literal,
                    source_ref: source_ref.clone(),
                });
            }
            if let Some((t, _)) = tg {
                statements.extend(t.signature(&e.unit, &id, &source_ref));
            }
            if let Some(link) = &e.link {
                statements.push(Statement {
                    subject: id.clone(),
                    predicate: "links_to",
                    object: link.clone(),
                    source_ref,
                });
            }
            let read_before =
                store::read_before(tx, watched::READER, &id, watched::CONTENT, &run_id)?;
            let (completeness, reason, gap) =
                watched::content_coverage(&e.content, e.link.is_some());
            let reading = Reading {
                scope: &id,
                kind: watched::CONTENT,
                ..reading
            };
            let lost = completeness != "full"
                && store::read_full_before(tx, watched::READER, &id, watched::CONTENT, &run_id)?;
            // The content of a file judged in this reading is judged with it; content read for
            // the first time in a file read before was read for the first time.
            let entry = judged.get(&id).copied();
            let applied = Applied {
                completeness,
                reason,
                gap: &gap,
                compared: completeness,
            };
            let own_daemon = own_collector.contains(&id);
            let (events, _) = run.apply_noted(
                &reading,
                &applied,
                &statements
                    .iter()
                    .map(|s| (watched::BASIS, s))
                    .collect::<Vec<_>>(),
                &|_| true,
                &mut |ev| {
                    Ok(match (ev.kind, entry) {
                        ("added", Some(v)) => v,
                        ("added", None) if !read_before => Verdict::FirstRead,
                        _ => Verdict::Change,
                    })
                },
                &|_| own_daemon.then_some(events::OWN_DAEMON_NOTE),
            )?;
            if events.iter().any(|(_, v)| *v == Verdict::FirstRead) && entry.is_none() {
                *first_reads.entry(group(&e.unit)).or_default() += 1;
            }
            // A change of where the file leads is told by its row's own kind, also on an entry
            // new in this run; a change of what the entry holds, by the entry's
            // (`autorun::Apart`). One observation for each kind and thing: the entry's own kind
            // of a new entry was decided at its arrival, told or the same as in a sibling.
            let changed: BTreeSet<&str> = events
                .iter()
                .filter(|(_, v)| *v == Verdict::Change)
                .map(|(ev, _)| match ev.predicate.as_str() {
                    "links_to" => p.watched_as,
                    _ => e.watched_as,
                })
                .collect();
            // A program a startup item runs, updated by its publisher, or one of the collector's
            // own launch daemons matching what this build installs, raises nothing: the journal
            // holds the change.
            let quiet = tg.is_some_and(|(t, _)| t.quiet(&e.unit)) || own_daemon;
            for &place in &changed {
                if !(new.contains(&id) && place == e.watched_as) && !quiet {
                    observe("changed", place, &id);
                }
            }
            if !changed.is_empty() && !new.contains(&id) {
                rows.push(["changed"]);
            }
            let content_unit = Unit::whole(&id);
            if completeness == "full" {
                baseline::read_again(tx, watched::READER, watched::CONTENT, &id)?;
            } else if lost
                && !baseline::judged_unread(
                    tx,
                    watched::READER,
                    watched::CONTENT,
                    &content_unit,
                    &run_id,
                )?
            {
                lost_sight(run.tx, &reading, &id, reason.unwrap_or_default())?;
                observe(findings::NOT_READ, e.watched_as, &id);
            }
        }
        baseline::record(
            run.tx,
            watched::READER,
            &p.kind,
            &run_id,
            run.at,
            p.look.read_units(),
            p.look.seen_units(),
        )?;
    }
    // One journal entry per place read for the first time, which the finding that tells them
    // rests on.
    for (place, n) in first_reads {
        let id = if rels.iter().any(|r| r == &place) {
            format!("checkout:{machine}/{place}")
        } else {
            format!("file:{machine}/{place}")
        };
        run.tx.execute(
            "INSERT INTO journal (at, run_id, entry, reader, scope, subject, new_value)
             VALUES (?1, ?2, 'place_first_read', ?3, ?4, ?5, ?6)",
            rusqlite::params![run.at, run_id, watched::READER, machine, id, n.to_string()],
        )?;
    }
    let mut guarded: Vec<PathBuf> = placed
        .iter()
        .flat_map(|p| p.look.guarded.iter().cloned())
        .collect();
    // Which folders macOS asks permission for the reader met is said by a reading of every
    // place: one of some places did not meet those the others lead into. A watcher reads no
    // program the startup items run, so a folder only a program led into stays named until a
    // check reads the programs again.
    if only.is_none() {
        if targets.is_none() {
            let latest = format!("SELECT {}", store::latest_id_of("?1", "?2", "?3"));
            let named = [watched::READER, machine.as_str(), guarded::KIND];
            let latest: Option<i64> = run.tx.query_row(&latest, named, |r| r.get(0))?;
            let rows = store::unread_of(run.tx, &Vec::from_iter(latest))?;
            let paths = rows.into_iter().flatten().filter_map(|u| u.path);
            guarded.extend(paths.map(|path| args.home.join(path)));
        }
        guarded.sort();
        guarded.dedup();
        not_looked_into_when_met(run, watched::READER, &guarded, &args.home)?;
    }
    if placed.iter().any(|p| {
        !p.look.entries.is_empty() || p.look.not_read().next().is_some() || p.elsewhere.is_some()
    }) {
        run.readers += 1;
    }
    Ok((rows, seen))
}

/// Journals that a unit an earlier run read in full is there and could not be read now, with
/// why: what a finding about it rests on.
fn lost_sight(
    tx: &rusqlite::Transaction,
    r: &Reading,
    id: &str,
    why: &str,
) -> rusqlite::Result<()> {
    store::put_entity(tx, id)?;
    tx.execute(
        "INSERT INTO journal (at, run_id, entry, reader, scope, kind, subject, new_value)
         VALUES (?1, ?2, 'not_read', ?3, ?4, ?5, ?6, ?7)",
        rusqlite::params![r.at, r.run_id, r.reader, r.scope, r.kind, id, why],
    )?;
    Ok(())
}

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

// ---- Integrity of what is installed: see src/integrity.rs. ----

/// Reads application bundles, Homebrew kegs, global npm packages and applications' code under
/// Application Support, one reading per kind scoped to this machine. A first reading of a kind
/// is its baseline, which `immunity status` counts as nothing new. Returns what changed while its
/// version stayed, for the rules.
fn read_integrity(run: &mut Run, args: &Args) -> Result<Vec<observed::Observed>, Box<dyn Error>> {
    let (run_id, machine) = (run.run_id.to_string(), run.machine.to_string());
    let roots = integrity::Roots {
        home: &args.home,
        system: &args.system_root,
        store: &args.store,
    };
    let mut kinds = integrity::read(run.tx, &roots, &machine)?;
    let (raw, lines) = integrity::raw(&kinds);
    let raw_file = run.keep_raw(integrity::READER, integrity::RAW, raw.as_bytes())?;
    let moved = keep_lists(
        run,
        kinds.iter_mut().enumerate().flat_map(|(ki, k)| {
            let kind = k.kind;
            k.things
                .iter_mut()
                .enumerate()
                .map(move |(ti, t)| ((ki, ti), kind, t))
        }),
    );
    let mut changed: Vec<integrity::Ask> = moved
        .into_iter()
        .map(|((ki, ti), since, changes)| integrity::Ask {
            kind: kinds[ki].kind,
            thing: &kinds[ki].things[ti],
            since,
            changes,
        })
        .collect();
    integrity::ask(&roots, &kinds, &mut changed);
    keep_changes(run, &changed);
    for (k, lines) in kinds.iter().zip(&lines) {
        let reading = Reading {
            reader: integrity::READER,
            scope: &machine,
            kind: k.kind,
            run_id: &run_id,
            at: run.at,
            observed_at: run.at,
        };
        let (completeness, reason, gap) = k.coverage();
        let statements = k.statements(&raw_file, lines);
        run.apply(
            &reading,
            integrity::BASIS,
            completeness,
            reason.as_deref(),
            &gap,
            &statements,
        )?;
    }
    if kinds.iter().any(|k| k.look.present > 0) {
        run.readers += 1;
    }
    let mut guarded: Vec<PathBuf> = kinds.iter().flat_map(|k| k.look.guarded.clone()).collect();
    guarded.extend(read_managers(run, args)?);
    guarded.sort();
    guarded.dedup();
    not_looked_into_when_met(run, integrity::READER, &guarded, &args.home)?;
    Ok(integrity::observed(run.tx, &run_id)?)
}

/// Each integrity subject's unique live `has_digest` value in `conn`; a subject with more than
/// one live row, left by a partial reading, maps to `None` and is not trusted.
fn live_digests(conn: &rusqlite::Connection) -> HashMap<String, Option<String>> {
    let mut out: HashMap<String, Option<String>> = HashMap::new();
    let Ok(mut stmt) = conn.prepare(
        "SELECT subject, object FROM assertion
         WHERE layer = 'live' AND reader = ?1 AND predicate = 'has_digest'",
    ) else {
        return out;
    };
    let Ok(rows) = stmt.query_map([integrity::READER], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    }) else {
        return out;
    };
    for row in rows.flatten() {
        out.entry(row.0)
            .and_modify(|v| *v = None)
            .or_insert(Some(row.1));
    }
    out
}

/// Keeps each thing's list of files, of its kind, as a raw copy of its own, written again only
/// when it moved, and returns what changed for each that moved from a list kept before, with
/// when the reading before began (`integrity::since`), asked before its list is replaced. Only
/// the latest list is kept. Each thing's list is dropped as soon as it is handled, before the
/// event log is opened. These copies are optional: a thing whose list cannot be kept is skipped,
/// and nothing here fails or holds up the reading.
fn keep_lists<'a>(
    run: &Run,
    things: impl Iterator<Item = ((usize, usize), &'static str, &'a mut integrity::Thing)>,
) -> Vec<((usize, usize), Option<i64>, integrity::Changes)> {
    let live = live_digests(run.tx);
    let mut changed = Vec::new();
    for (at, kind, t) in things {
        let Some(list) = t.list.take() else { continue };
        let input = integrity::list_input(&t.subject);
        let Ok(kept) = store::last_raw(run.tx, integrity::READER, &input) else {
            continue;
        };
        let file = kept
            .as_deref()
            .and_then(|path| integrity::kept_file(run.home, path, &input));
        let digest = t
            .facts
            .iter()
            .find(|(p, _)| *p == "has_digest")
            .map(|(_, o)| o.as_str());
        // Most lists do not move between checks: when the store's live digest matches and the
        // kept copy is a readable regular file of the same length within the cap, leave it as
        // it is without reading its bytes off disk.
        if live
            .get(&t.subject)
            .and_then(Option::as_deref)
            .is_some_and(|d| Some(d) == digest)
            && file.as_ref().is_some_and(|f| {
                open::open(f, open::Reach::Own, integrity::LIST_CAP)
                    .is_ok_and(|(_, m)| m.len() == list.len() as u64)
            })
        {
            continue;
        }
        let before = file
            .as_deref()
            .and_then(|f| open::read(f, open::Reach::Own, integrity::LIST_CAP).ok());
        let since = integrity::since(run.tx, kind, &input, run.run_id)
            .ok()
            .flatten();
        replace_raw(run, &input, kept, &list);
        if let Some(changes) = before.and_then(|b| integrity::compare(&b, &list)) {
            changed.push((at, since, changes));
        }
    }
    changed
}

/// Keeps what changed in each thing as a raw copy of its own, with who the log says wrote the
/// files when it could say (`integrity::ask`): a finding of the change reads it
/// (`integrity::files_changed`). Only the latest is kept, and one that cannot be kept is skipped.
fn keep_changes(run: &Run, changed: &[integrity::Ask]) {
    for c in changed {
        let input = integrity::changes_input(&c.thing.subject);
        if let (Ok(kept), Ok(bytes)) = (
            store::last_raw(run.tx, integrity::READER, &input),
            serde_json::to_vec(&c.changes),
        ) {
            replace_raw(run, &input, kept, &bytes);
        }
    }
}

/// Keeps a raw copy of an input of the integrity reader that no assertion points at, and then
/// removes the copy kept before, `kept`, once the new one is written and its row set. A copy that
/// cannot be kept leaves everything as it was. A copy left as it was, equal to the new bytes,
/// stays, and so does one at a path of another shape than `keep_raw` writes; a removal that
/// fails is ignored.
fn replace_raw(run: &Run, input: &str, kept: Option<String>, bytes: &[u8]) {
    let Ok(path) = run.keep_raw(integrity::READER, input, bytes) else {
        return;
    };
    let old = kept.filter(|old| *old != path);
    if let Some(file) = old.and_then(|old| integrity::kept_file(run.home, &old, input)) {
        let _ = std::fs::remove_file(file);
    }
}

/// The package managers on this Mac that no reader reads, named by kind: none read, with
/// what this build has no reader for; none, not given, when nothing was found but a place
/// leads into a folder macOS asks permission for; or full (`managers.rs`). Returns those
/// folders.
fn read_managers(run: &mut Run, args: &Args) -> rusqlite::Result<Vec<PathBuf>> {
    let (run_id, machine) = (run.run_id.to_string(), run.machine.to_string());
    let reading = Reading {
        reader: integrity::READER,
        scope: &machine,
        kind: managers::KIND,
        run_id: &run_id,
        at: run.at,
        observed_at: run.at,
    };
    let homes = watched::homes(&args.home);
    let homes = [homes[0].as_path(), homes[1].as_path()];
    let found = managers::found(&args.system_root, &homes);
    if !found.names.is_empty() {
        let reason = format!("{}{}", managers::NOT_READ, found.names.join(", "));
        let gap = Gap {
            cause: Some(Cause::NoReader),
            lacks: found
                .names
                .iter()
                .map(|name| Lack::new(managers::NO_READER, Some(name)))
                .collect(),
            ..Gap::default()
        };
        run.apply(&reading, integrity::BASIS, "none", Some(&reason), &gap, &[])?;
    } else if !found.guarded.is_empty() {
        let shown: Vec<String> = found
            .guarded
            .iter()
            .map(|g| guarded::shown(g, &args.home))
            .collect();
        let reason = format!("{}{}", guarded::NOT_LOOKED_INTO, shown.join(", "));
        let gap = guarded::gap(&found.guarded, &args.home);
        run.apply(&reading, integrity::BASIS, "none", Some(&reason), &gap, &[])?;
    } else {
        run.apply(
            &reading,
            integrity::BASIS,
            "full",
            None,
            &Gap::default(),
            &[],
        )?;
    }
    Ok(found.guarded)
}

// ---- End of integrity of what is installed. ----

// ---- What runs by itself and indicators: see src/autorun.rs and src/indicators.rs. ----

/// Which known ways a project runs code by itself each checkout holds, and which places of
/// the home folder this machine holds, read here or not, as one reading of this machine; and
/// apart, as before, the ways present that this build does not read, each with how many
/// checkouts hold it, and the places of the home folder. What is held about a checkout the run
/// did not look into is kept, and a reading over checkouts is full only when every checkout
/// the store holds was looked into and the walk did not fail.
fn read_other_autoruns(
    run: &mut Run,
    home: &Path,
    found: &[checkouts::Checkout],
    walk_failure: Option<&str>,
) -> Result<(), Box<dyn Error>> {
    let (run_id, machine, at) = (run.run_id.to_string(), run.machine.to_string(), run.at);
    let mut statements = Vec::new();
    for c in found {
        let checkout = format!("checkout:{machine}/{}", c.rel);
        for point in autorun::present(&c.path, autorun::Scope::Checkout, home) {
            statements.push(Statement {
                subject: checkout.clone(),
                predicate: autorun::HOLDS,
                object: point.name(),
                source_ref: c.rel.clone(),
            });
        }
    }
    let mut in_home = Vec::new();
    for point in autorun::present(home, autorun::Scope::Home, home) {
        statements.push(Statement {
            subject: machine.clone(),
            predicate: autorun::HOLDS,
            object: point.name(),
            source_ref: "~".to_string(),
        });
        if !point.read() {
            in_home.push(point.name());
        }
    }
    let on_machine = |kind| Reading {
        reader: watched::READER,
        scope: &machine,
        kind,
        run_id: &run_id,
        at,
        observed_at: at,
    };
    // Which ways each checkout holds is not a finding; its first reading is journaled as one.
    let present_kind = on_machine(autorun::PRESENT_KIND);
    let read_before = store::read_before(
        run.tx,
        present_kind.reader,
        present_kind.scope,
        present_kind.kind,
        present_kind.run_id,
    )?;
    // What is held about a checkout this run did not look into is held back as it was, so
    // the rest is compared whole, and the reading says why it is not.
    let visited = Visited::of(run.tx, &machine, found)?;
    let prefix = format!("checkout:{machine}/");
    let may_go = |subject: &str| {
        (subject.strip_prefix(&prefix))
            .is_none_or(|rel| !visited.held.contains(rel) || visited.looked.contains(rel))
    };
    let missed = visited.missed(walk_failure);
    let gap = Gap::when(missed.map(|(_, cause)| cause));
    let with_basis: Vec<(&str, &Statement)> =
        statements.iter().map(|s| (watched::BASIS, s)).collect();
    // The home folder is read whatever was missed, so the reading is never none.
    let applied = Applied {
        completeness: if missed.is_some() { "partial" } else { "full" },
        reason: missed.map(|(why, _)| why),
        gap: &gap,
        compared: "full",
    };
    // The ways a checkout found in this run holds are judged as finding it was.
    let tx = run.tx;
    let (_, held) = run.apply_judged(&present_kind, &applied, &with_basis, &may_go, &mut |e| {
        if !read_before {
            return Ok(Verdict::Baseline);
        }
        if e.kind != "added" {
            return Ok(Verdict::Change);
        }
        Ok(baseline::found_as(tx, run_id.as_str(), &e.subject)?.unwrap_or(Verdict::Change))
    })?;
    // The ways not read that checkouts hold, those held back as they were among them.
    let mut present: BTreeMap<String, usize> = BTreeMap::new();
    let said = statements.iter().map(|s| (&s.subject, &s.object));
    for (subject, object) in said.chain(held.iter().map(|(s, _, o)| (s, o))) {
        let way = autorun::ways().find(|(p, _)| p.name() == *object);
        if subject.starts_with(&prefix) && way.is_some_and(|(p, _)| !p.read()) {
            *present.entry(object.clone()).or_default() += 1;
        }
    }
    let (completeness, reason, gap) = if present.is_empty() {
        match missed {
            Some((why, cause)) if found.is_empty() => {
                ("none", Some(why.to_string()), Gap::of(cause))
            }
            Some((why, cause)) => ("partial", Some(why.to_string()), Gap::of(cause)),
            None => ("full", None, Gap::default()),
        }
    } else {
        let named: Vec<String> = present
            .iter()
            .map(|(name, n)| {
                format!(
                    "{name} in {}",
                    figures::counted(*n as i64, "checkout", "checkouts")
                )
            })
            .collect();
        let lacks = present
            .keys()
            .map(|name| Lack::new(autorun::OTHER_WAY, Some(name)))
            .collect();
        let gap = Gap {
            cause: Some(Cause::NoReader),
            lacks,
            ..Gap::default()
        };
        ("none", Some(format!("not read: {}", named.join("; "))), gap)
    };
    run.apply(
        &on_machine(autorun::OTHERS_KIND),
        watched::BASIS,
        completeness,
        reason.as_deref(),
        &gap,
        &[],
    )?;
    let (completeness, reason, gap) = if in_home.is_empty() {
        ("full", None, Gap::default())
    } else {
        let gap = Gap {
            cause: Some(Cause::NoReader),
            lacks: in_home
                .iter()
                .map(|name| Lack::new(autorun::OTHER_HOME, Some(name)))
                .collect(),
            ..Gap::default()
        };
        (
            "none",
            Some(format!("not read: {}", in_home.join("; "))),
            gap,
        )
    };
    run.apply(
        &on_machine(autorun::HOME_OTHERS_KIND),
        watched::BASIS,
        completeness,
        reason.as_deref(),
        &gap,
        &[],
    )?;
    Ok(())
}

/// Reads the list of indicators and matches it. The list is the file given, else the one
/// next to the store; neither there means not applicable, and nothing is written. A list
/// that cannot be read fails and the one read before is matched. Returns the files that
/// match an indicator they did not match before, for the rule. `not_told` are the checkouts
/// the store holds that the walk could not look at.
fn read_indicators(
    run: &mut Run,
    args: &Args,
    found: &[checkouts::Checkout],
    walk_failure: Option<&str>,
    not_told: &[String],
    walks: &BTreeMap<String, lockfiles::Walk>,
) -> Result<Vec<observed::Observed>, Box<dyn Error>> {
    let path = args
        .indicators
        .clone()
        .unwrap_or_else(|| run.home.join(indicators::LIST));
    if matches!(std::fs::symlink_metadata(&path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(Vec::new());
    }
    run.readers += 1;
    let (run_id, machine, at) = (run.run_id.to_string(), run.machine.to_string(), run.at);
    let on_machine = |kind: &'static str| Reading {
        reader: indicators::READER,
        scope: &machine,
        kind,
        run_id: &run_id,
        at,
        observed_at: at,
    };
    let given = open::read(&path, open::Reach::Given, indicators::CAP)
        .map_err(|e| e.to_string())
        .and_then(|bytes| Ok((indicators::parse(&bytes)?, bytes)));
    let (list, raw) = match given {
        Ok((list, bytes)) => {
            let raw = run.keep_raw(indicators::READER, indicators::LIST, &bytes)?;
            let note = format!("{} entries", list.entries);
            run.apply(
                &on_machine(indicators::LIST_KIND),
                indicators::BASIS,
                "full",
                Some(&note),
                &Gap::default(),
                &[],
            )?;
            (list, raw)
        }
        Err(why) => {
            let before = store::last_raw(run.tx, indicators::READER, indicators::LIST)?;
            let previous = before.and_then(|raw| {
                let bytes =
                    open::read(&run.home.join(&raw), open::Reach::Own, open::UNCAPPED).ok()?;
                Some((indicators::parse(&bytes).ok()?, raw))
            });
            let then = if previous.is_some() {
                "the list read before is matched"
            } else {
                "no list was read before"
            };
            run.apply(
                &on_machine(indicators::LIST_KIND),
                indicators::BASIS,
                "none",
                Some(&format!("{why}; {then}")),
                &Gap::of(Cause::Failed),
                &[],
            )?;
            match previous {
                Some(p) => p,
                None => return Ok(Vec::new()),
            }
        }
    };

    // What matches, as file id and indicator: hashes against watched files, the network
    // kinds against the texts read in checkouts; which texts were read; and what this run did
    // not read that could hold a match (`look.rs`), each by its path as ids name it after
    // `file:{machine}/`: a file that could not be read or looked at and a folder that could
    // not be listed, each with why; lockfiles found and not opened, and a project whose look
    // for lockfiles stopped at its limit, said together; and folders the look for lockfiles
    // leaves out by design, said by nothing. The walk for checkouts that failed and known
    // checkouts not looked into are no place.
    let mut matches = indicators::match_hashes(run.tx, &list)?;
    let (mut read, mut look) = (BTreeSet::new(), look::Look::default());
    let homes = watched::homes(&args.home);
    let homes = [homes[0].as_path(), homes[1].as_path()];
    for c in found {
        let texts = match walks.get(&c.rel) {
            Some(walk) => lockfiles::texts_from_walk(c, walk),
            None => lockfiles::read_as_text(c),
        };
        let in_project = |rel: &str| format!("{}/{rel}", c.rel);
        if !texts.not_opened.is_empty() {
            let n = figures::counted(texts.not_opened.len() as i64, "lockfile", "lockfiles");
            let units = texts.not_opened.iter().map(|f| Unit::whole(in_project(f)));
            let why = format!("{n} found and not opened in {}", c.rel);
            look.short_of(units, Cause::NoReader, why);
        }
        look.add(texts.look);
        let mut opened: Vec<(String, PathBuf)> = (texts.opened.into_iter())
            .map(|rel| (rel.clone(), c.path.join(rel)))
            .collect();
        use std::io::ErrorKind::{NotADirectory, NotFound};
        // The task file, or `.vscode` on its way, may be a link: it is made real first, and
        // not looked into where it leads into a guarded folder.
        let tasks = Unit::whole(in_project(autorun::TASKS));
        match guarded::under(&c.path, Path::new(autorun::TASKS), &homes) {
            Err(g) => look.not_into(tasks, g, &args.home),
            Ok(real) => match std::fs::symlink_metadata(&real) {
                Ok(_) => opened.push((autorun::TASKS.to_string(), real)),
                Err(e) if matches!(e.kind(), NotFound | NotADirectory) => {}
                Err(e) => look.not_looked_at(tasks, e.raw_os_error(), e.to_string()),
            },
        }
        for (rel, path) in opened {
            let shown = in_project(&rel);
            match open::read(&path, open::Reach::Place, indicators::CAP) {
                Ok(bytes) => {
                    let text = String::from_utf8_lossy(&bytes);
                    let file = format!("file:{machine}/{shown}");
                    for i in indicators::match_text(&text, &list) {
                        matches.push((file.clone(), i));
                    }
                    read.insert(file);
                }
                Err(why) => look.not_looked_at(Unit::whole(shown), why.errno(), why.to_string()),
            }
        }
    }
    if let Some(why) = walk_failure {
        look.short(Cause::Failed, why.to_string());
    }
    // A known checkout the walk could not look at failed; one it did not look into, as one
    // outside the folder it was given, was not given.
    let visited = Visited::of(run.tx, &machine, found)?;
    let (failed, omitted): (Vec<&String>, Vec<&String>) =
        (visited.held.difference(&visited.looked)).partition(|rel| not_told.contains(*rel));
    if !failed.is_empty() {
        let held = figures::counted(failed.len() as i64, "known checkout", "known checkouts");
        look.short(Cause::Failed, format!("{held} could not be looked at"));
    }
    if !omitted.is_empty() {
        let n = omitted.len() as i64;
        let held = figures::counted(n, "known checkout was", "known checkouts were");
        look.short(Cause::NotGiven, format!("{held} not looked into"));
    }
    // What the matching before it failed to read in a known checkout this run did not look
    // into is still not read.
    let looked = &visited.looked;
    let not_looked = |path: &str| visited.owner(path).is_some_and(|o| !looked.contains(o));
    let matching = on_machine(indicators::MATCH_KIND);
    carry_failed(run.tx, &matching, &mut look, not_looked)?;
    let mut statements: Vec<Statement> = matches
        .iter()
        .map(|(file, i)| Statement {
            subject: file.clone(),
            predicate: "matches_indicator",
            object: i.literal(),
            source_ref: raw.clone(),
        })
        .collect();
    // Each live match is decided by its own file. Its indicator off the list, it goes; a hash
    // match is this run's matching of the digests the store holds; a text read now decides
    // its own. A text not read now is made again where this run did not look: a unit it did
    // not read or left aside hides the file, whatever its spelling on a volume that ignores
    // case; the checkout the file belongs to (`Visited::owner`) was not looked into; or the
    // file is not one that checkout's reading looks for there. Otherwise, in a checkout this run
    // looked into, that walk listed the folder where the file was, or a folder above it, in
    // full and found no text: it goes. In none, nothing looked at the file: it is retired.
    let on_list: BTreeMap<String, &indicators::Indicator> =
        list.matched.iter().map(|i| (i.literal(), i)).collect();
    let in_files = format!("file:{machine}/");
    let kept = |subject: &str| {
        subject.strip_prefix(&in_files).is_some_and(|path| {
            look.hides_spelled(path)
                || visited.owner(path).is_some_and(|owner| {
                    let rel = (path.strip_prefix(owner.as_str()))
                        .and_then(|rel| rel.strip_prefix('/'))
                        .unwrap_or(path);
                    !visited.looked.contains(owner)
                        || !(rel.eq_ignore_ascii_case(autorun::TASKS)
                            || lockfiles::looked_for_as_text(rel))
                })
        })
    };
    let live: Vec<(String, String, String)> = run
        .tx
        .prepare(
            "SELECT subject, object, source_ref FROM assertion
             WHERE layer = 'live' AND reader = ?1 AND predicate = 'matches_indicator'",
        )?
        .query_map([indicators::READER], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    // A match whose file no project this run looked into holds was not looked at: it is set
    // aside as retired, never told as removed.
    let match_kind = on_machine(indicators::MATCH_KIND);
    let unowned = |path: &str| visited.owner(path).is_none();
    let mut retired = 0;
    for (subject, object, source_ref) in &live {
        let Some(i) = on_list.get(object) else {
            continue;
        };
        if i.kind == indicators::SHA256 || read.contains(subject) {
            continue;
        }
        if !kept(subject) {
            if subject.strip_prefix(&in_files).is_some_and(unowned) {
                let why = indicators::NO_PROJECT;
                retired += look::retire_facts(run.tx, &match_kind, subject, Some(object), why)?;
            }
            continue;
        }
        statements.push(Statement {
            subject: subject.clone(),
            predicate: "matches_indicator",
            object: object.clone(),
            source_ref: source_ref.clone(),
        });
    }
    // Not full while anything that could hold a match was not read. Hashes are matched
    // against every watched file whatever this run looked into, so it is partial, never none.
    let (_, reason) = look.completeness_noted(None);
    let gap = Gap {
        not_read: look.not_read_rows(),
        ..Gap::when(look.cause())
    };
    let completeness = if gap.cause.is_some() {
        "partial"
    } else {
        "full"
    };
    let applied = Applied {
        completeness,
        reason: reason.as_deref(),
        gap: &gap,
        compared: "full",
    };
    if retired > 0 {
        let n = figures::counted(retired as i64, "match", "matches");
        run.notes.push(format!(
            "Set aside and not counted as removed: {n} of the indicator list whose file no \
             project this run looked into holds."
        ));
    }
    let with_basis: Vec<(&str, &Statement)> =
        statements.iter().map(|s| (indicators::BASIS, s)).collect();
    run.apply_judged(&match_kind, &applied, &with_basis, &|_| true, &mut |_| {
        Ok(Verdict::Change)
    })?;
    let lacks = indicators::lacks(&list);
    let (completeness, reason, gap) = if lacks.is_empty() {
        ("full", None, Gap::default())
    } else {
        let names: Vec<&str> = lacks.iter().filter_map(|l| l.name.as_deref()).collect();
        let reason = format!("not matched: {}", names.join("; "));
        let cause = Some(Cause::NoReader);
        let gap = Gap {
            cause,
            lacks,
            ..Gap::default()
        };
        ("none", Some(reason), gap)
    };
    run.apply(
        &on_machine(indicators::UNMATCHED_KIND),
        indicators::BASIS,
        completeness,
        reason.as_deref(),
        &gap,
        &[],
    )?;

    // A file is found once in a run, however many indicators it newly matches.
    let before: BTreeSet<(&str, &str)> = live.iter().map(|(f, i, _)| (&f[..], &i[..])).collect();
    let new: BTreeSet<&String> = statements
        .iter()
        .filter(|s| !before.contains(&(&s.subject[..], &s.object[..])))
        .map(|s| &s.subject)
        .collect();
    Ok(new
        .into_iter()
        .map(|file| observed::Observed {
            change: "new",
            place: indicators::MATCHED.to_string(),
            file: file.clone(),
        })
        .collect())
}

// ---- End of what runs by itself and indicators. ----

/// Asks for the threat catalogue, or takes the file given for it. Run before the run lock is
/// taken, with the store open only to read, or with no store yet: the ETag to ask with is
/// read first, and the download touches nothing in the store.
fn get_catalogue(
    conn: Option<&rusqlite::Connection>,
    args: &Args,
) -> Result<threats::Fetched, Box<dyn Error>> {
    Ok(match &args.threats_input {
        Some(path) => threats::read_file(path),
        None => {
            let curl = args.curl.as_deref().unwrap_or(Path::new(threats::CURL));
            threats::fetch(curl, threats::last_etag(conn)?.as_deref())
        }
    })
}

/// Brings the threat list in line with the catalogue got. A catalogue that could not be
/// fetched or parsed changes nothing: no threat is added or marked gone.
fn read_threats(run: &Run, fetched: threats::Fetched) -> Result<(), Box<dyn Error>> {
    let (tx, run_id, at) = (run.tx, run.run_id, run.at);
    let last = threats::last_good(tx)?;
    let failed = |reason: String, sha256, raw_path| -> Result<(), Box<dyn Error>> {
        let reading = threats::Reading {
            outcome: "failed",
            reason: Some(reason),
            sha256,
            raw_path,
            ..threats::Reading::default()
        };
        threats::put_reading(tx, run_id, at, &reading)?;
        Ok(())
    };
    match fetched {
        threats::Fetched::Failed(reason) => failed(reason, None, None),
        threats::Fetched::Unchanged => {
            let total = threats::held(tx)?;
            let (_, before) = last.unwrap_or_default();
            let reading = threats::Reading {
                outcome: "unchanged",
                entries: Some(total),
                ..before
            };
            threats::put_reading(tx, run_id, at, &reading)?;
            Ok(())
        }
        threats::Fetched::Body { bytes, etag } => {
            let raw_path = run.keep_raw(threats::SOURCE, threats::RAW, &bytes)?;
            let sha256 = sha256::hex(&bytes);
            let entries = match threats::parse(&bytes) {
                Ok(entries) => entries,
                Err(reason) => return failed(reason, Some(sha256), Some(raw_path)),
            };
            threats::record(tx, run_id, at, &entries)?;
            let reading = threats::Reading {
                outcome: "read",
                reason: None,
                etag,
                sha256: Some(sha256),
                raw_path: Some(raw_path),
                entries: Some(entries.len()),
            };
            threats::put_reading(tx, run_id, at, &reading)?;
            Ok(())
        }
    }
}

/// Asks for each feed of vulnerability data, or takes the archive given for it.
fn get_feeds(
    conn: Option<&rusqlite::Connection>,
    args: &Args,
    home: &Path,
    now: i64,
) -> Result<Vec<osv::Got>, Box<dyn Error>> {
    let curl = args.curl.as_deref().unwrap_or(Path::new(threats::CURL));
    // One input for each feed, in the order of `FEEDS`: a feed added without its input does
    // not compile, where `zip` would leave it unasked and say nothing.
    let inputs: [&Option<PathBuf>; osv::FEEDS.len()] = [
        &args.osv_crates_input,
        &args.osv_npm_input,
        &args.osv_pypi_input,
    ];
    let mut got = Vec::new();
    for (feed, input) in osv::FEEDS.iter().zip(inputs) {
        got.push(osv::get(conn, feed, input.as_deref(), curl, home, now)?);
    }
    Ok(got)
}

/// Brings the advisories in line with what was got for each feed. A feed that could not be
/// read changes nothing, and the data read before stays in force.
fn read_feeds(run: &Run, args: &Args, got: Vec<osv::Got>) -> Result<(), Box<dyn Error>> {
    #[cfg(not(debug_assertions))]
    let _ = args;
    for (feed, got) in osv::FEEDS.iter().zip(got) {
        osv::record(
            run.tx,
            run.run_id,
            run.at,
            run.home,
            feed,
            got,
            #[cfg(debug_assertions)]
            args.test_gate.as_ref(),
        )?;
    }
    Ok(())
}

/// Matches the packages the projects' lockfiles hold against the vulnerability data, and holds
/// the findings of what is urgent: a malicious package, or a vulnerability attackers are using.
/// Every other match is an answer in a list and raises nothing. Returns how many findings it
/// opened.
fn match_dependencies(run: &Run) -> Result<usize, Box<dyn Error>> {
    let matched = vulnerabilities::match_all_at(run.tx, run.run_id, run.at, now_secs())?;
    let linked: BTreeSet<String> = {
        let mut stmt = run
            .tx
            .prepare("SELECT DISTINCT advisory FROM vulnerability_linked")?;
        stmt.query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?
    };
    let mut held: BTreeMap<&str, Vec<(String, Vec<i64>)>> = BTreeMap::new();
    let mut rules: Vec<(&String, &str)> = Vec::new();
    for (component, records) in &matched.affected {
        let malicious: Vec<&(String, String, Vec<String>)> =
            records.iter().filter(|r| r.1 == "malicious").collect();
        let rule = if !malicious.is_empty() {
            // npm's placeholder for a name it removed as malicious: the name is the finding,
            // not code that runs.
            let placeholder = malicious
                .iter()
                .all(|r| r.2.iter().all(|v| v == "0.0.1-security"));
            if placeholder {
                findings::MALICIOUS_NAME_REMOVED
            } else {
                findings::MALICIOUS_PACKAGE
            }
        } else if records.iter().any(|r| linked.contains(&r.0)) {
            findings::EXPLOITED_VULNERABILITY
        } else {
            continue;
        };
        rules.push((component, rule));
    }
    // What each rests on: the latest journal entry of the component's releases, and the latest
    // reading of the data, in that order of the journal. One pass over the journal for every
    // component held, not one per component; the components are looked up here and not given
    // to the statement, which takes no value larger than SQLite's limit.
    let mut latest: BTreeMap<&str, i64> = BTreeMap::new();
    if !rules.is_empty() {
        let held: BTreeSet<&str> = rules.iter().map(|(c, _)| c.as_str()).collect();
        let mut stmt = run.tx.prepare(
            "SELECT subject, seq FROM journal
             WHERE +entry IN ('added', 'changed') AND predicate = 'has_version'",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let subject = row.get_ref(0)?.as_str_or_null()?;
            if let Some(component) = subject.and_then(|s| held.get(s)) {
                let seq: i64 = row.get(1)?;
                latest
                    .entry(component)
                    .and_modify(|at| *at = seq.max(*at))
                    .or_insert(seq);
            }
        }
    }
    let read: Option<i64> = run.tx.query_row(
        "SELECT MAX(seq) FROM journal WHERE entry = 'advisories_read'",
        [],
        |r| r.get(0),
    )?;
    for (component, rule) in rules {
        let mut basis: Vec<i64> = latest
            .get(component.as_str())
            .into_iter()
            .copied()
            .collect();
        basis.extend(read);
        basis.sort_unstable();
        held.entry(rule)
            .or_default()
            .push((component.clone(), basis));
    }
    let known = |about: &str| matched.known(run.tx, about);
    let mut opened = 0;
    for rule in [
        findings::MALICIOUS_PACKAGE,
        findings::MALICIOUS_NAME_REMOVED,
        findings::EXPLOITED_VULNERABILITY,
    ] {
        let now = held.remove(rule).unwrap_or_default();
        opened += findings::hold(run.tx, rule, &now, &known, run.run_id, run.at)?;
    }
    Ok(opened)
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
fn needs_sentence(total: usize, opened: usize) -> String {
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
fn report(readers: usize, notes: &[String], s: &status::Summary, needs: &str) -> String {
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
    use super::*;

    #[test]
    fn replay_cmd_returns_failure_on_unreadable_log() {
        let dir = common::Scratch::new("main-replay-fail");
        let plist = dir.join(events::PLIST);
        std::fs::create_dir_all(plist.parent().unwrap()).unwrap();
        std::fs::write(&plist, "<plist/>").unwrap();
        let log = dir.join(events::LOG);
        std::fs::create_dir_all(&log).unwrap();
        std::fs::write(
            log.join("exec-20261004T000013-20261004T000000.jsonl"),
            "{\"schema_version\":99,\"seq_num\":1}\n",
        )
        .unwrap();
        assert_eq!(replay_cmd(&dir, answer::Form::Json), ExitCode::from(1));
    }

    #[test]
    fn a_check_committed_and_then_not_read_back_is_never_a_skip_or_a_failed_check() {
        let (error, exit) = unread(&Outcome::new(Code::StoreBusy, "database is locked"));
        assert_eq!(exit, 1);
        assert_eq!(error.code, "answer_unreadable");
        assert_eq!(error.outcome.as_deref(), Some("store_busy"));
        assert_eq!(error.recovery, None, "a retry would run the check again");
        assert!(
            error.message.starts_with("the check finished"),
            "{}",
            error.message
        );
    }

    #[test]
    fn a_check_waits_out_whoever_holds_the_store_past_two_seconds_and_else_is_the_skip_run_lock_held()
     {
        // A reading or a verdict holds the run lock, no watcher among them. The check waits for
        // it longer than a command waits; when it still cannot take the store, it is the skip
        // that says a check or a command writes, never a failed check.
        let dir = std::env::temp_dir().join(format!(
            "immunity-take-store-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let held = std::fs::File::open(&dir).unwrap();
        held.lock().unwrap();
        let store = dir.join("store.db");
        let held_long = take_store(&store, std::time::Duration::ZERO).unwrap_err();
        let (error, exit) = not_run(&*held_long);
        assert_eq!(exit, 4);
        assert_eq!(error.outcome.as_deref(), Some("run_lock_held"));
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(std::time::Duration::from_secs(3));
                crate::common::release(held);
            });
            assert!(take_store(&store, std::time::Duration::from_secs(10)).is_ok());
        });
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_run_that_fails_for_any_reason_but_a_skip_is_still_a_failed_run() {
        // `SQLITE_LOCKED` is a conflict waiting does not end; a word of the work is no outcome.
        let locked = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_LOCKED),
            None,
        );
        let work: Box<dyn Error> = "another process held the store".into();
        for e in [&locked as &(dyn Error + 'static), &*work] {
            let (error, exit) = not_run(e);
            assert_eq!((exit, error.code.as_str()), (1, "run_failed"), "{e}");
        }
        // An outcome the run made itself is said as it is, a refusal among them.
        let (error, exit) = not_run(&Outcome::new(Code::NotWritable, "x"));
        assert_eq!((exit, error.outcome.as_deref()), (3, Some("not_writable")));
        // Another writer that held the store past the busy timeout is a skip, asked again.
        let busy = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
            None,
        );
        let (error, exit) = not_run(&busy);
        assert_eq!(
            (exit, error.code.as_str(), error.outcome.as_deref()),
            (4, "run_in_progress", Some("store_busy"))
        );
        // A full disk reaches the answer as `disk_full`, whether SQLite or the OS reported it.
        for e in [
            Box::new(std::io::Error::from_raw_os_error(libc::ENOSPC)) as Box<dyn Error>,
            Box::new(std::io::Error::from_raw_os_error(libc::EDQUOT)),
            Box::new(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_FULL),
                None,
            )),
        ] {
            let (error, exit) = not_run(&*e);
            assert_eq!(
                (
                    exit,
                    error.code.as_str(),
                    error.outcome.as_deref(),
                    error.recovery.as_deref()
                ),
                (3, "store_unreadable", Some("disk_full"), Some("free_space")),
                "{e}"
            );
        }
        // `immunity view` / `immunity servers` classify a full disk as `disk_full` too.
        assert_eq!(
            top_outcome(&std::io::Error::from_raw_os_error(libc::ENOSPC)).code,
            Code::DiskFull
        );
        assert_eq!(
            top_outcome(&std::io::Error::from_raw_os_error(libc::EDQUOT)).code,
            Code::DiskFull
        );
        assert_eq!(
            top_outcome(&std::io::Error::from_raw_os_error(libc::EIO)).code,
            Code::Failed
        );
        assert_eq!(
            top_outcome(&Outcome::new(Code::NoStore, "x")).code,
            Code::NoStore
        );
    }

    #[test]
    fn where_sessions_were_read_up_to_is_committed_with_the_run_or_not_at_all() {
        // A position kept apart from the facts read before it would, after a run that failed,
        // stand for lines whose facts were never written.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "immunity-session-commit-{}-{nanos}",
            std::process::id()
        ));
        let _removed = crate::common::Scratch::at(dir.clone());
        let sessions = dir.join("sessions");
        std::fs::create_dir_all(sessions.join("-invented-project")).unwrap();
        std::fs::write(
            sessions.join("-invented-project/s1.jsonl"),
            "{\"type\":\"user\",\"cwd\":\"/invented/work\"}\n",
        )
        .unwrap();
        let store_path = dir.join("store.db");
        let args = Args {
            store: store_path.clone(),
            machine: "mac".to_string(),
            brew: None,
            brew_input: None,
            servers_input: None,
            home: dir.join("home"),
            checkouts_root: None,
            sessions_root: Some(sessions),
            tailscale: None,
            threats_input: None,
            osv_crates_input: None,
            osv_npm_input: None,
            osv_pypi_input: None,
            curl: None,
            system_root: dir.join("no-system"),
            indicators: None,
            form: answer::Form::Text,
            #[cfg(debug_assertions)]
            test_gate: None,
        };
        let count = |conn: &rusqlite::Connection| -> i64 {
            conn.query_row("SELECT COUNT(*) FROM session_file", [], |r| r.get(0))
                .unwrap()
        };
        let mut conn = store::open_or_make(&store_path).unwrap();
        {
            let tx = conn.transaction().unwrap();
            store::put_entity(&tx, "machine:mac").unwrap();
            let mut run = Run {
                tx: &tx,
                home: &dir,
                run_id: "run-1",
                at: 1,
                machine: "machine:mac",
                notes: Vec::new(),
                readers: 0,
                settle: Settle::default(),
            };
            read_agent_folders(&mut run, &args, agent_folders::LOOK_LIMIT, None).unwrap();
            assert_eq!(count(&tx), 1);
            // Not visible outside the run's transaction before it commits.
            let other = store::open_read_only(&store_path).unwrap();
            assert_eq!(count(&other), 0);
            // The run fails here: its transaction is dropped without a commit.
        }
        assert_eq!(count(&conn), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_walk_of_sessions_that_reached_its_budget_or_did_not_enter_a_folder_is_partial_and_lets_go_of_nothing()
     {
        // Folders past the budget were not listed: what sessions they hold is not known, so
        // the reading never says every project an agent worked in was found.
        let dir = crate::common::Scratch::new("session-budget");
        let sessions = dir.join("sessions");
        for rel in ["-invented-project/s1/subagents", "-invented-project/s2"] {
            std::fs::create_dir_all(sessions.join(rel)).unwrap();
        }
        let args = Args {
            store: dir.join("store.db"),
            machine: "mac".to_string(),
            brew: None,
            brew_input: None,
            servers_input: None,
            home: dir.join("home"),
            checkouts_root: None,
            sessions_root: Some(sessions),
            tailscale: None,
            threats_input: None,
            osv_crates_input: None,
            osv_npm_input: None,
            osv_pypi_input: None,
            curl: None,
            system_root: dir.join("no-system"),
            indicators: None,
            form: answer::Form::Text,
            #[cfg(debug_assertions)]
            test_gate: None,
        };
        let mut conn = store::open_or_make(&args.store).unwrap();
        let tx = conn.transaction().unwrap();
        store::put_entity(&tx, "machine:mac").unwrap();
        let mut run = Run {
            tx: &tx,
            home: &dir,
            run_id: "run-1",
            at: 1,
            machine: "machine:mac",
            notes: Vec::new(),
            readers: 0,
            settle: Settle::default(),
        };

        read_agent_folders(&mut run, &args, 2, None).unwrap();

        let (completeness, reason, cause, lack): (String, String, String, String) = tx
            .query_row(
                "SELECT c.completeness, c.reason, c.cause, l.what
                 FROM coverage c JOIN coverage_lack l ON l.coverage = c.id
                 WHERE c.reader = ?1",
                [agent_folders::READER],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(completeness, "partial");
        assert_eq!(cause, "no_reader");
        assert_eq!(lack, agent_folders::NOT_LOOKED);
        assert!(reason.split_whitespace().any(|w| w == "2"), "{reason}");

        // A folder of sessions not entered, for macOS asks permission for it, may name what
        // became of a checkout: one held stays held, gone from disk or not, and the reading
        // says it was not given, not that it failed.
        let home = dir.join("home");
        std::fs::create_dir_all(home.join("Documents/kept/sessions")).unwrap();
        std::os::unix::fs::symlink(home.join("Documents/kept"), home.join(".codex")).unwrap();
        let held = "checkout:machine:mac/dev/gone";
        store::put_entity(&tx, held).unwrap();
        tx.execute(
            "INSERT INTO assertion (layer, subject, predicate, object, reader, scope, kind,
                                    source_ref, basis, observed_at, run_id)
             VALUES ('live', ?1, 'located_on', 'machine:mac', ?2, 'machine:mac', ?3, 'x:1',
                     'observed', 1, 'run-1')",
            rusqlite::params![held, agent_folders::READER, agent_folders::KIND],
        )
        .unwrap();
        let said = |tx: &rusqlite::Transaction| -> (String, String, i64) {
            tx.query_row(
                "SELECT completeness, cause, (SELECT COUNT(*) FROM assertion
                                              WHERE layer = 'live' AND subject = ?2)
                 FROM coverage WHERE reader = ?1 ORDER BY id DESC LIMIT 1",
                [agent_folders::READER, held],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap()
        };
        run.run_id = "run-2";
        read_agent_folders(&mut run, &args, agent_folders::LOOK_LIMIT, None).unwrap();
        assert_eq!(said(&tx), ("partial".into(), "not_given".into(), 1));
        // Beside another agent's sessions, which have no reader and are the worse cause, the
        // folder not entered still keeps what it may name.
        std::fs::create_dir_all(home.join(".gemini/tmp")).unwrap();
        run.run_id = "run-2b";
        read_agent_folders(&mut run, &args, agent_folders::LOOK_LIMIT, None).unwrap();
        assert_eq!(said(&tx), ("partial".into(), "no_reader".into(), 1));

        // With no folder of sessions entered, nothing was read: the folders alone are named, as
        // the rows of folders macOS asks permission for name them.
        let args = Args {
            sessions_root: Some(home.join("Documents/kept/sessions")),
            ..args
        };
        run.run_id = "run-3";
        read_agent_folders(&mut run, &args, agent_folders::LOOK_LIMIT, None).unwrap();
        let (completeness, cause, reason): (String, String, String) = tx
            .query_row(
                "SELECT completeness, cause, reason FROM coverage
                 WHERE reader = ?1 AND kind = ?2 ORDER BY id DESC LIMIT 1",
                [agent_folders::READER, agent_folders::KIND],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(completeness, "none");
        assert_eq!(cause, "not_given");
        assert_eq!(reason.matches("~/Documents").count(), 3, "{reason}");
        let folders: String = tx
            .query_row(
                "SELECT reason FROM coverage WHERE reader = ?1 AND kind = ?2
                 ORDER BY id DESC LIMIT 1",
                [agent_folders::READER, guarded::KIND],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(folders.matches("~/Documents").count(), 3, "{folders}");
    }

    #[test]
    fn whether_the_folders_macos_asks_permission_for_are_said_again_rests_on_this_machines_own_latest_reading()
     {
        // A reader that seldom meets such a folder writes its reading again when it met one or
        // when its latest reading of this machine named one. A reading of the same reader and
        // kind under another machine, newer or not, decides nothing about this one.
        let dir = crate::common::Scratch::new("guarded-this-machine");
        let home = dir.join("home");
        let folder = home.join("Documents");
        let mut conn = store::open_or_make(&dir.join("store.db")).unwrap();
        let tx = conn.transaction().unwrap();
        let (mac, other) = ("machine:mac", "machine:other");
        for machine in [mac, other] {
            store::put_entity(&tx, machine).unwrap();
        }
        let reader = lockfiles::READER;
        let write = |machine: &str, run_id: &str, folders: &[PathBuf], when_met: bool| {
            let mut run = Run {
                tx: &tx,
                home: &dir,
                run_id,
                at: 1,
                machine,
                notes: Vec::new(),
                readers: 0,
                settle: Settle::default(),
            };
            if when_met {
                not_looked_into_when_met(&mut run, reader, folders, &home).unwrap();
            } else {
                not_looked_into(&mut run, reader, folders, &home).unwrap();
            }
        };
        let latest_of_mac = || -> (String, String) {
            tx.query_row(
                "SELECT run_id, completeness FROM coverage
                 WHERE reader = ?1 AND scope = ?2 AND kind = ?3 ORDER BY id DESC LIMIT 1",
                [reader, mac, guarded::KIND],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap()
        };

        // This Mac's latest reading named a folder; another machine's newer one named none.
        write(mac, "run-1", std::slice::from_ref(&folder), false);
        write(other, "run-2", &[], false);
        write(mac, "run-3", &[], true);
        assert_eq!(latest_of_mac(), ("run-3".into(), "full".into()));

        // Another machine's newer reading names a folder; this Mac's named none.
        write(other, "run-4", std::slice::from_ref(&folder), false);
        write(mac, "run-5", &[], true);
        assert_eq!(latest_of_mac(), ("run-3".into(), "full".into()));
    }

    #[test]
    fn what_a_reading_did_not_look_at_carries_the_failures_of_its_latest_reading_alone() {
        // An earlier reading failed to read `a` and the latest one failed to read `b`. A
        // reading that looks at neither carries `b` alone.
        let dir = crate::common::Scratch::new("carry-failed-latest");
        let mut conn = store::open_or_make(&dir.join("store.db")).unwrap();
        let tx = conn.transaction().unwrap();
        store::put_entity(&tx, "machine:mac").unwrap();
        let reading = Reading {
            reader: checkouts::READER,
            scope: "machine:mac",
            kind: checkouts::KIND,
            run_id: "run-1",
            at: 1,
            observed_at: 1,
        };
        for failed in ["a", "b"] {
            let mut look = look::Look::default();
            look.not_looked_at(Unit::whole(failed), Some(13), "invented".to_string());
            let gap = Gap {
                not_read: look.not_read_rows(),
                ..Gap::of(Cause::Failed)
            };
            store::put_coverage(&tx, &reading, "partial", Some("invented"), &gap).unwrap();
        }
        let mut look = look::Look::default();
        assert!(carry_failed(&tx, &reading, &mut look, |_| true).unwrap());
        let carried: Vec<&str> = look.not_read().map(|u| u.unit.path.as_str()).collect();
        assert_eq!(carried, ["b"]);
    }

    #[test]
    fn a_walk_that_did_not_go_into_another_file_system_is_partial_not_given_and_names_it_and_a_project_held_before_stays_held()
     {
        // The walk only stops finding new projects on another file system: one it held stays
        // held while its folder is there, so nothing known of it is retracted and no finding
        // of it cleared. Its own reading says what it did not walk, so the answer about
        // projects, the status and any build that reads the reading say not every one was found.
        let dir = crate::common::Scratch::new("mounted-coverage");
        let home = std::fs::canonicalize(&*dir).unwrap().join("home");
        std::fs::create_dir_all(home.join("work/proj/.git")).unwrap();
        let args = Args {
            store: dir.join("store.db"),
            machine: "mac".to_string(),
            brew: None,
            brew_input: None,
            servers_input: None,
            home: home.clone(),
            checkouts_root: None,
            sessions_root: None,
            tailscale: None,
            threats_input: None,
            osv_crates_input: None,
            osv_npm_input: None,
            osv_pypi_input: None,
            curl: None,
            system_root: dir.join("no-system"),
            indicators: None,
            form: answer::Form::Text,
            #[cfg(debug_assertions)]
            test_gate: None,
        };
        let mut conn = store::open_or_make(&args.store).unwrap();
        let tx = conn.transaction().unwrap();
        store::put_entity(&tx, "machine:mac").unwrap();
        let reading = |kind: &str| -> [Option<String>; 3] {
            tx.query_row(
                "SELECT completeness, reason, cause FROM coverage WHERE reader = ?1 AND kind = ?2
                 ORDER BY id DESC LIMIT 1",
                rusqlite::params![checkouts::READER, kind],
                |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?]),
            )
            .unwrap()
        };
        let check = |run_id: &str, at: i64| {
            let mut run = Run {
                tx: &tx,
                home: &dir,
                run_id,
                at,
                machine: "machine:mac",
                notes: Vec::new(),
                readers: 0,
                settle: Settle::default(),
            };
            let start = checkouts::start(args.checkouts_root.as_deref(), &args.home);
            read_checkouts(&mut run, &args, &start).unwrap();
            read_agent_folders(&mut run, &args, agent_folders::LOOK_LIMIT, None).unwrap();
        };
        let said = |s: [&str; 3]| s.map(|s| Some(s.to_string()));
        let held = || Vec::from_iter(store::live_subjects(&tx, checkouts::READER).unwrap());

        check("run-1", 1);
        assert_eq!(held(), ["checkout:machine:mac/work/proj"]);
        std::fs::create_dir_all(home.join("work/new/.git")).unwrap();
        checkouts::tests::file_systems(vec![(home.join("work"), Some(2))]);
        check("run-2", 2);
        assert_eq!(held(), ["checkout:machine:mac/work/proj"]);
        assert_eq!(
            reading(checkouts::KIND),
            said([
                "partial",
                "on another file system, not walked: work",
                "not_given"
            ])
        );
        // The answer about projects is not all, and why, in the class the status tells it by.
        let found =
            covered::projects_found(&covered::latest_coverage(&tx).unwrap(), Some("machine:mac"));
        assert!(!found.all);
        assert_eq!(found.cause, contract::v1::Cause::NotGiven as i32);
        assert_eq!(
            found.why.as_deref(),
            Some("the reading of checkouts under the home folder was not full")
        );
        let (_, said) = covered::Found::of(Some(&found));
        assert_eq!(
            said.as_deref(),
            Some("The reading of checkouts under the home folder was not full.")
        );
    }

    #[test]
    fn while_the_store_is_locked_servers_leaves_the_sweep_and_owner_removes_it() {
        // Every statement is committed under the run lock, and every writer of the script puts it
        // together and writes it under that lock, so none that put it together before a
        // statement writes it after. With the lock held, as a statement's commit holds it,
        // `immunity servers` leaves what stands on disk and `immunity owner` removes it; once the
        // lock is let go, each writes the script.
        let dir = crate::common::Scratch::new("sweep-under-lock");
        let args = ServersArgs {
            store: dir.join("store.db"),
            home: dir.join("home"),
            tailscale: Some(dir.join("no-tailscale")),
        };
        drop(store::open_or_make(&args.store).unwrap());
        let script = home(&args.store).join("sweep").join("sweep.sh");
        std::fs::create_dir_all(script.parent().unwrap()).unwrap();
        std::fs::write(&script, "ssh db-1\n").unwrap();
        let held = store::lock_run(&args.store).unwrap().unwrap();
        assert!(!write_sweep(&args).unwrap().1);
        assert_eq!(std::fs::read_to_string(&script).unwrap(), "ssh db-1\n");
        let refused = rewrite_sweep(&args).unwrap_err().to_string();
        assert!(refused.contains(SWEEP_HELD), "{refused}");
        assert!(!script.exists());
        drop(held);
        assert!(write_sweep(&args).unwrap().1);
        assert!(script.exists());
        std::fs::remove_file(&script).unwrap();
        assert_eq!(rewrite_sweep(&args).unwrap(), 0);
        assert!(script.exists());
    }

    #[test]
    fn a_sweep_script_written_after_waiting_for_the_run_lock_never_visits_a_machine_set_aside_while_it_waited()
     {
        // What the script visits is read under the run lock, so a statement committed while the
        // writer waits for the lock is in what it writes.
        let dir = crate::common::Scratch::new("sweep-after-wait");
        let args = || ServersArgs {
            store: dir.join("store.db"),
            home: dir.join("home"),
            tailscale: Some(dir.join("no-tailscale")),
        };
        let store = args().store;
        drop(store::open_or_make(&store).unwrap());
        std::fs::create_dir_all(dir.join("home/.ssh")).unwrap();
        std::fs::write(dir.join("home/.ssh/config"), "Host web-1\nHost db-1\n").unwrap();
        let held = store::lock_run(&store).unwrap().unwrap();
        let started = std::time::Instant::now();
        let (go, went) = std::sync::mpsc::channel();
        let writer = std::thread::spawn({
            let args = args();
            move || {
                go.send(()).unwrap();
                write_sweep(&args)
                    .map(|(_, written)| written)
                    .map_err(|e| e.to_string())
            }
        });
        went.recv().unwrap();
        // Long enough for the writer to be inside `write_sweep`, far inside `LOCK_WAIT`.
        std::thread::sleep(std::time::Duration::from_millis(100));
        store::write_held(&store, |tx| -> Result<_, Outcome> {
            store::put_entity(tx, "machine:db-1")?;
            Ok(owner::say(
                tx,
                "machine:db-1",
                &["machine:db-1".to_string()],
                owner::RETIRED,
                "moved",
                crate::store::Via::Command,
                1_767_412_800, // 2026-01-03 04:00:00 UTC
                "owner-1",
            )?)
        })
        .unwrap();
        drop(held);
        assert!(started.elapsed() < store::LOCK_WAIT);
        assert_eq!(writer.join().unwrap(), Ok(true));
        let script = std::fs::read_to_string(home(&store).join("sweep/sweep.sh")).unwrap();
        assert!(script.contains("\nweb-1\n"), "{script}");
        assert!(!script.contains("db-1"), "{script}");
    }

    #[test]
    fn immunity_servers_migrates_a_published_older_store_before_taking_the_run_lock() {
        // `write_sweep` takes the run lock and then reads the store. Bringing the store to this
        // format before the lock is taken migrates it once and never answers `run_lock_held`
        // because of its own lock.
        let (dir, path) = store::tests::migration::store_11();
        let home_dir = dir.join("home");
        std::fs::create_dir_all(home_dir.join(".ssh")).unwrap();
        // `old-web` is retired in format 11's fixture; `live-web` is not.
        std::fs::write(
            home_dir.join(".ssh/config"),
            "Host old-web\nHost live-web\n",
        )
        .unwrap();
        let args = ServersArgs {
            store: path.clone(),
            home: home_dir,
            tailscale: Some(dir.join("no-tailscale")),
        };
        let (s, written) = write_sweep(&args).unwrap();
        assert!(written);
        assert!(s.stored);
        assert_eq!(
            store::tests::migration::format_of(&path),
            store::FORMAT_VERSION
        );
        let script = std::fs::read_to_string(home(&path).join("sweep/sweep.sh")).unwrap();
        assert!(script.contains("\nlive-web\n"), "{script}");
        assert!(!script.contains("old-web"), "{script}");
    }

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

    #[test]
    fn a_name_never_reads_as_a_mark_in_what_the_server_list_prints() {
        // A name is never cut, and its backslash is written as a source's: a server's names in
        // `immunity servers`.
        let forged = "/Users/example/\\cut{gitleaks:github-pat 40}";
        let shown = "/Users/example/\\u{5c}cut{gitleaks:github-pat 40}";
        assert_eq!(
            names(&[vec![forged.to_string(), "linux".to_string()]]),
            [[shown.to_string(), "linux".to_string()]]
        );
    }

    #[test]
    fn a_list_that_cannot_be_kept_is_skipped_and_the_reading_goes_on() {
        // An optional copy never fails a check: the facts of the reading are applied after it.
        let dir = crate::common::Scratch::new("unkept-list");
        let mut conn = store::open_or_make(&dir.join("store.db")).unwrap();
        let tx = conn.transaction().unwrap();
        let run = Run {
            tx: &tx,
            home: &dir,
            run_id: "run-1",
            at: 1,
            machine: "machine:mac",
            notes: Vec::new(),
            readers: 0,
            settle: Settle::default(),
        };
        let thing = |subject: &str| integrity::Thing {
            subject: subject.to_string(),
            shown: String::new(),
            folder: PathBuf::new(),
            facts: Vec::new(),
            how: String::new(),
            list: Some(b"/bin/tool\x001.5\n".to_vec()),
        };
        let (mut blocked, mut next) = (thing("file:machine:mac//a"), thing("file:machine:mac//b"));
        // A folder where the first list's file goes: it cannot be written.
        let input = |t: &integrity::Thing| integrity::list_input(&t.subject);
        std::fs::create_dir_all(dir.join("raw/run-1").join(input(&blocked))).unwrap();

        let kind = integrity::KEGS;
        keep_lists(
            &run,
            [((0, 0), kind, &mut blocked), ((0, 1), kind, &mut next)].into_iter(),
        );

        let kept = |t| store::last_raw(&tx, integrity::READER, &input(t)).unwrap();
        assert_eq!(kept(&blocked), None);
        assert_eq!(kept(&next), Some(format!("raw/run-1/{}", input(&next))));
    }

    #[test]
    fn a_page_set_of_the_view_is_read_through_one_connection_and_only_pages_not_current_are_written()
     {
        // Every page and the bases that say it is current come out of one read transaction
        // (`store::read`), so a check that commits meanwhile is in all of them or in none. A
        // write cannot be put between two reads of one transaction without timing; what is
        // pinned here is that each way a view is made opens the store once, and `store::read`
        // reads in one transaction (`store::tests`).
        let dir = crate::common::Scratch::new("view-one-read");
        let path = dir.join("store.db");
        drop(store::open_or_make(&path).unwrap());
        let made = |if_stale| store::steps::opened_by(|| write_view(&path, if_stale).unwrap());
        // When the summary and a page that does not show the event level were written.
        let times = |all: &[PathBuf]| {
            let mtime = |p: &PathBuf| std::fs::metadata(p).unwrap().modified().unwrap();
            (mtime(&all[0]), mtime(&all[1]))
        };
        // Every page; then none, as they are current; then those of the event level alone.
        let (all, opened) = made(false);
        assert_eq!((opened, all[0].ends_with(view::SUMMARY)), (1, true));
        let (summary, other) = times(&all);
        assert_eq!(made(true), (all.clone(), 1));
        assert_eq!(times(&all), (summary, other));
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute(
                "INSERT INTO event_level (id, read_at, state) VALUES (1, 1, 'running')",
                [],
            )
            .unwrap();
        assert_eq!(made(true), (all.clone(), 1));
        let (now, still) = times(&all);
        assert_eq!((now != summary, still), (true, other));
    }

    /// Pages made while their check is fresh, as the calm disc needs, stand only until that check
    /// is older than the status's own limit (`status::FRESH_FOR`), with their basis unmoved and
    /// within `view::CURRENT_FOR` of their making: then they are made again.
    #[test]
    fn pages_made_on_a_fresh_check_are_made_again_once_it_is_older_than_the_freshness_limit() {
        let dir = crate::common::Scratch::new("view-until");
        let path = dir.join("store.db");
        let conn = store::open_or_make(&path).unwrap();
        // Fresh now, and stale within `view::CURRENT_FOR` of now: freshness ages from the check's
        // start (`started`), never from `finished_at`.
        let started = now_secs() - status::FRESH_FOR + view::CURRENT_FOR / 2;
        let checked = started + 60;
        store::journal_note(&conn, started, "run-1", "run_started", "").unwrap();
        store::journal_note(&conn, checked, "run-1", "run_finished", "").unwrap();
        drop(conn);
        write_view(&path, false).unwrap();
        let current = |at: i64| {
            let current = store::read(&path, |tx| current_view(tx, &path, at));
            matches!(current.unwrap(), Current::Yes(_))
        };
        let until = started + status::FRESH_FOR;
        assert!(current(until));
        assert!(!current(until + 1));
        // A check whose start is already older than `FRESH_FOR` when it finishes is not fresh
        // at all, even though it just committed.
        let conn = store::open(&path).unwrap();
        let stale_start = now_secs() - status::FRESH_FOR - 60;
        store::journal_note(&conn, stale_start, "run-2", "run_started", "").unwrap();
        store::journal_note(&conn, now_secs() - 1, "run-2", "run_finished", "").unwrap();
        drop(conn);
        write_view(&path, false).unwrap();
        assert!(current(now_secs() + 60));
        // An `until` that is not a time is not what this build wrote: the pages are not current.
        let made = dir.join(view::MADE);
        let mut written: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&made).unwrap()).unwrap();
        written["until"] = "later".into();
        std::fs::write(&made, written.to_string()).unwrap();
        assert!(!current(now_secs() + 60));
    }

    #[test]
    fn replacing_a_view_page_keeps_its_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::common::Scratch::new("view-perms");
        let page = dir.join("summary.html");
        std::fs::write(&page, "old").unwrap();
        std::fs::set_permissions(&page, std::fs::Permissions::from_mode(0o600)).unwrap();
        write_view_file(&page, b"new").unwrap();
        assert_eq!(std::fs::read(&page).unwrap(), b"new");
        let mode = std::fs::metadata(&page).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn a_page_is_never_written_before_the_script_it_runs() {
        // A page of this build beside another build's script would draw the watcher's file by
        // that script's rules: a view stopped after its first page has already left its script.
        let dir = crate::common::Scratch::new("view-script-first");
        let path = dir.join("store.db");
        let conn = store::open_or_make(&path).unwrap();
        store::journal_note(&conn, now_secs() - 60, "run-1", "run_started", "").unwrap();
        store::journal_note(&conn, now_secs() - 50, "run-1", "run_finished", "").unwrap();
        drop(conn);
        assert!(write_view_with(&path, false, &mut |stop| stop != ViewStop::AfterPage(0)).is_err());
        assert_eq!(
            std::fs::read_to_string(dir.join(happens::SCRIPT_FILE)).unwrap(),
            happens::SCRIPT
        );
    }

    #[test]
    fn a_view_killed_between_pages_leaves_every_page_whole_and_the_next_view_leaves_no_stray_file()
    {
        let dir = crate::common::Scratch::new("view-atomic");
        let path = dir.join("store.db");
        let conn = store::open_or_make(&path).unwrap();
        store::journal_note(&conn, now_secs() - 60, "run-1", "run_started", "").unwrap();
        store::journal_note(&conn, now_secs() - 50, "run-1", "run_finished", "").unwrap();
        drop(conn);

        let is_whole_html = |bytes: &[u8]| {
            let s = std::str::from_utf8(bytes).unwrap();
            s.starts_with("<!doctype html>\n") && s.ends_with("</html>\n")
        };
        let strays = |folder: &Path| -> Vec<String> {
            let mut out = Vec::new();
            for d in [folder.to_path_buf(), folder.join(view_paths::DETAILS)] {
                for e in std::fs::read_dir(d).unwrap() {
                    if let Some(name) = e.unwrap().file_name().to_str()
                        && parse_view_tmp_pid(name).is_some()
                    {
                        out.push(name.to_string());
                    }
                }
            }
            out
        };

        let first = write_view(&path, false).unwrap();
        assert!(first.len() >= 2);
        assert!(strays(&dir).is_empty());
        let old_pages: Vec<Vec<u8>> = first.iter().map(|p| std::fs::read(p).unwrap()).collect();
        for (i, page) in old_pages.iter().enumerate() {
            assert!(is_whole_html(page), "initial page {i} not whole");
        }
        let old_made = std::fs::read(dir.join(view::MADE)).unwrap();

        // Advance the store so the next view produces genuinely different pages.
        let conn = store::open(&path).unwrap();
        store::journal_note(&conn, now_secs() - 20, "run-2", "run_started", "").unwrap();
        store::journal_note(&conn, now_secs() - 10, "run-2", "run_finished", "").unwrap();
        drop(conn);

        // Simulate a kill right before renaming page 1 (after writing its temporary file):
        // page 0 is whole new, page 1 and later are still whole old, manifest is still old,
        // and a stray temporary file was left behind.
        assert!(
            write_view_with(&path, false, &mut |stop| stop != ViewStop::BeforeRename(1)).is_err()
        );
        let after_first_kill_page0 = std::fs::read(&first[0]).unwrap();
        assert!(is_whole_html(&after_first_kill_page0));
        assert_ne!(after_first_kill_page0, old_pages[0]);
        for (i, p) in first.iter().enumerate().skip(1) {
            assert_eq!(std::fs::read(p).unwrap(), old_pages[i], "page {i} torn");
        }
        assert_eq!(std::fs::read(dir.join(view::MADE)).unwrap(), old_made);
        assert_eq!(strays(&dir).len(), 1);

        // Next `view --if-stale` sees the manifest is still stale, writes every page whole,
        // and cleans up the stray temporary file.
        let second = write_view(&path, true).unwrap();
        assert_eq!(second, first);
        assert!(strays(&dir).is_empty());
        let new_pages: Vec<Vec<u8>> = first.iter().map(|p| std::fs::read(p).unwrap()).collect();
        for (i, page) in new_pages.iter().enumerate() {
            assert!(is_whole_html(page), "recovered page {i} not whole");
        }
        assert_ne!(new_pages[0], old_pages[0]);
        assert_ne!(std::fs::read(dir.join(view::MADE)).unwrap(), old_made);

        // Simulate a kill right between page 0 and page 1 on another update.
        let mid_made = std::fs::read(dir.join(view::MADE)).unwrap();
        let conn = store::open(&path).unwrap();
        store::journal_note(&conn, now_secs() - 5, "run-3", "run_started", "").unwrap();
        store::journal_note(&conn, now_secs() - 1, "run-3", "run_finished", "").unwrap();
        drop(conn);
        assert!(write_view_with(&path, false, &mut |stop| stop != ViewStop::AfterPage(0)).is_err());
        let page0_v3 = std::fs::read(&first[0]).unwrap();
        assert!(is_whole_html(&page0_v3));
        assert_ne!(page0_v3, new_pages[0]);
        for (i, p) in first.iter().enumerate().skip(1) {
            assert_eq!(std::fs::read(p).unwrap(), new_pages[i], "page {i} torn");
        }
        assert_eq!(std::fs::read(dir.join(view::MADE)).unwrap(), mid_made);
        assert!(strays(&dir).is_empty());
        write_view(&path, true).unwrap();
        assert!(strays(&dir).is_empty());
        for (i, p) in first.iter().enumerate() {
            assert!(
                is_whole_html(&std::fs::read(p).unwrap()),
                "page {i} not whole after second recovery"
            );
        }
        assert_ne!(std::fs::read(&first[0]).unwrap(), new_pages[0]);
        assert_ne!(std::fs::read(dir.join(view::MADE)).unwrap(), mid_made);

        // When a rename fails (a folder sits at a page's path), the failed run leaves no stray
        // temporary file behind.
        let blocked = &first[1];
        std::fs::remove_file(blocked).unwrap();
        std::fs::create_dir(blocked).unwrap();
        assert!(write_view(&path, false).is_err());
        assert!(strays(&dir).is_empty());
        std::fs::remove_dir(blocked).unwrap();
        write_view(&path, false).unwrap();
        assert!(strays(&dir).is_empty());

        // Stray cleanup removes files of dead processes, keeps files of live processes, and
        // ignores unrelated files and pid 0.
        assert!(!pid_dead(0));
        assert!(!pid_dead(1));
        assert!(pid_dead(std::process::id()));
        assert!(pid_dead(999_999));
        let dead_tmp = dir.join(".immunity-view-42-0.tmp");
        let live_tmp = dir.join(".immunity-view-43-1.tmp");
        let other = dir.join("live.js.part");
        for f in [&dead_tmp, &live_tmp, &other] {
            std::fs::write(f, "x").unwrap();
        }
        clean_view_temps_in(&dir, &|pid| pid == 42);
        assert!(!dead_tmp.exists());
        assert!(live_tmp.exists());
        assert!(other.exists());

        // `write_view_file` skips an already-existing candidate temporary file and fails
        // immediately on a non-collision open error.
        let next_seq = VIEW_TMP_SEQ.load(std::sync::atomic::Ordering::Relaxed);
        let collided = dir.join(format!(
            "{VIEW_TMP_PREFIX}{}-{next_seq}{VIEW_TMP_SUFFIX}",
            std::process::id()
        ));
        std::fs::write(&collided, "occupied").unwrap();
        let target = dir.join("collision-check.html");
        write_view_file(&target, b"fresh").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"fresh");
        assert!(collided.exists());
        assert!(write_view_file(&dir.join("no-such-folder/page.html"), b"x").is_err());
    }

    #[test]
    fn integrity_keep_lists_skips_unchanged_kept_copy_and_drops_lists() {
        let dir = crate::common::Scratch::new("integrity-keep-lists");
        let path = dir.join("store.db");
        let mut conn = store::open_or_make(&path).unwrap();
        let subject = "file:machine:mac//opt/homebrew/Cellar/tool/1.0";
        conn.execute(
            "INSERT INTO entity (id, type) VALUES ('machine:mac', 'machine'), (?1, 'file')",
            [subject],
        )
        .unwrap();
        let list = b"/bin/tool\x00100.5\n".to_vec();
        let digest = format!("stat:{}", sha256::hex(&list));
        let input = integrity::list_input(subject);
        let old_rel = format!("raw/run-1/{input}");
        let old_file = dir.join(&old_rel);
        std::fs::create_dir_all(old_file.parent().unwrap()).unwrap();

        let make_thing = |bytes: &[u8], d: &str| integrity::Thing {
            subject: subject.to_string(),
            shown: "/opt/homebrew/Cellar/tool/1.0".to_string(),
            folder: dir.join("keg"),
            facts: vec![
                ("located_on", "machine:mac".to_string()),
                ("has_digest", d.to_string()),
            ],
            how: String::new(),
            list: Some(bytes.to_vec()),
        };

        let seed = |conn: &mut rusqlite::Connection, digests: &[&str], on_disk: Option<&[u8]>| {
            conn.execute("DELETE FROM assertion", []).unwrap();
            conn.execute("DELETE FROM raw_input", []).unwrap();
            for d in digests {
                conn.execute(
                    "INSERT INTO assertion (layer, subject, predicate, object, basis, reader,
                       scope, kind, run_id, observed_at, source_ref)
                     VALUES ('live', ?1, 'has_digest', ?2, 'observed', ?3, 'machine:mac', ?4,
                       'run-1', 1, 'raw/run-1/integrity.txt:1')",
                    rusqlite::params![subject, d, integrity::READER, integrity::KEGS],
                )
                .unwrap();
            }
            let _ = std::fs::remove_file(&old_file);
            if let Some(bytes) = on_disk {
                std::fs::write(&old_file, bytes).unwrap();
            }
            let tx = conn.transaction().unwrap();
            store::set_raw(&tx, integrity::READER, &input, &old_rel, "run-1").unwrap();
            tx.commit().unwrap();
        };

        let run_once = |conn: &mut rusqlite::Connection, thing: &mut integrity::Thing| {
            let tx = conn.transaction().unwrap();
            let run = Run {
                tx: &tx,
                home: &dir,
                run_id: "run-2",
                at: 2,
                machine: "machine:mac",
                notes: Vec::new(),
                readers: 0,
                settle: Settle::default(),
            };
            let moved = keep_lists(&run, [((0, 0), integrity::KEGS, thing)].into_iter());
            let now = store::last_raw(&tx, integrity::READER, &input).unwrap();
            tx.commit().unwrap();
            (moved, now)
        };

        // Steady state: matching unique live digest and same-length regular file leaves the kept
        // copy unread (sentinel bytes remain untouched) and drops `Thing.list`.
        let sentinel = vec![b'X'; list.len()];
        seed(&mut conn, &[&digest], Some(&sentinel));
        let mut thing = make_thing(&list, &digest);
        let (moved, now) = run_once(&mut conn, &mut thing);
        assert!(moved.is_empty());
        assert!(thing.list.is_none());
        assert_eq!(now.as_deref(), Some(old_rel.as_str()));
        assert_eq!(std::fs::read(&old_file).unwrap(), sentinel);

        // Shorter, longer, or missing kept file, or duplicate live digest: falls through and
        // replaces the kept copy.
        for (digests, on_disk) in [
            (vec![digest.as_str()], Some(&sentinel[..list.len() - 1])),
            (
                vec![digest.as_str()],
                Some(&[sentinel.as_slice(), b"X"].concat()[..]),
            ),
            (vec![digest.as_str()], None),
            (
                vec![digest.as_str(), digest.as_str()],
                Some(sentinel.as_slice()),
            ),
        ] {
            seed(&mut conn, &digests, on_disk);
            let mut thing = make_thing(&list, &digest);
            let (moved, now) = run_once(&mut conn, &mut thing);
            assert!(moved.is_empty());
            assert!(thing.list.is_none());
            let expected = format!("raw/run-2/{input}");
            assert_eq!(now.as_deref(), Some(expected.as_str()));
            assert_eq!(std::fs::read(dir.join(&expected)).unwrap(), list);
        }

        // Changed digest with the exact same list byte length: reads before, replaces copy,
        // and reports the change.
        let new_list = b"/bin/tool\x00100.6\n".to_vec();
        assert_eq!(new_list.len(), list.len());
        let new_digest = format!("stat:{}", sha256::hex(&new_list));
        seed(&mut conn, &[&digest], Some(&list));
        let mut thing = make_thing(&new_list, &new_digest);
        let (moved, now) = run_once(&mut conn, &mut thing);
        assert_eq!(moved.len(), 1);
        assert!(thing.list.is_none());
        let expected = format!("raw/run-2/{input}");
        assert_eq!(now.as_deref(), Some(expected.as_str()));
        assert_eq!(std::fs::read(dir.join(&expected)).unwrap(), new_list);
    }

    #[test]
    fn read_watched_counts_first_reads_and_reports_changed_only_for_existing_changed_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = common::Scratch::new("main-read-watched");
        let home = dir.join("home");
        let sys = dir.join("sys");
        let agents = home.join("Library/LaunchAgents");
        std::fs::create_dir_all(&agents).unwrap();
        std::fs::create_dir_all(&sys).unwrap();
        let store_path = dir.join("store.db");
        let mut conn = store::open_or_make(&store_path).unwrap();
        let tx = conn.transaction().unwrap();
        store::put_entity(&tx, "machine:mac").unwrap();
        // Mark a prior check so new places are judged FirstRead rather than Baseline.
        store::put_coverage(
            &tx,
            &Reading {
                reader: checkouts::READER,
                scope: "machine:mac",
                kind: checkouts::KIND,
                run_id: "run-0",
                at: 1,
                observed_at: 1,
            },
            "full",
            None,
            &Gap::default(),
        )
        .unwrap();
        tx.commit().unwrap();

        let args = Args {
            store: store_path.clone(),
            machine: "mac".into(),
            brew: None,
            brew_input: None,
            servers_input: None,
            home: home.clone(),
            checkouts_root: None,
            sessions_root: None,
            tailscale: None,
            threats_input: None,
            osv_crates_input: None,
            osv_npm_input: None,
            osv_pypi_input: None,
            curl: None,
            system_root: sys,
            indicators: None,
            form: answer::Form::Text,
            #[cfg(debug_assertions)]
            test_gate: None,
        };
        let kind_of = |path: &str| {
            autorun::places()
                .find(|(p, _)| p.paths.contains(&path))
                .unwrap()
                .1
                .1
                .to_string()
        };
        let only = BTreeSet::from([
            ("machine:mac".to_string(), kind_of(".zshrc")),
            ("machine:mac".to_string(), kind_of("Library/LaunchAgents")),
        ]);
        let pass = |conn: &mut rusqlite::Connection, run_id: &str, at: i64| {
            let tx = conn.transaction().unwrap();
            let mut run = Run {
                tx: &tx,
                home: &dir,
                run_id,
                at,
                machine: "machine:mac",
                notes: Vec::new(),
                readers: 0,
                settle: Settle::default(),
            };
            let mut parsed = git_hooks::Parsed::default();
            let (rows, _) =
                read_watched(&mut run, &args, &[], Some(&only), None, &mut parsed).unwrap();
            let first_reads: Vec<(String, String)> = tx
                .prepare(
                    "SELECT subject, new_value FROM journal
                     WHERE run_id = ?1 AND entry = 'place_first_read' ORDER BY subject",
                )
                .unwrap()
                .query_map([run_id], |r| Ok((r.get(0)?, r.get(1)?)))
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap();
            tx.commit().unwrap();
            (rows, first_reads)
        };

        // Run 1: closed `LaunchAgents` folder (unread first-read) and unreadable `.zshrc`
        // (watched_as recorded, content unread).
        let zshrc = home.join(".zshrc");
        std::fs::write(&zshrc, "echo 1\n").unwrap();
        std::fs::set_permissions(&zshrc, std::fs::Permissions::from_mode(0o000)).unwrap();
        std::fs::set_permissions(&agents, std::fs::Permissions::from_mode(0o000)).unwrap();
        let (_, fr1) = pass(&mut conn, "run-1", 10);
        std::fs::set_permissions(&zshrc, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&agents, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            fr1.iter()
                .any(|(s, n)| s.ends_with("/Library/LaunchAgents") && n == "1"),
            "{fr1:?}"
        );

        // Run 2: `.zshrc` becomes readable (content first-read on a known entry, not reported as
        // changed).
        let (rows2, fr2) = pass(&mut conn, "run-2", 20);
        assert!(
            fr2.iter().any(|(s, n)| s.ends_with("/.zshrc") && n == "1"),
            "{fr2:?}"
        );
        assert!(!rows2.contains(&["changed"]), "{rows2:?}");

        // Run 3: unchanged files report no change; a brand-new `.zprofile` is only "new".
        std::fs::write(home.join(".zprofile"), "echo p\n").unwrap();
        let (rows3, _) = pass(&mut conn, "run-3", 30);
        assert!(rows3.contains(&["new"]), "{rows3:?}");
        assert!(!rows3.contains(&["changed"]), "{rows3:?}");

        // Run 4: modifying an existing watched file reports "changed".
        std::fs::write(&zshrc, "echo 2\n").unwrap();
        let (rows4, _) = pass(&mut conn, "run-4", 40);
        assert!(rows4.contains(&["changed"]), "{rows4:?}");
    }

    #[test]
    fn findings_parser_accepts_whole_and_repeated_id_flags() {
        let mut opts = answer::Options::default();
        let args = [
            "--store",
            "/tmp/s.db",
            "--all",
            "--whole",
            "--id",
            "f0000000001",
            "--id",
            "f0000000002",
            "--proto",
        ]
        .into_iter()
        .map(String::from);
        let Cmd::Findings(parsed) =
            parse_args(Some("findings"), args, &mut opts, &mut false).unwrap()
        else {
            panic!("expected Cmd::Findings");
        };
        assert!(parsed.all);
        assert!(parsed.whole);
        assert_eq!(parsed.ids, ["f0000000001", "f0000000002"]);
        assert_eq!(parsed.form, answer::Form::Proto);
        let missing = parse_args(
            Some("findings"),
            ["--id"].into_iter().map(String::from),
            &mut answer::Options::default(),
            &mut false,
        );
        assert!(missing.is_err());
    }

    #[test]
    fn a_check_refuses_another_store_at_start_and_at_commit_and_passes_on_the_same_store() {
        let dir = common::Scratch::new("run-same-store");
        let path = dir.join("store.db");
        let mut conn = store::open_or_make(&path).unwrap();
        let first_id = store::id(&conn).unwrap();

        // Case 1: same store passes when noting the id on a fresh store (`None`), at `run_started`
        // with the first-open id, and at the commit.
        {
            let tx = conn.transaction().unwrap();
            assert_eq!(start_run(&tx, None, 100, "r0").unwrap(), first_id);
            assert_eq!(
                start_run(&tx, Some(&first_id), 101, "r1").unwrap(),
                first_id
            );
            assert_eq!(same_store(&tx, Some(&first_id)).unwrap(), first_id);
            tx.commit().unwrap();
        }
        let started_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM journal WHERE entry = 'run_started'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(started_count, 2);
        drop(conn);

        // Replace the file at `path` with another new store (different `store_id`).
        for end in ["", "-wal", "-shm"] {
            let mut p = path.as_os_str().to_os_string();
            p.push(end);
            let _ = std::fs::remove_file(PathBuf::from(p));
        }
        let mut replacement = store::open_or_make(&path).unwrap();
        let new_id = store::id(&replacement).unwrap();
        assert_ne!(new_id, first_id);

        // Case 2: another store at the `run_started` write is refused as `moved` and writes nothing.
        let start_err = {
            let tx = replacement.transaction().unwrap();
            start_run(&tx, Some(&first_id), 102, "r2").unwrap_err()
        };
        let (error, exit) = not_run(&*start_err);
        assert_eq!(exit, EXIT_STORE);
        assert_eq!(error.outcome.as_deref(), Some("moved"));
        assert_eq!(error.recovery.as_deref(), Some("retry"));
        let written: i64 = replacement
            .query_row(
                "SELECT COUNT(*) FROM journal WHERE entry = 'run_started'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(written, 0);

        // Case 3: another store at the commit is refused the same way.
        let commit_err = {
            let tx = replacement.transaction().unwrap();
            same_store(&tx, Some(&first_id)).unwrap_err()
        };
        assert_eq!(commit_err.code, Code::Moved);
        assert_eq!(commit_err.code.recovery(), Some(outcome::Recovery::Retry));
        assert!(
            commit_err.detail.contains("replaced while the check ran")
                && commit_err.detail.contains("run the check again"),
            "{}",
            commit_err.detail
        );
        let (error, exit) = not_run(&commit_err);
        assert_eq!(exit, EXIT_STORE);
        assert_eq!(error.outcome.as_deref(), Some("moved"));
        assert_eq!(error.recovery.as_deref(), Some("retry"));
        assert!(
            error
                .detail_text
                .as_deref()
                .is_some_and(|d| d.contains("replaced while the check ran")),
            "{error:?}"
        );
    }

    #[test]
    fn after_set_aside_error_says_what_did_not_happen_and_keeps_the_set_aside_name_in_detail_text()
    {
        use store::reset::AfterSetAside;
        let aside = "store.db.aside-20261118T110640Z";

        let sidecar = after_set_aside_error(
            aside,
            &AfterSetAside::Sidecar(PathBuf::from("/Users/example/store.db-wal")),
            &Outcome::new(Code::Io, "permission denied"),
        );
        assert!(sidecar.message.contains("set aside"), "{}", sidecar.message);
        assert!(
            sidecar
                .message
                .contains("file beside it could not be moved"),
            "{}",
            sidecar.message
        );
        assert!(
            sidecar
                .message
                .contains("run the same command again to finish"),
            "{}",
            sidecar.message
        );
        assert!(!sidecar.message.contains("nothing was changed"));
        assert!(!sidecar.message.contains(aside));
        assert_eq!(
            sidecar.example.as_deref(),
            Some("immunity reset --refused <outcome> --json")
        );
        let detail = sidecar.detail_text.as_deref().unwrap();
        assert!(detail.contains(aside), "{detail}");
        assert!(detail.contains("/Users/example/store.db-wal"), "{detail}");
        assert!(detail.contains("permission denied"), "{detail}");

        let make = after_set_aside_error(
            aside,
            &AfterSetAside::MakeStore,
            &Outcome::new(Code::NotWritable, "readonly database"),
        );
        assert!(make.message.contains("set aside"), "{}", make.message);
        assert!(
            make.message.contains("new store could not be made"),
            "{}",
            make.message
        );
        assert!(
            make.message.contains(
                "the next check makes a new store, and it will not carry the record of the reset"
            ),
            "{}",
            make.message
        );
        assert!(!make.message.contains("nothing was changed"));
        assert!(!make.message.contains(aside));
        assert_eq!(make.example.as_deref(), Some("immunity run --json"));
        assert_eq!(make.outcome.as_deref(), Some("not_writable"));
        assert_eq!(make.recovery.as_deref(), Some("restore_storage_access"));
        let detail = make.detail_text.as_deref().unwrap();
        assert!(detail.contains(aside), "{detail}");
        assert!(detail.contains("readonly database"), "{detail}");

        let record = after_set_aside_error(
            aside,
            &AfterSetAside::Record,
            &Outcome::new(Code::Io, "disk write error"),
        );
        assert!(record.message.contains("set aside"), "{}", record.message);
        assert!(
            record.message.contains("reset record could not be written"),
            "{}",
            record.message
        );
        assert!(
            record.message.contains("without that record"),
            "{}",
            record.message
        );
        assert!(!record.message.contains("nothing was changed"));
        assert!(!record.message.contains(aside));
        assert_eq!(record.example.as_deref(), Some("immunity status --json"));
        let detail = record.detail_text.as_deref().unwrap();
        assert!(detail.contains(aside), "{detail}");
        assert!(detail.contains("disk write error"), "{detail}");
    }

    #[test]
    fn reset_outcome_example_uses_reset_only_for_review_replacement() {
        use Code::*;
        for code in [NotAStore, OlderFormat, UnknownFormat, Damaged] {
            assert_eq!(
                reset_outcome_example(code),
                "immunity reset --refused <outcome> --json",
                "{code:?}"
            );
        }
        for code in [
            StoreBusy,
            RunLockHeld,
            CheckRunning,
            WatchRunning,
            NoStore,
            NewerFormat,
            NotWritable,
            Moved,
            DiskFull,
            Io,
            CannotOpen,
            Folder,
            Failed,
        ] {
            assert_eq!(
                reset_outcome_example(code),
                "immunity status --json",
                "{code:?}"
            );
        }
    }

    #[test]
    fn open_failed_carries_the_first_stderr_line_as_cut_data_after_the_status() {
        use std::os::unix::process::ExitStatusExt;
        let status = std::process::ExitStatus::from_raw(1 << 8);
        assert_eq!(open_failed(status, b""), format!("open failed, {status}"));
        assert_eq!(
            open_failed(status, b"\n  no application knows\nsecond line\n"),
            format!("open failed, {status}: no application knows")
        );
        let long = "x".repeat(status::TEXT_CAP + 40);
        let msg = open_failed(status, long.as_bytes());
        let after = msg
            .strip_prefix(&format!("open failed, {status}: "))
            .unwrap();
        assert_eq!(after.chars().count(), status::TEXT_CAP);
        assert!(after.ends_with('…'));
    }

    #[test]
    fn own_collector_daemons_added_and_changed_journal_without_autostart_finding_and_anything_else_raises()
     {
        use std::os::unix::fs::PermissionsExt;
        let dir = common::Scratch::new("main-own-collector-daemons");
        let home = dir.join("home");
        let sys = dir.join("sys");
        let daemons = sys.join("Library/LaunchDaemons");
        let sys_agents = sys.join("Library/LaunchAgents");
        let user_agents = home.join("Library/LaunchAgents");
        for folder in [&daemons, &sys_agents, &user_agents] {
            std::fs::create_dir_all(folder).unwrap();
        }
        let store_path = dir.join("store.db");
        let mut conn = store::open_or_make(&store_path).unwrap();
        {
            let tx = conn.transaction().unwrap();
            store::put_entity(&tx, "machine:mac").unwrap();
            tx.commit().unwrap();
        }
        let args = Args {
            store: store_path.clone(),
            machine: "mac".into(),
            brew: None,
            brew_input: None,
            servers_input: None,
            home: home.clone(),
            checkouts_root: None,
            sessions_root: None,
            tailscale: None,
            threats_input: None,
            osv_crates_input: None,
            osv_npm_input: None,
            osv_pypi_input: None,
            curl: None,
            system_root: sys.clone(),
            indicators: None,
            form: answer::Form::Text,
            #[cfg(debug_assertions)]
            test_gate: None,
        };
        let only = BTreeSet::from([(
            "machine:mac".to_string(),
            watched::AUTOSTART_KIND.to_string(),
        )]);
        let pass = |conn: &mut rusqlite::Connection, run_id: &str, at: i64| -> usize {
            let tx = conn.transaction().unwrap();
            store::journal_note(&tx, at, run_id, "run_started", "").unwrap();
            let mut run = Run {
                tx: &tx,
                home: &dir,
                run_id,
                at,
                machine: "machine:mac",
                notes: Vec::new(),
                readers: 0,
                settle: Settle::default(),
            };
            let mut parsed = git_hooks::Parsed::default();
            let (mut rows, mut opened) =
                watch_places(&mut run, &args, &[], Some(&only), None, &mut parsed).unwrap();
            opened += settled(&mut run, &mut rows).unwrap();
            store::journal_note(&tx, at, run_id, "run_finished", "").unwrap();
            tx.commit().unwrap();
            opened
        };
        let autostart_findings = |conn: &rusqlite::Connection| -> Vec<(String, String, String)> {
            findings::all(conn, 1000)
                .unwrap()
                .into_iter()
                .filter(|f| f.rule == "watched.autostart")
                .map(|f| (f.about, f.state, f.last_seen.1))
                .collect()
        };
        let journal_notes = |conn: &rusqlite::Connection,
                             run_id: &str,
                             subject: &str|
         -> Vec<(String, String, Option<String>)> {
            conn.prepare(
                "SELECT entry, predicate, text FROM journal
                 WHERE run_id = ?1 AND subject = ?2 AND entry IN ('added', 'changed', 'removed')
                 ORDER BY seq",
            )
            .unwrap()
            .query_map(rusqlite::params![run_id, subject], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
        };

        let filter_bytes: &[u8] =
            include_bytes!("../scripts/event-level/ai.nuanu.immunity.core.event-filter.plist");
        let eslogger_bytes: &[u8] =
            include_bytes!("../scripts/event-level/ai.nuanu.immunity.core.eslogger.plist");
        let tidy_bytes: &[u8] =
            include_bytes!("../scripts/event-level/ai.nuanu.immunity.core.event-tidy.plist");

        // Run 1: baseline with empty launch folders.
        assert_eq!(pass(&mut conn, "run-1", 10), 0);
        assert!(autostart_findings(&conn).is_empty());

        // Run 2: add all three collector daemons with exact build content -> no findings,
        // journaled with OWN_DAEMON_NOTE and visible in status's watched changes.
        for (rel, bytes) in [
            (events::FILTER_PLIST, filter_bytes),
            (events::PLIST, eslogger_bytes),
            (events::TIDY_PLIST, tidy_bytes),
        ] {
            std::fs::write(sys.join(rel), bytes).unwrap();
        }
        assert_eq!(pass(&mut conn, "run-2", 20), 0);
        assert!(autostart_findings(&conn).is_empty());
        for rel in [events::FILTER_PLIST, events::PLIST, events::TIDY_PLIST] {
            let subject = format!("file:machine:mac//{rel}");
            let notes = journal_notes(&conn, "run-2", &subject);
            assert!(
                notes.iter().any(|(e, p, t)| e == "added"
                    && p == "watched_as"
                    && t.as_deref() == Some(events::OWN_DAEMON_NOTE)),
                "{rel}: {notes:?}"
            );
            assert!(
                notes.iter().any(|(e, p, t)| e == "added"
                    && p == "has_content"
                    && t.as_deref() == Some(events::OWN_DAEMON_NOTE)),
                "{rel}: {notes:?}"
            );
        }
        let st = status::state(&conn, &dir, 20).unwrap();
        let summary = st.summary.as_ref().unwrap();
        for rel in [events::FILTER_PLIST, events::PLIST, events::TIDY_PLIST] {
            let path = format!("/{rel}");
            assert!(
                summary
                    .changes
                    .iter()
                    .any(|c| c.run_id == "run-2" && c.change == "new" && c.path == path),
                "{path} missing from watched changes"
            );
        }

        // Run 3: change all three to different valid build content -> no findings, journaled with
        // OWN_DAEMON_NOTE.
        std::fs::write(
            sys.join(events::FILTER_PLIST),
            plist::binary_of(filter_bytes),
        )
        .unwrap();
        let eslogger_req = std::str::from_utf8(eslogger_bytes)
            .unwrap()
            .replace("\t\t<string>deleteextattr</string>\n", "")
            .replace("\t\t<string>gatekeeper_user_override</string>\n", "");
        std::fs::write(sys.join(events::PLIST), eslogger_req.as_bytes()).unwrap();
        let tidy_3gib = std::str::from_utf8(tidy_bytes)
            .unwrap()
            .replace("2147483648", "3221225472");
        std::fs::write(sys.join(events::TIDY_PLIST), tidy_3gib.as_bytes()).unwrap();
        assert_eq!(pass(&mut conn, "run-3", 30), 0);
        assert!(autostart_findings(&conn).is_empty());
        for rel in [events::FILTER_PLIST, events::PLIST, events::TIDY_PLIST] {
            let subject = format!("file:machine:mac//{rel}");
            let notes = journal_notes(&conn, "run-3", &subject);
            assert!(
                notes.iter().any(|(e, p, t)| e == "changed"
                    && p == "has_content"
                    && t.as_deref() == Some(events::OWN_DAEMON_NOTE)),
                "{rel}: {notes:?}"
            );
        }

        // Run 4: tamper eslogger with an extra key -> finding raised, no OWN_DAEMON_NOTE.
        let eslogger_tampered = std::str::from_utf8(eslogger_bytes)
            .unwrap()
            .replace("</dict>", "<key>Extra</key><true/></dict>");
        std::fs::write(sys.join(events::PLIST), eslogger_tampered.as_bytes()).unwrap();
        assert_eq!(pass(&mut conn, "run-4", 40), 1);
        let eslogger_id = format!("file:machine:mac//{}", events::PLIST);
        assert_eq!(
            autostart_findings(&conn),
            vec![(eslogger_id.clone(), "open".to_string(), "run-4".to_string())]
        );
        assert!(
            journal_notes(&conn, "run-4", &eslogger_id)
                .iter()
                .all(|(_, _, t)| t.is_none())
        );

        // Run 5: put eslogger right again -> no new finding, existing finding stays open and
        // unchanged at run-4, change journaled with OWN_DAEMON_NOTE.
        std::fs::write(sys.join(events::PLIST), eslogger_bytes).unwrap();
        assert_eq!(pass(&mut conn, "run-5", 50), 0);
        assert_eq!(
            autostart_findings(&conn),
            vec![(eslogger_id.clone(), "open".to_string(), "run-4".to_string())]
        );
        assert!(
            journal_notes(&conn, "run-5", &eslogger_id)
                .iter()
                .any(|(e, p, t)| e == "changed"
                    && p == "has_content"
                    && t.as_deref() == Some(events::OWN_DAEMON_NOTE))
        );

        // Run 6: replace event-filter with a symlink to valid bytes -> finding raised.
        let outside = dir.join("outside-filter.plist");
        std::fs::write(&outside, filter_bytes).unwrap();
        std::fs::remove_file(sys.join(events::FILTER_PLIST)).unwrap();
        std::os::unix::fs::symlink(&outside, sys.join(events::FILTER_PLIST)).unwrap();
        assert_eq!(pass(&mut conn, "run-6", 60), 1);
        let filter_id = format!("file:machine:mac//{}", events::FILTER_PLIST);
        assert!(
            autostart_findings(&conn)
                .iter()
                .any(|(a, s, r)| a == &filter_id && s == "open" && r == "run-6")
        );

        // Run 7: replace the symlink with the real regular file -> no new finding, existing
        // finding stays at run-6, link removal journaled with OWN_DAEMON_NOTE.
        std::fs::remove_file(sys.join(events::FILTER_PLIST)).unwrap();
        std::fs::write(sys.join(events::FILTER_PLIST), filter_bytes).unwrap();
        assert_eq!(pass(&mut conn, "run-7", 70), 0);
        assert!(
            autostart_findings(&conn)
                .iter()
                .any(|(a, s, r)| a == &filter_id && s == "open" && r == "run-6")
        );
        assert!(
            journal_notes(&conn, "run-7", &filter_id)
                .iter()
                .any(|(e, p, t)| e == "removed"
                    && p == "links_to"
                    && t.as_deref() == Some(events::OWN_DAEMON_NOTE))
        );

        // Run 8: same names in ~/Library/LaunchAgents and /Library/LaunchAgents raise findings.
        std::fs::write(
            user_agents.join("ai.nuanu.immunity.core.eslogger.plist"),
            eslogger_bytes,
        )
        .unwrap();
        std::fs::write(
            sys_agents.join("ai.nuanu.immunity.core.eslogger.plist"),
            eslogger_bytes,
        )
        .unwrap();
        assert_eq!(pass(&mut conn, "run-8", 80), 2);
        let found = autostart_findings(&conn);
        assert!(found.iter().any(|(a, _, _)| a
            == "file:machine:mac/Library/LaunchAgents/ai.nuanu.immunity.core.eslogger.plist"));
        assert!(found.iter().any(|(a, _, _)| a
            == "file:machine:mac//Library/LaunchAgents/ai.nuanu.immunity.core.eslogger.plist"));

        // Run 9: unreadable event-tidy raises finding, and unparsable bytes raise finding.
        let tidy_path = sys.join(events::TIDY_PLIST);
        std::fs::set_permissions(&tidy_path, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert_eq!(pass(&mut conn, "run-9", 90), 1);
        std::fs::set_permissions(&tidy_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::write(&tidy_path, b"not a plist").unwrap();
        let _ = pass(&mut conn, "run-10", 100);
        let tidy_id = format!("file:machine:mac//{}", events::TIDY_PLIST);
        assert!(
            autostart_findings(&conn)
                .iter()
                .any(|(a, s, r)| a == &tidy_id && s == "open" && r == "run-10")
        );

        // Run 11: removing all three collector plists still raises watched.autostart (updating the
        // open findings to run-11), because status reads as running or calm on removal.
        for rel in [events::FILTER_PLIST, events::PLIST, events::TIDY_PLIST] {
            std::fs::remove_file(sys.join(rel)).unwrap();
        }
        let _ = pass(&mut conn, "run-11", 110);
        for rel in [events::FILTER_PLIST, events::PLIST, events::TIDY_PLIST] {
            let subject = format!("file:machine:mac//{rel}");
            assert!(
                autostart_findings(&conn)
                    .iter()
                    .any(|(a, s, r)| a == &subject && s == "open" && r == "run-11"),
                "{rel}: {:?}",
                autostart_findings(&conn)
            );
        }
    }

    #[test]
    fn own_collector_daemons_first_read_behaves_as_today() {
        use std::os::unix::fs::PermissionsExt;
        let dir = common::Scratch::new("main-own-collector-first-read");
        let home = dir.join("home");
        let sys = dir.join("sys");
        let daemons = sys.join("Library/LaunchDaemons");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&daemons).unwrap();
        std::fs::write(
            sys.join(events::FILTER_PLIST),
            include_bytes!("../scripts/event-level/ai.nuanu.immunity.core.event-filter.plist"),
        )
        .unwrap();
        std::fs::set_permissions(&daemons, std::fs::Permissions::from_mode(0o000)).unwrap();

        let store_path = dir.join("store.db");
        let mut conn = store::open_or_make(&store_path).unwrap();
        {
            let tx = conn.transaction().unwrap();
            store::put_entity(&tx, "machine:mac").unwrap();
            // Prior full check so newly readable places are judged FirstRead, not Baseline.
            store::put_coverage(
                &tx,
                &Reading {
                    reader: checkouts::READER,
                    scope: "machine:mac",
                    kind: checkouts::KIND,
                    run_id: "run-0",
                    at: 1,
                    observed_at: 1,
                },
                "full",
                None,
                &Gap::default(),
            )
            .unwrap();
            tx.commit().unwrap();
        }
        let args = Args {
            store: store_path.clone(),
            machine: "mac".into(),
            brew: None,
            brew_input: None,
            servers_input: None,
            home,
            checkouts_root: None,
            sessions_root: None,
            tailscale: None,
            threats_input: None,
            osv_crates_input: None,
            osv_npm_input: None,
            osv_pypi_input: None,
            curl: None,
            system_root: sys,
            indicators: None,
            form: answer::Form::Text,
            #[cfg(debug_assertions)]
            test_gate: None,
        };
        let only = BTreeSet::from([(
            "machine:mac".to_string(),
            watched::AUTOSTART_KIND.to_string(),
        )]);
        let pass = |conn: &mut rusqlite::Connection, run_id: &str, at: i64| {
            let tx = conn.transaction().unwrap();
            let mut run = Run {
                tx: &tx,
                home: &dir,
                run_id,
                at,
                machine: "machine:mac",
                notes: Vec::new(),
                readers: 0,
                settle: Settle::default(),
            };
            let mut parsed = git_hooks::Parsed::default();
            watch_places(&mut run, &args, &[], Some(&only), None, &mut parsed).unwrap();
            tx.commit().unwrap();
        };

        // Run 1: LaunchDaemons unreadable -> cannot read collector plist.
        pass(&mut conn, "run-1", 10);
        // Run 2: LaunchDaemons readable -> collector plist is FirstRead, raising watched.first-read
        // and recording READ_FIRST (not OWN_DAEMON_NOTE).
        std::fs::set_permissions(&daemons, std::fs::Permissions::from_mode(0o755)).unwrap();
        pass(&mut conn, "run-2", 20);
        let found = findings::all(&conn, 100).unwrap();
        assert!(found.iter().any(|f| f.rule == findings::FIRST_READ_RULE));
        assert!(!found.iter().any(|f| f.rule == "watched.autostart"));
        let note: Option<String> = conn
            .query_row(
                "SELECT text FROM journal
                 WHERE run_id = 'run-2' AND entry = 'added' AND predicate = 'watched_as'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(note.as_deref(), Some(store::READ_FIRST));
    }

    #[test]
    fn login_job_plist_raises_watched_autostart_on_add_change_and_removal() {
        // Establishes that the core's own login job (`ai.nuanu.immunity.core.watch.plist` in
        // `~/Library/LaunchAgents`) raises `watched.autostart` when written after baseline,
        // rewritten with new content, or removed.
        let dir = common::Scratch::new("main-login-job-autostart");
        let home = dir.join("home");
        let sys = dir.join("sys");
        let agents = home.join("Library/LaunchAgents");
        std::fs::create_dir_all(&agents).unwrap();
        std::fs::create_dir_all(&sys).unwrap();
        let store_path = dir.join("store.db");
        let mut conn = store::open_or_make(&store_path).unwrap();
        {
            let tx = conn.transaction().unwrap();
            store::put_entity(&tx, "machine:mac").unwrap();
            tx.commit().unwrap();
        }
        let args = Args {
            store: store_path,
            machine: "mac".into(),
            brew: None,
            brew_input: None,
            servers_input: None,
            home: home.clone(),
            checkouts_root: None,
            sessions_root: None,
            tailscale: None,
            threats_input: None,
            osv_crates_input: None,
            osv_npm_input: None,
            osv_pypi_input: None,
            curl: None,
            system_root: sys,
            indicators: None,
            form: answer::Form::Text,
            #[cfg(debug_assertions)]
            test_gate: None,
        };
        let only = BTreeSet::from([(
            "machine:mac".to_string(),
            watched::AUTOSTART_KIND.to_string(),
        )]);
        let pass = |conn: &mut rusqlite::Connection, run_id: &str, at: i64| {
            let tx = conn.transaction().unwrap();
            let mut run = Run {
                tx: &tx,
                home: &dir,
                run_id,
                at,
                machine: "machine:mac",
                notes: Vec::new(),
                readers: 0,
                settle: Settle::default(),
            };
            let mut parsed = git_hooks::Parsed::default();
            let (mut rows, mut opened) =
                watch_places(&mut run, &args, &[], Some(&only), None, &mut parsed).unwrap();
            opened += settled(&mut run, &mut rows).unwrap();
            tx.commit().unwrap();
            opened
        };
        let plist = agents.join(format!("{}.plist", status::LABEL));
        let job_id = format!(
            "file:machine:mac/Library/LaunchAgents/{}.plist",
            status::LABEL
        );
        let sample = |program: &str| {
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>{}</string>
<key>ProgramArguments</key><array><string>{program}</string><string>watch</string><string>--background</string></array>
<key>EnvironmentVariables</key><dict><key>HOME</key><string>/Users/example</string></dict>
<key>StandardOutPath</key><string>/dev/null</string>
<key>StandardErrorPath</key><string>/dev/null</string>
<key>KeepAlive</key><true/>
<key>ThrottleInterval</key><integer>30</integer>
<key>AssociatedBundleIdentifiers</key><array><string>ai.nuanu.immunity.core</string></array>
</dict></plist>"#,
                status::LABEL
            )
        };

        // Baseline: empty LaunchAgents.
        assert_eq!(pass(&mut conn, "run-1", 10), 0);
        // Add login job plist -> raises watched.autostart (`new`).
        std::fs::write(&plist, sample("/Users/example/bin/immunity")).unwrap();
        assert_eq!(pass(&mut conn, "run-2", 20), 1);
        let f = findings::all(&conn, 100)
            .unwrap()
            .into_iter()
            .find(|f| f.rule == "watched.autostart" && f.about == job_id)
            .unwrap();
        assert_eq!(f.change.as_deref(), Some("new"));
        // Rewrite login job plist -> updates finding (`changed`).
        std::fs::write(
            &plist,
            sample("/Applications/Immunity.app/Contents/MacOS/immunity"),
        )
        .unwrap();
        pass(&mut conn, "run-3", 30);
        let f = findings::all(&conn, 100)
            .unwrap()
            .into_iter()
            .find(|f| f.rule == "watched.autostart" && f.about == job_id)
            .unwrap();
        assert_eq!(f.change.as_deref(), Some("changed"));
        // Remove login job plist -> updates finding (`gone`).
        std::fs::remove_file(&plist).unwrap();
        pass(&mut conn, "run-4", 40);
        let f = findings::all(&conn, 100)
            .unwrap()
            .into_iter()
            .find(|f| f.rule == "watched.autostart" && f.about == job_id)
            .unwrap();
        assert_eq!(f.change.as_deref(), Some("gone"));
    }

    #[test]
    fn a_sample_that_sees_nothing_still_opens_again_a_finding_whose_expected_mark_has_ended() {
        let dir = common::Scratch::new("main-sample-reopens-expected");
        let store_path = dir.join("store.db");
        let mut conn = store::open_or_make(&store_path).unwrap();
        let at = 1_800_000_000;
        let about = "file:machine:mac/.zshrc";
        let id = {
            let tx = conn.transaction().unwrap();
            store::this_mac(&tx, "mac").unwrap();
            store::put_entity(&tx, about).unwrap();
            let (id, _) =
                findings::occur(&tx, "watched.shell-profile", about, "changed", "run-1", at)
                    .unwrap();
            tx.commit().unwrap();
            id
        };
        let found = findings::all(&conn, at).unwrap();
        let f = found.iter().find(|f| f.id == id).unwrap();
        {
            let tx = conn.transaction().unwrap();
            let answer = findings::Answer::Expected {
                reason: "invented".into(),
                days: 1,
            };
            findings::answer(&tx, f, &answer, store::Via::Command, at, "answer-1").unwrap();
            // Seen again while the expected mark is in force, so it must reopen when the mark ends.
            findings::occur(
                &tx,
                "watched.shell-profile",
                about,
                "changed",
                "run-2",
                at + 60,
            )
            .unwrap();
            tx.commit().unwrap();
        }
        let state_of = |conn: &rusqlite::Connection| -> String {
            conn.query_row("SELECT state FROM finding WHERE id = ?1", [&id], |r| {
                r.get(0)
            })
            .unwrap()
        };
        assert_eq!(state_of(&conn), "expected");

        let input = dir.join("reading-empty.json");
        let after = at + 2 * 86_400;
        std::fs::write(
            &input,
            format!(r#"{{"at": {after}, "processes": [], "connections": []}}"#),
        )
        .unwrap();
        let mut signers = processes::Signers::default();
        {
            let tx = conn.transaction().unwrap();
            let (report, _) = sample_held(&tx, &store_path, Some(&input), &mut signers).unwrap();
            assert_eq!(report.findings_opened, 0);
            tx.commit().unwrap();
        }

        assert_eq!(state_of(&conn), "open");
        // One entry of the journal says so, under the sample's own run and at the sample's time.
        let reopened: Vec<(String, String, i64)> = conn
            .prepare(
                "SELECT subject, run_id, at FROM journal
                 WHERE entry = 'finding_reopened' AND subject = ?1",
            )
            .unwrap()
            .query_map([&id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(reopened.len(), 1, "{reopened:?}");
        let (subject, run, when) = &reopened[0];
        assert_eq!(subject, &id);
        let sample_run: String = conn
            .query_row(
                "SELECT DISTINCT run_id FROM coverage WHERE reader = ?1",
                [processes::READER],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(run, &sample_run);
        assert!(run.starts_with(store::SAMPLE_RUN), "{run}");
        assert_eq!(*when, after);
    }

    #[test]
    fn the_hidden_test_gate_flag_is_accepted_only_in_debug_builds_and_absent_from_help() {
        let dir = crate::common::Scratch::new("parse-test-gate");
        let spec = format!("after-gather={}", dir.display());
        let args = || {
            [
                "--store",
                "/nonexistent/store.db",
                "--machine-name",
                "mac",
                "--test-gate",
                &spec,
            ]
            .into_iter()
            .map(str::to_string)
        };
        #[cfg(debug_assertions)]
        {
            // In debug builds (`allow_test_gate = true`), the flag parses into `Args.test_gate`.
            let debug = parse_args_with(
                Some("run"),
                args(),
                &mut answer::Options::default(),
                &mut false,
                true,
            );
            assert!(matches!(debug, Ok(Cmd::Run(ref a)) if a.test_gate.is_some()));
        }
        #[cfg(not(debug_assertions))]
        {
            // In release builds the match arm itself is compiled out.
            let release_compiled_out = parse_args_with(
                Some("run"),
                args(),
                &mut answer::Options::default(),
                &mut false,
                true,
            );
            assert!(
                matches!(release_compiled_out, Err(ref e) if e == "unexpected argument: --test-gate")
            );
        }

        // In release builds (`allow_test_gate = false`, and the match arm is compiled out),
        // the parser refuses the flag as an unexpected argument.
        let release = parse_args_with(
            Some("run"),
            args(),
            &mut answer::Options::default(),
            &mut false,
            false,
        );
        assert!(matches!(release, Err(ref e) if e == "unexpected argument: --test-gate"));

        // Hidden: neither overall help nor `run` help mentions `--test-gate`.
        let screen = screen::Screen::pipe();
        assert!(!usage::help(&screen).contains("--test-gate"));
        assert!(
            !usage::command_help("run", &screen)
                .unwrap()
                .contains("--test-gate")
        );
    }

    #[test]
    fn lockfile_walk_candidates_guards_held_agent_checkouts_and_includes_outside_ones() {
        let dir = common::Scratch::new("gather-lockfiles-guards");
        let home = dir.join("home");
        let outside = dir.join("outside-repo");
        let hidden = home.join(".hidden/repo");
        let guarded_proj = home.join("Documents/secret");
        std::fs::create_dir_all(home.join("dev/normal/.git")).unwrap();
        std::fs::create_dir_all(outside.join(".git")).unwrap();
        std::fs::create_dir_all(hidden.join(".git")).unwrap();
        // Leave Documents readable so `still_there` would accept it if the guarded check were removed.
        std::fs::create_dir_all(guarded_proj.join(".git")).unwrap();

        let outside_real = std::fs::canonicalize(&outside).unwrap();
        let outside_rel = outside_real.to_string_lossy().into_owned();
        let args = Args {
            store: dir.join("store.db"),
            machine: "mac".into(),
            brew: None,
            brew_input: None,
            servers_input: None,
            home: home.clone(),
            checkouts_root: None,
            sessions_root: None,
            tailscale: None,
            threats_input: None,
            osv_crates_input: None,
            osv_npm_input: None,
            osv_pypi_input: None,
            curl: None,
            system_root: dir.join("sys"),
            indicators: None,
            form: answer::Form::Text,
            #[cfg(debug_assertions)]
            test_gate: None,
        };

        let start = checkouts::start(args.checkouts_root.as_deref(), &args.home);
        let candidates = lockfile_walk_candidates(
            &args,
            &start,
            &[
                "Documents/secret".to_string(),
                outside_rel.clone(),
                ".hidden/repo".to_string(),
                "dev/gone".to_string(),
            ],
            &[],
        );

        assert!(candidates.contains_key("dev/normal"));
        assert!(candidates.contains_key(&outside_rel));
        assert!(candidates.contains_key(".hidden/repo"));
        assert!(!candidates.contains_key("Documents/secret"));
        assert!(!candidates.contains_key("dev/gone"));
    }

    #[test]
    fn gather_lockfiles_stops_past_entry_limit_and_remaining_checkouts_walk_under_lock() {
        use std::os::unix::fs::PermissionsExt;
        struct Restore(Vec<PathBuf>);
        impl Drop for Restore {
            fn drop(&mut self) {
                for p in &self.0 {
                    let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755));
                }
            }
        }
        let make_tree = |home: &Path, restore: &mut Restore| {
            let lock = |pkg: &str, ver: &str| {
                format!(
                    r#"{{"lockfileVersion": 3, "packages": {{"": {{"name": "p"}}, "node_modules/{pkg}": {{"version": "{ver}", "resolved": "https://registry.npmjs.org/{pkg}/-/{pkg}-{ver}.tgz"}}}}}}"#
                )
            };
            // dev/a: 1 lockfile + 1 listed + 1 aside (.git) + 1 unread (locked) = 4 entries.
            // dev/b: same = 4 entries (cumulative = 8, equal to limit: must keep walking).
            // dev/c: 0 lockfile + 1 listed + 1 aside (.git) + 0 unread = 2 entries (cumulative = 10 > 8: stops).
            // dev/d: 1 lockfile + 1 listed + 1 aside (.git) = 3 entries (past limit: walked under lock).
            for (rel, dep, unread) in [
                ("dev/a", Some(("left-pad", "1.3.0")), true),
                ("dev/b", Some(("is-odd", "3.0.1")), true),
                ("dev/c", None, false),
                ("dev/d", Some(("ms", "2.1.3")), false),
            ] {
                let repo = home.join(rel);
                std::fs::create_dir_all(repo.join(".git")).unwrap();
                if let Some((pkg, ver)) = dep {
                    std::fs::write(repo.join("package-lock.json"), lock(pkg, ver)).unwrap();
                }
                if unread {
                    let locked = repo.join("locked");
                    std::fs::create_dir_all(&locked).unwrap();
                    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))
                        .unwrap();
                    restore.0.push(locked);
                }
            }
        };

        let dir = common::Scratch::new("gather-lockfiles-entry-limit");
        let mut restore = Restore(Vec::new());
        let home1 = dir.join("home1");
        make_tree(&home1, &mut restore);

        let store1 = dir.join("s1/store.db");
        let s1_home = store::home(&store1);
        std::fs::create_dir_all(&s1_home).unwrap();
        let mut conn1 = store::open_or_make(&store1).unwrap();
        let start1 = checkouts::start(None, &home1);
        let found1 = checkouts::walk(&start1.root, &start1.home).checkouts;
        {
            let tx = conn1.transaction().unwrap();
            store::put_entity(&tx, "machine:mac").unwrap();
            for c in &found1 {
                store::put_entity(&tx, &format!("checkout:machine:mac/{}", c.rel)).unwrap();
            }
            tx.commit().unwrap();
        }
        #[cfg(debug_assertions)]
        let gate_dir = {
            let g = dir.join("gate");
            std::fs::create_dir_all(&g).unwrap();
            g
        };
        let args1 = Args {
            store: store1.clone(),
            machine: "mac".into(),
            brew: None,
            brew_input: None,
            servers_input: None,
            home: home1.clone(),
            checkouts_root: None,
            sessions_root: None,
            tailscale: None,
            threats_input: None,
            osv_crates_input: None,
            osv_npm_input: None,
            osv_pypi_input: None,
            curl: None,
            system_root: dir.join("sys1"),
            indicators: None,
            form: answer::Form::Text,
            #[cfg(debug_assertions)]
            test_gate: Some(gate::Gate::parse(&format!("never={}", gate_dir.display())).unwrap()),
        };
        let gathered = gather_lockfiles(&args1, &start1, &[], &[], 8).unwrap();
        assert_eq!(
            gathered.value.keys().cloned().collect::<Vec<_>>(),
            vec!["dev/a", "dev/b", "dev/c"],
            "gather must stop once total entries pass the limit"
        );
        {
            let tx = conn1.transaction().unwrap();
            let mut r = Run {
                tx: &tx,
                home: &s1_home,
                run_id: "r1",
                at: 1_800_000_000,
                machine: "machine:mac",
                notes: Vec::new(),
                readers: 0,
                settle: Settle::default(),
            };
            let used = read_lockfiles(&mut r, &args1, &found1, gathered).unwrap();
            assert_eq!(
                used.keys().cloned().collect::<Vec<_>>(),
                vec!["dev/a", "dev/b", "dev/c"],
                "a walk made under the lock is not kept"
            );
            tx.commit().unwrap();
        }
        #[cfg(debug_assertions)]
        {
            args1.test_gate.as_ref().unwrap().write_counts();
            assert_eq!(
                std::fs::read_to_string(gate_dir.join("counts")).unwrap(),
                "lockfiles gather=3\nlockfiles under_lock=1\n"
            );
        }

        // Compare against a full ungated run on the same four checkouts.
        let home2 = dir.join("home2");
        make_tree(&home2, &mut restore);
        let store2 = dir.join("s2/store.db");
        let s2_home = store::home(&store2);
        let absent = dir.join("absent");
        let brew = dir.join("brew.json");
        std::fs::write(&brew, r#"{"formulae":[],"casks":[]}"#).unwrap();
        run(&Args {
            store: store2.clone(),
            machine: "mac".into(),
            brew: None,
            brew_input: Some(brew),
            servers_input: Some(absent.clone()),
            home: home2,
            checkouts_root: None,
            sessions_root: Some(absent.clone()),
            tailscale: Some(absent.clone()),
            threats_input: Some(absent.clone()),
            osv_crates_input: Some(absent.clone()),
            osv_npm_input: Some(absent.clone()),
            osv_pypi_input: Some(absent),
            curl: None,
            system_root: dir.join("sys2"),
            indicators: None,
            form: answer::Form::Text,
            #[cfg(debug_assertions)]
            test_gate: None,
        })
        .unwrap();

        let query = |store_path: &Path, sql: &str| -> Vec<String> {
            let conn = store::open_read_only(store_path).unwrap();
            let mut stmt = conn.prepare(sql).unwrap();
            let cols = stmt.column_count();
            stmt.query_map([], |row| {
                let mut parts = Vec::with_capacity(cols);
                for i in 0..cols {
                    parts.push(match row.get_ref(i)? {
                        rusqlite::types::ValueRef::Null => String::new(),
                        rusqlite::types::ValueRef::Integer(n) => n.to_string(),
                        rusqlite::types::ValueRef::Real(x) => x.to_string(),
                        rusqlite::types::ValueRef::Text(t) => {
                            String::from_utf8_lossy(t).into_owned()
                        }
                        rusqlite::types::ValueRef::Blob(_) => "<blob>".to_string(),
                    });
                }
                Ok(parts.join("|"))
            })
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
        };
        let facts_sql = "SELECT layer, subject, predicate, object, reader, scope, kind, basis
             FROM assertion WHERE reader = 'lockfiles'
             ORDER BY scope, subject, predicate, object";
        let cov_sql = "SELECT reader, scope, kind, completeness, COALESCE(reason, '')
             FROM coverage WHERE reader = 'lockfiles'
             ORDER BY scope, kind";
        let files_sql = "SELECT path, sha256 FROM coverage_file ORDER BY path";
        assert_eq!(query(&store1, facts_sql), query(&store2, facts_sql));
        assert_eq!(query(&store1, cov_sql), query(&store2, cov_sql));
        assert_eq!(query(&store1, files_sql), query(&store2, files_sql));

        let run2_id = query(
            &store2,
            "SELECT run_id FROM journal WHERE entry = 'run_finished' ORDER BY seq DESC LIMIT 1",
        )
        .pop()
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(s1_home.join("raw/r1/lockfiles.txt")).unwrap(),
            std::fs::read_to_string(s2_home.join("raw").join(run2_id).join("lockfiles.txt"))
                .unwrap()
        );
    }
}
