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
mod accounts;
mod after_run;
mod agent_folders;
mod ancestors;
mod answer;
mod answers_text;
mod autorun;
mod background;
mod baseline;
mod beyond;
mod brew;
mod calm;
mod check;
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
mod file_url;
mod finding_answer;
mod finding_evidence;
mod finding_text;
mod findings;
mod fsevents;
mod gate;
mod git_hooks;
mod guarded;
mod happens;
mod headline;
mod history;
mod history_command;
mod history_text;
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
mod progress;
mod project;
mod proxies;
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
mod step;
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

use figures::now_secs;
use outcome::{Code, EXIT_STORE, EXIT_USAGE, Outcome};
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};
use store::{default_store, home, user_home};

enum Cmd {
    Run(Box<check::Args>),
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
    History(history::HistoryArgs),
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
/// replay of the event log under the system root.
struct RulesArgs {
    store: PathBuf,
    form: answer::Form,
    over_log: bool,
    /// The folder `/Library` is resolved under (`--system-root`): `/` unless a test gives another.
    system_root: PathBuf,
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
/// the open findings, or every one with `--all`. `--full` fills `Findings.whole` with every
/// listed finding; `--id <id>` leaves the list unchanged and puts only those findings in
/// `Findings.whole` (with or without `--full`).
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
    /// The system root whose event log a finding read whole takes an ancestor chain from
    /// (`--system-root`, `/` by default).
    system_root: PathBuf,
}

enum FindingVerb {
    Expected,
    Seen,
    Reopen,
}

/// How long an `expected` mark lasts unless the owner says otherwise.
const EXPECTED_DAYS: i64 = 30;

/// `immunity status`: what the last finished run left, read without writing anything.
struct StatusArgs {
    store: PathBuf,
    form: answer::Form,
    /// For a person, what was read and what was not, whole; a message is the same with it.
    coverage: bool,
    /// The folder `/Library` is resolved under (`--system-root`): `/` unless a test gives another.
    system_root: PathBuf,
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
    /// The folder `/Library` is resolved under (`--system-root`): `/` unless a test gives another.
    system_root: PathBuf,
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
            let (mut system_root, mut indicators, mut dscl) = (None, None, None);
            let mut crontab = None;
            let mut security = None;
            let (mut osv_crates_input, mut osv_npm_input) = (None, None);
            let (mut osv_pypi_input, mut osv_go_input) = (None, None);
            #[cfg(debug_assertions)]
            let mut test_gate = None;
            options.read(it, |arg, it| {
                match arg.as_str() {
                    "--osv-crates-input" => {
                        osv_crates_input = Some(answer::value(it, &arg)?.into())
                    }
                    "--osv-npm-input" => osv_npm_input = Some(answer::value(it, &arg)?.into()),
                    "--osv-pypi-input" => osv_pypi_input = Some(answer::value(it, &arg)?.into()),
                    "--osv-go-input" => osv_go_input = Some(answer::value(it, &arg)?.into()),
                    "--tailscale" => tailscale = Some(answer::value(it, &arg)?.into()),
                    "--dscl" => dscl = Some(answer::value(it, &arg)?.into()),
                    "--crontab" => crontab = Some(answer::value(it, &arg)?.into()),
                    "--security" => security = Some(answer::value(it, &arg)?.into()),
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
            Ok(Cmd::Run(Box::new(check::Args {
                store: options.store()?,
                machine: machine.unwrap_or_else(machine_name),
                brew,
                brew_input,
                servers_input,
                checkouts_root,
                sessions_root,
                home: user_home()?,
                tailscale,
                dscl,
                crontab,
                security,
                threats_input,
                osv_crates_input,
                osv_npm_input,
                osv_pypi_input,
                osv_go_input,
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
            let (mut coverage, mut system_root) = (false, None);
            options.read(it, |arg, it| match arg.as_str() {
                "--coverage" => {
                    coverage = true;
                    Ok(())
                }
                "--system-root" => {
                    system_root = Some(answer::value(it, &arg)?.into());
                    Ok(())
                }
                _ => Err(format!("unexpected argument: {arg}")),
            })?;
            Ok(Cmd::Status(StatusArgs {
                store: options.store()?,
                form: options.form(),
                coverage,
                system_root: system_root.unwrap_or_else(|| PathBuf::from("/")),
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
            let (mut open, mut if_stale, mut system_root) = (true, false, None);
            while let Some(arg) = it.next() {
                match arg.as_str() {
                    "--store" => store = Some(answer::value(&mut it, &arg)?.into()),
                    "--no-open" => open = false,
                    "--if-stale" => if_stale = true,
                    "--system-root" => system_root = Some(answer::value(&mut it, &arg)?.into()),
                    _ => return Err(format!("unexpected argument: {arg}")),
                }
            }
            let store = store.map_or_else(default_store, Ok)?;
            Ok(Cmd::View(ViewArgs {
                store,
                open,
                if_stale,
                system_root: system_root.unwrap_or_else(|| PathBuf::from("/")),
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
                "--full" => {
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
            let (mut with, mut seq, mut system_root) = (Vec::new(), None, None);
            let parsed = options.read(typed.clone().into_iter(), |arg, it| {
                match arg.as_str() {
                    "--system-root" => system_root = Some(answer::value(it, &arg)?.into()),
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
            if act.is_some() && system_root.is_some() {
                return Err("--system-root is for immunity finding <id> read whole".to_string());
            }
            Ok(Cmd::Finding(FindingArgs {
                system_root: system_root.unwrap_or_else(|| PathBuf::from("/")),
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
        "history" => history::parse(it, options).map(Cmd::History),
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
            if all && over_log {
                return Err(
                    "--all lists the shipped rules and does not go with --over-log".to_string(),
                );
            }
            Ok(Cmd::Rules(RulesArgs {
                store: options.store()?,
                form: options.form(),
                over_log,
                system_root: system_root.unwrap_or_else(|| PathBuf::from("/")),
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
    Ok(covered::this_machine(conn)?.unwrap_or_else(this_machine_named))
}

/// This Mac by its name, as a run names it.
pub fn this_machine_named() -> String {
    format!("machine:{}", machine_name())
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
    let hourly = args.first().is_some_and(|arg| arg == background::CHECK_ARG);
    if hourly {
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
                Some("history") => Some("immunity history --instance <word> --json"),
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
        Cmd::Run(args) => return run_cmd(&args, hourly),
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
        Cmd::History(args) => return history_command::history_cmd(&args),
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
            let o = outcome::of_work(&*e);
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

/// Takes one sample, a short write (`store::write`), records what the rule tracks and raises
/// what it finds. Returns its report and the store's id, read in the same transaction.
fn sample(args: &SampleArgs) -> Result<(processes::Report, String), Box<dyn Error>> {
    check::store_folder(&home(&args.store))?;
    // `immunity sample` makes the store where there is none; a watcher's sample only opens it.
    store::write(&args.store, store::LOCK_WAIT, store::open_or_make, |tx| {
        let id = store::id(tx).map_err(Outcome::from)?;
        let input = args.input.as_deref();
        let report = sample_held(tx, &args.store, input, &mut Default::default())?;
        Ok((report, id))
    })
}

/// One sample in the transaction `tx`, under the run lock: of the system, or of the reading in
/// `input`. `processes::take` records the sample and returns what it saw, and this function calls
/// `findings::detect` in the same transaction, for every sample and also when it saw nothing: that
/// opens again a finding whose `expected` mark has ended and whose thing happened again, and
/// raises what the rules find. Returns its report.
/// `immunity sample` and the watcher both take their samples here.
pub fn sample_held(
    tx: &rusqlite::Transaction,
    path: &Path,
    input: Option<&Path>,
    signers: &mut processes::Signers,
) -> Result<processes::Report, Box<dyn Error>> {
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
    Ok(taken.report(opened))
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
            let (error, exit) = not_sampled(&*e);
            command_output::fail("sample", args.form, error, exit)
        }
    }
}

// ---- End of `immunity sample`. ----

/// The example command for an outcome failure from `immunity reset`: its own form
/// when it takes a store refused with that outcome, and `immunity status --json` otherwise.
fn reset_outcome_example(code: Code) -> &'static str {
    if store::reset::takes(code) {
        "immunity reset --refused <outcome> --json"
    } else {
        "immunity status --json"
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

// ---- `immunity rules`: the published rules, what they did, and a replay over the log. ----

/// `immunity rules`: the shipped rules, placed, with whether they watch and how many times each
/// matched, from the store read without writing, and the catalogue: the core's own rules and the
/// causes of what is not covered, with their words. A store that is not there, or holds no
/// reading of the event level, gives no counts and says why in `not_computed`.
fn rules_cmd(args: &RulesArgs) -> ExitCode {
    if args.over_log {
        return replay_cmd(&args.system_root, args.form);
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
        false => Ok((None, false, None)),
        // The level as `immunity status` serves it, by a look at the collector's files and the
        // watcher's latest reading of it, and whether anyone reads its log.
        true => store::read(&args.store, |c| {
            let home = store::home(&args.store);
            let watcher = crate::watcher::Lock::read(&home);
            let failed = crate::watcher::failures(c, &watcher)?;
            let level = events::level(c, now)?;
            let look = match &level {
                Some(_) => Some(events::source_now(c, &args.system_root, now)?),
                None => None,
            };
            let failed = crate::watcher::events_failed(&failed);
            let level = events::serve(level, failed, look.as_ref(), now);
            let log_read = match &look {
                Some(look) => {
                    let (state, behind, _) =
                        matches::evaluator(c, &home, &watcher, level.as_ref(), look, now)?;
                    matches::log_read(state, behind, &watcher)
                }
                None => false,
            };
            Ok((level, log_read, Some(store::id(c)?)))
        }),
    };
    let (level, log_read, store_id) = match read {
        Ok(read) => read,
        Err(o) => {
            let error = o.error("rules", "immunity rules --json");
            return command_output::fail("rules", args.form, error, o.exit());
        }
    };
    let m = rules_answer::rules_answer(level.as_ref(), log_read, store_id, present, now);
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
            let mut undecided: Vec<_> = not_judged.into_values().collect();
            undecided.sort_by_key(|(meta, c)| order(meta, c.rows()));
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
            m.not_judged_total = Some(undecided.iter().map(|(_, c)| c.rows()).sum());
            m.not_judged = undecided
                .iter()
                .map(|(meta, c)| v1::ReplayNotJudged {
                    rule: Some(sigma::rule(file_of(meta), meta)),
                    status: meta.status.as_str().to_string(),
                    starts: c.starts,
                    file_events: c.file_events,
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
fn status_answer(store: &Path, root: &Path, now: i64) -> Result<contract::v1::Status, Outcome> {
    if !store::exists(store)? {
        // No journal holds a start, so no check of this store is said to be running.
        let path = std::path::absolute(store).unwrap_or_else(|_| store.to_path_buf());
        return Ok(status::message(None, None, false, &path, now)?);
    }
    let home = home(store);
    status_answer_with(store, root, now, |id| osv::check_in_progress(&home, id))
}

/// `status_answer` on a store that exists, with `in_progress` looking at a run's lock. A check
/// is told as stopped, with the stage it noted last, only by a read begun after its lock was
/// seen free: one that committed its end between a read of the store and the look at its lock
/// is then seen finished, and one that started meanwhile is looked at the same way in its turn.
/// The latest check's lock is looked at before the first read (`status::stopped_before`), so a
/// further read is made only when a check started, stopped or ended meanwhile. When that further
/// read fails, the read before it stands, as it would have alone.
fn status_answer_with(
    store: &Path,
    root: &Path,
    now: i64,
    mut in_progress: impl FnMut(&str) -> std::io::Result<bool>,
) -> Result<contract::v1::Status, Outcome> {
    let space = event_log::files::log_free_bytes(root);
    let delay = event_log::files::sensor_delay(root, now);
    let mut free = status::stopped_before(store, &mut in_progress);
    let mut before = None;
    loop {
        let read = store::read(store, |tx| {
            status_read_with(
                tx,
                store,
                root,
                now,
                space,
                &mut in_progress,
                free.as_deref(),
            )
        });
        let m = match (read, before.take()) {
            (Ok((st, mut m)), _) => {
                if let Some(level) = &mut m.event_level
                    && let Some(delay) = delay.filter(|_| st.collector_runs)
                {
                    level.sensor_delay_seconds = Some(delay.seconds);
                    level.sensor_delay_at = Some(delay.at);
                }
                m
            }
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
    root: &Path,
    now: i64,
    space: Option<u64>,
) -> Result<(status::State, contract::v1::Status), Box<dyn Error>> {
    let home = home(store);
    status_read_with(
        tx,
        store,
        root,
        now,
        space,
        &mut |id| osv::check_in_progress(&home, id),
        None,
    )
}

fn status_read_with(
    tx: &rusqlite::Connection,
    store: &Path,
    root: &Path,
    now: i64,
    space: Option<u64>,
    in_progress: &mut dyn FnMut(&str) -> std::io::Result<bool>,
    free: Option<&str>,
) -> Result<(status::State, contract::v1::Status), Box<dyn Error>> {
    let path = std::path::absolute(store).unwrap_or_else(|_| store.to_path_buf());
    let st = status::state(tx, &home(store), root, now)?;
    // Running is said only of the latest start this state of the store holds, by its own lock.
    let running = match &st.last {
        Some(l) => in_progress(&l.id)?,
        None => false,
    };
    let mut m = status::message(Some(tx), Some(&st), running, &path, now)?;
    // Both collectors buffer up to immunity-filter's BUFFER bytes per ordinary write.
    const LOG_WRITE: u64 = 64 << 10;
    if let Some(level) = &mut m.event_level
        && matches!(
            level.state(),
            contract::v1::CollectorState::Silent | contract::v1::CollectorState::Failing
        )
    {
        level.log_free_bytes = space.filter(|&bytes| bytes < LOG_WRITE);
        // The advice and the conditions rest on it, so the message is headed again with it.
        if level.log_free_bytes.is_some() {
            let stopped = [covered::EVENTS_SILENT.id, covered::EVENTS_FAILING.id];
            for u in &mut m.not_covered {
                if stopped.contains(&u.id.as_str()) {
                    u.advice = covered::LOG_VOLUME_FULL.to_string();
                }
            }
            m = headline::headed(m);
        }
    }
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
    match status_answer(&args.store, &args.system_root, now_secs()) {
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
/// (`after_run::run`), with a line on standard error while the check runs. The watcher's check
/// (`hourly`) prints only a failure: nobody reads its answer, so none is computed.
fn run_cmd(args: &check::Args, hourly: bool) -> ExitCode {
    // A list named and not there is a misuse: with nothing to compare, the check would end as one
    // that found no match.
    if let Some(list) = &args.indicators
        && matches!(std::fs::metadata(list), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        let error = outcome::error(
            "usage",
            "there is no file at the path given with --indicators; nothing was read",
            "immunity run --indicators <file> --json",
            &list.display().to_string(),
        );
        return command_output::fail("run", args.form, error, EXIT_USAGE);
    }
    let text = args.form == answer::Form::Text;
    let running = text.then(|| after_run::Running::start(&screen::Screen::of_stdout()));
    let done = check::run(args);
    drop(running);
    match done {
        Ok(()) if hourly => ExitCode::SUCCESS,
        Ok(()) => match status_answer(&args.store, &args.system_root, now_secs()) {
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

/// The failure of `op` whose work did not commit: an outcome the work made itself, a skip or a
/// full disk (`outcome::of_work`) is said as that outcome with its exit code, so a store held past
/// the wait is asked again soon and a full disk is named `disk_full`. Anything else is `failed`,
/// the command's own code and message.
fn not_done(
    op: &str,
    failed: (&str, &str),
    e: &(dyn Error + 'static),
) -> (contract::v1::Error, u8) {
    let example = format!("immunity {op} --json");
    let o = outcome::of_work(e);
    if e.is::<Outcome>() || o.kind != outcome::Kind::Failed {
        return (o.error(op, &example), o.exit());
    }
    let (code, message) = failed;
    (outcome::error(code, message, &example, &o.detail), 1)
}

/// The failure of `immunity run` whose check did not commit.
fn not_run(e: &(dyn Error + 'static)) -> (contract::v1::Error, u8) {
    let message = "the run failed and nothing it read was committed to the store";
    not_done("run", ("run_failed", message), e)
}

/// The failure of `immunity sample` whose sample did not commit.
fn not_sampled(e: &(dyn Error + 'static)) -> (contract::v1::Error, u8) {
    let message = "the sample failed and nothing was committed to the store";
    not_done("sample", ("sample_failed", message), e)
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
        let checkouts = std::cell::Cell::default();
        command_output::command_told_then(
            "finding",
            &args.store,
            args.form,
            |conn, now| {
                // For the ancestors, which are read with the store let go.
                checkouts.set(matches::checkouts(conn)?);
                finding_answer::one(conn, &args.id, &[], false, now)
            },
            // With the store let go, the ancestor chain of a detached process, read from the
            // event log for this one finding only.
            |m| finding_answer::with_ancestors(m, &args.system_root, &checkouts.take()),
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
                "immunity finding <id> --json names the responder's finding about the same rule and thing in verdicts.verdict_finding, and immunity findings --json gives each finding's group",
                other(Next::Read),
            ),
            findings::Refused::NotKnown => (
                "thing_not_known",
                "immunity finding <id> seen",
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
    let written = write_view(&args.store, &args.system_root, args.if_stale)?;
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
fn write_view(store: &Path, root: &Path, if_stale: bool) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    write_view_with(
        store,
        root,
        if_stale,
        #[cfg(test)]
        &mut |_| true,
    )
}

fn write_view_with(
    store: &Path,
    root: &Path,
    if_stale: bool,
    #[cfg(test)] hook: &mut dyn FnMut(ViewStop) -> bool,
) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let now = now_secs();
    let folder = home(store);
    clean_view_temps_in(&folder, &pid_dead);
    clean_view_temps_in(&folder.join(view_paths::DETAILS), &pid_dead);
    // Where ids name paths, for `immunity machine` (`known::known_of`).
    let home_folder = user_home().unwrap_or_default();
    let space = event_log::files::log_free_bytes(root);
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
        let (state, result) = status_read(tx, store, root, now, space)?;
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
        let shared = known::Shared::default();
        let machine_cache = machine::Cache {
            finding_refs: &finding_refs,
            groups,
            standing: &state.standing,
            standing_entities: &standing_entities,
            known_as: &known_as,
            shared: &shared,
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
            technique: Box::new(|id| prepared.technique(id)),
            rules: rules_answer::rules_answer(
                level,
                state.log_read(),
                result.store_id.clone(),
                true,
                now,
            ),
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

/// What `immunity servers` says of a trace that could not be read: the reason cut on its own.
fn trace_failed(kind: &str, reason: &str) -> String {
    format!("{kind}: could not be read, {}", secrets::said(reason))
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
        std::fs::write(
            plist.with_file_name("ai.nuanu.immunity.core.event-filter.plist"),
            "<plist/>",
        )
        .unwrap();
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
            for (error, exit) in [not_run(&*e), not_sampled(&*e)] {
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
        }
        // A sample fails by the same sorter, with its own code for a failure of the work.
        let (error, exit) = not_sampled(&*work);
        assert_eq!((exit, error.code.as_str()), (1, "sample_failed"));
        // A file the work could not read says nothing of the store.
        let (error, exit) = not_run(&std::io::Error::from_raw_os_error(libc::ENOENT));
        assert_eq!(
            (exit, error.code.as_str(), error.outcome),
            (1, "run_failed", None)
        );
        // An outcome the store's own code made passes whole, one of the kind `Failed` too, as a
        // migration that did not go through gives.
        let (error, exit) = not_run(&Outcome::new(Code::Failed, "x"));
        assert_eq!(
            (exit, error.code.as_str(), error.outcome.as_deref()),
            (1, "command_failed", Some("failed"))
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
        let made = |if_stale| {
            store::steps::opened_by(|| write_view(&path, path.parent().unwrap(), if_stale).unwrap())
        };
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
        write_view(&path, path.parent().unwrap(), false).unwrap();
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
        write_view(&path, path.parent().unwrap(), false).unwrap();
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
        assert!(
            write_view_with(&path, path.parent().unwrap(), false, &mut |stop| stop
                != ViewStop::AfterPage(0))
            .is_err()
        );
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

        let first = write_view(&path, path.parent().unwrap(), false).unwrap();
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
            write_view_with(&path, path.parent().unwrap(), false, &mut |stop| stop
                != ViewStop::BeforeRename(1))
            .is_err()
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
        let second = write_view(&path, path.parent().unwrap(), true).unwrap();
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
        assert!(
            write_view_with(&path, path.parent().unwrap(), false, &mut |stop| stop
                != ViewStop::AfterPage(0))
            .is_err()
        );
        let page0_v3 = std::fs::read(&first[0]).unwrap();
        assert!(is_whole_html(&page0_v3));
        assert_ne!(page0_v3, new_pages[0]);
        for (i, p) in first.iter().enumerate().skip(1) {
            assert_eq!(std::fs::read(p).unwrap(), new_pages[i], "page {i} torn");
        }
        assert_eq!(std::fs::read(dir.join(view::MADE)).unwrap(), mid_made);
        assert!(strays(&dir).is_empty());
        write_view(&path, path.parent().unwrap(), true).unwrap();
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
        assert!(write_view(&path, path.parent().unwrap(), false).is_err());
        assert!(strays(&dir).is_empty());
        std::fs::remove_dir(blocked).unwrap();
        write_view(&path, path.parent().unwrap(), false).unwrap();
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
    fn findings_parser_accepts_whole_and_repeated_id_flags() {
        let mut opts = answer::Options::default();
        let args = [
            "--store",
            "/tmp/s.db",
            "--all",
            "--full",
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
    fn reset_outcome_example_uses_reset_only_for_a_refusal_reset_takes() {
        use Code::*;
        for code in [NotAStore, OlderFormat, NewerFormat, UnknownFormat, Damaged] {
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
            let report = sample_held(&tx, &store_path, Some(&input), &mut signers).unwrap();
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
}
