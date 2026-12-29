//! The arguments of the commands `main.rs` runs itself: one function for each command. The other
//! commands parse theirs in their own modules, and `main::parse_args` picks between them.

use crate::answer::{self, Options};
use crate::store::{self, default_store, user_home};
use crate::{
    Act, FindingArgs, FindingsArgs, OwnerArgs, ResetArgs, RulesArgs, SampleArgs, ServersArgs,
    StatusArgs, ViewArgs, VulnerabilityArgs, check, findings, guarded, machine_name, owner,
};
use std::path::PathBuf;

enum FindingVerb {
    Expected,
    Seen,
    Reopen,
}

/// How long an `expected` mark lasts unless the owner says otherwise.
const EXPECTED_DAYS: i64 = 30;

/// `immunity run`.
pub fn run(
    it: impl Iterator<Item = String>,
    options: &mut Options,
    allow_test_gate: bool,
) -> Result<Box<check::Args>, String> {
    #[cfg(not(debug_assertions))]
    let _ = allow_test_gate;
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
            "--osv-crates-input" => osv_crates_input = Some(answer::value(it, &arg)?.into()),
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
                test_gate = Some(crate::gate::Gate::parse(&answer::value(it, &arg)?)?);
            }
            _ => return Err(format!("unexpected argument: {arg}")),
        }
        Ok(())
    })?;
    if machine.as_deref() == Some("") {
        return Err("--machine-name needs a name".to_string());
    }
    Ok(Box::new(check::Args {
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
        system_root: guarded::real_root(system_root.unwrap_or_else(|| PathBuf::from("/"))),
        indicators,
        form: options.form(),
        #[cfg(debug_assertions)]
        test_gate,
    }))
}

/// `immunity status`.
pub fn status(
    it: impl Iterator<Item = String>,
    options: &mut Options,
) -> Result<StatusArgs, String> {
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
    Ok(StatusArgs {
        store: options.store()?,
        form: options.form(),
        coverage,
        system_root: system_root.unwrap_or_else(|| PathBuf::from("/")),
    })
}

/// `immunity servers`.
pub fn servers(mut it: impl Iterator<Item = String>) -> Result<ServersArgs, String> {
    let (mut store, mut tailscale) = (None, None);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--store" => store = Some(answer::value(&mut it, &arg)?.into()),
            "--tailscale" => tailscale = Some(answer::value(&mut it, &arg)?.into()),
            _ => return Err(format!("unexpected argument: {arg}")),
        }
    }
    Ok(ServersArgs {
        store: store.map_or_else(default_store, Ok)?,
        home: user_home()?,
        tailscale,
    })
}

/// `immunity view`.
pub fn view(mut it: impl Iterator<Item = String>) -> Result<ViewArgs, String> {
    let mut store = None;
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
    Ok(ViewArgs {
        store,
        open,
        if_stale,
        system_root: system_root.unwrap_or_else(|| PathBuf::from("/")),
    })
}

/// `immunity owner`.
pub fn owner(it: impl Iterator<Item = String>, options: &mut Options) -> Result<OwnerArgs, String> {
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
    Ok(OwnerArgs {
        servers: ServersArgs {
            store: options.store()?,
            home: user_home()?,
            tailscale,
        },
        act,
        via: via.unwrap_or(store::Via::Command),
        form: options.form(),
    })
}

/// `immunity findings`.
pub fn findings(
    it: impl Iterator<Item = String>,
    options: &mut Options,
) -> Result<FindingsArgs, String> {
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
    Ok(FindingsArgs {
        store: options.store()?,
        form: options.form(),
        all,
        whole,
        ids,
    })
}

/// `immunity finding`. `finding_write` is set when the words name an answer, also when the
/// arguments are refused.
pub fn finding(
    it: impl Iterator<Item = String>,
    options: &mut Options,
    finding_write: &mut bool,
) -> Result<FindingArgs, String> {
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
    quieting_rests_on(
        verb.as_ref(),
        reason.as_deref(),
        via,
        !with.is_empty(),
        seq.is_some(),
    )?;
    let journal_seq = match seq.as_deref() {
        None => None,
        Some(s) => Some(
            s.parse::<i64>()
                .ok()
                .filter(|s| *s >= 0)
                .ok_or("--journal-seq takes the journal_seq an answer gave, a number")?,
        ),
    };
    let alone = via.is_none() && with.is_empty() && seq.is_none();
    let act = finding_act(verb, reason, days, alone)?;
    if act.is_some() && system_root.is_some() {
        return Err("--system-root is for immunity finding <id> read whole".to_string());
    }
    Ok(FindingArgs {
        system_root: system_root.unwrap_or_else(|| PathBuf::from("/")),
        store: options.store()?,
        form: options.form(),
        id: words[0].clone(),
        act,
        via: via.unwrap_or(store::Via::Command),
        with,
        journal_seq,
        typed,
    })
}

/// Refuses an answer that quiets a finding, `expected` or `seen`, without what it must rest on.
fn quieting_rests_on(
    verb: Option<&FindingVerb>,
    reason: Option<&str>,
    via: Option<store::Via>,
    with_others: bool,
    seq_given: bool,
) -> Result<(), String> {
    let quiets = matches!(verb, Some(FindingVerb::Expected | FindingVerb::Seen));
    // An agent answers only with the reason the owner agreed to, so that what was
    // quieted through it always says why.
    let blank = reason.is_none_or(|r| r.trim().is_empty());
    if via == Some(store::Via::Agent) && quiets && blank {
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
    if with_others && quiets && !seq_given {
        return Err(
            "an answer with --with needs --journal-seq <n>, the journal_seq of the answer in which the findings were read"
                .to_string(),
        );
    }
    if via == Some(store::Via::Agent) && quiets && !seq_given {
        return Err(
            "an answer through an agent needs --journal-seq <n>, the journal_seq of the answer (immunity finding <id> --json) in which the owner was shown the finding"
                .to_string(),
        );
    }
    if via == Some(store::Via::App) && quiets && !seq_given {
        return Err(
            "an answer from the app needs --journal-seq <n>, the journal_seq of the answer (immunity finding <id> --json or immunity status --json) the person answered on"
                .to_string(),
        );
    }
    Ok(())
}

/// What the words and flags of `immunity finding` do to it: nothing, when it is only read.
/// `alone` is that no flag of an answer but `--reason` and `--days` was given.
fn finding_act(
    verb: Option<FindingVerb>,
    reason: Option<String>,
    days: Option<String>,
    alone: bool,
) -> Result<Option<findings::Act>, String> {
    Ok(match (verb, reason, days) {
        (None, None, None) if alone => None,
        (None, ..) => {
            return Err(
                "--reason, --days, --via, --with and --journal-seq go with an answer: expected, seen or reopen"
                    .to_string(),
            );
        }
        (Some(FindingVerb::Expected), Some(reason), days) if !reason.trim().is_empty() => {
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
    })
}

/// `immunity vulnerabilities`, and `immunity vulnerability`: `cmd` says which.
pub fn vulnerabilities(
    cmd: &str,
    it: impl Iterator<Item = String>,
    options: &mut Options,
) -> Result<VulnerabilityArgs, String> {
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
        ("vulnerabilities", []) => Ok(VulnerabilityArgs {
            store,
            form,
            id: None,
            all,
        }),
        ("vulnerability", [id]) => Ok(VulnerabilityArgs {
            store,
            form,
            id: Some(id.clone()),
            all: false,
        }),
        ("vulnerability", _) => Err(
            "immunity vulnerability takes one record id or CVE id, as in: immunity vulnerability CVE-2023-4863"
                .to_string(),
        ),
        _ => Err("immunity vulnerabilities takes no id; immunity vulnerability <id> does".to_string()),
    }
}

/// `immunity rules`.
pub fn rules(it: impl Iterator<Item = String>, options: &mut Options) -> Result<RulesArgs, String> {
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
        return Err("--all lists the shipped rules and does not go with --over-log".to_string());
    }
    Ok(RulesArgs {
        store: options.store()?,
        form: options.form(),
        over_log,
        system_root: system_root.unwrap_or_else(|| PathBuf::from("/")),
        all,
    })
}

/// `immunity sample`.
pub fn sample(
    it: impl Iterator<Item = String>,
    options: &mut Options,
) -> Result<SampleArgs, String> {
    let mut input = None;
    options.read(it, |arg, it| {
        match arg.as_str() {
            "--sample-input" => input = Some(answer::value(it, &arg)?.into()),
            _ => return Err(format!("unexpected argument: {arg}")),
        }
        Ok(())
    })?;
    Ok(SampleArgs {
        store: options.store()?,
        form: options.form(),
        input,
    })
}

/// `immunity reset`.
pub fn reset(it: impl Iterator<Item = String>, options: &mut Options) -> Result<ResetArgs, String> {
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
        return Err("immunity reset needs the refusal outcome: --refused <outcome>".to_string());
    };
    let blank = reason.as_deref().is_none_or(|r| r.trim().is_empty());
    if via == Some(store::Via::Agent) && blank {
        return Err(
            "a reset through an agent needs the reason the person agreed to: --reason <text>"
                .to_string(),
        );
    }
    let reason = reason.filter(|r| !r.trim().is_empty());
    Ok(ResetArgs {
        store: options.store()?,
        refused,
        via: via.unwrap_or(store::Via::Command),
        reason,
        form: options.form(),
    })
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
