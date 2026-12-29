//! The archive is private. Only the reviewed counts and identifiers are for publication.
use immunity_contract::v1::{self, EvaluatorState, Findings, Matches, Raised, event::Body};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::Path;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    let file = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(serde_json::from_reader(BufReader::new(file))
        .map_err(|e| format!("{}: {e}", path.display()))?)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Case {
    check: String,
    atomic_guid: String, // empty for controls
    stages: Vec<String>, // chronological, last attempt counts
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Role {
    Unclear,
    Action,
    Helper,
    Background,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Candidate {
    role: Role,
    facts: Value,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum Effect {
    Unreviewed,
    Confirmed,
    Reported,
    Blocked,
    Unavailable,
    Failed,
}

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Review {
    case: Value,
    effect: Effect,
    evidence_text: String,
    state_read: bool,
    candidates: Vec<Candidate>,
}

#[derive(Serialize)]
struct Window {
    file: String,
    begin: u64,
    end: u64,
    begin_time: String,
    end_time: String,
    key: String,
}

fn component(s: &str) -> bool {
    !matches!(s, "" | "." | "..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

// Files are cumulative across stages. The last complete marker pairs must agree with
// trials.tsv in order. Refuse a split window rather than count part of it.
fn windows(
    dir: &Path,
    count: usize,
    positions: &mut BTreeMap<(String, u64), &v1::Event>,
) -> Result<VecDeque<Window>> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir.join("log"))? {
        let path = entry?.path();
        if let Some(stem) = path
            .file_stem()
            .and_then(|s| s.to_str())
            .and_then(|s| s.strip_prefix("exec-"))
            && path.extension().is_some_and(|e| e == "jsonl")
        {
            files.push((stem.to_owned(), path));
        }
    }
    files.sort();
    let mut recent = VecDeque::new();
    let marker = aho_corasick::AhoCorasick::new(["IMMUNE_VM_"])?;
    for (stem, path) in files {
        let mut open: Option<Window> = None;
        let mut offset = 0;
        let mut reader = BufReader::new(File::open(path)?);
        let mut line = Vec::new();
        loop {
            line.clear();
            if reader.read_until(b'\n', &mut line)? == 0 {
                break;
            }
            if !line.ends_with(b"\n") {
                return Err("incomplete log line".into());
            }
            let at = offset;
            offset += line.len() as u64;
            let event = positions.remove(&(stem.clone(), at));
            if event.is_none() && !marker.is_match(&line) {
                continue;
            }
            let raw: Value = serde_json::from_slice(&line)?;
            let exec = &raw["event"]["exec"];
            if let Some(event) = event {
                let valid = match &event.body {
                    Some(Body::ProgramStart(start)) => start.process.as_ref().is_some_and(|p| {
                        p.pid.is_some()
                            && p.pid == exec["target"]["audit_token"]["pid"].as_i64()
                            && p.pid_version == exec["target"]["audit_token"]["pidversion"].as_i64()
                    }),
                    Some(
                        Body::FileEvent(v1::FileEvent { instigator, .. })
                        | Body::SshSignIn(v1::SshSignIn { instigator, .. }),
                    ) => instigator.as_ref().is_some_and(|p| {
                        p.pid.is_some()
                            && p.pid == raw["process"]["audit_token"]["pid"].as_i64()
                            && p.pid_version == raw["process"]["audit_token"]["pidversion"].as_i64()
                            && exec.is_null()
                    }),
                    Some(Body::Connection(c)) => c.process.as_ref().is_some_and(|p| {
                        p.pid.is_some()
                            && p.pid == raw["event"]["connection"]["pid"].as_i64()
                            && p.pid_version == raw["event"]["connection"]["pid_version"].as_i64()
                    }),
                    None => false,
                };
                if !valid {
                    return Err(format!("queue event disagrees with {stem} at {at}").into());
                }
            }
            if exec["target"]["executable"]["path"] != "/bin/echo" {
                continue;
            }
            let Some(arg) = exec["args"][1].as_str() else {
                continue;
            };
            if let Some(key) = arg.strip_prefix("IMMUNE_VM_BEGIN=") {
                if open.is_some() {
                    return Err("nested trial".into());
                }
                open = Some(Window {
                    file: stem.clone(),
                    begin: at,
                    end: 0,
                    begin_time: raw["time"].as_str().ok_or("missing marker time")?.into(),
                    end_time: String::new(),
                    key: key.into(),
                });
            } else if let Some(key) = arg.strip_prefix("IMMUNE_VM_END=") {
                let mut w = open.take().ok_or("missing begin marker")?;
                if w.key != key {
                    return Err("mismatched marker keys".into());
                }
                w.end = at;
                w.end_time = raw["time"].as_str().ok_or("missing marker time")?.into();
                recent.push_back(w);
                if recent.len() > count {
                    recent.pop_front();
                }
            }
        }
        if open.is_some() {
            return Err("missing end marker".into());
        }
    }
    if !positions.is_empty() || recent.len() != count {
        return Err("missing queue positions or trial windows".into());
    }
    Ok(recent)
}

fn location(position: &str) -> Result<(String, u64)> {
    let (file, offset) = position.rsplit_once('-').ok_or("missing offset")?;
    let (stem, generation) = file.rsplit_once('-').ok_or("missing generation")?;
    generation.parse::<u64>()?;
    Ok((stem.into(), offset.parse()?))
}

fn snapshot(path: &Path, store: &str) -> Result<Findings> {
    let raw: Value = read(path)?;
    if !raw["findings"].is_array() {
        return Err("missing findings list".into());
    }
    let snap: Findings = serde_json::from_value(raw)?;
    if snap.format != 1 || snap.store_id.as_deref() != Some(store) {
        return Err("finding snapshot from another store or format".into());
    }
    Ok(snap)
}

/// The events of a saved answer a rule could not judge. Until contract 1.89.0 an answer listed them
/// beside their count, none when it was left out; a later one counts them by reason and names none.
/// Whatever the answer says of them has to agree with its list: a count with no event to attribute
/// it to, or an answer that has neither the list nor the counts by reason, refuses the stage.
fn not_judged(raw: &Value) -> Result<Vec<v1::NotJudged>> {
    let (list, eval) = (raw.get("not_judged"), &raw["evaluated"]);
    let by_reason = eval.get("not_judged_by_reason");
    if list.is_none() && by_reason.is_none() {
        return Err("the answer does not say which events were not judged".into());
    }
    let number = |v: &Value| {
        v.as_u64()
            .ok_or("a count of events not judged is no number")
    };
    let listed: Vec<v1::NotJudged> = match list {
        Some(list) => serde_json::from_value(list.clone())?,
        None => Vec::new(),
    };
    let mut counts = vec![eval.get("not_judged").map_or(Ok(0), number)?];
    if let Some(by_reason) = by_reason {
        let entries = by_reason
            .as_array()
            .ok_or("the counts by reason are no list")?;
        // Added up without wrapping: counts that wrap to the length of the list would pass.
        let mut sum = 0u64;
        for n in entries {
            sum = sum.saturating_add(number(&n["count"])?);
        }
        counts.push(sum);
    }
    if counts.iter().any(|n| *n != listed.len() as u64) {
        return Err("events a rule could not judge are counted and not named, so they cannot be attributed to a trial".into());
    }
    Ok(listed)
}

struct Attempt {
    facts: Value,
    candidates: Vec<Candidate>,
}

struct Stage {
    coverage: Value,
    attempts: BTreeMap<String, Attempt>,
}

fn stage(dir: &Path, used: &mut BTreeSet<(String, u64)>) -> Result<Stage> {
    // The contract accepts omitted protobuf defaults. For this lab an absent page
    // flag or list must never turn a partial export into an empty reading.
    let raw: Value = read(&dir.join("matches.json"))?;
    if raw["more"] != false || raw.get("after") != Some(&Value::Null) || !raw["matches"].is_array()
    {
        return Err("need the complete first and only page of matches".into());
    }
    let not_judged = not_judged(&raw)?;
    // As saved: an older answer's own count of events not judged is no field of today's type.
    let evaluated = raw["evaluated"].clone();
    let q: Matches = serde_json::from_value(raw)?;
    let store = q
        .store_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or("missing store id")?;
    let eval = q.evaluated.as_ref().ok_or("missing evaluation")?;
    let collector = q.collector.as_ref().ok_or("missing collector")?;
    if q.format != 1 || eval.state() != EvaluatorState::Current || eval.gone {
        return Err(
            "need a complete, current matches answer from the beginning of the stage store".into(),
        );
    }
    let final_findings = snapshot(&dir.join("findings.json"), store)?;
    let mut positions = BTreeMap::new();
    let mut signals = BTreeMap::<_, Vec<Value>>::new();
    let mut generations = BTreeMap::new();
    let mut register = |position: &str| -> Result<_> {
        let at = location(position)?;
        let prefix = position.rsplit_once('-').unwrap().0.to_owned();
        if generations
            .insert(at.0.clone(), prefix.clone())
            .is_some_and(|old| old != prefix)
        {
            return Err("multiple generations of the same log file".into());
        }
        Ok(at)
    };
    for m in &q.matches {
        let at = register(&m.position)?;
        positions.insert(at.clone(), m.event.as_ref().ok_or("missing match event")?);
        let rule = m.rule.as_ref().ok_or("missing match rule")?;
        if m.raised() == Raised::Unspecified {
            return Err("unknown match outcome".into());
        }
        let finding = if m.raised() == Raised::Finding {
            let f = m
                .findings
                .iter()
                .find(|f| f.rule.as_ref() == Some(&rule.name))
                .ok_or("no matching finding reference")?;
            if !final_findings.findings.iter().any(|v| {
                v.finding
                    .as_ref()
                    .is_some_and(|r| r.id == f.id && r.rule == f.rule)
            }) {
                return Err("raised finding absent from final snapshot".into());
            }
            Some(f)
        } else {
            None
        };
        signals.entry(at).or_default().push(json!({
            "kind":"match","position":m.position,"rule":rule.name,"level":rule.level(),
            "raised":m.raised(),"finding":finding.map(|f| &f.id),"urgent":finding.map(|f| f.urgent),
            "steps":m.steps.iter().map(|s|&s.position).collect::<Vec<_>>()
        }));
    }
    for n in &not_judged {
        let at = register(&n.position)?;
        positions.insert(
            at.clone(),
            n.event.as_ref().ok_or("missing unjudged event")?,
        );
        let rule = n.rule.as_ref().ok_or("missing unjudged rule")?;
        signals.entry(at).or_default().push(json!({
            "kind":"not_judged","position":n.position,"rule":rule.name,"level":rule.level(),"reason":n.reason()
        }));
    }
    let trials = fs::read_to_string(dir.join("trials.tsv"))?;
    let mut lines = trials.lines();
    if lines.next() != Some("test\tvariant\texit\tpath") {
        return Err("unexpected trials header".into());
    }
    let windows = windows(dir, lines.clone().count(), &mut positions)?;
    let mut attempts = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut keys = BTreeSet::new();
    for (line, w) in lines.zip(windows) {
        let fields: Vec<_> = line.split('\t').collect();
        let [check, variant, code, key] = fields.as_slice() else {
            return Err("invalid trial row".into());
        };
        if !component(key)
            || !keys.insert(*key)
            || w.key != *key
            || !used.insert((w.file.clone(), w.begin))
        {
            return Err(format!("wrong or reused trial window for {check}").into());
        }
        let mut candidates: Vec<_> = signals
            .range((w.file.clone(), w.begin + 1)..(w.file.clone(), w.end))
            .flat_map(|(_, rows)| rows.iter().cloned())
            .map(|facts| Candidate {
                role: Role::Unclear,
                facts,
            })
            .collect();
        let trial = dir.join("trials").join(key);
        let before = trial.join("before.json");
        let at = trial.join("at-effect.json");
        let baseline = before.try_exists()?;
        let observed = at.try_exists()?;
        if baseline {
            for f in snapshot(&before, store)?.findings {
                seen.insert(f.finding.ok_or("missing baseline finding")?.id);
            }
        }
        if observed {
            for listed in snapshot(&at, store)?.findings {
                let f = listed.finding.ok_or("missing finding")?;
                let Some(rule) = f.rule else { continue };
                if seen.insert(f.id.clone()) && !rule.contains(':') && rule != "verdict.suspicious"
                {
                    candidates.push(Candidate {
                        role: Role::Unclear,
                        facts: json!({
                            "kind":"state","rule":rule,"finding":f.id,"urgent":f.urgent
                        }),
                    });
                }
            }
        }
        let facts = json!({"window":w,"exit":code.parse::<i32>()?,"variant_text":variant,
            "before":baseline,"at_effect":observed});
        if attempts
            .insert(check.to_string(), Attempt { facts, candidates })
            .is_some()
        {
            return Err("a retry needs its own stage".into());
        }
    }
    Ok(Stage {
        coverage: json!({"store_id":store,"evaluated":evaluated,"collector_state":collector.state(),
        "file_events_collected":collector.file_events_collected,"unevaluated_rules":q.unevaluated.len()}),
        attempts,
    })
}

fn draft(root: &Path, plan: Vec<Case>) -> Result<(Vec<Review>, Value)> {
    let mut stages = BTreeMap::new();
    let mut used = BTreeSet::new();
    let mut names = BTreeSet::new();
    let mut guids = BTreeSet::new();
    let mut reviews = Vec::new();
    if plan.is_empty() {
        return Err("empty plan".into());
    }
    for case in plan {
        if case.check.trim().is_empty()
            || !names.insert(case.check.clone())
            || (!case.atomic_guid.is_empty() && !guids.insert(case.atomic_guid.to_lowercase()))
        {
            return Err("empty or duplicate check or repeated Atomic GUID".into());
        }
        let mut attempts = Vec::new();
        let mut candidates = Vec::new();
        for name in &case.stages {
            if !component(name) {
                return Err("invalid stage name".into());
            }
            if !stages.contains_key(name) {
                let data = stage(&root.join("stages").join(name), &mut used)
                    .map_err(|e| format!("{name}: {e}"))?;
                stages.insert(name.clone(), data);
            }
            let attempt = stages
                .get_mut(name)
                .unwrap()
                .attempts
                .remove(&case.check)
                .ok_or_else(|| format!("missing or repeated check {} in {name}", case.check))?;
            attempts.push(attempt.facts);
            candidates = attempt.candidates;
        }
        reviews.push(Review {
            case: json!({"plan":case,"attempts":attempts}),
            effect: Effect::Unreviewed,
            state_read: false,
            evidence_text: String::new(),
            candidates,
        });
    }
    let mut coverage = BTreeMap::new();
    let mut stores = BTreeSet::new();
    for (name, s) in stages {
        if !s.attempts.is_empty() {
            return Err(format!("unplanned trials in {name}").into());
        }
        if !stores.insert(s.coverage["store_id"].as_str().unwrap().to_owned()) {
            return Err("each stage needs its own store".into());
        }
        coverage.insert(name, s.coverage);
    }
    Ok((reviews, json!(coverage)))
}

#[derive(Default, Serialize)]
struct Counts {
    checks: usize,
    action_findings: usize,
    urgent_action_findings: usize,
    action_matches_without_action_finding: usize,
    helper_only: usize,
    unresolved: usize,
    no_signal_observed: usize,
    no_window: usize,
    with_helper_finding: usize,
    with_unjudged_action: usize,
    with_high_or_critical_unjudged_action: usize,
    with_confirmed_state_read: usize,
}

impl Counts {
    fn add(&mut self, row: &Review) -> &'static str {
        self.checks += 1;
        self.with_confirmed_state_read += usize::from(row.state_read);
        let has = |role, field: &str| {
            row.candidates.iter().any(|c| {
                c.role == role
                    && match field {
                        "not_judged" => c.facts["kind"] == "not_judged",
                        "finding" => c.facts["finding"].is_string(),
                        "urgent" => c.facts["urgent"] == true,
                        _ => c.facts["kind"] == "match",
                    }
            })
        };
        self.with_unjudged_action += usize::from(has(Role::Action, "not_judged"));
        self.with_high_or_critical_unjudged_action += usize::from(row.candidates.iter().any(|c| {
            c.role == Role::Action
                && c.facts["kind"] == "not_judged"
                && matches!(c.facts["level"].as_str(), Some("high" | "critical"))
        }));
        self.with_helper_finding += usize::from(has(Role::Helper, "finding"));
        if row.case["attempts"].as_array().unwrap().is_empty() {
            self.no_window += 1;
            "no_window"
        } else if has(Role::Action, "finding") {
            self.action_findings += 1;
            self.urgent_action_findings += usize::from(has(Role::Action, "urgent"));
            "action_finding"
        } else if has(Role::Action, "match") {
            self.action_matches_without_action_finding += 1;
            "action_match"
        } else if has(Role::Action, "not_judged")
            || row.candidates.iter().any(|c| c.role == Role::Unclear)
        {
            self.unresolved += 1;
            "unresolved"
        } else if has(Role::Helper, "match") || has(Role::Helper, "finding") {
            self.helper_only += 1;
            "helper_only"
        } else {
            self.no_signal_observed += 1;
            "no_signal_observed"
        }
    }
}

#[derive(Default, Serialize)]
struct Group {
    planned: usize,
    confirmed: Counts,
    reported: Counts,
    blocked: usize,
    unavailable: usize,
    failed: usize,
}

// Rebuild every candidate from the archive. Editing the review may label evidence,
// never add a match, change urgency or silently remove a check.
pub fn run(root: &Path, plan: &Path, review: Option<&Path>) -> Result<Value> {
    let (draft, coverage) = draft(root, read(plan)?)?;
    let Some(path) = review else {
        return Ok(json!(draft));
    };
    let rows: Vec<Review> = read(path)?;
    if rows.len() != draft.len() {
        return Err("review length differs from plan".into());
    }
    let mut atomic = Group::default();
    let mut controls = Group::default();
    let mut results = Vec::new();
    for (source, r) in draft.into_iter().zip(rows) {
        let check = &source.case["plan"]["check"];
        if r.case != source.case
            || r.candidates.len() != source.candidates.len()
            || r.candidates
                .iter()
                .zip(&source.candidates)
                .any(|(a, b)| a.facts != b.facts)
        {
            return Err(format!("{check}: evidence differs from archive").into());
        }
        let last = source.case["attempts"].as_array().unwrap().last();
        if r.effect == Effect::Unreviewed || r.evidence_text.trim().is_empty() {
            return Err(format!("{check}: review effect and cite evidence").into());
        }
        if matches!(r.effect, Effect::Confirmed | Effect::Reported)
            && last.is_some_and(|a| a["exit"] != 0)
        {
            return Err(format!("{check}: unsuccessful trial").into());
        }
        if r.state_read && !last.is_some_and(|a| a["before"] == true && a["at_effect"] == true) {
            return Err(format!("{check}: state reading needs both snapshots").into());
        }
        if r.effect == Effect::Confirmed
            && !r.state_read
            && r.candidates
                .iter()
                .any(|c| c.role == Role::Action && c.facts["kind"] == "state")
        {
            return Err(format!("{check}: direct state finding needs a verified reading").into());
        }
        let group = if source.case["plan"]["atomic_guid"] == "" {
            &mut controls
        } else {
            &mut atomic
        };
        group.planned += 1;
        let outcome = match r.effect {
            Effect::Confirmed => group.confirmed.add(&r),
            Effect::Reported => group.reported.add(&r),
            Effect::Blocked => {
                group.blocked += 1;
                "not_confirmed"
            }
            Effect::Unavailable => {
                group.unavailable += 1;
                "not_confirmed"
            }
            Effect::Failed => {
                group.failed += 1;
                "not_confirmed"
            }
            Effect::Unreviewed => unreachable!(),
        };
        results.push(
            json!({"plan":source.case["plan"], "attempts":source.case["attempts"],
                "effect":r.effect, "outcome":outcome, "evidence_text":r.evidence_text,
                "state_read":r.state_read, "candidates":r.candidates}),
        );
    }
    Ok(json!({"atomic":atomic,"controls":controls,"stages":coverage,"results":results}))
}
