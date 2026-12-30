use super::super::tests::{
    Sample, documents, high_samples, invented, own_start, start, translated,
};
use super::super::{CATEGORY, ELASTIC, Judgement, Kind, Layout, Loaded, Match, Rules, Subject};
use super::*;
use crate::parents::{Cause, Found, LinePlace, Parent};
use serde_json::Value as Json;
use std::collections::{BTreeMap, BTreeSet};

/// `s` with the parent the memory of processes found: how, its program and its arguments.
fn with_parent(
    s: &ProcessStart,
    found: Found,
    program: Option<&str>,
    args: Option<Vec<String>>,
) -> ProcessStart {
    let mut s = s.clone();
    let cause = match (found, &args) {
        (_, Some(_)) => None,
        (Found::Nothing, None) => Some(Cause::ParentStartNotInLog),
        (Found::Launchd, None) => Some(Cause::ParentIsLaunchd),
        (_, None) => Some(Cause::ParentStartNotInLog),
    };
    s.parent_seen = Some(Box::new(Parent {
        found,
        program: program.map(Into::into),
        cause,
        at: None,
        origin: None,
        args,
        signer: None,
    }));
    s
}

/// `s` with the responsible process the memory of processes found.
fn with_responsible(s: &ProcessStart, program: Option<&str>) -> ProcessStart {
    let mut s = s.clone();
    s.responsible_program = program.map(Into::into);
    s
}

fn texts(args: &[&str]) -> Vec<String> {
    args.iter().map(|a| a.to_string()).collect()
}

/// Every program start of the samples: Elastic's two sets' and SigmaHQ's own, each sample and
/// near miss, as the reader gives them with the image before the `exec` as the parent at fork.
fn every_start() -> Vec<ProcessStart> {
    let mut starts = Vec::new();
    for samples in [
        include_str!("../../../tests/elastic/samples.jsonl"),
        include_str!("../../../tests/elastic-behaviour/samples.jsonl"),
    ] {
        for line in samples.lines() {
            let sample: Json = serde_json::from_str(line).unwrap();
            if let Sample::Start(s) = Sample::of(&sample["event"]) {
                starts.push(s);
            }
        }
    }
    for (_, hit, miss) in high_samples() {
        starts.extend([hit, miss]);
    }
    starts
}

/// What the evaluator alone says of rule `l` on `s`, with every field as `s` gives it: a field
/// not known is absent.
fn plain(rules: &Rules, l: &Loaded, s: &ProcessStart) -> bool {
    let layout = &rules.layouts[l.layout];
    l.asked_about(Subject::Start(s))
        && layout.forms(Subject::Start(s)).iter().any(|values| {
            let event = layout.event(Kind::Process, values);
            l.rule.as_ref().is_some_and(|r| r.is_match(&event))
        })
}

fn names(m: &[Match]) -> BTreeSet<String> {
    m.iter().map(|m| m.meta.name.clone()).collect()
}

/// What a judgement says of the rule named `name`.
fn answer_of(j: &Judgement, name: &str) -> Answer {
    if j.matched.iter().any(|m| m.meta.name == name) {
        Answer::Match
    } else if j.not_judged.iter().any(|m| m.meta.name == name) {
        Answer::NotJudged
    } else {
        Answer::No
    }
}

fn name(l: &Loaded) -> &str {
    &l.meta.as_ref().unwrap().name
}

/// Rules of one invented rule each, of Elastic's set and SigmaHQ's, that read a parent's field in
/// each form a rule can: under `not` and outside it, its program and its arguments, `exists`,
/// `null`, a number, and one alternative of several.
fn invented_rules() -> Vec<Rules> {
    let elastic = |detection: &str| {
        Rules::load_as(
            &ELASTIC,
            &[("invented.yml", translated(detection, CATEGORY, ""))],
        )
    };
    let touch = "  s1: {\"process.name|cased\": [\"touch\"]}\n  \
                 s2: {\"process.args|contains\": [\"\\u0000-t\\u0000\"]}\n  \
                 s3: {\"process.parent.args|contains\": [\"\\u0000InstallerTool\\u0000\"]}\n";
    let sh = "  s1: {\"process.name|cased\": [\"sh\", \"touch\", \"x\"]}\n";
    let sigma = |detection: &str| Rules::load(&[("invented.yml", invented(detection))]);
    vec![
        elastic(&format!("{touch}  condition: \"s1 and s2 and not s3\"\n")),
        elastic(&format!("{touch}  condition: \"s1 and s3\"\n")),
        elastic(&format!(
            "{sh}  s2: {{\"process.parent.executable|exists\": true}}\n  condition: \"s1 and not s2\"\n"
        )),
        elastic(&format!(
            "{sh}  s2: {{\"process.parent.args_count\": 2}}\n  condition: \"s1 and not s2\"\n"
        )),
        elastic(&format!(
            "{sh}  s2: {{\"process.parent.command_line|cased\": [\"*--login*\"], \"process.parent.name|cased\": [\"zsh\"]}}\n  condition: \"s1 and s2\"\n"
        )),
        sigma(
            "    selection:\n        Image|endswith: '/x'\n    parent:\n        ParentImage: null\n    \
             condition: selection and not parent\n",
        ),
        sigma(
            "    selection:\n        - ParentImage|endswith: '/zsh'\n          CommandLine|contains: 'go'\n        \
             - Image|endswith: '/touch'\n    condition: selection\n",
        ),
        sigma(
            "    selection:\n        Image|endswith: '/x'\n    parent:\n        ParentImage: null\n    \
             condition: selection and parent\n",
        ),
        sel_a_p_q("sel_a and not sel_p and not sel_q"),
        sel_a_p_q("sel_a and (sel_p or not sel_p) and (sel_q or not sel_q) and sel_q"),
    ]
}

/// An invented rule of SigmaHQ's set: `sel_a` an image ending in `/x`, `sel_p` a parent ending in
/// `/zsh` and `sel_q` one ending in `/bash`, under `condition`.
fn sel_a_p_q(condition: &str) -> Rules {
    Rules::load(&[(
        "invented.yml",
        invented(&format!(
            "    sel_a:\n        Image|endswith: '/x'\n    sel_p:\n        ParentImage|endswith: '/zsh'\n    \
             sel_q:\n        ParentImage|endswith: '/bash'\n    condition: {condition}\n"
        )),
    )])
}

/// The brief's touch: a rule matches `touch -t` unless the parent's arguments name an installer.
fn touch_rule() -> Rules {
    invented_rules().swap_remove(0)
}

#[test]
fn every_sigmahq_sample_answers_alike_with_its_parent_found_at_its_fork_or_by_its_own_start() {
    // Where the parent is the image before the `exec`, at its fork or by its own start, every
    // shipped rule that does not read the parent's arguments answers what it answered when it
    // read that image: each sample fires its rule, each near miss does not, and nothing is left
    // not judged. Elastic's samples are held to the same in `samples_match_as_the_reference_said`.
    let rules = Rules::shipped();
    let reads: BTreeSet<String> = (rules.rules.iter())
        .filter(|l| l.reads_parent_args())
        .map(|l| name(l).to_string())
        .collect();
    // The responsible process is known. A rule that reads the effective parent can never say "no
    // match" by its stand-in, so of it the promise is: a match exactly where the evaluator alone
    // matches over the same event, and no match or not judged elsewhere, never a match.
    let effective: BTreeSet<String> = (rules.rules.iter())
        .filter(|l| l.open.reads & EFFECTIVE_PARENT != 0)
        .map(|l| name(l).to_string())
        .collect();
    let others = |m: &[Match]| &(&names(m) - &reads) - &effective;
    let mut n = 0;
    for (id, hit, miss) in high_samples() {
        for (s, fires) in [(hit, true), (miss, false)] {
            let s = with_responsible(&s, Some("/Applications/Example.app/Contents/MacOS/Example"));
            let own_s = own_start(&s, &["sh", "-c", "x"]);
            let at_fork = rules.judge(&s);
            let own = rules.judge(&own_s);
            assert_eq!(others(&at_fork.matched), others(&own.matched), "{id}");
            assert!(others(&at_fork.not_judged).is_empty());
            assert!((&names(&own.not_judged) - &effective).is_empty());
            // At its fork the parent's arguments are not known, so a rule that reads them is held
            // only by its own start.
            let none = BTreeSet::new();
            for (start, j, apart) in [(&s, &at_fork, &reads), (&own_s, &own, &none)] {
                let held = &effective - apart;
                let alone: BTreeSet<String> = (rules.rules.iter())
                    .filter(|l| held.contains(name(l)) && plain(rules, l, start))
                    .map(|l| name(l).to_string())
                    .collect();
                assert_eq!(&names(&j.matched) & &held, alone, "{id}");
            }
            assert_eq!(at_fork.matched.iter().any(|m| m.meta.id == id), fires);
            n += 1;
        }
    }
    assert_eq!(n, 2 * 11);
}

#[test]
fn with_nothing_unknown_three_values_are_the_plain_evaluator() {
    // A start whose parent is known whole, program and arguments, and whose signer is known, is
    // asked once per rule, as before: the matches are exactly the evaluator's, and nothing is not
    // judged but a rule that reads the effective parent, for every rule shipped or invented and
    // every sample.
    let sets = invented_rules();
    let shipped = Rules::shipped();
    let mut checked = 0;
    for s in every_start() {
        let Some(program) = s.parent_executable.clone() else {
            continue;
        };
        for (args, signer) in [
            (texts(&["sh", "-c", "x"]), APPLE),
            (texts(&["InstallerTool", "--login"]), NOT_SIGNED),
        ] {
            let known = with_parent(&s, Found::OwnStart, Some(&program), Some(args));
            // The responsible process is known too: the sample's own stand-in, or an app's.
            let responsible = (s.responsible_program.as_deref())
                .unwrap_or("/Applications/Example.app/Contents/MacOS/Example");
            let mut known = with_responsible(&known, Some(responsible));
            // And the signer: the sample's own where it is known, else one signed by Apple or none.
            let own = known.signature();
            if own.exists.is_none() || own.trusted.is_none() {
                known = with_signer(&known, signer);
            }
            known.parent_seen.as_mut().unwrap().signer = Some(parent_signer(signer));
            assert_eq!(of(&known).sure, 0);
            for rules in std::iter::once(shipped).chain(&sets) {
                let j = rules.judge(&known);
                let each = rules.judge_each(&known);
                let reference: BTreeSet<String> = (rules.rules.iter())
                    .filter(|l| l.meta.is_some() && plain(rules, l, &known))
                    .map(|l| name(l).to_string())
                    .collect();
                assert_eq!(names(&j.matched), reference, "{known:?}");
                assert_eq!(names(&each.matched), reference, "{known:?}");
                // A rule that reads the effective parent can never say "no match" by its
                // stand-in: where the evaluator alone does not match, it says no match or not
                // judged. Every other rule is judged.
                let effective: BTreeSet<String> = (rules.rules.iter())
                    .filter(|l| l.open.reads & EFFECTIVE_PARENT != 0)
                    .map(|l| name(l).to_string())
                    .collect();
                for not_judged in [&j.not_judged, &each.not_judged] {
                    assert!(names(not_judged).is_subset(&effective), "{known:?}");
                }
                checked += 1;
            }
        }
    }
    assert!(checked > 0);
}

/// The possible values of the fields the rule reads, with each combination of the
/// signer's fields that are not known, by their place in the layout.
struct Completions {
    programs: Vec<Option<String>>,
    args: Vec<Option<Vec<String>>>,
    signers: Vec<Vec<(usize, Option<String>)>>,
}

fn completions(l: &Loaded, layout: &Layout, unknown: Unknown) -> Completions {
    let mut fields = BTreeMap::new();
    let none = "immunity-matches-none";
    let mut programs = vec![None, Some(format!("/x/{none}"))];
    let mut args = vec![None, Some(vec![none.to_string()])];
    let yaml: Value = serde_norway::from_str(l.open.text).unwrap();
    let schema = l.source.schema;
    for (key, value) in yaml["detection"]
        .as_mapping()
        .into_iter()
        .flatten()
        .flat_map(|(_, selection)| maps(selection).unwrap_or_default())
        .flatten()
    {
        let Some(key) = key.as_str() else {
            continue;
        };
        let field = group(schema, l.kind.unwrap(), key);
        if field & (PROGRAM | ARGS | (unknown & PARENT_SIGNER)) == 0 {
            continue;
        }
        let base = key
            .split('|')
            .next()
            .unwrap()
            .trim_start_matches("immunity.folded.");
        let values: Vec<String> = match value {
            Value::Sequence(items) => items.iter().filter_map(text).collect(),
            v => text(v).into_iter().collect(),
        };
        if field & PARENT_SIGNER != 0 {
            let i = layout.field(Kind::Process, base).unwrap();
            let choices = fields.entry(i).or_insert_with(|| BTreeSet::from([None]));
            if field == PARENT_IDS {
                choices.extend([Some(String::new()), Some(none.into())]);
                if !key.ends_with("|exists") {
                    for v in values {
                        choices.extend([Some(v.to_uppercase()), Some(v.clone())]);
                        let value = v.replace('*', "x");
                        choices.extend([Some(value.to_uppercase()), Some(value)]);
                    }
                }
            } else {
                choices.extend([Some("true".into()), Some("false".into())]);
            }
            continue;
        }
        for v in values.iter().map(|v| v.replace('*', "x")) {
            match base {
                "process.parent.name" => programs.push(Some(format!("/x/{v}"))),
                "process.parent.args" => args.push(Some(
                    v.split('\0')
                        .filter(|a| !a.is_empty())
                        .map(str::to_string)
                        .collect(),
                )),
                "process.parent.command_line" => {
                    args.push(Some(v.split(' ').map(str::to_string).collect()))
                }
                "process.parent.args_count" => {
                    args.push(Some(vec!["x".to_string(); v.parse().unwrap_or(0)]))
                }
                _ => programs.push(Some(v)),
            }
        }
    }
    // Combinations differing only in a field the rule never reads give the same event.
    let mut signers = vec![vec![]];
    for (i, choices) in fields {
        let mut next = Vec::new();
        for signer in signers {
            for value in &choices {
                let mut completed = signer.clone();
                completed.push((i, value.clone()));
                next.push(completed);
            }
        }
        signers = next;
    }
    Completions {
        programs,
        args,
        signers,
    }
}

fn text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

#[test]
fn an_answer_holds_for_every_value_a_field_not_known_could_take() {
    // A match must hold on every completion and a no match on none. Where all
    // agree but the rule is not judged, count the loss of precision.
    let shipped = Rules::shipped();
    let mut sets = invented_rules();
    for detection in [
        "  a: {process.parent.code_signature.team_id|cased: [EXAMPLE123, example456]}\n  condition: not a",
        "  a: {process.parent.code_signature.signing_id|cased: 'com.example.*'}\n  condition: a",
        "  a: {process.parent.code_signature.signing_id: com.example.tool, process.parent.code_signature.trusted: true}\n  condition: not a",
        "  a: [{process.code_signature.team_id: ABCDE12345}, {process.parent.code_signature.team_id: EXAMPLE123}]\n  condition: a",
        "  a: {process.parent.code_signature.team_id|exists: false}\n  condition: a",
        "  a: {process.parent.code_signature.exists: true}\n  b: {process.parent.code_signature.trusted: true}\n  condition: not a or not b",
        "  a: {process.parent.code_signature.team_id: EXAMPLE123}\n  condition: a or not a",
        "  a: {process.parent.code_signature.team_id: null}\n  condition: a",
    ] {
        let rule = elastic_rule(&format!("{detection}\n"));
        assert!(rule.rules[0].asked_of(Kind::Process));
        assert!(rule.rules[0].reads() & PARENT_SIGNER != 0, "{detection}");
        sets.push(rule);
    }
    let (mut judged, mut lost, mut open) = (0, 0, 0);
    let mut wrong = Vec::new();
    // The possible parent values come from the rule, independent of the sample start.
    let mut by_rule = BTreeMap::new();
    for s in every_start() {
        let image = s
            .parent_executable
            .clone()
            .unwrap_or("/bin/zsh".to_string());
        let mut variants = vec![
            with_parent(&s, Found::Nothing, None, None),
            with_parent(&s, Found::ImageAtFork, Some(&image), None),
        ];
        let args = s
            .parent_seen
            .as_ref()
            .unwrap()
            .args
            .clone()
            .unwrap_or_default();
        for signer in [
            None,
            Some(NOT_SIGNED),
            Some(AD_HOC),
            Some(APPLE),
            Some(TEAM),
            Some((Some("UBF8T346G9"), false, TEAM.2)),
            Some((Some("OTHER12345"), false, TEAM.2)),
        ] {
            let mut own = with_parent(&s, Found::OwnStart, Some(&image), Some(args.clone()));
            own.parent_seen.as_mut().unwrap().signer = signer.map(parent_signer);
            variants.push(own);
        }
        for variant in variants {
            let unknown = of(&variant).possible;
            // Keep the original cases for an unknown program or arguments. With
            // the line read, try every signer rule even when its fields are known.
            let check = if unknown & ARGS != 0 {
                unknown
            } else {
                PARENT_SIGNER
            };
            for rules in std::iter::once(shipped).chain(&sets) {
                let j = rules.judge(&variant);
                let each = rules.judge_each(&variant);
                assert_eq!(names(&j.matched), names(&each.matched));
                assert_eq!(names(&j.not_judged), names(&each.not_judged));
                assert_eq!(j.steps, each.steps);
                for l in rules.rules.iter().filter(|l| l.open.reads & check != 0) {
                    if l.meta.is_none() || !l.asked_about(Subject::Start(&variant)) {
                        continue;
                    }
                    let layout = &rules.layouts[l.layout];
                    let missing = unknown & l.open.reads;
                    let choices = by_rule
                        .entry((l.source.name, l.open.text, missing & PARENT_SIGNER))
                        .or_insert_with(|| completions(l, layout, missing));
                    let parent = variant.parent_seen.as_ref().unwrap();
                    let programs = match missing & PROGRAM {
                        0 => &[parent.program.as_deref().map(String::from)][..],
                        _ => choices.programs.as_slice(),
                    };
                    let args = match missing & ARGS {
                        0 => std::slice::from_ref(&parent.args),
                        _ => choices.args.as_slice(),
                    };
                    let mut seen = BTreeSet::new();
                    let mut c = variant.clone();
                    for program in programs {
                        for a in args {
                            let p = c.parent_seen.as_mut().unwrap();
                            p.program = program.as_deref().map(Into::into);
                            p.args.clone_from(a);
                            // Complete the fields directly: flags cannot express independent
                            // values of exists and trusted. The layout also fills folded copies.
                            let mut form = layout.eval_start(&c);
                            for signer in &choices.signers {
                                for (i, value) in signer {
                                    form.base[*i] = Some(value.clone());
                                }
                                let event = layout.event_for(Kind::Process, &mut form, l.fields);
                                seen.insert(l.rule.as_ref().unwrap().is_match(&event));
                            }
                        }
                    }
                    let answer = answer_of(&j, name(l));
                    let holds = match answer {
                        Answer::Match => seen == BTreeSet::from([true]),
                        Answer::No => seen == BTreeSet::from([false]),
                        Answer::NotJudged => true,
                    };
                    if !holds {
                        wrong.push(format!("{}: {answer:?} on {variant:?}", name(l)));
                    }
                    match answer {
                        Answer::NotJudged if seen.len() == 1 => lost += 1,
                        Answer::NotJudged => open += 1,
                        _ => judged += 1,
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    println!(
        "{} answers: judged {judged}, not judged where completions differ {open}, where they agree {lost}",
        judged + open + lost
    );
    assert!(judged > 0 && open > 0);
}

#[test]
fn the_prefilter_never_skips_a_rule_because_a_field_is_not_known() {
    // The fast path asks only the rules whose texts a start holds, every text of a field not
    // known counted as held: it answers what asking every rule answers, matches and not judged,
    // on every sample with its parent not found or its arguments not known.
    let shipped = Rules::shipped();
    let sets = invented_rules();
    let mut not_judged = 0;
    for s in every_start() {
        let image = s
            .parent_executable
            .clone()
            .unwrap_or("/bin/zsh".to_string());
        for variant in [
            with_parent(&s, Found::Nothing, None, None),
            with_parent(&s, Found::ImageAtFork, Some(&image), None),
            with_parent(&s, Found::Launchd, Some(crate::parents::LAUNCHD), None),
        ] {
            for rules in std::iter::once(shipped).chain(&sets) {
                let (fast, each) = (rules.judge(&variant), rules.judge_each(&variant));
                assert_eq!(names(&fast.matched), names(&each.matched), "{variant:?}");
                assert_eq!(names(&fast.not_judged), names(&each.not_judged));
                not_judged += fast.not_judged.len();
            }
        }
    }
    assert!(not_judged > 0);
    // A rule whose only text is in a parent's field is asked about a start whose parent is not
    // found, which holds no text for it.
    let rules = Rules::load(&[(
        "invented.yml",
        invented(
            "    selection:\n        ParentImage|endswith: '/zsh'\n    condition: selection\n",
        ),
    )]);
    let s = with_parent(
        &start("/bin/x", &["x"], "/bin/zsh"),
        Found::Nothing,
        None,
        None,
    );
    assert_eq!(rules.judge(&s).not_judged.len(), 1);
}

#[test]
fn a_parent_s_arguments_not_known_leave_a_rule_that_excludes_by_them_not_judged() {
    // `touch -t` from a shell that has run for days: the parent's program is known, its
    // arguments are not, so whether it is an installer cannot be told and the start is not
    // judged. Plain `touch` already fails the rest of the rule: no match. Once the arguments are
    // read from the shell's own line, the rule answers.
    let rules = touch_rule();
    let shell = |args: &[&str]| {
        with_parent(
            &start("/usr/bin/touch", args, "/bin/zsh"),
            Found::ImageAtFork,
            Some("/bin/zsh"),
            None,
        )
    };
    let t = shell(&["touch", "-t", "200001010000", "/tmp/x"]);
    let plain_touch = shell(&["touch", "/tmp/x"]);
    let judge = |s: &ProcessStart| {
        answer_of(
            &rules.judge(s),
            "elastic:00000000-0000-4000-8000-000000000009",
        )
    };
    assert_eq!(judge(&t), Answer::NotJudged);
    assert_eq!(judge(&plain_touch), Answer::No);
    let read = |args: &[&str]| own_start(&t, args);
    assert_eq!(judge(&read(&["zsh", "-l"])), Answer::Match);
    assert_eq!(judge(&read(&["InstallerTool", "--install"])), Answer::No);
}

#[test]
fn a_condition_the_core_cannot_read_is_not_judged_where_a_field_it_reads_is_not_known() {
    // A condition the core's reader does not take, which the evaluator reads past, gives no
    // bounds: where a field the rule reads is not known it is not judged, never guessed, even
    // where the evaluator alone would say match. With the parent known it answers as the
    // evaluator does.
    let rules = sel_a_and_sel_p("sel_a or sel_p)");
    let s = start("/bin/x", &["x"], "/bin/zsh");
    assert_eq!(rules.judge(&s).matched.len(), 1);
    let not_found = with_parent(&s, Found::Nothing, None, None);
    assert_eq!(rules.judge(&not_found).not_judged.len(), 1);
}

/// An invented rule of SigmaHQ's set: `sel_a` an image ending in `/x`, `sel_p` a parent ending
/// in `/zsh`, under `condition`.
fn sel_a_and_sel_p(condition: &str) -> Rules {
    Rules::load(&[(
        "invented.yml",
        invented(&format!(
            "    sel_a:\n        Image|endswith: '/x'\n    sel_p:\n        ParentImage|endswith: '/zsh'\n    \
             condition: {condition}\n"
        )),
    )])
}

#[test]
fn a_selection_on_both_sides_of_not_is_taken_as_each_of_its_parts() {
    // A rule that holds whatever its parent selection says is a match with the parent not known;
    // one that holds for one side only is not judged; one whose rest fails is no match.
    let s = start("/bin/x", &["x"], "/bin/zsh");
    let not_found = with_parent(&s, Found::Nothing, None, None);
    let other = with_parent(
        &start("/bin/y", &["y"], "/bin/zsh"),
        Found::Nothing,
        None,
        None,
    );
    let answer = |condition: &str, s: &ProcessStart| {
        let rules = sel_a_and_sel_p(condition);
        answer_of(&rules.judge(s), name(&rules.rules[0]))
    };
    let either = "sel_a and (sel_p or not sel_p)";
    assert_eq!(answer(either, &not_found), Answer::Match);
    assert_eq!(answer(either, &other), Answer::No);
    let one_side = "(sel_a and sel_p) or (not sel_a and not sel_p)";
    assert_eq!(answer(one_side, &not_found), Answer::NotJudged);
    assert_eq!(answer(one_side, &other), Answer::NotJudged);
    assert_eq!(answer(one_side, &s), Answer::Match);
}

#[test]
fn bounds_are_made_at_first_use_and_only_for_the_fields_a_start_does_not_know() {
    // A start with nothing unknown that the rule reads is asked once, as before, and makes
    // nothing; the first start that does not know the parent's program makes the bounds for it.
    let rules = sel_a_and_sel_p("sel_a and not sel_p");
    let bounds = &rules.rules[0].open.bounds;
    let s = start("/bin/x", &["x"], "/bin/zsh");
    assert!(bounds.values().all(|b| b.get().is_none()));
    assert_eq!(rules.judge(&s).matched.len(), 0);
    assert!(bounds.values().all(|b| b.get().is_none()));
    let not_found = with_parent(&s, Found::Nothing, None, None);
    assert_eq!(rules.judge(&not_found).not_judged.len(), 1);
    assert!(bounds[&PROGRAM].get().is_some());
    assert!(!bounds.contains_key(&ARGS));
}

#[test]
fn the_parent_s_arguments_are_read_only_for_a_rule_asked_about_the_start_that_reads_them() {
    // Reading a parent's line again costs a read of the log: it is done only where a rule asked
    // about the start reads the parent's arguments, and never where they cannot be read.
    let place = LinePlace {
        file: "exec-20261004T00.jsonl".to_string(),
        inode: 7,
        offset: 0,
    };
    let own = |s: &ProcessStart| {
        let mut s = with_parent(s, Found::OwnStart, Some("/bin/zsh"), None);
        let p = s.parent_seen.as_deref_mut().unwrap();
        (p.cause, p.at) = (None, Some(place.clone()));
        s
    };
    let s = start(
        "/usr/bin/touch",
        &["touch", "-t", "1", "/tmp/x"],
        "/bin/zsh",
    );
    let t = own(&s);
    assert!(readable(&t));
    let rules = touch_rule();
    assert!(rules.wants_parent_args(&t));
    // Not asked: the start is not touch.
    assert!(!rules.wants_parent_args(&own(&start("/bin/ls", &["ls"], "/bin/zsh"))));
    // Cannot be read: found at its fork, or already tried.
    let at_fork = with_parent(&s, Found::ImageAtFork, Some("/bin/zsh"), None);
    assert!(!rules.wants_parent_args(&at_fork));
    let mut tried = t.clone();
    tried.parent_seen.as_deref_mut().unwrap().cause = Some(Cause::NotItsStart);
    assert!(!rules.wants_parent_args(&tried));
}

#[test]
fn the_starts_that_change_are_an_exec_in_place_a_launch_job_and_a_parent_not_found() {
    // The rules read the real parent where they read the image before the `exec`.
    let rules = Rules::shipped();
    let screensaver = "elastic:48d7f54d-c29e-4430-93a9-9db6b5892270";
    let launchd_child = "elastic:083fa162-e790-4d85-9aeb-4fea04188adb";
    let engine =
        "/System/Library/CoreServices/ScreenSaverEngine.app/Contents/MacOS/ScreenSaverEngine";
    // An `exec` in place: the screensaver engine forks, the child runs `env`, which runs `sh`.
    // Read by the image before the `exec`, `sh`'s parent was `env`; read by its own start, it
    // is the engine, and the rule for its unexpected children matches.
    let sh = start("/bin/sh", &["sh", "-c", "x"], "/usr/bin/env");
    assert_eq!(answer_of(&rules.judge(&sh), screensaver), Answer::No);
    let real = with_parent(&sh, Found::OwnStart, Some(engine), None);
    assert_eq!(answer_of(&rules.judge(&real), screensaver), Answer::Match);
    // A launch job: launchd forks `xpcproxy`, which runs the job. Its parent is launchd, and the
    // rule for a hidden child of launchd matches.
    let job = start(
        "/Users/example/.agent/.run",
        &[".run"],
        "/usr/libexec/xpcproxy",
    );
    assert_eq!(answer_of(&rules.judge(&job), launchd_child), Answer::No);
    let real = with_parent(&job, Found::Launchd, Some(crate::parents::LAUNCHD), None);
    assert_eq!(answer_of(&rules.judge(&real), launchd_child), Answer::Match);
    // A parent not found: the screensaver rule, which reads only the parent, is not judged; the
    // launchd rule on a start whose name is not hidden fails without it, no match.
    let lost = with_parent(&sh, Found::Nothing, None, None);
    assert_eq!(
        answer_of(&rules.judge(&lost), screensaver),
        Answer::NotJudged
    );
    let shown = with_parent(
        &start("/bin/ls", &["ls"], "/bin/zsh"),
        Found::Nothing,
        None,
        None,
    );
    assert_eq!(answer_of(&rules.judge(&shown), launchd_child), Answer::No);
    let hidden = with_parent(&job, Found::Nothing, None, None);
    assert_eq!(
        answer_of(&rules.judge(&hidden), launchd_child),
        Answer::NotJudged
    );
}

#[test]
fn an_unknown_parent_only_prevents_an_answer_when_the_condition_depends_on_it() {
    let start = with_parent(
        &start("/bin/x", &["x"], "/bin/zsh"),
        Found::Nothing,
        None,
        None,
    );
    for (condition, expected) in [
        ("sel_a and sel_p", Answer::NotJudged),
        ("sel_a and not sel_p", Answer::NotJudged),
        ("sel_a and not (sel_p or sel_q)", Answer::NotJudged),
        (
            "sel_a and (sel_p or not sel_p) and (sel_q or not sel_q)",
            Answer::Match,
        ),
        (
            "sel_a and (sel_p and not sel_p) and (sel_q or not sel_q)",
            Answer::No,
        ),
        (
            "sel_a and ((sel_p and not sel_q) or (not sel_p and sel_q))",
            Answer::NotJudged,
        ),
    ] {
        let rules = sel_a_p_q(condition);
        assert_eq!(
            answer_of(&rules.judge(&start), name(&rules.rules[0])),
            expected,
            "{condition}"
        );
    }
}

#[test]
fn a_parent_s_field_a_set_does_not_give_is_absent_and_not_unknown() {
    // SigmaHQ's set is given no `process.parent.name`: a rule that names it reads a field every
    // event lacks, which is known, so a start whose parent is not found is judged by the rest.
    let rules = Rules::load(&[(
        "invented.yml",
        invented(
            "    sel_a:\n        Image|endswith: '/x'\n    sel_b:\n        process.parent.name: 'zsh'\n    \
             condition: sel_a or sel_b\n",
        ),
    )]);
    assert_eq!(rules.rules[0].open.reads, 0);
    let s = with_parent(
        &start("/bin/y", &["y"], "/bin/zsh"),
        Found::Nothing,
        None,
        None,
    );
    let j = rules.judge(&s);
    assert!(j.matched.is_empty() && j.not_judged.is_empty());
}

#[test]
fn every_shipped_rule_that_reads_the_parent_s_arguments_is_marked_so_and_no_other() {
    // Such a rule judges a start only where the parent's own start is in the log, and `immunity
    // rules` says so of it (`reads_parent_args`). Whether a shipped rule reads them is read here
    // from its file: a key of its detection, or of a sequence's step's, names one of the three
    // fields, or its folded copy. Eleven of Elastic's detection rules and four of its behaviour
    // rules read them, one of each a sequence.
    let marked = |rules: &Rules| -> BTreeMap<String, bool> {
        let m = rules.message(None);
        (m.evaluated.iter().chain(&m.in_part))
            .map(|r| (r.rule.as_ref().unwrap().name.clone(), r.reads_parent_args))
            .collect()
    };
    let reads = |text: &str| {
        let named = |l: &str| {
            FIELDS.iter().filter(|(_, g)| *g == ARGS).any(|(f, _)| {
                ["\"", "\"immunity.folded."]
                    .iter()
                    .any(|p| l.contains(&format!("{p}{f}\"")) || l.contains(&format!("{p}{f}|")))
            })
        };
        (text.split("\ndetection:\n").skip(1)).any(|detection| {
            detection
                .lines()
                .take_while(|l| l.starts_with("  "))
                .any(named)
        })
    };
    let shipped = Rules::shipped();
    let marks = marked(shipped);
    let mut read = BTreeMap::new();
    for l in shipped.rules.iter().filter(|l| !l.not_taken()) {
        let text = l.source.files.iter().find(|(f, _)| *f == l.file).unwrap().1;
        let name = l.meta.as_ref().unwrap().name.clone();
        assert_eq!(marks[&name], reads(text), "{name}");
        if reads(text) {
            *read.entry(l.source.name).or_insert(0) += 1;
        }
    }
    assert_eq!(
        read,
        BTreeMap::from([("elastic", 14), ("elastic-behaviour", 10)])
    );
    assert_eq!(
        marked(&touch_rule()).into_values().collect::<Vec<_>>(),
        [true]
    );
}

#[test]
fn every_shipped_rule_that_reads_the_effective_parent_is_marked_so_and_no_other() {
    let shipped = Rules::shipped();
    let m = shipped.message(None);
    let marks: BTreeMap<String, bool> = (m.evaluated.iter().chain(&m.in_part))
        .map(|r| {
            (
                r.rule.as_ref().unwrap().name.clone(),
                r.reads_effective_parent,
            )
        })
        .collect();
    let reads = |text: &str| {
        let named = |l: &str| {
            FIELDS
                .iter()
                .filter(|(_, g)| *g == EFFECTIVE_PARENT)
                .any(|(f, _)| {
                    ["\"", "\"immunity.folded."].iter().any(|p| {
                        l.contains(&format!("{p}{f}\"")) || l.contains(&format!("{p}{f}|"))
                    })
                })
        };
        (text.split("\ndetection:\n").skip(1)).any(|detection| {
            detection
                .lines()
                .take_while(|l| l.starts_with("  "))
                .any(named)
        })
    };
    let mut read = BTreeMap::new();
    for l in shipped.rules.iter().filter(|l| !l.not_taken()) {
        let text = l.source.files.iter().find(|(f, _)| *f == l.file).unwrap().1;
        let name = l.meta.as_ref().unwrap().name.clone();
        assert_eq!(marks[&name], reads(text), "{name}");
        if reads(text) {
            *read.entry(l.source.name).or_insert(0) += 1;
        }
    }
    assert_eq!(
        read,
        BTreeMap::from([("elastic", 10), ("elastic-behaviour", 27)])
    );
}

#[test]
fn not_judged_cause_is_parent_when_a_parent_field_the_rule_reads_is_unknown_and_effective_parent_otherwise()
 {
    assert_eq!(why(EFFECTIVE_PARENT, 0), Why::EffectiveParent);
    assert_eq!(
        why(EFFECTIVE_PARENT, EFFECTIVE_PARENT),
        Why::EffectiveParent
    );
    assert_eq!(why(EFFECTIVE_PARENT, PROGRAM | ARGS), Why::EffectiveParent);
    assert_eq!(why(ARGS, ARGS), Why::Parent);
    assert_eq!(why(PROGRAM, PROGRAM), Why::Parent);
    assert_eq!(why(PROGRAM | EFFECTIVE_PARENT, PROGRAM), Why::Parent);
    assert_eq!(why(ARGS | EFFECTIVE_PARENT, ARGS), Why::Parent);
    assert_eq!(
        why(PROGRAM | ARGS | EFFECTIVE_PARENT, EFFECTIVE_PARENT),
        Why::EffectiveParent
    );
    // A rule that does not read the effective parent never gets `effective_parent_not_known`.
    assert_eq!(why(0, 0), Why::Parent);
}

#[test]
fn no_shipped_rule_compares_fields_with_fieldref_which_open_of_does_not_read() {
    // `Open::of` tells which of the parent's fields a rule reads by the keys of its detection,
    // and a value under the modifier `fieldref` names a field too, which `sigma-rust` 0.7.0
    // compares. A rule that compared a field with the parent's that way would be asked as if it
    // did not read the parent, and say "no match" of a start whose parent is not known. None is
    // shipped; one that comes is taught to `Open::of` or placed as not evaluated first.
    let shipped = Rules::shipped();
    for l in shipped.rules.iter().filter(|l| !l.not_taken()) {
        let text = l.source.files.iter().find(|(f, _)| *f == l.file).unwrap().1;
        assert!(!text.to_lowercase().contains("|fieldref"), "{}", l.file);
    }
}

#[test]
fn every_shipped_rule_that_reads_the_effective_parent_reads_it_only_to_exclude() {
    // The responsible process stands in for Elastic's effective parent and is not shown to be
    // the same, so the translator gives it to a rule only where every reading of it excludes. In a
    // file that is: in each document that names it, some selection that names it stands under
    // `not`, and any other that names it stands outside `not` only to test that it exists, which
    // the translator writes beside an exclusion ("it exists and is none of these"). A rule that
    // asked for an effective parent would be not judged wherever the stand-in is, and one joined
    // on it is refused as a key. Whether a rule reads it is read from its keys, as for the
    // parent's arguments.
    let names_it = |key: &Value| {
        key.as_str().is_some_and(|k| {
            let base = k.split('|').next().unwrap_or_default();
            let base = base.strip_prefix("immunity.folded.").unwrap_or(base);
            (FIELDS.iter()).any(|(f, g)| *g == EFFECTIVE_PARENT && *f == base)
        })
    };
    let exists_only = |m: &&Mapping| {
        m.len() == 1
            && (m.iter()).all(|(k, v)| {
                k.as_str().is_some_and(|k| k.ends_with("|exists")) && v.as_bool() == Some(true)
            })
    };
    let shipped = Rules::shipped();
    let mut read = BTreeMap::new();
    for l in shipped.rules.iter().filter(|l| !l.not_taken()) {
        let text = l.source.files.iter().find(|(f, _)| *f == l.file).unwrap().1;
        let mut reads = false;
        for doc in documents(text) {
            let Some(detection) = doc["detection"].as_mapping() else {
                continue;
            };
            let mut stands = BTreeMap::new();
            for name in detection.keys().filter_map(Value::as_str) {
                stands.insert(
                    name.to_string(),
                    Polarity(BTreeMap::from([(name.to_string(), OUTSIDE)])),
                );
            }
            let condition = doc["detection"]["condition"].as_str().unwrap();
            let polarity = Condition::parse(condition, &stands).unwrap();
            let mut excludes = false;
            for (name, selection) in detection {
                let Some(alternatives) = maps(selection) else {
                    continue;
                };
                if !alternatives.iter().any(|m| m.keys().any(names_it)) {
                    continue;
                }
                reads = true;
                match polarity.0.get(name.as_str().unwrap()).copied() {
                    Some(UNDER) => excludes = true,
                    Some(OUTSIDE) if alternatives.iter().all(exists_only) => {}
                    at => panic!("{}: {name:?} stands at {at:?}", l.file),
                }
            }
            let named = detection.values().filter_map(maps).flatten();
            let names = named.flat_map(Mapping::keys).any(names_it);
            assert_eq!(names, excludes, "{}", l.file);
        }
        assert_eq!(l.open.reads & EFFECTIVE_PARENT != 0, reads, "{}", l.file);
        if reads {
            *read.entry(l.source.name).or_insert(0) += 1;
        }
    }
    assert_eq!(
        read,
        BTreeMap::from([("elastic", 10), ("elastic-behaviour", 27)])
    );
}

/// An invented Elastic rule with `detection`.
fn elastic_rule(detection: &str) -> Rules {
    Rules::load_as(
        &ELASTIC,
        &[("invented.yml", translated(detection, CATEGORY, ""))],
    )
}

#[test]
fn an_exclusion_of_effective_parents_matches_outside_and_leaves_inside_or_missing_not_judged() {
    let excluded = "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal";
    let outside = "/Users/example/bin/agent";
    let curl = start(
        "/usr/bin/curl",
        &["curl", "https://example.test"],
        "/bin/zsh",
    );
    let ls = start("/bin/ls", &["ls"], "/bin/zsh");
    let by_exe = elastic_rule(&format!(
        "  s1: {{\"process.name|cased\": [\"curl\"]}}\n  \
         s2: {{\"process.Ext.effective_parent.executable|cased\": [\"{excluded}\"]}}\n  \
         condition: \"s1 and not s2\"\n"
    ));
    let by_name = elastic_rule(
        "  s1: {\"process.name|cased\": [\"curl\"]}\n  \
         s2: {\"process.Ext.effective_parent.name|cased\": [\"Terminal\"]}\n  \
         condition: \"s1 and not s2\"\n",
    );
    let by_folded = elastic_rule(
        "  s1: {\"process.name|cased\": [\"curl\"]}\n  \
         s2: {\"immunity.folded.process.Ext.effective_parent.name|re\": \"^terminal$\"}\n  \
         condition: \"s1 and not s2\"\n",
    );
    for rules in [by_exe, by_name, by_folded] {
        let r = name(&rules.rules[0]);
        let ask = |s: &ProcessStart| {
            let (fast, each) = (rules.judge(s), rules.judge_each(s));
            let a = answer_of(&fast, r);
            assert_eq!(a, answer_of(&each, r));
            a
        };
        assert_eq!(ask(&with_responsible(&curl, Some(outside))), Answer::Match);
        assert_eq!(
            ask(&with_responsible(&curl, Some(excluded))),
            Answer::NotJudged
        );
        assert_eq!(ask(&with_responsible(&curl, None)), Answer::NotJudged);
        for resp in [Some(outside), Some(excluded), None] {
            assert_eq!(ask(&with_responsible(&ls, resp)), Answer::No);
        }
    }
}

#[test]
fn a_rule_needing_effective_parent_in_a_positive_place_is_never_no_match_because_of_the_stand_in() {
    let browser = "/Applications/Browser.app/Contents/MacOS/Browser";
    let other = "/Users/example/bin/other";
    let curl = start(
        "/usr/bin/curl",
        &["curl", "https://example.test"],
        "/bin/zsh",
    );
    let ls = start("/bin/ls", &["ls"], "/bin/zsh");
    let by_exe = elastic_rule(&format!(
        "  s1: {{\"process.name|cased\": [\"curl\"]}}\n  \
         s2: {{\"process.Ext.effective_parent.executable|cased\": [\"{browser}\"]}}\n  \
         condition: \"s1 and s2\"\n"
    ));
    let by_name = elastic_rule(
        "  s1: {\"process.name|cased\": [\"curl\"]}\n  \
         s2: {\"process.Ext.effective_parent.name|cased\": [\"Browser\"]}\n  \
         condition: \"s1 and s2\"\n",
    );
    for rules in [by_exe, by_name] {
        let r = name(&rules.rules[0]);
        let ask = |s: &ProcessStart| {
            let (fast, each) = (rules.judge(s), rules.judge_each(s));
            let a = answer_of(&fast, r);
            assert_eq!(a, answer_of(&each, r));
            a
        };
        assert_eq!(ask(&with_responsible(&curl, Some(browser))), Answer::Match);
        // Stand-in outside the positive condition: never no match, and never skipped by prefilter.
        assert_eq!(
            ask(&with_responsible(&curl, Some(other))),
            Answer::NotJudged
        );
        assert_eq!(ask(&with_responsible(&curl, None)), Answer::NotJudged);
        for resp in [Some(browser), Some(other), None] {
            assert_eq!(ask(&with_responsible(&ls, resp)), Answer::No);
        }
    }
    // Effective parent on both sides of `not`.
    let both = elastic_rule(
        "  s1: {\"process.name|cased\": [\"curl\"]}\n  \
         s2: {\"process.Ext.effective_parent.name|cased\": [\"Browser\"]}\n  \
         condition: \"(s1 and s2) or (not s1 and not s2)\"\n",
    );
    let r = name(&both.rules[0]);
    assert_eq!(
        answer_of(&both.judge(&with_responsible(&curl, Some(browser))), r),
        Answer::Match
    );
    assert_eq!(
        answer_of(&both.judge(&with_responsible(&curl, Some(other))), r),
        Answer::NotJudged
    );
    assert_eq!(
        answer_of(&both.judge(&with_responsible(&ls, Some(browser))), r),
        Answer::NotJudged
    );
    assert_eq!(
        answer_of(&both.judge(&with_responsible(&ls, Some(other))), r),
        Answer::Match
    );
    // Parent unknown AND stand-in found: lower keeps parent unknown while reading stand-in,
    // upper treats both as unknown.
    let combined = elastic_rule(
        "  s1: {\"process.name|cased\": [\"curl\"]}\n  \
         s_parent: {\"process.parent.name|cased\": [\"zsh\"]}\n  \
         s_eff: {\"process.Ext.effective_parent.name|cased\": [\"Browser\"]}\n  \
         condition: \"(s1 or s_parent) and not s_eff\"\n",
    );
    let r = name(&combined.rules[0]);
    let no_parent_curl = with_parent(&curl, Found::Nothing, None, None);
    assert_eq!(
        answer_of(
            &combined.judge(&with_responsible(&no_parent_curl, Some(other))),
            r
        ),
        Answer::Match
    );
    assert_eq!(
        answer_of(
            &combined.judge(&with_responsible(&no_parent_curl, Some(browser))),
            r
        ),
        Answer::NotJudged
    );
    let no_parent_ls = with_parent(&ls, Found::Nothing, None, None);
    assert_eq!(
        answer_of(
            &combined.judge(&with_responsible(&no_parent_ls, Some(other))),
            r
        ),
        Answer::NotJudged
    );
    // Unparseable condition reading effective parent: stand-in match is Match, non-match is NotJudged.
    let unread = elastic_rule(
        "  s1: {\"process.name|cased\": [\"curl\"]}\n  \
         s2: {\"process.Ext.effective_parent.name|cased\": [\"Browser\"]}\n  \
         condition: \"s1 and s2)\"\n",
    );
    let r = name(&unread.rules[0]);
    assert_eq!(
        answer_of(&unread.judge(&with_responsible(&curl, Some(browser))), r),
        Answer::Match
    );
    assert_eq!(
        answer_of(&unread.judge(&with_responsible(&curl, Some(other))), r),
        Answer::NotJudged
    );
    assert_eq!(
        answer_of(&unread.judge(&with_responsible(&curl, None)), r),
        Answer::NotJudged
    );
}

#[test]
fn a_rule_that_does_not_read_effective_parent_gives_the_same_answer_with_or_without_a_stand_in() {
    let shipped = Rules::shipped();
    let app = "/Applications/Example.app/Contents/MacOS/Example";
    let effective: BTreeSet<String> = (shipped.rules.iter())
        .filter(|l| l.open.reads & EFFECTIVE_PARENT != 0)
        .map(|l| name(l).to_string())
        .collect();
    let others = |m: &[Match]| &names(m) - &effective;
    let mut checked = 0;
    for s in every_start() {
        let without = shipped.judge(&with_responsible(&s, None));
        let with = shipped.judge(&with_responsible(&s, Some(app)));
        assert_eq!(others(&without.matched), others(&with.matched));
        assert_eq!(others(&without.not_judged), others(&with.not_judged));
        checked += 1;
    }
    assert!(checked > 0);
}

#[test]
fn a_rule_reading_effective_parent_requires_identity_and_wants_parent_args_when_needed() {
    use crate::events::IDENTITY;
    let rules = elastic_rule(
        "  s1: {\"process.name|cased\": [\"curl\"]}\n  \
         s2: {\"process.Ext.effective_parent.name|cased\": [\"Browser\"]}\n  \
         s3: {\"process.parent.args|contains\": [\"\\u0000flag\\u0000\"]}\n  \
         condition: \"s1 and s2 and s3\"\n",
    );
    assert_eq!(rules.rules[0].needs, IDENTITY);
    let place = LinePlace {
        file: "exec-20261004T00.jsonl".to_string(),
        inode: 7,
        offset: 0,
    };
    let mut curl = with_parent(
        &start("/usr/bin/curl", &["curl"], "/bin/zsh"),
        Found::OwnStart,
        Some("/bin/zsh"),
        None,
    );
    let p = curl.parent_seen.as_deref_mut().unwrap();
    (p.cause, p.at) = (None, Some(place));
    // Even with a stand-in that does not match Browser, the rule may be NotJudged and wants parent args.
    assert!(rules.wants_parent_args(&with_responsible(&curl, Some("/Users/example/bin/other"))));
    // On a line from an earlier collector without IDENTITY, the rule is not asked.
    let mut old = with_responsible(
        &curl,
        Some("/Applications/Browser.app/Contents/MacOS/Browser"),
    );
    old.kept = 0;
    let j = rules.judge(&old);
    assert!(j.matched.is_empty() && j.not_judged.is_empty());
}

/// The signers a process can have, as the kernel and Endpoint Security give them: its team id,
/// whether it is a platform binary, and its code-signing flags (`kern/cs_blobs.h`).
const NOT_SIGNED: (Option<&str>, bool, i64) = (None, false, 0x300);
const AD_HOC: (Option<&str>, bool, i64) = (None, false, 0x2000_0303);
const APPLE: (Option<&str>, bool, i64) = (None, true, 0x2400_0301);
const TEAM: (Option<&str>, bool, i64) = (Some("EXAMPLE123"), false, 0x2000_0301);

fn parent_signer(
    (team, platform, flags): (Option<&str>, bool, i64),
) -> crate::event_log::parent::Signer {
    crate::event_log::parent::Signer {
        signing_id: (flags != NOT_SIGNED.2).then(|| "com.example.tool".into()),
        team_id: team.map(Into::into),
        platform_binary: Some(platform),
        codesigning_flags: Some(flags),
    }
}

/// A start of `/Users/example/bin/tool` whose program has the signer `signer`.
fn signed_start(signer: (Option<&str>, bool, i64)) -> ProcessStart {
    with_signer(
        &start("/Users/example/bin/tool", &["tool"], "/bin/zsh"),
        signer,
    )
}

/// `s` whose program has the signer `signer`; a program with no signature has no signing id.
fn with_signer(s: &ProcessStart, signer: (Option<&str>, bool, i64)) -> ProcessStart {
    let mut s = s.clone();
    s.team_id = signer.0.map(Into::into);
    s.platform_binary = Some(signer.1);
    s.who.codesigning_flags = Some(signer.2);
    if signer == NOT_SIGNED {
        s.signing_id = None;
    }
    s
}

/// A file created by `/Users/example/bin/tool` signed as `signing_id` with the signer `signer`,
/// as a collector that keeps who acted and its signer writes it.
fn signed_file(signing_id: &str, signer: (Option<&str>, bool, i64)) -> FileEvent {
    FileEvent {
        timestamp: "2026-10-04T00:00:03.000003Z".into(),
        action: "create",
        path: "/Users/example/Library/LaunchAgents/com.example.tool.plist".into(),
        executable: "/Users/example/bin/tool".into(),
        // A process with no signature has no signing id.
        signing_id: (signer != NOT_SIGNED).then(|| signing_id.into()),
        team_id: signer.0.map(Into::into),
        platform_binary: Some(signer.1),
        codesigning_flags: Some(signer.2),
        kept: crate::events::ALL_KEPT,
        ..FileEvent::default()
    }
}

/// An invented rule of Elastic's set about `category`.
fn elastic_about(category: &str, detection: &str) -> Rules {
    Rules::load_as(
        &ELASTIC,
        &[("invented.yml", translated(detection, category, ""))],
    )
}

/// What the one rule of `rules` answers of `subject`, and why where it does not judge it.
fn answered<'e>(rules: &Rules, subject: impl Into<Subject<'e>>) -> (Answer, Option<Why>) {
    let subject = subject.into();
    let j = rules.judge(subject);
    let answer = answer_of(&j, name(&rules.rules[0]));
    let sure = match subject {
        Subject::Start(s) => of(s).sure,
        Subject::File(f) => of_file(f).sure,
    };
    let why = (answer == Answer::NotJudged).then(|| why(rules.rules[0].reads(), sure));
    (answer, why)
}

#[test]
fn an_unsigned_or_untrusted_process_is_judged_and_a_team_s_signature_is_not_judged_for_its_signer()
{
    // `trusted == false or exists == false`, Elastic's "unsigned or untrusted": a match for code
    // not signed and for code signed ad hoc, no match for Apple's own, and not judged for a team's
    // signature, whose chain the log does not give, never no match. On a program start and on the
    // process that wrote a file alike.
    let detection = "  s1: {\"process.code_signature.trusted\": [false]}\n  \
                     s2: {\"process.code_signature.exists\": [false]}\n  \
                     condition: \"s1 or s2\"\n";
    let starts = elastic_about(CATEGORY, detection);
    let files = elastic_about(crate::sigma::FILE_CATEGORY, detection);
    assert_eq!(starts.rules[0].reads(), SIGNER);
    let not_judged = (Answer::NotJudged, Some(Why::Signer));
    for (signer, expected) in [
        (NOT_SIGNED, (Answer::Match, None)),
        (AD_HOC, (Answer::Match, None)),
        (APPLE, (Answer::No, None)),
        (TEAM, not_judged),
    ] {
        assert_eq!(
            answered(&starts, &signed_start(signer)),
            expected,
            "{signer:?}"
        );
        assert_eq!(
            answered(&files, &signed_file("com.example.tool", signer)),
            expected,
            "{signer:?}"
        );
    }
}

#[test]
fn an_exclusion_by_a_signing_id_and_trust_is_settled_by_the_signing_id_where_it_differs() {
    // `not (signing_id == X and trusted == true)`: the exclusion is false for any other signing
    // id whatever `trusted` is, so a team's writer signed otherwise is judged and fires; signed as
    // X it is not judged; Apple's own signed as X is excluded. `true` written as text reads as the
    // boolean does.
    let rules = elastic_about(
        crate::sigma::FILE_CATEGORY,
        "  s1: {\"process.name|cased\": [\"tool\"]}\n  \
         s2: {\"process.code_signature.signing_id|cased\": [\"com.example.updater\"], \"process.code_signature.trusted\": [\"true\"]}\n  \
         condition: \"s1 and not s2\"\n",
    );
    assert_eq!(rules.rules[0].reads(), TRUSTED);
    assert_eq!(
        answered(&rules, &signed_file("com.example.tool", TEAM)),
        (Answer::Match, None)
    );
    assert_eq!(
        answered(&rules, &signed_file("com.example.updater", TEAM)),
        (Answer::NotJudged, Some(Why::Signer))
    );
    assert_eq!(
        answered(&rules, &signed_file("com.example.updater", APPLE)),
        (Answer::No, None)
    );
}

#[test]
fn a_signer_without_flags_leaves_a_rule_that_reads_whether_it_is_signed_not_judged() {
    // A line that keeps the signer and gives no flags: neither field is known, so a rule that
    // reads only `exists` is not judged where it could match, and judged where the rest settles it.
    let rules = elastic_about(
        CATEGORY,
        "  s1: {\"process.name|cased\": [\"tool\"]}\n  \
         s2: {\"process.code_signature.exists\": [true]}\n  \
         condition: \"s1 and not s2\"\n",
    );
    assert_eq!(rules.rules[0].reads(), SIGNED);
    let mut s = signed_start(AD_HOC);
    s.who.codesigning_flags = None;
    assert_eq!(answered(&rules, &s), (Answer::NotJudged, Some(Why::Signer)));
    s.executable = "/usr/bin/other".into();
    assert_eq!(answered(&rules, &s), (Answer::No, None));
    // A team's signature is known to exist, so the rule that reads only `exists` judges it.
    assert_eq!(answered(&rules, &signed_start(TEAM)), (Answer::No, None));
}

#[test]
fn not_judged_for_the_signer_is_told_unless_a_parent_field_the_rule_reads_is_not_known() {
    assert_eq!(why(TRUSTED, TRUSTED | EFFECTIVE_PARENT), Why::Signer);
    assert_eq!(
        why(TRUSTED | EFFECTIVE_PARENT, TRUSTED | EFFECTIVE_PARENT),
        Why::Signer
    );
    assert_eq!(why(SIGNED | ARGS, SIGNED | ARGS), Why::Parent);
    // A signer the event knows is not why.
    assert_eq!(
        why(TRUSTED | EFFECTIVE_PARENT, EFFECTIVE_PARENT),
        Why::EffectiveParent
    );
}

#[test]
fn a_parent_s_trust_is_judged_from_its_own_signer_or_left_open_with_the_cause() {
    let rules = elastic_about(
        CATEGORY,
        "  s1: {\"process.parent.code_signature.trusted\": [false]}\n  \
         s2: {\"process.parent.code_signature.exists\": [false]}\n  \
         condition: s1 or s2\n",
    );
    let child = signed_start(APPLE);
    assert_eq!(
        answered(&rules, &child),
        (Answer::NotJudged, Some(Why::Parent))
    );
    // A parent that was not found at all has a signer as little known as its program.
    let lost = with_parent(&child, Found::Nothing, None, None);
    assert_eq!(
        answered(&rules, &lost),
        (Answer::NotJudged, Some(Why::Parent))
    );
    let mut child = own_start(&child, &["tool"]);
    let unknown = (Answer::NotJudged, Some(Why::Signer));
    assert_eq!(answered(&rules, &child), unknown);
    for (signer, expected) in [
        (NOT_SIGNED, (Answer::Match, None)),
        (AD_HOC, (Answer::Match, None)),
        (APPLE, (Answer::No, None)),
        (TEAM, unknown),
    ] {
        child.parent_seen.as_mut().unwrap().signer = Some(parent_signer(signer));
        assert_eq!(answered(&rules, &child), expected, "{signer:?}");
    }
}

#[test]
fn an_exclusion_by_parent_team_distinguishes_no_team_from_an_unknown_signer() {
    let rules = elastic_about(
        CATEGORY,
        "  s1: {\"process.name|cased\": [\"tool\"]}\n  \
         s2: {\"process.parent.code_signature.team_id|cased\": [\"EXAMPLE123\"]}\n  \
         condition: s1 and not s2\n",
    );
    let mut child = signed_start(TEAM);
    assert_eq!(
        answered(&rules, &child),
        (Answer::NotJudged, Some(Why::Parent))
    );
    child = own_start(&child, &["tool"]);
    assert_eq!(
        answered(&rules, &child),
        (Answer::NotJudged, Some(Why::Signer))
    );
    for (signer, expected) in [
        (TEAM, Answer::No),
        ((Some("EXAMPLE456"), false, TEAM.2), Answer::Match),
        (NOT_SIGNED, Answer::Match),
    ] {
        child.parent_seen.as_mut().unwrap().signer = Some(parent_signer(signer));
        assert_eq!(answered(&rules, &child), (expected, None));
    }
}

#[test]
fn a_team_id_matches_on_starts_and_file_events_and_an_absent_one_does_not() {
    let detection =
        "  s1: {\"process.code_signature.team_id|cased\": [\"EXAMPLE123\"]}\n  condition: s1\n";
    let starts = elastic_about(CATEGORY, detection);
    let files = elastic_about(crate::sigma::FILE_CATEGORY, detection);
    let mut s = signed_start(TEAM);
    let mut f = signed_file("com.example.tool", TEAM);
    let check = |s: &ProcessStart, f: &FileEvent, expected| {
        assert_eq!(answered(&starts, s), expected);
        assert_eq!(answered(&files, f), expected);
    };
    check(&s, &f, (Answer::Match, None));
    s.team_id = None;
    f.team_id = None;
    check(&s, &f, (Answer::No, None));
}
