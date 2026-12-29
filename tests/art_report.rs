//! Offline lab reports over invented evidence. No collector or simulation runs.
mod common;
#[path = "../examples/art_report/report.rs"]
mod report;

use common::Scratch;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;

fn save(path: &Path, data: &Value) {
    fs::write(path, serde_json::to_vec(data).unwrap()).unwrap();
}

fn lab(tag: &str) -> Scratch {
    let root = Scratch::new(tag);
    let dir = root.join("stages/one");
    fs::create_dir_all(dir.join("log")).unwrap();
    fs::create_dir_all(dir.join("trials/a")).unwrap();
    fs::write(
        dir.join("trials.tsv"),
        "test\tvariant\texit\tpath\nA\tchange\t0\ta\n",
    )
    .unwrap();
    save(
        &root.join("plan"),
        &json!([{"check":"A","atomic_guid":"guid-a","stages":["one"]}]),
    );
    let mut log = String::new();
    let mut append = |entry: Value| {
        let at = format!("run-hour-1-{}", log.len());
        log.push_str(&entry.to_string());
        log.push('\n');
        at
    };
    let marker = |kind: &str| {
        json!({"time":"2026-01-01T00:00:00Z","event":{"exec":{
        "target":{"executable":{"path":"/bin/echo"}},"args":["/bin/echo",format!("IMMUNE_VM_{kind}=a")]}}})
    };
    let start = json!({"event":{"exec":{"target":{"audit_token":{"pid":17,"pidversion":19}}}}});
    let outside = append(start.clone());
    append(marker("BEGIN"));
    let helper = append(start);
    let action = append(
        json!({"process":{"audit_token":{"pid":42,"pidversion":53}},"event":{"rename":{"destination":"/example/policy"}}}),
    );
    append(marker("END"));
    fs::write(dir.join("log/exec-run-hour.jsonl"), log).unwrap();
    let event = json!({"program_start":{"process":{"pid":17,"pid_version":19}}});
    let finding = json!({"rule":"sigma:helper","id":"f1","urgent":true});
    save(
        &dir.join("matches.json"),
        &json!({
            "format":1,"store_id":"lab","after":null,"more":false,
            "collector":{"state":"running","file_events_collected":true},
            "evaluated":{"state":"current","not_judged":1},
            "matches":[
                {"position":outside,"rule":{"name":"sigma:other"},"event":event,"raised":"below_high"},
                {"position":helper,"rule":{"name":"sigma:helper","level":"high"},"event":event,"raised":"finding","findings":[finding]},
                {"position":action,"rule":{"name":"elastic:policy","level":"medium"},"event":{"file_event":{"instigator":{"pid":42,"pid_version":53},"path_text":"/example/policy"}},"raised":"below_high"}
            ],
            "not_judged":[{"position":helper,"rule":{"name":"elastic:parent","level":"high"},"reason":"parent_not_known","event":event}]
        }),
    );
    save(
        &dir.join("findings.json"),
        &json!({"format":1,"store_id":"lab","findings":[{"finding":finding}]}),
    );
    root
}

fn draft(root: &Path) -> Value {
    report::run(root, &root.join("plan"), None).unwrap()
}

fn finish(root: &Path, review: &Value) -> Result<Value, Box<dyn std::error::Error>> {
    save(&root.join("review"), review);
    report::run(root, &root.join("plan"), Some(&root.join("review")))
}

fn reviewed(root: &Path) -> Value {
    let mut review = draft(root);
    review[0]["effect"] = json!("confirmed");
    review[0]["evidence_text"] = json!("Checked the saved policy copy.");
    review
}

#[test]
fn helper_urgency_and_an_unknown_parent_do_not_promote_a_file_match() {
    let root = lab("art-roles");
    let mut review = reviewed(&root);
    let c = &mut review[0]["candidates"];
    assert_eq!(c.as_array().unwrap().len(), 3);
    assert_eq!(c[1]["facts"]["reason"], "parent_not_known");
    assert_eq!(c[2]["facts"]["rule"], "elastic:policy");
    c[0]["role"] = json!("helper");
    c[1]["role"] = json!("action");
    c[2]["role"] = json!("action");
    let answer = finish(&root, &review).unwrap();
    let counts = &answer["atomic"]["confirmed"];
    assert_eq!(counts["with_helper_finding"], 1);
    assert_eq!(counts["with_unjudged_action"], 1);
    assert_eq!(counts["with_high_or_critical_unjudged_action"], 1);
    assert_eq!(answer["stages"]["one"]["evaluated"]["not_judged"], 1);
    assert_eq!(counts["action_matches_without_action_finding"], 1);
    assert_eq!(counts["urgent_action_findings"], 0);
    assert_eq!(counts["action_findings"], 0);
    review[0]["candidates"][2]["role"] = json!("background");
    assert_eq!(
        finish(&root, &review).unwrap()["atomic"]["confirmed"]["unresolved"],
        1
    );
    review[0]["candidates"][1]["role"] = json!("background");
    assert_eq!(
        finish(&root, &review).unwrap()["atomic"]["confirmed"]["helper_only"],
        1
    );
}

#[test]
fn blocked_checks_controls_and_missing_windows_have_separate_counts() {
    let root = lab("art-control");
    save(
        &root.join("plan"),
        &json!([
            {"check":"A","atomic_guid":"","stages":["one"]},
            {"check":"B","atomic_guid":"guid-b","stages":[]},
            {"check":"C","atomic_guid":"guid-c","stages":[]}
        ]),
    );
    let mut review = reviewed(&root);
    review[0]["candidates"][0]["role"] = json!("action");
    review[1]["effect"] = json!("blocked");
    review[1]["evidence_text"] = json!("denied");
    review[2]["effect"] = json!("reported");
    review[2]["evidence_text"] = json!("boot record");
    let answer = finish(&root, &review).unwrap();
    assert_eq!(answer["controls"]["confirmed"]["urgent_action_findings"], 1);
    assert_eq!(answer["atomic"]["planned"], 2);
    assert_eq!(answer["atomic"]["confirmed"]["checks"], 0);
    assert_eq!(answer["atomic"]["blocked"], 1);
    assert_eq!(answer["atomic"]["reported"]["no_window"], 1);
}

#[test]
fn a_state_change_needs_a_new_finding_and_a_verified_reading() {
    let root = lab("art-state");
    let trial = root.join("stages/one/trials/a");
    let mut snap = json!({"format":1,"store_id":"lab","findings":[{"finding":{"id":"old","rule":"watched.autostart"}}]});
    save(&trial.join("before.json"), &snap);
    snap["findings"]
        .as_array_mut()
        .unwrap()
        .push(json!({"finding":{"id":"new","rule":"watched.autostart","urgent":false}}));
    save(&trial.join("at-effect.json"), &snap);
    let mut review = reviewed(&root);
    assert_eq!(review[0]["candidates"].as_array().unwrap().len(), 4);
    assert_eq!(review[0]["candidates"][3]["facts"]["finding"], "new");
    review[0]["candidates"][3]["role"] = json!("action");
    assert!(finish(&root, &review).is_err());
    review[0]["state_read"] = json!(true);
    assert_eq!(
        finish(&root, &review).unwrap()["atomic"]["confirmed"]["action_findings"],
        1
    );
}

#[test]
fn review_cannot_rewrite_evidence_or_count_an_unverified_exit() {
    let root = lab("art-integrity");
    let mut review = draft(&root);
    assert!(finish(&root, &review).is_err());
    review[0]["effect"] = json!("confirmed");
    assert!(finish(&root, &review).is_err());
    review[0]["evidence_text"] = json!("snapshot");
    review[0]["candidates"][0]["facts"]["urgent"] = json!(false);
    assert!(finish(&root, &review).is_err());
    assert!(finish(&root, &json!([])).is_err());
}

#[test]
fn partial_queues_missing_markers_and_wrong_offsets_fail_the_report() {
    let root = lab("art-positions");
    let dir = root.join("stages/one");
    let path = dir.join("matches.json");
    let queue: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let rejected = || assert!(report::run(&root, &root.join("plan"), None).is_err());
    draft(&root);
    for (key, value) in [
        ("more", json!(true)),
        ("after", json!("cursor")),
        ("store_id", json!("elsewhere")),
        ("evaluated", json!({"state":"behind","not_judged":1})),
        ("not_judged", json!([])),
        ("not_judged", Value::Null),
    ] {
        let mut bad = queue.clone();
        bad[key] = value;
        save(&path, &bad);
        rejected();
    }
    let mut bad = queue.clone();
    bad["matches"][0]["position"] = json!("run-hour-1-1");
    save(&path, &bad);
    rejected();
    save(&path, &queue);
    let file = dir.join("log/exec-run-hour.jsonl");
    let log = fs::read_to_string(&file).unwrap();
    fs::write(file, log.replace("END=a", "END=b")).unwrap();
    rejected();
}

#[test]
fn a_stage_is_read_only_when_its_list_and_counts_of_events_not_judged_agree() {
    let root = lab("art-counts");
    let path = root.join("stages/one/matches.json");
    let queue: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    // The list, the count beside it and the counts by reason, each left out when `None`: how many
    // events not judged the report offers, or `None` when it refuses the stage.
    let read = |list: Option<Value>, count: Option<Value>, by_reason: Option<Value>| {
        let mut queue = queue.clone();
        queue.as_object_mut().unwrap().remove("not_judged");
        queue["evaluated"] = json!({"state":"current"});
        if let Some(list) = list {
            queue["not_judged"] = list;
        }
        let said = [("not_judged", count), ("not_judged_by_reason", by_reason)];
        for (name, value) in said {
            if let Some(value) = value {
                queue["evaluated"][name] = value;
            }
        }
        save(&path, &queue);
        let review = report::run(&root, &root.join("plan"), None).ok()?;
        let offered = review[0]["candidates"].as_array().unwrap().iter();
        Some(
            offered
                .filter(|c| c["facts"]["kind"] == "not_judged")
                .count(),
        )
    };
    let (none, one) = (json!([]), queue["not_judged"].clone());
    let by = |n: u64| Some(json!([{"reason":"parent_not_known","count":n}]));
    // An older build's stage.
    assert_eq!(read(Some(one.clone()), Some(json!(1)), None), Some(1));
    assert_eq!(read(Some(none.clone()), None, None), Some(0));
    // A newer build's that counts none.
    assert_eq!(read(None, None, Some(none.clone())), Some(0));
    for (list, count, by_reason) in [
        (None, None, None),
        (None, Some(json!(0)), None),
        (None, None, by(1)),
        (None, None, Some(json!([{"reason":"parent_not_known"}]))),
        (None, None, Some(json!(0))),
        (None, Some(json!(1)), Some(none.clone())),
        (Some(none.clone()), Some(json!("1")), None),
        (Some(none.clone()), Some(Value::Null), None),
        (Some(none.clone()), Some(json!(1)), None),
        (Some(one.clone()), None, None),
        (Some(none), None, by(1)),
        (Some(one), Some(json!(1)), by(2)),
    ] {
        let said = format!("{list:?} {count:?} {by_reason:?}");
        assert_eq!(read(list, count, by_reason), None, "{said}");
    }
}

#[test]
fn a_retry_keeps_both_attempts_and_only_scores_the_planned_last_one() {
    let root = lab("art-retry");
    let stage = root.join("stages/two");
    fs::create_dir_all(stage.join("log")).unwrap();
    save(
        &root.join("plan"),
        &json!([{"check":"A","atomic_guid":"guid-a","stages":["one","two"]}]),
    );
    fs::copy(root.join("stages/one/trials.tsv"), stage.join("trials.tsv")).unwrap();
    save(
        &stage.join("findings.json"),
        &json!({"format":1,"store_id":"retry","findings":[]}),
    );
    save(
        &stage.join("matches.json"),
        &json!({
            "format":1,"store_id":"retry","more":false,"after":null,"matches":[],"not_judged":[],
            "collector":{"state":"running","file_events_collected":true},"evaluated":{"state":"current"}
        }),
    );
    let first = fs::read_to_string(root.join("stages/one/log/exec-run-hour.jsonl")).unwrap();
    let log = stage.join("log/exec-run-hour.jsonl");
    fs::write(&log, &first).unwrap();
    assert!(report::run(&root, &root.join("plan"), None).is_err());
    fs::write(&log, format!("{first}{first}")).unwrap();
    let review = reviewed(&root);
    assert_eq!(review[0]["case"]["attempts"].as_array().unwrap().len(), 2);
    let answer = finish(&root, &review).unwrap();
    assert_eq!(answer["atomic"]["confirmed"]["checks"], 1);
    assert_eq!(answer["atomic"]["confirmed"]["no_signal_observed"], 1);
}
