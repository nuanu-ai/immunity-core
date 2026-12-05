//! Promises of `immunity findings --whole` and `--id`.

use super::*;
use std::io::Write;
use std::process::Stdio;

/// An invented estate with several findings of different kinds and states (open and seen).
fn estate_with_several_findings(tag: &str) -> Estate {
    let e = Estate::new(tag);
    e.put(&e.home().join(".zshrc"), "export A=1\n");
    e.put(
        &e.home().join("dev/shop/.git/HEAD"),
        "ref: refs/heads/main\n",
    );
    e.run();
    step_back(&e.store());
    e.put(&e.home().join(".zshrc"), "export A=2\n");
    e.put(
        &e.home().join("dev/shop/.vscode/tasks.json"),
        r#"{"version":"2.0.0","tasks":[{"label":"a","type":"shell","command":"echo 1","runOptions":{"runOn":"folderOpen"}}]}"#,
    );
    e.program("/usr/local/bin/helper");
    let (agent, _) = e.agent("helper");
    e.launch_item(&agent, "/usr/local/bin/helper");
    e.run();
    let zshrc_id = id_of(&e, "watched.shell-profile");
    let seen = e.immunity(&["finding", &zshrc_id, "seen", "--reason", "mine"]);
    assert!(seen.status.success());
    e
}

fn seen_id(list: &v1::Findings) -> String {
    list.findings
        .iter()
        .find_map(|f| {
            let r = f.finding.as_ref()?;
            (r.state == v1::FindingState::Seen as i32).then(|| r.id.clone())
        })
        .unwrap()
}

#[test]
fn every_finding_in_findings_whole_equals_immunity_finding_field_for_field() {
    let e = estate_with_several_findings("whole-eq");
    let out = e.immunity(&["findings", "--whole", "--proto"]);
    assert!(out.status.success());
    let list = v1::Findings::decode(out.stdout.as_slice()).unwrap();
    assert!(list.whole.len() >= 3, "{}", list.whole.len());
    for mut whole in list.whole {
        let id = whole.finding.as_ref().unwrap().id.clone();
        let single_out = e.immunity(&["finding", &id, "--proto"]);
        assert!(single_out.status.success(), "{id}");
        let mut single = v1::Finding::decode(single_out.stdout.as_slice()).unwrap();
        // Two separate invocations may cross a second boundary; every other field must match.
        assert_eq!(whole.answered_at, list.answered_at);
        whole.answered_at = 0;
        single.answered_at = 0;
        assert_eq!(whole, single, "{id}");
    }
}

#[test]
fn findings_whole_matches_the_list_in_order_and_without_whole_the_answer_is_unchanged() {
    let e = estate_with_several_findings("whole-order");
    let with_out = e.immunity(&["findings", "--whole", "--proto"]);
    let plain_out = e.immunity(&["findings", "--proto"]);
    assert!(with_out.status.success() && plain_out.status.success());
    let with = v1::Findings::decode(with_out.stdout.as_slice()).unwrap();
    let plain = v1::Findings::decode(plain_out.stdout.as_slice()).unwrap();
    let listed_ids: Vec<&str> = with
        .findings
        .iter()
        .map(|f| f.finding.as_ref().unwrap().id.as_str())
        .collect();
    let whole_ids: Vec<&str> = with
        .whole
        .iter()
        .map(|f| f.finding.as_ref().unwrap().id.as_str())
        .collect();
    assert_eq!(whole_ids, listed_ids);
    assert!(plain.whole.is_empty());
    assert_eq!(plain.findings, with.findings);
    // Without `--whole` or `--id`, `whole` is empty and nothing else changes.
    let expected_plain = v1::Findings {
        answered_at: plain.answered_at,
        whole: Vec::new(),
        ..with.clone()
    };
    assert_eq!(plain_out.stdout, expected_plain.encode_to_vec());
    // Text form with `--whole`: the list as today, then each finding as `immunity finding` prints it.
    let list_text = String::from_utf8(e.immunity(&["findings"]).stdout).unwrap();
    let whole_text = String::from_utf8(e.immunity(&["findings", "--whole"]).stdout).unwrap();
    assert!(whole_text.starts_with(&list_text), "{whole_text}");
    let open_id = id_of(&e, "autorun.folder-open");
    let closed_id = seen_id(&with);
    assert!(whole_text.contains(&e.text(&open_id)), "{whole_text}");
    assert!(!whole_text.contains(&closed_id), "{whole_text}");
    let all_whole_text =
        String::from_utf8(e.immunity(&["findings", "--all", "--whole"]).stdout).unwrap();
    assert!(
        all_whole_text.contains(&e.text(&closed_id)),
        "{all_whole_text}"
    );
}

#[test]
fn naming_ids_never_changes_the_findings_list() {
    let e = estate_with_several_findings("id-keeps-list");
    let plain =
        v1::Findings::decode(e.immunity(&["findings", "--proto"]).stdout.as_slice()).unwrap();
    let all_ids: Vec<&str> = plain
        .findings
        .iter()
        .map(|f| f.finding.as_ref().unwrap().id.as_str())
        .collect();
    assert!(all_ids.len() >= 3);
    let closed_id = seen_id(&plain);
    let open_id = id_of(&e, "autorun.folder-open");
    for args in [
        vec!["findings", "--id", &closed_id, "--proto"],
        vec!["findings", "--whole", "--id", &closed_id, "--proto"],
        vec!["findings", "--id", &open_id, "--proto"],
        vec![
            "findings",
            "--id",
            all_ids[all_ids.len() - 1],
            "--id",
            all_ids[0],
            "--proto",
        ],
    ] {
        let out = e.immunity(&args);
        assert!(out.status.success(), "{args:?}");
        let got = v1::Findings::decode(out.stdout.as_slice()).unwrap();
        assert_eq!(got.findings, plain.findings, "{args:?}");
    }
}

#[test]
fn naming_a_seen_finding_keeps_open_findings_in_the_headline_and_prints_it_whole() {
    let e = estate_with_several_findings("id-no-false-calm");
    let full =
        v1::Findings::decode(e.immunity(&["findings", "--proto"]).stdout.as_slice()).unwrap();
    let closed_id = seen_id(&full);
    let open_id = id_of(&e, "autorun.folder-open");
    let list_text = String::from_utf8(e.immunity(&["findings"]).stdout).unwrap();
    let seen_whole_text = e.text(&closed_id);
    let open_whole_text = e.text(&open_id);
    for args in [
        vec!["findings", "--id", &closed_id],
        vec!["findings", "--whole", "--id", &closed_id],
    ] {
        let out = e.immunity(&args);
        assert!(out.status.success(), "{args:?}");
        let text = String::from_utf8(out.stdout).unwrap();
        let headline = text.lines().next().unwrap_or("");
        assert!(
            headline.starts_with("✗ ") && headline.contains("open finding"),
            "{args:?}:\n{text}"
        );
        assert!(!text.contains("No open findings"), "{args:?}:\n{text}");
        assert!(text.starts_with(&list_text), "{args:?}:\n{text}");
        let after_list = &text[list_text.len()..];
        assert!(
            after_list.contains(&seen_whole_text),
            "{args:?}:\n{after_list}"
        );
        assert!(
            !after_list.contains(&open_whole_text),
            "{args:?}:\n{after_list}"
        );
    }
}

#[test]
fn whole_with_ids_holds_only_the_named_findings_in_list_order_equal_to_finding() {
    let e = estate_with_several_findings("id-whole");
    let before =
        v1::Findings::decode(e.immunity(&["findings", "--proto"]).stdout.as_slice()).unwrap();
    let store_id = before.store_id.clone().unwrap();
    let autorun_id = id_of(&e, "autorun.folder-open");
    // Record a suspicious verdict on `autorun.folder-open` so it refers to a `verdict.suspicious`
    // finding that will not be named in `--id`.
    let verdict = json!({
        "format": 1,
        "store_id": store_id,
        "finding": { "id": autorun_id },
        "kind": "suspicious",
        "severity": "high",
        "confidence": "medium",
        "reason_text": "invented: unexpected folder-open task",
        "case_text": "case-whole-id",
    });
    let mut child = Command::new(env!("CARGO_BIN_EXE_immunity"))
        .env("HOME", e.home())
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&e.0)
        .args(["verdict", "--json", "--store"])
        .arg(e.store())
        .arg("--system-root")
        .arg(e.system())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(verdict.to_string().as_bytes())
        .unwrap();
    let v_out = child.wait_with_output().unwrap();
    assert!(
        v_out.status.success(),
        "{}",
        String::from_utf8_lossy(&v_out.stderr)
    );

    let full =
        v1::Findings::decode(e.immunity(&["findings", "--proto"]).stdout.as_slice()).unwrap();
    let closed_id = seen_id(&full);
    let expected_order: Vec<String> = full
        .findings
        .iter()
        .map(|f| f.finding.as_ref().unwrap().id.clone())
        .filter(|id| *id == autorun_id || *id == closed_id)
        .collect();
    assert_eq!(expected_order.len(), 2);

    // Pass in reverse of list order, with one id repeated; omit the `verdict.suspicious` finding.
    let (rev_first, rev_second) = (&expected_order[1], &expected_order[0]);
    let by_id_out = e.immunity(&[
        "findings", "--id", rev_first, "--id", rev_second, "--id", rev_first, "--proto",
    ]);
    let with_whole_out = e.immunity(&[
        "findings", "--whole", "--id", rev_first, "--id", rev_second, "--id", rev_first, "--proto",
    ]);
    assert!(by_id_out.status.success() && with_whole_out.status.success());
    let mut by_id = v1::Findings::decode(by_id_out.stdout.as_slice()).unwrap();
    let mut with_whole = v1::Findings::decode(with_whole_out.stdout.as_slice()).unwrap();
    // `--id` without `--whole` means the same as with it.
    by_id.answered_at = 0;
    with_whole.answered_at = 0;
    for w in &mut by_id.whole {
        w.answered_at = 0;
    }
    for w in &mut with_whole.whole {
        w.answered_at = 0;
    }
    assert_eq!(by_id, with_whole);
    let whole_ids: Vec<String> = by_id
        .whole
        .iter()
        .map(|w| w.finding.as_ref().unwrap().id.clone())
        .collect();
    assert_eq!(whole_ids, expected_order);

    for whole in &by_id.whole {
        let id = &whole.finding.as_ref().unwrap().id;
        let single_out = e.immunity(&["finding", id, "--proto"]);
        assert!(single_out.status.success(), "{id}");
        let mut single = v1::Finding::decode(single_out.stdout.as_slice()).unwrap();
        single.answered_at = 0;
        assert_eq!(whole, &single, "{id}");
        if id == &autorun_id {
            let ref_in_whole = whole
                .verdicts
                .as_ref()
                .and_then(|v| v.verdict_finding.as_ref());
            let ref_in_single = single
                .verdicts
                .as_ref()
                .and_then(|v| v.verdict_finding.as_ref());
            assert!(ref_in_whole.is_some(), "expected verdict_finding reference");
            assert_eq!(ref_in_whole, ref_in_single);
        }
    }
}

#[test]
fn an_unknown_id_refuses_findings_with_only_the_failure_message() {
    let e = estate_with_several_findings("id-unknown");
    let known_id = id_of(&e, "autorun.folder-open");
    for bad in ["f0000000000", "not-an-id"] {
        let one_proto = e.immunity(&["finding", bad, "--proto"]);
        assert_eq!(one_proto.status.code(), Some(2), "{bad}");
        let fo = v1::Failure::decode(one_proto.stdout.as_slice()).unwrap();
        let one_json = e.immunity(&["finding", bad, "--json"]);
        assert_eq!(one_json.status.code(), Some(2), "{bad}");
        let vo: Value = serde_json::from_slice(&one_json.stdout).unwrap();

        for extra in [&[][..], &["--whole"][..]] {
            let mut proto_args = vec!["findings"];
            proto_args.extend_from_slice(extra);
            proto_args.extend(["--id", &known_id, "--id", bad, "--proto"]);
            let refused_proto = e.immunity(&proto_args);
            assert_eq!(refused_proto.status.code(), Some(2), "{proto_args:?}");
            assert!(refused_proto.stderr.is_empty(), "{proto_args:?}");
            let fl = v1::Failure::decode(refused_proto.stdout.as_slice()).unwrap();
            assert_eq!(fl.errors, fo.errors, "{proto_args:?}");
            // Exact bytes of `Failure` alone: an answer followed by a failure would carry extra
            // tags that `Failure::decode` skips and would fail this equality.
            assert_eq!(
                refused_proto.stdout,
                fl.encode_to_vec(),
                "extra bytes beside Failure for {proto_args:?}"
            );

            let mut json_args = vec!["findings"];
            json_args.extend_from_slice(extra);
            json_args.extend(["--id", &known_id, "--id", bad, "--json"]);
            let refused_json = e.immunity(&json_args);
            assert_eq!(refused_json.status.code(), Some(2), "{json_args:?}");
            assert!(refused_json.stderr.is_empty(), "{json_args:?}");
            // `serde_json::from_slice` rejects a second JSON document after the first.
            let vl: Value = serde_json::from_slice(&refused_json.stdout).unwrap();
            assert!(
                vl.get("format").is_none()
                    && vl.get("findings").is_none()
                    && vl.get("whole").is_none(),
                "{vl}"
            );
            assert_eq!(vl["errors"], vo["errors"], "{json_args:?}");

            let mut text_args = vec!["findings"];
            text_args.extend_from_slice(extra);
            text_args.extend(["--id", &known_id, "--id", bad]);
            let refused_text = e.immunity(&text_args);
            assert_eq!(refused_text.status.code(), Some(2), "{text_args:?}");
            assert!(
                refused_text.stdout.is_empty(),
                "unexpected stdout on refusal for {text_args:?}: {}",
                String::from_utf8_lossy(&refused_text.stdout)
            );
            assert!(!refused_text.stderr.is_empty(), "{text_args:?}");
        }
    }
}

#[test]
fn reading_findings_whole_and_one_finding_leaves_the_store_unchanged() {
    let e = estate_with_several_findings("whole-readonly");
    let store = e.store();
    let id = id_of(&e, "autorun.folder-open");
    let snapshot = || -> Vec<Option<Vec<u8>>> {
        let mut s = store.as_os_str().to_owned();
        let wal = {
            let mut w = s.clone();
            w.push("-wal");
            PathBuf::from(w)
        };
        let shm = {
            s.push("-shm");
            PathBuf::from(s)
        };
        [store.clone(), wal, shm]
            .into_iter()
            .map(|p| std::fs::read(p).ok())
            .collect()
    };
    let before = snapshot();
    assert!(e.immunity(&["finding", &id, "--proto"]).status.success());
    assert_eq!(snapshot(), before, "immunity finding wrote to the store");
    assert!(
        e.immunity(&["findings", "--whole", "--proto"])
            .status
            .success()
    );
    assert_eq!(
        snapshot(),
        before,
        "immunity findings --whole wrote to the store"
    );
}
