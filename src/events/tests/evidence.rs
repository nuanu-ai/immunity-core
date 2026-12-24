//! What a finding from a published rule keeps of the file events it rests on, and what a finding
//! over a file event is about.

use super::*;

/// The program, its signing id, its team id and whether it is a platform binary.
type Signed = (String, Option<String>, Option<String>, Option<bool>);

#[test]
fn a_finding_about_a_file_keeps_who_signed_the_program_that_wrote_it_as_the_line_gave_it() {
    // Two programs create the same file a published rule fires on, one signed by a team and one
    // of Apple's that names none: each is kept with its signing id, team id and platform flag.
    let dir = crate::common::Scratch::at(
        std::env::temp_dir().join(format!("immunity-events-signer-{}", std::process::id())),
    );
    let log = dir.join("root").join(LOG);
    std::fs::create_dir_all(&log).unwrap();
    let plist = dir.join("root").join(PLIST);
    std::fs::create_dir_all(plist.parent().unwrap()).unwrap();
    std::fs::write(&plist, "<plist/>").unwrap();
    std::fs::write(
        plist.with_file_name("ai.nuanu.immunity.core.event-filter.plist"),
        "<plist/>",
    )
    .unwrap();
    let by = |seq: u64, program: &str, signer: &str| {
        created(seq, "/Users/example/.helper").replace(
            r#"{"executable":{"path":"/usr/bin/curl"}}"#,
            &format!(
                r#"{{"executable":{{"path":"{program}"}},"audit_token":{{"pid":{seq},"pidversion":9}},"start_time":"2026-10-04T00:00:02.5Z",{signer},"codesigning_flags":570522385}}"#
            ),
        )
    };
    let lines = [
        by(
            1,
            "/Users/example/Downloads/curl",
            r#""signing_id":"com.example.helper","team_id":"EXAMPLE123","is_platform_binary":false"#,
        ),
        by(
            2,
            "/usr/bin/curl",
            r#""signing_id":"com.apple.curl","team_id":null,"is_platform_binary":true"#,
        ),
    ];
    std::fs::write(log.join("exec-20261004T00.jsonl"), lines.join("\n") + "\n").unwrap();
    let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
    let tx = conn.transaction().unwrap();
    crate::store::put_entity(&tx, "machine:mac").unwrap();
    read(
        &tx,
        "events-1",
        "machine:mac",
        &dir.join("root"),
        1_791_000_000,
        tidy_job(&dir.join("root")),
    )
    .unwrap();
    tx.commit().unwrap();
    let kept: Vec<Signed> = conn
        .prepare(
            "SELECT executable, signing_id, team_id, platform_binary FROM rule_file_evidence
             ORDER BY rowid",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    let signed = |program: &str, id: &str, team: Option<&str>, platform| {
        let team = team.map(str::to_string);
        (
            program.to_string(),
            Some(id.to_string()),
            team,
            Some(platform),
        )
    };
    assert_eq!(
        kept,
        [
            signed(
                "/Users/example/Downloads/curl",
                "com.example.helper",
                Some("EXAMPLE123"),
                false
            ),
            signed("/usr/bin/curl", "com.apple.curl", None, true),
        ]
    );
}

/// The line numbered `seq` of an app at `app`, a path, added to what opens at login.
fn added(seq: u64, app: &str) -> String {
    let samples = include_str!("../../../rules/immunity/launch_item_registered.fires.jsonl");
    let mut line: serde_json::Value =
        serde_json::from_str(samples.lines().next().unwrap()).unwrap();
    line["seq_num"] = json!(seq);
    line["event"]["btm_launch_item_add"]["item"]["item_url"] = json!(format!("file://{app}/"));
    format!("{line}\n")
}

const NOW: i64 = 1_791_090_000;

/// A store in `dir` of this Mac as `machine:mac`, in which `rules` read the log under `root`.
fn judged(dir: &Path, root: &Path, rules: &'static Rules) -> Connection {
    let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
    let mac =
        "INSERT INTO meta (key, value) VALUES ('machine', 'machine:mac'), ('machine_name', 'mac')";
    conn.execute_batch(mac).unwrap();
    let tx = conn.transaction().unwrap();
    crate::store::put_entity(&tx, "machine:mac").unwrap();
    read_with_budget(&tx, "r", "machine:mac", root, NOW, rules, u64::MAX, |_| {}).unwrap();
    tx.commit().unwrap();
    conn
}

#[test]
fn a_verdict_on_a_match_that_raised_nothing_is_about_the_item_added_and_on_any_other_file_the_mac()
{
    use crate::contract::v1;
    use prost::Message;
    let rule = |id: &str, service: &str| -> &'static str {
        let text = format!(
            "title: Invented {id}\nid: {id}\nstatus: test\nlevel: medium\nlogsource:\n    \
             product: macos\n    category: file_event\n{service}detection:\n    s:\n        \
             TargetFilename|startswith: '/'\n    condition: s\n"
        );
        Box::leak(text.into_boxed_str())
    };
    let item = rule(
        "00000000-0000-4000-8000-0000000000c1",
        "    service: btm_launch_item_add\n",
    );
    let file = rule("00000000-0000-4000-8000-0000000000c2", "");
    let files = [("item.yml", item), ("file.yml", file)];
    let rules: &'static Rules =
        Box::leak(Box::new(Rules::load_as(&crate::sigma::IMMUNITY, &files)));
    let root = installed("verdict-about-item");
    let text = added(1, "/Applications/One.app") + &created(1, "/Users/example/notes") + "\n";
    let name = "exec-20261004T000013-20261004T000000.jsonl";
    write_at(&root, name, &text, NOW - 100);

    // A rule that raises no finding keeps no item with its match.
    let mut r = Reader::at(&root, Left::default()).with_rules(rules);
    r.relist(NOW, u64::MAX, |_, _| {});
    let kept: Vec<_> = r.batch.matched.order.iter().map(|j| &j.item).collect();
    assert_eq!(kept, [&None, &None]);

    let dir = crate::common::Scratch::new("verdict-about-item-store");
    let conn = judged(&dir, &root, rules);
    let args = crate::verdict_command::VerdictArgs {
        store: dir.join("store.db"),
        form: crate::answer::Form::Proto,
        system_root: root.to_path_buf(),
    };
    let abouts: Vec<String> = (recorded_after(&conn, 0, 10).unwrap().iter())
        .map(|row| {
            assert_eq!(row.finding, None);
            let verdict = v1::Verdict {
                format: 1,
                store_id: crate::store::id(&conn).unwrap(),
                about: Some(v1::verdict::About::Match(v1::AboutMatch {
                    position: row.at.to_string(),
                    rule: row.rule.clone(),
                })),
                kind: v1::VerdictKind::Suspicious as i32,
                reason_text: "an invented reason".into(),
                case_text: "case-1".into(),
                severity: Some(v1::Level::High as i32),
                confidence: Some(v1::Level::Medium as i32),
                verdict_id: None,
                journal_seq: None,
            };
            let taken = crate::verdict_command::taken(&args, &verdict.encode_to_vec(), rules).ok();
            let recorded = taken.unwrap().recorded.unwrap();
            assert!(!recorded.event_gone);
            let id = recorded.finding.unwrap().id;
            conn.query_row("SELECT about FROM finding WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .unwrap()
        })
        .collect();
    assert_eq!(
        abouts,
        ["file:machine:mac//Applications/One.app", "machine:mac"].map(String::from)
    );
}

#[test]
fn a_sequence_whose_last_event_is_an_item_added_raises_a_finding_about_the_mac() {
    use crate::sequences::tests::{invented, rule_file};
    let rules = invented(&[
        rule_file("ri", &["f:notes", "f:One.app"], &["host.id"], "30s").replacen(
            r#"["create", "rename"]"#,
            r#"["create", "btm_launch_item_add"]"#,
            2,
        ),
    ]);
    let root = installed("sequence-ends-in-item");
    let item = added(1, "/Applications/One.app").replace(
        "2026-12-22T10:38:47.773132552Z",
        "2026-10-04T00:00:05.000003Z",
    );
    let text = created(1, "/Users/example/notes") + "\n" + &item;
    let name = "exec-20261004T000013-20261004T000000.jsonl";
    write_at(&root, name, &text, NOW - 100);
    let dir = crate::common::Scratch::new("sequence-ends-in-item-store");
    let conn = judged(&dir, &root, rules);
    let abouts: Vec<String> = conn
        .prepare("SELECT about FROM finding")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(abouts, ["machine:mac"]);
}
