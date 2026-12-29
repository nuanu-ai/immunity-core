use super::*;

/// One rule of Elastic's, about file events, that fires on a writer not signed or not trusted.
fn untrusted() -> &'static Rules {
    let text = format!(
        "title: Invented untrusted\nid: 00000000-0000-4000-8000-000000000002\nstatus: test\n\
         level: high\nlogsource: {{\"product\": \"macos\", \"category\": \"file_event\"}}\n\
         detection:\n  s1: {{\"process.code_signature.trusted\": [false]}}\n  \
         s2: {{\"process.code_signature.exists\": [false]}}\n  condition: \"s1 or s2\"\n{}",
        crate::sigma::testing::record_of(&ELASTIC, "\"high\"", "")
    );
    Box::leak(Box::new(Rules::load_as(
        &ELASTIC,
        &[("untrusted.yml", Box::leak(text.into_boxed_str()))],
    )))
}

#[test]
fn a_file_event_whose_writer_s_trust_is_not_known_is_counted_as_not_judged_for_its_signer() {
    // A team's signature, whose chain the log does not give: the rule that reads `trusted` could
    // match it, so the event is not judged and counted in the answer's JSON under its reason, never
    // quiet.
    let rules = untrusted();
    let (dir, root) = installed_root("signer-not-known");
    let signed = r#""signing_id":"com.example.tool""#;
    let team = created("kept").replace(signed, &format!(r#"{signed},"team_id":"EXAMPLE123""#));
    let name = "exec-20261004T000013-20261004T000000.jsonl";
    log_file(&root, name, &(git(1, "kept") + &team), 300);
    let store = dir.join("store.db");
    let mut conn = crate::store::open_or_make(&store).unwrap();
    let tx = conn.transaction().unwrap();
    crate::store::put_entity(&tx, "machine:mac").unwrap();
    let mut r = events::Reader::load(&tx, &root).unwrap().with_rules(rules);
    r.by_evaluator(EVALUATOR);
    r.relist(NOW, u64::MAX, |_, _| {});
    r.write(&tx, "events-1", "machine:mac", NOW, true)
        .unwrap()
        .unwrap();
    tx.commit().unwrap();
    drop(conn);
    let a = serde_json::to_value(ask(rules, &store, &root, None)).unwrap();
    assert_eq!(a["matches"], serde_json::json!([]), "{a:#}");
    assert_eq!(
        a["evaluated"]["not_judged_by_reason"],
        serde_json::json!([{"reason": "signer_not_known", "count": 1}])
    );
    assert_ne!(a["collector"]["state"], "running");
    let _ = std::fs::remove_dir_all(&dir);
}
