use super::*;
use crate::events::{Arrival, Arrivals, Files, Level, RUNNING, Series, Tally};
use crate::sigma::{ELASTIC, Rules};

#[test]
fn the_baseline_of_a_reading_begins_at_its_first_reading_that_read_something() {
    // A reading that read nothing has no baseline yet; one that read part of what it looks
    // at, or all of it, has one from then.
    let dir = crate::common::Scratch::new("status-first-read");
    let mut conn = store::open_or_make(&dir.join("store.db")).unwrap();
    let tx = conn.transaction().unwrap();
    store::put_entity(&tx, "machine:mac").unwrap();
    let put = |run: &str, kind: &str, completeness: &str| {
        let r = store::Reading {
            reader: watched::READER,
            scope: "machine:mac",
            kind,
            run_id: run,
            at: 1,
            observed_at: 1,
        };
        let (reason, gap) = match completeness {
            "full" => (None, store::Gap::default()),
            _ => (Some("not read"), store::Gap::of(store::Cause::Failed)),
        };
        tx.execute(
            "INSERT OR IGNORE INTO coverage_kind (name) VALUES (?1)",
            [kind],
        )
        .unwrap();
        store::put_coverage(&tx, &r, completeness, reason, &gap).unwrap();
    };
    put("run-1", "a", "none");
    put("run-2", "a", "partial");
    put("run-3", "a", "full");
    put("run-1", "b", "none");
    put("run-2", "b", "partial");
    put("run-1", "c", "none");
    let first = first_readings(&tx).unwrap();
    let of = |kind: &str| first.get(&("machine:mac".to_string(), kind.to_string()));
    assert_eq!(of("a").map(String::as_str), Some("run-2"));
    assert_eq!(of("b").map(String::as_str), Some("run-2"));
    assert_eq!(of("c"), None);
}

/// A rule of Elastic's set as the translation writes one, about `category`.
fn rule(id: &str, category: &str, detection: &str) -> &'static str {
    let text = format!(
        "title: Invented {id}\nid: {id}\nstatus: test\nlevel: high\n\
         logsource: {{\"product\": \"macos\", \"category\": \"{category}\"}}\n\
         detection:\n{detection}{}",
        crate::sigma::testing::record_of(&ELASTIC, "\"high\"", "")
    );
    Box::leak(text.into_boxed_str())
}

/// What the lines say: everything arrives but the signer, which is as `signature` says, in
/// a program start and in a file event alike.
fn signature(signature: Arrival) -> Arrivals {
    let on = Arrival::Kept(Some(1_791_072_002));
    Arrivals::from([on, on, signature, on, signature])
}

fn running(arrivals: Arrivals) -> Level {
    Level {
        state: RUNNING.to_string(),
        read_at: 0,
        stored: (RUNNING.to_string(), 0),
        written: None,
        said_by: None,
        said: None,
        reason: None,
        version: None,
        since_check: Tally::default(),
        last_day: Tally::default(),
        matches_last_day: BTreeMap::new(),
        matches_last_week: BTreeMap::new(),
        starts_by_hour: Series::default(),
        starts_by_minute: Series::default(),
        files: Files {
            collected: true,
            ..Files::default()
        },
        arrivals,
        cap: None,
    }
}

#[test]
fn a_rule_that_reads_what_does_not_arrive_is_named_with_which_and_never_counted_as_watching() {
    // No false calm: a rule watches only while lines give values for what it reads. While
    // the latest lines lack it, carry it empty, or no line was read, the rule is not among
    // those watching and is named with which of the three and what does not arrive.
    let rules = Rules::load_as(
        &ELASTIC,
        &[
            (
                "signer.yml",
                rule(
                    "00000000-0000-4000-8000-000000000001",
                    "file_event",
                    "  s1: {\"process.code_signature.signing_id|cased\": [\"com.example\"]}\n  condition: s1\n",
                ),
            ),
            (
                "start.yml",
                rule(
                    "00000000-0000-4000-8000-000000000002",
                    "process_creation",
                    "  s1: {\"process.name|cased\": [\"curl\"]}\n  condition: s1\n",
                ),
            ),
        ],
    );
    for (arrivals, reason) in [
        (signature(Arrival::NotKept), "collector_does_not_keep"),
        (signature(Arrival::Kept(None)), "kept_never_filled"),
        (signature(Arrival::NoLonger(1)), "no_longer_arriving"),
        (signature(Arrival::Unknown), "not_yet_known"),
        (Arrivals::default(), "not_yet_known"),
    ] {
        let r = serde_json::to_value(rules_now_of(&rules, Some(&running(arrivals)))).unwrap();
        assert_eq!(
            (&r["watching_rules"], &r["watching_file_rules"]),
            (&json!(1), &json!(0)),
            "{r}"
        );
        let named = &r["not_watching"][0];
        assert_eq!(
            (
                &named["rule"]["id_text"],
                &named["rule"]["level"],
                &named["rule"]["source"],
                &named["reason"],
                &named["not_arriving"]
            ),
            (
                &json!("00000000-0000-4000-8000-000000000001"),
                &json!("high"),
                &json!("elastic"),
                &json!(reason),
                &json!(["signature"])
            ),
            "{r}"
        );
        assert_eq!(r["not_watching"].as_array().map(Vec::len), Some(1));
    }
    // Lines that lack it say most: an earlier collector, whatever the other kind says.
    let mixed = Arrivals::from([
        Arrival::Kept(Some(1)),
        Arrival::Kept(Some(1)),
        Arrival::Kept(Some(1)),
        Arrival::Kept(Some(1)),
        Arrival::NotKept,
    ]);
    let r = serde_json::to_value(rules_now_of(&rules, Some(&running(mixed)))).unwrap();
    assert_eq!(r["not_watching"][0]["reason"], "collector_does_not_keep");
    let now = running(signature(Arrival::Kept(Some(1_791_072_003))));
    let r = serde_json::to_value(rules_now_of(&rules, Some(&now))).unwrap();
    assert_eq!(
        (
            &r["watching_rules"],
            &r["watching_file_rules"],
            &r["not_watching"]
        ),
        (&json!(2), &json!(1), &json!([])),
        "{r}"
    );
    // Not running: nothing watches and nothing is named for what the collector keeps.
    let silent = Level {
        state: crate::events::SILENT.to_string(),
        ..running(Arrivals::default())
    };
    let r = serde_json::to_value(rules_now_of(&rules, Some(&silent))).unwrap();
    assert_eq!(
        (&r["watching_rules"], &r["not_watching"]),
        (&json!(0), &json!([]))
    );
}

#[test]
fn grouped_count_counts_each_group_once_for_both_total_and_urgent_counts() {
    // One group of 17, a single finding, one vulnerable package in 7 projects, and a core
    // finding with the response layer's finding about it: 1 + 1 + 7 + 2 = 11 beside 27
    // findings; the same rule holds for urgent items.
    let make = |id: &str, rule: &str, about: &str, checkout: Option<&str>, urgent: bool| {
        let (severity, confidence) = if urgent {
            ("high", "high")
        } else {
            ("medium", "low")
        };
        findings::Item {
            id: id.into(),
            kind: watched::HOOK,
            rule: rule.into(),
            technique: None,
            severity: Some(severity),
            confidence: Some(confidence),
            state: "open".into(),
            change: Some("new".into()),
            first_seen: Some(1),
            last_seen: Some(1),
            first_seen_run: "run-1".into(),
            last_seen_run: "run-1".into(),
            checkout: checkout.map(str::to_string),
            project_gone_at: None,
            words: findings::rules()[0].words,
            value: None,
            place: None,
            thing: None,
            about: about.into(),
            answer: None,
            verdicts: None,
            subject: None,
        }
    };
    let mut items: Vec<findings::Item> = (0..17)
        .map(|k| {
            let path = format!("file:machine:mac/dev/shop/.husky/_/h{k}");
            make(
                &format!("h{k}"),
                "watched.git-hook",
                &path,
                Some("checkout:machine:mac/dev/shop"),
                false,
            )
        })
        .collect();
    items.push(make(
        "prep",
        "autorun.package-install",
        "file:machine:mac/dev/shop/package.json#/scripts/prepare",
        Some("dev/shop"),
        false,
    ));
    for k in 0..7 {
        let pkg = format!("component:checkout:machine:mac/dev/p{k}/npm/left-pad");
        items.push(make(
            &format!("pkg{k}"),
            findings::EXPLOITED_VULNERABILITY,
            &pkg,
            None,
            true,
        ));
    }
    items.push(make(
        "core",
        "sigma:95361ce5-c891-4b0a-87ca-e24607884a96",
        "machine:mac",
        None,
        true,
    ));
    items.push(make(
        "verdict",
        crate::verdict::RULE,
        "machine:mac",
        None,
        true,
    ));
    assert_eq!(items.len(), 27);
    assert_eq!(grouped_count(items.iter()), 11);
    assert_eq!(grouped_count(items.iter().filter(|i| i.urgent())), 9);
    // Urgent findings sharing one group count as one urgent group too.
    let urgent_group: Vec<findings::Item> = (0..3)
        .map(|k| {
            let path = format!("file:machine:mac/dev/shop/.husky/_/uh{k}");
            make(
                &format!("uh{k}"),
                "watched.git-hook",
                &path,
                Some("checkout:machine:mac/dev/shop"),
                true,
            )
        })
        .collect();
    assert_eq!(grouped_count(urgent_group.iter()), 1);
    assert_eq!(grouped_count(urgent_group.iter().filter(|i| i.urgent())), 1);
}

#[test]
fn a_feed_is_said_matched_when_some_kind_of_lockfile_of_its_ecosystem_is_read() {
    // Every feed of this build has a reader; the rule for one without is held on
    // `vulnerabilities::matched_of`.
    let state = |feed| crate::osv::State {
        feed,
        latest: None,
        good_at: None,
        changed_at: None,
        records: 0,
        malicious: 0,
        withdrawn: 0,
        counts: None,
    };
    let matched: Vec<(&str, bool)> = (crate::osv::FEEDS.iter())
        .map(|f| (f.ecosystem, feed_message(&state(f), "r1").matched))
        .collect();
    assert_eq!(
        matched,
        [("crates.io", true), ("npm", true), ("PyPI", true)]
    );
}

#[test]
fn state_and_message_derive_needs_answered_and_evidence_from_one_findings_load() {
    let dir = crate::common::Scratch::new("status-one-load");
    let store = dir.join("store.db");
    let mut conn = store::open_or_make(&store).unwrap();
    let now = 1_900_000_000;
    let tx = conn.transaction().unwrap();
    let comp = "component:checkout:machine:mac/dev/app/npm/left-pad";
    for id in [
        "machine:mac",
        "file:machine:mac/.zshrc",
        "file:machine:mac/.bashrc",
        "file:machine:mac/.zprofile",
        comp,
    ] {
        store::put_entity(&tx, id).unwrap();
    }
    tx.execute(
        "INSERT INTO finding (id, rule, about, occurrence, state, change, first_seen_at,
             first_seen_run, last_seen_at, last_seen_run, answered_at, via)
         VALUES ('f-open', 'watched.shell-profile', 'file:machine:mac/.zshrc', 1, 'open', 'changed', ?1, 'run-1', ?1, 'run-1', NULL, NULL),
                ('f-pkg', 'lockfiles.vulnerable', ?2, 1, 'open', NULL, ?1, 'run-1', ?1, 'run-1', NULL, NULL),
                ('f-ans-b', 'watched.shell-profile', 'file:machine:mac/.bashrc', 1, 'seen', 'changed', ?1, 'run-1', ?1, 'run-1', ?1, 'command'),
                ('f-ans-a', 'watched.shell-profile', 'file:machine:mac/.zprofile', 1, 'seen', 'changed', ?1, 'run-1', ?1, 'run-1', ?1, 'agent')",
        rusqlite::params![now, comp],
    )
    .unwrap();
    let entries = serde_json::json!([{
        "affected": true,
        "version": "1.2.3",
        "at": "package-lock.json:10",
        "from": "registry"
    }])
    .to_string();
    tx.execute(
        "INSERT INTO advisory (source, id, modified, kind, summary, severity, cvss, aliases,
             cwe_ids, first_run, first_seen_at, written_run, written_at)
         VALUES ('osv-npm', 'GHSA-1', '2026-01-01', 'vulnerability', 'invented', 'HIGH',
                 '[]', '[]', '[]', 'run-1', ?1, 'run-1', ?1)",
        rusqlite::params![now],
    )
    .unwrap();
    tx.execute(
        "INSERT INTO vulnerability_answer (checkout, ecosystem, package, source, advisory,
             modified, answer, reason, detail, entries, fixed, read_at, since_run, since_at,
             run_id, at)
         VALUES ('checkout:machine:mac/dev/app', 'npm', 'left-pad', 'osv-npm', 'GHSA-1',
                 '2026-01-01', 'affected', '', '', ?1, '[\"1.2.4\"]', ?2, 'run-1', ?2, 'run-1', ?2)",
        rusqlite::params![entries, now],
    )
    .unwrap();
    store::journal_note(&tx, now, "run-1", "run_finished", "").unwrap();
    tx.commit().unwrap();

    let st = state(&conn, &dir, now).unwrap();
    let open_ids: Vec<&str> = st.needs.items.iter().map(|i| i.id.as_str()).collect();
    let expected_open: Vec<String> = findings::needs(&conn, now)
        .unwrap()
        .items
        .into_iter()
        .map(|i| i.id)
        .collect();
    assert_eq!(open_ids, expected_open);
    let answered_ids: Vec<&str> = st.answered.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(answered_ids, ["f-ans-a", "f-ans-b"]);
    let expected_answered: Vec<String> = findings::answered(&conn, now)
        .unwrap()
        .into_iter()
        .map(|i| i.id)
        .collect();
    assert_eq!(answered_ids, expected_answered);

    let msg = message(Some(&conn), Some(&st), false, &store, now).unwrap();
    let look = msg.needs_a_look.as_ref().unwrap();
    assert_eq!(look.total, 2);
    let pkg = look
        .items
        .iter()
        .find(|f| {
            f.finding
                .as_ref()
                .and_then(|l| l.finding.as_ref())
                .map(|r| r.id.as_str())
                == Some("f-pkg")
        })
        .unwrap();
    assert!(matches!(
        pkg.evidence.as_ref().and_then(|e| e.body.as_ref()),
        Some(crate::contract::v1::evidence::Body::VulnerablePackage(p))
            if p.package_text.as_deref() == Some("left-pad")
    ));
    let outside = msg.answered_outside_app.as_ref().unwrap();
    assert_eq!(outside.total, 2);
}
