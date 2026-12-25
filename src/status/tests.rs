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
    for id in ["machine:mac", "machine:other"] {
        store::put_entity(&tx, id).unwrap();
    }
    let put = |run: &str, scope: &str, kind: &str, completeness: &str| {
        let r = store::Reading {
            reader: crate::integrity::READER,
            scope,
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
    let (mac, other) = ("machine:mac", "machine:other");
    put("run-1", mac, "a", "none");
    put("run-2", mac, "a", "partial");
    put("run-3", mac, "a", "full");
    put("run-1", mac, "b", "none");
    put("run-2", mac, "b", "partial");
    put("run-1", mac, "c", "none");
    // The next scope begins at a kind before the last one of this scope, and after it.
    put("run-4", other, "a", "full");
    put("run-5", other, "d", "full");
    let first = first_readings(&tx).unwrap();
    let of = |scope: &str, kind: &str| {
        let run = first.get(&(scope.to_string(), kind.to_string()));
        run.map(String::as_str)
    };
    assert_eq!(of(mac, "a"), Some("run-2"));
    assert_eq!(of(mac, "b"), Some("run-2"));
    assert_eq!(of(mac, "c"), None);
    assert_eq!(of(other, "a"), Some("run-4"));
    assert_eq!(of(other, "d"), Some("run-5"));
}

#[test]
fn components_of_every_reader_that_finds_them_are_counted_once_each_while_they_are_there() {
    let dir = crate::common::Scratch::new("status-components");
    let mut conn = store::open_or_make(&dir.join("store.db")).unwrap();
    let tx = conn.transaction().unwrap();
    store::put_entity(&tx, "machine:mac").unwrap();
    let put = |layer: &str, reader: &str, name: &str, predicate: &str| {
        let id = format!("component:machine:mac/{name}");
        store::put_entity(&tx, &id).unwrap();
        tx.execute(
            "INSERT INTO assertion (layer, subject, predicate, object, reader, scope, kind,
                                    source_ref, basis, observed_at, run_id, retracted_at)
             VALUES (?1, ?2, ?3, 'machine:mac', ?4, 'machine:mac', ?5, 's', 'observed', 1,
                     'run-1', CASE ?1 WHEN 'retracted' THEN 2 END)",
            params![layer, id, predicate, reader, crate::checkouts::KIND],
        )
        .unwrap();
    };
    for reader in [
        crate::lockfiles::READER,
        crate::brew::READER,
        servers::READER,
        crate::integrity::READER,
    ] {
        put("live", reader, reader, "part_of");
    }
    // The same one again, one that went, and a fact that makes nothing a component.
    put("live", crate::lockfiles::READER, "brew", "part_of");
    put("retracted", crate::brew::READER, "gone", "part_of");
    put("live", crate::brew::READER, "elsewhere", "located_on");
    let t = totals(&tx, "run-1", &[], &[]).unwrap();
    assert_eq!(t.components, 4);
}

#[test]
fn a_machine_a_check_read_nothing_of_is_counted_unread_and_a_project_is_not_a_machine() {
    let dir = crate::common::Scratch::new("status-machines-unread");
    let mut conn = store::open_or_make(&dir.join("store.db")).unwrap();
    let tx = conn.transaction().unwrap();
    for (scope, kind, completeness) in [
        ("machine:unread", "containers", "none"),
        ("machine:read", "containers", "none"),
        ("machine:read", "system packages", "full"),
        ("checkout:machine:read/work", "containers", "none"),
        ("trust:machine:read/admin", "containers", "none"),
    ] {
        store::put_entity(&tx, scope).unwrap();
        let r = store::Reading {
            reader: servers::READER,
            scope,
            kind,
            run_id: "run-1",
            at: 1,
            observed_at: 1,
        };
        let (reason, gap) = match completeness {
            "full" => (None, store::Gap::default()),
            _ => (Some("not read"), store::Gap::of(store::Cause::Failed)),
        };
        store::put_coverage(&tx, &r, completeness, reason, &gap).unwrap();
    }
    let t = totals(&tx, "run-1", &[], &[]).unwrap();
    assert_eq!(t.machines_unread, 1);
}

#[test]
fn a_changed_file_is_listed_with_the_kind_it_was_last_watched_as_though_it_is_gone_since() {
    let dir = crate::common::Scratch::new("status-change-kinds");
    let store = dir.join("store.db");
    let mut conn = store::open_or_make(&store).unwrap();
    let now = 1_900_000_000;
    let tx = conn.transaction().unwrap();
    store::put_entity(&tx, "machine:mac").unwrap();
    let r = store::Reading {
        reader: watched::READER,
        scope: "machine:mac",
        kind: watched::AUTOSTART_KIND,
        run_id: "run-1",
        at: now,
        observed_at: now,
    };
    store::put_coverage(&tx, &r, "full", None, &store::Gap::default()).unwrap();
    // One more than the list shows, each watched as two kinds in turn and then no more.
    for i in 0..=CHANGES_SHOWN {
        let file = format!("file:machine:mac/changed-{i:02}");
        store::put_entity(&tx, &file).unwrap();
        for kind in [watched::PROFILE, watched::AUTOSTART] {
            tx.execute(
                "INSERT INTO assertion (layer, subject, predicate, object, reader, scope, kind,
                                        source_ref, basis, observed_at, run_id, retracted_at)
                 VALUES ('retracted', ?1, 'watched_as', ?2, ?3, 'machine:mac', ?4, 's',
                         'observed', ?5, 'run-1', ?5)",
                params![file, kind, watched::READER, watched::AUTOSTART_KIND, now],
            )
            .unwrap();
        }
        tx.execute(
            "INSERT INTO journal (at, run_id, entry, reader, scope, kind, subject, predicate,
                                  old_value, new_value)
             VALUES (?1, 'run-1', 'changed', ?2, ?3, ?4, ?3, 'has_content', 'a', 'b')",
            params![now, watched::READER, file, watched::CONTENT],
        )
        .unwrap();
    }
    store::journal_note(&tx, now, "run-1", "run_started", "").unwrap();
    store::journal_note(&tx, now, "run-1", "run_finished", "").unwrap();
    tx.commit().unwrap();

    let st = state(&conn, &dir, &dir, now).unwrap();
    let msg = message(Some(&conn), Some(&st), false, &store, now).unwrap();
    let w = msg.watched.unwrap();
    assert_eq!(w.changes_total as usize, CHANGES_SHOWN + 1);
    assert_eq!(w.changes.len(), CHANGES_SHOWN);
    assert!(w.changes[0].path_text.ends_with("changed-50"));
    for c in &w.changes {
        assert_eq!(c.kind, watched::AUTOSTART, "{}", c.path_text);
    }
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
        events_by_hour: Series::default(),
        events_by_minute: Series::default(),
        files: Files::with_collected(true),
        arrivals,
        cap: None,
        silent_after: crate::events::SILENT_AFTER,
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
    // finding with the responder's finding about it: 1 + 1 + 7 + 2 = 11 beside 27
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
            tool: None,
            words: findings::rules()[0].words.clone(),
            value: None,
            place: None,
            thing: None,
            about: about.into(),
            answer: None,
            verdicts: None,
            subject: None,
            file_kinds: 0,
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
fn by_rule_counts_a_rule_whose_findings_titles_differ_under_that_rules_own_general_title() {
    let make = |id: &str, rule: &str, words: findings::Words| findings::Item {
        id: id.into(),
        kind: crate::verdict::KIND,
        rule: rule.into(),
        technique: None,
        severity: Some("high"),
        confidence: Some("high"),
        state: "open".into(),
        change: None,
        first_seen: Some(1),
        last_seen: Some(1),
        first_seen_run: "run-1".into(),
        last_seen_run: "run-1".into(),
        checkout: None,
        project_gone_at: None,
        tool: None,
        words,
        value: None,
        place: None,
        thing: None,
        about: format!("about:{id}"),
        answer: None,
        verdicts: None,
        subject: None,
        file_kinds: 0,
    };
    let same = vec![
        make("v1", crate::verdict::RULE, crate::verdict::WORDS_EVENT_GONE),
        make("v2", crate::verdict::RULE, crate::verdict::WORDS_EVENT_GONE),
    ];
    let counts = by_rule(&same);
    assert_eq!(counts.len(), 1);
    assert_eq!(
        counts[0].short_title,
        crate::verdict::WORDS_EVENT_GONE.short.as_ref()
    );

    let mixed = vec![
        make("v1", crate::verdict::RULE, crate::verdict::WORDS_EVENT_GONE),
        make("v2", crate::verdict::RULE, crate::verdict::WORDS),
    ];
    let counts = by_rule(&mixed);
    assert_eq!(counts.len(), 1);
    assert_eq!(counts[0].short_title, crate::verdict::WORDS.short.as_ref());

    // A rule of the core's own with a finding of a place that could not be read is counted
    // under its own short title, never under the responder's.
    let own = &findings::rules()[0];
    let unread = vec![
        make("f1", own.id, own.words.clone()),
        make("f2", own.id, findings::not_read_words(own.kind, 86_400)),
    ];
    let counts = by_rule(&unread);
    assert_eq!(counts.len(), 1);
    assert_eq!(counts[0].short_title, own.words.short.as_ref());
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
        [
            ("crates.io", true),
            ("npm", true),
            ("PyPI", true),
            ("Go", true)
        ]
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

    let st = state(&conn, &dir, &dir, now).unwrap();
    let open_ids: Vec<&str> = st.needs.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(open_ids, ["f-pkg", "f-open"]);
    let answered_ids: Vec<&str> = st.answered.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(answered_ids, ["f-ans-b", "f-ans-a"]);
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

#[test]
fn an_unfinished_check_takes_stopped_in_only_from_its_own_unlocked_and_readable_stage_file() {
    use crate::contract::v1::CheckStage as S;
    let dir = crate::common::Scratch::new("status-stopped-in");
    let store = dir.join("store.db");
    let conn = store::open_or_make(&store).unwrap();
    let now = 1_800_000_200;
    store::journal_note(&conn, now - 100, "run-2", "run_started", "").unwrap();
    let feeds = dir.join(crate::osv::FOLDER);
    std::fs::create_dir_all(&feeds).unwrap();

    let status_last = || {
        let st = state(&conn, &dir, &dir, now).unwrap();
        let mut m = message(Some(&conn), Some(&st), false, &store, now).unwrap();
        stopped_in(&mut m, &dir);
        m.last_run.unwrap()
    };

    // While another handle holds the lock on `run-2`'s stage file, no stage is read.
    let mut held = crate::osv::lock_check(&dir, "run-2").unwrap();
    held.stage(S::Downloading, now - 90);
    held.stage(S::Packages, now - 80);
    let locked = status_last();
    assert_eq!((locked.stopped_in, locked.stopped_in_since), (None, None));

    // Once unlocked, `stopped_in` and `stopped_in_since` are taken from `run-2`'s file.
    held.release_for_test();
    let unlocked = status_last();
    assert_eq!(unlocked.stopped_in, Some(S::Packages as i32));
    assert_eq!(unlocked.stopped_in_since, Some(now - 80));

    // Empty, cut, unknown, or unspecified stage files give no stage.
    let file = feeds.join("check-run-2.lock");
    for bad in [
        "",
        "1800000120",
        "1800000120\nCHECK_STAGE_",
        "1800000120\nCHECK_STAGE_NO_SUCH",
        "1800000120\nCHECK_STAGE_UNSPECIFIED",
    ] {
        std::fs::write(&file, bad).unwrap();
        let m = status_last();
        assert_eq!((m.stopped_in, m.stopped_in_since), (None, None), "{bad:?}");
    }

    // A stage file of another run is never read for `run-2`.
    std::fs::remove_file(&file).unwrap();
    std::fs::write(
        feeds.join("check-run-1.lock"),
        format!("{}\nCHECK_STAGE_EVENTS", now - 50),
    )
    .unwrap();
    let other = status_last();
    assert_eq!((other.stopped_in, other.stopped_in_since), (None, None));
}

#[test]
fn a_finished_check_a_running_check_and_last_finished_run_never_carry_stopped_in() {
    use crate::contract::v1::CheckStage as S;
    let dir = crate::common::Scratch::new("status-stopped-guards");
    let store = dir.join("store.db");
    let conn = store::open_or_make(&store).unwrap();
    let now = 1_800_000_500;
    let feeds = dir.join(crate::osv::FOLDER);
    std::fs::create_dir_all(&feeds).unwrap();

    // Finished check with a leftover stage file gets neither field.
    store::journal_note(&conn, now - 400, "run-1", "run_started", "").unwrap();
    store::journal_note(&conn, now - 300, "run-1", "run_finished", "").unwrap();
    std::fs::write(
        feeds.join("check-run-1.lock"),
        format!("{}\nCHECK_STAGE_SAVING", now - 310),
    )
    .unwrap();
    let read = |running: bool| {
        let st = state(&conn, &dir, &dir, now).unwrap();
        let mut m = message(Some(&conn), Some(&st), running, &store, now).unwrap();
        stopped_in(&mut m, &dir);
        m
    };
    let fin = read(false);
    let last = fin.last_run.as_ref().unwrap();
    assert_eq!((last.stopped_in, last.stopped_in_since), (None, None));
    let prev = fin
        .last_finished_run
        .as_ref()
        .unwrap()
        .check
        .as_ref()
        .unwrap();
    assert_eq!((prev.stopped_in, prev.stopped_in_since), (None, None));

    // Second check started, unfinished: while running, both are absent.
    store::journal_note(&conn, now - 200, "run-2", "run_started", "").unwrap();
    std::fs::write(
        feeds.join("check-run-2.lock"),
        format!("{}\nCHECK_STAGE_LOCKFILES", now - 120),
    )
    .unwrap();
    let running = read(true);
    assert!(running.running);
    let last = running.last_run.as_ref().unwrap();
    assert_eq!((last.stopped_in, last.stopped_in_since), (None, None));

    // Once not running, `last_run` carries both and `last_finished_run.check` still has neither.
    let stopped = read(false);
    let last = stopped.last_run.as_ref().unwrap();
    assert_eq!(last.stopped_in, Some(S::Lockfiles as i32));
    assert_eq!(last.stopped_in_since, Some(now - 120));
    let prev = stopped
        .last_finished_run
        .as_ref()
        .unwrap()
        .check
        .as_ref()
        .unwrap();
    assert_eq!((prev.stopped_in, prev.stopped_in_since), (None, None));
}

#[test]
fn a_check_that_committed_its_end_between_the_store_read_and_the_lock_look_is_answered_as_finished_with_no_stopped_in()
 {
    use crate::contract::v1::CheckStage as S;
    let dir = crate::common::Scratch::new("status-finish-race");
    let store = dir.join("store.db");
    let conn = store::open_or_make(&store).unwrap();
    let now = 1_800_000_800;
    std::fs::create_dir_all(dir.join(crate::osv::FOLDER)).unwrap();

    // Before any run starts, `status_answer` sees no run and is not running.
    let empty = crate::status_answer(&store, store.parent().unwrap(), now).unwrap();
    assert!(!empty.running);
    assert!(empty.last_run.is_none());

    // `run-1` started and holds its stage lock in `Saving`.
    store::journal_note(&conn, now - 60, "run-1", "run_started", "").unwrap();
    let mut held = Some(crate::osv::lock_check(&dir, "run-1").unwrap());
    for stage in [
        S::Downloading,
        S::Packages,
        S::Projects,
        S::Lockfiles,
        S::Places,
        S::Software,
        S::Events,
        S::Saving,
    ] {
        held.as_mut().unwrap().stage(stage, now - 5);
    }

    // The look before the read sees `run-1` hold its lock. Between the first read transaction's
    // look at the store and its look at the lock, `run-1` commits `run_finished` and drops its
    // lock. The first read sees it unfinished with a free lock; the second read in a fresh
    // transaction sees the finish.
    let mut calls = 0;
    let raced = crate::status_answer_with(&store, store.parent().unwrap(), now, |id| {
        calls += 1;
        if calls == 2 {
            store::journal_note(&conn, now - 1, "run-1", "run_finished", "").unwrap();
            held.take().unwrap().release_for_test();
        }
        crate::osv::check_in_progress(&dir, id)
    })
    .unwrap();
    assert_eq!(calls, 3);
    assert!(!raced.running);
    let last = raced.last_run.as_ref().unwrap();
    assert_eq!(last.id, "run-1");
    assert_eq!(last.finished_at, Some(now - 1));
    assert_eq!((last.stopped_in, last.stopped_in_since), (None, None));
    assert_eq!(
        (raced.check_stage, raced.check_stage_started_at),
        (None, None)
    );

    // A check already finished takes one read.
    let mut calls = 0;
    let finished = crate::status_answer_with(&store, store.parent().unwrap(), now, |id| {
        calls += 1;
        crate::osv::check_in_progress(&dir, id)
    })
    .unwrap();
    assert_eq!(calls, 1);
    assert!(!finished.running);
    assert_eq!(
        finished.last_run.as_ref().unwrap().finished_at,
        Some(now - 1)
    );

    // A check still running takes one read, its lock looked at before it and in it, and reports
    // its stage, with no `stopped_in`.
    store::journal_note(&conn, now, "run-2", "run_started", "").unwrap();
    let mut held2 = crate::osv::lock_check(&dir, "run-2").unwrap();
    held2.stage(S::Downloading, now);
    let mut calls = 0;
    let running = crate::status_answer_with(&store, store.parent().unwrap(), now, |id| {
        calls += 1;
        crate::osv::check_in_progress(&dir, id)
    })
    .unwrap();
    assert_eq!(calls, 2);
    assert!(running.running);
    assert_eq!(running.check_stage, Some(S::Downloading as i32));
    assert_eq!(running.check_stage_started_at, Some(now));
    let last = running.last_run.as_ref().unwrap();
    assert_eq!(
        (last.finished_at, last.stopped_in, last.stopped_in_since),
        (None, None, None)
    );

    // Once its lock is gone without a finish, `status_answer` sees it unfinished with `stopped_in`.
    held2.release_for_test();
    let stopped = crate::status_answer(&store, store.parent().unwrap(), now).unwrap();
    assert!(!stopped.running);
    let last = stopped.last_run.as_ref().unwrap();
    assert_eq!(last.finished_at, None);
    assert_eq!(last.stopped_in, Some(S::Downloading as i32));
    assert_eq!(last.stopped_in_since, Some(now));
}

#[test]
fn a_check_that_started_and_finished_while_a_dead_one_was_looked_at_is_answered_as_finished() {
    use crate::contract::v1::CheckStage as S;
    let dir = crate::common::Scratch::new("status-two-checks-race");
    let store = dir.join("store.db");
    let conn = store::open_or_make(&store).unwrap();
    let now = 1_800_000_800;
    std::fs::create_dir_all(dir.join(crate::osv::FOLDER)).unwrap();
    // `run-1` died in `Lockfiles`: started, no finish, its lock free.
    store::journal_note(&conn, now - 60, "run-1", "run_started", "").unwrap();
    let mut died = crate::osv::lock_check(&dir, "run-1").unwrap();
    for stage in [S::Downloading, S::Packages, S::Projects, S::Lockfiles] {
        died.stage(stage, now - 50);
    }
    died.release_for_test();

    // After the first look `run-2` starts, and it commits its end and frees its lock between the
    // second read of the store and the look at its lock. Only a read begun after that look may
    // say where it stopped, and that read sees it finished.
    let mut held = None;
    let mut calls = 0;
    let answer = crate::status_answer_with(&store, store.parent().unwrap(), now, |id| {
        calls += 1;
        match calls {
            1 => {
                store::journal_note(&conn, now - 10, "run-2", "run_started", "").unwrap();
                let mut check = crate::osv::lock_check(&dir, "run-2").unwrap();
                check.stage(S::Downloading, now - 5);
                held = Some(check);
            }
            2 => {
                store::journal_note(&conn, now - 1, "run-2", "run_finished", "").unwrap();
                held.take().unwrap().release_for_test();
            }
            _ => {}
        }
        crate::osv::check_in_progress(&dir, id)
    })
    .unwrap();
    assert_eq!(calls, 3);
    let last = answer.last_run.as_ref().unwrap();
    assert_eq!(
        (last.id.as_str(), last.finished_at),
        ("run-2", Some(now - 1))
    );
    assert_eq!((last.stopped_in, last.stopped_in_since), (None, None));
    assert!(!answer.running);
}

#[test]
fn a_further_look_that_fails_leaves_the_answer_of_the_read_before_it() {
    use crate::contract::v1::CheckStage as S;
    let dir = crate::common::Scratch::new("status-second-look-fails");
    let store = dir.join("store.db");
    let conn = store::open_or_make(&store).unwrap();
    let now = 1_800_000_800;
    std::fs::create_dir_all(dir.join(crate::osv::FOLDER)).unwrap();
    store::journal_note(&conn, now - 60, "run-1", "run_started", "").unwrap();
    let mut held = Some(crate::osv::lock_check(&dir, "run-1").unwrap());
    for stage in [S::Downloading, S::Packages, S::Projects, S::Lockfiles] {
        held.as_mut().unwrap().stage(stage, now - 50);
    }

    // `run-1` runs at the look before the first read and dies before the look in it, so a
    // further read is made, and its look fails.
    let mut calls = 0;
    let answer = crate::status_answer_with(&store, store.parent().unwrap(), now, |id| {
        calls += 1;
        match calls {
            1 => crate::osv::check_in_progress(&dir, id),
            2 => {
                held.take().unwrap().release_for_test();
                crate::osv::check_in_progress(&dir, id)
            }
            _ => Err(std::io::Error::other("the lock file was replaced")),
        }
    })
    .unwrap();
    assert_eq!(calls, 3);
    let last = answer.last_run.as_ref().unwrap();
    assert_eq!((last.id.as_str(), last.finished_at), ("run-1", None));
    // What only the further read may say is not said.
    assert_eq!((last.stopped_in, last.stopped_in_since), (None, None));

    // A first look that fails is the failure it was.
    let failed = crate::status_answer_with(&store, store.parent().unwrap(), now, |_| {
        Err(std::io::Error::other("no"))
    });
    assert!(failed.is_err());
}

#[test]
fn no_reader_for_and_lacks_count_each_latest_lack_once_excluding_gone_entities() {
    let dir = crate::common::Scratch::new("status-lacks-once");
    let mut conn = store::open_or_make(&dir.join("store.db")).unwrap();
    let now = 1_900_000_000;
    let tx = conn.transaction().unwrap();
    for id in [
        "machine:mac",
        "checkout:machine:mac/a",
        "checkout:machine:mac/b",
        "checkout:machine:mac/gone",
    ] {
        store::put_entity(&tx, id).unwrap();
    }
    tx.execute(
        "INSERT INTO assertion (layer, subject, predicate, object, reader, scope, kind,
                                source_ref, basis, observed_at, run_id, retracted_at)
         VALUES ('live', 'checkout:machine:mac/a', 'located_on', 'machine:mac',
                 'checkouts', 'machine:mac', 'checkouts under the home folder',
                 's', 'observed', ?1, 'run-1', NULL),
                ('live', 'checkout:machine:mac/b', 'located_on', 'machine:mac',
                 'checkouts', 'machine:mac', 'checkouts under the home folder',
                 's', 'observed', ?1, 'run-1', NULL),
                ('retracted', 'checkout:machine:mac/gone', 'located_on', 'machine:mac',
                 'checkouts', 'machine:mac', 'checkouts under the home folder',
                 's', 'observed', ?1, 'run-1', ?1)",
        [now],
    )
    .unwrap();
    let put = |scope, lacks: &[(&'static str, Option<&str>)]| {
        let r = store::Reading {
            reader: crate::lockfiles::READER,
            scope,
            kind: crate::lockfiles::KIND,
            run_id: "run-1",
            at: now,
            observed_at: now,
        };
        let mut gap = store::Gap::of(store::Cause::NoReader);
        gap.lacks = lacks.iter().map(|(w, n)| store::Lack::new(w, *n)).collect();
        store::put_coverage(&tx, &r, "partial", Some("no reader"), &gap).unwrap();
    };
    put(
        "checkout:machine:mac/a",
        &[("lockfile format", Some("bun.lockb")), ("plain lack", None)],
    );
    put(
        "checkout:machine:mac/b",
        &[("lockfile format", Some("bun.lockb"))],
    );
    put(
        "checkout:machine:mac/gone",
        &[("lockfile format", Some("gone.lock"))],
    );
    store::journal_note(&tx, now, "run-1", "run_started", "").unwrap();
    store::journal_note(&tx, now + 1, "run-1", "run_finished", "").unwrap();
    tx.commit().unwrap();

    let st = super::state(&conn, &dir, &dir, now + 2).unwrap();
    let items: Vec<(&str, Option<&str>, i64)> = st
        .summary
        .as_ref()
        .unwrap()
        .no_reader_for
        .iter()
        .map(|r| (r.what.as_str(), r.name.as_deref(), r.places))
        .collect();
    assert_eq!(
        items,
        [
            ("lockfile format", Some("bun.lockb"), 2),
            ("plain lack", None, 1),
        ]
    );
    let not_understood = st
        .not_covered
        .iter()
        .find(|u| u.cause.id == crate::covered::NOT_UNDERSTOOD.id)
        .unwrap();
    assert_eq!(not_understood.count, 2);
}

#[test]
fn a_rule_for_a_rare_file_kind_watches_only_when_that_kind_is_collected() {
    // A rule reading `deleteextattr` or `gatekeeper_user_override` watches only when that exact
    // kind is collected, never merely because `create` and `rename` are collected.
    let make_rule = |id: &str, kind: &str| -> &'static str {
        let rec = crate::sigma::testing::record_of(&ELASTIC, "\"high\"", "").replace(
            "\"kinds\": [\"create\", \"rename\"]",
            &format!("\"kinds\": [\"{kind}\"]"),
        );
        let text = format!(
            "title: Invented {id}\nid: {id}\nstatus: test\nlevel: high\n\
             logsource: {{\"product\": \"macos\", \"category\": \"file_event\"}}\n\
             detection:\n  s1: {{\"file.path|cased\": [\"/Users/example/a\"]}}\n  condition: s1\n{rec}"
        );
        Box::leak(text.into_boxed_str())
    };
    let rules = Rules::load_as(
        &ELASTIC,
        &[
            (
                "create.yml",
                make_rule("00000000-0000-4000-8000-000000000021", "create"),
            ),
            (
                "del.yml",
                make_rule("00000000-0000-4000-8000-000000000022", "deleteextattr"),
            ),
            (
                "gk.yml",
                make_rule(
                    "00000000-0000-4000-8000-000000000023",
                    "gatekeeper_user_override",
                ),
            ),
        ],
    );
    let level_with = |collected: [bool; 6]| -> Level {
        let mut l = running(signature(Arrival::Kept(Some(1))));
        l.files.collected = collected[0] && collected[1];
        l.files.kinds = std::array::from_fn(|k| crate::events::KindCollected {
            collected: collected.get(k) == Some(&true),
            why: (collected.get(k) == Some(&false))
                .then(|| crate::events::KIND_NOT_COLLECTED.to_string()),
        });
        l
    };

    // Earlier collector (`create`, `rename` only): create watches, both rare rules do not.
    let r = rules_now_of(
        &rules,
        Some(&level_with([true, true, false, false, true, true])),
    );
    assert_eq!(r.watching_file_rules, Some(1));
    let unwatched: Vec<(&str, i32)> = r
        .not_watching
        .iter()
        .map(|n| (n.rule.as_ref().unwrap().id_text.as_str(), n.reason))
        .collect();
    assert_eq!(
        unwatched,
        vec![
            (
                "00000000-0000-4000-8000-000000000022",
                crate::contract::v1::NotWatchingReason::FileEventsNotCollected as i32
            ),
            (
                "00000000-0000-4000-8000-000000000023",
                crate::contract::v1::NotWatchingReason::FileEventsNotCollected as i32
            ),
        ]
    );

    // macOS without gatekeeper_user_override: create and deleteextattr watch, override does not.
    let r = rules_now_of(
        &rules,
        Some(&level_with([true, true, true, false, true, true])),
    );
    assert_eq!(r.watching_file_rules, Some(2));
    assert_eq!(r.not_watching.len(), 1);
    assert_eq!(
        r.not_watching[0].rule.as_ref().unwrap().id_text,
        "00000000-0000-4000-8000-000000000023"
    );
    assert_eq!(
        r.not_watching[0].reason,
        crate::contract::v1::NotWatchingReason::FileEventsNotCollected as i32
    );

    // Full collector: all three watch.
    let r = rules_now_of(&rules, Some(&level_with([true; 6])));
    assert_eq!(r.watching_file_rules, Some(3));
    assert!(r.not_watching.is_empty());
}

#[test]
fn without_gatekeeper_override_the_gatekeeper_rule_is_not_watching_with_its_reason_and_the_mac_stays_watched()
 {
    use crate::contract::v1;
    use crate::events::{FILE_KINDS, KindCollected};

    let now = 1_791_090_000;
    let dir = crate::common::Scratch::new("no-gk-status");
    let store = dir.join("store.db");
    let mut conn = store::open_or_make(&store).unwrap();
    let tx = conn.transaction().unwrap();
    store::put_entity(&tx, "machine:mac").unwrap();
    store::journal_note(&tx, now - 10, "run-1", "run_started", "").unwrap();
    let put = |reader: &str, kind: &str| {
        tx.execute(
            "INSERT OR IGNORE INTO coverage_kind (name) VALUES (?1)",
            [kind],
        )
        .unwrap();
        let r = store::Reading {
            run_id: "run-1",
            reader,
            scope: "machine:mac",
            kind,
            at: now - 5,
            observed_at: now - 5,
        };
        store::put_coverage(&tx, &r, "full", None, &store::Gap::default()).unwrap();
    };
    put(crate::watched::READER, crate::watched::HOOK);
    put(crate::events::READER, crate::events::KIND);
    put(crate::events::READER, crate::events::KIND_FILES);
    tx.execute(
        "INSERT INTO event_level (id, read_at, state, written, removed_seq) VALUES (1, ?1, ?2, ?1, 0)",
        rusqlite::params![now - 5, RUNNING],
    )
    .unwrap();
    for (i, kind) in FILE_KINDS.iter().enumerate() {
        let collected = i != 3;
        let why = (!collected).then_some(crate::events::KIND_NOT_COLLECTED);
        tx.execute(
            "INSERT INTO event_files (kind, collected, why, last_seq) VALUES (?1, ?2, ?3, NULL)",
            rusqlite::params![kind, i64::from(collected), why],
        )
        .unwrap();
    }
    for (kind, keep) in [
        ("program_start", "identity"),
        ("program_start", "script"),
        ("program_start", "signature"),
        ("file_event", "identity"),
        ("file_event", "signature"),
    ] {
        tx.execute(
            "INSERT INTO event_arrival (kind, keep, kept, filled, stopped, quiet, quiet_from) \
             VALUES (?1, ?2, 1, ?3, NULL, 0, 0)",
            rusqlite::params![kind, keep, now - 5],
        )
        .unwrap();
    }
    store::journal_note(&tx, now - 2, "run-1", "run_finished", "").unwrap();
    tx.commit().unwrap();

    let root = dir.join("root");
    crate::events::installed_lists(&root, now);
    std::fs::write(
        root.join(crate::events::COLLECTS),
        br#"["/usr/bin/eslogger","exec","create","rename","deleteextattr","btm_launch_item_add","openssh_login"]"#,
    )
    .unwrap();
    let st = state(&conn, &dir, &root, now).unwrap();
    let msg = message(Some(&conn), Some(&st), false, &store, now).unwrap();
    assert_eq!(
        msg.this_mac.as_ref().unwrap().state,
        v1::ThisMacState::Watched as i32
    );
    let limit = msg
        .not_covered
        .iter()
        .find(|u| u.id == crate::covered::FILE_KINDS_NOT_COLLECTED.id)
        .expect("file-event-kinds-not-seen limit expected");
    assert!(!limit.fault);
    assert!(
        limit
            .examples
            .iter()
            .any(|e| e.name_text == "gatekeeper_user_override")
    );

    let r = msg.rules.as_ref().unwrap();
    assert_eq!(r.file_events_collected, Some(true));
    assert_eq!(r.not_watching.len(), 1);
    assert_eq!(
        r.not_watching[0].rule.as_ref().unwrap().id_text,
        "8154d01d-04d1-4695-bcbb-95a1bb606355"
    );
    assert_eq!(
        r.not_watching[0].reason,
        v1::NotWatchingReason::FileEventsNotCollected as i32
    );

    assert_eq!(crate::text::file_rules_not_collected(r), 1);
    let reported = msg
        .event_level
        .as_ref()
        .unwrap()
        .file_events
        .as_ref()
        .unwrap();
    assert!(!reported.kinds.contains(&FILE_KINDS[3].to_string()));
    assert_eq!(reported.kinds.len(), crate::events::CONNECTION_AT - 1);
    assert_eq!(reported.kinds_not_collected.len(), 1);
    assert_eq!(reported.kinds_not_collected[0].kind, FILE_KINDS[3]);

    // Compare the rules affected when neither optional kind is available.
    let mut earlier = running(Arrivals::from([Arrival::Kept(Some(now)); 5]));
    earlier.read_at = now;
    earlier.stored = (RUNNING.to_string(), now);
    earlier.files.collected = true;
    earlier.files.kinds = std::array::from_fn(|i| KindCollected {
        collected: i < 2,
        why: (i >= 2).then(|| crate::events::KIND_NOT_COLLECTED.to_string()),
    });
    let r_earlier = rules_now_of(Rules::shipped(), Some(&earlier));
    assert!(r_earlier.not_watching.len() > 1);
    assert_eq!(
        crate::text::file_rules_not_collected(&r_earlier),
        r_earlier.not_watching.len() as u64
    );
    assert!(r_earlier.watching_file_rules < r.watching_file_rules);

    let mut full = earlier;
    full.files.kinds = std::array::from_fn(|_| KindCollected {
        collected: true,
        why: None,
    });
    let r_full = rules_now_of(Rules::shipped(), Some(&full));
    assert!(r_full.not_watching.is_empty());
    assert_eq!(crate::text::file_rules_not_collected(&r_full), 0);
    assert_eq!(
        r_full.watching_file_rules.unwrap(),
        r.watching_file_rules.unwrap() + 1
    );
}

#[test]
fn check_note_says_the_store_is_held_only_between_taking_it_and_the_end_and_reads_old_notes_by_the_old_rule()
 {
    use crate::contract::v1::CheckStage as S;
    let dir = crate::common::Scratch::new("status-check-note");
    let store = dir.join("store.db");
    let conn = store::open_or_make(&store).unwrap();
    let feeds = dir.join(crate::osv::FOLDER);
    std::fs::create_dir_all(&feeds).unwrap();

    // No check started yet: store is not held.
    assert!(!check_holds_store(&conn, &dir).unwrap());

    // New check: store is not held before any stage, during downloading, or while packages gathers.
    store::journal_note(&conn, 1_800_000_000, "run-1", "run_started", "").unwrap();
    let mut check = crate::osv::lock_check(&dir, "run-1").unwrap();
    assert!(!crate::osv::check_holds_store(&dir, "run-1"));
    assert!(!check_holds_store(&conn, &dir).unwrap());

    check.stage(S::Downloading, 1_800_000_001);
    assert_eq!(
        crate::osv::check_stage(&dir, "run-1", false),
        Some((S::Downloading, 1_800_000_001))
    );
    assert!(!crate::osv::check_holds_store(&dir, "run-1"));
    assert!(!check_holds_store(&conn, &dir).unwrap());

    check.stage(S::Packages, 1_800_000_002);
    assert_eq!(
        crate::osv::check_stage(&dir, "run-1", false),
        Some((S::Packages, 1_800_000_002))
    );
    assert!(!crate::osv::check_holds_store(&dir, "run-1"));
    assert!(!check_holds_store(&conn, &dir).unwrap());

    // Once the store is taken, held is true at Packages and stays true across every later stage.
    check.hold_store();
    assert_eq!(
        crate::osv::check_stage(&dir, "run-1", false),
        Some((S::Packages, 1_800_000_002))
    );
    assert!(crate::osv::check_holds_store(&dir, "run-1"));
    assert!(check_holds_store(&conn, &dir).unwrap());

    for (i, stage) in [
        S::Projects,
        S::Lockfiles,
        S::Places,
        S::Software,
        S::Events,
        S::Saving,
    ]
    .into_iter()
    .enumerate()
    {
        let at = 1_800_000_003 + i as i64;
        check.stage(stage, at);
        assert_eq!(
            crate::osv::check_stage(&dir, "run-1", false),
            Some((stage, at))
        );
        assert!(crate::osv::check_holds_store(&dir, "run-1"));
        assert!(check_holds_store(&conn, &dir).unwrap());
    }

    // At the end, the lock drops while the note stays on disk: held is false again.
    check.release_for_test();
    assert_eq!(
        crate::osv::check_stage(&dir, "run-1", true),
        Some((S::Saving, 1_800_000_008))
    );
    assert!(!crate::osv::check_holds_store(&dir, "run-1"));
    assert!(!check_holds_store(&conn, &dir).unwrap());

    // A note written by an older build (two lines, no third-line mark) is read by the old rule:
    // not held during downloading, held at every stage after it, and only while locked.
    store::journal_note(&conn, 1_800_000_100, "run-2", "run_started", "").unwrap();
    let file = feeds.join("check-run-2.lock");
    let lock = std::fs::File::create(&file).unwrap();
    lock.lock().unwrap();
    let write = |text: &str| {
        lock.set_len(0).unwrap();
        std::os::unix::fs::FileExt::write_all_at(&lock, text.as_bytes(), 0).unwrap();
    };

    write("1800000100\nCHECK_STAGE_DOWNLOADING");
    assert_eq!(
        crate::osv::check_stage(&dir, "run-2", false),
        Some((S::Downloading, 1_800_000_100))
    );
    assert!(!check_holds_store(&conn, &dir).unwrap());

    for (line, expected) in [
        ("1800000100\nCHECK_STAGE_PACKAGES", S::Packages),
        ("1800000100\nCHECK_STAGE_PROJECTS", S::Projects),
    ] {
        write(line);
        assert_eq!(
            crate::osv::check_stage(&dir, "run-2", false),
            Some((expected, 1_800_000_100))
        );
        assert!(check_holds_store(&conn, &dir).unwrap());
    }

    // With an explicit mark, nothing is inferred from the stage.
    write("1800000100\nCHECK_STAGE_DOWNLOADING\nstore_held");
    assert!(check_holds_store(&conn, &dir).unwrap());
    write("1800000100\nCHECK_STAGE_PROJECTS\nstore_free");
    assert!(!check_holds_store(&conn, &dir).unwrap());

    // Malformed third lines or unreadable notes are refused and read as not holding the store.
    for bad in [
        "1800000100\nCHECK_STAGE_PACKAGES\n",
        "1800000100\nCHECK_STAGE_PACKAGES\nbogus",
        "1800000100\nCHECK_STAGE_PACKAGES\nstore_held\nextra",
    ] {
        write(bad);
        assert_eq!(
            crate::osv::check_stage(&dir, "run-2", false),
            None,
            "{bad:?}"
        );
        assert!(!check_holds_store(&conn, &dir).unwrap(), "{bad:?}");
    }

    // Even with a valid old note, once its lock drops it no longer holds the store.
    write("1800000100\nCHECK_STAGE_PACKAGES");
    assert!(check_holds_store(&conn, &dir).unwrap());
    lock.unlock().unwrap();
    assert!(!check_holds_store(&conn, &dir).unwrap());
}

#[test]
fn a_check_whose_start_is_older_than_fresh_for_at_commit_is_not_fresh() {
    // Freshness ages from when the latest full check started, not when it committed: a check
    // whose gathers began more than `FRESH_FOR` before `now` is stale even if it just finished,
    // while `checked_at` still reports when it finished and `stale_reason` says "started at".
    let dir = crate::common::Scratch::new("status-fresh-from-start");
    let store = dir.join("store.db");
    let conn = store::open_or_make(&store).unwrap();
    let now = 1_900_000_000;
    let started = now - FRESH_FOR - 1;
    let finished = now - 1;
    store::journal_note(&conn, started, "run-1", "run_started", "").unwrap();
    store::journal_note(&conn, finished, "run-1", "run_finished", "").unwrap();

    let st = state(&conn, &dir, &dir, now).unwrap();
    let msg = message(Some(&conn), Some(&st), false, &store, now).unwrap();
    let mac = msg.this_mac.as_ref().unwrap();
    assert_eq!(mac.checked_at, Some(finished));
    assert!(!mac.fresh);
    let reason = mac.stale_reason.as_deref().unwrap();
    assert!(
        reason.contains("started at") && reason.contains("more than 2 hours before this answer"),
        "{reason}"
    );
    assert!(!reason.contains("finished at"), "{reason}");
    assert_eq!(msg.headline, crate::contract::v1::Headline::Stale as i32);

    // At the exact `FRESH_FOR` boundary from `started`, it is still fresh.
    let at_boundary = message(Some(&conn), Some(&st), false, &store, started + FRESH_FOR).unwrap();
    let mac_b = at_boundary.this_mac.as_ref().unwrap();
    assert!(mac_b.fresh);
    assert_eq!(mac_b.stale_reason, None);

    // A finish timestamp ahead of the clock is also never fresh.
    let ahead_now = finished - crate::store::AHEAD_ALLOWED - 1;
    let ahead = message(Some(&conn), Some(&st), false, &store, ahead_now).unwrap();
    let mac_a = ahead.this_mac.as_ref().unwrap();
    assert!(!mac_a.fresh);
    assert!(
        mac_a
            .stale_reason
            .as_deref()
            .unwrap()
            .contains(crate::store::AHEAD)
    );

    // When a stale check started and finished in the same second, `stale_reason` still says
    // "started at", because a check is aged from its start unless the clock was set back.
    let same = now - FRESH_FOR - 1;
    let same_dir = crate::common::Scratch::new("status-fresh-same-second");
    let same_store = same_dir.join("store.db");
    let same_conn = store::open_or_make(&same_store).unwrap();
    store::journal_note(&same_conn, same, "run-1", "run_started", "").unwrap();
    store::journal_note(&same_conn, same, "run-1", "run_finished", "").unwrap();
    let same_st = state(&same_conn, &same_dir, &same_dir, now).unwrap();
    let same_msg = message(Some(&same_conn), Some(&same_st), false, &same_store, now).unwrap();
    let same_reason = same_msg
        .this_mac
        .as_ref()
        .unwrap()
        .stale_reason
        .as_deref()
        .unwrap();
    assert!(
        same_reason.contains("started at") && !same_reason.contains("finished at"),
        "{same_reason}"
    );
}

#[test]
fn a_clock_set_back_during_a_check_does_not_make_it_look_fresh() {
    // Start 12:00, clock set back, finish 11:31, asked at 13:45: 1h45m after start, but 2h14m
    // after finish, so the earlier of the two is older than `FRESH_FOR` and the answer is stale.
    let dir = crate::common::Scratch::new("status-clock-back");
    let store = dir.join("store.db");
    let conn = store::open_or_make(&store).unwrap();
    let started = 1_900_008_000; // 12:00 reference
    let finished = started - 29 * 60; // 11:31
    let asked = started + 105 * 60; // 13:45
    store::journal_note(&conn, started, "run-1", "run_started", "").unwrap();
    store::journal_note(&conn, finished, "run-1", "run_finished", "").unwrap();

    let st = state(&conn, &dir, &dir, asked).unwrap();
    let msg = message(Some(&conn), Some(&st), false, &store, asked).unwrap();
    let mac = msg.this_mac.as_ref().unwrap();
    assert!(!mac.fresh);
    let reason = mac.stale_reason.as_deref().unwrap();
    assert!(
        reason.contains("finished at") && reason.contains("more than 2 hours before this answer"),
        "{reason}"
    );
    assert_eq!(msg.headline, crate::contract::v1::Headline::Stale as i32);

    // Still fresh at the exact `FRESH_FOR` boundary from `finished` (13:31), stale one second later.
    let boundary = message(Some(&conn), Some(&st), false, &store, finished + FRESH_FOR).unwrap();
    assert!(boundary.this_mac.as_ref().unwrap().fresh);
    let past = message(
        Some(&conn),
        Some(&st),
        false,
        &store,
        finished + FRESH_FOR + 1,
    )
    .unwrap();
    assert!(!past.this_mac.as_ref().unwrap().fresh);
}

#[test]
fn status_without_a_store_reports_autorun_limits_for_the_running_macos_version() {
    use crate::autorun::{MacOs, not_checked_said};

    let dir = crate::common::Scratch::new("status-macos");
    let msg = message(None, None, false, &dir.join("store.db"), 1_800_000_000).unwrap();
    // MacOs::running is checked independently against sw_vers. An unknown
    // version would mark every autorun point as unchecked.
    let version = MacOs::running();
    assert!(matches!(version, MacOs::Major(_)));
    let mut expected: Vec<String> = CANNOT_JUDGE.iter().map(|s| s.to_string()).collect();
    expected.extend(not_checked_said(version));
    assert_eq!(msg.cannot_judge, expected);
}
