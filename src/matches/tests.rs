use super::*;
use crate::events::{NEVER_FILLED, NO_LONGER, NOT_KEPT, NOT_YET_KNOWN};

const NOW: i64 = 1_791_090_000;

/// A reading of the log under `root` by the core, as `immunity run` makes one, into `store`.
fn core_reads(store: &std::path::Path, root: &std::path::Path) {
    core_reads_at(store, root, NOW);
}

/// The evaluator the watcher of these tests runs, by which `core_reads` reads.
const EVALUATOR: i64 = 7;

/// A watcher that holds the store in `dir`, ready, running `EVALUATOR` over `root`, started
/// before every reading of these tests: the lock is this process's, as a watcher's is its own.
fn watching(dir: &std::path::Path, root: &std::path::Path) -> std::fs::File {
    let lock = store::lock_watch(dir).unwrap().unwrap();
    let text = format!(
        "1791000000\nheartbeat {EVALUATOR} {}\nready",
        root.display()
    );
    std::fs::write(dir.join(store::WATCH_LOCK), text).unwrap();
    lock
}

/// A start of `dd if=/dev/zero bs=1 count=1`, which "Binary Padding - MacOS", marked high,
/// matches: as a collector that keeps who each process is writes it, with its start time
/// given or null, or as an earlier collector wrote it. Its parent token names launchd, so its
/// parent is found and every rule that reads it judges it.
fn dd(seq: u64, form: &str) -> String {
    let kept = format!(
        r#"{{"schema_version":1,"version":10,"seq_num":{seq},"global_seq_num":{seq},"time":"2026-10-04T00:00:02.000002Z","process":{{"executable":{{"path":"/bin/sh"}},"audit_token":{{"pid":401,"pidversion":9401}},"start_time":"2026-10-04T00:00:01.900000Z","codesigning_flags":570522385}},"event":{{"exec":{{"args":["dd","if=/dev/zero","bs=1","count=1"],"cwd":{{"path":"/Users/example"}},"script":{{"path":"/Users/example/run.sh"}},"target":{{"executable":{{"path":"/bin/dd"}},"audit_token":{{"pid":402,"euid":501,"pidversion":9402}},"start_time":"2026-10-04T00:00:01.900000Z","parent_audit_token":{{"pid":1,"pidversion":1}},"ppid":401,"signing_id":"com.apple.dd","team_id":null,"is_platform_binary":true,"codesigning_flags":570522304}}}}}}}}"#
    );
    let line = match form {
        "kept" => kept,
        "null" => kept.replace(
            r#""start_time":"2026-10-04T00:00:01.900000Z","parent_audit_token""#,
            r#""start_time":null,"parent_audit_token""#,
        ),
        _ => format!(
            r#"{{"schema_version":1,"version":10,"seq_num":{seq},"global_seq_num":{seq},"time":"2026-10-04T00:00:02.000002Z","process":{{"executable":{{"path":"/bin/sh"}}}},"event":{{"exec":{{"args":["dd","if=/dev/zero","bs=1","count=1"],"cwd":{{"path":"/Users/example"}},"target":{{"executable":{{"path":"/bin/dd"}},"audit_token":{{"pid":402,"euid":501}},"ppid":401,"signing_id":"com.apple.dd","team_id":null,"is_platform_binary":true}}}}}}}}"#
        ),
    };
    line + "\n"
}

/// A file created by `curl`, as a collector that keeps who acted and its signer writes it,
/// or as an earlier collector wrote it.
fn created(form: &str) -> String {
    let who = match form {
        "old" => "",
        _ => {
            r#","audit_token":{"pid":403,"pidversion":9403},"start_time":"2026-10-04T00:00:01.900000Z","signing_id":"com.example.tool","codesigning_flags":570522385"#
        }
    };
    format!(
        r#"{{"schema_version":1,"seq_num":1,"time":"2026-10-04T00:00:03.000003Z","process":{{"executable":{{"path":"/usr/bin/curl"}}{who}}},"event":{{"create":{{"destination":"/Users/example/a"}}}}}}"#
    ) + "\n"
}

/// Writes `text` as the log file `name` under `root`, last written `ago` seconds before
/// `NOW`.
fn log_file(root: &std::path::Path, name: &str, text: &str, ago: u64) {
    let path = root.join(events::LOG).join(name);
    std::fs::write(&path, text).unwrap();
    let f = std::fs::File::options().append(true).open(&path).unwrap();
    let at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(NOW as u64 - ago);
    f.set_modified(at).unwrap();
}

#[test]
fn paging_tells_what_arrives_as_the_core_s_latest_reading_stored_it() {
    // No false calm. Pages of the record stop at their limit anywhere, so a file no longer
    // written can hold the last match a page gives: after a downgrade, the later collector's
    // file, which sorts after the earlier one's; after a clock set back, the file written
    // with the clock ahead. What `collector` and `unevaluated` say arrives is the core's
    // latest reading, on every page.
    let rules = crate::sigma::testing::process_kept();
    // The pages: one for each match and each start a rule could not judge. The earlier
    // collector's three starts carry no parent token, so a shipped sequence keyed by the parent
    // judges none of them (`by_lines`).
    for (tag, files, said, pages_of) in [
        (
            "downgrade",
            [
                ("exec-20261004T000013-20261004T000000.jsonl", "kept", 200),
                ("exec-20261004T00.jsonl", "old", 100),
            ],
            (
                vec!["identity".to_string(), "script".into(), "signature".into()],
                vec![],
                1,
            ),
            9,
        ),
        (
            "clock",
            [
                ("exec-20261004T000013-20261004T050000.jsonl", "kept", 200),
                ("exec-20261004T000013-20261004T010000.jsonl", "null", 100),
            ],
            (vec![], vec!["identity"], 0),
            6,
        ),
    ] {
        let (dir, root) = installed_root(&format!("page-{tag}"));
        std::fs::remove_file(root.join(events::COLLECTS)).unwrap();
        for (n, (name, form, ago)) in files.iter().enumerate() {
            let seq = 10 * n as u64;
            // The file being written: who the program started is arrived, then stopped.
            let first = if *form == "null" { "kept" } else { form };
            let text =
                dd(seq + 1, first) + &dd(seq + 2, form) + &dd(seq + 3, form) + &created(form);
            log_file(&root, name, &text, *ago);
        }
        let store = dir.join("store.db");
        core_reads(&store, &root);
        let mut after = None;
        let mut pages = 0;
        loop {
            let args = args(&store, &root, after.as_deref(), 1);
            let answer = read_with(&rules, &args, NOW).ok().unwrap();
            pages += 1;
            let c = answer.collector.as_ref().unwrap();
            let stopped: Vec<&str> = c
                .no_longer_arriving
                .iter()
                .map(|a| a.name.as_str())
                .collect();
            assert_eq!(
                (&c.not_kept, stopped),
                (&said.0, said.1.clone()),
                "{tag} page {pages}"
            );
            assert!(
                c.arriving.iter().all(|a| a.name != "identity"),
                "{tag} page {pages}: {:?}",
                c.arriving
            );
            assert_eq!(by_lines(&answer).len(), said.2, "{tag} page {pages}");
            if !answer.more {
                break;
            }
            after = answer.continue_after;
        }
        assert_eq!(pages, pages_of, "{tag}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// A system root with the collector installed and established to record file events.
fn installed_root(tag: &str) -> (crate::common::Scratch, std::path::PathBuf) {
    let dir = crate::common::Scratch::at(
        std::env::temp_dir().join(format!("immunity-matches-{tag}-{}", std::process::id())),
    );
    let root = dir.join("root");
    std::fs::create_dir_all(root.join(events::LOG)).unwrap();
    let plist = root.join(events::PLIST);
    std::fs::create_dir_all(plist.parent().unwrap()).unwrap();
    std::fs::write(&plist, "<plist/>").unwrap();
    std::fs::write(
        plist.with_file_name("ai.nuanu.immunity.core.event-filter.plist"),
        "<plist/>",
    )
    .unwrap();
    let collects = r#"["/usr/bin/eslogger","exec","create","rename"]"#;
    std::fs::write(root.join(events::COLLECTS), collects).unwrap();
    (dir, root)
}

/// What `immunity matches --json` is asked of `store` under `root`, after the place `after`
/// printed, at most `limit`.
fn args(
    store: &std::path::Path,
    root: &std::path::Path,
    after: Option<&str>,
    limit: usize,
) -> MatchesArgs {
    MatchesArgs {
        store: store.to_path_buf(),
        form: answer::Form::Json,
        after: after.map(|p| (p.to_string(), Place::parse(p).unwrap())),
        limit,
        single: false,
        system_root: root.to_path_buf(),
    }
}

fn ask(
    rules: &Rules,
    store: &std::path::Path,
    root: &std::path::Path,
    after: Option<&str>,
) -> v1::Matches {
    read_with(rules, &args(store, root, after, LIMIT), NOW)
        .ok()
        .unwrap()
}

/// `git status`, which no shipped rule matches, in the forms `dd` writes.
fn git(seq: u64, form: &str) -> String {
    dd(seq, form)
        .replace(
            r#""args":["dd","if=/dev/zero","bs=1","count=1"]"#,
            r#""args":["git","status"]"#,
        )
        .replace(r#""path":"/bin/dd""#, r#""path":"/usr/bin/git""#)
}

/// Quiet as `matches.proto` defines it: nothing matched, and nothing says what was not seen.
fn quiet(a: &v1::Matches) -> bool {
    let c = a.collector.as_ref().unwrap();
    let s = a.evaluated.as_ref().unwrap();
    a.matches.is_empty()
        && s.state == v1::EvaluatorState::Current as i32
        && c.state == v1::CollectorState::Running as i32
        && c.file_events_collected
        && s.program_starts > 0
        && s.program_starts_lost == 0
        && s.program_starts_unknown_losses == 0
        && s.file_events_lost == 0
        && s.file_events_unknown_losses == 0
        && s.unreadable_lines == 0
        && s.unreadable_file_events == 0
        && s.files_removed_unread == 0
        && !s.gone
        && a.unevaluated.is_empty()
}

/// The rule of `process_kept`, which reads the script, as `unevaluated` names it: why, and
/// in which words.
fn named(a: &v1::Matches) -> Vec<(i32, Option<&str>)> {
    by_lines(a)
        .iter()
        .map(|u| (u.reason, u.detail_text.as_deref()))
        .collect()
}

/// What `unevaluated` names by what the lines carry, without the rules named for starts they
/// could not judge: a shipped sequence keyed by the parent judges no start an earlier collector
/// wrote, which carries no parent token, and is named apart (`ParentNotKnown`).
fn by_lines(a: &v1::Matches) -> Vec<&v1::Unevaluated> {
    let apart = v1::UnevaluatedReason::ParentNotKnown as i32;
    a.unevaluated.iter().filter(|u| u.reason != apart).collect()
}

/// The line, as written five minutes on: past the shadow the start of the log opens, as long as
/// the longest span of a sequence rule and a second, in which no answer is quiet.
fn past_the_shadow(line: String) -> String {
    line.replace("2026-10-04T00:00:02.000002Z", "2026-10-04T00:05:02.000002Z")
}

#[test]
fn a_quiet_answer_rests_on_the_lines_counted_after_the_place_and_not_on_an_older_reading() {
    // No false calm. The core read while the later collector wrote, so the store says the
    // script arrives. Then lines of the earlier collector come into a file that sorts before
    // the file being written, which goes on: an answer whose counts hold them names the rule
    // that reads the script, since that rule was asked about none of them, while
    // `collector` goes on giving what the file being written says arrives. The same for a
    // file event without its signer and a rule that reads the signer. An answer over lines
    // that give it is quiet again: what is named is of the lines counted after the place.
    let rules = crate::sigma::testing::process_kept();
    let (dir, root) = installed_root("stale");
    let _watcher = watching(&dir, &root);
    let later = "exec-20261004T000013-20261004T010000.jsonl";
    let text = git(1, "kept") + &git(2, "kept") + &created("kept");
    log_file(&root, later, &text, 300);
    let store = dir.join("store.db");
    core_reads(&store, &root);
    let first = ask(&rules, &store, &root, None);
    // Nothing named and nothing matched; it is not quiet only for the shadow at the start of
    // the log (`past_the_shadow`).
    assert!(
        first.matches.is_empty() && first.unevaluated.is_empty(),
        "{first:?}"
    );
    assert!(first.evaluated.as_ref().unwrap().sequence_shadowed > 0);
    assert!(ask(&signer(), &store, &root, None).unevaluated.is_empty());
    let earlier = git(3, "old") + &git(4, "old") + &created("old");
    log_file(
        &root,
        "exec-20261004T000013-20261004T000000.jsonl",
        &earlier,
        400,
    );
    let text = text + &git(5, "kept");
    log_file(&root, later, &text, 60);
    let place = first.continue_after.clone().unwrap();
    // Lines the core has not read are in no answer, and the answer is not quiet over them.
    let unread = ask(&rules, &store, &root, Some(&place));
    assert!(!quiet(&unread));
    core_reads(&store, &root);
    let not_in_lines = [(
        v1::UnevaluatedReason::NotCollected as i32,
        Some(events::NOT_IN_LINES),
    )];
    let next = ask(&rules, &store, &root, Some(&place));
    let c = next.collector.as_ref().unwrap();
    let arriving: Vec<&str> = c.arriving.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(arriving, ["identity", "script", "signature"]);
    assert_eq!(c.status_read_at, Some(NOW));
    assert!(!quiet(&next));
    assert_eq!(named(&next), not_in_lines);
    let files = ask(&signer(), &store, &root, Some(&place));
    assert_eq!(named(&files), not_in_lines);
    // Each row of counts is given in one answer, so the earlier lines are behind a place once
    // an answer gave their row.
    let text = text + &git(6, "kept");
    log_file(&root, later, &text, 50);
    core_reads_at(&store, &root, NOW + 10);
    let place = ask(&rules, &store, &root, Some(&place))
        .continue_after
        .unwrap();
    let text = text + &past_the_shadow(git(7, "kept")) + &past_the_shadow(git(8, "kept"));
    log_file(&root, later, &text, 40);
    core_reads_at(&store, &root, NOW + 30);
    let after = ask(&rules, &store, &root, Some(&place));
    assert_eq!(after.evaluated.as_ref().unwrap().program_starts, 2);
    assert!(quiet(&after), "{:?}", after.unevaluated);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `core_reads` at `at`: a reading of every whole line and a conclusion, as the evaluator
/// `EVALUATOR` writes one.
fn core_reads_at(store: &std::path::Path, root: &std::path::Path, at: i64) {
    core_reads_up_to(store, root, at, u64::MAX);
}

/// The same of at most `budget` bytes and a line, which concludes nothing while lines are left.
fn core_reads_up_to(store: &std::path::Path, root: &std::path::Path, at: i64, budget: u64) {
    let mut conn = crate::store::open_or_make(store).unwrap();
    let tx = conn.transaction().unwrap();
    crate::store::put_entity(&tx, "machine:mac").unwrap();
    let mut r = events::Reader::load(&tx, root).unwrap();
    r.by_evaluator(EVALUATOR);
    r.relist(at, budget, |_, _| {});
    r.write(&tx, "events-1", "machine:mac", at, !r.more())
        .unwrap()
        .unwrap();
    tx.commit().unwrap();
}

#[test]
fn a_group_filled_on_some_lines_by_nature_is_judged_by_the_core_s_latest_reading_alone() {
    // The limit as it stands, pinned so that a change that closes it has a test to turn
    // round. One start without a script cannot tell no script by nature from a field the
    // collector stopped filling, so only the evaluator's conclusion, counting its bound,
    // tells the second. Until it has counted 1,000 such starts of the file being written,
    // an answer is quiet over them; once it has, the rule that reads the script is named as
    // no longer watching. No shipped rule reads such a group
    // (`events::tests::every_kept_field_a_shipped_rule_reads_is_...`); the test set ties the
    // script to the working directory.
    let rules = crate::sigma::testing::process_kept();
    let (dir, root) = installed_root("script-null");
    let _watcher = watching(&dir, &root);
    let text = git(1, "kept") + &git(2, "kept");
    let first = "exec-20261004T000013-20261004T000000.jsonl";
    log_file(&root, first, &text, 300);
    let store = dir.join("store.db");
    core_reads(&store, &root);
    let place = ask(&rules, &store, &root, None).continue_after.unwrap();
    let null = |seq: u64| {
        past_the_shadow(git(seq, "kept"))
            .replace(
                r#""script":{"path":"/Users/example/run.sh"}"#,
                r#""script":null"#,
            )
            .replace(
                r#""cwd":{"path":"/Users/example"}"#,
                r#""cwd":{"path":"/tmp"}"#,
            )
    };
    assert!(null(3).contains(r#""script":null"#) && null(3).contains(r#""path":"/tmp""#));
    let second = "exec-20261004T000013-20261004T010000.jsonl";
    log_file(&root, second, &(3..503).map(null).collect::<String>(), 100);
    core_reads_at(&store, &root, NOW + 10);
    let before = ask(&rules, &store, &root, Some(&place));
    assert_eq!(before.evaluated.as_ref().unwrap().program_starts, 500);
    assert!(quiet(&before), "{:?}", before.unevaluated);
    log_file(&root, second, &(3..1503).map(null).collect::<String>(), 50);
    core_reads_at(&store, &root, NOW + 30);
    let after = ask(&rules, &store, &root, Some(&place));
    let stopped = &after.collector.as_ref().unwrap().no_longer_arriving;
    assert_eq!(
        stopped.iter().map(|a| a.name.as_str()).collect::<Vec<_>>(),
        ["script"]
    );
    assert_eq!(
        named(&after),
        [(v1::UnevaluatedReason::NotCollected as i32, Some(NO_LONGER))]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_file_event_whose_signer_is_null_or_absent_names_the_rule_that_reads_it_whatever_the_store_says()
 {
    // The signer of file events is filled on every line, so one line without it, null or
    // without its key, names the rule that reads it while the store says it arrives.
    let rules = signer();
    let signed = r#""signing_id":"com.example.tool""#;
    let null = created("kept").replace(signed, r#""signing_id":null"#);
    let absent = created("kept").replace(&format!(",{signed}"), "");
    for (what, line, why) in [("null", null, NO_LONGER), ("absent", absent, NOT_KEPT)] {
        let (dir, root) = installed_root(&format!("signer-{what}"));
        let text = git(1, "kept") + &created("kept");
        let name = "exec-20261004T000013-20261004T000000.jsonl";
        log_file(&root, name, &text, 300);
        let store = dir.join("store.db");
        core_reads(&store, &root);
        let first = ask(&rules, &store, &root, None);
        assert!(first.unevaluated.is_empty(), "{:?}", first.unevaluated);
        let place = first.continue_after.unwrap();
        assert!(!line.contains(signed), "{what}");
        log_file(&root, name, &(text + &git(3, "kept") + &line), 100);
        core_reads_at(&store, &root, NOW + 10);
        let a = ask(&rules, &store, &root, Some(&place));
        assert_eq!(a.evaluated.as_ref().unwrap().file_events, 1, "{what}");
        // The latest line, read by the core, says the signer no longer arrives, or is not
        // kept by the collector that wrote it.
        assert_eq!(
            named(&a),
            [(v1::UnevaluatedReason::NotCollected as i32, Some(why))],
            "{what}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

use crate::sigma::ELASTIC;

/// One rule of Elastic's, about file events, that reads the signer of the program that acted.
fn signer() -> Rules {
    let text = format!(
        "title: Invented\nid: 00000000-0000-4000-8000-000000000001\nstatus: test\n\
         level: high\nlogsource: {{\"product\": \"macos\", \"category\": \"file_event\"}}\n\
         detection:\n  s1: {{\"process.code_signature.signing_id|cased\": [\"com.example\"]}}\n  condition: s1\n{}",
        crate::sigma::testing::record_of(&ELASTIC, "\"high\"", "")
    );
    Rules::load_as(
        &ELASTIC,
        &[("signer.yml", Box::leak(text.into_boxed_str()))],
    )
}

#[test]
fn a_rule_that_reads_what_does_not_arrive_is_handed_over_as_judging_nothing_with_which() {
    // The responder reads a quiet queue as calm only for the rules that judge: a rule
    // that reads what no line gives a value for is listed, with the field and which of the
    // three it is, and is not once values arrive.
    let rules = signer();
    let on = Arrival::Kept(Some(1));
    let sig = |a| Arrivals::from([on, on, a, on, a]);
    let ok = [const { Ok(()) }; 7];
    for (state, why) in [
        (Arrival::NotKept, NOT_KEPT),
        (Arrival::Kept(None), NEVER_FILLED),
        (Arrival::Unknown, NOT_YET_KNOWN),
        (Arrival::NoLonger(1), NO_LONGER),
    ] {
        let listed = unevaluated(&rules, &ok, Some(&sig(state)), None);
        assert_eq!(listed.len(), 1);
        assert_eq!(
            (
                listed[0].reason,
                listed[0].fields_text.clone(),
                listed[0].detail_text.as_deref()
            ),
            (
                v1::UnevaluatedReason::NotCollected as i32,
                vec!["process.code_signature.signing_id".to_string()],
                Some(why)
            )
        );
    }
    let identity = Arrivals::from([Arrival::NotKept, on, on, Arrival::NotKept, on]);
    assert!(unevaluated(&rules, &ok, Some(&identity), None).is_empty());
    assert!(unevaluated(&rules, &ok, Some(&sig(on)), None).is_empty());
}

#[test]
fn the_queue_hands_over_a_rule_that_reads_what_its_lines_do_not_give_as_judging_nothing() {
    // The answer itself, not only its part: whether a rule judges is decided by what the
    // lines the core's reading read carry, never by a record. Before the core has read,
    // nothing is known; a log an earlier collector wrote lacks the field, a later
    // collector's carries it empty, and only a line that gives it a value lets the rule
    // judge; each is said in the collector's lists.
    let (dir, root) = installed_root("arrival");
    std::fs::remove_file(root.join(events::COLLECTS)).unwrap();
    let plist = root.join(events::PLIST);
    let start = |seq: u64, extra: &str| {
        format!(
            r#"{{"schema_version":1,"version":10,"seq_num":{seq},"global_seq_num":{seq},"time":"2026-10-04T00:00:02.000002Z","process":{{"executable":{{"path":"/bin/zsh"}}}},"event":{{"exec":{{"args":["git","status"],"cwd":{{"path":"/Users/example/dev/site"}},{extra}"target":{{"executable":{{"path":"/usr/bin/git"}},"audit_token":{{"pid":402,"euid":501}},"ppid":401,"signing_id":"com.apple.git","team_id":null,"is_platform_binary":true}}}}}}}}
"#
        )
    };
    let log = root.join(events::LOG).join("exec-20261004T00.jsonl");
    // A program start as an earlier collector wrote it: no script, no start time.
    std::fs::write(&log, start(1, "")).unwrap();
    drop(crate::store::open_or_make(&dir.join("store.db")).unwrap());
    let core = || core_reads(&dir.join("store.db"), &root);
    let args = args(&dir.join("store.db"), &root, None, LIMIT);
    let rules = crate::sigma::testing::process_kept();
    let unevaluated_why = |answer: &v1::Matches| {
        let u = by_lines(answer);
        assert_eq!(u.len(), 1, "{:?}", answer.unevaluated);
        let u = u[0];
        assert_eq!(
            (u.reason, u.fields_text.clone()),
            (
                v1::UnevaluatedReason::NotCollected as i32,
                vec!["process.working_directory".to_string()],
            )
        );
        u.detail_text.clone()
    };
    let answer = read_with(&rules, &args, NOW).ok().unwrap();
    let c = answer.collector.as_ref().unwrap();
    assert_eq!(c.not_yet_known, ["identity", "script", "signature"]);
    assert!(c.not_kept.is_empty() && c.arriving.is_empty());
    assert_eq!(unevaluated_why(&answer).as_deref(), Some(NOT_YET_KNOWN));
    // A first pass read one of two such lines: a line counted for this answer lacks the field.
    std::fs::write(&log, start(1, "") + &start(2, "")).unwrap();
    let part = dir.join("part.db");
    core_reads_up_to(&part, &root, NOW, 1);
    let why = unevaluated_why(&ask(&rules, &part, &root, None));
    assert_eq!(why.as_deref(), Some(events::NOT_IN_LINES));
    std::fs::write(&log, start(1, "")).unwrap();
    core();
    let answer = read_with(&rules, &args, NOW).ok().unwrap();
    let c = answer.collector.as_ref().unwrap();
    assert_eq!(c.not_kept, ["identity", "script", "signature"]);
    assert!(c.kept_never_filled.is_empty() && c.arriving.is_empty());
    assert_eq!(unevaluated_why(&answer).as_deref(), Some(NOT_KEPT));
    // A later collector's line that carries the script empty: kept, never filled.
    std::fs::write(&log, start(1, "") + &start(2, r#""script":null,"#)).unwrap();
    core();
    let answer = read_with(&rules, &args, NOW).ok().unwrap();
    assert_eq!(
        answer.collector.as_ref().unwrap().kept_never_filled,
        ["script"]
    );
    assert_eq!(unevaluated_why(&answer).as_deref(), Some(NEVER_FILLED));
    // A line that gives it a value: it arrives, since that line, and the rule judges.
    std::fs::write(
        &log,
        start(1, "")
            + &start(2, r#""script":null,"#)
            + &start(3, r#""script":{"path":"/Users/example/x.sh"},"#),
    )
    .unwrap();
    core();
    let answer = read_with(&rules, &args, NOW).ok().unwrap();
    assert_eq!(
        answer.collector.as_ref().unwrap().arriving,
        [v1::Arriving {
            name: "script".into(),
            since: 1_791_072_002
        }]
    );
    // The counts of this answer hold the earlier collector's start too, which the rule was
    // not asked about, and it says so.
    assert_eq!(
        unevaluated_why(&answer).as_deref(),
        Some(events::NOT_IN_LINES)
    );
    // With no collector the state says nothing is judged, and no rule about program
    // starts is put down to what a collector that is not there keeps.
    std::fs::remove_file(&plist).unwrap();
    std::fs::remove_file(plist.with_file_name("ai.nuanu.immunity.core.event-filter.plist"))
        .unwrap();
    core();
    let answer = read_with(&rules, &args, NOW).ok().unwrap();
    assert_eq!(
        answer.collector.as_ref().unwrap().state,
        v1::CollectorState::NotInstalled as i32
    );
    assert!(answer.unevaluated.is_empty(), "{:?}", answer.unevaluated);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A store holding the core's reading of one line under a root installed for `tag`, and
/// what `immunity matches` is asked of it.
fn one_line(tag: &str) -> (crate::common::Scratch, MatchesArgs) {
    let (dir, root) = installed_root(tag);
    log_file(
        &root,
        "exec-20261004T00.jsonl",
        &(dd(1, "kept") + &git(2, "kept")),
        10,
    );
    let store = dir.join("store.db");
    core_reads(&store, &root);
    (dir, args(&store, &root, None, LIMIT))
}

/// A reading of program starts the watcher failed is named among the readings that failed in
/// `not_covered`, and `immunity matches` gives the state of the event level `immunity status`
/// gives for the same store and lock file: failed then, running before.
#[test]
fn a_failed_reading_of_program_starts_by_the_watcher_is_named_and_matches_gives_the_status_state() {
    let (dir, args) = one_line("watcher-failed");
    let now = 1_791_090_010;
    let lock = watching(&dir, &args.system_root);
    let said = || {
        let state = read_with(Rules::shipped(), &args, now);
        let state = state.ok().unwrap().collector.unwrap().status_state;
        let status = store::read(&args.store, |tx| {
            let st = crate::status::state(tx, &dir, &args.system_root, now)?;
            crate::status::message(Some(tx), Some(&st), false, &args.store, now)
        });
        let status = status.unwrap();
        let failed = status.not_covered.iter().find(|u| {
            u.id == crate::covered::READING_FAILED.id
                && u.examples
                    .iter()
                    .any(|e| e.reason_text.as_deref() == Some("invented"))
        });
        (
            state,
            Some(status.event_level.unwrap().state),
            failed.is_some(),
        )
    };
    let running = Some(v1::CollectorState::Running as i32);
    assert_eq!(said(), (running, running, false));
    store::open(&args.store)
        .unwrap()
        .execute(
            "INSERT INTO watcher_failed (what, at, detail) VALUES ('events', ?1, 'invented')",
            [now - 5],
        )
        .unwrap();
    let failed = Some(v1::CollectorState::Failed as i32);
    assert_eq!(said(), (failed, failed, true));
    drop(lock);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The watcher's failed reading makes failed only a level the store says runs: a level that
/// records nothing keeps its own state and words. A failed reading, the watcher's or the
/// store's own, is named once among the readings that failed, in place of this Mac's row of
/// program starts or with none there. File events not collected stay named, by what the
/// store says of the level and since its reading, beside the failure.
#[test]
fn a_level_is_served_failed_only_over_running_and_its_failure_is_named_once_with_or_without_a_row()
{
    let dir = crate::common::Scratch::new("matches-served");
    let conn = store::open_or_make(&dir.join("store.db")).unwrap();
    let watcher = [crate::watcher::Failure {
        what: crate::watcher::EVENTS.to_string(),
        at: 5,
        detail: "invented".to_string(),
    }];
    let put = |state: &str| {
        let sql = "INSERT OR REPLACE INTO event_level (id, read_at, state) VALUES (1, 1, ?1)";
        conn.execute(sql, [state]).unwrap();
        let level = events::level(&conn, 10).unwrap();
        events::serve(level, crate::watcher::events_failed(&watcher), None, 10).unwrap()
    };
    assert_eq!(put(events::SILENT).state, events::SILENT);
    let own = put(events::FAILED);
    let failed = put(events::RUNNING);
    assert_eq!((failed.state.as_str(), failed.read_at), (events::FAILED, 5));
    let row = |scope: &str, completeness: &str| crate::covered::Latest {
        reader: events::READER.to_string(),
        scope: scope.to_string(),
        kind: events::KIND.to_string(),
        completeness: completeness.to_string(),
        reason: None,
        cause: None,
        at: 1,
        last_full: Some(1),
        ..Default::default()
    };
    let this = Some("machine:mac");
    // Each row as (scope, completeness, at).
    let served = |level: &events::Level, rows: &[crate::covered::Latest]| {
        let rows = events::served_readings(Some(level), rows, this);
        let told = rows
            .iter()
            .map(|r| (r.scope.clone(), r.completeness.clone(), r.at));
        told.collect::<Vec<_>>()
    };
    let other = || row("machine:other", "full");
    let failure = ("machine:mac".to_string(), "none".to_string(), 5);
    let kept = ("machine:other".to_string(), "full".to_string(), 1);
    let mine = [other(), row("machine:mac", "full")];
    assert_eq!(served(&failed, &mine), [kept.clone(), failure.clone()]);
    assert_eq!(served(&failed, &[other()]), [kept.clone(), failure]);
    // A level whose own reading failed is named once too, with its row or without.
    let failed_row = [row("machine:mac", "none")];
    let own_failure = ("machine:mac".to_string(), "none".to_string(), 1);
    assert_eq!(
        served(&own, &failed_row),
        std::slice::from_ref(&own_failure)
    );
    assert_eq!(served(&own, &[]), std::slice::from_ref(&own_failure));
    // A row that failed already says it with its own reason and is kept, the watcher's
    // failure not put in its place.
    let mut said = row("machine:mac", "none");
    said.cause = Some(crate::store::Cause::Failed.literal().to_string());
    assert_eq!(served(&failed, &[said]), std::slice::from_ref(&own_failure));
    // With no row at all in a store that does not know its Mac yet, there is no scope to
    // name the failure under, so it is not filed under another machine: the level and the
    // headline say it. File events not collected are listed.
    let p = crate::status::problems(&conn, &[]).unwrap();
    let items = crate::covered::not_covered(&conn, &[], &p, None, Some(&failed)).unwrap();
    let ids: Vec<&str> = items.iter().map(|u| u.cause.id).collect();
    assert!(!ids.contains(&crate::covered::READING_FAILED.id), "{ids:?}");
    let files = items
        .iter()
        .find(|u| u.cause.id == crate::covered::FILES_NOT_COLLECTED.id);
    // Since the store's reading, not the watcher's failure.
    assert_eq!(files.map(|u| u.since), Some(Some(1)), "{ids:?}");
}

/// A log file of one run of the collector.
const NAME: &str = "exec-20261004T000013-20261004T000000.jsonl";

/// `sw_vers -productVersion`, which a rule marked medium matches, in the forms `dd` writes.
fn sw_vers(seq: u64) -> String {
    git(seq, "kept")
        .replace(
            r#""args":["git","status"]"#,
            r#""args":["sw_vers","-productVersion"]"#,
        )
        .replace(r#""path":"/usr/bin/git""#, r#""path":"/usr/bin/sw_vers""#)
}

/// A store in which the core read a log of a match of a high rule, a match of a medium one and
/// a start nothing matches, under a collector that records file events, with a watcher
/// started before that reading.
fn scene(tag: &str) -> (crate::common::Scratch, std::path::PathBuf, std::fs::File) {
    let (dir, root) = installed_root(tag);
    let watcher = watching(&dir, &root);
    let text = dd(1, "kept") + &sw_vers(2) + &git(3, "kept") + &created("kept");
    log_file(&root, NAME, &text, 300);
    core_reads(&dir.join("store.db"), &root);
    (dir, root, watcher)
}

fn asked(
    dir: &std::path::Path,
    root: &std::path::Path,
    after: Option<&str>,
    limit: usize,
    now: i64,
) -> v1::Matches {
    read(&args(&dir.join("store.db"), root, after, limit), now)
        .ok()
        .unwrap()
}

fn evaluator_of(a: &v1::Matches) -> (v1::EvaluatorState, v1::BehindReason) {
    let e = a.evaluated.as_ref().unwrap();
    (e.state(), e.behind())
}

#[test]
fn a_place_is_taken_back_only_as_this_build_printed_it() {
    // `--after` comes from a caller. Only the text the core printed is taken: anything else,
    // a place of an earlier encoding among it, is refused as a misuse.
    let id = "0123456789abcdef0123456789abcdef";
    let place = Place::of(id, 4_000_000, &[17; events::TOTALS]).unwrap();
    let text = place.to_string();
    assert_eq!(Place::parse(&text), Some(place));
    assert!(text.len() < 128, "{text}");
    let hex = |numbers: &[u64]| -> String {
        let mut bytes = Vec::new();
        numbers
            .iter()
            .for_each(|n| prost::encoding::encode_varint(*n, &mut bytes));
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    };
    let mut numbers = vec![PLACE_VERSION];
    numbers.extend([0u64; 16]);
    numbers.push(5);
    numbers.extend([7; events::TOTALS]);
    assert!(Place::parse(&hex(&numbers)).is_some());
    let mut version_3 = numbers.clone();
    version_3[0] = 3;
    let mut wide = numbers.clone();
    wide[1] = 256;
    for bad in [
        String::new(),
        text.to_uppercase(),
        format!("{text}00"),
        text[..text.len() - 2].to_string(),
        format!(" {text}"),
        hex(&version_3),
        hex(&wide),
        hex(&numbers[..18]),
        // The same numbers in a longer varint: one place, one text.
        format!("84{}", &hex(&numbers)[2..]).replacen("84", "8400", 1),
        "0".repeat(20_000),
    ] {
        assert_eq!(Place::parse(&bad), None, "{bad}");
    }
}

#[test]
fn a_place_from_another_store_or_past_what_this_store_gave_is_refused() {
    // A place printed for another store, or for this one before it was made again, would
    // read on from a number that means nothing here: refused, never an empty answer. So is
    // one whose totals are past the store's, or whose numbers do not fit the store's.
    let (dir, root, _w) = scene("place-other");
    let first = asked(&dir, &root, None, LIMIT, NOW);
    let id = first.store_id.clone().unwrap();
    let totals = events::totals(&store::open(&dir.join("store.db")).unwrap()).unwrap();
    let mut past = totals;
    past[3] += 1;
    let mut wrapped = Place::of(&id, 2, &totals).unwrap();
    wrapped.seq = u64::MAX;
    let mut wrapped_total = Place::of(&id, 2, &totals).unwrap();
    wrapped_total.totals[0] = u64::MAX;
    let other = "f".repeat(32);
    let args = |p: Place| args(&dir.join("store.db"), &root, Some(&p.to_string()), LIMIT);
    for p in [
        Place::of(&other, 0, &totals).unwrap(),
        Place::of(&id, 99, &totals).unwrap(),
        Place::of(&id, 0, &past).unwrap(),
        wrapped,
        wrapped_total,
    ] {
        assert!(matches!(read(&args(p), NOW), Err(Failure::Place)), "{p:?}");
    }
    assert!(read(&args(Place::of(&id, 2, &totals).unwrap()), NOW).is_ok());
}

#[test]
fn a_limit_past_what_the_record_can_hold_gives_every_match_and_never_wraps() {
    // `--limit` is the caller's: the largest number it takes is capped before any sum, so an
    // answer never skips the record as one of no matches.
    let (dir, root, _w) = scene("limit-wraps");
    let mut options = answer::Options::default();
    let given = ["--limit", "18446744073709551615", "--system-root"].map(String::from);
    let it = given.into_iter().chain([root.display().to_string()]);
    let mut args = parse(it, &mut options).unwrap();
    args.store = dir.join("store.db");
    let a = read(&args, NOW).ok().unwrap();
    assert_eq!((a.matches.len(), a.more), (2, false));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn every_match_of_every_level_is_given_once_in_the_order_recorded_and_pages_miss_none() {
    // The record holds a row for every match of every rule, high or not; an answer gives
    // them in the order they were recorded, each once, however it is paged, and says what
    // each raised.
    let (dir, root, _w) = scene("every-level");
    let whole = asked(&dir, &root, None, LIMIT, NOW);
    let said = |a: &v1::Matches| -> Vec<(String, String, i32)> {
        let rule = |m: &v1::RuleMatch| m.rule.as_ref().unwrap().name.clone();
        a.matches
            .iter()
            .map(|m| (m.position.clone(), rule(m), m.raised))
            .collect()
    };
    let all = said(&whole);
    assert_eq!(all.len(), 2, "{all:?}");
    assert_eq!(all[0].2, v1::Raised::Finding as i32);
    assert_eq!(all[1].2, v1::Raised::BelowHigh as i32);
    assert!(
        whole.matches[0].findings.len() == 1 && whole.matches.iter().all(|m| m.event.is_some())
    );
    assert!(!whole.more);
    let (mut paged, mut after) = (Vec::new(), None::<String>);
    for _ in 0..10 {
        let page = asked(&dir, &root, after.as_deref(), 1, NOW);
        paged.extend(said(&page));
        after = page.continue_after.clone();
        if !page.more {
            break;
        }
    }
    assert_eq!(paged, all);
    // Read on from the last place: nothing new, and nothing again.
    assert!(
        asked(&dir, &root, after.as_deref(), LIMIT, NOW)
            .matches
            .is_empty()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn with_a_watcher_current_and_nothing_lost_an_answer_with_no_match_is_quiet() {
    // The other side of every case below: quiet is reachable, so its tests test something.
    let (dir, root, _w) = scene("quiet");
    let place = asked(&dir, &root, None, LIMIT, NOW).continue_after;
    let text = dd(1, "kept") + &sw_vers(2) + &git(3, "kept") + &created("kept") + &git(4, "kept");
    log_file(&root, NAME, &text, 200);
    core_reads_at(&dir.join("store.db"), &root, NOW + 10);
    let place = asked(&dir, &root, place.as_deref(), LIMIT, NOW + 10).continue_after;
    log_file(&root, NAME, &(text + &past_the_shadow(git(5, "kept"))), 100);
    core_reads_at(&dir.join("store.db"), &root, NOW + 20);
    // Over rules that all judge here, so that `unevaluated` is empty.
    let args = args(&dir.join("store.db"), &root, place.as_deref(), LIMIT);
    let rules = crate::sigma::testing::process_kept();
    let a = read_with(&rules, &args, NOW + 20).ok().unwrap();
    assert_eq!(evaluator_of(&a).0, v1::EvaluatorState::Current);
    assert!(quiet(&a), "{a:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn with_no_watcher_an_answer_is_behind_and_never_quiet() {
    // No watcher reads the log, so lines written since the latest full check are read by
    // none: an answer says so, and a reader built before `evaluated` sees the collector not
    // running.
    let (dir, root, w) = scene("no-watcher");
    drop(w);
    let a = asked(&dir, &root, None, LIMIT, NOW);
    assert_eq!(
        evaluator_of(&a),
        (v1::EvaluatorState::Behind, v1::BehindReason::NoWatcher)
    );
    assert_eq!(
        a.collector.unwrap().state,
        v1::CollectorState::Behind as i32
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_watcher_whose_evaluator_did_not_write_last_or_left_lines_to_read_is_catching_up() {
    // Current rests on the evaluator's own writes: another evaluator wrote last, as after a
    // restart of the watcher in the same second, or of the evaluator's thread under an old
    // start time; or its last write left lines to read. Either way, behind.
    let (dir, root, w) = scene("catching-up");
    drop(w);
    let _lock = store::lock_watch(&dir).unwrap().unwrap();
    let lock = |evaluator: &str| {
        let text = format!("1791000000\nheartbeat{evaluator}\nready");
        std::fs::write(dir.join(store::WATCH_LOCK), text).unwrap();
    };
    let behind = (v1::EvaluatorState::Behind, v1::BehindReason::CatchingUp);
    for other in ["", " 8"] {
        lock(other);
        let a = asked(&dir, &root, None, LIMIT, NOW);
        assert_eq!(evaluator_of(&a), behind, "{other:?}");
        assert!(!quiet(&a));
    }
    lock(&format!(" {EVALUATOR}"));
    assert_eq!(
        evaluator_of(&asked(&dir, &root, None, LIMIT, NOW)).0,
        v1::EvaluatorState::Current
    );
    // A new evaluator whose write left lines to read is behind, and current once it wrote the
    // rest; then a backlog comes, and its first write is behind again, however fresh.
    lock(" 9");
    let mut conn = store::open(&dir.join("store.db")).unwrap();
    let mut r = events::Reader::load(&conn, &root).unwrap();
    r.by_evaluator(9);
    let more = [(1, behind.0), (u64::MAX, v1::EvaluatorState::Current)];
    let mut text = dd(1, "kept") + &sw_vers(2) + &git(3, "kept") + &created("kept");
    for (i, (budget, want)) in more.iter().chain(&more).copied().enumerate() {
        if i % 2 == 0 {
            text += &(sw_vers(4 + i as u64 * 2) + &sw_vers(5 + i as u64 * 2));
            log_file(&root, NAME, &text, 0);
        }
        r.relist(NOW, budget, |_, _| {});
        let tx = conn.transaction().unwrap();
        r.write(&tx, "events-1", "machine:mac", NOW, false)
            .unwrap()
            .unwrap();
        tx.commit().unwrap();
        r.wrote();
        let a = asked(&dir, &root, None, LIMIT, NOW);
        assert_eq!(evaluator_of(&a).0, want, "{budget}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_behind_and_silent_evaluator_says_a_check_holds_the_store_and_stalls_when_the_watcher_would_start_another()
 {
    // An evaluator whose last write left lines to read and that is silent past `LATE` is held by
    // a full check when one holds the store. With nobody holding it, it is catching up for as
    // long as the watcher itself lets an evaluator go without advancing, and stalled after.
    let (dir, root, _w) = scene("silent-with-lines-left");
    let text = dd(1, "kept") + &sw_vers(2) + &git(3, "kept") + &created("kept");
    log_file(&root, NAME, &(text + &sw_vers(4) + &sw_vers(5)), 0);
    let mut conn = store::open(&dir.join("store.db")).unwrap();
    let mut r = events::Reader::load(&conn, &root).unwrap();
    r.by_evaluator(EVALUATOR);
    r.relist(NOW, 1, |_, _| {});
    let tx = conn.transaction().unwrap();
    r.write(&tx, "events-1", "machine:mac", NOW, false)
        .unwrap()
        .unwrap();
    tx.commit().unwrap();
    let late = NOW + LATE + 1;
    assert_eq!(
        evaluator_of(&asked(&dir, &root, None, LIMIT, NOW + STALLED)),
        (v1::EvaluatorState::Behind, v1::BehindReason::CatchingUp)
    );
    assert_eq!(
        evaluator_of(&asked(&dir, &root, None, LIMIT, NOW + STALLED + 1)),
        (v1::EvaluatorState::Behind, v1::BehindReason::NotAdvancing)
    );
    std::fs::create_dir_all(dir.join(crate::osv::FOLDER)).unwrap();
    let mut check = crate::osv::lock_check(&dir, "run-1").unwrap();
    store::journal_note(&conn, NOW, "run-1", "run_started", "").unwrap();
    check.stage(v1::CheckStage::Downloading, NOW);
    check.stage(v1::CheckStage::Packages, NOW);
    check.hold_store();
    assert_eq!(
        evaluator_of(&asked(&dir, &root, None, LIMIT, late)),
        (v1::EvaluatorState::Behind, v1::BehindReason::StoreHeld)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_installed_collector_whose_log_folder_is_gone_or_cannot_be_listed_is_failed_at_the_answer() {
    use std::os::unix::fs::PermissionsExt;
    // The answer looks at the source itself, never only at the last conclusion: the launch
    // daemon is there and its log folder cannot be listed, or is not there at all, so the
    // collector failed, whatever the store says. Past every match, so that the answer reads no
    // line again.
    for gone in [false, true] {
        let (dir, root, _w) = scene(&format!("unlisted-{gone}"));
        let place = asked(&dir, &root, None, LIMIT, NOW).continue_after;
        let log = root.join(events::LOG);
        match gone {
            true => std::fs::remove_dir_all(&log).unwrap(),
            false => {
                std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o000)).unwrap()
            }
        }
        let a = asked(&dir, &root, place.as_deref(), LIMIT, NOW);
        if !gone {
            std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert_eq!(evaluator_of(&a).0, v1::EvaluatorState::Failed, "{gone}");
        assert!(a.evaluated.as_ref().unwrap().reason_text.is_some());
        assert_eq!(
            a.collector.as_ref().unwrap().state,
            v1::CollectorState::Failed as i32
        );
        assert!(!quiet(&a));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn a_collector_uninstalled_since_the_last_conclusion_is_not_installed_at_the_next_answer() {
    // Its launch daemon is gone: the answer says so at once, and the rules for file events
    // judge nothing, whatever the last conclusion said.
    let (dir, root, _w) = scene("uninstalled-since");
    std::fs::remove_file(root.join(events::PLIST)).unwrap();
    let _ = std::fs::remove_file(
        root.join(events::PLIST)
            .with_file_name("ai.nuanu.immunity.core.event-filter.plist"),
    );
    let a = asked(&dir, &root, None, LIMIT, NOW);
    assert_eq!(
        a.collector.as_ref().unwrap().state,
        v1::CollectorState::NotInstalled as i32
    );
    assert!(
        a.unevaluated
            .iter()
            .any(|u| u.detail_text.as_deref() == Some(NOT_INSTALLED))
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_refusal_the_collector_wrote_since_the_last_conclusion_is_seen_at_the_next_answer() {
    // The collector's state is judged from its own files at every answer: eslogger refused
    // after the evaluator last concluded, and the answer says so at once with what it printed,
    // never running until the next conclusion.
    let (dir, root, _w) = scene("refused-since");
    let said = root.join(events::LOG).join(events::ESLOGGER_SAID);
    std::fs::write(&said, "ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED\n").unwrap();
    let a = asked(&dir, &root, None, LIMIT, NOW);
    let c = a.collector.as_ref().unwrap();
    assert_eq!(
        (c.state, c.said_by.as_deref()),
        (v1::CollectorState::Refused as i32, Some("eslogger"))
    );
    assert!(!quiet(&a));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_line_waiting_past_the_evaluator_s_place_is_behind_once_it_was_silent_past_the_bound_however_fresh_the_files()
 {
    // No false calm. A whole line waits past where the evaluator read, and the evaluator has
    // not written since: a full check holds the store, or it stalled. The log's files can be
    // written a moment ago, again and again, by lines after it: what counts is how long the
    // evaluator has been silent, never when a file was last written.
    let (dir, root, _w) = scene("stalled");
    let text = dd(1, "kept") + &sw_vers(2) + &git(3, "kept") + &created("kept") + &dd(4, "kept");
    log_file(&root, NAME, &text, 0);
    let late = NOW + STALLED + 1;
    let a = asked(&dir, &root, None, LIMIT, late);
    assert_eq!(
        evaluator_of(&a),
        (v1::EvaluatorState::Behind, v1::BehindReason::NotAdvancing)
    );
    // Silent for no more than `LATE`, it is current; a line not yet whole waits for none.
    assert_eq!(
        evaluator_of(&asked(&dir, &root, None, LIMIT, NOW + LATE)).0,
        v1::EvaluatorState::Current
    );
    log_file(&root, NAME, &(text.clone() + "{\"schema"), 0);
    core_reads_at(&dir.join("store.db"), &root, NOW);
    assert_eq!(
        evaluator_of(&asked(&dir, &root, None, LIMIT, late)).0,
        v1::EvaluatorState::Current
    );
    // A file put in place of the one read, shorter than where that was read to, holds its
    // lines from its start.
    std::fs::remove_file(root.join(events::LOG).join(NAME)).unwrap();
    log_file(&root, NAME, &dd(9, "kept"), 0);
    assert_eq!(
        evaluator_of(&asked(&dir, &root, None, LIMIT, late)),
        (v1::EvaluatorState::Behind, v1::BehindReason::NotAdvancing)
    );
    log_file(&root, NAME, &(text + &dd(5, "kept")), 0);
    std::fs::create_dir_all(dir.join(crate::osv::FOLDER)).unwrap();
    let mut check = crate::osv::lock_check(&dir, "run-1").unwrap();
    let conn = store::open(&dir.join("store.db")).unwrap();
    store::journal_note(&conn, NOW, "run-1", "run_started", "").unwrap();
    // With no stage noted yet, or during downloading, the run lock is not held: still stalled.
    assert_eq!(
        evaluator_of(&asked(&dir, &root, None, LIMIT, late)),
        (v1::EvaluatorState::Behind, v1::BehindReason::NotAdvancing)
    );
    check.stage(v1::CheckStage::Downloading, NOW);
    assert_eq!(
        evaluator_of(&asked(&dir, &root, None, LIMIT, late)),
        (v1::EvaluatorState::Behind, v1::BehindReason::NotAdvancing)
    );
    check.stage(v1::CheckStage::Packages, NOW);
    assert_eq!(
        evaluator_of(&asked(&dir, &root, None, LIMIT, late)),
        (v1::EvaluatorState::Behind, v1::BehindReason::NotAdvancing)
    );
    check.hold_store();
    let a = asked(&dir, &root, None, LIMIT, late);
    assert_eq!(
        evaluator_of(&a),
        (v1::EvaluatorState::Behind, v1::BehindReason::StoreHeld)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_failed_reading_is_failed_with_its_reason_and_the_collector_failed() {
    let (dir, root, _w) = scene("failed");
    let conn = store::open(&dir.join("store.db")).unwrap();
    conn.execute(
        "INSERT INTO watcher_failed (what, at, detail) VALUES ('events', ?1, 'invented')",
        [NOW],
    )
    .unwrap();
    let a = asked(&dir, &root, None, LIMIT, NOW);
    assert_eq!(evaluator_of(&a).0, v1::EvaluatorState::Failed);
    assert_eq!(
        a.evaluated.as_ref().unwrap().reason_text.as_deref(),
        Some("invented")
    );
    assert_eq!(
        a.collector.unwrap().state,
        v1::CollectorState::Failed as i32
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rows_that_went_with_their_file_past_the_caller_s_place_are_told_gone() {
    // The caller's place is before two matches; their file leaves the log before it asks:
    // the answer gives nothing of them and says rows are gone, never a quiet empty answer.
    // The file was read to its end with its hour over, so a caller given them lost nothing.
    let (dir, root, _w) = scene("rows-gone");
    let conn = store::open(&dir.join("store.db")).unwrap();
    let id = store::id(&conn).unwrap();
    let totals = events::totals(&conn).unwrap();
    let before = Place::of(&id, 0, &totals).unwrap().to_string();
    let later = "exec-20261004T000013-20261004T010000.jsonl";
    log_file(&root, later, &git(5, "kept"), 100);
    core_reads_at(&dir.join("store.db"), &root, NOW + 5);
    let totals = events::totals(&conn).unwrap();
    std::fs::remove_file(root.join(events::LOG).join(NAME)).unwrap();
    core_reads_at(&dir.join("store.db"), &root, NOW + 10);
    let a = asked(&dir, &root, Some(&before), LIMIT, NOW + 10);
    assert!(a.matches.is_empty());
    assert!(a.evaluated.as_ref().unwrap().gone);
    assert!(!quiet(&a));
    assert_eq!(
        a.collector.unwrap().state,
        v1::CollectorState::Behind as i32
    );
    // A caller that had been given them is told nothing is gone.
    let given = Place::of(&id, 2, &totals).unwrap().to_string();
    assert!(
        !asked(&dir, &root, Some(&given), LIMIT, NOW + 10)
            .evaluated
            .unwrap()
            .gone
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_listed_match_whose_line_cannot_be_read_again_is_given_without_its_event_and_gone() {
    // The file left the log after the record was read and before its line: the match is
    // still given, by its position and rule, with no event, and the answer says so.
    let (dir, root, _w) = scene("line-gone");
    std::fs::write(root.join(events::LOG).join(NAME), "").unwrap();
    let a = asked(&dir, &root, None, LIMIT, NOW);
    assert_eq!(a.matches.len(), 2);
    assert!(a.matches.iter().all(|m| m.event.is_none()));
    assert!(a.evaluated.as_ref().unwrap().gone);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn counts_come_from_totals_that_only_grow_so_answers_read_on_add_up_whatever_the_rows_and_the_clock()
 {
    // Answers read on one from another add up to the lines read, none twice and none left
    // out. A row of counts aged out, or written under a clock set back, takes nothing from
    // what an answer gives: the totals only grow, and a place holds the totals it reached.
    let (dir, root, _w) = scene("totals");
    let store = dir.join("store.db");
    let starts = |a: &v1::Matches| a.evaluated.as_ref().unwrap().program_starts;
    let first = asked(&dir, &root, None, LIMIT, NOW);
    let text = dd(1, "kept") + &sw_vers(2) + &git(3, "kept") + &created("kept");
    // Read while the clock is ahead, then with it set back, a line that cannot be read.
    log_file(&root, NAME, &(text.clone() + &git(4, "kept")), 200);
    core_reads_at(&store, &root, NOW + 3600);
    log_file(&root, NAME, &(text + &git(4, "kept") + "not a line\n"), 100);
    core_reads_at(&store, &root, NOW);
    let conn = store::open(&store).unwrap();
    conn.execute("DELETE FROM event_count WHERE at < ?1", [NOW + 1])
        .unwrap();
    let second = asked(&dir, &root, first.continue_after.as_deref(), LIMIT, NOW);
    let e = second.evaluated.as_ref().unwrap();
    assert_eq!((e.program_starts, e.unreadable_lines), (1, 1));
    assert!(!e.gone);
    let third = asked(&dir, &root, second.continue_after.as_deref(), LIMIT, NOW);
    assert_eq!(starts(&third), 0);
    assert_eq!(starts(&first) + starts(&second), 4);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_start_not_judged_keeps_the_collector_from_running_for_a_reader_that_reads_only_its_state() {
    // A reader built before `evaluated` takes `running` for quiet: a start a rule could not judge
    // is not quiet, so the collector is said to be behind.
    let looked = events::Looked {
        state: events::RUNNING,
        silent_after: events::SILENT_AFTER,
        said: None,
        written: None,
        collects: true,
        kinds: std::array::from_fn(|_| Ok(())),
        forks: Ok(()),
        waiting: false,
        new_run: false,
        foreign: 0,
    };
    let source = events::Source::Read(Box::new(looked));
    let mut e = v1::Evaluated {
        state: v1::EvaluatorState::Current as i32,
        ..Default::default()
    };
    let state = |e: &v1::Evaluated| collector(None, e, &source).state;
    assert_eq!(state(&e), v1::CollectorState::Running as i32);
    e.not_judged = 1;
    assert_eq!(state(&e), v1::CollectorState::Behind as i32);
}

#[test]
fn every_rule_that_could_not_judge_a_start_is_named_with_its_starts_shipped_or_not() {
    // A rule the record names that this build no longer ships is named all the same, by the
    // name the record keeps, so an answer with a start not judged is never quiet. A rule not
    // judged for both reasons is named once for each with its own count.
    let screensaver = "elastic:48d7f54d-c29e-4430-93a9-9db6b5892270";
    let counts = BTreeMap::from([
        (
            (
                screensaver.to_string(),
                events::PARENT_NOT_KNOWN.to_string(),
            ),
            3,
        ),
        (
            (
                screensaver.to_string(),
                events::EFFECTIVE_PARENT_NOT_KNOWN.to_string(),
            ),
            4,
        ),
        (
            (
                "elastic:gone".to_string(),
                events::PARENT_NOT_KNOWN.to_string(),
            ),
            2,
        ),
    ]);
    let parent = v1::UnevaluatedReason::ParentNotKnown as i32;
    let effective = v1::UnevaluatedReason::EffectiveParentNotKnown as i32;
    let shipped = v1::Unevaluated {
        file: "macos/persistence_screensaver_engine_unexpected_child_process.yml".into(),
        name: Some(screensaver.into()),
        id_text: Some("48d7f54d-c29e-4430-93a9-9db6b5892270".into()),
        title_text: Some("Unexpected Child Process of macOS Screensaver Engine".into()),
        level: Some(v1::Level::Medium as i32),
        reason: parent,
        source: "elastic".into(),
        set: "Elastic's detection rules".into(),
        starts: Some(3),
        ..Default::default()
    };
    let shipped_effective = v1::Unevaluated {
        reason: effective,
        starts: Some(4),
        ..shipped.clone()
    };
    let gone = v1::Unevaluated {
        name: Some("elastic:gone".into()),
        reason: parent,
        starts: Some(2),
        ..Default::default()
    };
    assert_eq!(
        not_judged_unevaluated(Rules::shipped(), &counts),
        [shipped, shipped_effective, gone]
    );
}

#[test]
fn a_sequence_rule_is_told_as_not_watching_without_who_the_processes_are_or_its_file_events() {
    // A sequence keyed by the process it follows joins nothing on lines that do not say who the
    // processes are, and one with a step on a file event sees nothing while file events are not
    // collected: each is handed over as judging nothing, never left quiet.
    use crate::sequences::tests::{invented, rule_file};
    let on = Arrival::Kept(Some(1));
    let all = Arrivals::from([on, on, on, on, on]);
    let no_identity = Arrivals::from([Arrival::NotKept, on, on, Arrival::NotKept, on]);
    let why = v1::UnevaluatedReason::NotCollected as i32;
    let ok = [const { Ok(()) }; 7];
    let who = invented(&[rule_file("who", &["a", "b"], &["process.entity_id"], "9s")]);
    assert!(unevaluated(who, &ok, Some(&all), None).is_empty());
    let listed = unevaluated(who, &ok, Some(&no_identity), None);
    assert_eq!(
        (listed[0].reason, listed[0].fields_text.clone()),
        (why, vec!["process.entity_id".to_string()])
    );
    // The user of a file event is read from who the process that did it is.
    let user = invented(&[rule_file("user", &["f:x.txt", "a"], &["user.id"], "9s")]);
    assert!(unevaluated(user, &ok, Some(&all), None).is_empty());
    let listed = unevaluated(user, &ok, Some(&no_identity), None);
    assert_eq!(
        (listed[0].reason, listed[0].fields_text.clone()),
        (why, vec!["user.id".to_string()])
    );
    let host = invented(&[rule_file("host", &["a", "b"], &["host.id"], "9s")]);
    assert!(unevaluated(host, &ok, Some(&no_identity), None).is_empty());
    let not_collected: [Result<(), String>; 7] =
        std::array::from_fn(|_| Err("file events are not collected".to_string()));
    assert!(unevaluated(host, &not_collected, Some(&all), None).is_empty());
    let files = invented(&[rule_file("files", &["f:x.txt", "a"], &["host.id"], "9s")]);
    assert!(unevaluated(files, &ok, Some(&all), None).is_empty());
    let listed = unevaluated(files, &not_collected, Some(&all), None);
    assert_eq!(listed[0].reason, why);
}

#[test]
fn a_sequence_rule_keyed_by_a_field_its_collector_did_not_keep_is_told_as_not_watching() {
    // A file step keyed by the signer of the process that did it: only a collector that keeps
    // signatures writes it, and without it the key is absent on every line and the step never
    // matches, so the rule is handed over as judging nothing, never left quiet.
    use crate::sequences::tests::{invented, rule_file};
    let ok = [const { Ok(()) }; 7];
    let on = Arrival::Kept(Some(1));
    let all = Arrivals::from([on, on, on, on, on]);
    let unsigned = Arrivals::from([on, on, Arrival::NotKept, on, Arrival::NotKept]);
    let key = "process.code_signature.signing_id";
    let rules = invented(&[rule_file("sg", &["f:x.txt", "f:y.txt"], &[key], "9s")]);
    assert!(unevaluated(rules, &ok, Some(&all), None).is_empty());
    let listed = unevaluated(rules, &ok, Some(&unsigned), None);
    assert_eq!(
        (listed[0].reason, listed[0].fields_text.clone()),
        (
            v1::UnevaluatedReason::NotCollected as i32,
            vec![key.to_string()]
        )
    );
}

#[test]
fn a_sequence_rule_needs_what_each_of_its_steps_needs_and_is_named_for_a_line_of_any_of_their_kinds()
 {
    use crate::events::Lacked;
    use crate::sequences::tests::{invented, rule_file};
    use crate::sigma::Kind;
    let ok = [const { Ok(()) }; 7];
    let on = Arrival::Kept(Some(1));
    let no_identity = Arrivals::from([Arrival::NotKept, on, on, Arrival::NotKept, on]);
    // One step reads the parent's arguments, the first or the second, so the rule needs who the
    // processes are.
    let parent = |id: &str, key: &str, step: &str| {
        invented(&[rule_file(id, &["a", "b"], &[key], "9s").replace(
            &format!("process.command_line|contains: ' {step} '"),
            &format!("process.command_line|contains: ' {step} '\n    process.parent.args: 'x'"),
        )])
    };
    let keyed = [
        parent("pa", "host.id", "a"),
        parent("pb", "host.id", "b"),
        parent("pp", "process.entity_id", "b"),
    ];
    for rules in keyed {
        assert!(rules.rules[0].reads_parent_args());
        assert!(unevaluated(rules, &ok, Some(&no_identity), None).len() == 1);
    }
    // A line of either kind of its steps that did not say who its process is names the rule.
    let rules = invented(&[rule_file(
        "lk",
        &["f:x.txt", "a"],
        &["process.entity_id"],
        "9s",
    )]);
    let all = Arrivals::from([on, on, on, on, on]);
    let lacking = |kinds: &[Kind]| {
        let mut lacked = Lacked::default();
        for kind in kinds {
            lacked.line(*kind, 0, 0);
        }
        unevaluated(rules, &ok, Some(&all), Some(&lacked)).len()
    };
    assert_eq!(lacking(&[]), 0);
    assert_eq!(lacking(&[Kind::Process]), 1);
    assert_eq!(lacking(&[Kind::File]), 1);
    assert_eq!(lacking(&[Kind::Process, Kind::File]), 1);
}

#[test]
fn with_signature_maps_codesign_fields_and_preserves_base_process() {
    let base = v1::Process {
        executable_text: whole("/usr/bin/tool"),
        pid: Some(42),
        ..Default::default()
    };
    let out = codesign::with_signature(
        base,
        codesign::Signed {
            signing_id: Some("com.example.tool"),
            team_id: Some("TEAM123456"),
            platform_binary: Some(false),
            codesigning_flags: Some(0x2200_0001),
        },
    );
    assert_eq!(out.executable_text, "/usr/bin/tool");
    assert_eq!(out.pid, Some(42));
    assert_eq!(out.signing_id_text.as_deref(), Some("com.example.tool"));
    assert_eq!(out.team_id_text.as_deref(), Some("TEAM123456"));
    assert_eq!(out.platform_binary, Some(false));
    assert_eq!(out.codesigning_flags, Some(0x2200_0001));
    // Negative or out-of-u32 flags become absent rather than wrapping.
    let bad = codesign::with_signature(
        v1::Process::default(),
        codesign::Signed {
            signing_id: None,
            team_id: None,
            platform_binary: None,
            codesigning_flags: Some(-1),
        },
    );
    assert_eq!(bad.codesigning_flags, None);
}

#[test]
fn rehydrate_start_attaches_parent_and_responsible_and_event_vs_event_cut_keep_redaction_mode() {
    use std::sync::Arc;
    // Build a log containing a parent start (pid 401) and a child start (pid 402, parent 401).
    let dir = crate::common::Scratch::new("matches-rehydrate");
    let log = dir.join(events::LOG);
    std::fs::create_dir_all(&log).unwrap();
    let token = format!("{}{}", "ghp_", "0123456789abcdef0123456789abcdef0123");
    let parent_line = format!(
        r#"{{"schema_version":1,"version":10,"seq_num":1,"global_seq_num":1,"time":"2026-10-04T00:00:01.000000Z","process":{{"executable":{{"path":"/bin/zsh"}}}},"event":{{"exec":{{"args":["/bin/sh","-c","echo {token}"],"target":{{"executable":{{"path":"/bin/sh"}},"audit_token":{{"pid":401,"euid":501,"pidversion":9401}},"ppid":1,"parent_audit_token":{{"pid":1,"pidversion":1}}}}}}}}}}"#
    );
    let file = log.join(NAME);
    std::fs::write(&file, format!("{parent_line}\n")).unwrap();
    let inode = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&file).unwrap().ino()
    };
    let mut child = Evidence::Start(events::ProcessStart {
        timestamp: "2026-10-04T00:00:02.000000Z".to_string(),
        executable: "/bin/dd".to_string(),
        args: vec!["dd".to_string()],
        parent_executable: Some("/bin/sh".to_string()),
        working_directory: None,
        pid: 402,
        parent_pid: Some(401),
        user_id: Some(501),
        signing_id: None,
        team_id: None,
        platform_binary: None,
        who: Box::new(events::Who {
            parent: events::Identity {
                pid: Some(401),
                pid_version: Some(9401),
                ..Default::default()
            },
            ..Default::default()
        }),
        kept: 0,
        parent_seen: None,
        responsible_program: None,
    });
    let parent = crate::parents::Parent {
        origin: None,
        found: crate::parents::Found::OwnStart,
        program: Some(Arc::from("/bin/sh")),
        cause: None,
        at: Some(crate::parents::LinePlace {
            file: NAME.to_string(),
            inode,
            offset: 0,
        }),
        args: None,
        signer: None,
    };
    let resp: Arc<str> = Arc::from("/Applications/Terminal.app/Contents/MacOS/Terminal");
    let len = rehydrate_start(&dir.0, &mut child, Some(&parent), Some(&resp)).unwrap();
    assert_eq!(len, parent_line.len() + 1);
    // `event` cuts raw parent arguments read from the log.
    let v1::Event {
        body: Some(v1::event::Body::ProgramStart(raw_msg)),
    } = event(&child, None, &Default::default())
    else {
        panic!("expected ProgramStart");
    };
    assert_eq!(
        raw_msg.responsible_program_text.as_deref(),
        Some("/Applications/Terminal.app/Contents/MacOS/Terminal")
    );
    let ps = raw_msg.parent_seen.as_ref().unwrap();
    assert_eq!(ps.executable_text.as_deref(), Some("/bin/sh"));
    assert_eq!(ps.cuts.len(), 1);
    assert!(ps.args_text.iter().all(|a| !a.contains(&token)));
    // `event_cut` reads stored-form parent arguments (recognising existing redaction marks).
    let stored_args = Args::raw(match &child {
        Evidence::Start(s) => s.parent_seen.as_ref().unwrap().args.as_deref().unwrap(),
        _ => unreachable!(),
    })
    .store();
    if let Evidence::Start(s) = &mut child {
        s.parent_seen.as_mut().unwrap().args = Some(stored_args);
    }
    let v1::Event {
        body: Some(v1::event::Body::ProgramStart(cut_msg)),
    } = event_cut(&child, &Args::raw(&["dd".to_string()]), &Default::default())
    else {
        panic!("expected ProgramStart");
    };
    let ps_cut = cut_msg.parent_seen.as_ref().unwrap();
    assert_eq!(ps_cut.cuts.len(), 1);
    assert_eq!(ps_cut.args_text, ps.args_text);
    // A file event is untouched and reads 0 bytes.
    let mut file_ev = Evidence::File(events::FileEvent {
        timestamp: "2026-10-04T00:00:02.000000Z".to_string(),
        action: "create",
        path: "/tmp/a".to_string(),
        source: None,
        attribute: None,
        executable: "/bin/cp".to_string(),
        instigator: events::Identity::default(),
        kept: 0,
        ..Default::default()
    });
    assert_eq!(
        rehydrate_start(&dir.0, &mut file_ev, Some(&parent), Some(&resp)).unwrap(),
        0
    );
}

#[test]
fn answered_byte_budget_sums_match_lines_and_rehydrated_parent_lines() {
    // Each match adds its own line's length (~400 KiB) and its parent's line's length (~300 KiB)
    // to the page budget (`BYTES`), so summing crosses 4 MiB after 6 matches, while subtracting
    // or multiplying either length stops at a different count.
    let (dir, root) = installed_root("matches-budget-sum");
    let parent_pad = "p".repeat(300 << 10);
    let child_pad = "c".repeat(400 << 10);
    let mut text = format!(
        r#"{{"schema_version":1,"version":10,"seq_num":1,"global_seq_num":1,"time":"2026-10-04T00:00:01.000000Z","process":{{"executable":{{"path":"/bin/zsh"}},"audit_token":{{"pid":1,"pidversion":1}},"start_time":"2026-10-04T00:00:00.000000Z"}},"event":{{"exec":{{"args":["deploy","{parent_pad}"],"target":{{"executable":{{"path":"/Users/example/bin/deploy"}},"audit_token":{{"pid":401,"euid":501,"pidversion":9401}},"start_time":"2026-10-04T00:00:01.000000Z","parent_audit_token":{{"pid":1,"pidversion":1}},"ppid":1}}}}}}}}"#
    );
    text.push('\n');
    for i in 0..8u64 {
        let seq = i + 2;
        let pid = 402 + i;
        let ver = 9402 + i;
        text.push_str(&format!(
            r#"{{"schema_version":1,"version":10,"seq_num":{seq},"global_seq_num":{seq},"time":"2026-10-04T00:00:02.000002Z","process":{{"executable":{{"path":"/Users/example/bin/deploy"}},"audit_token":{{"pid":401,"pidversion":9401}},"start_time":"2026-10-04T00:00:01.000000Z"}},"event":{{"exec":{{"args":["dd","if=/dev/zero","bs=1","count=1","{child_pad}"],"cwd":{{"path":"/Users/example"}},"target":{{"executable":{{"path":"/bin/dd"}},"audit_token":{{"pid":{pid},"euid":501,"pidversion":{ver}}},"start_time":"2026-10-04T00:00:02.000000Z","parent_audit_token":{{"pid":401,"pidversion":9401}},"ppid":401,"signing_id":"com.apple.dd","team_id":null,"is_platform_binary":true}}}}}}}}"#
        ));
        text.push('\n');
    }
    log_file(&root, NAME, &text, 100);
    let store = dir.join("store.db");
    core_reads(&store, &root);
    let _watch = watching(&dir.0, &root);
    let args = args(&store, &root, None, 20);
    let answer = read_with(Rules::shipped(), &args, NOW).ok().unwrap();
    assert_eq!(
        (answer.matches.len(), answer.not_judged.len(), answer.more),
        (6, 0, true)
    );
}

#[test]
fn process_instance_joins_same_image_within_one_run_and_is_absent_without_run_or_pid_version() {
    let run1 = Some(20261004000013);
    let run2 = Some(20261004010000);
    let w = instance(run1, Some(401), Some(9401)).expect("word given when all three are known");
    // Changing any of run, pid or pid version gives a different word.
    assert_ne!(
        instance(run2, Some(401), Some(9401)).as_deref(),
        Some(w.as_str())
    );
    assert_ne!(
        instance(run1, Some(402), Some(9401)).as_deref(),
        Some(w.as_str())
    );
    assert_ne!(
        instance(run1, Some(401), Some(9402)).as_deref(),
        Some(w.as_str())
    );
    // Missing run, pid or pid version gives no word.
    assert_eq!(instance(None, Some(401), Some(9401)), None);
    assert_eq!(instance(run1, None, Some(9401)), None);
    assert_eq!(instance(run1, Some(401), None), None);

    let start = Evidence::Start(events::ProcessStart {
        timestamp: "2026-10-04T00:00:02.000000Z".to_string(),
        executable: "/bin/dd".to_string(),
        args: vec!["dd".to_string()],
        parent_executable: Some("/bin/sh".to_string()),
        working_directory: None,
        pid: 402,
        parent_pid: Some(401),
        user_id: Some(501),
        signing_id: None,
        team_id: None,
        platform_binary: None,
        who: Box::new(events::Who {
            pid_version: Some(9402),
            instigator: events::Identity {
                pid: Some(402),
                pid_version: Some(9401),
                ..Default::default()
            },
            parent: events::Identity {
                pid: Some(401),
                pid_version: Some(9300),
                ..Default::default()
            },
            responsible: events::Identity {
                pid: Some(300),
                pid_version: Some(9200),
                ..Default::default()
            },
            ..Default::default()
        }),
        kept: 0,
        parent_seen: None,
        responsible_program: None,
    });
    let file_ev = Evidence::File(events::FileEvent {
        timestamp: "2026-10-04T00:00:03.000000Z".to_string(),
        action: "create",
        path: "/Users/example/a".to_string(),
        source: None,
        attribute: None,
        executable: "/bin/dd".to_string(),
        instigator: events::Identity {
            pid: Some(402),
            pid_version: Some(9402),
            ..Default::default()
        },
        kept: 0,
        ..Default::default()
    });
    let v1::Event {
        body: Some(v1::event::Body::ProgramStart(ps)),
    } = event(&start, run1, &Default::default())
    else {
        panic!("expected ProgramStart");
    };
    let v1::Event {
        body: Some(v1::event::Body::FileEvent(fe)),
    } = event(&file_ev, run1, &Default::default())
    else {
        panic!("expected FileEvent");
    };
    let expected = |pid, ver| instance(run1, Some(pid), Some(ver));
    assert_eq!(ps.process.as_ref().unwrap().instance, expected(402, 9402));
    assert_eq!(
        ps.instigator.as_ref().unwrap().instance,
        expected(402, 9401)
    );
    assert_eq!(ps.parent.as_ref().unwrap().instance, expected(401, 9300));
    assert_eq!(
        ps.responsible.as_ref().unwrap().instance,
        expected(300, 9200)
    );
    assert_eq!(
        fe.instigator.as_ref().unwrap().instance,
        ps.process.as_ref().unwrap().instance
    );
    // Stored finding evidence has no line place, so `event_cut` leaves `instance` absent.
    let v1::Event {
        body: Some(v1::event::Body::ProgramStart(cut)),
    } = event_cut(&start, &Args::raw(&["dd".to_string()]), &Default::default())
    else {
        panic!("expected ProgramStart");
    };
    assert_eq!(cut.process.as_ref().unwrap().instance, None);
    assert_eq!(cut.instigator.as_ref().unwrap().instance, None);
    assert_eq!(cut.parent.as_ref().unwrap().instance, None);
    assert_eq!(cut.responsible.as_ref().unwrap().instance, None);
    let v1::Event {
        body: Some(v1::event::Body::FileEvent(cut_fe)),
    } = event_cut(&file_ev, &Args(Vec::new()), &Default::default())
    else {
        panic!("expected FileEvent");
    };
    assert_eq!(cut_fe.instigator.as_ref().unwrap().instance, None);
}

#[test]
fn rare_file_kind_rules_are_unevaluated_with_their_kind_named_until_collected_and_events_carry_action_and_attribute()
 {
    let make_rule = |id: &str, kind: &str| -> &'static str {
        let rec = crate::sigma::testing::record_of(&crate::sigma::ELASTIC, "\"high\"", "").replace(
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
    let rules = crate::sigma::Rules::load_as(
        &crate::sigma::ELASTIC,
        &[
            (
                "create.yml",
                make_rule("00000000-0000-4000-8000-000000000031", "create"),
            ),
            (
                "del.yml",
                make_rule("00000000-0000-4000-8000-000000000032", "deleteextattr"),
            ),
            (
                "gk.yml",
                make_rule(
                    "00000000-0000-4000-8000-000000000033",
                    "gatekeeper_user_override",
                ),
            ),
        ],
    );
    let ok_all = [const { Ok(()) }; 7];
    let earlier = [
        Ok(()),
        Ok(()),
        Err(events::KIND_NOT_COLLECTED.to_string()),
        Err(events::KIND_NOT_COLLECTED.to_string()),
        Err(events::KIND_NOT_COLLECTED.to_string()),
        Err(events::KIND_NOT_COLLECTED.to_string()),
        Ok(()),
    ];
    let replaced = std::array::from_fn(|_| Err(events::REPLACED.to_string()));
    let no_gk = [
        Ok(()),
        Ok(()),
        Ok(()),
        Err(events::KIND_NOT_COLLECTED.to_string()),
        Ok(()),
        Ok(()),
        Ok(()),
    ];
    let none = crate::events::Arrivals::default();

    // Earlier collector: create is evaluated; rare kinds are unevaluated naming their kind.
    let list = unevaluated(&rules, &earlier, Some(&none), None);
    assert_eq!(list.len(), 2, "{list:?}");
    assert_eq!(list[0].reason, v1::UnevaluatedReason::NotCollected as i32);
    assert_eq!(
        list[0].detail_text.as_deref(),
        Some(format!("deleteextattr: {}", events::KIND_NOT_COLLECTED).as_str())
    );
    assert_eq!(
        list[1].detail_text.as_deref(),
        Some(format!("gatekeeper_user_override: {}", events::KIND_NOT_COLLECTED).as_str())
    );

    // macOS without gatekeeper_user_override: only gatekeeper_user_override is unevaluated.
    let list = unevaluated(&rules, &no_gk, Some(&none), None);
    assert_eq!(list.len(), 1);
    assert_eq!(
        list[0].id_text.as_deref(),
        Some("00000000-0000-4000-8000-000000000033")
    );
    assert!(
        list[0]
            .detail_text
            .as_deref()
            .unwrap()
            .starts_with("gatekeeper_user_override: ")
    );

    // Replaced daemon: all three are unevaluated (create without rare prefix, rare with kind prefix).
    let list = unevaluated(&rules, &replaced, Some(&none), None);
    assert_eq!(list.len(), 3);
    assert_eq!(list[0].detail_text.as_deref(), Some(events::REPLACED));
    assert_eq!(
        list[1].detail_text.as_deref(),
        Some(format!("deleteextattr: {}", events::REPLACED).as_str())
    );

    // Full collector: none unevaluated.
    assert!(unevaluated(&rules, &ok_all, Some(&none), None).is_empty());

    // A rule of the core's own names its kind too, and is not counted as judging without it.
    let own = crate::sigma::Rules::load_as(&crate::sigma::IMMUNITY, crate::sigma::IMMUNITY_SHIPPED);
    assert!(unevaluated(&own, &ok_all, Some(&none), None).is_empty());
    let list = unevaluated(&own, &earlier, Some(&none), None);
    let not = v1::UnevaluatedReason::NotCollected as i32;
    assert!(list.iter().all(|u| u.reason == not), "{list:?}");
    let said: Vec<_> = list.iter().map(|u| u.detail_text.clone()).collect();
    let kinds = ["btm_launch_item_add", "openssh_login", "openssh_login"];
    let why = kinds.map(|k| Some(format!("{k}: {}", events::KIND_NOT_COLLECTED)));
    assert_eq!(said, why);

    // A translated file rule with an unknown kind is reported in `unevaluated` as `not_parsed`
    // even when every file kind is collected.
    let bad = crate::sigma::Rules::load_as(
        &crate::sigma::ELASTIC,
        &[(
            "bad.yml",
            make_rule("00000000-0000-4000-8000-000000000034", "open"),
        )],
    );
    let bad_list = unevaluated(&bad, &ok_all, Some(&none), None);
    assert_eq!(bad_list.len(), 1, "{bad_list:?}");
    assert_eq!(bad_list[0].reason, v1::UnevaluatedReason::NotParsed as i32);
    assert_eq!(
        bad_list[0].detail_text.as_deref(),
        Some("the translation's `kinds` names a kind this build does not know: open")
    );

    // Event conversion carries FileAction::Deleteextattr + attribute_text and GatekeeperUserOverride.
    let del_ev = Evidence::File(events::FileEvent {
        timestamp: "2026-10-04T00:00:01Z".into(),
        action: "deleteextattr",
        path: "/Users/example/tool.dmg".into(),
        source: None,
        attribute: Some("com.apple.quarantine".into()),
        executable: "/usr/bin/xattr".into(),
        instigator: events::Identity::default(),
        kept: 0,
        ..Default::default()
    });
    let v1::Event {
        body: Some(v1::event::Body::FileEvent(fe)),
    } = event(&del_ev, None, &Default::default())
    else {
        panic!("expected FileEvent");
    };
    assert_eq!(fe.action, v1::FileAction::Deleteextattr as i32);
    assert_eq!(fe.attribute_text.as_deref(), Some("com.apple.quarantine"));

    let gk_ev = Evidence::File(events::FileEvent {
        timestamp: "2026-10-04T00:00:02Z".into(),
        action: "gatekeeper_user_override",
        path: "/Applications/Invented.app".into(),
        source: None,
        attribute: None,
        executable: "/usr/sbin/spctl".into(),
        instigator: events::Identity::default(),
        kept: 0,
        ..Default::default()
    });
    let v1::Event {
        body: Some(v1::event::Body::FileEvent(fe)),
    } = event(&gk_ev, None, &Default::default())
    else {
        panic!("expected FileEvent");
    };
    assert_eq!(fe.action, v1::FileAction::GatekeeperUserOverride as i32);
    assert_eq!(fe.attribute_text, None);

    // When `collects` fails to read with a system error, `answered` propagates that failed
    // coverage reason into `unevaluated`'s detail_text for file rules.
    let (dir, root, _w) = scene("failed-collects-reason");
    let collects_path = root.join(events::COLLECTS);
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&collects_path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let mut conn = store::open(&dir.join("store.db")).unwrap();
        let tx = conn.transaction().unwrap();
        events::read(
            &tx,
            "run-2",
            "machine:mac",
            &root,
            NOW + 5,
            events::tidy_job(&root),
        )
        .unwrap();
        tx.commit().unwrap();
        std::fs::set_permissions(&collects_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    let a = asked(&dir, &root, None, LIMIT, NOW + 6);
    assert!(
        a.unevaluated.iter().any(|u| {
            u.reason == v1::UnevaluatedReason::NotCollected as i32
                && u.detail_text
                    .as_deref()
                    .is_some_and(|d| d.contains("Permission denied"))
        }),
        "{:?}",
        a.unevaluated
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_rule_for_a_file_kind_dropped_from_the_collector_since_the_last_reading_is_named_unevaluated() {
    // No false calm. The stored level says every file kind is collected, and before the next
    // reading the collector's record on disk names only exec, create and rename: rules on the
    // dropped rare kinds must appear in `unevaluated` with `not_collected` and their kind named,
    // while `file_events_collected` stays true for create and rename.
    let (dir, root) = installed_root("dropped-file-kinds");
    let _watcher = watching(&dir, &root);
    let full = r#"["/usr/bin/eslogger","exec","create","rename","deleteextattr","gatekeeper_user_override"]"#;
    std::fs::write(root.join(events::COLLECTS), full).unwrap();
    log_file(&root, NAME, &(git(1, "kept") + &created("kept")), 300);
    core_reads(&dir.join("store.db"), &root);

    let gatekeeper = "elastic:8154d01d-04d1-4695-bcbb-95a1bb606355";
    let textedit = "elastic-behaviour:0c33446f-8d07-41c3-805f-885df2bc60ed";
    let create_only = "sigma:e710a880-1f18-4417-b6a0-b5afdf7e3023";

    let before = asked(&dir, &root, None, LIMIT, NOW);
    assert!(before.collector.as_ref().unwrap().file_events_collected);
    assert!(
        before
            .unevaluated
            .iter()
            .all(|u| u.name.as_deref() != Some(gatekeeper) && u.name.as_deref() != Some(textedit)),
        "{:?}",
        before.unevaluated
    );

    let earlier = r#"["/usr/bin/eslogger","exec","create","rename"]"#;
    std::fs::write(root.join(events::COLLECTS), earlier).unwrap();

    let after = asked(&dir, &root, None, LIMIT, NOW);
    assert!(after.collector.as_ref().unwrap().file_events_collected);
    assert!(
        after
            .unevaluated
            .iter()
            .all(|u| u.name.as_deref() != Some(create_only))
    );
    for (name, kind) in [
        (gatekeeper, "gatekeeper_user_override"),
        (textedit, "deleteextattr"),
    ] {
        let entry = after
            .unevaluated
            .iter()
            .find(|u| u.name.as_deref() == Some(name))
            .unwrap_or_else(|| panic!("missing {name} in unevaluated"));
        assert_eq!(entry.reason, v1::UnevaluatedReason::NotCollected as i32);
        assert_eq!(
            entry.detail_text.as_deref(),
            Some(format!("{kind}: {}", events::KIND_NOT_COLLECTED).as_str())
        );
    }
}

mod signer;
mod status;
