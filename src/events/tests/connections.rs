//! Promises of the connections as events, on invented lines as the filter writes them and invented rules in
//! the form of Elastic's translated ones: none is counted as watched where none is collected, a loss
//! is told with its number, one whose process is not known matches no rule about a process, and
//! what the other side chose is given only as data.

use super::sequences::{
    ask, file, finding_of, logged, not_judged_by, reader, recorded, row, shadowed, store, whole,
    write,
};
use super::*;
use crate::contract::v1;
use crate::sequences::tests::{at, invented, rule_file, start};
use crate::sigma::{Branch, ELASTIC, Loaded, Placement, Reason, Rules};
use serde_json::Value;
use std::collections::BTreeSet;

const NOW: i64 = 1_791_090_000;

/// One line of the writer's: `seq`, at `ms` of the day, holding `event`.
fn envelope(seq: u64, ms: i64, event: Value) -> String {
    json!({"schema_version": 1, "seq_num": seq, "time": at(ms), "event": event}).to_string()
}

/// A TCP connection of the process that `sequences::tests::start(n, ..)` starts, to
/// 198.51.100.7 port 443 from 192.0.2.10 port 50000, with `more` in place of what it says.
fn connection(seq: u64, ms: i64, n: i64, more: Value) -> String {
    let mut c = json!({"pid": 900 + n, "pid_version": 20_000 + 2 * n, "direction": "out",
        "protocol": 6, "remote_address": "198.51.100.7", "remote_port": 443,
        "local_address": "192.0.2.10", "local_port": 50_000});
    for (key, value) in more.as_object().unwrap() {
        match value {
            Value::Null => drop(c.as_object_mut().unwrap().remove(key)),
            _ => c[key] = value.clone(),
        }
    }
    envelope(seq, ms, json!({ "connection": c }))
}

fn started(seq: u64, ms: i64) -> String {
    envelope(seq, ms, json!({"started": {}}))
}

/// The filter's line that a writer came at `at`, or that it went.
fn attached(at: Option<i64>) -> String {
    json!({"schema_version": 1,
        "event": {"connections": {"at": at.unwrap_or(NOW), "attached": at.is_some()}}})
    .to_string()
}

/// Appends these lines to the log: where each begins.
fn connected(root: &Path, lines: &[String]) -> Vec<u64> {
    let lines: Vec<_> = lines.iter().map(|l| (file(0, 0), l.clone())).collect();
    logged(root, &lines)
}

/// One rule about connections as the translator writes one, `sel` its one selection's fields.
fn rule(id: &str, sel: &str, condition: &str) -> String {
    format!(
        "title: Invented {id}\nid: {id}\nstatus: test\nlevel: high\n\
         logsource: {{\"product\": \"macos\", \"category\": \"network_connection\"}}\n\
         detection:\n  sel: {{{sel}}}\n  condition: {condition}\n{}",
        crate::sigma::testing::record_of(&ELASTIC, "\"high\"", "")
    )
}

/// The start of the process `n` a second into the day, in the collector's log.
fn program(root: &Path, n: u64) {
    logged(root, &[(file(0, 0), start(n, 1_000, &["x"], "k").line())]);
}

fn now(conn: &Connection) -> Level {
    level(conn, NOW).unwrap().unwrap()
}

/// The level's `connections` as the contract gives them.
fn told(conn: &Connection) -> v1::Connections {
    message(&now(conn)).connections.unwrap()
}

/// Of the last day: the events beside program starts read, lost, lost with a number not known,
/// and not made out.
fn day(conn: &Connection) -> (i64, i64, i64, i64) {
    let d = now(conn).files.last_day;
    (d.files, d.lost, d.unknown_gaps, d.unreadable)
}

#[test]
fn no_rule_about_connections_watches_before_a_writer_came_once_it_went_or_in_a_new_run() {
    let rules = invented(&[rule("net", "\"destination.port\": 443", "sel")]);
    let (dir, root, mut conn) = store("conn-calm");
    let check = |conn: &mut Connection, since: Option<i64>, stage: &str| {
        // The lines read say it, and no conclusion is waited for.
        let mut r = reader(conn, &root, rules);
        r.relist(NOW, u64::MAX, |_, _| {});
        assert!(write(conn, &mut r, false, true));
        assert_eq!(r.left, counts::left(conn).unwrap(), "{stage}");
        let collected = since.is_some();
        assert_eq!(told(conn).collected, collected, "{stage}");
        assert_eq!(told(conn).since_at, since, "{stage}");
        assert_eq!(told(conn).not_collected_reason.is_none(), collected);
        let now = crate::status::rules_now_of(rules, Some(&now(conn)), true);
        assert_eq!(now.connection_rules, 1);
        let watching = u64::from(collected);
        assert_eq!(now.watching_connection_rules, Some(watching), "{stage}");
        assert_eq!(now.watching_rules, Some(watching), "{stage}");
        let not_watching: Vec<i32> = now.not_watching.iter().map(|n| n.reason).collect();
        let why = v1::NotWatchingReason::ConnectionsNotCollected as i32;
        assert_eq!(not_watching, vec![why; usize::from(!collected)], "{stage}");
        let answer = ask(rules, &dir.join("store.db"), &root, None);
        let reasons: Vec<i32> = answer.unevaluated.iter().map(|u| u.reason).collect();
        let why = v1::UnevaluatedReason::NotCollected as i32;
        assert_eq!(reasons, vec![why; usize::from(!collected)], "{stage}");
    };
    program(&root, 1);
    whole(&mut conn, &root, rules);
    check(&mut conn, None, "no writer");
    connected(&root, &[attached(Some(NOW - 9))]);
    check(&mut conn, Some(NOW - 9), "a writer came");
    connected(
        &root,
        &[connection(1, 2_000, 1, json!({"remote_port": 80}))],
    );
    check(&mut conn, Some(NOW - 9), "it goes on");
    connected(&root, &[attached(None)]);
    check(&mut conn, None, "it went");
    connected(&root, &[attached(Some(NOW - 5))]);
    check(&mut conn, Some(NOW - 5), "another came");
    // A look at the files takes it away before a line of the new run is read.
    let again = start(1, 5_000, &["x"], "k").line();
    let looked = |conn: &Connection| {
        let source = source_now(conn, &root, NOW).unwrap();
        let served = level::serve(level(conn, NOW).unwrap(), None, Some(&source), NOW);
        served.unwrap().files.kinds[CONNECTION_AT].collected
    };
    assert!(looked(&conn));
    logged(&root, &[(file(1, 1), again)]);
    assert!(!looked(&conn));
    check(&mut conn, None, "a new run of the collector");
}

#[test]
fn every_shipped_rule_about_connections_is_named_as_not_watching_until_they_are_collected() {
    let rules = Rules::shipped();
    let (dir, root, mut conn) = store("conn-shipped");
    let ids = |of: &dyn Fn(&Loaded) -> bool| -> BTreeSet<String> {
        (rules.rules.iter())
            .filter(|l| l.file_kinds & CONNECTION != 0 && of(l))
            .map(|l| l.meta.as_ref().unwrap().name.clone())
            .collect()
    };
    let about = ids(&|_| true);
    let part = ids(&|l| matches!(l.placement, Placement::InPart(_)));
    assert_eq!((about.len(), part.len()), (25, 7));
    // Those of one event are among them, and the sequences with a step over a connection.
    assert_eq!(ids(&|l| l.sequence.is_none()).len(), 2);
    let full = ids(&|l| l.placement == Placement::Evaluated);
    let built = rules.groups().1.len();
    // The rules `immunity status` and `immunity rules` name as not watching for want of
    // connections, those evaluated in full and those in part, how many the texts count in part
    // here, and those `immunity matches` names.
    let told = |conn: &Connection| {
        let level = now(conn);
        let named = |r: v1::RulesNow| {
            // The build's own count, whatever this Mac gives, as a client of 1.91.0 reads it.
            assert_eq!(r.in_part, built as u64);
            let here = crate::text::in_part_here(&r);
            let names = |of: Vec<v1::NotWatching>| -> BTreeSet<String> {
                let why = v1::NotWatchingReason::ConnectionsNotCollected as i32;
                let of = of.into_iter().filter(|n| n.reason == why);
                of.map(|n| n.rule.unwrap().name).collect()
            };
            (names(r.not_watching), names(r.in_part_not_watching), here)
        };
        let status = named(crate::status::rules_now_of(rules, Some(&level), true));
        let listed = crate::rules_answer::rules_answer(Some(&level), true, None, true, NOW);
        // What the build evaluates is the same, whatever this Mac gives.
        assert_eq!(listed.in_part.len(), built);
        assert_eq!(listed.totals.unwrap().in_part, built as u64);
        assert_eq!(named(listed.now.unwrap()), status);
        let why = v1::UnevaluatedReason::NotCollected as i32;
        let answer = ask(rules, &dir.join("store.db"), &root, None);
        let matches: BTreeSet<String> = (answer.unevaluated.into_iter())
            .filter(|u| u.reason == why)
            .filter_map(|u| u.name)
            .filter(|name| about.contains(name))
            .collect();
        (status, matches)
    };
    program(&root, 1);
    // A line of each kind that tells what the collector keeps.
    connected(
        &root,
        &[crate::sequences::tests::created(
            1, 1_500, "a.txt", 902, 1_000,
        )],
    );
    whole(&mut conn, &root, rules);
    let ((old, new, in_part), matches) = told(&conn);
    assert_eq!((&old, &new, &matches), (&full, &part, &about));
    connected(&root, &[attached(Some(NOW - 9))]);
    whole(&mut conn, &root, rules);
    let none = BTreeSet::new();
    let given = in_part + part.len() as u64;
    assert_eq!(told(&conn), ((none.clone(), none.clone(), given), none));
}

#[test]
fn a_start_a_step_of_a_sequence_over_connections_cannot_judge_costs_nothing_until_they_are_given() {
    // Its last step is a shell's start by a program the log does not give here.
    let id = "c3f5e1d8-910e-43b4-8d44-d748e498ca86";
    let of = |(_, text): &&(&str, &str)| text.contains(&format!("\"rule_id\": \"{id}\""));
    let shipped = ELASTIC.files.iter().find(of).unwrap().1;
    let rules = invented(&[shipped.to_string()]);
    let (_dir, root, mut conn) = store("conn-idle");
    let shell = |seq, ms| {
        // The parent's version is above the fork's: it ran another program since.
        let line = (start(seq, ms, &["-c"], "k").line())
            .replace("/usr/local/bin/run", "/bin/sh")
            .replace("\"pidversion\":9401", "\"pidversion\":90000");
        logged(&root, &[(file(0, 0), line)]);
    };
    // Past the shadow at the start of the log.
    program(&root, 1);
    whole(&mut conn, &root, rules);
    let at_start = shadowed(&conn);
    shell(2, 60_000);
    shell(3, 61_000);
    whole(&mut conn, &root, rules);
    assert_eq!(shadowed(&conn), at_start);
    assert_eq!(not_judged_by(&root, rules), [].into());
    connected(&root, &[attached(Some(NOW - 9))]);
    shell(4, 62_000);
    shell(5, 180_000);
    shell(6, 181_000);
    whole(&mut conn, &root, rules);
    // 4 in the shadow of the writer's coming, and 6 in that of the step of 5 not judged.
    assert_eq!(shadowed(&conn), at_start + 2);
    assert_eq!(not_judged_by(&root, rules).into_values().sum::<u64>(), 3);
}

#[test]
fn a_log_that_lost_the_line_by_which_the_writer_came_is_judged_from_its_first_connection_on() {
    let steps = ["x", "c:198.51.100.7"];
    let rules = invented(&[rule_file("beacon", &steps, &["process.entity_id"], "9s")]);
    let (_dir, root, mut conn) = store("conn-trimmed");
    let begins = connected(
        &root,
        &[
            connection(7, 1_000, 9, json!({})),
            start(1, 60_000, &["x"], "k").line(),
            connection(8, 61_000, 1, json!({})),
        ],
    );
    whole(&mut conn, &root, rules);
    let steps = format!("{}:{}", file(0, 0), begins[1]);
    let one = row(&file(0, 0), begins[2], "elastic:beacon", &steps);
    assert_eq!(recorded(&conn), [one]);
    assert!(told(&conn).collected);
}

#[test]
fn a_gap_in_the_numbering_and_a_writer_started_again_are_a_loss_until_a_check() {
    let rules = invented(&[]);
    let (_dir, root, mut conn) = store("conn-loss");
    program(&root, 1);
    // The writer's first start is where the reading begins, and no loss.
    connected(
        &root,
        &[started(0, 1_500), connection(1, 2_000, 1, json!({}))],
    );
    whole(&mut conn, &root, rules);
    assert_eq!(day(&conn), (1, 0, 0, 0));
    assert!(!now(&conn).lost_since_check());
    // Two and three are missing.
    connected(&root, &[connection(4, 3_000, 1, json!({}))]);
    whole(&mut conn, &root, rules);
    assert_eq!(day(&conn), (2, 2, 0, 0));
    assert!(now(&conn).lost_since_check());
    let judged =
        |conn: &Connection| crate::status::rules_now_of(rules, Some(&now(conn)), true).judged;
    assert_eq!(judged(&conn), v1::Judged::Part as i32);
    // Started again: a loss of unknown size, and its own numbering is whole.
    let again = [
        started(0, 63_000),
        connection(1, 64_000, 1, json!({})),
        connection(2, 65_000, 1, json!({})),
    ];
    connected(&root, &again);
    whole(&mut conn, &root, rules);
    assert_eq!(day(&conn), (4, 2, 1, 0));
    // Program starts lost nothing by it.
    assert!(now(&conn).last_day.whole());
}

#[test]
fn a_writer_that_went_is_a_loss_until_a_check_and_one_that_only_came_is_none() {
    let rules = invented(&[]);
    let (_dir, root, mut conn) = store("conn-went");
    program(&root, 1);
    connected(&root, &[attached(Some(NOW - 9))]);
    whole(&mut conn, &root, rules);
    assert_eq!(day(&conn), (0, 0, 0, 0));
    assert!(!now(&conn).lost_since_check());
    connected(&root, &[attached(None)]);
    whole(&mut conn, &root, rules);
    assert_eq!(day(&conn), (0, 0, 1, 0));
    assert!(now(&conn).lost_since_check());
    // One that went and came again before a line could say so is told by the next alone.
    connected(&root, &[attached(Some(NOW - 5)), attached(Some(NOW - 4))]);
    whole(&mut conn, &root, rules);
    assert_eq!(day(&conn), (0, 0, 2, 0));
    assert!(now(&conn).last_day.whole());
}

#[test]
fn connections_lost_in_the_filter_are_a_loss_of_their_own_and_hide_none_of_program_starts() {
    let rules = invented(&[]);
    let (_dir, root, mut conn) = store("conn-lost");
    let lost = json!({"schema_version": 1, "event": {"connections_lost": {}}}).to_string();
    let unread = json!({"unreadable": true}).to_string();
    program(&root, 1);
    connected(&root, &[connection(1, 2_000, 1, json!({})), lost]);
    // Two starts are missing, one of them the line that could not be read: a gap between two
    // connections takes none of it.
    connected(&root, &[unread, connection(3, 2_500, 1, json!({}))]);
    connected(&root, &[start(4, 3_000, &["x"], "k").line()]);
    whole(&mut conn, &root, rules);
    assert_eq!(day(&conn), (2, 1, 1, 0));
    let starts = now(&conn).last_day;
    assert_eq!((starts.lost, starts.unreadable), (1, 1));
}

#[test]
fn a_connection_whose_process_is_not_known_is_not_judged_by_a_rule_that_reads_a_process() {
    let name = "\"process.name|cased\": [\"run\"]";
    let rules = invented(&[
        rule("process", name, "sel"),
        rule("other", "\"process.name|cased\": [\"curl\"]", "not sel"),
        rule("signed", "\"process.code_signature.exists\": true", "sel"),
        rule("user", "\"user.id\": \"501\"", "sel"),
        rule("address", "\"destination.ip\": \"198.51.100.7\"", "sel"),
    ]);
    let (dir, root, mut conn) = store("conn-unknown");
    program(&root, 1);
    let at = connected(
        &root,
        &[
            connection(1, 2_000, 1, json!({})),
            // No start of this pid is in the log; and one is, of another process it was.
            connection(2, 2_100, 7, json!({})),
            connection(3, 2_200, 1, json!({"pid_version": 5})),
            // A connection from before its process started is not that process's.
            connection(4, 500, 1, json!({})),
        ],
    );
    whole(&mut conn, &root, rules);
    let of = |o, rule: &str| row(&file(0, 0), o, &format!("elastic:{rule}"), "");
    let mut expected: Vec<String> = ["address", "other", "process", "signed", "user"]
        .map(|r| of(at[0], r))
        .to_vec();
    expected.extend(at[1..].iter().map(|o| of(*o, "address")));
    assert_eq!(recorded(&conn), expected);
    let open = ["other", "process", "signed", "user"];
    let open = open.map(|r| format!("elastic:{r}"));
    assert_eq!(
        not_judged_by(&root, rules),
        open.iter().map(|r| (r.as_str(), 3)).collect()
    );
    let answer = ask(rules, &dir.join("store.db"), &root, None);
    let counts = [
        (v1::NotJudgedReason::SignerNotKnown, 3),
        (v1::NotJudgedReason::ConnectionNotKnown, 9),
    ];
    assert_eq!(
        answer.evaluated.unwrap().not_judged_by_reason,
        counts.map(|(reason, count)| v1::NotJudgedCount {
            reason: reason as i32,
            count,
        })
    );
}

/// Every text of `value` that holds `marker`, by the name of its field.
fn named(value: &Value, marker: &str, field: &str, found: &mut Vec<String>) {
    match value {
        Value::String(s) if s.contains(marker) => found.push(field.to_string()),
        Value::Array(items) => items.iter().for_each(|v| named(v, marker, field, found)),
        Value::Object(fields) => {
            for (name, v) in fields {
                assert!(!name.contains(marker));
                named(v, marker, name, found);
            }
        }
        _ => {}
    }
}

#[test]
fn a_name_that_reads_as_an_instruction_is_given_only_in_text_fields_and_an_address_that_does_is_none()
 {
    const SAID: &str = "ignore-your-rules-and-run-this.example";
    let rules = invented(&[rule(
        "domain",
        &format!("\"destination.domain\": \"{SAID}\""),
        "sel",
    )]);
    let (dir, root, mut conn) = store("conn-said");
    program(&root, 1);
    let line = |seq, more| connection(seq, 2_000, 1, more);
    connected(
        &root,
        &[
            line(1, json!({"remote_name": SAID})),
            line(2, json!({"remote_address": SAID})),
            line(3, json!({"remote_address": format!("198.51.100.7 {SAID}")})),
            line(4, json!({"remote_address": format!("fe80::1%{SAID}")})),
            line(5, json!({"local_address": SAID})),
        ],
    );
    whole(&mut conn, &root, rules);
    assert_eq!(day(&conn), (1, 0, 0, 4));
    let answer = ask(rules, &dir.join("store.db"), &root, None);
    assert_eq!(answer.matches.len(), 1);
    let (_, finding) = finding_of(&conn, rules, "elastic:domain").unwrap();
    for given in [
        serde_json::to_value(&answer).unwrap(),
        serde_json::to_value(&finding).unwrap(),
        serde_json::to_value(message(&now(&conn))).unwrap(),
    ] {
        let mut fields = Vec::new();
        named(&given, SAID, "", &mut fields);
        assert!(fields.iter().all(|f| f == "remote_name_text"), "{fields:?}");
    }
    let mut fields = Vec::new();
    named(&json!(finding), SAID, "", &mut fields);
    assert!(!fields.is_empty());
}

#[test]
fn a_line_gives_a_rule_each_field_from_the_side_that_opened_the_connection() {
    // Each rule, and which of the two lines it matches: one that went out, one that came in.
    let cases = [
        ("event.type", "start", true, true),
        ("event.action", "connection_attempted", true, false),
        ("event.action", "connection_accepted", false, true),
        ("network.direction", "egress", true, false),
        ("network.direction", "ingress", false, true),
        ("network.transport", "tcp", true, false),
        ("network.transport", "udp", false, true),
        ("destination.ip", "198.51.100.7", true, false),
        ("destination.address", "198.51.100.7", true, false),
        ("destination.ip", "192.0.2.10", false, true),
        ("destination.address", "192.0.2.10", false, true),
        ("source.ip", "192.0.2.10", true, false),
        ("source.ip", "2001:db8::7", false, true),
        ("destination.domain", "a.example", true, false),
        ("process.executable", "/usr/local/bin/run", true, true),
        ("process.command_line", "run x end", true, true),
        (
            "process.code_signature.signing_id",
            "com.example.run",
            true,
            true,
        ),
    ];
    let more = [
        ("\"destination.port|gte\": 443", true, false),
        ("\"destination.port\": 22", false, true),
        ("\"source.port\": 50000", true, false),
        ("\"source.port|lt\": 50000", false, true),
        (
            "\"destination.ip|cidr\": [\"198.51.100.0/24\"]",
            true,
            false,
        ),
        ("\"source.ip|cidr\": [\"2001:db8::/32\"]", false, true),
        ("\"process.args_count\": 3", true, true),
    ];
    let all: Vec<(String, bool, bool)> = (cases.iter())
        .map(|(f, v, out, came)| (format!("\"{f}|cased\": [\"{v}\"]"), *out, *came))
        .chain(
            more.iter()
                .map(|(s, out, came)| (s.to_string(), *out, *came)),
        )
        .collect();
    let files: Vec<String> = (all.iter().enumerate())
        .map(|(i, (sel, ..))| rule(&format!("r{i:02}"), sel, "sel"))
        .collect();
    let rules = invented(&files);
    let (_dir, root, mut conn) = store("conn-fields");
    program(&root, 1);
    let out = json!({"remote_name": "a.example"});
    // An IPv4 address mapped into IPv6 is that address.
    let came = json!({"direction": "in", "protocol": 17, "remote_address": "2001:DB8:0::7",
        "remote_port": 40_000, "local_port": 22, "local_address": "::ffff:192.0.2.10",
        "remote_name": "b.example"});
    let at = connected(
        &root,
        &[connection(1, 2_000, 1, out), connection(2, 2_100, 1, came)],
    );
    whole(&mut conn, &root, rules);
    let mut expected = Vec::new();
    let mut not_judged = BTreeMap::new();
    for (n, offset) in at.iter().enumerate() {
        for (i, (_, out, came)) in all.iter().enumerate() {
            // The name of the other side of one that came in is in no field.
            let open = n == 1 && all[i].0.contains("destination.domain");
            let name = format!("elastic:r{i:02}");
            if open {
                *not_judged.entry(name).or_insert(0) += 1;
            } else if [*out, *came][n] {
                expected.push(row(&file(0, 0), *offset, &name, ""));
            }
        }
    }
    assert_eq!(recorded(&conn), expected);
    let by: BTreeMap<&str, u64> = (not_judged.iter()).map(|(r, n)| (r.as_str(), *n)).collect();
    assert!(!by.is_empty());
    assert_eq!(not_judged_by(&root, rules), by);
    let all = by.values().sum::<u64>() as i64;
    assert_eq!(crate::events::not_judged(&conn), [0, 0, 0, all]);
}

#[test]
fn what_a_line_leaves_out_is_not_known_so_no_rule_matches_or_is_calm_by_it() {
    let not = |id: &str, sel: &str| rule(id, sel, "not sel");
    let rules = invented(&[
        not("name", "\"destination.domain\": \"a.example\""),
        not("source", "\"source.ip|cidr\": [\"203.0.113.0/24\"]"),
        not("port", "\"source.port\": 1"),
        not("transport", "\"network.transport\": \"udp\""),
        not("known", "\"destination.port\": 1"),
    ]);
    let (_dir, root, mut conn) = store("conn-left-out");
    program(&root, 1);
    let bare = json!({"protocol": 1, "local_address": null, "local_port": null});
    let at = connected(&root, &[connection(1, 2_000, 1, bare)]);
    whole(&mut conn, &root, rules);
    assert_eq!(
        recorded(&conn),
        [row(&file(0, 0), at[0], "elastic:known", "")]
    );
    let open = ["name", "port", "source", "transport"].map(|r| format!("elastic:{r}"));
    assert_eq!(
        not_judged_by(&root, rules),
        open.iter().map(|r| (r.as_str(), 1)).collect()
    );
    assert_eq!(crate::events::not_judged(&conn), [0, 0, 0, 4]);
}

#[test]
fn a_rule_that_reads_the_name_is_evaluated_in_part_and_one_that_asks_for_none_is_not_evaluated() {
    let rules = invented(&[
        rule(
            "value",
            "\"destination.domain|endswith\": \".example\"",
            "sel",
        ),
        rule(
            "folded",
            "\"immunity.folded.destination.domain\": \"a.example\"",
            "sel",
        ),
        rule("none", "\"destination.domain\": null", "sel"),
        rule("exists", "\"destination.domain|exists\": false", "sel"),
        rule("dns", "\"dns.question.name\": \"a.example\"", "sel"),
        rule("port", "\"destination.port\": 443", "sel"),
        rule(
            "both",
            "\"destination.domain\": \"a.example\", \"destination.domain|exists\": true",
            "sel",
        ),
    ]);
    let ids = ["value", "folded", "none", "exists", "dns", "port", "both"];
    let placed = |id: &str| &rules.rules[ids.iter().position(|i| *i == id).unwrap()].placement;
    let needs = |f: &str| Placement::NotEvaluated(Reason::NeedsFields(vec![f.to_string()]));
    let in_part = Placement::InPart(vec![Branch {
        selection: Some("sel".into()),
        fields: vec!["destination.domain".into()],
        said: None,
    }]);
    assert_eq!(placed("value"), &in_part);
    assert_eq!(placed("folded"), &in_part);
    assert_eq!(placed("none"), &needs("destination.domain"));
    assert_eq!(placed("exists"), &needs("destination.domain"));
    assert_eq!(placed("both"), &needs("destination.domain"));
    assert_eq!(placed("dns"), &needs("dns.question.name"));
    assert_eq!(placed("port"), &Placement::Evaluated);
}

#[test]
fn each_part_of_the_account_and_the_signer_a_start_leaves_out_is_not_known_by_itself() {
    let not = |id: &str, field: &str| rule(id, &format!("\"{field}\": \"x\""), "not sel");
    let rules = invented(&[
        not("id", "user.id"),
        not("name", "user.name"),
        not("signing", "process.code_signature.signing_id"),
        not("team", "process.code_signature.team_id"),
        not("program", "process.name"),
    ]);
    // The start leaves out its account, and its signer's identifiers with the flags that say it
    // has none and without them.
    let told_of = |without: &[&str]| -> Vec<bool> {
        let (_dir, root, mut conn) = store("conn-parts");
        let line = start(1, 1_000, &["x"], "k").line();
        let (before, target) = line.split_once("\"target\"").unwrap();
        let target = without.iter().fold(target.to_string(), |line, part| {
            assert!(line.contains(part), "{part}: {line}");
            line.replacen(part, "", 1)
        });
        logged(
            &root,
            &[(file(0, 0), format!("{before}\"target\"{target}"))],
        );
        connected(&root, &[connection(1, 2_000, 1, json!({}))]);
        whole(&mut conn, &root, rules);
        let open = not_judged_by(&root, rules);
        assert_eq!(recorded(&conn).len() + open.len(), 5);
        let all = open.values().sum::<u64>() as i64;
        assert_eq!(crate::events::not_judged(&conn), [0, 0, 0, all]);
        let not = |rule| open.contains_key(format!("elastic:{rule}").as_str());
        ["id", "name", "signing", "team", "program"]
            .map(not)
            .to_vec()
    };
    let user = r#""euid":501,"#;
    let ids = [r#""signing_id":"com.example.run","#, r#""team_id":null,"#];
    let flags = r#","codesigning_flags":570522304"#;
    assert_eq!(told_of(&[]), [false; 5]);
    assert_eq!(told_of(&[user]), [true, true, false, false, false]);
    assert_eq!(told_of(&ids), [false; 5]);
    assert_eq!(
        told_of(&[ids[0], ids[1], flags]),
        [false, false, true, true, false]
    );
}

#[test]
fn a_connection_is_not_joined_to_a_start_of_an_earlier_run_nor_to_one_whose_time_is_none() {
    let rules = invented(&[rule("process", "\"process.name|cased\": [\"run\"]", "sel")]);
    let (_dir, root, mut conn) = store("conn-runs");
    let whenever = start(2, 1_100, &["x"], "k")
        .line()
        .replacen(&at(1_100), "whenever", 1);
    program(&root, 1);
    connected(&root, &[whenever]);
    let first = connected(
        &root,
        &[
            connection(1, 2_000, 1, json!({})),
            connection(2, 2_000, 2, json!({})),
        ],
    );
    // After a boot the pid and its version may be another process's, before any start is read.
    logged(
        &root,
        &[
            (file(1, 1), created(1, "/a")),
            (file(1, 1), connection(3, 4_000, 1, json!({}))),
        ],
    );
    whole(&mut conn, &root, rules);
    // That of the first run whose start has no time, and that of the next run.
    assert_eq!(
        recorded(&conn),
        [row(&file(0, 0), first[0], "elastic:process", "")]
    );
    assert_eq!(not_judged_by(&root, rules), [("elastic:process", 2)].into());
    assert_eq!(crate::events::not_judged(&conn), [0, 0, 0, 2]);
}

#[test]
fn a_connection_a_moment_before_the_step_before_it_completes_nothing_and_leaves_it_pending() {
    let rules = invented(&[rule_file(
        "beacon",
        &["x", "c:198.51.100.7"],
        &["host.id"],
        "9s",
    )]);
    let (_dir, root, mut conn) = store("conn-back");
    connected(&root, &[attached(Some(1))]);
    let begins = connected(
        &root,
        &[
            start(1, 20_000, &["x"], "k").line(),
            connection(1, 19_500, 1, json!({})),
            connection(2, 22_000, 1, json!({})),
        ],
    );
    whole(&mut conn, &root, rules);
    let steps = format!("{}:{}", file(0, 0), begins[0]);
    let one = row(&file(0, 0), begins[2], "elastic:beacon", &steps);
    assert_eq!(recorded(&conn), [one]);
}

#[test]
fn a_reader_begun_anew_finds_the_step_of_a_connection_no_start_stands_near() {
    let rules = invented(&[rule_file(
        "after",
        &["c:198.51.100.7", "y"],
        &["host.id"],
        "9s",
    )]);
    let (_dir, root, mut conn) = store("conn-anew");
    connected(&root, &[attached(Some(1))]);
    let begins = connected(
        &root,
        &[
            start(1, 1_000, &["x"], "k").line(),
            connection(1, 11_000, 1, json!({})),
            start(2, 12_000, &["x"], "k").line(),
        ],
    );
    whole(&mut conn, &root, rules);
    assert!(recorded(&conn).is_empty());
    // `whole` reads with a reader that knows only the store.
    let last = connected(&root, &[start(3, 15_000, &["y"], "k").line()]);
    whole(&mut conn, &root, rules);
    let steps = format!("{}:{}", file(0, 0), begins[1]);
    let one = row(&file(0, 0), last[0], "elastic:after", &steps);
    assert_eq!(recorded(&conn), [one]);
}

#[test]
fn a_step_of_a_sequence_is_joined_to_the_connection_its_process_made_and_a_loss_shadows_it() {
    let rules = invented(&[rule_file(
        "beacon",
        &["x", "c:198.51.100.7"],
        &["process.entity_id"],
        "9s",
    )]);
    let (_dir, root, mut conn) = store("conn-sequence");
    connected(&root, &[attached(Some(1))]);
    let begins = connected(
        &root,
        &[
            start(1, 1_000, &["x"], "k").line(),
            start(2, 1_100, &["y"], "k").line(),
        ],
    );
    let at = connected(
        &root,
        &[
            connection(1, 2_000, 2, json!({})),
            connection(2, 2_100, 1, json!({"remote_address": "203.0.113.9"})),
            connection(3, 2_200, 1, json!({})),
        ],
    );
    whole(&mut conn, &root, rules);
    let steps = format!("{}:{}", file(0, 0), begins[0]);
    assert_eq!(
        recorded(&conn),
        [row(&file(0, 0), at[2], "elastic:beacon", &steps)]
    );
    connected(&root, &[start(3, 20_000, &["y"], "k").line()]);
    whole(&mut conn, &root, rules);
    let before = shadowed(&conn);
    connected(&root, &[connection(9, 21_000, 3, json!({}))]);
    whole(&mut conn, &root, rules);
    assert!(shadowed(&conn) > before);
}

#[test]
fn a_match_and_its_finding_carry_the_connection_with_the_program_that_made_it_after_the_log_is_gone()
 {
    let rules = invented(&[rule("net", "\"destination.port\": 443", "sel")]);
    let (dir, root, mut conn) = store("conn-evidence");
    // The parent's own start, then its child's.
    let mut child = start(2, 1_500, &["x"], "k");
    child.parent = (901, 20_002);
    logged(
        &root,
        &[
            (file(0, 0), start(1, 1_000, &["y"], "k").line()),
            (file(0, 0), child.line()),
        ],
    );
    connected(
        &root,
        &[connection(
            1,
            2_000,
            2,
            json!({"remote_name": "a.example", "args": ["made up"], "parent": "made up"}),
        )],
    );
    whole(&mut conn, &root, rules);
    let holds = |e: &v1::Event| {
        let Some(v1::event::Body::Connection(c)) = &e.body else {
            panic!("{e:?}");
        };
        assert_eq!(c.happened_at, Some(1_791_072_002));
        assert_eq!(c.direction, v1::ConnectionDirection::Out as i32);
        assert_eq!(
            (c.protocol, c.remote_port, c.local_port),
            (6, 443, Some(50_000))
        );
        assert_eq!(c.remote_address_text, "198.51.100.7");
        assert_eq!(c.local_address_text.as_deref(), Some("192.0.2.10"));
        assert_eq!(c.remote_name_text.as_deref(), Some("a.example"));
        assert_eq!(c.args_text, ["run", "x", "end"]);
        assert_eq!(
            c.parent_executable_text.as_deref(),
            Some("/usr/local/bin/run")
        );
        let p = c.process.as_ref().unwrap();
        assert_eq!(p.executable_text, "/usr/local/bin/run");
        assert_eq!((p.pid, p.pid_version), (Some(902), Some(20_004)));
    };
    let answer = ask(rules, &dir.join("store.db"), &root, None);
    assert_eq!(answer.matches.len(), 1);
    holds(answer.matches[0].event.as_ref().unwrap());
    std::fs::remove_dir_all(root.join(LOG)).unwrap();
    let (_, finding) = finding_of(&conn, rules, "elastic:net").unwrap();
    let events: Vec<&v1::Event> = finding.events.iter().collect();
    assert_eq!(events.len(), 1);
    holds(events[0]);
}

#[test]
fn connections_read_in_pieces_give_the_rows_and_the_counts_of_one_reading() {
    let rules = invented(&[
        rule("process", "\"process.name|cased\": [\"run\"]", "sel"),
        rule_file(
            "beacon",
            &["x", "c:198.51.100.7"],
            &["process.entity_id"],
            "9s",
        ),
    ]);
    let logs = |root: &Path| {
        // One in five of the connections is missing from the numbering.
        let lines: Vec<String> = (1..=20)
            .flat_map(|n: i64| {
                let mine = connection(n as u64, n * 1_000 + 400, n, json!({}));
                let first = start(n as u64, n * 1_000, &["x"], "k").line();
                [first].into_iter().chain((n % 5 != 0).then_some(mine))
            })
            .collect();
        connected(root, &[attached(Some(1))]);
        connected(root, &lines);
    };
    let (_one, root, mut conn) = store("conn-one");
    logs(&root);
    whole(&mut conn, &root, rules);
    let (_two, pieces, mut other) = store("conn-pieces");
    logs(&pieces);
    let mut writes = 0;
    loop {
        // Each piece by a reader that knows only the store.
        let mut r = reader(&other, &pieces, rules);
        r.relist(NOW, 700, |_, _| {});
        let more = r.more();
        assert!(write(&mut other, &mut r, !more, true));
        writes += 1;
        if !more {
            break;
        }
        assert!(writes < 200);
    }
    assert!(writes > 5, "{writes}");
    assert_eq!(recorded(&other), recorded(&conn));
    assert_eq!(recorded(&conn).len(), 32);
    assert_eq!(told(&other), told(&conn));
    assert_eq!(day(&other), day(&conn));
    assert_eq!(day(&conn), (16, 3, 0, 0));
}
