//! Promises of the connections as events, on invented lines of their writer and invented rules in
//! the form of Elastic's translated ones: none is counted as watched where none is collected, a loss
//! is told with its number, one whose process is not known matches no rule about a process, and
//! what the other side chose is given only as data.

use super::sequences::{
    ask, file, finding_of, logged, reader, recorded, row, shadowed, store, whole, write,
};
use super::*;
use crate::contract::v1;
use crate::sequences::tests::{at, invented, rule_file, start};
use crate::sigma::{Branch, ELASTIC, Placement, Reason};
use serde_json::Value;

const NOW: i64 = 1_791_090_000;
const FILE: &str = "connections-20261004T000013-20261004T000000.jsonl";

/// One line of the connections' folder: `seq`, at `ms` of the day, holding `event`.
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

/// Appends these lines to the connections' folder: where each begins.
fn connected(root: &Path, lines: &[String]) -> Vec<u64> {
    std::fs::create_dir_all(root.join(CONNECTIONS)).unwrap();
    let path = root.join(CONNECTIONS).join(FILE);
    let mut text = std::fs::read_to_string(&path).unwrap_or_default();
    let mut offsets = Vec::new();
    for line in lines {
        offsets.push(text.len() as u64);
        text += &format!("{line}\n");
    }
    std::fs::write(path, text).unwrap();
    offsets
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

fn span(since_check: u64, last_day: u64) -> Option<v1::Span> {
    Some(v1::Span {
        since_check,
        last_day,
    })
}

#[test]
fn no_rule_about_connections_counts_as_watching_before_a_line_of_one_was_read_or_once_it_is_gone() {
    let rules = invented(&[rule("net", "\"destination.port\": 443", "sel")]);
    let (dir, root, mut conn) = store("conn-calm");
    let check = |conn: &mut Connection, collected: bool, stage: &str| {
        whole(conn, &root, rules);
        assert_eq!(told(conn).collected, collected, "{stage}");
        assert_eq!(told(conn).not_collected_reason.is_none(), collected);
        let now = crate::status::rules_now_of(rules, Some(&now(conn)));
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
        let given = answer.evaluated.unwrap().connections.unwrap();
        assert_eq!(given.collected, collected, "{stage}");
    };
    program(&root, 1);
    check(&mut conn, false, "no folder");
    connected(&root, &[]);
    check(&mut conn, false, "a folder with an empty file");
    connected(
        &root,
        &[connection(1, 2_000, 1, json!({"remote_port": 80}))],
    );
    check(&mut conn, true, "a line read");
    std::fs::remove_dir_all(root.join(CONNECTIONS)).unwrap();
    check(&mut conn, false, "the folder gone");
}

#[test]
fn a_gap_in_the_numbering_and_a_writer_started_again_are_told_with_their_numbers_until_a_check() {
    let rules = invented(&[]);
    let (_dir, root, mut conn) = store("conn-loss");
    program(&root, 1);
    // The writer's first start is where the reading begins, and no loss.
    connected(
        &root,
        &[started(0, 1_500), connection(1, 2_000, 1, json!({}))],
    );
    whole(&mut conn, &root, rules);
    assert_eq!(told(&conn).since_at, Some(1_791_072_001));
    assert!(!now(&conn).lost_since_check());
    // Two and three are missing.
    connected(&root, &[connection(4, 3_000, 1, json!({}))]);
    whole(&mut conn, &root, rules);
    let given = told(&conn);
    assert_eq!((given.lost, given.unknown_losses), (span(2, 2), span(0, 0)));
    assert_eq!(given.not_collected_from_at, None);
    assert!(now(&conn).lost_since_check());
    let judged = |conn: &Connection| crate::status::rules_now_of(rules, Some(&now(conn))).judged;
    assert_eq!(judged(&conn), v1::Judged::Part as i32);
    // Started again a minute later: a loss of unknown size, from the last line to the first.
    let again = [
        started(0, 63_000),
        connection(1, 64_000, 1, json!({})),
        connection(2, 65_000, 1, json!({})),
    ];
    connected(&root, &again);
    whole(&mut conn, &root, rules);
    let given = told(&conn);
    assert_eq!((given.lost, given.unknown_losses), (span(2, 2), span(1, 1)));
    assert_eq!(
        (given.not_collected_from_at, given.not_collected_until_at),
        (Some(1_791_072_003), Some(1_791_072_063))
    );
    assert_eq!(given.events, span(4, 4));
    // A full check read again what the loss could have left; the day keeps it.
    reading(&mut conn, &root, NOW);
    let given = told(&conn);
    assert_eq!((given.lost, given.unknown_losses), (span(0, 2), span(0, 1)));
    assert!(!now(&conn).lost_since_check());
    // And with the folder gone a loss is a kind of event not collected.
    connected(&root, &[connection(9, 66_000, 1, json!({}))]);
    whole(&mut conn, &root, rules);
    assert!(now(&conn).lost_since_check());
    std::fs::remove_dir_all(root.join(CONNECTIONS)).unwrap();
    whole(&mut conn, &root, rules);
    assert!(!now(&conn).lost_since_check());
}

#[test]
fn a_connection_whose_process_is_not_known_matches_no_rule_that_reads_a_process_and_is_counted() {
    let name = "\"process.name|cased\": [\"run\"]";
    let rules = invented(&[
        rule("process", name, "sel"),
        rule("other", "\"process.name|cased\": [\"curl\"]", "not sel"),
        rule("signed", "\"process.code_signature.exists\": true", "sel"),
        rule("user", "\"user.id\": \"501\"", "sel"),
        rule("address", "\"destination.ip\": \"198.51.100.7\"", "sel"),
    ]);
    let (_dir, root, mut conn) = store("conn-unknown");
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
    let mut expected: Vec<String> = ["address", "other", "process", "signed", "user"]
        .map(|r| row(FILE, at[0], &format!("elastic:{r}"), false, ""))
        .to_vec();
    expected.extend(
        at[1..]
            .iter()
            .map(|o| row(FILE, *o, "elastic:address", false, "")),
    );
    assert_eq!(recorded(&conn), expected);
    let given = told(&conn);
    assert_eq!(given.without_program_start, span(3, 3));
    assert_eq!(given.not_judged, span(3, 3));
    assert_eq!(given.events, span(4, 4));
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
    assert_eq!(told(&conn).unreadable_lines, span(4, 4));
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
fn a_line_in_the_other_folder_is_counted_as_not_readable_there_and_moves_nothing_else() {
    let rules = invented(&[rule("net", "\"destination.port\": 443", "sel")]);
    let (_dir, root, mut conn) = store("conn-other");
    program(&root, 1);
    logged(
        &root,
        &[
            (file(0, 0), connection(90, 1_500, 1, json!({}))),
            (file(0, 0), started(91, 1_600)),
            (file(0, 0), start(2, 1_700, &["x"], "k").line()),
        ],
    );
    whole(&mut conn, &root, rules);
    let day = now(&conn).last_day;
    assert_eq!((day.starts, day.lost, day.unreadable), (2, 0, 2));
    assert_eq!(told(&conn).events, span(0, 0));
    let own = connected(
        &root,
        &[
            connection(1, 2_000, 1, json!({})),
            start(70, 2_100, &["x"], "k").line(),
            // Two bodies, none, an unknown one, and a version this build does not know.
            envelope(71, 2_200, json!({"connection": {}, "started": {}})),
            envelope(72, 2_300, json!({})),
            envelope(73, 2_400, json!({"closed": {}})),
            connection(74, 2_500, 1, json!({}))
                .replace("\"schema_version\":1", "\"schema_version\":9"),
            connection(2, 2_600, 1, json!({})),
        ],
    );
    whole(&mut conn, &root, rules);
    let given = told(&conn);
    assert_eq!(given.unreadable_lines, span(5, 5));
    assert_eq!((given.events, given.lost), (span(2, 2), span(0, 0)));
    assert_eq!(given.unknown_losses, span(0, 0));
    let of = |o| row(FILE, o, "elastic:net", false, "");
    assert_eq!(recorded(&conn), [of(own[0]), of(own[6])]);
    let after = now(&conn).last_day;
    assert_eq!((after.starts, after.lost, after.unreadable), (2, 0, 2));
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
    for (n, offset) in at.iter().enumerate() {
        for (i, (_, out, came)) in all.iter().enumerate() {
            if [*out, *came][n] {
                expected.push(row(FILE, *offset, &format!("elastic:r{i:02}"), false, ""));
            }
        }
    }
    assert_eq!(recorded(&conn), expected);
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
        [row(FILE, at[0], "elastic:known", false, "")]
    );
    assert_eq!(told(&conn).not_judged, span(1, 1));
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
    ]);
    let ids = ["value", "folded", "none", "exists", "dns", "port"];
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
    assert_eq!(placed("dns"), &needs("dns.question.name"));
    assert_eq!(placed("port"), &Placement::Evaluated);
}

#[test]
fn a_connection_waits_for_the_start_of_its_process_and_no_longer_than_the_level_waits_for_a_line() {
    let rules = invented(&[rule("process", "\"process.name|cased\": [\"run\"]", "sel")]);
    let (_dir, root, mut conn) = store("conn-order");
    program(&root, 1);
    // Ten seconds before the reading, and the log stands hours back.
    let ms = (NOW - 1_791_072_000 - 10) * 1_000;
    let at = connected(
        &root,
        &[
            connection(1, ms, 2, json!({})),
            connection(2, ms + 9_000, 3, json!({})),
        ],
    );
    whole(&mut conn, &root, rules);
    assert_eq!(told(&conn).events, span(0, 0), "it waits");
    logged(
        &root,
        &[
            (file(0, 0), start(2, ms - 5, &["x"], "k").line()),
            (file(0, 0), start(3, ms + 20, &["x"], "k").line()),
        ],
    );
    whole(&mut conn, &root, rules);
    assert_eq!(
        recorded(&conn),
        [row(FILE, at[0], "elastic:process", false, "")]
    );
    assert_eq!(told(&conn).without_program_start, span(0, 0));
    // The other's time is passed by no line; past the wait it is read all the same.
    let mut r = reader(&conn, &root, rules);
    r.relist(NOW + 178, u64::MAX, |_, _| {});
    assert_eq!(r.left.connections.check.read, 1);
    r.relist(NOW + 180, u64::MAX, |_, _| {});
    assert_eq!(r.left.connections.check.read, 2);
    assert_eq!(r.left.connections.check.without_start, 0);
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
    let begins = logged(
        &root,
        &[
            (file(0, 0), start(1, 1_000, &["x"], "k").line()),
            (file(0, 0), start(2, 1_100, &["y"], "k").line()),
            (file(0, 0), start(3, 20_000, &["y"], "k").line()),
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
        [row(FILE, at[2], "elastic:beacon", false, &steps)]
    );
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
    std::fs::remove_dir_all(root.join(CONNECTIONS)).unwrap();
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
        let starts: Vec<(String, String)> = (1..=20)
            .map(|n| (file(0, 0), start(n, n as i64 * 1_000, &["x"], "k").line()))
            .collect();
        logged(root, &starts);
        let lines: Vec<String> = (1..=20)
            // One in five is missing from the numbering.
            .filter(|n| n % 5 != 0)
            .map(|n| connection(n as u64, n * 1_000 + 400, n, json!({})))
            .collect();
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
    assert_eq!(told(&conn).lost, span(3, 3));
}
