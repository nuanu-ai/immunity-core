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
        None,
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
                shown_tag: None,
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

/// A log whose first line starts the invented app, process 300, and a program start for each of
/// `runs` after it, whether the app is responsible for it and its working folder.
fn runs(root: &Path, words: &str, runs: &[(bool, Option<&str>)]) {
    let line = |seq: usize, image: &str, args: &str, by: Option<usize>, folder: Option<&str>| {
        let token =
            |pid: usize| serde_json::json!({"pid": pid, "euid": 501, "pidversion": 9_000 + pid});
        let time = format!("2026-10-04T00:00:{seq:02}.000001Z");
        let target = serde_json::json!({
            "executable": {"path": image}, "audit_token": token(299 + seq), "start_time": time,
            "parent_audit_token": token(1),
            "responsible_audit_token": by.map(token), "ppid": 1,
            "signing_id": "com.example.tool", "team_id": null, "is_platform_binary": false,
        });
        let args: Vec<&str> = args.split(' ').collect();
        let cwd = folder.map(|f| serde_json::json!({"path": f}));
        let rest = serde_json::json!({
            "schema_version": 1, "version": 10, "seq_num": seq, "time": time,
            "process": {"executable": {"path": "/bin/zsh"}},
            "event": {"exec": {"args": args, "cwd": cwd, "target": target}},
        });
        // The filter writes this key near the start, where the core looks for it.
        format!("{{\"global_seq_num\":{seq},{}\n", &rest.to_string()[1..])
    };
    let mut text = line(1, APP, "Example", Some(300), Some("/"));
    for (n, (by_app, folder)) in runs.iter().enumerate() {
        let by = by_app.then_some(300);
        text += &line(n + 2, "/usr/bin/grep", words, by, *folder);
    }
    let name = "exec-20261004T000013-20261004T000000.jsonl";
    write_at(root, name, &text, NOW - 100);
}

const APP: &str = "/Applications/Example.app/Contents/MacOS/Example";
const SHOP: &str = "checkout:machine:mac//opt/work/shop";

/// A store of this Mac that knows the checkout `SHOP`, in which `rules` read the log under `root`
/// in pieces of `budget`.
fn known_project(dir: &Path, root: &Path, rules: &'static Rules, budget: u64) -> Connection {
    let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
    conn.execute_batch(&format!(
        "INSERT INTO meta (key, value) VALUES ('machine', 'machine:mac'), ('machine_name', 'mac');
         INSERT INTO entity (id, type) VALUES ('machine:mac', 'machine'), ('{SHOP}', 'checkout');
         INSERT INTO assertion (layer, subject, predicate, object, reader, scope, kind, source_ref,
                                basis, observed_at, run_id)
         VALUES ('live', '{SHOP}', 'located_on', 'machine:mac', '{}', 'machine:mac',
                 'checkouts under the home folder', 'walk', 'observed', 1, 'r0')",
        crate::checkouts::READER
    ))
    .unwrap();
    let tx = conn.transaction().unwrap();
    read_with_budget(&tx, "r", "machine:mac", root, NOW, rules, budget, |_| {}).unwrap();
    tx.commit().unwrap();
    conn
}

fn column<T: rusqlite::types::FromSql>(conn: &Connection, sql: &str) -> Vec<T> {
    let mut q = conn.prepare(sql).unwrap();
    let rows = q.query_map([], |r| r.get(0)).unwrap();
    rows.collect::<rusqlite::Result<_>>().unwrap()
}

#[test]
fn a_program_s_matches_in_folders_of_one_project_are_one_finding_with_its_evidence_in_log_order() {
    // The latest matches lie in both folders, and the reading that takes the log in many pieces
    // comes to what the one that takes it whole does.
    let folders = ["/opt/work/shop/a", "/opt/work/shop", "/opt/work/shop/b/c"];
    let root = installed("groups-one-project");
    let all: Vec<_> = (0..14).map(|n| (true, Some(folders[n % 3]))).collect();
    runs(&root, "grep -r password .", &all);
    for budget in [u64::MAX, 1] {
        let dir = crate::common::Scratch::new(&format!("groups-one-project-{}", budget == 1));
        let conn = known_project(&dir, &root, Rules::shipped(), budget);
        let abouts: Vec<String> = column(&conn, "SELECT about FROM finding");
        assert_eq!(abouts, [format!("program:{SHOP}/{APP}")]);
        assert_eq!(
            column::<i64>(&conn, "SELECT matches FROM rule_finding"),
            [14]
        );
        let pids = "SELECT pid FROM rule_evidence ORDER BY rowid";
        assert_eq!(column::<i64>(&conn, pids), [301, 310, 311, 312, 313, 314]);
        let lines = "SELECT COUNT(*) FROM rule_line WHERE finding IN (SELECT id FROM finding)";
        assert_eq!(column::<i64>(&conn, lines), [14]);
    }
}

#[test]
fn a_project_gone_from_inside_another_leaves_its_folder_to_the_one_still_there() {
    let root = installed("groups-inner-gone");
    let dir = crate::common::Scratch::new("groups-inner-gone-store");
    let mut conn = known_project(&dir, &root, Rules::shipped(), u64::MAX);
    conn.execute_batch(&format!(
        "INSERT INTO entity (id, type) VALUES ('{SHOP}/inner', 'checkout');
         INSERT INTO assertion (layer, subject, predicate, object, reader, scope, kind, source_ref,
                                basis, observed_at, run_id, retracted_at)
         SELECT 'retracted', '{SHOP}/inner', predicate, object, reader, scope, kind, source_ref,
                basis, observed_at, run_id, 2
         FROM assertion WHERE subject = '{SHOP}' AND predicate = 'located_on'"
    ))
    .unwrap();
    let inner = Some("/opt/work/shop/inner/src");
    runs(&root, "grep -r password .", &[(true, inner)]);
    reading(&mut conn, &root, NOW);
    let abouts: Vec<String> = column(&conn, "SELECT about FROM finding");
    assert_eq!(abouts, [format!("program:{SHOP}/{APP}")]);
}

#[test]
fn a_program_or_a_folder_not_known_is_a_group_of_its_own_and_never_joined_to_a_known_one() {
    use crate::events::group;
    let root = installed("groups-not-known");
    let shop = Some("/opt/work/shop");
    let beside = Some("/opt/work/shop-old");
    let each = [
        (true, shop),
        (true, beside),
        (true, None),
        (false, shop),
        (false, beside),
        (false, None),
    ];
    runs(&root, "grep -r password .", &each);
    let dir = crate::common::Scratch::new("groups-not-known-store");
    let conn = known_project(&dir, &root, Rules::shipped(), u64::MAX);
    let abouts: Vec<String> = column(
        &conn,
        "SELECT f.about FROM rule_line r JOIN finding f ON f.id = r.finding ORDER BY r.seq",
    );
    let said: Vec<_> = abouts.iter().map(|a| group(a).unwrap()).collect();
    let folder = "file:machine:mac//opt/work/shop-old";
    let expected = [
        (Some(SHOP), Some(APP)),
        (Some(folder), Some(APP)),
        (None, Some(APP)),
        (Some(SHOP), None),
        (Some(folder), None),
        (None, None),
    ];
    assert_eq!(said, expected);
}

#[test]
fn a_group_s_finding_names_the_project_its_starts_ran_in_and_none_for_a_folder_of_no_project() {
    use crate::findings::Checkout;
    let root = installed("groups-project");
    let each = [(true, Some("/opt/work/shop/a")), (true, Some("/opt/other"))];
    runs(&root, "grep -r password .", &each);
    let dir = crate::common::Scratch::new("groups-project-store");
    let conn = known_project(&dir, &root, Rules::shipped(), u64::MAX);
    let mut said: Vec<(String, Option<String>)> = (crate::findings::all(&conn, NOW).unwrap())
        .into_iter()
        .map(|f| match f.checkout {
            Some(Checkout::Id(id)) => (f.about, Some(id)),
            _ => (f.about, None),
        })
        .collect();
    said.sort();
    let expected = [
        (format!("program:{SHOP}/{APP}"), Some(SHOP.to_string())),
        (format!("program:file:machine:mac//opt/other/{APP}"), None),
    ];
    assert_eq!(said, expected);
}

#[test]
fn a_start_in_the_home_folder_itself_is_grouped_under_the_name_ids_give_that_folder() {
    let root = installed("groups-home");
    let home = crate::store::user_home().unwrap();
    runs(&root, "grep -r password .", &[(true, home.to_str())]);
    let dir = crate::common::Scratch::new("groups-home-store");
    let conn = known_project(&dir, &root, Rules::shipped(), u64::MAX);
    let abouts: Vec<String> = column(&conn, "SELECT about FROM finding");
    assert_eq!(abouts, [format!("program:file:machine:mac/./{APP}")]);
}

#[test]
fn a_published_rule_s_file_event_or_connection_is_about_the_mac() {
    let meta = crate::findings::published("sigma:e710a880-1f18-4417-b6a0-b5afdf7e3023")
        .and_then(|l| l.meta.as_ref())
        .unwrap();
    let by = |connection| FileEvent {
        connection,
        executable: "/usr/bin/curl".into(),
        ..FileEvent::default()
    };
    for f in [by(None), by(Some(Box::default()))] {
        assert_eq!(Evidence::File(f).about(meta), None);
    }
}

#[test]
fn a_sequence_rule_s_finding_is_about_the_mac_whatever_ran_its_steps_and_where() {
    use crate::sequences::tests::{invented, rule_file};
    let rules = invented(&[rule_file("rs", &["alpha", "alpha"], &["host.id"], "30s")]);
    let root = installed("groups-sequence");
    let shop = Some("/opt/work/shop");
    runs(&root, "tool alpha x", &[(true, shop), (true, shop)]);
    let dir = crate::common::Scratch::new("groups-sequence-store");
    let conn = known_project(&dir, &root, rules, u64::MAX);
    let abouts: Vec<String> = column(&conn, "SELECT about FROM finding");
    assert_eq!(abouts, ["machine:mac"]);
}

#[test]
fn a_finding_about_the_whole_mac_answered_expected_by_an_earlier_version_quiets_no_new_match() {
    let dir = crate::common::Scratch::new("groups-old");
    let root = installed("groups-old-log");
    let mut conn = known_project(&dir, &root, Rules::shipped(), u64::MAX);
    let rule = "sigma:53b1b378-9b06-4992-b972-dde6e423d2b4";
    let tx = conn.transaction().unwrap();
    let (old, _) = crate::findings::occur(&tx, rule, "machine:mac", "new", "r0", 1).unwrap();
    tx.execute(
        "UPDATE finding SET state = 'expected', answered_at = 2, until_at = ?1",
        [NOW + 1_000_000],
    )
    .unwrap();
    tx.commit().unwrap();
    runs(
        &root,
        "grep -r password .",
        &[(true, Some("/opt/work/shop"))],
    );
    reading(&mut conn, &root, NOW);
    let state = |id: &str| -> Vec<String> {
        column(&conn, &format!("SELECT state FROM finding WHERE id {id}"))
    };
    assert_eq!(state(&format!("= '{old}'")), ["expected"]);
    assert_eq!(state(&format!("!= '{old}'")), ["open"]);
}
