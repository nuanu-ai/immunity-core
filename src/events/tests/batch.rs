//! Promises of bounded batch draining in full checks and replays (`BATCH_BUDGET`), row charges
//! without parent arguments, and file-boundary survival across failures.

use super::*;

const NOW: i64 = 1_791_090_000;

fn named(hour: u32) -> String {
    format!("exec-20261004T000013-20261004T{hour:02}0000.jsonl")
}

fn start(seq: u64) -> String {
    exec(seq, OBJECT).replace(
        r#""ppid":401"#,
        r#""parent_audit_token":{"pid":1,"pidversion":1},"ppid":1"#,
    )
}

fn high(seq: u64) -> String {
    start(seq)
        .replace(
            r#"["git","status","--short"]"#,
            r#"["grep","-r","password","."]"#,
        )
        .replace("/usr/bin/git", "/usr/bin/grep")
        + "\n"
}

fn plain(seq: u64) -> String {
    start(seq) + "\n"
}

fn fresh(tag: &str) -> (crate::common::Scratch, Connection) {
    let dir = crate::common::Scratch::new(tag);
    let conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
    let mac =
        "INSERT INTO meta (key, value) VALUES ('machine', 'machine:mac'), ('machine_name', 'mac')";
    conn.execute_batch(mac).unwrap();
    (dir, conn)
}

fn store(tag: &str) -> (crate::common::Scratch, Connection) {
    let (dir, mut conn) = fresh(tag);
    reading(&mut conn, &installed(&format!("{tag}-empty")), NOW - 3600);
    (dir, conn)
}

fn write_reader(conn: &mut Connection, r: &mut Reader, now: i64, conclude: bool) -> Outcome {
    let tx = conn.transaction().unwrap();
    crate::store::put_entity(&tx, "machine:mac").unwrap();
    let out = r
        .write(&tx, "events-1", "machine:mac", now, conclude)
        .unwrap()
        .expect("no other reader read meanwhile");
    tx.commit().unwrap();
    r.wrote();
    out
}

fn record_rows(conn: &Connection) -> Vec<(i64, String)> {
    conn.prepare("SELECT seq, rule FROM rule_line ORDER BY seq")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}

/// Every user table in `conn` (alphabetical) with every row in it, for table-by-table equality.
/// In `meta`, `event_level_awake` holds live kernel uptime which may tick by a second between two
/// runs, so its uptime word is normalized while keeping boot id, written time and quiet count.
fn every_table(conn: &Connection) -> BTreeMap<String, Vec<Vec<String>>> {
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master
             WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .unwrap();
    let names: Vec<String> = stmt
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let mut out = BTreeMap::new();
    for table in names {
        let mut q = conn.prepare(&format!("SELECT * FROM \"{table}\"")).unwrap();
        let cols = q.column_count();
        let mut data: Vec<Vec<String>> = q
            .query_map([], |r| {
                let mut row = Vec::with_capacity(cols);
                for i in 0..cols {
                    let v: rusqlite::types::Value = r.get(i)?;
                    row.push(format!("{v:?}"));
                }
                Ok(row)
            })
            .unwrap()
            .map(Result::unwrap)
            .collect();
        if table == "meta" {
            for row in &mut data {
                if row.first().map(String::as_str) == Some("Text(\"event_level_awake\")")
                    && let Some(val) = row.get_mut(1)
                {
                    let parts: Vec<&str> = val.split(' ').collect();
                    if parts.len() == 4 {
                        *val = format!("{} <up> {} {}", parts[0], parts[2], parts[3]);
                    }
                }
            }
        }
        out.insert(table, data);
    }
    out
}

/// A kept-format program start with explicit pid/version, parent token, executable and args.
fn kept_exec(
    seq: u64,
    time_ms: i64,
    (pid, ver): (u64, u64),
    parent: (u64, u64),
    image: &str,
    args: &[&str],
) -> String {
    let secs = time_ms / 1_000;
    let us = (time_ms % 1_000) * 1_000;
    let time = format!("2026-10-04T00:00:{secs:02}.{us:06}Z");
    let args_json = serde_json::to_string(args).unwrap();
    format!(
        r#"{{"schema_version":1,"version":10,"seq_num":{seq},"global_seq_num":{seq},"time":"{time}","process":{{"executable":{{"path":"/bin/zsh"}},"audit_token":{{"pid":{pid},"euid":501,"pidversion":{}}},"start_time":"2026-10-04T00:00:00.100000Z"}},"event":{{"exec":{{"args":{args_json},"cwd":{{"path":"/Users/example"}},"script":null,"target":{{"executable":{{"path":"{image}"}},"audit_token":{{"pid":{pid},"euid":501,"pidversion":{ver}}},"start_time":"2026-10-04T00:00:00.100000Z","parent_audit_token":{{"pid":{},"pidversion":{}}},"responsible_audit_token":{{"pid":1,"pidversion":1}},"group_id":1,"ppid":{},"signing_id":"com.example.tool","team_id":null,"is_platform_binary":false,"codesigning_flags":570522385}}}}}}}}"#,
        ver - 1,
        parent.0,
        parent.1,
        parent.0,
    ) + "\n"
}

#[test]
fn a_check_over_a_log_much_larger_than_the_allowance_bounds_the_batch_charge() {
    // A full check over a log many times the batch allowance drains pieces inside its transaction
    // so the batch charge never exceeds a small multiple of the allowance, including when every
    // line matches rules.
    let root = installed("batch-bounded-charge");
    let mut text = String::new();
    for seq in 1..=120u64 {
        text.push_str(&high(seq));
    }
    write_at(&root, &named(0), &text, NOW - 100);
    let total_bytes = text.len() as u64;
    let budget: u64 = 4_096;
    assert!(total_bytes > budget * 8);

    let (_dir, mut conn) = fresh("batch-bounded-charge-store");
    let tx = conn.transaction().unwrap();
    crate::store::put_entity(&tx, "machine:mac").unwrap();
    let mut batches = 0usize;
    let mut peak = 0u64;
    let out = read_with_budget(
        &tx,
        "events-1",
        "machine:mac",
        &root,
        NOW,
        Rules::shipped(),
        budget,
        |charge| {
            batches += 1;
            peak = peak.max(charge);
        },
    )
    .unwrap();
    tx.commit().unwrap();
    assert_eq!(out.starts, 120);
    assert!(batches >= 8, "expected many batches, got {batches}");
    assert!(
        peak > 0 && peak <= budget * 2,
        "peak={peak} budget={budget}"
    );
}

#[test]
fn a_check_over_many_pieces_produces_the_exact_same_store_table_by_table_as_one_piece() {
    // Reading a rich multi-file log with a small allowance produces the exact same store, table by
    // table, as reading the same log in one piece (`u64::MAX`), both on a fresh store and on a
    // store that already holds a conclusion.
    use crate::sequences::tests::{invented, rule_file};
    let seq_rules = invented(&[
        rule_file("sr", &["alpha", "beta"], &["host.id"], "30s"),
        rule_file("sp", &["gamma", "delta"], &["host.id"], "30s").replace(
            "process.command_line|contains: ' delta '",
            "process.command_line|contains: ' delta '\n    process.parent.args: 'want'",
        ),
    ]);

    for (tag, rules, pre_conclude) in [
        ("shipped-fresh", Rules::shipped(), false),
        ("shipped-concluded", Rules::shipped(), true),
        ("seq-fresh", seq_rules, false),
        ("seq-concluded", seq_rules, true),
    ] {
        let root = installed(&format!("batch-table-eq-{tag}"));
        let f0 = named(0);
        let f1 = named(1);
        let f2 = named(2);
        let mut s0 = String::new();
        s0.push_str(&kept_exec(
            1,
            1_000,
            (401, 9401),
            (1, 1),
            "/Users/example/bin/launcher",
            &["launcher", "--mode=prod"],
        ));
        let mut seq = 1u64;
        for i in 0..8u64 {
            seq += 1;
            if rules.window().is_some() {
                s0.push_str(&kept_exec(
                    seq,
                    2_000 + (i as i64) * 500,
                    (500 + i, 9500 + i * 2),
                    (401, 9401),
                    "/usr/bin/tool",
                    &["tool", "alpha", "x"],
                ));
                seq += 1;
                s0.push_str(&kept_exec(
                    seq,
                    2_100 + (i as i64) * 500,
                    (600 + i, 9600 + i * 2),
                    (401, 9401),
                    "/usr/bin/tool",
                    &["tool", "beta", "x"],
                ));
            } else {
                s0.push_str(&kept_exec(
                    seq,
                    2_000 + (i as i64) * 500,
                    (500 + i, 9500 + i * 2),
                    (401, 9401),
                    "/bin/dd",
                    &["dd", "if=/dev/zero", "bs=1", "count=1"],
                ));
            }
        }
        seq += 2;
        let cut = kept_exec(
            seq,
            9_000,
            (701, 9701),
            (401, 9401),
            "/usr/bin/sw_vers",
            &["sw_vers", "-productVersion"],
        );
        let (head, tail) = cut.split_at(cut.len() / 2);
        s0.push_str(head);
        write_at(&root, &f0, &s0, NOW - 300);

        let mut s1 = tail.to_string();
        s1.push_str("not-json\n");
        s1.push_str(&(created(1, "/Users/example/a") + "\n"));
        seq += 1;
        s1.push_str(&kept_exec(
            seq,
            10_000,
            (702, 9702),
            (999_001, 999_001),
            "/usr/bin/tool",
            &["tool", "alpha", "x"],
        ));
        seq += 1;
        s1.push_str(&kept_exec(
            seq,
            10_500,
            (703, 9703),
            (999_002, 999_002),
            "/usr/bin/tool",
            &["tool", "gamma", "x"],
        ));
        seq += 1;
        s1.push_str(&plain(seq));
        write_at(&root, &f1, &s1, NOW - 200);

        let mut s2 = String::new();
        seq += 1;
        s2.push_str(&kept_exec(
            seq,
            11_000,
            (704, 9704),
            (401, 9401),
            "/usr/bin/tool",
            &["tool", "beta", "x"],
        ));
        seq += 1;
        s2.push_str(&kept_exec(
            seq,
            11_500,
            (705, 9705),
            (999_002, 999_002),
            "/usr/bin/tool",
            &["tool", "delta", "x"],
        ));
        write_at(&root, &f2, &s2, NOW - 100);

        let note = format!(
            "{} exec-20261003T230013-20261003T230000.jsonl 128 cap\n",
            NOW - 500
        );
        std::fs::write(root.join(LOG).join(REMOVED), note).unwrap();

        let (d1, mut one) = if pre_conclude {
            store(&format!("batch-eq-{tag}-one"))
        } else {
            fresh(&format!("batch-eq-{tag}-one"))
        };
        {
            let tx = one.transaction().unwrap();
            crate::store::put_entity(&tx, "machine:mac").unwrap();
            tx.commit().unwrap();
        }
        drop(one);
        let d2 = crate::common::Scratch::new(&format!("batch-eq-{tag}-many"));
        std::fs::copy(d1.join("store.db"), d2.join("store.db")).unwrap();
        let mut one = crate::store::open(&d1.join("store.db")).unwrap();
        let mut many = crate::store::open(&d2.join("store.db")).unwrap();

        let out_one = {
            let tx = one.transaction().unwrap();
            let o = read_with_budget(
                &tx,
                "events-1",
                "machine:mac",
                &root,
                NOW,
                rules,
                u64::MAX,
                |_| {},
            )
            .unwrap();
            tx.commit().unwrap();
            o
        };
        let mut pieces = 0usize;
        let out_many = {
            let tx = many.transaction().unwrap();
            let o = read_with_budget(
                &tx,
                "events-1",
                "machine:mac",
                &root,
                NOW,
                rules,
                1_024,
                |_| {
                    pieces += 1;
                },
            )
            .unwrap();
            tx.commit().unwrap();
            o
        };

        assert!(pieces >= 6, "{tag}: expected many pieces, got {pieces}");
        assert!(out_many.caught_up, "{tag}: check must report caught_up");
        assert!(out_many.matches > 0, "{tag}: check must report matches");
        let tot = totals(&many).unwrap();
        assert!(tot[COUNTS] > 0, "{tag}: lacked_0 must be counted: {tot:?}");
        assert!(
            tot[COUNTS + MARKS.len()] > 0,
            "{tag}: parents_own_start must be counted: {tot:?}"
        );
        assert!(
            tot[COUNTS + MARKS.len() + 3] > 0,
            "{tag}: parents_not_found must be counted: {tot:?}"
        );
        if rules.window().is_some() {
            assert!(
                tot[COUNTS - 1] > 0,
                "{tag}: seq_shadowed must be counted: {tot:?}"
            );
        }
        assert_eq!(
            (
                out_many.state,
                out_many.failed,
                out_many.starts,
                out_many.matches,
                out_many.opened,
                out_many.caught_up
            ),
            (
                out_one.state,
                out_one.failed,
                out_one.starts,
                out_one.matches,
                out_one.opened,
                out_one.caught_up
            ),
            "{tag}: outcomes differ"
        );
        let t_one = every_table(&one);
        let t_many = every_table(&many);
        assert_eq!(
            t_many.keys().collect::<Vec<_>>(),
            t_one.keys().collect::<Vec<_>>()
        );
        for (table, expected) in &t_one {
            assert_eq!(
                &t_many[table], expected,
                "{tag}: table `{table}` differed between one piece and {pieces} pieces"
            );
        }
    }
}

#[test]
fn a_check_that_fails_in_a_late_piece_leaves_the_store_as_it_was() {
    // A full check drains pieces inside one open transaction: if a later piece fails (or the
    // check rolls back), nothing from the earlier pieces is committed and every table stays as
    // before the check.
    use crate::sequences::tests::{invented, rule_file};
    use std::os::unix::fs::PermissionsExt;

    let rules = invented(&[rule_file("late", &["alpha", "beta"], &["host.id"], "30s")]);
    let root = installed("batch-late-fail");
    let f0 = named(0);
    let f1 = named(1);
    let mut s0 = kept_exec(
        1,
        1_000,
        (401, 9401),
        (1, 1),
        "/usr/bin/tool",
        &["tool", "alpha", "x"],
    );
    for seq in 2..=12u64 {
        s0.push_str(&plain(seq));
    }
    write_at(&root, &f0, &s0, NOW - 200);
    let mut s1 = String::new();
    for seq in 13..=20u64 {
        s1.push_str(&plain(seq));
    }
    s1.push_str(&kept_exec(
        21,
        2_000,
        (402, 9402),
        (1, 1),
        "/usr/bin/tool",
        &["tool", "beta", "x"],
    ));
    write_at(&root, &f1, &s1, NOW - 100);

    let (_dir, mut conn) = store("batch-late-fail-store");
    let before = every_table(&conn);

    let mut total_pieces = 0usize;
    {
        let tx = conn.transaction().unwrap();
        let out = read_with_budget(
            &tx,
            "events-rollback",
            "machine:mac",
            &root,
            NOW,
            rules,
            1_024,
            |_| total_pieces += 1,
        )
        .unwrap();
        assert_eq!(out.opened, 1);
    }
    assert!(
        total_pieces >= 4,
        "expected many pieces, got {total_pieces}"
    );
    assert_eq!(every_table(&conn), before);

    let p0 = root.join(LOG).join(&f0);
    let mut batches = 0usize;
    let res = {
        let tx = conn.transaction().unwrap();
        let r = read_with_budget(
            &tx,
            "events-fail",
            "machine:mac",
            &root,
            NOW,
            rules,
            1_024,
            |_| {
                batches += 1;
                if batches == total_pieces {
                    std::fs::set_permissions(&p0, std::fs::Permissions::from_mode(0o000)).unwrap();
                }
            },
        );
        std::fs::set_permissions(&p0, std::fs::Permissions::from_mode(0o644)).unwrap();
        r
    };
    assert_eq!(batches, total_pieces);
    assert!(
        res.is_err(),
        "expected error reading step file in late piece"
    );
    assert_eq!(every_table(&conn), before);
}

#[test]
fn replay_over_log_gives_the_same_answer_over_many_pieces_as_over_one_and_bounds_rows() {
    // `immunity rules --over-log` drains batches of the allowance and produces the exact same
    // tallies, match counts and not_judged counts over many small pieces as over one piece,
    // without holding more than a small multiple of the allowance at once.
    use crate::sequences::tests::{invented, rule_file};
    let rules = invented(&[
        rule_file("ra", &["alpha", "beta"], &["host.id"], "30s"),
        rule_file("rn", &["gamma", "delta"], &["host.id"], "30s").replace(
            "process.command_line|contains: ' delta '",
            "process.command_line|contains: ' delta '\n    process.parent.args: 'want'",
        ),
    ]);
    let root = installed("batch-replay-bounded");
    let mut f0 = String::new();
    let mut seq = 0u64;
    for i in 0..30u64 {
        seq += 1;
        f0.push_str(&kept_exec(
            seq,
            1_000 + (i as i64) * 200,
            (500 + i, 9500 + i * 2),
            (999_001, 999_001),
            "/usr/bin/tool",
            &["tool", "alpha", "x"],
        ));
        seq += 1;
        f0.push_str(&kept_exec(
            seq,
            1_050 + (i as i64) * 200,
            (600 + i, 9600 + i * 2),
            (999_001, 999_001),
            "/usr/bin/tool",
            &["tool", "beta", "x"],
        ));
    }
    write_at(&root, &named(0), &f0, NOW - 200);
    let mut f1 = String::new();
    seq += 1;
    f1.push_str(&kept_exec(
        seq,
        9_000,
        (700, 9700),
        (999_002, 999_002),
        "/usr/bin/tool",
        &["tool", "gamma", "x"],
    ));
    seq += 1;
    f1.push_str(&kept_exec(
        seq,
        9_100,
        (701, 9701),
        (999_002, 999_002),
        "/usr/bin/tool",
        &["tool", "delta", "x"],
    ));
    f1.push_str(&(created(1, "/Users/example/x") + "\n"));
    write_at(&root, &named(1), &f1, NOW - 100);

    let Replay::Read {
        tally: t1,
        file_tally: ft1,
        matched: m1,
        not_judged: nj1,
    } = replay_with_budget(&root, NOW, rules, u64::MAX, |_| {})
    else {
        panic!("expected Replay::Read");
    };

    let budget = 4_096u64;
    let mut batches = 0usize;
    let mut peak = 0u64;
    let Replay::Read {
        tally: t2,
        file_tally: ft2,
        matched: m2,
        not_judged: nj2,
    } = replay_with_budget(&root, NOW, rules, budget, |b| {
        batches += 1;
        peak = peak.max(b.charge());
    })
    else {
        panic!("expected Replay::Read");
    };

    assert!(batches >= 6, "expected many batches, got {batches}");
    assert!(
        peak > 0 && peak <= budget * 2,
        "peak={peak} budget={budget}"
    );
    assert_eq!(t2, t1);
    assert_eq!(ft2, ft1);
    let matched_summary = |m: &BTreeMap<&'static str, (&'static Meta, i64)>| {
        m.iter()
            .map(|(k, (meta, c))| (*k, meta.name.as_str(), *c))
            .collect::<Vec<_>>()
    };
    let nj_summary = |m: &BTreeMap<&'static str, (&'static Meta, u64)>| {
        m.iter()
            .map(|(k, (meta, c))| (*k, meta.id.as_str(), *c))
            .collect::<Vec<_>>()
    };
    assert_eq!(m2["ra"].1, 30);
    assert_eq!(matched_summary(&m2), matched_summary(&m1));
    assert_eq!(nj2["elastic:rn"].1, 1);
    assert_eq!(nj_summary(&nj2), nj_summary(&nj1));

    // A failing later file fails the replay even after earlier batches were drained.
    write_at(
        &root,
        &named(2),
        "{\"schema_version\":99,\"seq_num\":999}\n",
        NOW - 50,
    );
    assert!(matches!(
        replay_with_budget(&root, NOW, rules, budget, |_| {}),
        Replay::Failed(_)
    ));
}

#[test]
fn a_row_whose_parent_has_long_arguments_is_charged_without_them_and_evidence_keeps_them() {
    // A row in `Matched::order` keeps no copy of the parent's arguments, so its charge does not
    // grow with the parent's argument length, while the finding's evidence still stores them.
    let long_arg = "x".repeat(16_384);
    let run_case = |tag: &str, parent_arg: &str| {
        let root = installed(&format!("batch-parent-charge-{tag}"));
        let text = kept_exec(
            1,
            1_000,
            (401, 9401),
            (1, 1),
            "/Users/example/bin/wrapper",
            &["wrapper", parent_arg],
        ) + &kept_exec(
            2,
            2_000,
            (402, 9403),
            (401, 9401),
            "/bin/dd",
            &["dd", "if=/dev/zero", "bs=1", "count=1"],
        );
        write_at(&root, &named(0), &text, NOW - 100);
        let mut r = Reader::at(&root, Left::default());
        r.relist(NOW, u64::MAX, |_, _| {});
        let row = r
            .batch
            .matched
            .order
            .iter()
            .find(|j| j.meta.id == "95361ce5-c891-4b0a-87ca-e24607884a96")
            .unwrap();
        let charge = row.charge();
        let (_dir, mut conn) = fresh(&format!("batch-parent-charge-store-{tag}"));
        reading(&mut conn, &root, NOW);
        let parent_args: Option<String> = conn
            .query_row(
                "SELECT parent_args FROM rule_evidence WHERE parent_args IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        (charge, parent_args)
    };
    let (short_charge, short_ev) = run_case("short", "ok");
    let (long_charge, long_ev) = run_case("long", &long_arg);
    assert_eq!(
        long_charge, short_charge,
        "row charge must not include parent arguments"
    );
    // Exact row charge accounts for struct size, file name, line hash, parent file name and
    // sequence steps (never parent arguments).
    use crate::sequences::tests::{invented, rule_file};
    let seq_rules = invented(&[rule_file(
        "chg",
        &["alpha", "beta", "gamma"],
        &["host.id"],
        "30s",
    )]);
    let seq_root = installed("batch-row-charge-seq");
    let seq_file = named(0);
    let seq_text = kept_exec(
        1,
        1_000,
        (401, 9401),
        (1, 1),
        "/Users/example/bin/wrapper",
        &["wrapper", &long_arg],
    ) + &kept_exec(
        2,
        2_000,
        (402, 9403),
        (401, 9401),
        "/usr/bin/tool",
        &["tool", "alpha", "x"],
    ) + &kept_exec(
        3,
        3_000,
        (403, 9405),
        (401, 9401),
        "/usr/bin/tool",
        &["tool", "beta", "x"],
    ) + &kept_exec(
        4,
        4_000,
        (404, 9407),
        (401, 9401),
        "/usr/bin/tool",
        &["tool", "gamma", "x"],
    );
    write_at(&seq_root, &seq_file, &seq_text, NOW - 100);
    let mut sr = Reader::at(&seq_root, Left::default()).with_rules(seq_rules);
    sr.relist(NOW, u64::MAX, |_, _| {});
    let seq_row = sr.batch.matched.order.first().unwrap();
    assert_eq!(seq_row.steps.len(), 2);
    let expected = (std::mem::size_of::<Judged>()
        + seq_row.at.file.len()
        + seq_row.line.len()
        + seq_row
            .parent
            .as_ref()
            .unwrap()
            .at
            .as_ref()
            .unwrap()
            .file
            .len()
        + seq_row.steps.len() * std::mem::size_of::<crate::sequences::Place>()
        + seq_row.steps.iter().map(|p| p.line.len()).sum::<usize>()) as u64;
    assert_eq!(seq_row.charge(), expected);
    assert!(short_ev.as_deref().unwrap().contains("ok"));
    assert!(long_ev.as_deref().unwrap().contains("wrapper"));
    assert!(long_ev.as_deref().unwrap().len() > 200);
}

#[test]
fn an_earlier_file_s_matches_survive_a_later_file_s_failure() {
    // Matches in an earlier file are written before a later file is opened: when the later file
    // cannot be read (unknown schema or permission denied), the earlier file's matches and
    // findings survive, the check concludes failed with no coverage, and files after the bad one
    // are left unread.
    for (tag, pre_conclude, budget) in [
        ("concluded-default", true, BATCH_BUDGET),
        ("concluded-small", true, 1_024),
        ("fresh-small", false, 1_024),
    ] {
        let root = installed(&format!("batch-survive-{tag}"));
        let mut f0 = String::new();
        for seq in 1..=6u64 {
            f0.push_str(&high(seq));
        }
        write_at(&root, &named(0), &f0, NOW - 300);
        write_at(
            &root,
            &named(1),
            "{\"schema_version\":2,\"seq_num\":99}\n",
            NOW - 200,
        );
        write_at(&root, &named(2), &high(100), NOW - 100);
        let (_dir, mut conn) = if pre_conclude {
            store(&format!("batch-survive-store-{tag}"))
        } else {
            fresh(&format!("batch-survive-store-{tag}"))
        };
        let tx = conn.transaction().unwrap();
        crate::store::put_entity(&tx, "machine:mac").unwrap();
        let out = read_with_budget(
            &tx,
            "events-1",
            "machine:mac",
            &root,
            NOW,
            Rules::shipped(),
            budget,
            |_| {},
        )
        .unwrap();
        tx.commit().unwrap();
        assert_eq!(out.state, FAILED, "{tag}");
        assert!(out.failed.is_some() && !out.caught_up, "{tag}");
        assert_eq!(out.starts, 6, "{tag}");
        assert_eq!(out.opened, 1, "{tag}");
        assert_eq!(
            record_rows(&conn).len(),
            6,
            "{tag}: f0 survived and f2 was not read"
        );
        let l = level(&conn, NOW).unwrap().unwrap();
        assert_eq!(l.state, FAILED, "{tag}");
        let finding_rows: i64 = conn
            .query_row("SELECT COUNT(*) FROM rule_finding", [], |r| r.get(0))
            .unwrap();
        assert_eq!(finding_rows, 1, "{tag}");
    }
}

#[test]
fn read_on_counts_the_batch_allowance_from_the_last_write_and_drop_file_releases_row_charge() {
    // Repeated `read_on` calls without an intervening write share one allowance counted from the
    // last write, and dropping a file subtracts its rows from the batch charge.
    let root = installed("batch-read-on-budget");
    let f0 = named(0);
    write_at(&root, &f0, &high(1), NOW - 300);
    let (_dir, mut conn) = store("batch-read-on-budget-store");
    reading(&mut conn, &root, NOW - 250);
    let mut r = Reader::load(&conn, &root).unwrap();
    write_at(&root, &f0, &high(2), NOW - 210);
    r.relist(NOW - 200, BATCH_BUDGET, |_, _| {});
    write_reader(&mut conn, &mut r, NOW - 200, false);
    let budget = (high(3).len() as u64) * 3;
    let mut hit_more = false;
    for seq in 3..=7u64 {
        write_at(&root, &f0, &high(seq), NOW - 150 + seq as i64);
        assert!(!r.read_on(NOW - 100 + seq as i64, budget));
        if r.more() {
            hit_more = true;
            break;
        }
    }
    assert!(
        hit_more,
        "read_on must stop once charge since last write reaches budget"
    );
    let charge_before_drop = r.batch.charge();
    assert!(r.batch.matched.bytes > 0);
    assert!(r.batch.matched.drop_file(&f0));
    assert_eq!(r.batch.matched.bytes, 0);
    assert!(r.batch.charge() < charge_before_drop);
}

#[test]
fn a_multi_piece_check_does_not_overwrite_findings_of_earlier_rows() {
    // Rows recorded before a multi-piece check keep their own finding id when the check raises
    // a new finding for the same rule after the earlier finding was cleared.
    let root = installed("batch-start-seq");
    let f0 = named(0);
    write_at(&root, &f0, &high(1), NOW - 300);
    let (_dir, mut conn) = fresh("batch-start-seq-store");
    reading(&mut conn, &root, NOW - 250);
    let old_finding: String = conn
        .query_row("SELECT finding FROM rule_line WHERE seq = 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    conn.execute(
        "UPDATE finding SET state = 'cleared' WHERE id = ?1",
        [&old_finding],
    )
    .unwrap();

    let mut more = String::new();
    for seq in 2..=12u64 {
        more.push_str(&high(seq));
    }
    write_at(&root, &f0, &more, NOW - 100);
    let mut pieces = 0usize;
    let tx = conn.transaction().unwrap();
    let out = read_with_budget(
        &tx,
        "events-2",
        "machine:mac",
        &root,
        NOW,
        Rules::shipped(),
        1_024,
        |_| {
            pieces += 1;
            assert!(pieces <= 32);
        },
    )
    .unwrap();
    tx.commit().unwrap();
    assert!(pieces >= 3, "expected multiple pieces, got {pieces}");
    assert_eq!(out.opened, 1);

    let first_row_finding: String = conn
        .query_row("SELECT finding FROM rule_line WHERE seq = 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    let new_finding: String = conn
        .query_row("SELECT finding FROM rule_line WHERE seq = 2", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(first_row_finding, old_finding);
    assert_ne!(new_finding, old_finding);
}

#[test]
fn a_fresh_multi_piece_check_keeps_earlier_version_and_removed_seq_at_conclusion() {
    // On a fresh store with no `event_level` row during non-final pieces, the conclusion keeps
    // `version` from an earlier piece when the final piece has only file events, and keeps
    // `removed_seq` when a file read in an earlier piece leaves before a later non-final piece.
    let root = installed("batch-fresh-level-cols");
    let f0 = named(0);
    let f1 = named(1);
    let f2 = named(2);
    let mut s0 = String::new();
    for seq in 1..=6u64 {
        s0.push_str(&high(seq));
    }
    write_at(&root, &f0, &s0, NOW - 300);
    let mut s1 = String::new();
    for seq in 7..=10u64 {
        s1.push_str(&high(seq));
    }
    write_at(&root, &f1, &s1, NOW - 200);
    write_at(
        &root,
        &f2,
        &(created(1, "/Users/example/a") + "\n"),
        NOW - 100,
    );

    let (_dir, mut conn) = fresh("batch-fresh-level-cols-store");
    let tx = conn.transaction().unwrap();
    crate::store::put_entity(&tx, "machine:mac").unwrap();
    let p0 = root.join(LOG).join(&f0);
    let mut pieces = 0usize;
    let out = read_with_budget(
        &tx,
        "events-1",
        "machine:mac",
        &root,
        NOW,
        Rules::shipped(),
        1_024,
        |_| {
            pieces += 1;
            assert!(pieces <= 32);
            if pieces == 1 {
                // Remove f0 before piece 2 while later pieces still remain, before `event_level`
                // exists in the store.
                std::fs::remove_file(&p0).unwrap();
            }
        },
    )
    .unwrap();
    tx.commit().unwrap();
    assert!(pieces >= 4, "expected at least 4 pieces, got {pieces}");
    assert_eq!(out.state, RUNNING);

    let (version, removed_seq): (Option<i64>, i64) = conn
        .query_row(
            "SELECT version, removed_seq FROM event_level WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(version, Some(10));
    assert!(
        removed_seq > 0,
        "expected removed_seq > 0, got {removed_seq}"
    );
}

#[test]
fn a_fresh_multi_piece_check_that_fails_late_keeps_earlier_level_frontier() {
    // On a fresh store, when an earlier file is written in pieces and a later file fails, the
    // failed conclusion still records the earlier pieces' `last_seq`, `version`, and `counted`.
    let root = installed("batch-fresh-fail-cols");
    let mut f0 = String::new();
    for seq in 1..=6u64 {
        f0.push_str(&high(seq));
    }
    write_at(&root, &named(0), &f0, NOW - 300);
    write_at(
        &root,
        &named(1),
        "{\"schema_version\":2,\"seq_num\":99}\n",
        NOW - 200,
    );
    let note = format!(
        "{} exec-20261003T230013-20261003T230000.jsonl 128 cap\n",
        NOW - 500
    );
    std::fs::write(root.join(LOG).join(REMOVED), note).unwrap();

    let (_dir, mut conn) = fresh("batch-fresh-fail-cols-store");
    let tx = conn.transaction().unwrap();
    crate::store::put_entity(&tx, "machine:mac").unwrap();
    let mut pieces = 0usize;
    let out = read_with_budget(
        &tx,
        "events-1",
        "machine:mac",
        &root,
        NOW,
        Rules::shipped(),
        1_024,
        |_| {
            pieces += 1;
            assert!(pieces <= 32);
        },
    )
    .unwrap();
    tx.commit().unwrap();
    assert_eq!(out.state, FAILED);
    assert!(pieces >= 3, "expected multiple pieces, got {pieces}");

    let (last_seq, version, counted): (Option<i64>, Option<i64>, Option<String>) = conn
        .query_row(
            "SELECT last_seq, version, counted FROM event_level WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(last_seq, Some(6));
    assert_eq!(version, Some(10));
    assert!(counted.is_some());
}

#[test]
fn a_multi_piece_check_and_replay_sum_file_event_losses_and_unknown_gaps() {
    // Draining a log in multiple pieces sums file-event sequence gaps (`lost`) and restarts
    // (`unknown_gaps`) across pieces identically to a single-piece pass, in both a full check
    // and `immunity rules --over-log`.
    let root = installed("batch-file-tally-sum");
    let mut text = String::new();
    text.push_str(&(created(1, "/Users/example/a") + "\n"));
    text.push_str(&(created(4, "/Users/example/b") + "\n"));
    text.push_str(&(created(1, "/Users/example/c") + "\n"));
    for seq in 1..=6u64 {
        text.push_str(&plain(seq));
    }
    text.push_str(&(created(5, "/Users/example/d") + "\n"));
    text.push_str(&(created(1, "/Users/example/e") + "\n"));
    write_at(&root, &named(0), &text, NOW - 100);

    let (_dir, mut conn) = fresh("batch-file-tally-sum-store");
    let mut pieces = 0usize;
    let tx = conn.transaction().unwrap();
    crate::store::put_entity(&tx, "machine:mac").unwrap();
    read_with_budget(
        &tx,
        "events-1",
        "machine:mac",
        &root,
        NOW,
        Rules::shipped(),
        1_024,
        |_| {
            pieces += 1;
            assert!(pieces <= 32);
        },
    )
    .unwrap();
    tx.commit().unwrap();
    assert!(pieces >= 3, "expected multiple pieces, got {pieces}");
    let checked = counted_between(&[0; TOTALS], &totals(&conn).unwrap()).file_tally;
    assert_eq!(checked.files, 5);
    assert_eq!(checked.lost, 5);
    assert_eq!(checked.unknown_gaps, 2);

    let mut replay_pieces = 0usize;
    let Replay::Read { file_tally, .. } =
        replay_with_budget(&root, NOW, Rules::shipped(), 1_024, |_| {
            replay_pieces += 1;
            assert!(replay_pieces <= 32);
        })
    else {
        panic!("expected Replay::Read");
    };
    assert!(replay_pieces >= 3);
    assert_eq!(file_tally.files, 5);
    assert_eq!(file_tally.lost, 5);
    assert_eq!(file_tally.unknown_gaps, 2);
}
