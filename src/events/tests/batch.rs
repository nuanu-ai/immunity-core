//! Promises of bounded batch draining in full checks and replays (`BATCH_BUDGET`), row charges
//! without parent arguments, and file-boundary survival across failures.

use super::*;

mod ahead;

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
/// runs, so its uptime and the quiet count taken from it are normalized while keeping boot id and
/// written time.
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
                        *val = format!("{} <up> {} <quiet>", parts[0], parts[2]);
                    }
                }
            }
        }
        out.insert(table, data);
    }
    out
}

/// A kept-format program start with explicit pid/version, parent token, executable and args.
/// A fork by a process no other line of these tests names.
fn fork_line(seq: u64) -> String {
    format!(
        r#"{{"schema_version":1,"seq_num":{seq},"time":"2026-10-04T00:00:02.000002Z","event":{{"fork":{{"child":{{"audit_token":{{"pid":{},"pidversion":{}}},"start_time":null,"executable":{{"path":"/bin/zsh"}}}}}}}},"process":{{"audit_token":{{"pid":8801,"pidversion":98801}}}}}}"#,
        8810 + seq,
        98810 + seq
    ) + "\n"
}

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
    // Reading a rich multi-file log (including an older `exec-YYYYMMDDTHH.jsonl` name beside
    // modern `exec-<run>-<start>.jsonl` names) with a small allowance produces the exact same
    // store, table by table, as reading with `u64::MAX`: on a fresh store that compares many
    // allowance-split pieces against one whole piece, and on a concluded store it compares many
    // allowance-split pieces against one piece per file (`u64::MAX` still splits at file ends
    // once the store holds a conclusion).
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
        let old = "exec-20261003T23.jsonl";
        let f0 = named(0);
        let f1 = named(1);
        let f2 = named(2);
        write_at(&root, old, &(plain(1) + &high(2)), NOW - 400);
        let mut s0 = String::new();
        s0.push_str(&kept_exec(
            1,
            1_000,
            (401, 9401),
            (1, 1),
            "/Users/example/bin/launcher",
            &["launcher", "--mode=prod"],
        ));
        // Forks of one numbering with one lost here and two lost in the last file, so the
        // pieces each count some and the check has to add them.
        s0.push_str(&(fork_line(1) + &fork_line(3)));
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
        s2.push_str(&fork_line(6));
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
        assert_eq!(
            level(&one, NOW).unwrap().unwrap().last_day.forks_lost,
            3,
            "{tag}: the forks lost must be counted"
        );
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
                tot[SHADOWED] > 0,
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
    let nj_summary = |m: &BTreeMap<&'static str, (&'static Meta, NotJudged)>| {
        m.iter()
            .map(|(k, (meta, c))| (*k, meta.id.as_str(), *c))
            .collect::<Vec<_>>()
    };
    assert_eq!(m2["ra"].1, 30);
    assert_eq!(matched_summary(&m2), matched_summary(&m1));
    let one_start = NotJudged {
        starts: 1,
        file_events: 0,
    };
    assert_eq!(nj2["elastic:rn"].1, one_start);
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
    // A row about an item is charged for the item's path beside the rest.
    let mut about = seq_row.clone();
    about.item = Some(crate::events::records::Thing::Item(
        "/Applications/One.app".into(),
    ));
    assert_eq!(about.charge(), expected + 21);
    assert!(short_ev.as_deref().unwrap().contains("ok"));
    assert!(long_ev.as_deref().unwrap().contains("wrapper"));
    assert!(long_ev.as_deref().unwrap().len() > 200);
}

#[test]
fn a_row_is_charged_for_the_name_of_the_thing_its_finding_is_about() {
    // The one row of a log that holds the first line of `sample` with `from` in it made `to`.
    let charge = |tag: &str, sample: &str, from: &str, to: &str| {
        let root = installed(&format!("batch-thing-charge-{tag}"));
        let line = sample.lines().next().unwrap();
        assert!(line.contains(from), "{tag}");
        write_at(&root, &named(0), &(line.replace(from, to) + "\n"), NOW);
        let mut r = Reader::at(&root, Left::default());
        r.relist(NOW, u64::MAX, |_, _| {});
        let [row] = &r.batch.matched.order[..] else {
            panic!("{tag}: {:?}", r.batch.matched.order);
        };
        row.charge()
    };
    let item = include_str!("../../../rules/immunity/launch_item_registered.fires.jsonl");
    let sign_in = include_str!("../../../rules/immunity/ssh_sign_in_accepted.fires.jsonl");
    let long = "x".repeat(1_000);
    for (tag, sample, from, short) in [
        (
            "item",
            item,
            "/System/Applications/Calculator",
            "/Users/example/a",
        ),
        (
            "sign-in",
            sign_in,
            r#""username":"example"#,
            r#""username":"example"#,
        ),
    ] {
        let short_charge = charge(&format!("{tag}-short"), sample, from, short);
        let long_charge = charge(
            &format!("{tag}-long"),
            sample,
            from,
            &format!("{short}{long}"),
        );
        assert_eq!(long_charge - short_charge, 1_000, "{tag}");
    }
}

#[test]
fn an_earlier_file_s_matches_survive_a_later_file_s_failure() {
    // Once a store holds a conclusion, batches end at file ends so an earlier file's matches
    // survive a later file's failure at any allowance; on a fresh store, they survive once the
    // earlier file exceeds the allowance (here 1 KiB) so a piece is written before the later file
    // is read. The check concludes failed with no coverage, and files after the bad one stay
    // unread.
    for (tag, pre_conclude, budget) in [
        ("concluded-default", true, BATCH_BUDGET),
        ("concluded-small", true, 1_024),
        ("fresh-over-allowance", false, 1_024),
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
    // `removed_seq` when a file partly read in an earlier piece is truncated in place before a
    // later non-final piece reads on through its open handle.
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
                // Truncate f0 in place (same inode) while unread bytes remain for piece 2, before
                // `event_level` exists in the store.
                std::fs::File::create(&p0).unwrap();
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
    // failed conclusion keeps the earlier pieces' frontier (`last_seq`, `version`, `counted`,
    // per-kind file `last_seq`, pending markers and tallies) so the next check after the failure
    // clears counts nothing twice and loses nothing.
    let root = installed("batch-fresh-fail-cols");
    let mut f0 = String::new();
    for seq in 1..=6u64 {
        f0.push_str(&high(seq));
    }
    f0.push_str(&(created(1, "/Users/example/a") + "\n"));
    f0.push_str(&(created(3, "/Users/example/b") + "\n"));
    f0.push_str("{\"unreadable\":true}\n");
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
    let create_seq: Option<i64> = conn
        .query_row(
            "SELECT last_seq FROM event_files WHERE kind = 'create'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(create_seq, Some(3));
    let pending: i64 = conn
        .query_row("SELECT pending FROM event_marks WHERE id = 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(pending, 1);

    // Replace the failing file with valid lines that continue the sequence numbers: exec 6 -> 8
    // absorbs the one pending marker (0 lost), create 3 -> 5 adds one lost file event, and the
    // already-counted removal note is not counted again.
    let f1 = high(8) + &(created(5, "/Users/example/c") + "\n");
    std::fs::write(root.join(LOG).join(named(1)), &f1).unwrap();
    let out2 = {
        let tx = conn.transaction().unwrap();
        let o = read_with_budget(
            &tx,
            "events-2",
            "machine:mac",
            &root,
            NOW + 10,
            Rules::shipped(),
            1_024,
            |_| {},
        )
        .unwrap();
        tx.commit().unwrap();
        o
    };
    assert_eq!(out2.state, RUNNING);
    assert!(out2.failed.is_none() && out2.caught_up);

    let (last_seq2, version2): (Option<i64>, Option<i64>) = conn
        .query_row(
            "SELECT last_seq, version FROM event_level WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(last_seq2, Some(8));
    assert_eq!(version2, Some(10));
    let create_seq2: Option<i64> = conn
        .query_row(
            "SELECT last_seq FROM event_files WHERE kind = 'create'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(create_seq2, Some(5));
    let pending2: i64 = conn
        .query_row("SELECT pending FROM event_marks WHERE id = 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(pending2, 0);
    let c = counted_between(&[0; TOTALS], &totals(&conn).unwrap());
    assert_eq!(c.tally.starts, 7);
    assert_eq!(c.tally.lost, 0);
    assert_eq!(c.tally.unknown_gaps, 0);
    assert_eq!(c.tally.unreadable, 1);
    assert_eq!(c.tally.removed_cap, 1);
    assert_eq!(c.tally.removed_unread, 1);
    assert_eq!(c.file_tally.files, 3);
    assert_eq!(c.file_tally.lost, 2);
    assert_eq!(c.file_tally.unknown_gaps, 0);
    assert_eq!(record_rows(&conn).len(), 7);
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

/// Makes two identical stores (fresh or pre-concluded) with `machine:mac` ready for table-by-table
/// comparison between one piece and many pieces.
fn paired_stores(
    tag: &str,
    pre_conclude: bool,
) -> (
    crate::common::Scratch,
    Connection,
    crate::common::Scratch,
    Connection,
) {
    let (d1, mut one) = if pre_conclude {
        store(&format!("{tag}-one"))
    } else {
        fresh(&format!("{tag}-one"))
    };
    {
        let tx = one.transaction().unwrap();
        crate::store::put_entity(&tx, "machine:mac").unwrap();
        tx.commit().unwrap();
    }
    drop(one);
    let d2 = crate::common::Scratch::new(&format!("{tag}-many"));
    std::fs::copy(d1.join("store.db"), d2.join("store.db")).unwrap();
    let one = crate::store::open(&d1.join("store.db")).unwrap();
    let many = crate::store::open(&d2.join("store.db")).unwrap();
    (d1, one, d2, many)
}

#[test]
fn a_file_unlinked_between_pieces_without_a_note_is_still_read_and_judged() {
    // Case 1: files A, B and C are listed by the one look of a check or replay; after piece 1 ends
    // at A's end, A is removed with its deletion note and B is unlinked before its note is written.
    // Because the drain reads through the open handles from that one look, B and its matches are
    // still read and judged, matching one piece over the starting log table by table.
    let fa = named(0);
    let fb = named(1);
    let fc = named(2);
    let sa = plain(1) + &plain(2);
    let sb = high(3) + &high(4);
    let sc = plain(5) + &plain(6);

    let root = installed("batch-case1");
    write_at(&root, &fa, &sa, NOW - 300);
    write_at(&root, &fb, &sb, NOW - 200);
    write_at(&root, &fc, &sc, NOW - 100);

    let (_d1, mut one, _d2, mut many) = paired_stores("batch-case1", false);
    // Run the one-piece baseline first on the untouched starting log (same files and inodes).
    let out_one = {
        let tx = one.transaction().unwrap();
        let o = read_with_budget(
            &tx,
            "events-1",
            "machine:mac",
            &root,
            NOW,
            Rules::shipped(),
            u64::MAX,
            |_| {},
        )
        .unwrap();
        tx.commit().unwrap();
        o
    };
    let Replay::Read {
        tally: t1,
        file_tally: ft1,
        matched: m1,
        not_judged: nj1,
    } = replay_with_budget(&root, NOW, Rules::shipped(), u64::MAX, |_| {})
    else {
        panic!("expected Replay::Read");
    };

    let mut pieces = 0usize;
    let budget = sa.len() as u64;
    let out_many = {
        let tx = many.transaction().unwrap();
        let o = read_with_budget(
            &tx,
            "events-1",
            "machine:mac",
            &root,
            NOW,
            Rules::shipped(),
            budget,
            |_| {
                pieces += 1;
                if pieces == 1 {
                    std::fs::remove_file(root.join(LOG).join(&fa)).unwrap();
                    let note = format!("{} {} {} age\n", NOW - 50, fa, sa.len());
                    std::fs::write(root.join(LOG).join(REMOVED), note).unwrap();
                    std::fs::remove_file(root.join(LOG).join(&fb)).unwrap();
                }
            },
        )
        .unwrap();
        tx.commit().unwrap();
        o
    };

    assert!(pieces >= 3, "expected at least 3 pieces, got {pieces}");
    assert_eq!(out_many.state, RUNNING);
    assert_eq!(out_many.starts, 6);
    assert_eq!(out_many.opened, 1);
    assert_eq!(out_many.matches, out_one.matches);
    assert_eq!(every_table(&many), every_table(&one));

    // The same holds for `immunity rules --over-log`.
    let root_rep = installed("batch-case1-replay");
    write_at(&root_rep, &fa, &sa, NOW - 300);
    write_at(&root_rep, &fb, &sb, NOW - 200);
    write_at(&root_rep, &fc, &sc, NOW - 100);
    let mut rep_pieces = 0usize;
    let Replay::Read {
        tally: t2,
        file_tally: ft2,
        matched: m2,
        not_judged: nj2,
    } = replay_with_budget(&root_rep, NOW, Rules::shipped(), budget, |_| {
        rep_pieces += 1;
        if rep_pieces == 1 {
            std::fs::remove_file(root_rep.join(LOG).join(&fa)).unwrap();
            let note = format!("{} {} {} age\n", NOW - 50, fa, sa.len());
            std::fs::write(root_rep.join(LOG).join(REMOVED), note).unwrap();
            std::fs::remove_file(root_rep.join(LOG).join(&fb)).unwrap();
        }
    })
    else {
        panic!("expected Replay::Read");
    };
    assert!(rep_pieces >= 3);
    assert_eq!(t2, t1);
    assert_eq!(ft2, ft1);
    assert_eq!(m2.len(), m1.len());
    for (id, (_, c1)) in &m1 {
        assert_eq!(m2[id].1, *c1);
    }
    assert_eq!(nj2.len(), nj1.len());
}

#[test]
fn a_sequence_across_files_completes_when_the_first_file_is_removed_between_pieces() {
    // Case 2: file A ends with step 0 of a sequence and file B of the same run begins with step 1.
    // Removing A with its note after piece 1 leaves the look's listing and pending sequences
    // intact, so step 1 in piece 2 completes the sequence in both a full check and a replay.
    use crate::sequences::tests::{invented, rule_file};
    let rules = invented(&[rule_file("c2", &["alpha", "beta"], &["host.id"], "30s")
        .replace("level: \"high\"", "level: \"medium\"")
        .replace("\"severity\": \"high\"", "\"severity\": \"medium\"")]);
    let fa = named(0);
    let fb = named(1);
    let sa = kept_exec(
        1,
        1_000,
        (401, 9401),
        (1, 1),
        "/usr/bin/tool",
        &["tool", "alpha", "x"],
    );
    let sb = kept_exec(
        2,
        2_000,
        (402, 9403),
        (1, 1),
        "/usr/bin/tool",
        &["tool", "beta", "x"],
    );

    let root = installed("batch-case2");
    write_at(&root, &fa, &sa, NOW - 200);
    write_at(&root, &fb, &sb, NOW - 100);

    let (_d1, mut one, _d2, mut many) = paired_stores("batch-case2", false);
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
    let budget = sa.len() as u64;
    let out_many = {
        let tx = many.transaction().unwrap();
        let o = read_with_budget(
            &tx,
            "events-1",
            "machine:mac",
            &root,
            NOW,
            rules,
            budget,
            |_| {
                pieces += 1;
                if pieces == 1 {
                    std::fs::remove_file(root.join(LOG).join(&fa)).unwrap();
                    let note = format!("{} {} {} age\n", NOW - 50, fa, sa.len());
                    std::fs::write(root.join(LOG).join(REMOVED), note).unwrap();
                }
            },
        )
        .unwrap();
        tx.commit().unwrap();
        o
    };

    assert_eq!(pieces, 2);
    assert_eq!(out_one.matches, 1);
    assert_eq!(out_many.matches, 1);
    assert_eq!(every_table(&many), every_table(&one));

    // The same holds for `immunity rules --over-log`.
    let root_rep = installed("batch-case2-replay");
    write_at(&root_rep, &fa, &sa, NOW - 200);
    write_at(&root_rep, &fb, &sb, NOW - 100);
    let mut rep_pieces = 0usize;
    let Replay::Read { tally, matched, .. } =
        replay_with_budget(&root_rep, NOW, rules, budget, |_| {
            rep_pieces += 1;
            if rep_pieces == 1 {
                std::fs::remove_file(root_rep.join(LOG).join(&fa)).unwrap();
                let note = format!("{} {} {} age\n", NOW - 50, fa, sa.len());
                std::fs::write(root_rep.join(LOG).join(REMOVED), note).unwrap();
            }
        })
    else {
        panic!("expected Replay::Read");
    };
    assert_eq!(rep_pieces, 2);
    assert_eq!(tally.starts, 2);
    assert_eq!(matched["c2"].1, 1);
}

#[test]
fn a_late_deletion_note_after_a_file_is_unlinked_between_pieces_never_miscounts_unread() {
    // Case 4: across four pieces of one check, unlinking a fully read file after piece 1 and
    // appending its deletion note after piece 3 leaves the check identical to one piece over the
    // starting log, and the next check retires the file with zero unread charged. Likewise, a
    // partially read file already gone before the check whose note arrives mid-check is charged
    // unread once and not a second time on the next check.
    let fa = named(0);
    let fb = named(1);
    let fc = named(2);
    let fd = named(3);
    let sa = plain(1) + &plain(2);
    let sb = plain(3) + &plain(4);
    let sc = plain(5) + &plain(6);
    let sd = plain(7) + &plain(8);

    // Part A: fully read file unlinked after piece 1, note written after piece 3.
    let root_a = installed("batch-case4a");
    write_at(&root_a, &fa, &sa, NOW - 400);
    write_at(&root_a, &fb, &sb, NOW - 300);
    write_at(&root_a, &fc, &sc, NOW - 200);
    write_at(&root_a, &fd, &sd, NOW - 100);
    let (_d1, mut one, _d2, mut many) = paired_stores("batch-case4a", false);
    {
        let tx = one.transaction().unwrap();
        read_with_budget(
            &tx,
            "events-1",
            "machine:mac",
            &root_a,
            NOW,
            Rules::shipped(),
            u64::MAX,
            |_| {},
        )
        .unwrap();
        tx.commit().unwrap();
    }
    let mut pieces = 0usize;
    let budget = sa.len() as u64;
    {
        let tx = many.transaction().unwrap();
        read_with_budget(
            &tx,
            "events-1",
            "machine:mac",
            &root_a,
            NOW,
            Rules::shipped(),
            budget,
            |_| {
                pieces += 1;
                if pieces == 1 {
                    std::fs::remove_file(root_a.join(LOG).join(&fa)).unwrap();
                } else if pieces == 3 {
                    let note = format!("{} {} {} age\n", NOW - 20, fa, sa.len());
                    std::fs::write(root_a.join(LOG).join(REMOVED), note).unwrap();
                }
            },
        )
        .unwrap();
        tx.commit().unwrap();
    }
    assert!(pieces >= 4, "expected at least 4 pieces, got {pieces}");
    assert_eq!(every_table(&many), every_table(&one));
    assert_eq!(
        counted_between(&[0; TOTALS], &totals(&many).unwrap())
            .tally
            .removed_unread,
        0
    );
    // Next check sees the note for A and retires it with zero unread charged.
    {
        let tx = many.transaction().unwrap();
        read_with_budget(
            &tx,
            "events-2",
            "machine:mac",
            &root_a,
            NOW + 10,
            Rules::shipped(),
            budget,
            |_| {},
        )
        .unwrap();
        tx.commit().unwrap();
    }
    assert_eq!(
        counted_between(&[0; TOTALS], &totals(&many).unwrap())
            .tally
            .removed_unread,
        0
    );

    // Part B: partially read file gone before the check, note arrives mid-check.
    let root_b = installed("batch-case4b");
    write_at(&root_b, &fa, &plain(1), NOW - 500);
    let (db1, mut b_one) = fresh("batch-case4b-store-one");
    reading(&mut b_one, &root_b, NOW - 450);
    drop(b_one);
    let db2 = crate::common::Scratch::new("batch-case4b-store-many");
    std::fs::copy(db1.join("store.db"), db2.join("store.db")).unwrap();
    let mut b_one = crate::store::open(&db1.join("store.db")).unwrap();
    let mut b_many = crate::store::open(&db2.join("store.db")).unwrap();
    // Append an unread line to A, unlink A without a note, and add B, C, D.
    write_at(&root_b, &fa, &plain(2), NOW - 400);
    std::fs::remove_file(root_b.join(LOG).join(&fa)).unwrap();
    write_at(&root_b, &fb, &sb, NOW - 300);
    write_at(&root_b, &fc, &sc, NOW - 200);
    // Both stores have a previous reading. A last write at NOW fixes the quiet count at zero.
    write_at(&root_b, &fd, &sd, NOW);
    {
        let tx = b_one.transaction().unwrap();
        read_with_budget(
            &tx,
            "events-1",
            "machine:mac",
            &root_b,
            NOW,
            Rules::shipped(),
            u64::MAX,
            |_| {},
        )
        .unwrap();
        tx.commit().unwrap();
    }
    let mut pieces_b = 0usize;
    {
        let tx = b_many.transaction().unwrap();
        read_with_budget(
            &tx,
            "events-1",
            "machine:mac",
            &root_b,
            NOW,
            Rules::shipped(),
            sb.len() as u64,
            |_| {
                pieces_b += 1;
                if pieces_b == 2 {
                    let note = format!("{} {} {} age\n", NOW - 20, fa, sa.len());
                    std::fs::write(root_b.join(LOG).join(REMOVED), note).unwrap();
                }
            },
        )
        .unwrap();
        tx.commit().unwrap();
    }
    assert!(pieces_b >= 3, "expected at least 3 pieces, got {pieces_b}");
    assert_eq!(every_table(&b_many), every_table(&b_one));
    assert_eq!(
        counted_between(&[0; TOTALS], &totals(&b_many).unwrap())
            .tally
            .removed_unread,
        1
    );
    // Next check reads A's note while A is still marked gone, so it is not charged a second time.
    {
        let tx = b_many.transaction().unwrap();
        read_with_budget(
            &tx,
            "events-2",
            "machine:mac",
            &root_b,
            NOW + 10,
            Rules::shipped(),
            sb.len() as u64,
            |_| {},
        )
        .unwrap();
        tx.commit().unwrap();
    }
    assert_eq!(
        counted_between(&[0; TOTALS], &totals(&b_many).unwrap())
            .tally
            .removed_unread,
        1
    );
}

#[test]
fn a_multi_piece_check_opens_a_static_log_only_once_under_a_tight_descriptor_limit() {
    // Case 5: a static log whose file count fits under RLIMIT_NOFILE once and not twice drains
    // cleanly across many pieces because the check opens the folder's handles once. Runs in an
    // isolated child process so lowering RLIMIT_NOFILE never affects parallel tests.
    if !in_file_limit_child() {
        return;
    }

    const FILES: usize = 28;
    let root = installed("batch-case5-fd");
    for i in 0..FILES {
        let name = format!("exec-20261004T000013-20261004T0000{i:02}.jsonl");
        let seq = (i as u64) * 2 + 1;
        let text = plain(seq) + &high(seq + 1);
        write_at(&root, &name, &text, NOW - 400 + i as i64);
    }

    let (_d1, mut one, _d2, mut many) = paired_stores("batch-case5", false);
    // Run the one-piece baseline first so one-time process setup (`RAISED`, rules) is done.
    let out_one = {
        let tx = one.transaction().unwrap();
        let o = read_with_budget(
            &tx,
            "events-1",
            "machine:mac",
            &root,
            NOW,
            Rules::shipped(),
            u64::MAX,
            |_| {},
        )
        .unwrap();
        tx.commit().unwrap();
        o
    };

    // Lower both soft and hard NOFILE limits so `FILES` handles fit once (with small headroom)
    // and `2 * FILES` handles cannot be held at once.
    let open_fds = std::fs::read_dir("/dev/fd").unwrap().count();
    let cap = (open_fds + FILES + 10) as libc::rlim_t;
    assert!((open_fds + FILES * 2) as libc::rlim_t > cap);
    let tight = libc::rlimit {
        rlim_cur: cap,
        rlim_max: cap,
    };
    // SAFETY: `tight` is a valid C struct and lowering both limits in this child process is safe.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &tight) }, 0);

    let mut pieces = 0usize;
    let out_many = {
        let tx = many.transaction().unwrap();
        let o = read_with_budget(
            &tx,
            "events-1",
            "machine:mac",
            &root,
            NOW,
            Rules::shipped(),
            1_024,
            |_| {
                pieces += 1;
            },
        )
        .unwrap();
        tx.commit().unwrap();
        o
    };

    assert!(
        pieces >= FILES,
        "expected at least {FILES} pieces, got {pieces}"
    );
    assert_eq!(out_many.state, RUNNING);
    assert!(out_many.failed.is_none() && out_many.caught_up);
    assert_eq!(out_many.starts, out_one.starts);
    assert_eq!(out_many.matches, out_one.matches);
    assert_eq!(every_table(&many), every_table(&one));
}

#[test]
fn a_file_that_grows_during_a_multi_piece_check_is_read_to_its_end_while_a_quiet_later_file_is_not()
{
    // A file that had unread bytes at the look and grows while its pieces are drained is read
    // through EOF, including when a piece stops at the file's original listed length. A later file
    // that had no unread bytes at the look is skipped in this check even if it grows before its
    // turn, matching one look before bounded batches.
    let root = installed("batch-growing");
    let f0 = named(0);
    let f1 = named(1);
    let line_len = plain(1).len() as u64;
    write_at(&root, &f1, &plain(1), NOW - 200);
    let (_dir, mut conn) = fresh("batch-growing-store");
    reading(&mut conn, &root, NOW - 150);

    // f0 has 3 unread lines (length L = 3 * line_len); f1 is at its end.
    write_at(&root, &f0, &(plain(2) + &plain(3) + &plain(4)), NOW - 100);
    let mut pieces = 0usize;
    let out = {
        let tx = conn.transaction().unwrap();
        let o = read_with_budget(
            &tx,
            "events-2",
            "machine:mac",
            &root,
            NOW,
            Rules::shipped(),
            line_len,
            |_| {
                pieces += 1;
                if pieces == 1 {
                    // Append a 4th line to f0 (past its listed length) and a new line to f1.
                    write_at(&root, &f0, &plain(5), NOW - 50);
                    write_at(&root, &f1, &plain(6), NOW - 40);
                }
            },
        )
        .unwrap();
        tx.commit().unwrap();
        o
    };
    assert_eq!(pieces, 4);
    assert_eq!(out.state, RUNNING);
    assert_eq!(out.starts, 4, "all 4 lines of growing f0 read; f1 skipped");

    // The next check picks up the line appended to f1.
    let out2 = {
        let tx = conn.transaction().unwrap();
        let o = read_with_budget(
            &tx,
            "events-3",
            "machine:mac",
            &root,
            NOW + 10,
            Rules::shipped(),
            line_len,
            |_| {},
        )
        .unwrap();
        tx.commit().unwrap();
        o
    };
    assert_eq!(out2.starts, 1);
}

#[test]
fn a_check_whose_frontier_moves_during_a_piece_fails_and_commits_nothing() {
    // If the store's frontier no longer matches the reader's base on a non-final piece or on the
    // final piece, `read_with_budget` returns an error instead of swallowing `Ok(None)`, so the
    // check rolls back and commits nothing.
    let root = installed("batch-frontier-moved");
    let mut text = String::new();
    for seq in 1..=8u64 {
        text.push_str(&high(seq));
    }
    write_at(&root, &named(0), &text, NOW - 100);
    let (_dir, mut conn) = store("batch-frontier-moved-store");
    let before = every_table(&conn);

    // Move the frontier right before a non-final piece writes (`Piece`).
    let err_piece = {
        let tx = conn.transaction().unwrap();
        let mut pieces = 0usize;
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
                if pieces == 1 {
                    tx.execute(
                        "INSERT INTO event_marks (id, pending) VALUES (1, 99)
                         ON CONFLICT (id) DO UPDATE SET pending = excluded.pending",
                        [],
                    )
                    .unwrap();
                }
            },
        )
        .unwrap_err()
    };
    assert!(
        err_piece.to_string().contains("frontier moved"),
        "unexpected error: {err_piece}"
    );
    assert_eq!(every_table(&conn), before);

    // Move the frontier right before the final piece writes (`Finish`).
    let err_finish = {
        let tx = conn.transaction().unwrap();
        let mut pieces = 0usize;
        read_with_budget(
            &tx,
            "events-2",
            "machine:mac",
            &root,
            NOW,
            Rules::shipped(),
            u64::MAX,
            |_| {
                pieces += 1;
                if pieces == 1 {
                    tx.execute(
                        "INSERT INTO event_marks (id, pending) VALUES (1, 99)
                         ON CONFLICT (id) DO UPDATE SET pending = excluded.pending",
                        [],
                    )
                    .unwrap();
                }
            },
        )
        .unwrap_err()
    };
    assert!(
        err_finish.to_string().contains("frontier moved"),
        "unexpected error: {err_finish}"
    );
    assert_eq!(every_table(&conn), before);
}

/// A piece that stops at its allowance with a byte seen past its place leaves the file listed
/// longer than that place, so the next piece reads on in it and the check does not conclude over
/// an unread line. The file's length as the reading took it at its start may be that very place:
/// the collector appends while a piece is read.
#[test]
fn a_file_whose_reading_stopped_with_a_byte_left_is_never_listed_as_read_to_its_end() {
    // The file was 10 bytes when the reading began, the reading stopped at 10 and saw a byte.
    assert_eq!(listed_len(10, 10, true), 11);
    // Read to its end with nothing seen past it: listed where it ended.
    assert_eq!(listed_len(10, 10, false), 10);
    // A file that grew past where the reading stopped is listed at its own length.
    assert_eq!(listed_len(20, 10, true), 20);
    assert_eq!(listed_len(20, 10, false), 20);
    // A file read past the length taken at the start of the reading is listed where it stopped.
    assert_eq!(listed_len(10, 14, false), 14);
}

#[test]
fn each_match_about_an_item_names_that_item_s_finding_whether_the_log_is_read_at_once_or_in_pieces()
{
    let sample = include_str!("../../../rules/immunity/launch_item_registered.fires.jsonl");
    let added = |seq: u64, app: &str| {
        let line = sample.lines().next().unwrap();
        line.replace(r#""seq_num":2"#, &format!(r#""seq_num":{seq}"#))
            .replace("/System/Applications/Calculator.app", app)
            + "\n"
    };
    let root = installed("batch-items");
    let text = added(1, "/A.app") + &high(1) + &added(2, "/B.app") + &added(3, "/A.app");
    write_at(&root, &named(0), &text, NOW - 100);
    let abouts = |conn: &Connection| -> Vec<String> {
        conn.prepare(
            "SELECT f.about FROM rule_line l JOIN finding f ON f.id = l.finding
             WHERE l.rule LIKE 'immunity:%' ORDER BY l.seq",
        )
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
    };
    let want = ["/A.app", "/B.app", "/A.app"].map(|p| format!("file:machine:mac/{p}"));

    let (_d, mut conn) = store("batch-items-once");
    let mut r = Reader::load(&conn, &root).unwrap();
    r.relist(NOW, BATCH_BUDGET, |_, _| {});
    write_reader(&mut conn, &mut r, NOW, true);
    assert_eq!(abouts(&conn), want);

    let (_d, mut conn) = store("batch-items-pieces");
    let mut pieces = 0;
    let tx = conn.transaction().unwrap();
    crate::store::put_entity(&tx, "machine:mac").unwrap();
    let rules = Rules::shipped();
    read_with_budget(&tx, "r", "machine:mac", &root, NOW, rules, 1, |_| {
        pieces += 1
    })
    .unwrap();
    tx.commit().unwrap();
    assert!(pieces > 2, "{pieces}");
    assert_eq!(abouts(&conn), want);
}

#[test]
fn a_line_a_rule_could_not_judge_is_counted_once_and_given_no_finding_when_the_log_is_read_in_pieces()
 {
    // The second step reads its parent's arguments. The second pair has a parent whose own start
    // was read, and completes the sequence; the parent of the first and the last was never seen,
    // so a pair not judged is in an early piece and in a late one.
    use crate::sequences::tests::{invented, rule_file};
    let rules = invented(&[
        rule_file("rp", &["alpha", "beta"], &["host.id"], "30s").replace(
            "process.command_line|contains: ' beta '",
            "process.command_line|contains: ' beta '\n    process.parent.command_line|contains: 'want'",
        ),
    ]);
    let root = installed("batch-not-judged-pieces");
    let (known, unseen) = ((401, 9401), (999_001, 999_001));
    let wrapper = "/Users/example/bin/wrapper";
    let mut text = kept_exec(1, 1_000, known, (1, 1), wrapper, &["wrapper", "want"]);
    for (seq, step, parent) in [
        (2, "beta", unseen),
        (3, "alpha", known),
        (4, "beta", known),
        (5, "alpha", unseen),
        (6, "beta", unseen),
    ] {
        let own = (500 + seq, 9_500 + 2 * seq);
        let args = ["tool", step, "x"];
        text += &kept_exec(seq, seq as i64 * 1_000, own, parent, "/usr/bin/tool", &args);
    }
    write_at(&root, &named(0), &text, NOW - 100);
    let (_d, mut conn) = store("batch-not-judged-pieces-store");
    let mut pieces = 0;
    let tx = conn.transaction().unwrap();
    crate::store::put_entity(&tx, "machine:mac").unwrap();
    read_with_budget(&tx, "r", "machine:mac", &root, NOW, rules, 1, |_| {
        pieces += 1
    })
    .unwrap();
    tx.commit().unwrap();
    assert!(pieces > 2, "{pieces}");
    let findings: Vec<bool> = conn
        .prepare("SELECT finding IS NOT NULL FROM rule_line")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(findings, [true]);
    assert_eq!(crate::events::not_judged(&conn), [2, 0, 0, 0]);
}
