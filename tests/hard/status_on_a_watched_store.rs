//! Case `status_on_a_watched_store` of the hard-conditions stand, built only with the feature
//! `sql-profile` (`store::profile`).
//!
//! Question: which statements hold the time of `immunity status` on the store of a Mac that a
//! watcher has read for weeks, whose projects hold many packages and change little?
//!
//! The store of `queries_on_a_large_store` is large by live facts and by past ones. This one has
//! the counts of a store a slow status was reported on: about 390,000 live facts of lockfiles and
//! as many `added` entries, which one check of large projects leaves, about 1,300 watched files,
//! about 730 checkouts, most with no lockfile,
//! and the readings of them that the fold keeps, those of `CHECKS` checks and of `PASSES`
//! readings of every place by the watcher between them, one row for each file at each. Besides,
//! entries of `VERDICTS` verdicts and `MATCHED` matched rules and the runs of a month. What filled the
//! rest of the reported file is not known: here it is past vulnerability answers, which the
//! status does not read, written between the readings so that the pages of one table lie apart.
//!
//! `immunity status` runs alone, cold and warm, as `status_alone` of `queries_on_a_large_store`
//! runs it, with `IMMUNITY_STAND_STATUS_BEFORE` for a build to compare with.
//! `IMMUNITY_STAND_WATCHED_KEEP`, a folder, keeps the store there to be read again by hand.
//! Nothing is read from this Mac.

use crate::env::StandMac;
use crate::measure::{Figures, is_small, mode_name, store_sizes};
use crate::queries_on_a_large_store::{other_build, say, shape, statements, status_alone};
use crate::status_on_a_large_store::{Size, check_again, checked_mac, copy_readings};
use rusqlite::{Connection, OpenFlags};
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

const CASE: &str = "status_on_a_watched_store";

/// The checks whose readings the fold keeps, and the readings of every place between them.
const CHECKS: i64 = 24;
const PASSES: i64 = 92;
/// The finished checks the journal holds.
const RUNS: i64 = 640;
const VERDICTS: i64 = 18_400;
const MATCHED: i64 = 2_000;

#[test]
#[ignore]
fn status_on_a_watched_store() {
    let small = is_small();
    let (per_eco, packages, files, plain, target) = if small {
        (2, 60, 20, 10, 0)
    } else {
        (37, 1_760, 1_290, 620, 2_050 << 20)
    };
    let size = Size {
        per_eco,
        packages,
        rounds: 1,
        target_mib: 0,
        checks: 0,
    };
    let mac = StandMac::new("stand-watched");
    let t0 = Instant::now();
    for i in 0..files {
        write_agent(&mac, i, "first");
    }
    for i in 0..plain {
        let git = mac.home().join(format!("dev/plain-{i:04}/.git"));
        fs::create_dir_all(git.join("hooks")).unwrap();
        fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(git.join("config"), "[core]\n\tbare = false\n").unwrap();
        if i < 8 {
            for name in ["pre-commit", "pre-push", "post-checkout", "commit-msg"] {
                fs::write(git.join("hooks").join(name), "#!/bin/sh\n").unwrap();
            }
        }
    }
    let (feeds, tailscale) = checked_mac(&mac, &size);
    // A few of them change, so the status has changes to show.
    for i in 0..files / 10 {
        write_agent(&mac, i, "second");
    }
    check_again(&mac, &size, &feeds, &tailscale, 0, None);
    grow(&mac.store(), target);
    let made_ms = t0.elapsed().as_millis() as u64;
    let (db, wal) = store_sizes(&mac.store());
    if let Some(keep) = std::env::var_os("IMMUNITY_STAND_WATCHED_KEEP").map(PathBuf::from) {
        fs::create_dir_all(&keep).unwrap();
        fs::copy(mac.store(), keep.join("store.db")).unwrap();
    }

    let profiles = mac.scratch.join("profiles");
    fs::create_dir_all(&profiles).unwrap();
    let mut figs = Figures::create(CASE);
    status_alone(CASE, &mac, &profiles, &mut figs);
    let mut groups = vec!["status_cold", "status_warm"];
    if other_build().is_some() {
        groups.extend(["before_cold", "before_warm"]);
    }
    let conn = Connection::open_with_flags(mac.store(), OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let found = statements(&conn, &profiles, &groups);
    figs.write(&json!({
        "case": CASE,
        "kind": "summary",
        "item": "store",
        "mode": mode_name(),
        "wall_ms": made_ms,
        "store_bytes": db,
        "wal_bytes": wal,
        "rows": shape(&conn),
        "note": format!(
            "{n} projects of {packages} packages and {plain} with none, {files} agents, the readings of {CHECKS} checks \
             and {PASSES} readings of every place",
            n = per_eco * 3,
        ),
    }));
    say(CASE, &found, &groups, &mut figs);
}

fn write_agent(mac: &StandMac, i: usize, argument: &str) {
    mac.put(
        &format!("Library/LaunchAgents/org.example.held-{i:05}.plist"),
        &format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\
             <key>Label</key><string>org.example.held-{i:05}</string>\
             <key>Comment</key><string>{argument}</string></dict></plist>\n"
        ),
    );
}

/// Gives the store its history below every id the real checks wrote, each reading in a
/// transaction of its own, and fills it up to `target` bytes.
fn grow(store: &std::path::Path, target: u64) {
    let conn = Connection::open(store).unwrap();
    let one = |sql: &str| conn.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    let latest: String = conn
        .query_row(
            "SELECT run_id FROM journal WHERE entry = 'run_finished' ORDER BY seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let bytes =
        || one("SELECT page_count * page_size FROM pragma_page_count(), pragma_page_size()");
    let steps = CHECKS + PASSES;
    let answers = one("SELECT COUNT(*) FROM vulnerability_answer").max(1);
    // A reading's share of what is missing, told from what the first one wrote.
    let mut fill = 0;
    for step in 0..steps {
        let before = bytes();
        let back = (step + 1) * 450;
        let which = if step % (steps as u64).div_ceil(CHECKS as u64) as i64 == 0 {
            "1"
        } else {
            "c.reader IN ('watched-places', 'hook-executable')"
        };
        let tx = conn.unchecked_transaction().unwrap();
        copy_readings(&tx, &latest, &format!("~{step}"), back, which);
        let (runs, verdicts, matched) = (RUNS / steps + 1, VERDICTS / steps, MATCHED / steps);
        for (n, entry, reader, kind, text) in [
            (runs, "run_started", "NULL", "NULL", ""),
            (runs, "run_finished", "NULL", "NULL", ""),
            (
                matched,
                "matched",
                "'events'",
                "'Invented rule'",
                "{\"matches\":1}",
            ),
            (
                verdicts,
                "verdict",
                "NULL",
                "'Invented rule'",
                "{\"named\":null,\"position\":\"exec-20261207T00.jsonl:1:1\"}",
            ),
        ] {
            tx.execute(
                &format!(
                    "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {n})
                     INSERT INTO journal (seq, at, run_id, entry, reader, kind, text)
                     SELECT (SELECT MIN(seq) FROM journal) - n.i, j.at - {back} - 86400,
                            j.run_id || '~{entry}~{step}~' || n.i, '{entry}', {reader}, {kind}, ?1
                     FROM n, (SELECT at, run_id FROM journal WHERE run_id = '{latest}' LIMIT 1) j"
                ),
                [text],
            )
            .unwrap();
        }
        tx.execute_batch(&format!(
            "INSERT INTO verdict (at, journal, kind, position, rule, raised, reason, case_ref,
                                  event_gone)
             SELECT at, seq, 'harmless', 'exec-20261207T00.jsonl:1:' || seq, 'Invented rule', 0,
                    'invented', 'case-1', 0
             FROM journal WHERE entry = 'verdict' AND run_id LIKE '%~verdict~{step}~%'"
        ))
        .unwrap();
        tx.execute(PAST, [fill]).unwrap();
        tx.commit().unwrap();
        if step == 1 {
            let left = target as i64 - bytes() - (bytes() - before) * (steps - 2);
            fill = (left / (steps - 2) / 450).max(0);
        }
    }
    while bytes() < target as i64 {
        conn.execute(PAST, [answers]).unwrap();
    }
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .unwrap();
}

/// As many past answers as asked for, each a copy of one that stands.
const PAST: &str = "
WITH RECURSIVE n (i) AS (SELECT 0 WHERE ?1 > 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?1)
INSERT INTO vulnerability_answer_past
SELECT v.checkout, v.ecosystem, v.package, v.source, v.advisory, v.modified, v.answer, v.reason,
       v.detail, v.entries, v.fixed, v.reading, v.read_at, v.since_run, v.since_at - 86400,
       v.run_id, v.at - 86400, v.run_id, v.at - 86000
FROM n JOIN vulnerability_answer v
  ON v.rowid = 1 + n.i % (SELECT MAX(rowid) FROM vulnerability_answer)";
