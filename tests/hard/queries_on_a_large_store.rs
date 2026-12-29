//! Case `queries_on_a_large_store` of the hard-conditions stand, built only with the feature
//! `sql-profile` (`store::profile`).
//!
//! Question: which statements does the core run on the store of a Mac checked for a long time,
//! how often, for how long, and which of them walk a table whole?
//!
//! The store has the proportions of one real store, a developer's Mac's after three and a half
//! weeks, counted by table (`Lived`): `IMMUNITY_STAND_QUERIES_SCALE` (4) times that Mac in what
//! grows with the Mac, and its vulnerability data and its record of rule matches at their real
//! size. Real checks of an invented Mac with real loads of its data make every table but the
//! history of readings and most past answers, which are copied. Then, with
//! `IMMUNITY_SQL_PROFILE` naming a file of each group's own, three groups run on it: every
//! command of `immunity help` that reads the store, one check, and a watcher's start until it is
//! ready. Every distinct statement is then explained (`EXPLAIN QUERY PLAN`) on the same store.
//! Nothing is read from this Mac, and nothing here holds a figure to a limit: the table is the
//! result.
//!
//! The check is one of an ordinary hour, packages moved in three projects of each ecosystem, and
//! says nothing of a bad one, with every lockfile changed.
//!
//! It also meets what went away since the check before, in the two shapes a Mac has: files
//! gone from places still read, `IMMUNITY_STAND_QUERIES_GONE_FILES` git hooks of one checkout and
//! as many agents in `~/Library/LaunchAgents` (125 for each of the scale), and whole checkouts
//! gone, `IMMUNITY_STAND_QUERIES_GONE_CHECKOUTS` of them with four hooks each (25 for each of the
//! scale). All are there for every earlier check and removed just before it. The watcher's many
//! readings leave their places out, so that each has as many rows as the real Mac's had.
//!
//! The profile's times come from SQLite's own clock for a statement, which counts whole
//! milliseconds: a statement shorter than one counts as 0 or 1 ms.

use crate::env::{FeedInputs, StandMac, StandWatcher, matching_exec_line, now_secs};
use crate::measure::{Figures, is_small, mode_name, param, store_sizes};
use crate::status_on_a_large_store::{
    Size, check_again, checked_mac, copy_day, copy_reading, latest_check, write_untold_projects,
};
use crate::watcher_on_a_large_store::live_facts;
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const PROFILE: &str = "IMMUNITY_SQL_PROFILE";

/// What the mark in the table means, and nothing more: a whole walk of a table that holds more
/// rows than this. It is not a limit any statement is held to.
const MANY_ROWS: i64 = 10_000;

/// The groups, in the order they run.
const GROUPS: [&str; 3] = ["reads", "check", "watcher"];

#[test]
#[ignore]
fn queries_on_a_large_store() {
    let lived = Lived::read();
    let size = lived.size;
    let mac = StandMac::new("stand-queries");
    mac.install_event_level();
    fs::File::create(mac.log_dir().join("exec-20261207T00.jsonl")).unwrap();
    // One Homebrew keg, so the Mac has a program to ask about.
    let keg = mac.sys().join("opt/homebrew/Cellar/example-tool/1.0/bin");
    fs::create_dir_all(&keg).unwrap();
    fs::write(keg.join("example-tool"), "invented\n").unwrap();
    fs::write(
        mac.scratch.join("brew.json"),
        r#"{"formulae": [{"full_name": "example-tool", "tap": "homebrew/core", "installed": [{"version": "1.0"}]}], "casks": []}"#,
    )
    .unwrap();
    let gone = Gone::make(&mac, lived.scale);
    let t0 = Instant::now();
    let (feeds, tailscale, steps) = lived.make(&mac);
    let made_ms = t0.elapsed().as_millis() as u64;
    let (db, wal) = store_sizes(&mac.store());
    let held = held(&mac.store());

    let profiles = mac.scratch.join("profiles");
    fs::create_dir_all(&profiles).unwrap();
    let profile = |group: &str| profiles.join(format!("{group}.tsv"));

    let commands = read_everything(&mac, &profile("reads"), &tailscale);
    let live = live_facts(&mac.store());
    gone.remove();
    // Only these projects are written again: the others stay as the check before read them.
    let moved = Size {
        per_eco: size.per_eco.min(3),
        ..size
    };
    let t0 = Instant::now();
    check_again(
        &mac,
        &moved,
        &feeds,
        &tailscale,
        size.rounds,
        Some((PROFILE, &profile("check"))),
    );
    let check_ms = t0.elapsed().as_millis() as u64;
    let limit = Duration::from_secs(if is_small() { 120 } else { 900 });
    let mut cmd = mac.watch_cmd(&mac.store(), &mac.sys(), 10, false);
    cmd.env(PROFILE, profile("watcher"));
    let mut watcher = StandWatcher::start(cmd);
    watcher.wait_ready(&mac.store_dir(), limit);
    let _ = watcher.stop(Duration::from_secs(30));

    // Every distinct statement, by its text, with its count, time in all and longest time in
    // each group.
    let mut statements: BTreeMap<String, BTreeMap<&str, Tally>> = BTreeMap::new();
    for group in GROUPS {
        let text = fs::read_to_string(profile(group)).unwrap_or_default();
        let mut lines = 0;
        for line in text.lines() {
            let Some((ns, sql)) = line.split_once('\t') else {
                continue;
            };
            let ns: u64 = ns.parse().unwrap();
            let tally = statements
                .entry(as_prepared(sql).trim().to_string())
                .or_default()
                .entry(group)
                .or_default();
            tally.count += 1;
            tally.total_ns += ns;
            tally.longest_ns = tally.longest_ns.max(ns);
            lines += 1;
        }
        assert!(lines > 0, "the profile of {group} holds no statement");
    }

    let conn = Connection::open_with_flags(mac.store(), OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let rows = table_rows(&conn);
    let mut found: Vec<Statement> = statements
        .into_iter()
        .map(|(sql, groups)| {
            let (lines, plan) = match explain(&conn, &sql, &rows) {
                Ok((lines, walks)) => (lines, Ok(walks)),
                Err(why) => (Vec::new(), Err(why)),
            };
            Statement {
                sql,
                groups,
                lines,
                plan,
            }
        })
        .collect();
    found.sort_by_key(|s| std::cmp::Reverse(s.total_ns()));

    let mut figs = Figures::create("queries_on_a_large_store");
    let not_explained = found.iter().filter(|s| s.plan.is_err()).count();
    let marked = found.iter().filter(|s| s.walks_many()).count();
    figs.write(&json!({
        "case": "queries_on_a_large_store",
        "kind": "summary",
        "item": "store",
        "mode": mode_name(),
        "wall_ms": made_ms,
        "store_bytes": db,
        "wal_bytes": wal,
        "commands": commands,
        "note": format!(
            "{} statements, {marked} walk a table of over {MANY_ROWS} rows whole, \
             {not_explained} not explained; scale {}, made by {steps}; the check \
             ({check_ms} ms on {live} live facts) met {n} hooks and {n} agents \
             gone and {k} checkouts gone",
            found.len(),
            lived.scale,
            n = gone.files,
            k = gone.checkouts,
        ),
    }));
    let note: Vec<String> = held.iter().map(|(t, n)| format!("{t} {n}")).collect();
    figs.write(&json!({
        "case": "queries_on_a_large_store",
        "kind": "summary",
        "item": "rows",
        "mode": mode_name(),
        "store_bytes": db,
        "wal_bytes": wal,
        "rows": held.iter().cloned().collect::<BTreeMap<_, _>>(),
        "note": note.join(", "),
    }));
    for s in &found {
        figs.write(&s.line());
    }
    // Written to standard output itself, past the test harness's capture of `print!`, so the
    // table shows when the case passes.
    let mut out = std::io::stdout().lock();
    out.write_all(table(&found).as_bytes()).unwrap();
    out.flush().unwrap();
}

/// The shape of the store: what one real store of a Mac that lived held, by the scale.
struct Lived {
    scale: u64,
    /// The projects with ordinary lockfiles, their packages and the checks that move them.
    size: Size,
    /// Checkouts whose lockfile has `UNTOLD` entries not told, for `coverage_unread`.
    untold: usize,
    /// The hourly checks of the window the fold keeps whole, and how many readings of every place
    /// with no difference a watcher makes before each.
    window: (usize, usize),
    /// How many days of hourly checks lie before the window, for the fold to thin.
    days: i64,
    past_answers: i64,
    /// Program starts in the log that a published rule matches.
    matches: u64,
}

const UNTOLD: usize = 6;

impl Lived {
    fn read() -> Lived {
        let scale = param("IMMUNITY_STAND_QUERIES_SCALE", 4, 1);
        let of = |full: u64, small: u64| if is_small() { small } else { full };
        Lived {
            scale,
            size: Size {
                per_eco: of(63 * scale, 2) as usize,
                packages: of(418, 60) as usize,
                rounds: 6,
                target_mib: 0,
                checks: of(24, 2) as i64,
                records: if is_small() {
                    (300, 100)
                } else {
                    (236_000, 20_000)
                },
                sparse: true,
            },
            untold: of(25 * scale, 2) as usize,
            // The fold keeps 20 runs whole: the check that folds and the last 19 of these, with
            // the readings between them, about 430 of a watcher's.
            window: (of(20, 3) as usize, of(24, 3) as usize),
            days: of(24, 2) as i64,
            past_answers: of(1_099 * scale, 20) as i64,
            matches: of(20_731, 50),
        }
    }

    /// Makes the store. Returns its data, its `tailscale` and how long each step took.
    fn make(&self, mac: &StandMac) -> (FeedInputs, PathBuf, String) {
        let mut steps = Vec::new();
        let mut t0 = Instant::now();
        let mut step = |name: &str| {
            steps.push(format!("{name} {} ms", t0.elapsed().as_millis()));
            t0 = Instant::now();
        };
        write_untold_projects(mac, self.untold, UNTOLD, None);
        let (feeds, tailscale) = checked_mac(mac, &self.size);
        step("data and first checks");

        let time = crate::common::utc_iso(now_secs());
        let log: String = (1..=self.matches)
            .map(|seq| matching_exec_line(seq, &time, 2_000 + seq % 8_000, 1, 1))
            .collect();
        fs::write(mac.log_dir().join("exec-20261207T00.jsonl"), log).unwrap();
        let mut watcher = StandWatcher::start(mac.watch_cmd(&mac.store(), &mac.sys(), 1, false));
        watcher.wait_ready(&mac.store_dir(), Duration::from_secs(600));
        let _ = watcher.stop(Duration::from_secs(30));
        step("a watcher's reading");

        // The projects stay as the last of those checks read them.
        let still = self.size.rounds - 1;
        let conn = Connection::open(mac.store()).unwrap();
        let (reading, at): (String, i64) = conn
            .query_row(
                "SELECT run_id, MAX(observed_at) FROM coverage WHERE run_id LIKE 'watch-%'
                 GROUP BY run_id ORDER BY COUNT(*) DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        let ordinary = format!("run_id = '{reading}' AND scope NOT LIKE '%gone-%'");
        let (checks, readings) = self.window;
        for c in 0..checks {
            let tx = conn.unchecked_transaction().unwrap();
            for r in 0..readings {
                copy_reading(
                    &tx,
                    &ordinary,
                    &format!("watch-{c}.{r}"),
                    at - now_secs(),
                    true,
                );
            }
            tx.commit().unwrap();
            check_again(mac, &self.size, &feeds, &tailscale, still, None);
        }
        step("the window");

        let latest = latest_check(&conn);
        for k in 1..=self.days {
            let past = "SELECT COUNT(*) FROM vulnerability_answer_past";
            let past: i64 = conn.query_row(past, [], |r| r.get(0)).unwrap();
            let tx = conn.unchecked_transaction().unwrap();
            let left = (self.past_answers - past).max(0);
            copy_day(&tx, &latest, k, self.size.checks, left);
            tx.commit().unwrap();
        }
        drop(conn);
        step("the history");

        check_again(mac, &self.size, &feeds, &tailscale, still, None);
        step("the check that folds it");
        (feeds, tailscale, steps.join(", "))
    }
}

/// The rows of the tables that make a real store large, and how many readings a watcher wrote.
fn held(store: &Path) -> Vec<(String, i64)> {
    let conn = Connection::open_with_flags(store, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let count = |of: &str| -> i64 {
        conn.query_row(&format!("SELECT COUNT(*) FROM {of}"), [], |r| r.get(0))
            .unwrap()
    };
    let tables = [
        "assertion",
        "entity",
        "unit_read",
        "journal",
        "coverage",
        "coverage_unread",
        "advisory",
        "advisory_affects",
        "vulnerability_answer",
        "vulnerability_answer_past",
        "rule_line",
        "finding",
    ];
    let mut held: Vec<(String, i64)> = tables.map(|t| (t.to_string(), count(t))).into();
    for (name, of) in [
        ("live assertion", "assertion WHERE layer = 'live'"),
        (
            "coverage by a watcher",
            "coverage WHERE run_id LIKE 'watch-%'",
        ),
        (
            "coverage keys",
            "(SELECT DISTINCT reader, scope, kind FROM coverage)",
        ),
    ] {
        held.push((name.to_string(), count(of)));
    }
    held
}

/// What the profiled check meets gone: `files` hooks of one checkout and as many agents, and
/// `checkouts` whole checkouts of four hooks each.
struct Gone {
    files: u64,
    checkouts: u64,
    paths: Vec<PathBuf>,
}

impl Gone {
    /// Makes them on the invented Mac, for the first checks to read.
    fn make(mac: &StandMac, scale: u64) -> Gone {
        let files = param("IMMUNITY_STAND_QUERIES_GONE_FILES", 125 * scale, 125);
        let checkouts = param("IMMUNITY_STAND_QUERIES_GONE_CHECKOUTS", 25 * scale, 25);
        let checkout = |rel: &str| {
            let git = mac.home().join(rel).join(".git");
            fs::create_dir_all(git.join("hooks")).unwrap();
            fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
            fs::write(git.join("config"), "[core]\n\tbare = false\n").unwrap();
            git.join("hooks")
        };
        // It stays and its hooks go: named so for the copied readings to leave it out too.
        let hooks = checkout("dev/gone-hooks");
        let agents = mac.home().join("Library/LaunchAgents");
        fs::create_dir_all(&agents).unwrap();
        let mut paths = Vec::new();
        for i in 0..files {
            let hook = hooks.join(format!("hook-{i:05}"));
            fs::write(&hook, "#!/bin/sh\n").unwrap();
            let plist = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\
                 <key>Label</key><string>org.example.gone-{i:05}</string></dict></plist>\n"
            );
            let agent = agents.join(format!("org.example.gone-{i:05}.plist"));
            fs::write(&agent, plist).unwrap();
            paths.extend([hook, agent]);
        }
        for i in 0..checkouts {
            let hooks = checkout(&format!("dev/gone-{i:04}"));
            for name in ["pre-commit", "pre-push", "post-checkout", "commit-msg"] {
                fs::write(hooks.join(name), "#!/bin/sh\n").unwrap();
            }
            paths.push(hooks.parent().unwrap().parent().unwrap().to_path_buf());
        }
        Gone {
            files,
            checkouts,
            paths,
        }
    }

    fn remove(&self) {
        for path in &self.paths {
            if path.is_dir() {
                fs::remove_dir_all(path).unwrap();
            } else {
                fs::remove_file(path).unwrap();
            }
        }
    }
}

/// Runs every command of `immunity help` that reads the store, with `--json` where it has it,
/// each with the profile going to `to`. A command that takes an id takes the first one the
/// listing before it gives. Returns the commands as they were run.
fn read_everything(mac: &StandMac, to: &Path, tailscale: &Path) -> Vec<String> {
    let sys = mac.sys();
    let sys = sys.to_str().unwrap();
    let tailscale = tailscale.to_str().unwrap();
    let mut ran = Vec::new();
    let mut read = |args: &[&str], json: bool| -> Value {
        let mut cmd = mac.immunity_cmd(false);
        cmd.args(args);
        if json {
            cmd.arg("--json");
        }
        let v = answer(cmd.arg("--store").arg(mac.store()).env(PROFILE, to), args);
        // As run, with the scratch folder's paths named by what they are.
        let said = args.join(" ").replace(sys, "<system root>");
        ran.push(said.replace(tailscale, "<tailscale>"));
        v
    };
    read(&["status", "--system-root", sys], true);
    read(&["status", "--coverage", "--system-root", sys], true);
    let findings = read(&["findings", "--all", "--full"], true);
    read(&["findings"], true);
    let finding = first(
        &findings["findings"],
        |f| f["finding"]["id"].as_str(),
        "finding",
    );
    read(&["finding", &finding, "--system-root", sys], true);
    let machine = read(&["machine"], true);
    let parts = &machine["parts"];
    let project = first(parts, |p| of_type(p, "checkout"), "checkout");
    read(&["project", &project], true);
    let program = first(
        parts,
        |p| (p["type"] != "checkout" && p["type"] != "file").then(|| p["id_text"].as_str())?,
        "program",
    );
    read(&["program", &program], true);
    let owner = read(&["owner", "--tailscale", tailscale], true);
    let other = first(
        &owner["machines"],
        |m| m["entities_text"][0].as_str(),
        "other machine",
    );
    read(&["machine", &other], true);
    read(&["rules", "--system-root", sys], true);
    let vulnerabilities = read(&["vulnerabilities"], true);
    let record = first(
        &vulnerabilities["affected"]["items"],
        |a| a["record"]["id_text"].as_str(),
        "vulnerability",
    );
    read(&["vulnerability", &record], true);
    read(&["matches", "--system-root", sys], true);
    read(&["view", "--no-open", "--system-root", sys], false);
    ran
}

/// What a command printed, as JSON when it printed JSON; it must have ended with 0.
fn answer(cmd: &mut Command, args: &[&str]) -> Value {
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "immunity {args:?} ended with {}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or(Value::Null)
}

fn of_type<'a>(part: &'a Value, kind: &str) -> Option<&'a str> {
    (part["type"] == kind)
        .then(|| part["id_text"].as_str())
        .flatten()
}

/// The first id `pick` finds in a listing, which must hold one.
fn first(items: &Value, pick: impl Fn(&Value) -> Option<&str>, what: &str) -> String {
    let items = items.as_array().map(Vec::as_slice).unwrap_or_default();
    items
        .iter()
        .find_map(pick)
        .unwrap_or_else(|| panic!("no {what} to ask for in {items:?}"))
        .to_string()
}

#[derive(Default)]
struct Tally {
    count: u64,
    total_ns: u64,
    longest_ns: u64,
}

struct Statement {
    sql: String,
    groups: BTreeMap<&'static str, Tally>,
    /// Every line of the plan, as `EXPLAIN QUERY PLAN` words it.
    lines: Vec<String>,
    /// The plan's lines that walk a table whole, or why the statement was not explained.
    plan: Result<Vec<Walk>, String>,
}

/// A line of a plan that walks a table whole, with the rows the table holds when the line names
/// a table of the store.
struct Walk {
    detail: String,
    table: Option<String>,
    rows: Option<i64>,
}

impl Statement {
    fn total_ns(&self) -> u64 {
        self.groups.values().map(|t| t.total_ns).sum()
    }

    fn walks_many(&self) -> bool {
        self.plan
            .as_ref()
            .is_ok_and(|w| w.iter().any(|w| w.rows.is_some_and(|r| r > MANY_ROWS)))
    }

    fn line(&self) -> Value {
        let groups: serde_json::Map<String, Value> = (self.groups.iter())
            .map(|(g, t)| {
                let t = json!({
                    "count": t.count, "total_ns": t.total_ns, "longest_ns": t.longest_ns,
                });
                (g.to_string(), t)
            })
            .collect();
        let (explained, walks, why) = match &self.plan {
            Ok(walks) => (true, walks.as_slice(), None),
            Err(why) => (false, &[][..], Some(why)),
        };
        let walks: Vec<Value> = (walks.iter())
            .map(|w| json!({"detail": w.detail, "table": w.table, "rows": w.rows}))
            .collect();
        json!({
            "case": "queries_on_a_large_store",
            "kind": "statement",
            "mode": mode_name(),
            "sql": self.sql,
            "groups": groups,
            "total_ns": self.total_ns(),
            "explained": explained,
            "not_explained_because": why,
            "plan": self.lines,
            "whole_walks": walks,
            "walks_over_many_rows": self.walks_many(),
        })
    }
}

/// The rows of every table of the store, its schema's own table by both its names too.
fn table_rows(conn: &Connection) -> BTreeMap<String, i64> {
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_schema WHERE type = 'table'")
        .unwrap();
    let names: Vec<String> = stmt
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let schema = ["sqlite_schema", "sqlite_master"].map(String::from);
    (names.into_iter().chain(schema))
        .map(|name| {
            let n = conn
                .query_row(&format!("SELECT COUNT(*) FROM \"{name}\""), [], |r| {
                    r.get(0)
                })
                .unwrap();
            (name.to_lowercase(), n)
        })
        .collect()
}

/// The lines of the statement's plan that walk a table whole, or why it was not explained.
///
/// SQLite words a plan's line for one table `SCAN` when it visits every row it reads from and
/// `SEARCH` when it finds the rows by a key, and adds `USING COVERING INDEX` when it reads an
/// index and never the table (`sqlite3WhereAddExplainText` in the bundled `sqlite3.c`). A whole
/// walk here is a `SCAN` of a table: in the table's own order, or in the order of an index that
/// does not cover, which visits every row of the table too. Left out are a scan of a covering
/// index, of a virtual table (a pragma's or a function's), of a subquery, of a list of values, of
/// a constant row and of a common table expression. The name on the line is the table's or its
/// alias in the statement, looked up in the statement's text; a name that stands for no one table
/// of the store there is kept with its table and rows not known.
/// A statement's text as the core prepared it, from its line of the profile, where a line break
/// is written as `\n` and a backslash is doubled.
fn as_prepared(line: &str) -> String {
    let mut text = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            text.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => text.push('\n'),
            Some('r') => text.push('\r'),
            Some(other) => text.push(other),
            None => {}
        }
    }
    text
}

fn explain(
    conn: &Connection,
    sql: &str,
    rows: &BTreeMap<String, i64>,
) -> Result<(Vec<String>, Vec<Walk>), String> {
    let first = sql
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_uppercase();
    let unplanned = [
        "PRAGMA",
        "BEGIN",
        "COMMIT",
        "END",
        "ROLLBACK",
        "SAVEPOINT",
        "RELEASE",
    ];
    if unplanned.contains(&first.as_str()) {
        return Err(format!("{first} has no plan"));
    }
    let mut stmt = conn
        .prepare(&format!("EXPLAIN QUERY PLAN {sql}"))
        .map_err(|e| e.to_string())?;
    let mut details = Vec::new();
    let mut found = stmt.raw_query();
    while let Some(row) = found.next().map_err(|e| e.to_string())? {
        details.push(row.get::<_, String>(3).map_err(|e| e.to_string())?);
    }
    let names = Names::of(sql);
    let walks = (details.iter().cloned())
        .filter_map(|detail| {
            let name = detail.strip_prefix("SCAN ")?.split(' ').next()?;
            let name = name.to_lowercase();
            let name = name.strip_prefix("main.").unwrap_or(&name);
            let skip = name.starts_with('(')
                || detail.starts_with("SCAN CONSTANT ROW")
                || detail.contains("VALUES CLAUSE")
                || detail.contains("COVERING INDEX")
                || detail.contains("VIRTUAL TABLE");
            let table = match names.table(name, rows) {
                _ if skip => return None,
                Named::Table(table) => Some(table),
                Named::Expression => return None,
                Named::NotKnown => None,
            };
            let rows = table.as_ref().and_then(|t| rows.get(t).copied());
            Some(Walk {
                detail,
                table,
                rows,
            })
        })
        .collect();
    Ok((details, walks))
}

/// What a name on a line of a plan stands for.
enum Named {
    Table(String),
    /// A common table expression or a subquery of the statement.
    Expression,
    /// No one table of the store.
    NotKnown,
}

/// A statement's words and marks, lower-cased, and the names of its common table expressions.
struct Names {
    tokens: Vec<String>,
    expressions: Vec<String>,
}

/// Words before an alias that name no source: `SELECT r`, `ON r`, `AND r`.
const KEYWORDS: &[&str] = &[
    "all",
    "and",
    "as",
    "asc",
    "between",
    "by",
    "case",
    "cross",
    "desc",
    "distinct",
    "else",
    "end",
    "exists",
    "from",
    "group",
    "having",
    "in",
    "inner",
    "into",
    "is",
    "join",
    "left",
    "like",
    "limit",
    "natural",
    "not",
    "null",
    "offset",
    "on",
    "or",
    "order",
    "outer",
    "over",
    "partition",
    "recursive",
    "returning",
    "select",
    "set",
    "then",
    "union",
    "using",
    "values",
    "when",
    "where",
    "with",
];

impl Names {
    fn of(sql: &str) -> Names {
        let mut tokens: Vec<String> = Vec::new();
        let mut word = String::new();
        for c in sql.chars().chain([' ']) {
            if c.is_ascii_alphanumeric() || c == '_' {
                word.push(c.to_ascii_lowercase());
                continue;
            }
            if !word.is_empty() {
                tokens.push(std::mem::take(&mut word));
            }
            if !c.is_whitespace() {
                tokens.push(c.to_string());
            }
        }
        // `name AS (` or `name (columns) AS (`.
        let expressions = (0..tokens.len())
            .filter(|&i| {
                let mut j = i + 1;
                if tokens.get(j).map(String::as_str) == Some("(") {
                    j += tokens[j..].iter().position(|t| t == ")").unwrap_or(0) + 1;
                }
                tokens.get(j).map(String::as_str) == Some("as")
                    && tokens.get(j + 1).map(String::as_str) == Some("(")
            })
            .map(|i| tokens[i].clone())
            .collect();
        Names {
            tokens,
            expressions,
        }
    }

    /// What `name` stands for: a table of the store by its name, or an alias that the statement
    /// gives one table of the store and nothing else (`<table> AS name` or `<table> name`).
    fn table(&self, name: &str, rows: &BTreeMap<String, i64>) -> Named {
        if rows.contains_key(name) {
            return Named::Table(name.to_string());
        }
        if self.expressions.iter().any(|e| e == name) {
            return Named::Expression;
        }
        let t = &self.tokens;
        let sources: Vec<&String> = (1..t.len())
            .filter(|&i| t[i] == name && t.get(i + 1).map(String::as_str) != Some("."))
            .filter_map(|i| match t[i - 1].as_str() {
                "as" if i >= 2 => Some(&t[i - 2]),
                "as" => None,
                _ => Some(&t[i - 1]),
            })
            // `) name` names a subquery.
            .filter(|s| *s == ")" || s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_'))
            .filter(|s| !KEYWORDS.contains(&s.as_str()))
            .collect();
        match sources.split_first() {
            Some((first, rest)) if rest.iter().all(|s| s == first) => {
                if rows.contains_key(first.as_str()) {
                    Named::Table(first.to_string())
                } else if *first == ")" || self.expressions.contains(first) {
                    Named::Expression
                } else {
                    Named::NotKnown
                }
            }
            _ => Named::NotKnown,
        }
    }
}

/// The table printed for a person: the statements by time in all, the most first, each with its
/// count, time in all and longest time in each group, the tables it walks whole and the other lines
/// of its plan that read a table by a key. `!` marks a
/// whole walk of a table of over `MANY_ROWS` rows, `?` a statement not explained.
fn table(found: &[Statement]) -> String {
    let ms = |ns: u64| format!("{:.0}", ns as f64 / 1e6);
    let mut out = String::from("\nqueries_on_a_large_store: statements by time in all\n");
    out.push_str(&format!(
        "{:<1} {:>8}  {:<26}  {:<26}  {:<26}  {}\n",
        "",
        "ALL_MS",
        "READS n/all/max ms",
        "CHECK n/all/max ms",
        "WATCHER n/all/max ms",
        "STATEMENT / WHOLE WALKS"
    ));
    for s in found {
        let cell = |g: &str| {
            s.groups.get(g).map_or("-".to_string(), |t| {
                format!("{}/{}/{}", t.count, ms(t.total_ns), ms(t.longest_ns))
            })
        };
        let mark = match &s.plan {
            Err(_) => "?",
            Ok(_) if s.walks_many() => "!",
            Ok(_) => "",
        };
        let sql: String = s.sql.split_whitespace().collect::<Vec<_>>().join(" ");
        out.push_str(&format!(
            "{mark:<1} {:>8}  {:<26}  {:<26}  {:<26}  {sql}\n",
            ms(s.total_ns()),
            cell("reads"),
            cell("check"),
            cell("watcher"),
        ));
        match &s.plan {
            Ok(walks) => {
                for w in walks {
                    let rows = w
                        .rows
                        .map_or("table not known".to_string(), |r| format!("{r} rows"));
                    out.push_str(&format!("{:>96}  walks: {} ({rows})\n", "", w.detail));
                }
                for line in s.lines.iter().filter(|l| l.starts_with("SEARCH ")) {
                    out.push_str(&format!("{:>96}  plan: {line}\n", ""));
                }
            }
            Err(why) => out.push_str(&format!("{:>96}  not explained: {why}\n", "")),
        }
    }
    out
}
