//! Case `queries_on_a_large_store` of the hard-conditions stand, built only with the feature
//! `sql-profile` (`store::profile`).
//!
//! Question: which statements does the core run on the store of a Mac checked for a long time,
//! how often, for how long, and which of them walk a table whole?
//!
//! The store is made as `status_on_a_large_store` makes it (real checks of an invented Mac, then
//! their history copied into the past) and given live facts as `watcher_on_a_large_store` gives
//! them, past the history by that case's size. Then, with `IMMUNITY_SQL_PROFILE` naming a file
//! of each group's own, five groups run on it: `immunity status` alone on a copy with no page in
//! the file cache, twice, each on a copy of its own, the same again on the last copy, now cached,
//! and, when `IMMUNITY_STAND_STATUS_BEFORE` is the path of another build of `immunity`, both of
//! that build, whose answers are to be the same bytes; every command of `immunity help` that
//! reads the store, one check, and a watcher's start until it is ready. What a statement takes in
//! the first group past the second is its reading from the disk. The history holds
//! `IMMUNITY_STAND_QUERIES_MATCHED` entries of matched rules a day (28,800, one a second through a
//! working day), the kind of row that was half of a real store's journal. Every distinct statement is then
//! explained (`EXPLAIN QUERY PLAN`) on the same store. Nothing is read from this Mac, and nothing
//! here holds a figure to a limit: the table is the result.
//!
//! `IMMUNITY_STAND_QUERIES_KEEP`, a folder, keeps the store there to be read again by hand.
//!
//! The check meets what went away since the check before, in the two shapes a Mac has: files
//! gone from places still read, `IMMUNITY_STAND_QUERIES_GONE_FILES` git hooks of one checkout and
//! as many agents in `~/Library/LaunchAgents` (500), and whole checkouts gone,
//! `IMMUNITY_STAND_QUERIES_GONE_CHECKOUTS` of them with four hooks each (100). All are there for
//! every earlier check and removed just before it.
//!
//! The profile's times come from SQLite's own clock for a statement, which counts whole
//! milliseconds: a statement shorter than one counts as 0 or 1 ms.

use crate::env::{StandMac, StandWatcher};
use crate::measure::{Figures, is_small, mode_name, param, store_sizes};
use crate::status_on_a_large_store::{
    Size, check_again, checked_mac, copy_uncached, first_difference, grow_history, resident_pages,
    same_second, status,
};
use crate::watcher_on_a_large_store::{grow_live, live_facts, target_mib};
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const CASE: &str = "queries_on_a_large_store";

const PROFILE: &str = "IMMUNITY_SQL_PROFILE";

/// What the mark in the table means, and nothing more: a whole walk of a table that holds more
/// rows than this. It is not a limit any statement is held to.
const MANY_ROWS: i64 = 10_000;

/// The groups, in the order they run.
const GROUPS: [&str; 7] = [
    "status_cold",
    "status_warm",
    "before_cold",
    "before_warm",
    "reads",
    "check",
    "watcher",
];

#[test]
#[ignore]
fn queries_on_a_large_store() {
    let size = Size::read();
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
    let gone = Gone::make(&mac);
    let t0 = Instant::now();
    let (feeds, tailscale) = checked_mac(&mac, &size);
    let matched = param("IMMUNITY_STAND_QUERIES_MATCHED", 28_800, 240) as i64;
    let days = grow_history(&mac.store(), size.target_mib << 20, size.checks, matched);
    let (db, _) = store_sizes(&mac.store());
    let copies = grow_live(&mac.store(), db + (target_mib() << 20));
    let made_ms = t0.elapsed().as_millis() as u64;
    let (db, wal) = store_sizes(&mac.store());

    if let Some(keep) = std::env::var_os("IMMUNITY_STAND_QUERIES_KEEP").map(PathBuf::from) {
        fs::create_dir_all(&keep).unwrap();
        fs::copy(mac.store(), keep.join("store.db")).unwrap();
    }

    let profiles = mac.scratch.join("profiles");
    fs::create_dir_all(&profiles).unwrap();
    let profile = |group: &str| profiles.join(format!("{group}.tsv"));

    let mut figs = Figures::create(CASE);
    status_alone(CASE, &mac, &profiles, &mut figs);

    let commands = read_everything(&mac, &profile("reads"), &tailscale);
    let live = live_facts(&mac.store());
    gone.remove();
    let t0 = Instant::now();
    check_again(
        &mac,
        &size,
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

    let conn = Connection::open_with_flags(mac.store(), OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let found = statements(&conn, &profiles, &GROUPS);
    let not_explained = found.iter().filter(|s| s.plan.is_err()).count();
    let marked = found.iter().filter(|s| s.walks_many()).count();
    figs.write(&json!({
        "case": CASE,
        "kind": "summary",
        "item": "store",
        "mode": mode_name(),
        "wall_ms": made_ms,
        "store_bytes": db,
        "wal_bytes": wal,
        "commands": commands,
        "rows": shape(&conn),
        "note": format!(
            "{} statements, {marked} walk a table of over {MANY_ROWS} rows whole, \
             {not_explained} not explained; history copied {days} days back, live facts {copies} \
             times; the check ({check_ms} ms on {live} live facts) met {n} hooks and {n} agents \
             gone and {k} checkouts gone",
            found.len(),
            n = gone.files,
            k = gone.checkouts,
        ),
    }));
    say(CASE, &found, &GROUPS, &mut figs);
}

/// Writes a case's statements into its figures and prints them as a table.
pub(crate) fn say(case: &str, found: &[Statement], groups: &[&str], figs: &mut Figures) {
    for s in found {
        figs.write(&s.line(case));
    }
    // Written to standard output itself, past the test harness's capture of `print!`, so the
    // table shows when the case passes.
    let mut out = std::io::stdout().lock();
    out.write_all(table(case, found, groups).as_bytes())
        .unwrap();
    out.flush().unwrap();
}

/// What the profiles of `groups` under `profiles` hold, the most time first, each statement
/// explained on the store `conn` reads.
pub(crate) fn statements(
    conn: &Connection,
    profiles: &Path,
    groups: &[&'static str],
) -> Vec<Statement> {
    // Every distinct statement, by its text, with its count, time in all and longest time in
    // each group.
    let mut statements: BTreeMap<String, BTreeMap<&str, Tally>> = BTreeMap::new();
    for &group in groups {
        let text = fs::read_to_string(profiles.join(format!("{group}.tsv"))).unwrap_or_default();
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
        let asked = !group.starts_with("before") || other_build().is_some();
        assert!(
            lines > 0 || !asked,
            "the profile of {group} holds no statement"
        );
    }

    let rows = table_rows(conn);
    let mut found: Vec<Statement> = statements
        .into_iter()
        .map(|(sql, groups)| {
            let (lines, plan) = match explain(conn, &sql, &rows) {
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
    found
}

/// The build to compare with, when one is given.
pub(crate) fn other_build() -> Option<PathBuf> {
    std::env::var_os("IMMUNITY_STAND_STATUS_BEFORE").map(PathBuf::from)
}

/// Runs `immunity status` of this build and of the one to compare with, in turn, cold and warm,
/// each group with a profile of its own under `profiles`.
pub(crate) fn status_alone(case: &str, mac: &StandMac, profiles: &Path, figs: &mut Figures) {
    let this = PathBuf::from(env!("CARGO_BIN_EXE_immunity"));
    let mut builds = vec![("status", this.clone())];
    builds.extend(other_build().map(|b| ("before", b)));
    let folder = mac.scratch.join("cold");
    for round in 1..=2 {
        for (name, binary) in &builds {
            fs::create_dir_all(&folder).unwrap();
            let store = folder.join("store.db");
            copy_uncached(&mac.store(), &store);
            status(mac, binary, &mac.absent(), "--json", None);
            let temps: &[&str] = if round == 1 {
                &["cold"]
            } else {
                &["cold", "warm"]
            };
            for temp in temps {
                let group = format!("{name}_{temp}");
                let (cached, pages) = resident_pages(&store);
                let to = profiles.join(format!("{group}.tsv"));
                let run = status(mac, binary, &store, "--json", Some((PROFILE, &to)));
                assert!(run.ok, "{group} failed");
                figs.write(&json!({
                    "case": case,
                    "kind": "summary",
                    "item": group,
                    "mode": mode_name(),
                    "wall_ms": run.usage.wall_ms,
                    "user_ms": run.usage.user_ms,
                    "sys_ms": run.usage.sys_ms,
                    "disk_read_bytes": run.usage.disk_read_bytes,
                    "note": format!("{cached} of {pages} pages cached before"),
                }));
            }
            fs::remove_dir_all(&folder).unwrap();
        }
    }
    if let Some(other) = other_build() {
        for form in ["--json", "--proto"] {
            let (a, b) = same_second(mac, [&this, &other], &mac.store(), form);
            assert!(a == b, "{form} differs:\n{}", first_difference(&a, &b));
        }
    }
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
    fn make(mac: &StandMac) -> Gone {
        let files = param("IMMUNITY_STAND_QUERIES_GONE_FILES", 500, 500);
        let checkouts = param("IMMUNITY_STAND_QUERIES_GONE_CHECKOUTS", 100, 100);
        let checkout = |rel: &str| {
            let git = mac.home().join(rel).join(".git");
            fs::create_dir_all(git.join("hooks")).unwrap();
            fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
            fs::write(git.join("config"), "[core]\n\tbare = false\n").unwrap();
            git.join("hooks")
        };
        let hooks = checkout("dev/hooks-kept");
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
    let findings = read(&["findings", "--all", "--whole"], true);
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

pub(crate) struct Statement {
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

    fn line(&self, case: &str) -> Value {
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
            "case": case,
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

/// The rows that say what a store is made of: the journal by entry, the facts by layer and
/// reader, the readings by reader.
pub(crate) fn shape(conn: &Connection) -> Value {
    let by = |what: &str, table: &str| -> BTreeMap<String, i64> {
        conn.prepare(&format!("SELECT {what}, COUNT(*) FROM {table} GROUP BY 1"))
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    };
    json!({
        "journal": by("entry", "journal"),
        "assertion": by("layer || ' ' || reader", "assertion"),
        "coverage": by("reader", "coverage"),
    })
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
fn table(case: &str, found: &[Statement], groups: &[&str]) -> String {
    let ms = |ns: u64| format!("{:.0}", ns as f64 / 1e6);
    let mut out = format!("\n{case}: statements by time in all\n");
    out.push_str(&format!("{:<1} {:>8}", "", "ALL_MS"));
    for group in groups {
        out.push_str(&format!("  {:<22}", format!("{group} n/all/max")));
    }
    out.push_str("  STATEMENT / WHOLE WALKS\n");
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
        out.push_str(&format!("{mark:<1} {:>8}", ms(s.total_ns())));
        for group in groups {
            out.push_str(&format!("  {:<22}", cell(group)));
        }
        out.push_str(&format!("  {sql}\n"));
        match &s.plan {
            Ok(walks) => {
                for w in walks {
                    let rows = w
                        .rows
                        .map_or("table not known".to_string(), |r| format!("{r} rows"));
                    out.push_str(&format!("{:>180}  walks: {} ({rows})\n", "", w.detail));
                }
                for line in s.lines.iter().filter(|l| l.starts_with("SEARCH ")) {
                    out.push_str(&format!("{:>180}  plan: {line}\n", ""));
                }
            }
            Err(why) => out.push_str(&format!("{:>180}  not explained: {why}\n", "")),
        }
    }
    out
}
