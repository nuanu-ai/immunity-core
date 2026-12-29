//! Case `status_on_a_large_store` of the hard-conditions stand.
//!
//! Question: how long does `immunity status --json` take on a store of a Mac that has been
//! checked for a long time, cold and warm, when the latest check finished and when it did not?
//!
//! The store is made in two steps. Real checks (`immunity run`) read an invented Mac: projects
//! with lockfiles across npm, Cargo and PyPI whose versions move between checks, vulnerability
//! data that matches some of their packages, and agents in `~/Library/LaunchAgents` that change
//! too. That gives every table its real shape. Then the history those checks left is copied
//! a day further into the past each time, until the store reaches a size, as a long-lived Mac
//! would hold it (`grow_history`): each day is a set of earlier runs with their readings
//! (`coverage` with `coverage_lack` and `coverage_unread`), their facts, now retracted
//! (`assertion`), their journal entries (`journal`), their past vulnerability answers
//! (`vulnerability_answer_past`) and units of their own (`unit_read`). A day takes ids below
//! every real one, so the latest reading of everything stays the one the real checks made. The
//! owner's tailnet (an invented `tailscale`) names phones, other people's laptops and servers.
//! Nothing is read from this Mac.
//!
//! A cold run reads a copy of the store written with `F_NOCACHE`, which leaves none of its pages
//! in the file cache: `mincore` says how many were there before the run, and the bytes the run
//! read from the disk are given. The program itself is run once before, so only the store is
//! cold. A warm run is the second run on the same file.
//!
//! `IMMUNITY_STAND_STATUS_BEFORE`, the path of another build of `immunity`, measures it on the
//! same stores and asserts that both print the same bytes, with `--json` and with `--proto`,
//! run side by side until both answer in the same second (`same_second`).
//! `IMMUNITY_STAND_STATUS_MIB` sets the size the copies grow the store to (1024),
//! `IMMUNITY_STAND_STATUS_CHECKS` how many checks' readings a copied day holds (48), and
//! `IMMUNITY_STAND_STATUS_KEEP`, a folder, keeps the stores there to be read again by hand.
//!
//! `IMMUNITY_STAND_STATUS_UNREAD_PROJECTS` (0) adds so many projects whose latest lockfile
//! reading is partial, each with `IMMUNITY_STAND_STATUS_UNREAD_ROWS` (135) entries whose package
//! is not told: a real check reads them after the history is copied, and folds that history as
//! every check does. `IMMUNITY_STAND_STATUS_UNREAD_CHECKS` (1) is how many such checks: each
//! writes the rows again, and the fold keeps the latest 20 runs whole. A Mac was reported with about 1,900 such readings, 256,000 rows of
//! `coverage_unread` and 2.2 KB a row. The status is then measured on a third store too, the same
//! one with those rows deleted and nothing else changed (`no-unread`).
//!
//! For the full stand, IMMUNITY_STAND_STATUS_PER_ECO, _PACKAGES and _ROUNDS override
//! 30, 120 and 6. To put partial npm readings in the same checkouts as the ordinary
//! packages, set IMMUNITY_STAND_STATUS_OVERLAP=1. In this mode _FIRST_PARTIAL can
//! limit the first of several partial checks, and versions stay at the last base round.
//! Example for 2,160 partial readings: 631 per ecosystem, 96 packages, one base round,
//! 1,893 unread projects, 267 first partial, 119 entries and two partial checks.
//!
//! IMMUNITY_STAND_STATUS_MATCHES overrides how many package names per ecosystem
//! the invented catalogue matches (normally a quarter, up to 150).
//!
//! With IMMUNITY_STAND_STATUS_REPLAY set to a retained store.db, run both builds
//! against that store instead of generating new history. Compare JSON apart from
//! answered_at, as both processes can take more than one second.

use crate::env::{FeedInputs, StandMac, build_osv_zip_of, now_secs, write_kev_file};
use crate::env::{write_cargo_lock, write_npm_lock, write_uv_lock};
use crate::measure::{Figures, Sampler, Usage, is_small, param, store_sizes, wait_measured};
use rusqlite::Connection;
use serde_json::json;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// How far back each copy of the history lies: a day.
const COPY_SPAN: i64 = 24 * 60 * 60;

/// The length of the key of an entry not told: two rows then fill a page of 4 KiB, which gives
/// the table the reported size.
const UNTOLD_KEY: usize = 1_900;

/// The size of the invented Mac and of the history its store is grown with, in both sizes of the
/// stand.
#[derive(Clone, Copy)]
pub(crate) struct Size {
    /// Projects of each ecosystem.
    pub per_eco: usize,
    /// Packages of each project.
    pub packages: usize,
    /// Real checks.
    pub rounds: usize,
    /// The size the copied history grows the store to.
    pub target_mib: u64,
    /// How many checks' readings a copied day holds.
    pub checks: i64,
    /// Records of vulnerability data: npm's, and those of each of the other two.
    pub records: (usize, usize),
    /// Vulnerability data and moves of a real Mac's proportions: one record of 18 names a second
    /// package, one of the packages matched is affected, in PyPI alone, and one package of 40
    /// moves each round.
    pub sparse: bool,
}

impl Size {
    pub(crate) fn read() -> Size {
        let number = |name: &str, default: u64| -> u64 {
            std::env::var(name)
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(default)
        };
        let (per_eco, packages, rounds, target_mib, checks) = if is_small() {
            (2, 60, 3, 8, 2)
        } else {
            (
                number("IMMUNITY_STAND_STATUS_PER_ECO", 30) as usize,
                number("IMMUNITY_STAND_STATUS_PACKAGES", 120) as usize,
                number("IMMUNITY_STAND_STATUS_ROUNDS", 6) as usize,
                number("IMMUNITY_STAND_STATUS_MIB", 1024),
                number("IMMUNITY_STAND_STATUS_CHECKS", 48) as i64,
            )
        };
        Size {
            per_eco,
            packages,
            rounds,
            target_mib,
            checks,
            records: if is_small() {
                (300, 100)
            } else {
                (12_000, 3_000)
            },
            sparse: false,
        }
    }
}

/// Checks the invented Mac `size.rounds` times for real and moves the store's write-ahead log
/// into the store. Returns its vulnerability data and its stand-in for `tailscale`, to check it
/// again with.
pub(crate) fn checked_mac(mac: &StandMac, size: &Size) -> (FeedInputs, PathBuf) {
    let feeds = feeds(mac, size);
    let tailscale = tailnet(mac, if is_small() { 6 } else { 60 });
    for round in 0..size.rounds {
        check_again(mac, size, &feeds, &tailscale, round, None);
    }
    let checkpoint = Connection::open(mac.store()).unwrap();
    checkpoint
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .unwrap();
    (feeds, tailscale)
}

/// One real check of the invented Mac with its projects and agents as they are at `round`, with
/// `env` set for it when given.
pub(crate) fn check_again(
    mac: &StandMac,
    size: &Size,
    feeds: &FeedInputs,
    tailscale: &Path,
    round: usize,
    env: Option<(&str, &Path)>,
) {
    let overlap = param("IMMUNITY_STAND_STATUS_OVERLAP", 0, 0) > 0 && round >= size.rounds;
    let version = if overlap { size.rounds - 1 } else { round };
    write_projects(mac, size, version);
    if overlap {
        let all = param("IMMUNITY_STAND_STATUS_UNREAD_PROJECTS", 0, 0);
        let first = param("IMMUNITY_STAND_STATUS_FIRST_PARTIAL", all, all);
        let count = if round == size.rounds { first } else { all };
        assert!(count as usize <= 3 * size.per_eco && first <= all);
        let entries = param("IMMUNITY_STAND_STATUS_UNREAD_ROWS", 135, 135) as usize;
        write_untold_projects(mac, count as usize, entries, Some(size.per_eco));
    }
    write_agents(mac, round);
    let mut cmd = mac.run_cmd(&mac.store(), &mac.sys(), feeds, false);
    cmd.arg("--tailscale").arg(tailscale);
    if let Some((name, value)) = env {
        cmd.env(name, value);
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
#[ignore]
fn status_on_a_large_store() {
    let size = Size::read();
    let Size {
        per_eco,
        packages,
        rounds,
        target_mib,
        checks,
        ..
    } = size;
    let before = std::env::var_os("IMMUNITY_STAND_STATUS_BEFORE").map(PathBuf::from);
    let mac = StandMac::new("stand-status-large");

    if let Some(store) = std::env::var_os("IMMUNITY_STAND_STATUS_REPLAY") {
        let mut figs = Figures::create("status_on_a_large_store");
        let read = |bin: &Path| {
            let out = Command::new(bin)
                .args([
                    "status",
                    "--system-root",
                    crate::common::NO_SYSTEM_ROOT,
                    "--json",
                    "--store",
                ])
                .arg(&store)
                .env("HOME", mac.home())
                .current_dir(mac.home())
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let mut answer: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            answer.as_object_mut().unwrap().remove("answered_at");
            answer
        };
        let candidate = read(&before.expect("set IMMUNITY_STAND_STATUS_BEFORE for replay"));
        let current = read(Path::new(env!("CARGO_BIN_EXE_immunity")));
        figs.write(&json!({
            "case": "status_on_a_large_store",
            "item": "replay",
            "note": format!("JSON equal apart from answered_at: {}", candidate == current),
        }));
        return;
    }

    let t0 = Instant::now();
    let (feeds, tailscale) = checked_mac(&mac, &size);
    let checks_ms = t0.elapsed().as_millis() as u64;
    let (base, _) = store_sizes(&mac.store());

    let t0 = Instant::now();
    let copies = grow_history(&mac.store(), target_mib << 20, checks);
    let grow_ms = t0.elapsed().as_millis() as u64;
    let untold = param("IMMUNITY_STAND_STATUS_UNREAD_PROJECTS", 0, 0) as usize;
    let entries = param("IMMUNITY_STAND_STATUS_UNREAD_ROWS", 135, 135) as usize;
    if untold > 0 {
        let overlap = param("IMMUNITY_STAND_STATUS_OVERLAP", 0, 0) > 0;
        if !overlap {
            write_untold_projects(&mac, untold, entries, None);
        }
        for step in 0..param("IMMUNITY_STAND_STATUS_UNREAD_CHECKS", 1, 1) {
            let round = if overlap {
                rounds + step as usize
            } else {
                rounds
            };
            check_again(&mac, &size, &feeds, &tailscale, round, None);
        }
        sql(&mac.store(), "");
    }
    let (db, wal) = store_sizes(&mac.store());

    let unfinished_dir = mac.scratch.join("unfinished");
    fs::create_dir_all(&unfinished_dir).unwrap();
    let unfinished = unfinished_dir.join("store.db");
    fs::copy(mac.store(), &unfinished).unwrap();
    start_a_check(&unfinished);

    let mut figs = Figures::create("status_on_a_large_store");
    figs.write(&json!({
        "case": "status_on_a_large_store",
        "item": "store",
        "wall_ms": checks_ms + grow_ms,
        "store_bytes": db,
        "wal_bytes": wal,
        "rows": rows(&mac.store()),
        "note": format!(
            "{rounds} checks of {n} projects of {packages} packages ({checks_ms} ms), \
             their history copied {copies} days back with {checks} checks' readings a day \
             ({grow_ms} ms) from {base_mib} MiB",
            n = per_eco * 3,
            base_mib = base >> 20,
        ),
    }));

    let mut stores = vec![("finished", mac.store()), ("unfinished", unfinished)];
    if untold > 0 {
        let without_dir = mac.scratch.join("no-unread");
        fs::create_dir_all(&without_dir).unwrap();
        let without = without_dir.join("store.db");
        fs::copy(mac.store(), &without).unwrap();
        sql(&without, "DELETE FROM coverage_unread;");
        stores.push(("no-unread", without));
    }
    if let Some(keep) = std::env::var_os("IMMUNITY_STAND_STATUS_KEEP").map(PathBuf::from) {
        for (name, from) in &stores {
            fs::create_dir_all(keep.join(name)).unwrap();
            fs::copy(from, keep.join(name).join("store.db")).unwrap();
        }
    }

    let mut builds: Vec<(&str, PathBuf)> =
        vec![("this", PathBuf::from(env!("CARGO_BIN_EXE_immunity")))];
    if let Some(b) = &before {
        builds.push(("before", b.clone()));
    }
    for (variant, store) in stores {
        for (build, binary) in &builds {
            // The path is in the answer, so every build reads the store at the same one.
            let cold = mac.scratch.join(format!("cold-{variant}"));
            fs::create_dir_all(&cold).unwrap();
            let cold_store = cold.join("store.db");
            copy_uncached(&store, &cold_store);
            status(&mac, binary, &mac.absent(), "--json");
            let resident = resident_pages(&cold_store);
            let first = status(&mac, binary, &cold_store, "--json");
            let warm = status(&mac, binary, &cold_store, "--json");
            assert!(first.ok && warm.ok, "{variant} {build}: status failed");
            for (temp, run, note) in [
                (
                    "cold",
                    &first,
                    format!("{} of {} pages cached before", resident.0, resident.1),
                ),
                ("warm", &warm, String::new()),
            ] {
                let u = run.usage;
                figs.write(&json!({
                    "case": "status_on_a_large_store",
                    "item": format!("{variant} {build} {temp}"),
                    "wall_ms": u.wall_ms,
                    "user_ms": u.user_ms,
                    "sys_ms": u.sys_ms,
                    "peak_footprint_bytes": u.peak_footprint_bytes,
                    "disk_read_bytes": u.disk_read_bytes,
                    "disk_write_bytes": u.disk_write_bytes,
                    "note": note,
                }));
            }
            fs::remove_dir_all(&cold).unwrap();
        }
        if let [(_, this), (_, before)] = builds.as_slice() {
            for form in ["--json", "--proto"] {
                let (a, b) = same_second(&mac, [this, before], &store, form);
                assert!(
                    a == b,
                    "{variant}: {form} differs between the builds:\n{}",
                    first_difference(&a, &b)
                );
            }
        }
    }
}

/// What two builds print for one store, run side by side until both answer in the same second,
/// so that every byte, the time of the answer too, is to be the same.
fn same_second(mac: &StandMac, builds: [&Path; 2], store: &Path, form: &str) -> (Vec<u8>, Vec<u8>) {
    for _ in 0..20 {
        let [a, b] = builds.map(|binary| {
            let (home, binary, store) = (mac.home(), binary.to_path_buf(), store.to_path_buf());
            let form = form.to_string();
            std::thread::spawn(move || {
                let out = Command::new(binary)
                    .args([
                        "status",
                        "--system-root",
                        crate::common::NO_SYSTEM_ROOT,
                        &form,
                        "--store",
                    ])
                    .arg(store)
                    .env("HOME", &home)
                    .current_dir(&home)
                    .output()
                    .unwrap();
                assert!(out.status.success());
                out.stdout
            })
        });
        let (a, b) = (a.join().unwrap(), b.join().unwrap());
        if answered_at(&a, form) == answered_at(&b, form) {
            return (a, b);
        }
    }
    panic!("the two builds never answered in the same second");
}

/// When an answer printed in `form` was made.
fn answered_at(out: &[u8], form: &str) -> i64 {
    if form == "--proto" {
        use immunity_contract::prost::Message;
        return immunity_contract::v1::Status::decode(out)
            .unwrap()
            .answered_at;
    }
    serde_json::from_slice::<serde_json::Value>(out).unwrap()["answered_at"]
        .as_i64()
        .unwrap()
}

/// Where two answers first differ, with what each says there.
fn first_difference(a: &[u8], b: &[u8]) -> String {
    let at = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let around = |s: &[u8]| {
        String::from_utf8_lossy(&s[at.saturating_sub(200)..(at + 200).min(s.len())]).into_owned()
    };
    format!(
        "at byte {at} of {} and {}:\n{}\n---\n{}",
        a.len(),
        b.len(),
        around(a),
        around(b)
    )
}

/// An invented catalogue and vulnerability data for the three ecosystems, matching a quarter of
/// each project's packages, or a ninth when `size.sparse`.
fn feeds(mac: &StandMac, size: &Size) -> FeedInputs {
    let dir = mac.scratch.join("feeds");
    fs::create_dir_all(&dir).unwrap();
    let share = if size.sparse { 9 } else { 4 };
    let default = (size.packages / share).min(150) as u64;
    let matched = param("IMMUNITY_STAND_STATUS_MATCHES", default, default) as usize;
    let (npm, other) = size.records;
    let zip = |name, eco, ids, count, affected| {
        let fixed = |i| {
            if !size.sparse || Some(i) == affected {
                "1.5.0"
            } else {
                "1.1.0"
            }
        };
        let every = if size.sparse { 18 } else { 1 };
        Some(build_osv_zip_of(
            &dir, name, eco, ids, count, matched, fixed, every,
        ))
    };
    let crates = ("INV-CRATE", "crate-pkg");
    FeedInputs {
        threats: Some(write_kev_file(&dir.join("kev.json"), 20)),
        crates: zip("crates.zip", "crates.io", crates, other, None),
        npm: zip("npm.zip", "npm", ("INV-NPM", "npm-pkg"), npm, None),
        // Package 4 of a sparse Mac moves past the fix at round 4 and back at round 5.
        pypi: zip("pypi.zip", "PyPI", ("INV-PYPI", "pypi-pkg"), other, Some(4)),
    }
}

/// A stand-in for `tailscale` whose network has `peers` machines: a third the owner's own phones,
/// a third other people's laptops and a third servers.
fn tailnet(mac: &StandMac, peers: usize) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let peer = |i: usize| {
        let (os, user) = match i % 3 {
            0 => ("iOS", 1),
            1 => ("macOS", 2),
            _ => ("linux", 1),
        };
        format!(
            r#""nodekey:invented-{i}": {{"HostName": "peer-{i}", "DNSName": "peer-{i}.example-tail.ts.net.", "TailscaleIPs": ["100.64.1.{i}"], "OS": "{os}", "UserID": {user}}}"#
        )
    };
    let status = format!(
        r#"{{"BackendState": "Running", "Self": {{"UserID": 1}}, "Peer": {{{}}}}}"#,
        (0..peers).map(peer).collect::<Vec<_>>().join(", ")
    );
    let answer = mac.scratch.join("tailscale.json");
    fs::write(&answer, status).unwrap();
    let script = mac.scratch.join("tailscale");
    fs::write(&script, format!("#!/bin/sh\ncat '{}'\n", answer.display())).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    script
}

/// The projects' lockfiles at `round`: a quarter of the packages (a fortieth when `size.sparse`)
/// moves to a new release each round, some across the fix at 1.5.0, so answers change and past
/// ones are kept.
fn write_projects(mac: &StandMac, size: &Size, round: usize) {
    let every = if size.sparse { 40 } else { 4 };
    let release = |i: usize| {
        if i % every == round % every && round > 0 {
            format!("1.{}.{}", round % 9 + 1, round / 9)
        } else {
            "1.2.0".to_string()
        }
    };
    let set = |prefix: &str| -> Vec<(String, String)> {
        (0..size.packages)
            .map(|i| (format!("{prefix}-{i:04}"), release(i)))
            .collect()
    };
    for p in 0..size.per_eco {
        write_npm_lock(&mac.home().join(format!("dev/npm-{p}")), &set("npm-pkg"));
        write_cargo_lock(
            &mac.home().join(format!("dev/cargo-{p}")),
            &set("crate-pkg"),
        );
        write_uv_lock(&mac.home().join(format!("dev/pypi-{p}")), &set("pypi-pkg"));
    }
}

/// Projects whose `package-lock.json` holds one package told and `entries` not told, which name no
/// version: the reading of each is partial with a row for each of those. The first three keys
/// are short, since the reading's reason names three and a long reason is another cost.
pub(crate) fn write_untold_projects(
    mac: &StandMac,
    projects: usize,
    entries: usize,
    reuse: Option<usize>,
) {
    let mut lock = String::from(r#"{"lockfileVersion": 3, "packages": {"#);
    for i in 0..entries {
        let pad = if i < 3 { 0 } else { UNTOLD_KEY };
        let key = format!("node_modules/untold-{i:04}");
        lock.push_str(&format!("\n\"{key:x<pad$}\": {{}},"));
    }
    lock.push_str("\n\"node_modules/told\": {\"version\": \"1.2.0\"}}}");
    for p in 0..projects {
        let name = match reuse {
            Some(n) => format!("{}-{}", ["npm", "cargo", "pypi"][p / n], p % n),
            None => format!("untold-{p}"),
        };
        let dir = mac.home().join("dev").join(name);
        fs::create_dir_all(dir.join(".git")).unwrap();
        let path = dir.join("package-lock.json");
        if reuse.is_some_and(|n| p < n) {
            // Keep the valid packages just written by write_npm_lock.
            let regular = fs::read_to_string(&path).unwrap();
            let (_, packages) = regular.split_once(r#""packages": {"#).unwrap();
            let (partial, _) = lock.rsplit_once("}}").unwrap();
            fs::write(path, format!("{partial},{packages}")).unwrap();
        } else {
            fs::write(path, &lock).unwrap();
        }
    }
}

/// Agents in `~/Library/LaunchAgents`: one more each round, and the first one changed, so the
/// watched places have changes in the journal.
fn write_agents(mac: &StandMac, round: usize) {
    for i in 0..=round {
        let program = format!("/Users/example/bin/tool-{i}");
        let argument = if i == 0 { round } else { 0 };
        mac.put(
            &format!("Library/LaunchAgents/org.example.agent-{i}.plist"),
            &format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>org.example.agent-{i}</string>
<key>ProgramArguments</key><array><string>{program}</string><string>--round</string><string>{argument}</string></array>
</dict></plist>
"#
            ),
        );
    }
}

/// Copies the history the real checks left into the past, a day further back each time, until
/// the store holds `target` bytes, each day below every id the store holds and in a transaction
/// of its own. Returns how many days were copied. A day holds what the real checks journaled,
/// the facts they made, retracted, and the vulnerability answers they gave, as past ones, once,
/// and the readings of the latest real check `checks` times, as the hourly checks of a day leave
/// the readings that changed.
fn grow_history(store: &Path, target: u64, checks: i64) -> i64 {
    let conn = Connection::open(store).unwrap();
    let span = |table: &str, id: &str| -> i64 {
        let (low, high): (i64, i64) = conn
            .query_row(
                &format!("SELECT MIN({id}), MAX({id}) FROM {table}"),
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        high - low.min(1) + 1
    };
    let (assertion, journal) = (span("assertion", "id"), span("journal", "seq"));
    let latest = latest_check(&conn);
    let bytes = |conn: &Connection| -> u64 {
        conn.query_row(
            "SELECT page_count * page_size FROM pragma_page_count(), pragma_page_size()",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap() as u64
    };
    let mut days = 0;
    while bytes(&conn) < target && days < 1_000 {
        days += 1;
        let (k, a, j, back) = (days, days * assertion, days * journal, days * COPY_SPAN);
        let run = format!("run_id || '~{k}'");
        let tx = conn.unchecked_transaction().unwrap();
        tx.execute_batch(&format!(
            "INSERT INTO assertion (id, layer, subject, predicate, object, reader, scope, kind,
                                    source_ref, basis, observed_at, run_id, retracted_at, retracted_by)
             SELECT id - {a}, 'retracted', subject, predicate, object, reader, scope, kind,
                    source_ref, basis, observed_at - {back}, {run},
                    COALESCE(retracted_at, observed_at) - {back} + 60, {run}
             FROM assertion WHERE id > 0;
             INSERT INTO journal (seq, at, run_id, entry, reader, scope, kind, subject, predicate,
                                  old_value, new_value, text)
             SELECT seq - {j}, at - {back}, {run}, entry, reader, scope, kind, subject, predicate,
                    old_value, new_value, text
             FROM journal WHERE seq > 0;
             INSERT INTO unit_read (reader, kind, unit, how, run_id, at)
             SELECT reader, kind, unit || '~{k}', how, {run}, at - {back} FROM unit_read
             WHERE run_id NOT LIKE '%~%';"
        ))
        .unwrap();
        copy_day(&tx, &latest, k, checks, -1);
        tx.commit().unwrap();
    }
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .unwrap();
    days
}

/// The run id of the latest check that finished.
pub(crate) fn latest_check(conn: &Connection) -> String {
    conn.query_row(
        "SELECT run_id FROM journal WHERE entry = 'run_finished' ORDER BY seq DESC LIMIT 1",
        [],
        |r| r.get(0),
    )
    .unwrap()
}

/// Copies `k` days back the vulnerability answers, as past ones and at most `answers` of them
/// (-1: all), and the readings of the check `latest`, `checks` times an hour apart.
pub(crate) fn copy_day(conn: &Connection, latest: &str, k: i64, checks: i64, answers: i64) {
    let back = k * COPY_SPAN;
    let run = format!("run_id || '~{k}'");
    conn.execute_batch(&format!(
        "INSERT INTO vulnerability_answer_past
         SELECT checkout, ecosystem, package, source, advisory, modified, answer, reason,
                detail, entries, fixed, reading, read_at, since_run || '~{k}', since_at - {back},
                {run}, at - {back}, {run}, at - {back} + 60
         FROM vulnerability_answer LIMIT {answers};"
    ))
    .unwrap();
    let of_latest = format!("run_id = '{latest}'");
    for h in 0..checks {
        let as_run = format!("{latest}~{k}.{h}");
        copy_reading(conn, &of_latest, &as_run, back + h * 3600, false);
    }
}

/// Copies the readings the condition `which` names as the run `as_run`, `back` seconds earlier:
/// after every reading there is when `after`, else below them all, with their gaps by the ids
/// they are given.
pub(crate) fn copy_reading(conn: &Connection, which: &str, as_run: &str, back: i64, after: bool) {
    let id = if after {
        "(SELECT MAX(id) FROM coverage) + ROW_NUMBER() OVER (ORDER BY id)"
    } else {
        "(SELECT MIN(id) FROM coverage) - 1 - ROW_NUMBER() OVER (ORDER BY id DESC)"
    };
    conn.execute_batch(&format!(
        "CREATE TEMP TABLE hour AS
         SELECT id AS was, {id} AS id
         FROM coverage WHERE {which};
         INSERT INTO coverage (id, reader, run_id, observed_at, scope, kind, completeness,
                               reason, cause)
         SELECT h.id, c.reader, '{as_run}', c.observed_at - {back}, c.scope,
                c.kind, c.completeness, c.reason, c.cause
         FROM temp.hour h JOIN coverage c ON c.id = h.was;
         INSERT INTO coverage_lack (coverage, what, name)
         SELECT h.id, l.what, l.name FROM temp.hour h JOIN coverage_lack l ON l.coverage = h.was;
         INSERT INTO coverage_unread (coverage, path, part, cause, how, errno, said)
         SELECT h.id, u.path, u.part, u.cause, u.how, u.errno, u.said
         FROM temp.hour h JOIN coverage_unread u ON u.coverage = h.was;
         DROP TABLE temp.hour;"
    ))
    .unwrap();
}

/// A check that started after the latest one and never finished: its start in the journal and
/// no lock held, as a check killed in the middle leaves it.
fn start_a_check(store: &Path) {
    let conn = Connection::open(store).unwrap();
    conn.execute(
        "INSERT INTO journal (at, run_id, entry) VALUES (?1, 'run-stopped', 'run_started')",
        [now_secs()],
    )
    .unwrap();
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .unwrap();
}

/// Runs `statements` on the store and moves its write-ahead log into it.
fn sql(store: &Path, statements: &str) {
    let conn = Connection::open(store).unwrap();
    conn.execute_batch(statements).unwrap();
    conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .unwrap();
}

/// Rows of the tables that make a store large.
fn rows(store: &Path) -> serde_json::Value {
    let conn = Connection::open(store).unwrap();
    // Of what was not read, the rows of the latest readings: those `immunity status` loads.
    conn.execute_batch(
        "CREATE TEMP VIEW latest_unread AS SELECT * FROM main.coverage_unread WHERE coverage IN
             (SELECT MAX(id) FROM main.coverage GROUP BY reader, scope, kind)",
    )
    .unwrap();
    let mut out = serde_json::Map::new();
    for table in [
        "coverage",
        "coverage_unread",
        "latest_unread",
        "assertion",
        "journal",
        "vulnerability_answer",
        "vulnerability_answer_past",
        "unit_read",
        "advisory",
        "finding",
    ] {
        let n: i64 = conn
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        out.insert(table.to_string(), json!(n));
    }
    let readings: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM (SELECT DISTINCT reader, scope, kind FROM coverage)",
            [],
            |r| r.get(0),
        )
        .unwrap();
    out.insert("readings".to_string(), json!(readings));
    out.into()
}

/// One run of `immunity status`: whether it ended with 0 and what it cost, measured from
/// outside (`measure::Sampler`). What it printed is thrown away.
struct Run {
    ok: bool,
    usage: Usage,
}

fn status(mac: &StandMac, binary: &Path, store: &Path, form: &str) -> Run {
    let mut child = Command::new(binary)
        .args([
            "status",
            "--system-root",
            crate::common::NO_SYSTEM_ROOT,
            form,
            "--store",
        ])
        .arg(store)
        .env("HOME", mac.home())
        .current_dir(mac.home())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let sampler = Sampler::start(child.id());
    let exit = wait_measured(&mut child, Duration::from_secs(600), &sampler);
    Run {
        ok: exit.is_some_and(|e| e.success()),
        usage: sampler.finish(),
    }
}

/// Copies `from` to `to` with the file cache off on both, so that no page of the copy is
/// cached: the next read of it is from the disk.
fn copy_uncached(from: &Path, to: &Path) {
    let mut src = File::open(from).unwrap();
    let mut dst = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(to)
        .unwrap();
    for f in [src.as_raw_fd(), dst.as_raw_fd()] {
        // SAFETY: `f` is an open descriptor of this function's files.
        assert_ne!(unsafe { libc::fcntl(f, libc::F_NOCACHE, 1) }, -1);
    }
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = src.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n]).unwrap();
    }
    dst.sync_all().unwrap();
}

/// How many pages of the file are in the file cache, of how many, as `mincore` says.
fn resident_pages(path: &Path) -> (usize, usize) {
    let file = File::open(path).unwrap();
    let len = file.metadata().unwrap().len() as usize;
    // SAFETY: a read-only private map of an open file, unmapped below; `mincore` only reads
    // which of its pages are resident and touches none.
    unsafe {
        let page = libc::sysconf(libc::_SC_PAGESIZE) as usize;
        let map = libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        );
        assert_ne!(map, libc::MAP_FAILED);
        let pages = len.div_ceil(page);
        let mut vec = vec![0 as libc::c_char; pages];
        assert_eq!(libc::mincore(map, len, vec.as_mut_ptr()), 0);
        libc::munmap(map, len);
        (vec.iter().filter(|v| **v & 1 != 0).count(), pages)
    }
}
