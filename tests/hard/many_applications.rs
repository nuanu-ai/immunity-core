//! Case `many_applications` of the hard-conditions stand.
//!
//! Question: on a Mac with many applications, Homebrew kegs and global npm packages, how long do
//! full checks take, how much of that is the reading of installed software, and for how long does
//! a check hold the store?
//!
//! What a check reads of installed software (`src/integrity.rs`), in its `software` stage and
//! under the run lock: every application bundle in `/Applications` and `~/Applications`, and one
//! folder down, walked file by file for a digest of each file's path and change time with no limit
//! of files, its `Info.plist` read, and its signer and seal asked of the Security framework, the
//! seal only for a bundle that is new or whose digest moved; each Homebrew keg and each global npm
//! package under `/opt/homebrew` and `/usr/local`, walked the same way; and, for each application
//! not signed by Apple, the folder of its name under `~/Library/Application Support`, whose code
//! files are compared up to 20,000 of them and 16 folders down, a folder past either not recorded.
//! Homebrew's own list is read before the lock, here from a saved answer (`--brew-input`).
//!
//! The invented Mac holds all of these. Each bundle has an invented `Info.plist`, a shell script
//! for its executable, a resource blob of 64 KiB to 2 MiB and small files, a helper application
//! inside the larger ones, and is signed ad hoc with `/usr/bin/codesign`, so its seal is verified
//! for real. A real application's executable is a Mach-O image and its bundle holds many times the
//! bytes, so the seal costs more on a real Mac than here. A tenth of the applications keep code in
//! Application Support, and the large ones keep more than the reader compares.
//!
//! Three checks run on one store: the first, the second with nothing changed, and a third after
//! one application was replaced by a newer version and another removed. Each gives its figures,
//! the time of each stage, and how long the run lock was held, in all and at its longest; the
//! summary gives the time software is read in, per application and per file.
//!
//! Full sizes are a heavy but believable developer's Mac, not one measured: `IMMUNITY_STAND_APPS`
//! applications (400, helpers and utilities counted), `IMMUNITY_STAND_APPS_LARGE` of them past the
//! reader's 20,000 files (6: office suites, IDEs and games hold tens of thousands of files),
//! `IMMUNITY_STAND_APPS_FILES` files at most in any other bundle (3,000, an Electron
//! application), `IMMUNITY_STAND_APPS_KEGS` Homebrew kegs (180) and `IMMUNITY_STAND_APPS_NPM`
//! global npm packages (15). Bundle and keg sizes are spread evenly on a log scale.

use crate::env::{LockProbe, StandMac};
use crate::measure::{Figures, Rng, is_small, mode_name, param};
use crate::phase::{PhaseResult, PhaseSpec, phase_status_word, run_phase};
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const SEED: u64 = 0x0a99_5eed_2026_1214;
/// The integrity reader's limit of code files in one folder under Application Support
/// (`MAX_FILES` in `src/integrity.rs`).
const CODE_FILES_CAP: usize = 20_000;
/// Files to a folder in what the stand writes.
const PER_FOLDER: usize = 40;
/// The application replaced by a newer version, and the one removed, before the third check.
const REPLACED: usize = 1;
const REMOVED: usize = 3;
const BUNDLES: &str = "application bundles in /Applications and ~/Applications";
const KEGS: &str = "Homebrew kegs";
const NPM: &str = "global npm packages";
const APP_SUPPORT: &str =
    "code kept by applications not signed by Apple under ~/Library/Application Support";

const FIRST: [&str; 20] = [
    "Amber", "Birch", "Cobalt", "Dune", "Ember", "Fjord", "Garnet", "Harbor", "Indigo", "Juniper",
    "Kestrel", "Lumen", "Maple", "Nimbus", "Onyx", "Pebble", "Quartz", "Raven", "Sable", "Tundra",
];
const SECOND: [&str; 20] = [
    "Notes", "Sync", "Studio", "Board", "Mail", "Shot", "Code", "Player", "Reader", "Draw", "Chat",
    "Vault", "Clock", "Lens", "Mixer", "Ledger", "Maps", "Terminal", "Diff", "Cast",
];
const KEG_A: [&str; 10] = [
    "zen", "quill", "brio", "marl", "tess", "vex", "orb", "plume", "rift", "cairn",
];
const KEG_B: [&str; 10] = [
    "lib", "kit", "fmt", "db", "ssl", "cli", "tools", "x", "py", "net",
];

#[derive(Clone)]
struct App {
    name: String,
    identifier: String,
    place: PathBuf,
    short: String,
    build: u32,
    /// Files written into the bundle before it is signed.
    files: usize,
    blob: usize,
    /// Code files under Application Support, if it keeps any.
    code: Option<usize>,
    cask: bool,
}

struct Package {
    name: String,
    version: String,
    files: usize,
}

#[test]
#[ignore]
pub fn many_applications() {
    let small = is_small();
    let apps_n = param("IMMUNITY_STAND_APPS", 400, 12) as usize;
    let large = param("IMMUNITY_STAND_APPS_LARGE", 6, 1) as usize;
    let most_files = param("IMMUNITY_STAND_APPS_FILES", 3_000, 200) as usize;
    let kegs_n = param("IMMUNITY_STAND_APPS_KEGS", 180, 4) as usize;
    let npm_n = param("IMMUNITY_STAND_APPS_NPM", 15, 2) as usize;
    assert!(
        apps_n >= large + 5,
        "IMMUNITY_STAND_APPS must exceed IMMUNITY_STAND_APPS_LARGE by 5"
    );
    let limit = Duration::from_secs(if small { 120 } else { 30 * 60 });
    let case_t0 = Instant::now();

    let mac = StandMac::new("stand-many-applications");
    let (home, sys) = (mac.home(), mac.sys());
    let mut apps: Vec<App> = (0..apps_n)
        .map(|i| plan_app(i, apps_n - large, most_files, small, &home, &sys))
        .collect();
    let kegs: Vec<Package> = (0..kegs_n)
        .map(|i| package(i, "", 5, if small { 50 } else { 2_000 }))
        .collect();
    let npm: Vec<Package> = (0..npm_n)
        .map(|i| package(i, "-", 20, if small { 100 } else { 5_000 }))
        .collect();
    in_parallel(apps.len(), |i| {
        write_bundle(&apps[i]);
        if let Some(code) = apps[i].code {
            write_code_folder(&home, &apps[i].name, code);
        }
    });
    in_parallel(kegs.len(), |i| write_keg(&sys, &kegs[i]));
    in_parallel(npm.len(), |i| write_npm(&sys, i, &npm[i]));
    write_brew_answer(&mac.scratch.join("brew.json"), &kegs, &apps);
    let setup_ms = case_t0.elapsed().as_millis() as u64;

    let keg_files: usize = kegs.iter().map(|k| k.files).sum();
    let npm_files: usize = npm.iter().map(|p| p.files).sum();
    let folders_in_cap = apps
        .iter()
        .filter(|a| a.code.is_some_and(|c| c <= CODE_FILES_CAP))
        .count();
    // What the reader walks: code past the cap is walked up to it and one more.
    let code_walked: usize = apps
        .iter()
        .filter_map(|a| a.code.map(|c| c.min(CODE_FILES_CAP + 1)))
        .sum();

    let mut figs = Figures::create("many_applications");
    let mut phases: Vec<(PhaseResult, Software)> = Vec::new();
    // The time software is read in, per application and per file, in each check.
    let mut per: Vec<(f64, f64)> = Vec::new();
    for (name, first) in [("first", true), ("second", false), ("after_update", false)] {
        if name == "after_update" {
            let old = apps[REPLACED].clone();
            let new = App {
                short: format!("{}.1", old.short),
                build: old.build + 7,
                ..old.clone()
            };
            fs::remove_dir_all(&old.place).unwrap();
            write_bundle(&new);
            apps[REPLACED] = new;
            fs::remove_dir_all(&apps[REMOVED].place).unwrap();
            apps.remove(REMOVED);
        }
        let bundle_files: usize = apps.iter().map(|a| a.files).sum();
        let files = bundle_files + keg_files + npm_files + code_walked;
        let probe = LockProbe::start(&mac.store_dir());
        let res = run_phase(
            &mac,
            &mac.store(),
            &mac.absent(),
            &[],
            PhaseSpec {
                name,
                busy: false,
                first,
                limit,
            },
        );
        let (held_ms, longest_ms) = probe.finish();
        let seen = Software::read(&mac);
        // Software is read in the stage before the store is taken, which on this Mac of few
        // projects is little else; what is left of it under the lock is the software stage.
        let stage = |name: &str| res.stage_ms.get(name).copied().unwrap_or(0);
        let software_ms = stage("packages") + stage("software");
        let per_app = software_ms as f64 / apps.len() as f64;
        let per_file = software_ms as f64 * 1000.0 / files as f64;
        figs.write(&json!({
            "case": "many_applications",
            "kind": "phase",
            "item": name,
            "mode": mode_name(),
            "applications": apps.len(),
            "bundle_files": bundle_files,
            "keg_files": keg_files,
            "npm_files": npm_files,
            "code_files_walked": code_walked,
            "wall_ms": res.usage.wall_ms,
            "user_ms": res.usage.user_ms,
            "sys_ms": res.usage.sys_ms,
            "curr_footprint_bytes": res.usage.curr_footprint_bytes,
            "peak_footprint_bytes": res.usage.peak_footprint_bytes,
            "disk_read_bytes": res.usage.disk_read_bytes,
            "disk_write_bytes": res.usage.disk_write_bytes,
            "store_bytes": res.store_bytes,
            "wal_bytes": res.wal_bytes,
            "finished": res.finished,
            "stopped": res.stopped,
            "outcome_ok": res.outcome_ok,
            "stage_ms": res.stage_ms,
            "stage_transitions_ms": res.stage_transitions,
            "software_stage_ms": software_ms,
            "software_ms_per_application": per_app,
            "software_us_per_file": per_file,
            "lock_held_ms": held_ms,
            "lock_longest_ms": longest_ms,
            "integrity": seen.raw,
            "note": format!(
                "{} software={:.1}s held={:.1}s longest={:.1}s bundles={} verified={} carried={}",
                phase_status_word(&res),
                secs(software_ms),
                secs(held_ms),
                secs(longest_ms),
                seen.n("bundles"),
                seen.n("seals_verified_this_run"),
                seen.n("seals_carried_forward"),
            ),
        }));
        phases.push((res, seen));
        per.push((per_app, per_file));
    }

    figs.write(&json!({
        "case": "many_applications",
        "kind": "summary",
        "item": format!("{apps_n} applications"),
        "mode": mode_name(),
        "applications": apps_n,
        "large_applications": large,
        "kegs": kegs_n,
        "npm_packages": npm_n,
        "setup_ms": setup_ms,
        "wall_ms": case_t0.elapsed().as_millis() as u64,
        "note": format!(
            "setup={:.1}s software per application first={:.1}ms second={:.1}ms, per file first={:.1}us second={:.1}us",
            secs(setup_ms),
            per[0].0,
            per[1].0,
            per[0].1,
            per[1].1,
        ),
    }));

    // What the status says about software after each check is what the invented Mac holds.
    let expected = [
        (apps_n, apps_n, 0),
        (apps_n, 0, apps_n),
        (apps_n - 1, 1, apps_n - 2),
    ];
    for ((res, seen), (bundles, verified, carried)) in phases.iter().zip(expected) {
        let name = res.name;
        assert!(
            res.finished && !res.stopped && res.outcome_ok,
            "many_applications {name}: the check did not finish (finished={} stopped={} wall_ms={})",
            res.finished,
            res.stopped,
            res.usage.wall_ms,
        );
        let counts = [
            ("bundles", bundles),
            ("seals_verified_this_run", verified),
            ("seals_carried_forward", carried),
            ("bundles_not_verifying", 0),
            ("homebrew_kegs", kegs_n),
            ("global_npm_packages", npm_n),
            ("application_code_folders", folders_in_cap),
            ("changed_while_version_stayed", 0),
        ];
        for (field, want) in counts {
            assert_eq!(
                seen.n(field),
                want as u64,
                "many_applications {name}: status integrity.{field}"
            );
        }
        for kind in [BUNDLES, KEGS, NPM] {
            assert_eq!(
                seen.completeness(kind),
                "full",
                "many_applications {name}: {kind}"
            );
        }
        // A folder past the cap is not recorded, and the reading says so by the folder's name.
        let over: Vec<&App> = apps
            .iter()
            .filter(|a| a.code.is_some_and(|c| c > CODE_FILES_CAP))
            .collect();
        let want = if over.is_empty() { "full" } else { "partial" };
        assert_eq!(
            seen.completeness(APP_SUPPORT),
            want,
            "many_applications {name}: {APP_SUPPORT}"
        );
        let reason = seen.reason(APP_SUPPORT);
        for a in over {
            assert!(
                reason.contains(&a.name),
                "many_applications {name}: the folder of {} past the cap is not named: {reason}",
                a.name
            );
        }
    }
}

fn secs(ms: u64) -> f64 {
    ms as f64 / 1000.0
}

/// Spreads `n` pieces of work, the last first, over the cores.
fn in_parallel(n: usize, work: impl Fn(usize) + Sync) {
    let next = AtomicUsize::new(0);
    let workers = std::thread::available_parallelism().map_or(4, |c| c.get().min(8));
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let k = next.fetch_add(1, Ordering::Relaxed);
                    if k >= n {
                        break;
                    }
                    work(n - 1 - k);
                }
            });
        }
    });
}

/// A whole number spread evenly on a log scale between `lo` and `hi`.
fn log_uniform(rng: &mut Rng, lo: usize, hi: usize) -> usize {
    if hi <= lo {
        return lo;
    }
    let u = (rng.next_u64() >> 11) as f64 / (1u64 << 53) as f64;
    let (a, b) = ((lo as f64).ln(), (hi as f64).ln());
    ((a + u * (b - a)).exp().round() as usize).clamp(lo, hi)
}

/// Application `i`: where it is installed, its version and how many files it holds. The ones
/// from `large_from` on hold more than the reader's cap, in the bundle and in Application Support.
fn plan_app(
    i: usize,
    large_from: usize,
    most_files: usize,
    small: bool,
    home: &Path,
    sys: &Path,
) -> App {
    let mut rng = Rng::new(SEED ^ i as u64);
    let mut name = format!("{} {}", FIRST[i % 20], SECOND[(i / 20) % 20]);
    if i >= 400 {
        name.push_str(&format!(" {}", i / 400 + 1));
    }
    let identifier = format!("org.example.{}", name.to_lowercase().replace(' ', "-"));
    let place = if i % 25 == 7 {
        home.join("Applications")
    } else if i % 40 == 11 {
        sys.join("Applications/Example Suite")
    } else {
        sys.join("Applications")
    }
    .join(format!("{name}.app"));
    let is_large = i >= large_from;
    let files = if is_large {
        let (lo, hi) = if small { (500, 2_000) } else { (5_000, 20_000) };
        CODE_FILES_CAP + rng.range(lo, hi) as usize
    } else {
        log_uniform(&mut rng, 30, most_files)
    };
    let code = if is_large {
        Some(CODE_FILES_CAP + 1 + rng.range(0, 999) as usize)
    } else {
        (i % 10 == 2).then(|| log_uniform(&mut rng, 10, most_files.min(2_000)))
    };
    App {
        name,
        identifier,
        place,
        short: format!("{}.{}.{}", 1 + i % 9, i % 17, i % 5),
        build: 1_000 + i as u32 * 3,
        files,
        blob: log_uniform(&mut rng, 64 << 10, 2 << 20),
        code,
        cask: i.is_multiple_of(4),
    }
}

/// Package `i` of Homebrew (`sep` empty) or of npm (`sep` a hyphen), with files spread between
/// `lo` and `hi`.
fn package(i: usize, sep: &str, lo: usize, hi: usize) -> Package {
    let mut rng = Rng::new(SEED ^ 0x5eed ^ ((i as u64) << 20) ^ sep.len() as u64);
    let mut name = format!("{}{sep}{}", KEG_A[i % 10], KEG_B[(i / 10) % 10]);
    if i >= 100 {
        name.push_str(&(i / 100).to_string());
    }
    if !sep.is_empty() && i == 0 {
        name = format!("@example/{name}");
    }
    Package {
        name,
        version: format!("{}.{}.{}", 1 + i % 4, i % 13, i % 7),
        files: log_uniform(&mut rng, lo, hi),
    }
}

fn put(path: &Path, bytes: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
}

fn put_executable(path: &Path, text: &str) {
    put(path, text.as_bytes());
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// Writes `n` small files, `PER_FOLDER` to a folder, as `<root>/<folder>-NNNN/<leaf>/file-NN.<ext>`.
fn put_many(root: &Path, folder: &str, leaf: &str, ext: &str, n: usize) {
    let line = format!("export const {} = \"{leaf}\";\n", folder.replace('-', "_"));
    for k in 0..n.div_ceil(PER_FOLDER) {
        let dir = root.join(format!("{folder}-{k:04}")).join(leaf);
        fs::create_dir_all(&dir).unwrap();
        for j in 0..PER_FOLDER.min(n - k * PER_FOLDER) {
            let text = line.repeat(1 + (k * 7 + j * 13) % 40);
            fs::write(dir.join(format!("file-{j:02}.{ext}")), text).unwrap();
        }
    }
}

fn info_plist(app: &App, identifier: &str, name: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDevelopmentRegion</key>
	<string>en</string>
	<key>CFBundleDisplayName</key>
	<string>{name}</string>
	<key>CFBundleExecutable</key>
	<string>{name}</string>
	<key>CFBundleIconFile</key>
	<string>AppIcon</string>
	<key>CFBundleIdentifier</key>
	<string>{identifier}</string>
	<key>CFBundleInfoDictionaryVersion</key>
	<string>6.0</string>
	<key>CFBundleName</key>
	<string>{name}</string>
	<key>CFBundlePackageType</key>
	<string>APPL</string>
	<key>CFBundleShortVersionString</key>
	<string>{}</string>
	<key>CFBundleVersion</key>
	<string>{}</string>
	<key>LSMinimumSystemVersion</key>
	<string>13.0</string>
	<key>NSHighResolutionCapable</key>
	<true/>
	<key>NSHumanReadableCopyright</key>
	<string>Copyright 2026 Example Software. All rights reserved.</string>
</dict>
</plist>
"#,
        app.short, app.build
    )
}

/// Writes an application bundle with `app.files` files and signs it ad hoc, nested code too.
fn write_bundle(app: &App) {
    let contents = app.place.join("Contents");
    let resources = contents.join("Resources");
    let name = &app.name;
    put(
        &contents.join("Info.plist"),
        info_plist(app, &app.identifier, name).as_bytes(),
    );
    put(&contents.join("PkgInfo"), b"APPL????");
    put_executable(
        &contents.join("MacOS").join(name),
        "#!/bin/sh\nexec /usr/bin/true\n",
    );
    put(&resources.join("AppIcon.icns"), &vec![b'i'; 16 << 10]);
    put(&resources.join("app.asar"), &vec![b'a'; app.blob]);
    let mut written = 5;
    if app.files >= 300 {
        let helper = format!("{name} Helper");
        let inner = contents.join(format!("Frameworks/{helper}.app/Contents"));
        let id = format!("{}.helper", app.identifier);
        put(
            &inner.join("Info.plist"),
            info_plist(app, &id, &helper).as_bytes(),
        );
        put_executable(&inner.join("MacOS").join(&helper), "#!/bin/sh\nexit 0\n");
        written += 2;
    }
    let rest = app.files.saturating_sub(written);
    put_many(
        &resources.join("app/node_modules"),
        "module",
        "lib",
        "js",
        rest,
    );
    let out = Command::new("/usr/bin/codesign")
        .args(["--force", "--deep", "--sign", "-"])
        .arg(&app.place)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "codesign {}: {}",
        app.place.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The folder an application keeps code in under Application Support: `code` code files, and
/// what it fills by itself as it runs, which the reader does not compare.
fn write_code_folder(home: &Path, name: &str, code: usize) {
    let root = home.join("Library/Application Support").join(name);
    put_many(&root.join("extensions"), "ext", "out", "js", code);
    for n in 0..20 {
        put(&root.join(format!("Cache/Cache_Data/f_{n:06}")), b"cached");
    }
    put(&root.join("Local Storage/leveldb/000003.log"), b"log");
    put(&root.join("settings.json"), b"{\"theme\": \"dark\"}\n");
}

fn write_keg(sys: &Path, keg: &Package) {
    let root = sys
        .join("opt/homebrew/Cellar")
        .join(&keg.name)
        .join(&keg.version);
    put(
        &root.join("INSTALL_RECEIPT.json"),
        b"{\"homebrew_version\": \"4.4.0\"}\n",
    );
    put_executable(&root.join("bin").join(&keg.name), "#!/bin/sh\nexit 0\n");
    put(
        &root.join(format!("lib/lib{}.dylib", keg.name)),
        &vec![b'd'; 32 << 10],
    );
    let rest = keg.files.saturating_sub(3);
    put_many(
        &root.join("share").join(&keg.name),
        "part",
        "data",
        "txt",
        rest,
    );
}

fn write_npm(sys: &Path, i: usize, pkg: &Package) {
    let root = sys.join("opt/homebrew/lib/node_modules").join(&pkg.name);
    let manifest = json!({"name": pkg.name, "version": format!("2.{i}.0"), "bin": "lib/cli.js"});
    put(&root.join("package.json"), manifest.to_string().as_bytes());
    put_executable(
        &root.join("lib/cli.js"),
        "#!/usr/bin/env node\nrequire('./main');\n",
    );
    let rest = pkg.files.saturating_sub(2);
    put_many(&root.join("node_modules"), "dep", "dist", "js", rest);
}

/// Homebrew's answer as `brew info --json=v2 --installed` gives it: the kegs' formulae, and a
/// cask for every fourth application.
fn write_brew_answer(path: &Path, kegs: &[Package], apps: &[App]) {
    let formulae: Vec<Value> = kegs
        .iter()
        .map(|k| {
            json!({"name": k.name, "full_name": k.name, "tap": "homebrew/core",
                   "installed": [{"version": k.version}]})
        })
        .collect();
    let casks: Vec<Value> = apps
        .iter()
        .filter(|a| a.cask)
        .map(|a| {
            let token = a.name.to_lowercase().replace(' ', "-");
            json!({"token": token, "full_token": token, "tap": "homebrew/cask",
                   "installed": a.short})
        })
        .collect();
    let answer = json!({"formulae": formulae, "casks": casks});
    fs::write(path, answer.to_string()).unwrap();
}

/// What `immunity status --json` says about installed software.
struct Software {
    raw: Value,
}

impl Software {
    fn read(mac: &StandMac) -> Software {
        let (ok, _, v) = mac.status_json(&mac.store());
        assert!(ok, "immunity status --json failed after a check");
        Software {
            raw: v.map(|v| v["integrity"].clone()).unwrap_or(Value::Null),
        }
    }

    /// A count, written as a number or, as protobuf's JSON writes 64-bit numbers, as text; an
    /// absent one is 0.
    fn n(&self, field: &str) -> u64 {
        match &self.raw[field] {
            Value::Number(n) => n.as_u64().unwrap_or(0),
            Value::String(s) => s.parse().unwrap_or(0),
            _ => 0,
        }
    }

    fn reading(&self, kind: &str) -> &Value {
        let readings = self.raw["readings"].as_array();
        readings
            .and_then(|r| r.iter().find(|r| r["kind"] == kind))
            .unwrap_or(&Value::Null)
    }

    /// The reading's completeness in the store's words (`full`, `partial`, `none`).
    fn completeness(&self, kind: &str) -> String {
        let c = self.reading(kind)["completeness"].as_str().unwrap_or("");
        c.trim_start_matches("COMPLETENESS_").to_lowercase()
    }

    fn reason(&self, kind: &str) -> String {
        let r = self.reading(kind)["reason_text"].as_str();
        r.unwrap_or_default().to_string()
    }
}
