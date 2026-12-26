//! The `brew` reader: what Homebrew has installed, formulae and casks. Input is Homebrew's
//! machine form, `brew info --json=v2 --installed`, read with `serde_json`.
//!
//! A formula and a cask are different software even under one token, and a formula of a tap
//! is not the core formula of the same name. So the ecosystem says which of the two it is,
//! `brew` or `brew-cask`, and the name is Homebrew's full name: the bare name for the core
//! taps, `<user>/<tap>/<name>` for any other. A package Homebrew names no tap for would take
//! a core name without being from core: it is not recorded, and the reading is partial.
//!
//! Every installed version is kept: each keg of a formula, the one installed version of a
//! cask, as `brew list --versions` gives them.
//!
//! Homebrew's answer is most of a megabyte of metadata that changes with every update of
//! Homebrew. The raw copy keeps only what facts are made of: one line per package, a JSON
//! array of its kind, its full name, its tap and its versions. Facts are made from that copy.

use crate::open::{Reach, UNCAPPED};
use crate::store::Statement;
use crate::tools::{Failed, Run};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const READER: &str = "brew";
pub const KIND: &str = "brew packages";
pub const BASIS: &str = "observed";
/// The note on a full reading that had nothing to read.
pub const NOT_INSTALLED: &str = "Homebrew is not installed on this machine";
/// The name of the raw copy.
pub const RAW: &str = "brew.jsonl";

/// Where Homebrew puts `brew`: Apple Silicon, then Intel.
const STANDARD: [&str; 2] = ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"];
/// What a person calls it.
pub const NAME: &str = "Homebrew";

/// The places `brew` is looked for, as a reason names them.
pub fn places() -> Vec<String> {
    STANDARD.iter().map(|p| p.to_string()).collect()
}
/// The arguments that ask for every installed package in the machine form.
const ARGS: [&str; 3] = ["info", "--json=v2", "--installed"];
/// Homebrew's documented switches: do not update Homebrew itself, send no analytics.
const QUIET: [(&str, &str); 2] = [
    ("HOMEBREW_NO_AUTO_UPDATE", "1"),
    ("HOMEBREW_NO_ANALYTICS", "1"),
];

/// What reading Homebrew found.
pub enum Found {
    /// The raw copy: one line per installed package.
    Output(String),
    /// No `brew` here: nothing to read, which is not a failure.
    NotInstalled,
    /// `brew` could not be looked up or read, with the reason and the system's error number when
    /// it gave one.
    Failed(String, Option<i32>),
}

/// `input` is a saved answer of brew to read instead of running it. `brew` is the one place
/// to look for brew instead of the standard places. `home` is the home folder.
pub fn read(input: Option<&Path>, brew: Option<&Path>, home: &Path) -> Found {
    let json = match input {
        Some(path) => match crate::open::read(path, Reach::Given, UNCAPPED)
            .map_err(|e| (e.to_string(), e.errno()))
            .and_then(|b| String::from_utf8(b).map_err(|e| (e.to_string(), None)))
        {
            Ok(text) => text,
            Err((e, errno)) => {
                return Found::Failed(format!("cannot read {}: {e}", path.display()), errno);
            }
        },
        None => match find(brew, home) {
            Ok(Some(brew)) => match run(&brew) {
                Ok(text) => text,
                Err((e, errno)) => return Found::Failed(e, errno),
            },
            Ok(None) => return Found::NotInstalled,
            Err((e, errno)) => return Found::Failed(e, errno),
        },
    };
    match extract(&json) {
        Ok(raw) => Found::Output(raw),
        Err(e) => Found::Failed(e, None),
    }
}

/// What brew printed, or why it could not be run, with the system's error number when it gave
/// one.
fn run(brew: &Path) -> Result<String, (String, Option<i32>)> {
    // Ruby startup and hundreds of kegs/casks on a busy Mac take seconds; 60 s leaves room inside
    // the 240 s check-reader budget while bounding a wedged brew. Never run by the watcher.
    const LIMIT: Duration = Duration::from_secs(60);
    // Homebrew's answer is most of a megabyte on a typical Mac; 32 MiB covers thousands of
    // installed formulae and casks while bounding memory.
    const STDOUT_CAP: u64 = 32 * 1024 * 1024;
    // Only the first line of stderr is kept in a failure reason; 64 KiB matches the core's
    // diagnostic cap.
    const STDERR_CAP: u64 = 64 * 1024;
    let out = Run::new(brew, LIMIT)
        .args(ARGS)
        .envs(QUIET)
        .stdout(STDOUT_CAP)
        .stderr(STDERR_CAP)
        .output()
        .map_err(|e| match e {
            Failed::Start(err) => (
                format!("cannot run {}: {err}", brew.display()),
                err.raw_os_error(),
            ),
            other => {
                let errno = other.errno();
                (format!("brew {} {other}", ARGS.join(" ")), errno)
            }
        })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let first = stderr.lines().next().unwrap_or("").trim();
        let why = format!("brew {} failed, {}: {first}", ARGS.join(" "), out.status);
        return Err((why, None));
    }
    String::from_utf8(out.stdout).map_err(|_| ("brew output is not UTF-8".to_string(), None))
}

/// Where brew is, if at either standard place. A `brew` anywhere else is another Homebrew, at a
/// prefix of its own choosing, and is neither looked for nor run: what is found must not
/// depend on the PATH of whoever started the check (`managers.rs`). Only `NotFound` is absence;
/// a lookup error such as an unsearchable parent fails the reading.
fn find(at: Option<&Path>, home: &Path) -> Result<Option<PathBuf>, (String, Option<i32>)> {
    if let Some(path) = at {
        return crate::tools::given(path);
    }
    let standard: Vec<PathBuf> = STANDARD.iter().map(PathBuf::from).collect();
    let homes = crate::watched::homes(home);
    crate::tools::find(&standard, &[&homes[0], &homes[1]]).told()
}

/// The raw copy made from brew's answer, in its order. Anything out of the shape
/// fails the whole reading: a reading that dropped a package would mark it gone.
fn extract(json: &str) -> Result<String, String> {
    let bad = |what: &str| format!("brew gave an answer this reader cannot read: {what}");
    let v: Value = serde_json::from_str(json).map_err(|e| bad(&e.to_string()))?;
    let list = |key: &str| {
        v.get(key)
            .and_then(Value::as_array)
            .ok_or_else(|| bad(&format!("no list of {key}")))
    };
    let mut lines = Vec::new();
    for f in list("formulae")? {
        let name = f.get("full_name").and_then(Value::as_str);
        // One version per installed keg, or none at all if any keg lacks one.
        let versions: Option<Vec<&str>> =
            f.get("installed")
                .and_then(Value::as_array)
                .and_then(|kegs| {
                    kegs.iter()
                        .map(|k| k.get("version").and_then(Value::as_str))
                        .collect()
                });
        match (name, versions) {
            (Some(name), Some(versions)) if !versions.is_empty() => {
                lines.push(line("formula", name, f.get("tap"), &versions)?);
            }
            _ => return Err(bad("a formula without its full name or installed versions")),
        }
    }
    for c in list("casks")? {
        let name = c.get("full_token").and_then(Value::as_str);
        let version = c.get("installed").and_then(Value::as_str);
        match (name, version) {
            (Some(name), Some(version)) => {
                lines.push(line("cask", name, c.get("tap"), &[version])?);
            }
            _ => return Err(bad("a cask without its full token or installed version")),
        }
    }
    Ok(lines.into_iter().map(|l| l + "\n").collect())
}

/// One package as a line of the raw copy. The tap is a name or `null`.
fn line(kind: &str, name: &str, tap: Option<&Value>, versions: &[&str]) -> Result<String, String> {
    let tap = match tap {
        Some(Value::String(tap)) => Value::String(tap.clone()),
        None | Some(Value::Null) => Value::Null,
        Some(_) => return Err(format!("brew gave {name} a tap that is not a name")),
    };
    let mut row = vec![kind.into(), name.into(), tap];
    row.extend(versions.iter().map(|v| Value::from(*v)));
    Ok(Value::Array(row).to_string())
}

/// A package Homebrew names no tap for: its ecosystem and the name Homebrew gives it.
pub type Untapped = (&'static str, String);

/// The statements made from the raw copy, and the packages not recorded.
/// `raw_file` is the saved copy, relative to the store's folder.
pub fn statements(raw: &str, machine: &str, raw_file: &str) -> (Vec<Statement>, Vec<Untapped>) {
    let mut out = Vec::new();
    let mut untapped = Vec::new();
    for (i, line) in raw.lines().enumerate() {
        let Ok(Value::Array(row)) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let (Some(kind), Some(name)) = (
            row.first().and_then(Value::as_str),
            row.get(1).and_then(Value::as_str),
        ) else {
            continue;
        };
        let ecosystem = if kind == "cask" { "brew-cask" } else { "brew" };
        if row.get(2).is_none_or(Value::is_null) {
            untapped.push((ecosystem, name.to_string()));
            continue;
        }
        let component = format!("component:{machine}/{ecosystem}/{name}");
        let source_ref = format!("{raw_file}:{}", i + 1);
        out.push(Statement {
            subject: component.clone(),
            predicate: "part_of",
            object: machine.to_string(),
            source_ref: source_ref.clone(),
        });
        for version in row.iter().skip(3).filter_map(Value::as_str) {
            out.push(Statement {
                subject: component.clone(),
                predicate: "has_version",
                object: version.to_string(),
                source_ref: source_ref.clone(),
            });
        }
    }
    (out, untapped)
}

/// Why the reading is partial, if it is.
pub fn partial(untapped: &[Untapped]) -> Option<String> {
    let names: Vec<&str> = untapped.iter().map(|(_, name)| name.as_str()).collect();
    (!names.is_empty()).then(|| {
        format!(
            "Homebrew names no tap for {}, so it cannot be told from a core package and is not recorded",
            names.join(", ")
        )
    })
}

/// Whether what is said of `subject` goes when a reading with these untapped packages does not
/// find it again. The list Homebrew printed is whole, so only a package that may be one of them
/// is held: of the same ecosystem and the same name whatever its tap, since a package of a tap
/// loses the tap's part of its name with it. Anything that is no package of Homebrew's is held.
pub fn may_go(machine: &str, untapped: &[Untapped], subject: &str) -> bool {
    fn bare(name: &str) -> Option<&str> {
        name.rsplit('/').next()
    }
    (subject.strip_prefix(&format!("component:{machine}/")))
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(ecosystem, name)| {
            let same = |(e, n): &Untapped| *e == ecosystem && bare(n) == bare(name);
            matches!(ecosystem, "brew" | "brew-cask") && !untapped.iter().any(same)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        crate::common::script(&dir.join(name), body)
    }

    #[test]
    fn only_a_package_that_may_be_one_with_no_tap_is_held() {
        // A wrong yes here is a package taken for gone that is installed and was not recorded.
        let mac = "machine:mac";
        let list = "[\"formula\",\"git\",null,\"2.0\"]\n[\"cask\",\"editor\",null,\"2.0\"]\n\
                    [\"formula\",\"node\",\"homebrew/core\",\"2.0\"]\n";
        let (_, untapped) = statements(list, mac, "raw");
        let goes = |id: &str| may_go(mac, &untapped, id);
        for id in [
            "brew/node",
            "brew/gitty",
            "brew/git/tap/node",
            "brew/editor",
            "brew-cask/git",
        ] {
            assert!(goes(&format!("component:{mac}/{id}")), "{id}");
        }
        for id in [
            "component:machine:mac/brew/git",
            "component:machine:mac/brew/example/tap/git",
            "component:machine:mac/brew-cask/editor",
            "component:machine:mac/npm/node",
            "component:machine:mac/node",
            "component:machine:other/brew/node",
            "machine:mac",
        ] {
            assert!(!goes(id), "{id}");
        }
    }

    #[test]
    fn brew_that_answers_fails_floods_or_is_signaled_is_handled_within_its_bounds() {
        let dir = crate::common::Scratch::new("brew-bounded");
        let ok = script(&dir, "ok", r#"printf '{"formulae":[],"casks":[]}'"#);
        assert_eq!(run(&ok).unwrap(), r#"{"formulae":[],"casks":[]}"#);

        let fail = script(&dir, "fail", "echo 'broken formula' >&2; exit 2");
        let (why, errno) = run(&fail).unwrap_err();
        assert!(why.contains("broken formula"), "{why}");
        assert_eq!(errno, None);

        let flood = script(
            &dir,
            "flood",
            "/usr/bin/head -c 262144 /dev/zero >&2; exec /bin/sleep 60",
        );
        let (why, errno) = run(&flood).unwrap_err();
        assert!(why.contains("exceeded the cap"), "{why}");
        assert_eq!(errno, None);

        let sig = script(&dir, "sig", "kill -9 $$");
        let (why, errno) = run(&sig).unwrap_err();
        assert!(why.contains("ended by signal"), "{why}");
        assert_eq!(errno, None);

        let (why, errno) = run(&dir.join("missing")).unwrap_err();
        assert!(why.starts_with("cannot run "), "{why}");
        assert_eq!(errno, Some(libc::ENOENT));
    }

    #[test]
    fn an_unsearchable_parent_is_a_failed_reading_not_not_installed() {
        let dir = crate::common::Scratch::new("brew-unsearchable");
        let locked = dir.join("locked");
        std::fs::create_dir(&locked).unwrap();
        let tool = script(&locked, "brew", r#"printf '{"formulae":[],"casks":[]}'"#);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();

        let found = read(None, Some(&tool), &dir);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();

        match found {
            Found::Failed(why, errno) => {
                assert!(why.starts_with("cannot look at "), "{why}");
                assert_eq!(errno, Some(libc::EACCES));
            }
            Found::NotInstalled => panic!("unsearchable parent must fail, not report NotInstalled"),
            Found::Output(_) => panic!("unsearchable parent must fail"),
        }
        assert!(matches!(
            read(None, Some(&dir.join("missing")), &dir),
            Found::NotInstalled
        ));
    }

    #[test]
    fn a_folder_at_the_given_brew_path_is_not_run_as_brew() {
        let dir = crate::common::Scratch::new("brew-folder");
        assert!(matches!(read(None, Some(&dir), &dir), Found::NotInstalled));
    }
}
