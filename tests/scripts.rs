//! Promises of the scripts that build and check the program on a colleague's Mac: what they
//! ask of the Mac is said once and asked by both, and the build finds the binary where cargo
//! put it. Builds run only in temporary trees against invented tools.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

const ROOT: &str = env!("CARGO_MANIFEST_DIR");

/// A folder of invented tools, removed when the test ends.
struct Tools(PathBuf);

impl Tools {
    fn new(tag: &str) -> Tools {
        let dir =
            std::env::temp_dir().join(format!("immunity-scripts-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        Tools(dir.canonicalize().unwrap())
    }

    fn tool(&self, rel: &str, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        let path = self.0.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// A Mac with this macOS and this cargo.
    fn mac(&self, macos: &str, cargo: &str) {
        self.tool(
            "bin/uname",
            "case \"$1\" in -s) echo Darwin ;; -m) echo arm64 ;; esac",
        );
        self.tool("bin/sw_vers", &format!("echo {macos}"));
        self.tool("bin/cargo", &format!("echo 'cargo {cargo} (2025-01-01)'"));
    }

    fn checkout(&self) {
        for rel in [
            "build",
            "check",
            "scripts/prerequisites.sh",
            "scripts/rust-path.sh",
            "scripts/cargo-built.sh",
            // scripts/lint.sh and what it reads.
            "scripts/lint.sh",
            "scripts/layers.txt",
            "scripts/long-files.txt",
            "scripts/probe.sh",
            "scripts/event-level/install",
            "scripts/collector/install",
            "Cargo.toml",
            ".github/workflows/check.yml",
            "contract/src/immunity.v1.rs",
        ]
        .into_iter()
        .map(str::to_string)
        .chain(
            include_str!("../scripts/long-files.txt")
                .lines()
                .filter(|path| !path.is_empty() && !path.starts_with("src/"))
                .map(str::to_string),
        )
        .chain(sources(Path::new("src")))
        {
            let destination = self.0.join(&rel);
            std::fs::create_dir_all(destination.parent().unwrap()).unwrap();
            std::fs::copy(Path::new(ROOT).join(&rel), destination).unwrap();
        }
        // The lint counts the lines of what git holds.
        self.git(&["init", "-q"]);
        self.git(&["add", "-A"]);
    }

    // A hook in the outer repository can point Git at its worktree and index.
    fn command(&self, program: &str) -> Command {
        let mut cmd = Command::new(program);
        cmd.current_dir(&self.0)
            .env_remove("GIT_DIR")
            .env_remove("GIT_COMMON_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE");
        cmd
    }

    fn git(&self, args: &[&str]) {
        let out = self.command("/usr/bin/git").args(args).output().unwrap();
        assert!(out.status.success(), "{out:?}");
    }

    /// Writes a file and has git hold it.
    fn put(&self, rel: &str, text: &str) {
        let path = self.0.join(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        self.git(&["add", rel]);
    }

    /// Writes a file of `lines` lines and has git hold it.
    fn lines(&self, rel: &str, lines: usize) {
        self.put(rel, &"line\n".repeat(lines));
    }

    /// scripts/lint.sh run on its own: whether it passed, and what it said.
    fn lint(&self) -> (bool, String) {
        let out = self.run("scripts/lint.sh", &[]);
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    fn run(&self, script: &str, args: &[&str]) -> std::process::Output {
        self.command("/bin/sh")
            .arg(self.0.join(script))
            .args(args)
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.0.join("bin").display()),
            )
            .env("CARGO", env!("CARGO"))
            .env("RUST_PLACES", "")
            .output()
            .unwrap()
    }
}

/// Every `.rs` file under `dir` of the repository, as a path from its root.
fn sources(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(Path::new(ROOT).join(dir)).unwrap() {
        let entry = entry.unwrap();
        let rel = dir.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            found.extend(sources(&rel));
        } else if rel.extension().is_some_and(|ext| ext == "rs") {
            found.push(rel.to_str().unwrap().to_string());
        }
    }
    found
}

impl Drop for Tools {
    fn drop(&mut self) {
        common::remove(&self.0);
    }
}

#[test]
fn the_checks_refuse_an_old_macos_and_say_which_is_needed() {
    // macOS 14 has no /usr/bin/jq, which the build (scripts/cargo-built.sh) and the stand need.
    let t = Tools::new("prerequisites");
    t.mac("14.6.1", "1.89.0");
    t.checkout();
    for (script, args) in [("build", &[][..]), ("check", &["tests"][..])] {
        let out = t.run(script, args);
        let said = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(2), "{script}: {said}");
        let mut versions = said
            .split(|c: char| !c.is_ascii_digit() && c != '.')
            .map(|v| v.trim_matches('.'));
        assert!(versions.clone().any(|v| v == "14.6.1"), "{script}: {said}");
        assert!(
            versions.any(|v| matches!(v, "15" | "15.0")),
            "{script}: {said}"
        );
    }

    for (macos, cargo) in [("15.0", "1.89.0"), ("15.6", "1.89.0"), ("26.1", "1.91.1")] {
        t.mac(macos, cargo);
        let out = t.run("check", &["tests"]);
        assert!(out.status.success(), "{macos}: {out:?}");
    }
}

/// What `cargo build --release --message-format=json-render-diagnostics` prints for this
/// package, one message a line, in the shape the cargo of rust-toolchain.toml prints: a
/// dependency, a build script compiled and run, the contract's library, the binary, the end.
/// Before the binary, the message cargo prints for it when it is only checked and not built,
/// with no executable. The binary was built by an earlier run and is `fresh`, the rest are not,
/// as on a warm build. Paths are invented. `TARGET` stands for the target folder, which a cargo
/// configuration or CARGO_TARGET_DIR may put anywhere.
const CARGO_BUILD: &str = r#"{"reason":"compiler-artifact","package_id":"registry+https://github.com/rust-lang/crates.io-index#serde@1.0.229","manifest_path":"/example/registry/serde-1.0.229/Cargo.toml","target":{"kind":["lib"],"crate_types":["lib"],"name":"serde","src_path":"/example/registry/serde-1.0.229/src/lib.rs","edition":"2021","doc":true,"doctest":true,"test":true},"profile":{"opt_level":"3","debuginfo":0,"debug_assertions":false,"overflow_checks":false,"test":false},"features":["default","std"],"filenames":["TARGET/release/deps/libserde-0a1b2c3d4e5f6a7b.rlib","TARGET/release/deps/libserde-0a1b2c3d4e5f6a7b.rmeta"],"executable":null,"fresh":false}
{"reason":"compiler-artifact","package_id":"registry+https://github.com/rust-lang/crates.io-index#libsqlite3-sys@0.39.1","manifest_path":"/example/registry/libsqlite3-sys-0.39.1/Cargo.toml","target":{"kind":["custom-build"],"crate_types":["bin"],"name":"build-script-build","src_path":"/example/registry/libsqlite3-sys-0.39.1/build.rs","edition":"2021","doc":false,"doctest":false,"test":false},"profile":{"opt_level":"0","debuginfo":0,"debug_assertions":false,"overflow_checks":false,"test":false},"features":["bundled"],"filenames":["TARGET/release/build/libsqlite3-sys-1b2c3d4e5f6a7b8c/build-script-build"],"executable":null,"fresh":false}
{"reason":"build-script-executed","package_id":"registry+https://github.com/rust-lang/crates.io-index#libsqlite3-sys@0.39.1","linked_libs":["static=sqlite3"],"linked_paths":["native=TARGET/release/build/libsqlite3-sys-2c3d4e5f6a7b8c9d/out"],"cfgs":[],"env":[],"out_dir":"TARGET/release/build/libsqlite3-sys-2c3d4e5f6a7b8c9d/out"}
{"reason":"compiler-artifact","package_id":"path+file:///example/immunity-core/contract#immunity-contract@1.26.0","manifest_path":"/example/immunity-core/contract/Cargo.toml","target":{"kind":["lib"],"crate_types":["lib"],"name":"immunity_contract","src_path":"/example/immunity-core/contract/src/lib.rs","edition":"2024","doc":true,"doctest":true,"test":true},"profile":{"opt_level":"3","debuginfo":0,"debug_assertions":false,"overflow_checks":false,"test":false},"features":[],"filenames":["TARGET/release/deps/libimmunity_contract-3d4e5f6a7b8c9d0e.rlib","TARGET/release/deps/libimmunity_contract-3d4e5f6a7b8c9d0e.rmeta"],"executable":null,"fresh":false}
{"reason":"compiler-artifact","package_id":"path+file:///example/immunity-core#immunity-core@0.1.0","manifest_path":"/example/immunity-core/Cargo.toml","target":{"kind":["bin"],"crate_types":["bin"],"name":"immunity","src_path":"/example/immunity-core/src/main.rs","edition":"2024","doc":true,"doctest":false,"test":true},"profile":{"opt_level":"3","debuginfo":0,"debug_assertions":false,"overflow_checks":false,"test":false},"features":[],"filenames":["TARGET/release/deps/libimmunity-4e5f6a7b8c9d0e1f.rmeta"],"executable":null,"fresh":false}
{"reason":"compiler-artifact","package_id":"path+file:///example/immunity-core#immunity-core@0.1.0","manifest_path":"/example/immunity-core/Cargo.toml","target":{"kind":["bin"],"crate_types":["bin"],"name":"immunity","src_path":"/example/immunity-core/src/main.rs","edition":"2024","doc":true,"doctest":false,"test":true},"profile":{"opt_level":"3","debuginfo":0,"debug_assertions":false,"overflow_checks":false,"test":false},"features":[],"filenames":["TARGET/release/immunity"],"executable":"TARGET/release/immunity","fresh":true}
{"reason":"build-finished","success":true}
"#;

#[test]
fn the_default_check_and_the_ci_share_both_report_failed_tests() {
    let t = Tools::new("failed-tests");
    t.checkout();
    t.tool("scripts/lint.sh", "exit 0");
    t.tool("scripts/test-half.sh", r#"[ "$1" = 1/2 ] && echo --bins"#);
    t.tool(
        "bin/cargo",
        r#"case "$1" in
    --version) exec "$CARGO" --version ;;
    fmt|clippy) exit 0 ;;
    test)
        code=37
        for arg do
            case "$arg" in --no-run|--list) exit 0 ;; --bins) code=38 ;; esac
        done
        exit "$code" ;;
    *) exit 1 ;;
esac"#,
    );
    let out = t.run("check", &[]);
    assert_eq!(out.status.code(), Some(37), "{out:?}");
    let out = t.run("check", &["tests", "1/2"]);
    assert_eq!(out.status.code(), Some(38), "{out:?}");
}

#[test]
fn the_core_build_and_checks_use_cargos_external_artifact() {
    let t = Tools::new("core-only");
    t.mac("15.0", "1.89.0");
    t.checkout();
    // The build takes the binary from where cargo says it built it, here a target folder that is
    // not target/, read from a recorded stream of cargo's messages, not from a second build.
    let target = t.0.join("elsewhere/cargo target");
    t.tool("elsewhere/cargo target/release/immunity", "exit 99");
    let core = target.join("release/immunity");
    let stream = CARGO_BUILD.replace("TARGET", target.to_str().unwrap());
    std::fs::write(t.0.join("cargo-build.jsonl"), stream).unwrap();
    // Cargo prints its messages only when the build asks for them.
    t.tool("bin/cargo", &format!(
        "case \"$1\" in --version) echo 'cargo 1.89.0' ;; \
         build) case \" $* \" in *' --message-format=json-render-diagnostics '*) cat '{}' ;; esac ;; \
         fmt|clippy|test) exit 0 ;; *) exit 1 ;; esac",
        t.0.join("cargo-build.jsonl").display(),
    ));
    let out = t.run("build", &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        String::from_utf8(out.stdout).unwrap().trim(),
        core.to_str().unwrap()
    );
    let out = t.run("check", &["lint", "tests"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    t.tool("bin/cargo", "echo 'cargo 1.88.0'");
    assert_eq!(t.run("build", &[]).status.code(), Some(2));
    assert_eq!(t.run("check", &["lint"]).status.code(), Some(2));
    assert_eq!(t.run("check", &["tests"]).status.code(), Some(2));
    t.tool(
        "bin/cargo",
        "case \"$1\" in --version) echo 'cargo 1.89.0' ;; esac",
    );
    assert_eq!(t.run("build", &[]).status.code(), Some(2));
}

#[test]
fn a_new_file_longer_than_one_read_of_an_agent_fails_the_lint_unless_copied_or_generated() {
    let t = Tools::new("ceiling-new");
    t.checkout();
    assert_eq!(t.lint(), (true, String::new()));
    // Copied data under a folder with a NOTICE, the lockfile and a binary file are not counted.
    t.lines("tests/copied/data.json", 2001);
    t.lines("tests/copied/NOTICE", 1);
    t.lines("Cargo.lock", 2001);
    std::fs::write(t.0.join("tests/picture.bin"), b"\0\n".repeat(2001)).unwrap();
    t.git(&["add", "tests/picture.bin"]);
    assert_eq!(t.lint(), (true, String::new()));

    t.lines("src/pages/at ceiling.rs", 2000);
    assert_eq!(t.lint(), (true, String::new()));
    t.lines("src/pages/long one.rs", 2001);
    let (passed, said) = t.lint();
    assert!(!passed);
    assert!(
        said.contains("src/pages/long one.rs") && said.contains("2000"),
        "{said}"
    );
}

#[test]
fn a_read_of_a_file_outside_the_opener_fails_the_lint_and_one_in_a_test_or_the_store_does_not() {
    let t = Tools::new("reads");
    t.checkout();
    // The store's own file is copied with the sources.
    t.put(
        "src/pages/kept.rs",
        "fn a() {}\n#[cfg(test)]\nmod tests {\n    fn b() { std::fs::read(\"x\"); }\n}\n",
    );
    t.put(
        "src/pages/kept/tests.rs",
        "fn c() { std::fs::File::open(\"x\"); }\n",
    );
    assert_eq!(t.lint(), (true, String::new()));
    for read in [
        "std::fs::read(p)",
        "File::open(p)",
        "fs::read_to_string(p)",
        "OpenOptions::new().read(true)",
    ] {
        t.put(
            "src/pages/a reader.rs",
            &format!("fn r() {{\n    {read};\n}}\n"),
        );
        let (passed, said) = t.lint();
        assert!(
            !passed && said.contains("src/pages/a reader.rs:2: "),
            "{said}"
        );
    }
}

#[test]
fn a_listed_file_no_longer_over_the_ceiling_fails_the_lint_until_taken_off_the_list() {
    let t = Tools::new("ceiling-list");
    t.checkout();
    let list = "scripts/long-files.txt";
    let original = std::fs::read_to_string(t.0.join(list)).unwrap();
    let listed = "tests/long example.rs";
    t.lines(listed, 2001);
    t.put(list, &format!("{original}\n{listed}\n"));
    assert_eq!(t.lint(), (true, String::new()));

    t.lines(listed, 2000);
    let (passed, said) = t.lint();
    assert!(!passed && said.contains(listed), "{said}");
    t.put(list, &original);
    assert_eq!(t.lint(), (true, String::new()));

    // An unreadable tracked file must not pass as a short file.
    std::fs::remove_file(t.0.join(listed)).unwrap();
    let (passed, said) = t.lint();
    assert!(!passed && said.contains(listed), "{said}");
    t.lines(listed, 2000);
    // The missing list must be reported even when Git no longer tracks it.
    t.git(&["rm", "-qf", list]);
    let (passed, said) = t.lint();
    assert!(!passed && said.contains(list), "{said}");
    t.put(list, &original);
    assert_eq!(t.lint(), (true, String::new()));

    // Only the inventory for the length check fails. Other lint rules can still use Git.
    t.tool(
        "bin/git",
        r#"
        case " $* " in *" ls-files --eol "*) exit 1 ;; esac
        exec /usr/bin/git "$@"
    "#,
    );
    let (passed, said) = t.lint();
    assert!(!passed && !said.trim().is_empty(), "{said}");
}

#[test]
fn a_use_of_a_layer_above_fails_the_lint_naming_where_and_both_layers_and_one_below_or_in_a_test_does_not()
 {
    let t = Tools::new("layers-above");
    t.checkout();
    // `open` is in the lowest layer, `watch` in the highest. Uses in a comment, in a comment of
    // the SQL a string holds, in a test module, in a test file and on the line after a
    // `#[cfg(test)]` are not read.
    let read = "fn a() {\n    crate::sha256::digest();\n}\n// crate::watch::run();\n\
        const S: &str = \"\n    -- kept as (`crate::watch::run`) reads it\n\";\n\
        #[cfg(test)]\nuse crate::watch::run;\n#[cfg(test)]\nmod tests {\n    fn b() {\n        \
        crate::watch::run();\n    }\n}\n";
    t.put("src/open/extra.rs", read);
    t.put(
        "src/open/tests.rs",
        "fn c() {\n    crate::watch::run();\n}\n",
    );
    // A use of the same layer and of a lower one: `sigma` and `events` are rules, `lifecycle`
    // is the store.
    t.put(
        "src/sigma/extra.rs",
        "fn d() {\n    crate::lifecycle::begin();\n    crate::events::read();\n}\n",
    );
    assert_eq!(t.lint(), (true, String::new()));

    t.put(
        "src/open/extra.rs",
        &format!("fn up() {{\n    crate::watch::run();\n    crate::watch::run();\n}}\n{read}"),
    );
    let (passed, said) = t.lint();
    assert!(
        !passed
            && said.contains(
                "src/open/extra.rs:2: open (base) uses watch (commands), of a layer above its own"
            ),
        "{said}"
    );
    // A pair is said once, at its first place.
    assert_eq!(said.matches("open (base) uses watch").count(), 1, "{said}");
}

#[test]
fn a_use_in_a_crate_group_over_several_lines_or_of_what_main_defines_is_read_as_a_use() {
    let t = Tools::new("layers-groups");
    t.checkout();
    // Only the first name of each path in a group is a use of a module.
    t.put(
        "src/open/extra.rs",
        "use crate::{\n    jsonc::watch,\n    sha256::{self, main, watch as w},\n};\n\
         use crate::{plist, spelling};\n",
    );
    assert_eq!(t.lint(), (true, String::new()));

    t.put(
        "src/open/extra.rs",
        "use crate::{\n    sha256::digest,\n    watch::run,\n};\n",
    );
    let (passed, said) = t.lint();
    assert!(
        !passed && said.contains("src/open/extra.rs:3: open (base) uses watch (commands)"),
        "{said}"
    );

    // What main.rs defines is no module: it is a use of `main`.
    t.put(
        "src/open/extra.rs",
        "fn now() -> i64 {\n    crate::now_secs()\n}\n",
    );
    let (passed, said) = t.lint();
    assert!(
        !passed && said.contains("src/open/extra.rs:2: open (base) uses main (commands)"),
        "{said}"
    );
}

/// What scripts/lint.sh says when only the layers are not kept, with these lines of the rule.
fn layers_not_kept(lines: &str) -> (bool, String) {
    (
        false,
        format!("lint: the layers of scripts/layers.txt are not kept: {lines}\n"),
    )
}

#[test]
fn a_listed_use_of_a_layer_above_stands_at_exactly_its_number_of_places_or_the_lint_fails() {
    let t = Tools::new("layers-listed");
    t.checkout();
    let layers = std::fs::read_to_string(t.0.join("scripts/layers.txt")).unwrap();
    let at = layers.lines().count() + 1;
    t.put("scripts/layers.txt", &format!("{layers}up open watch 2\n"));
    let two = "fn up() {\n    crate::watch::run();\n    super::super::watch::run();\n}\n";
    t.put("src/open/extra.rs", two);
    assert_eq!(t.lint(), (true, String::new()));

    // One more place is refused, naming the line of the list, both numbers and every place.
    t.put(
        "src/open/other.rs",
        "fn new() {\n    crate::watch::run();\n}\n",
    );
    assert_eq!(
        t.lint(),
        layers_not_kept(&format!(
            "scripts/layers.txt:{at}: open watch is listed at 2 places and stands at 3, one of \
             them new: src/open/extra.rs:2 src/open/extra.rs:3 src/open/other.rs:2"
        ))
    );

    // One place fewer is refused until the number is lowered.
    t.git(&["rm", "-qf", "src/open/other.rs"]);
    t.put(
        "src/open/extra.rs",
        "fn up() {\n    crate::watch::run();\n}\n",
    );
    assert_eq!(
        t.lint(),
        layers_not_kept(&format!(
            "scripts/layers.txt:{at}: open watch is listed at 2 places and stands at 1: lower the \
             number"
        ))
    );
    t.put("scripts/layers.txt", &format!("{layers}up open watch 1\n"));
    assert_eq!(t.lint(), (true, String::new()));

    // No place left is refused until the line is taken off.
    t.git(&["rm", "-qf", "src/open/extra.rs"]);
    assert_eq!(
        t.lint(),
        layers_not_kept(&format!(
            "scripts/layers.txt:{at}: the use of open watch is listed and is no longer in the \
             code, or is not of a layer above: take it off"
        ))
    );
    t.put("scripts/layers.txt", &layers);
    assert_eq!(t.lint(), (true, String::new()));
}

#[test]
fn a_chain_of_super_that_reaches_the_crate_is_read_as_a_use_and_a_shorter_one_is_not() {
    let t = Tools::new("layers-super");
    t.checkout();
    // `icu` and `open` are in the lowest layer; `icu` is a file directly under src/, so one
    // `super::` reaches the crate there, and two inside a module written in it. In a folder,
    // `src/open/extra.rs`, two reach it. A shorter chain stays inside and is not read: were
    // these read, they would be uses of `main`, a layer above.
    let below = "fn a() {\n    super::sha256::digest();\n}\nmod inner {\n    fn b() {\n        \
        super::helper();\n        super::super::sha256::digest();\n    }\n}\n\
        use super::{sha256, spelling};\n";
    t.put("src/icu.rs", below);
    t.put(
        "src/open/extra.rs",
        "fn e() {\n    super::other();\n    super::super::sha256::digest();\n}\n",
    );
    assert_eq!(t.lint(), (true, String::new()));

    // The same chains to modules of a layer above. After the inner module's closing `}` one
    // `super::` reaches the crate again, a group is read as one from `crate::`, and what is no
    // module is a use of `main`.
    t.put(
        "src/icu.rs",
        "fn a() {\n    super::watch::run();\n}\nmod inner {\n    fn b() {\n        \
         super::helper();\n        super::super::project::run();\n    }\n}\n\
         fn c() {\n    super::service::run();\n}\nuse super::{sha256, machine};\n\
         fn d() -> i64 {\n    super::now_secs()\n}\n",
    );
    t.put(
        "src/open/extra.rs",
        "fn e() {\n    super::other();\n    super::super::evaluator::run();\n}\n",
    );
    assert_eq!(
        t.lint(),
        layers_not_kept(
            "src/icu.rs:2: icu (base) uses watch (commands), of a layer above its own\n\
             src/icu.rs:7: icu (base) uses project (commands), of a layer above its own\n\
             src/icu.rs:11: icu (base) uses service (commands), of a layer above its own\n\
             src/icu.rs:13: icu (base) uses machine (commands), of a layer above its own\n\
             src/icu.rs:15: icu (base) uses main (commands), of a layer above its own\n\
             src/open/extra.rs:3: open (base) uses evaluator (commands), of a layer above its own"
        )
    );
}

#[test]
fn a_module_in_no_layer_or_twice_a_layer_of_no_module_a_stray_line_or_no_file_fails_the_lint() {
    let t = Tools::new("layers-modules");
    t.checkout();
    let layers = std::fs::read_to_string(t.0.join("scripts/layers.txt")).unwrap();
    t.put(
        "src/invented.rs",
        "fn e() {\n    crate::sha256::digest();\n}\n",
    );
    t.put(
        "src/codesign/extra.rs",
        "fn f() {\n    crate::invented::e();\n}\n",
    );
    let (passed, said) = t.lint();
    assert!(
        !passed && said.contains("src/invented is in no layer of scripts/layers.txt"),
        "{said}"
    );
    // What a module in no layer uses is not judged, nor is a use of it.
    assert!(!said.contains("uses sha256"), "{said}");
    let placed = layers.replacen("layer base: ", "layer base: invented ", 1);
    t.put("scripts/layers.txt", &placed);
    assert_eq!(t.lint(), (true, String::new()));

    t.git(&["rm", "-qf", "src/invented.rs", "src/codesign/extra.rs"]);
    let (passed, said) = t.lint();
    assert!(
        !passed && said.contains("invented is in a layer and is no module under src/"),
        "{said}"
    );

    // A module has one place.
    let twice = layers.replacen("layer base: ", "layer base: open ", 1);
    t.put("scripts/layers.txt", &twice);
    let (passed, said) = t.lint();
    assert!(
        !passed && said.contains("open is named in a layer twice"),
        "{said}"
    );

    // A listed use carries the number of places it stands at, one or more.
    let at = layers.lines().count() + 1;
    for stray in ["uses open watch 1", "up open watch", "up open watch 0"] {
        t.put("scripts/layers.txt", &format!("{layers}{stray}\n"));
        assert_eq!(
            t.lint(),
            layers_not_kept(&format!(
                "scripts/layers.txt:{at}: neither a layer nor a listed use: {stray}"
            ))
        );
    }

    // A file that is not there fails, and is not taken for nothing to check.
    t.git(&["rm", "-qf", "scripts/layers.txt"]);
    let (passed, said) = t.lint();
    assert!(
        !passed && said.contains("could not read scripts/layers.txt or the sources"),
        "{said}"
    );
}

#[test]
fn two_changes_that_each_add_a_line_to_the_changelog_merge_with_both_lines_and_no_conflict() {
    let t = Tools::new("changelog-union");
    let git = |args: &[&str]| {
        let invented = [
            "-c",
            "user.name=invented",
            "-c",
            "user.email=invented@example.invalid",
        ];
        t.git(&[&invented[..], &["-c", "commit.gpgsign=false"], args].concat());
    };
    // Every entry goes to the top of its heading, so two changes add a line at the same place.
    let changelog = |new: &str| {
        format!("# Changelog\n\n## Unreleased\n\n### Fixed\n\n{new}- An older entry.\n")
    };
    git(&["init", "-q", "-b", "main"]);
    let attributes = std::fs::read_to_string(Path::new(ROOT).join(".gitattributes")).unwrap();
    t.put(".gitattributes", &attributes);
    t.put("CHANGELOG.md", &changelog(""));
    git(&["commit", "-qm", "the start"]);
    for (branch, entry) in [
        ("one", "- The first new entry.\n"),
        ("two", "- The second.\n"),
    ] {
        git(&["checkout", "-q", "-b", branch, "main"]);
        t.put("CHANGELOG.md", &changelog(entry));
        git(&["commit", "-qm", branch]);
    }

    // `Tools::git` fails the test when git does, as it does on a conflict.
    git(&["merge", "-q", "--no-edit", "one"]);
    let merged = std::fs::read_to_string(t.0.join("CHANGELOG.md")).unwrap();
    for line in [
        "- The first new entry.",
        "- The second.",
        "- An older entry.",
    ] {
        assert_eq!(merged.matches(line).count(), 1, "{merged}");
    }
    assert_eq!(
        merged.lines().count(),
        changelog("").lines().count() + 2,
        "{merged}"
    );
}

/// The arguments scripts/test-half.sh prints for each share of `of`, in the real tree.
fn shares(of: usize) -> Vec<Vec<String>> {
    (1..=of)
        .map(|share| {
            let out = Command::new(Path::new(ROOT).join("scripts/test-half.sh"))
                .arg(format!("{share}/{of}"))
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout)
                .unwrap()
                .lines()
                .map(str::to_string)
                .collect()
        })
        .collect()
}

/// Cargo's test targets for the default workspace members, as the arguments that run them.
fn every_test_binary() -> Vec<String> {
    let out = Command::new(env!("CARGO"))
        .current_dir(ROOT)
        .args([
            "metadata",
            "--no-deps",
            "--offline",
            "--format-version",
            "1",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let metadata: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let default_members = metadata["workspace_default_members"].as_array().unwrap();
    let targets = metadata["packages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|package| default_members.contains(&package["id"]))
        .flat_map(|package| package["targets"].as_array().unwrap());

    let mut all = Vec::new();
    for target in targets {
        let name = target["name"].as_str().unwrap();
        let kinds = &target["kind"];
        let kind = match kinds.as_array().unwrap().as_slice() {
            [kind] => kind.as_str().unwrap(),
            _ => "",
        };
        let tested = target["test"].as_bool().unwrap();
        match kind {
            "custom-build" => (),
            "bin" if tested => all.push("--bins".to_string()),
            "test" if tested => all.push(format!("--test {name}")),
            _ if tested || target["doctest"].as_bool().unwrap() => {
                panic!("the test shares cannot run Cargo target {name} of kind {kinds}");
            }
            _ => (),
        }
    }
    all.sort();
    all.dedup();
    all
}

#[test]
fn the_halves_and_the_thirds_of_the_tests_each_hold_every_test_binary_exactly_once() {
    // The check on GitHub runs `./check tests 1/2` and `./check tests 2/2` side by side in
    // place of `cargo test`: a binary in no share would never run there.
    let expected = every_test_binary();
    for of in [2, 3] {
        let mut seen: Vec<String> = shares(of).concat();
        seen.sort();
        assert_eq!(seen, expected, "{of} shares");
    }
}

#[test]
fn the_two_halves_of_the_check_take_about_the_same_time_by_the_recorded_seconds() {
    let times = std::fs::read_to_string(Path::new(ROOT).join("scripts/test-times.txt")).unwrap();
    let seconds = |argument: &str| -> u64 {
        let target = argument.strip_prefix("--test ").unwrap_or(argument);
        times
            .lines()
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| line.split_once(' '))
            .find(|(_, name)| *name == target)
            .map_or(1, |(seconds, _)| seconds.parse().unwrap())
    };
    let totals: Vec<u64> = shares(2)
        .iter()
        .map(|share| share.iter().map(|argument| seconds(argument)).sum())
        .collect();
    let (light, heavy) = (totals.iter().min().unwrap(), totals.iter().max().unwrap());
    assert!(
        heavy * 10 <= light * 11,
        "the halves take {totals:?} seconds"
    );
}

/// A temporary checkout of only scripts/test-half.sh, with `weights` as its times file (none
/// when `None`) and an empty `tests/<name>.rs` for each of `files`.
fn dealing(tag: &str, weights: Option<&str>, files: &[&str]) -> Tools {
    let t = Tools::new(tag);
    t.git(&["init", "-q"]);
    let script = std::fs::read_to_string(Path::new(ROOT).join("scripts/test-half.sh")).unwrap();
    t.put("scripts/test-half.sh", &script);
    if let Some(weights) = weights {
        t.put("scripts/test-times.txt", weights);
    }
    for file in files {
        t.put(&format!("tests/{file}.rs"), "");
    }
    t
}

/// Share `share` of `of`: what the script prints, one argument to a line.
fn share_of(t: &Tools, share: &str) -> Vec<String> {
    let out = t.run("scripts/test-half.sh", &[share]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect()
}

#[test]
fn one_binary_heavier_than_all_the_others_together_stands_alone_in_its_share() {
    let t = dealing(
        "deal-alone",
        Some("50 zulu\n# a comment\n\n3 alpha\n2 bravo\n"),
        &["alpha", "bravo", "zulu"],
    );
    assert_eq!(share_of(&t, "1/2"), ["--test zulu"]);
    assert_eq!(
        share_of(&t, "2/2"),
        ["--test alpha", "--test bravo", "--bins"]
    );
}

#[test]
fn binaries_with_no_line_are_spread_over_the_shares_and_not_all_put_in_one() {
    let t = dealing(
        "deal-unlisted",
        Some("# nothing is listed\n"),
        &["a", "b", "c", "d"],
    );
    // Five binaries of one second each, `--bins` among them: the four files go two and two.
    for share in ["1/2", "2/2"] {
        let files = share_of(&t, share)
            .iter()
            .filter(|argument| argument.starts_with("--test "))
            .count();
        assert_eq!(files, 2, "{share}");
    }
}

#[test]
fn a_share_is_printed_in_name_order_with_the_unit_tests_last() {
    // Dealt heaviest first, but printed by name: the order of dealing is not the order of the
    // output.
    let t = dealing(
        "deal-order",
        Some("9 --bins\n8 delta\n7 alpha\n6 charlie\n5 bravo\n"),
        &["alpha", "bravo", "charlie", "delta"],
    );
    assert_eq!(
        share_of(&t, "1/1"),
        [
            "--test alpha",
            "--test bravo",
            "--test charlie",
            "--test delta",
            "--bins"
        ]
    );
}

#[test]
fn a_times_file_that_is_wrong_or_missing_fails_naming_it_and_prints_no_argument() {
    let cases: [(&str, Option<&str>, &str); 7] = [
        (
            "gone",
            Some("4 alpha\n9 vanished\n"),
            "scripts/test-times.txt:2: ",
        ),
        (
            "twice",
            Some("# one\n4 alpha\n\n5 alpha\n"),
            "scripts/test-times.txt:4: ",
        ),
        (
            "third",
            Some("4 alpha extra\n"),
            "scripts/test-times.txt:1: ",
        ),
        ("zero", Some("0 alpha\n"), "scripts/test-times.txt:1: "),
        (
            "word",
            Some("4 alpha\nslow alpha\n"),
            "scripts/test-times.txt:2: ",
        ),
        ("single", Some("alpha\n"), "scripts/test-times.txt:1: "),
        ("missing", None, "scripts/test-times.txt"),
    ];
    for (tag, weights, said) in cases {
        let t = dealing(&format!("deal-{tag}"), weights, &["alpha", "bravo"]);
        let out = t.run("scripts/test-half.sh", &["1/2"]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{tag}: {stderr}");
        assert!(out.stdout.is_empty(), "{tag}: {:?}", out.stdout);
        assert!(stderr.starts_with(said), "{tag}: {stderr}");
    }
}
