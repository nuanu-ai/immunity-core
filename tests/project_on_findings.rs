//! Promises of a finding naming its project and saying when that project is gone from this Mac.
//! Every test runs the real `immunity` binary against an invented home folder and system root.

mod common;

use immunity_contract::v1;
use prost::Message;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;

/// An invented home folder, system root, sessions folder and store.
struct Estate(common::Scratch);

impl Estate {
    fn new(tag: &str) -> Estate {
        let scratch = common::Scratch::new(&format!("project-findings-{tag}"));
        for dir in ["home", "system", "empty", "sessions"] {
            std::fs::create_dir_all(scratch.join(dir)).unwrap();
        }
        std::fs::write(
            scratch.join("brew.json"),
            r#"{"formulae": [], "casks": []}"#,
        )
        .unwrap();
        Estate(scratch)
    }

    fn home(&self) -> PathBuf {
        self.0.join("home")
    }

    fn system(&self) -> PathBuf {
        self.0.join("system")
    }

    fn sessions(&self) -> PathBuf {
        self.0.join("sessions")
    }

    fn store(&self) -> PathBuf {
        self.0.join("store.db")
    }

    fn put(&self, path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    /// Writes a Claude Code session file naming `cwds`, so `agent-folders` discovers them.
    fn session(&self, name: &str, cwds: &[&Path]) {
        let mut text = String::from(
            "{\"type\":\"summary\",\"summary\":\"Invented summary\",\
             \"leafUuid\":\"00000000-0000-4000-8000-00000000000a\"}\n",
        );
        for (i, cwd) in cwds.iter().enumerate() {
            text.push_str(&format!(
                "{{\"parentUuid\":null,\"isSidechain\":false,\"userType\":\"external\",\"cwd\":{},\
                 \"sessionId\":\"00000000-0000-4000-8000-000000000001\",\"version\":\"2.0.0\",\
                 \"gitBranch\":\"main\",\"type\":\"user\",\"message\":{{\"role\":\"user\",\
                 \"content\":\"invented request {i}\"}},\"uuid\":\"00000000-0000-4000-8000-00000000000{i}\",\
                 \"timestamp\":\"2026-11-01T10:00:0{i}.000Z\"}}\n",
                Value::from(cwd.to_str().unwrap())
            ));
        }
        self.put(
            &self.sessions().join(format!("-invented/{name}.jsonl")),
            &text,
        );
    }

    fn immunity(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_immunity"))
            .env("HOME", self.home())
            .env("PATH", "/usr/bin:/bin")
            .env("TZ", "UTC")
            .current_dir(&*self.0)
            .args(common::rooted(args, &self.system()))
            .arg("--store")
            .arg(self.store())
            .output()
            .unwrap()
    }

    fn run(&self, osv_npm: Option<&Path>) {
        let (empty, none) = (self.0.join("empty"), self.0.join("none"));
        let npm = osv_npm.unwrap_or(&none);
        let out = Command::new(env!("CARGO_BIN_EXE_immunity"))
            .env("HOME", self.home())
            .env("PATH", "/usr/bin:/bin")
            .env("TZ", "UTC")
            .current_dir(&*self.0)
            .args([
                "run",
                "--dscl",
                common::DSCL,
                "--crontab",
                common::CRONTAB,
                "--security",
                common::SECURITY,
                "--machine-name",
                "mac",
                "--store",
            ])
            .arg(self.store())
            .arg("--system-root")
            .arg(self.system())
            .arg("--brew-input")
            .arg(self.0.join("brew.json"))
            .arg("--osv-crates-input")
            .arg(&none)
            .arg("--osv-npm-input")
            .arg(npm)
            .arg("--osv-pypi-input")
            .arg(&none)
            .arg("--osv-go-input")
            .arg(&none)
            .arg("--tailscale")
            .arg(&none)
            .arg("--threats-input")
            .arg(&none)
            .arg("--checkouts-root")
            .arg(self.home())
            .arg("--sessions-root")
            .arg(self.sessions())
            .arg("--servers-input")
            .arg(&empty)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn json(&self, args: &[&str]) -> Value {
        let mut args = args.to_vec();
        args.push("--json");
        let out = self.immunity(&args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }

    fn proto<M: Message + Default>(&self, args: &[&str]) -> M {
        let mut args = args.to_vec();
        args.push("--proto");
        let out = self.immunity(&args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        M::decode(&out.stdout[..]).unwrap()
    }

    fn text(&self, args: &[&str]) -> String {
        let out = self.immunity(args);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }
}

/// Moves stored UTC-second timestamps back by 2 seconds so the next run falls in a later second.
fn step_back(store: &Path) {
    common::rewrite_journal(
        store,
        "BEGIN;
         UPDATE assertion SET
             observed_at = CASE WHEN observed_at >= 1000000000 THEN observed_at - 2 ELSE observed_at END,
             retracted_at = CASE WHEN retracted_at >= 1000000000 THEN retracted_at - 2 ELSE retracted_at END;
         UPDATE coverage SET observed_at = observed_at - 2 WHERE observed_at >= 1000000000;
         UPDATE journal SET at = at - 2 WHERE at >= 1000000000;
         UPDATE owner_statement SET
             made_at = CASE WHEN made_at >= 1000000000 THEN made_at - 2 ELSE made_at END,
             withdrawn_at = CASE WHEN withdrawn_at >= 1000000000 THEN withdrawn_at - 2 ELSE withdrawn_at END;
         UPDATE threat SET
             first_seen_at = CASE WHEN first_seen_at >= 1000000000 THEN first_seen_at - 2 ELSE first_seen_at END,
             gone_at = CASE WHEN gone_at >= 1000000000 THEN gone_at - 2 ELSE gone_at END;
         UPDATE feed_reading SET at = at - 2 WHERE at >= 1000000000;
         UPDATE advisory SET
             first_seen_at = CASE WHEN first_seen_at >= 1000000000 THEN first_seen_at - 2 ELSE first_seen_at END,
             written_at = CASE WHEN written_at >= 1000000000 THEN written_at - 2 ELSE written_at END,
             gone_at = CASE WHEN gone_at >= 1000000000 THEN gone_at - 2 ELSE gone_at END;
         UPDATE unit_read SET at = at - 2 WHERE at >= 1000000000;
         UPDATE finding SET
             first_seen_at = CASE WHEN first_seen_at >= 1000000000 THEN first_seen_at - 2 ELSE first_seen_at END,
             last_seen_at = CASE WHEN last_seen_at >= 1000000000 THEN last_seen_at - 2 ELSE last_seen_at END,
             answered_at = CASE WHEN answered_at >= 1000000000 THEN answered_at - 2 ELSE answered_at END,
             until_at = CASE WHEN until_at >= 1000000000 THEN until_at - 2 ELSE until_at END;
         UPDATE vulnerability_answer SET
             read_at = CASE WHEN read_at >= 1000000000 THEN read_at - 2 ELSE read_at END,
             since_at = CASE WHEN since_at >= 1000000000 THEN since_at - 2 ELSE since_at END,
             at = CASE WHEN at >= 1000000000 THEN at - 2 ELSE at END;
         UPDATE vulnerability_answer_past SET
             read_at = CASE WHEN read_at >= 1000000000 THEN read_at - 2 ELSE read_at END,
             since_at = CASE WHEN since_at >= 1000000000 THEN since_at - 2 ELSE since_at END,
             at = CASE WHEN at >= 1000000000 THEN at - 2 ELSE at END,
             until_at = CASE WHEN until_at >= 1000000000 THEN until_at - 2 ELSE until_at END;
         UPDATE vulnerability_place SET
             read_at = CASE WHEN read_at >= 1000000000 THEN read_at - 2 ELSE read_at END,
             at = CASE WHEN at >= 1000000000 THEN at - 2 ELSE at END;
         UPDATE verdict SET at = at - 2 WHERE at >= 1000000000;
         COMMIT;",
    );
}

/// An invented OSV npm archive naming one malicious release (`example-pkg` 1.0.0).
fn malicious_npm_zip(dir: &Path) -> PathBuf {
    static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    let bytes = BYTES.get_or_init(|| {
        let scratch = common::Scratch::new("project-findings-npm-zip");
        let record = json!({
            "schema_version": "1.7.3",
            "id": "MAL-2026-90001",
            "published": "2026-10-01T00:00:00Z",
            "modified": "2026-10-01T00:00:00Z",
            "summary": "Invented malicious package example-pkg",
            "affected": [{
                "package": {
                    "name": "example-pkg",
                    "ecosystem": "npm"
                },
                "versions": ["1.0.0"]
            }]
        });
        let src = scratch.join("npm-zip-src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("MAL-2026-90001.json"),
            serde_json::to_vec(&record).unwrap(),
        )
        .unwrap();
        let zip = scratch.join("npm.zip");
        let status = Command::new("/usr/bin/bsdtar")
            .args(["-c", "--format", "zip", "-f"])
            .arg(&zip)
            .arg("-C")
            .arg(&src)
            .arg("MAL-2026-90001.json")
            .status()
            .unwrap();
        assert!(status.success());
        std::fs::read(&zip).unwrap()
    });
    let out = dir.join("npm.zip");
    std::fs::write(&out, bytes).unwrap();
    out
}

fn npm_lock_with_example_pkg() -> String {
    serde_json::to_string_pretty(&json!({
        "name": "invented-app",
        "version": "1.0.0",
        "lockfileVersion": 3,
        "packages": {
            "": { "name": "invented-app", "version": "1.0.0" },
            "node_modules/example-pkg": { "version": "1.0.0" }
        }
    }))
    .unwrap()
}

fn postinstall_package_json() -> &'static str {
    r#"{"name":"invented-app","version":"1.0.0","scripts":{"postinstall":"echo invented"}}"#
}

fn vscode_folder_open_tasks() -> &'static str {
    r#"{"version":"2.0.0","tasks":[{"label":"invented","type":"shell","command":"echo hi","runOptions":{"runOn":"folderOpen"}}]}"#
}

fn find_by_rule<'a>(list: &'a Value, rule: &str) -> &'a Value {
    list["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["finding"]["rule"] == rule)
        .unwrap_or_else(|| panic!("no finding for rule {rule} in {list:#}"))
}

#[test]
fn each_vulnerability_place_names_a_distinct_checkout_that_project_accepts() {
    let e = Estate::new("vulnerability-checkouts");
    let npm = malicious_npm_zip(&e.0);
    let lock = npm_lock_with_example_pkg();
    for (project, file, contents) in [
        ("shop", "package-lock.json", lock.as_str()),
        (
            r"other\tools",
            "package-lock.json",
            r#"{"lockfileVersion":3,"packages":{}}"#,
        ),
        ("unread", "go.sum", "example.org/lib v1.0.0 h1:AAAA=\n"),
    ] {
        let folder = e.home().join(project);
        e.put(&folder.join(".git/HEAD"), "ref: refs/heads/main\n");
        e.put(&folder.join(file), contents);
    }
    e.put(&e.home().join("unread/flake.lock"), "{}");
    e.run(Some(&npm));
    let answer = e.json(&["vulnerability", "MAL-2026-90001"]);
    let places = answer["records"][0]["answers"].as_array().unwrap();
    assert_eq!(places.len(), 3, "{answer:#}");
    for (place, folder) in places.iter().zip([r"other\u{5c}tools", "shop", "unread"]) {
        let id = place["checkout_id_text"].as_str().unwrap();
        assert_eq!(id, format!("checkout:machine:mac/{folder}"));
        let project = e.json(&["project", id]);
        assert_eq!(project["presence"], "held");
        assert_eq!(project["thing"]["id_text"], id);
        assert_eq!(project["store_id"], answer["store_id"]);
    }
}

#[test]
fn a_hook_a_package_install_script_and_a_lockfile_package_in_one_checkout_name_the_same_project_and_a_shell_profile_names_none()
 {
    let e = Estate::new("same-project");
    let npm = malicious_npm_zip(&e.0);
    let profile = e.home().join(".zshrc");
    e.put(&profile, "export INVENTED=1\n");
    e.run(Some(&npm));

    step_back(&e.store());
    let shop = e.home().join("dev/shop");
    e.put(&shop.join(".git/HEAD"), "ref: refs/heads/main\n");
    e.put(
        &shop.join(".git/hooks/pre-commit"),
        "#!/bin/sh\necho hook\n",
    );
    e.put(&shop.join("package.json"), postinstall_package_json());
    e.put(
        &shop.join("package-lock.json"),
        &npm_lock_with_example_pkg(),
    );
    e.put(&profile, "export INVENTED=2\n");
    e.run(Some(&npm));

    let expected = "checkout:machine:mac/dev/shop";
    let list = e.json(&["findings"]);
    let proto_list: v1::Findings = e.proto(&["findings"]);

    for rule in [
        "watched.git-hook",
        "autorun.package-install",
        "lockfiles.malicious-package",
    ] {
        let listed = find_by_rule(&list, rule);
        let id = listed["finding"]["id"].as_str().unwrap();
        assert_eq!(
            listed["project_text"], expected,
            "listed {rule}: {listed:#}"
        );
        assert!(listed.get("no_longer_found").is_none_or(Value::is_null));
        assert!(listed.get("no_longer_found_at").is_none_or(Value::is_null));

        let whole = e.json(&["finding", id]);
        assert_eq!(whole["project_text"], expected, "whole {rule}: {whole:#}");
        assert!(whole.get("no_longer_found").is_none_or(Value::is_null));
        assert!(whole.get("no_longer_found_at").is_none_or(Value::is_null));

        if rule == "lockfiles.malicious-package" {
            assert_eq!(
                whole["project_text"],
                whole["evidence"]["vulnerable_package"]["project_text"]
            );
        }

        let pl = proto_list
            .findings
            .iter()
            .find(|f| f.finding.as_ref().unwrap().id == id)
            .unwrap();
        assert_eq!(pl.project_text.as_deref(), Some(expected));
        assert_eq!(pl.no_longer_found, None);
        assert_eq!(pl.no_longer_found_at, None);

        let pw: v1::Finding = e.proto(&["finding", id]);
        assert_eq!(pw.project_text.as_deref(), Some(expected));
        assert_eq!(pw.no_longer_found, None);
        assert_eq!(pw.no_longer_found_at, None);
    }

    // The id is the same id `immunity project` takes.
    let project = e.json(&["project", expected]);
    assert_eq!(project["thing"]["id_text"], expected, "{project:#}");
    assert_eq!(project["presence"], "held", "{project:#}");

    // A shell profile lies in no checkout, so `project_text` is absent.
    let shell = find_by_rule(&list, "watched.shell-profile");
    let shell_id = shell["finding"]["id"].as_str().unwrap();
    assert!(
        shell.get("project_text").is_none_or(Value::is_null),
        "{shell:#}"
    );
    let shell_whole = e.json(&["finding", shell_id]);
    assert!(
        shell_whole.get("project_text").is_none_or(Value::is_null),
        "{shell_whole:#}"
    );
}

#[test]
fn a_file_in_a_checkout_inside_another_checkout_names_the_inner_one() {
    let e = Estate::new("nested");
    e.run(None);

    step_back(&e.store());
    let outer = e.home().join("dev/outer");
    let inner = outer.join("sub");
    e.put(&outer.join(".git/HEAD"), "ref: refs/heads/main\n");
    e.put(
        &outer.join(".git/hooks/pre-commit"),
        "#!/bin/sh\necho outer\n",
    );
    e.put(&inner.join(".git/HEAD"), "ref: refs/heads/main\n");
    e.put(
        &inner.join(".git/hooks/pre-commit"),
        "#!/bin/sh\necho inner\n",
    );
    e.put(&inner.join("package.json"), postinstall_package_json());
    // The checkouts walk stops at `.git`, so a session names the inner checkout.
    e.session("s1", &[&inner]);
    e.run(None);

    let list = e.json(&["findings"]);
    let findings = list["findings"].as_array().unwrap();
    let inner_hook = findings
        .iter()
        .find(|f| {
            f["finding"]["rule"] == "watched.git-hook"
                && f["where_text"].as_str().unwrap().contains("dev/outer/sub")
        })
        .unwrap_or_else(|| panic!("no inner hook in {list:#}"));
    let inner_script = find_by_rule(&list, "autorun.package-install");
    let outer_hook = findings
        .iter()
        .find(|f| {
            f["finding"]["rule"] == "watched.git-hook"
                && !f["where_text"].as_str().unwrap().contains("dev/outer/sub")
        })
        .unwrap_or_else(|| panic!("no outer hook in {list:#}"));

    assert_eq!(
        inner_hook["project_text"],
        "checkout:machine:mac/dev/outer/sub"
    );
    assert_eq!(
        inner_script["project_text"],
        "checkout:machine:mac/dev/outer/sub"
    );
    assert_eq!(outer_hook["project_text"], "checkout:machine:mac/dev/outer");

    for (listed, expected) in [
        (inner_hook, "checkout:machine:mac/dev/outer/sub"),
        (inner_script, "checkout:machine:mac/dev/outer/sub"),
        (outer_hook, "checkout:machine:mac/dev/outer"),
    ] {
        let id = listed["finding"]["id"].as_str().unwrap();
        let whole = e.json(&["finding", id]);
        assert_eq!(whole["project_text"], expected, "{whole:#}");
    }
}

#[test]
fn after_a_checkout_is_deleted_and_a_full_check_runs_its_open_findings_stay_open_unchanged_and_say_the_project_is_gone()
 {
    let e = Estate::new("gone-unchanged");
    let npm = malicious_npm_zip(&e.0);
    e.run(Some(&npm));

    step_back(&e.store());
    let shop = e.home().join("dev/shop");
    e.put(&shop.join(".git/HEAD"), "ref: refs/heads/main\n");
    e.put(
        &shop.join(".git/hooks/pre-commit"),
        "#!/bin/sh\necho hook\n",
    );
    e.put(&shop.join("package.json"), postinstall_package_json());
    e.put(&shop.join(".vscode/tasks.json"), vscode_folder_open_tasks());
    e.put(
        &shop.join("package-lock.json"),
        &npm_lock_with_example_pkg(),
    );
    e.run(Some(&npm));

    let before_list = e.json(&["findings"]);
    let before = before_list["findings"].as_array().unwrap();
    assert_eq!(before.len(), 4, "{before_list:#}");
    let mut before_whole = Vec::new();
    for item in before {
        assert_eq!(item["finding"]["state"], "open");
        assert_eq!(item["project_text"], "checkout:machine:mac/dev/shop");
        assert!(item.get("no_longer_found").is_none_or(Value::is_null));
        let id = item["finding"]["id"].as_str().unwrap().to_string();
        let whole = e.json(&["finding", &id]);
        before_whole.push((id, item.clone(), whole));
    }

    step_back(&e.store());
    std::fs::remove_dir_all(&shop).unwrap();
    e.run(Some(&npm));

    let after_list = e.json(&["findings"]);
    let after = after_list["findings"].as_array().unwrap();
    assert_eq!(after.len(), 4, "{after_list:#}");
    let proto_list: v1::Findings = e.proto(&["findings"]);

    for (id, prev_listed, prev_whole) in &before_whole {
        let now_listed = after
            .iter()
            .find(|f| f["finding"]["id"] == id.as_str())
            .unwrap_or_else(|| panic!("finding {id} missing after deletion"));
        let now_whole = e.json(&["finding", id]);

        // State, severity, confidence, urgency and words stay unchanged.
        for field in ["state", "severity", "confidence", "urgent"] {
            assert_eq!(
                now_listed["finding"][field], prev_listed["finding"][field],
                "{id} listed.{field}"
            );
            assert_eq!(
                now_whole["finding"][field], prev_whole["finding"][field],
                "{id} whole.{field}"
            );
        }
        assert_eq!(now_listed["finding"]["state"], "open");
        for field in ["kind_title", "where_text", "project_text"] {
            assert_eq!(now_listed[field], prev_listed[field], "{id} listed.{field}");
        }
        for field in ["title", "meaning", "advice", "where_text", "project_text"] {
            assert_eq!(now_whole[field], prev_whole[field], "{id} whole.{field}");
        }

        // Now says the project is gone, with when the check found it gone.
        assert_eq!(
            now_listed["no_longer_found"], "project_gone",
            "{now_listed:#}"
        );
        assert_eq!(
            now_whole["no_longer_found"], "project_gone",
            "{now_whole:#}"
        );
        let at_listed = now_listed["no_longer_found_at"].as_i64().unwrap();
        let at_whole = now_whole["no_longer_found_at"].as_i64().unwrap();
        assert!(at_listed > 0);
        assert_eq!(at_listed, at_whole);

        // Protobuf carries the exact same enum value and timestamp.
        let pl = proto_list
            .findings
            .iter()
            .find(|f| f.finding.as_ref().unwrap().id == *id)
            .unwrap();
        assert_eq!(
            pl.no_longer_found,
            Some(v1::NoLongerFound::ProjectGone as i32)
        );
        assert_eq!(pl.no_longer_found_at, Some(at_listed));
        let pw: v1::Finding = e.proto(&["finding", id]);
        assert_eq!(
            pw.no_longer_found,
            Some(v1::NoLongerFound::ProjectGone as i32)
        );
        assert_eq!(pw.no_longer_found_at, Some(at_listed));
    }
}

#[test]
fn a_project_deleted_and_made_again_is_not_said_to_be_gone() {
    let e = Estate::new("made-again");
    e.run(None);

    let shop = e.home().join("dev/shop");
    let make_shop = || {
        e.put(&shop.join(".git/HEAD"), "ref: refs/heads/main\n");
        e.put(
            &shop.join(".git/hooks/pre-commit"),
            "#!/bin/sh\necho hook\n",
        );
        e.put(&shop.join("package.json"), postinstall_package_json());
    };

    step_back(&e.store());
    make_shop();
    e.run(None);

    step_back(&e.store());
    std::fs::remove_dir_all(&shop).unwrap();
    e.run(None);
    let gone = e.json(&["findings"]);
    assert_eq!(gone["findings"].as_array().unwrap().len(), 2, "{gone:#}");
    for f in gone["findings"].as_array().unwrap() {
        assert_eq!(f["no_longer_found"], "project_gone", "{f:#}");
    }

    step_back(&e.store());
    make_shop();
    e.run(None);
    let back = e.json(&["findings"]);
    assert_eq!(back["findings"].as_array().unwrap().len(), 2, "{back:#}");
    for f in back["findings"].as_array().unwrap() {
        let id = f["finding"]["id"].as_str().unwrap();
        assert_eq!(f["project_text"], "checkout:machine:mac/dev/shop", "{f:#}");
        assert!(f.get("no_longer_found").is_none_or(Value::is_null), "{f:#}");
        assert!(
            f.get("no_longer_found_at").is_none_or(Value::is_null),
            "{f:#}"
        );
        let whole = e.json(&["finding", id]);
        assert_eq!(
            whole["project_text"], "checkout:machine:mac/dev/shop",
            "{whole:#}"
        );
        assert!(
            whole.get("no_longer_found").is_none_or(Value::is_null),
            "{whole:#}"
        );
        assert!(
            whole.get("no_longer_found_at").is_none_or(Value::is_null),
            "{whole:#}"
        );
    }
}

#[test]
fn a_finding_whose_project_is_there_never_says_it_is_gone_and_text_says_it_only_for_a_gone_project()
{
    let e = Estate::new("present-and-text");
    let profile = e.home().join(".zshrc");
    e.put(&profile, "export INVENTED=1\n");
    e.run(None);

    step_back(&e.store());
    let gone_dir = e.home().join("dev/gone");
    let here_dir = e.home().join("dev/here");
    for dir in [&gone_dir, &here_dir] {
        e.put(&dir.join(".git/HEAD"), "ref: refs/heads/main\n");
        e.put(&dir.join("package.json"), postinstall_package_json());
    }
    e.put(&profile, "export INVENTED=2\n");
    e.run(None);

    step_back(&e.store());
    std::fs::remove_dir_all(&gone_dir).unwrap();
    e.run(None);

    let list = e.json(&["findings"]);
    let findings = list["findings"].as_array().unwrap();
    let gone_f = findings
        .iter()
        .find(|f| f["project_text"] == "checkout:machine:mac/dev/gone")
        .unwrap();
    let here_f = findings
        .iter()
        .find(|f| f["project_text"] == "checkout:machine:mac/dev/here")
        .unwrap();
    let shell_f = find_by_rule(&list, "watched.shell-profile");

    assert_eq!(gone_f["no_longer_found"], "project_gone");
    assert!(here_f.get("no_longer_found").is_none_or(Value::is_null));
    assert!(here_f.get("no_longer_found_at").is_none_or(Value::is_null));
    assert!(shell_f.get("no_longer_found").is_none_or(Value::is_null));

    let list_text = e.text(&["findings"]);
    let line_for = |needle: &str| -> String {
        list_text
            .lines()
            .find(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("no line with {needle} in:\n{list_text}"))
            .to_string()
    };
    let gone_line = line_for("dev/gone");
    let here_line = line_for("dev/here");
    let shell_line = line_for(".zshrc");
    assert!(gone_line.contains("project deleted"), "{gone_line}");
    assert!(!here_line.contains("project deleted"), "{here_line}");
    assert!(!shell_line.contains("project deleted"), "{shell_line}");

    let gone_text = e.text(&["finding", gone_f["finding"]["id"].as_str().unwrap()]);
    assert!(gone_text.contains("~/dev/gone"), "{gone_text}");
    assert!(
        gone_text.contains("\n                deleted, since "),
        "{gone_text}"
    );

    let here_text = e.text(&["finding", here_f["finding"]["id"].as_str().unwrap()]);
    assert!(here_text.contains("~/dev/here"), "{here_text}");
    assert!(!here_text.contains("deleted"), "{here_text}");

    let shell_text = e.text(&["finding", shell_f["finding"]["id"].as_str().unwrap()]);
    assert!(!shell_text.contains("\n  Project"), "{shell_text}");
    assert!(!shell_text.contains("deleted"), "{shell_text}");
}

#[test]
fn a_package_of_an_outer_checkout_names_the_outer_checkout_when_an_inner_checkout_is_named_as_its_ecosystem_and_agrees_with_vulnerable_package()
 {
    let e = Estate::new("ecosystem-named-inner");
    let npm = malicious_npm_zip(&e.0);
    e.run(Some(&npm));

    step_back(&e.store());
    let outer = e.home().join("dev/shop");
    let inner = outer.join("npm");
    e.put(&outer.join(".git/HEAD"), "ref: refs/heads/main\n");
    e.put(
        &outer.join("package-lock.json"),
        &npm_lock_with_example_pkg(),
    );
    e.put(&inner.join(".git/HEAD"), "ref: refs/heads/main\n");
    // The checkouts walk stops at `.git`, so a session names the inner checkout.
    e.session("s1", &[&inner]);
    e.run(Some(&npm));

    let expected = "checkout:machine:mac/dev/shop";
    let inner_project = e.json(&["project", "checkout:machine:mac/dev/shop/npm"]);
    assert_eq!(inner_project["presence"], "held", "{inner_project:#}");

    let list = e.json(&["findings"]);
    let listed = find_by_rule(&list, "lockfiles.malicious-package");
    let id = listed["finding"]["id"].as_str().unwrap();
    assert_eq!(listed["project_text"], expected, "{listed:#}");
    assert!(listed.get("no_longer_found").is_none_or(Value::is_null));
    assert!(listed.get("no_longer_found_at").is_none_or(Value::is_null));

    let whole = e.json(&["finding", id]);
    assert_eq!(whole["project_text"], expected, "{whole:#}");
    assert_eq!(
        whole["project_text"], whole["evidence"]["vulnerable_package"]["project_text"],
        "{whole:#}"
    );
    assert!(whole.get("no_longer_found").is_none_or(Value::is_null));
    assert!(whole.get("no_longer_found_at").is_none_or(Value::is_null));

    let proto_list: v1::Findings = e.proto(&["findings"]);
    let pl = proto_list
        .findings
        .iter()
        .find(|f| f.finding.as_ref().unwrap().id == id)
        .unwrap();
    assert_eq!(pl.project_text.as_deref(), Some(expected));
    assert_eq!(pl.no_longer_found, None);
    assert_eq!(pl.no_longer_found_at, None);

    let pw: v1::Finding = e.proto(&["finding", id]);
    assert_eq!(pw.project_text.as_deref(), Some(expected));
    assert_eq!(pw.no_longer_found, None);
    assert_eq!(pw.no_longer_found_at, None);
}

#[test]
fn deleting_an_inner_checkout_named_as_the_ecosystem_does_not_say_the_outer_package_project_is_gone()
 {
    let e = Estate::new("ecosystem-inner-deleted");
    let npm = malicious_npm_zip(&e.0);
    e.run(Some(&npm));

    step_back(&e.store());
    let outer = e.home().join("dev/shop");
    let inner = outer.join("npm");
    e.put(&outer.join(".git/HEAD"), "ref: refs/heads/main\n");
    e.put(
        &outer.join("package-lock.json"),
        &npm_lock_with_example_pkg(),
    );
    e.put(&inner.join(".git/HEAD"), "ref: refs/heads/main\n");
    e.session("s1", &[&inner]);
    e.run(Some(&npm));

    let inner_before = e.json(&["project", "checkout:machine:mac/dev/shop/npm"]);
    assert_eq!(inner_before["presence"], "held", "{inner_before:#}");

    step_back(&e.store());
    std::fs::remove_dir_all(&inner).unwrap();
    e.run(Some(&npm));

    let inner_after = e.json(&["project", "checkout:machine:mac/dev/shop/npm"]);
    assert_eq!(inner_after["presence"], "gone", "{inner_after:#}");
    let outer_after = e.json(&["project", "checkout:machine:mac/dev/shop"]);
    assert_eq!(outer_after["presence"], "held", "{outer_after:#}");

    let expected = "checkout:machine:mac/dev/shop";
    let list = e.json(&["findings"]);
    let listed = find_by_rule(&list, "lockfiles.malicious-package");
    let id = listed["finding"]["id"].as_str().unwrap();
    assert_eq!(listed["project_text"], expected, "{listed:#}");
    assert!(
        listed.get("no_longer_found").is_none_or(Value::is_null),
        "{listed:#}"
    );
    assert!(
        listed.get("no_longer_found_at").is_none_or(Value::is_null),
        "{listed:#}"
    );

    let whole = e.json(&["finding", id]);
    assert_eq!(whole["project_text"], expected, "{whole:#}");
    assert_eq!(
        whole["project_text"], whole["evidence"]["vulnerable_package"]["project_text"],
        "{whole:#}"
    );
    assert!(
        whole.get("no_longer_found").is_none_or(Value::is_null),
        "{whole:#}"
    );
    assert!(
        whole.get("no_longer_found_at").is_none_or(Value::is_null),
        "{whole:#}"
    );

    let list_text = e.text(&["findings"]);
    assert!(!list_text.contains("project deleted"), "{list_text}");
    let whole_text = e.text(&["finding", id]);
    assert!(!whole_text.contains("deleted"), "{whole_text}");
}
