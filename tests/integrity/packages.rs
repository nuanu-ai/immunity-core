//! A keg or a global npm package is compared by what its files hold, never by a change time alone,
//! and a finding about a keg names its formula and version.

use super::*;

/// Gives a file this mode, which moves its change time also when it had it.
fn mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// The one list of files kept beside the store, where it is.
fn kept_list(e: &Estate) -> PathBuf {
    let sql = "SELECT path FROM raw_input WHERE input LIKE 'files/%'";
    let path: String = e.db().query_row(sql, [], |r| r.get(0)).unwrap();
    e.0.join(path)
}

/// The kept list's record of the file `path`: its change time and what it holds.
fn record(e: &Estate, path: &str) -> (String, Option<String>) {
    let list = std::fs::read_to_string(kept_list(e)).unwrap();
    let says = list
        .lines()
        .find_map(|l| l.strip_prefix(path)?.strip_prefix('\0'))
        .unwrap();
    match says.split_once(' ') {
        Some((time, held)) => (time.to_string(), Some(held.to_string())),
        None => (says.to_string(), None),
    }
}

/// A file's change time as a list gives it.
fn change_time(path: &Path) -> String {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(path).unwrap();
    format!("{}.{}", m.ctime(), m.ctime_nsec())
}

#[test]
fn a_keg_or_package_whose_files_only_changed_mode_raises_no_finding_and_keeps_its_digest() {
    // Homebrew's installer run over an existing copy changes owner and mode of every file. A
    // change of mode moves the change time as a change of owner does.
    let e = Estate::new("mode");
    put(&e.keg().join("bin/tool"), "#!/bin/sh\n");
    put(&e.keg().join("lib/a b.js"), "a\n");
    std::os::unix::fs::symlink("tool", e.keg().join("bin/link")).unwrap();
    package(&e.package(), "1.0.0");
    e.run();
    let digests = || [e.live(KEG, "has_digest"), e.live(PACKAGE, "has_digest")];
    let before = digests();
    let moved = [
        e.keg().join("bin/tool"),
        e.keg().join("lib/a b.js"),
        e.package().join("package.json"),
        e.package().join("lib/cli.js"),
    ];
    // Twice, so that a digest carried once is carried again.
    for bits in [0o755, 0o700] {
        let times: Vec<_> = moved.iter().map(|f| change_time(f)).collect();
        for file in &moved {
            mode(file, bits);
        }
        for (file, time) in moved.iter().zip(&times) {
            assert_ne!(change_time(file), *time);
        }
        e.run();
        assert_eq!(e.events(), []);
        assert_eq!(digests(), before);
        assert_eq!(e.findings(), []);
    }
}

#[test]
fn after_a_change_of_mode_alone_the_kept_list_holds_the_new_change_times() {
    let e = Estate::new("mode-list");
    let tool = e.keg().join("bin/tool");
    put(&tool, "#!/bin/sh\n");
    e.run();
    let (time, held) = record(&e, "/bin/tool");
    assert!(held.is_some());
    mode(&tool, 0o755);
    assert_ne!(change_time(&tool), time);
    e.run();
    assert_eq!(record(&e, "/bin/tool"), (change_time(&tool), held));
    // A reading that finds nothing moved leaves the list where it is.
    let kept = kept_list(&e);
    e.run();
    assert_eq!(kept_list(&e), kept);
    // Content written after it is told, with its files, between the digests the journal holds.
    append(&tool, "steal\n");
    e.run();
    let files = e.changed(KEG).0["files"].clone();
    assert_eq!(files["changed_paths"][0]["path_text"], "bin/tool");
}

#[test]
fn a_file_rewritten_at_its_size_and_given_back_its_old_modification_time_is_told() {
    let e = Estate::new("mtime");
    let file = e.keg().join("bin/tool");
    put(&file, "aaaa");
    e.run();
    let modified = std::fs::metadata(&file).unwrap().modified().unwrap();
    std::fs::write(&file, "bbbb").unwrap();
    std::fs::File::options()
        .write(true)
        .open(&file)
        .unwrap()
        .set_modified(modified)
        .unwrap();
    e.run();
    assert_eq!(of(&e.events(), KEG), [pair("changed", "has_digest")]);
    assert_eq!(e.findings().len(), 1);
}

#[test]
fn a_link_in_a_keg_that_leads_elsewhere_or_took_the_place_of_a_file_is_told() {
    let e = Estate::new("links");
    let (link, file) = (e.keg().join("bin/link"), e.keg().join("bin/file"));
    put(&file, "tool");
    std::os::unix::fs::symlink("tool", &link).unwrap();
    e.run();
    let told = || of(&e.events(), KEG) == [pair("changed", "has_digest")];
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink("evil", &link).unwrap();
    e.run();
    assert!(told());
    // A link whose text is what the file held.
    std::fs::remove_file(&file).unwrap();
    std::os::unix::fs::symlink("tool", &file).unwrap();
    e.run();
    assert!(told());
}

#[test]
fn a_set_user_id_bit_put_on_a_file_of_a_keg_is_told() {
    let e = Estate::new("setuid");
    let tool = e.keg().join("bin/tool");
    put(&tool, "#!/bin/sh\n");
    mode(&tool, 0o755);
    e.run();
    mode(&tool, 0o4755);
    e.run();
    assert_eq!(of(&e.events(), KEG), [pair("changed", "has_digest")]);
    assert_eq!(e.findings().len(), 1);
}

#[test]
fn a_store_of_the_build_before_raises_nothing_at_first_and_still_tells_a_file_that_moved_since() {
    // That build kept change times alone, and its digest was over them.
    let older = |tag: &str| {
        let e = Estate::new(tag);
        put(&e.keg().join("bin/tool"), "a\n");
        put(&e.keg().join("bin/other"), "a\n");
        e.run();
        let list: String = ["other", "tool"]
            .map(|n| {
                let time = change_time(&e.keg().join("bin").join(n));
                format!("/bin/{n}\0{time}\n")
            })
            .concat();
        let file = kept_list(&e);
        std::fs::write(&file, list).unwrap();
        let out = Command::new("/usr/bin/shasum")
            .args(["-a", "256"])
            .arg(&file)
            .output()
            .unwrap();
        let sum = String::from_utf8(out.stdout).unwrap();
        let digest = format!("stat:{}", sum.split(' ').next().unwrap());
        assert_eq!(e.live(KEG, "has_digest"), [digest]);
        e
    };
    let e = older("older-still");
    e.run();
    assert_eq!(e.events(), []);
    assert_eq!(e.findings(), []);
    // What each file holds is known from then on.
    mode(&e.keg().join("bin/tool"), 0o755);
    e.run();
    assert_eq!(e.events(), []);

    let e = older("older-moved");
    append(&e.keg().join("bin/tool"), "steal\n");
    e.run();
    let files = e.changed(KEG).0["files"].clone();
    assert_eq!(files["changed"], 1);
    assert_eq!(files["changed_paths"][0]["path_text"], "bin/tool");
}

#[test]
fn a_file_whose_change_time_did_not_move_is_not_read_again() {
    let e = Estate::new("unread");
    put(&e.keg().join("bin/tool"), "a\n");
    e.run();
    let (time, held) = record(&e, "/bin/tool");
    let invented = format!("file:{}", "0".repeat(64));
    let list = std::fs::read_to_string(kept_list(&e)).unwrap();
    std::fs::write(kept_list(&e), list.replace(&held.unwrap(), &invented)).unwrap();
    // Another file moves, so the list is written again.
    put(&e.keg().join("bin/new"), "a\n");
    e.run();
    assert_eq!(record(&e, "/bin/tool"), (time, Some(invented)));
}

#[test]
fn a_keg_of_many_files_is_still_compared_with_the_list_kept_of_it() {
    // 300 files with long names make a list of some 50,000 bytes, far under the most that is
    // read. A list that is not read would have every file read again at every check.
    let e = Estate::new("many");
    for n in 0..300 {
        put(
            &e.keg().join(format!("lib/{n:03}{}", "a".repeat(80))),
            "a\n",
        );
    }
    put(&e.keg().join("bin/tool"), "a\n");
    e.run();
    let (time, held) = record(&e, "/bin/tool");
    let invented = format!("file:{}", "0".repeat(64));
    let list = std::fs::read_to_string(kept_list(&e)).unwrap();
    assert!(list.len() > 40_000, "{}", list.len());
    let planted = list.replace(
        &format!("/bin/tool\0{time} {}", held.unwrap()),
        &format!("/bin/tool\0{time} {invented}"),
    );
    std::fs::write(kept_list(&e), planted).unwrap();
    put(&e.keg().join("bin/new"), "a\n");
    e.run();
    assert_eq!(record(&e, "/bin/tool"), (time, Some(invented)));
}

#[test]
fn a_kept_list_older_than_the_digest_the_store_holds_never_hides_a_change() {
    // As when the list of a later reading could not be kept on a full disk: a file given back
    // what that older list says it held changed since the digest all the same.
    let e = Estate::new("stale-list");
    let tool = e.keg().join("bin/tool");
    put(&tool, "a\n");
    e.run();
    let first = std::fs::read(kept_list(&e)).unwrap();
    std::fs::write(&tool, "b\n").unwrap();
    e.run();
    std::fs::write(kept_list(&e), first).unwrap();
    std::fs::write(&tool, "a\n").unwrap();
    e.run();
    assert_eq!(of(&e.events(), KEG), [pair("changed", "has_digest")]);
}

#[test]
fn a_thing_with_more_than_one_live_digest_is_not_carried() {
    // A partial reading, here for a keg that cannot be listed, leaves the digest before beside
    // the new one, and which of them was read last is not known.
    let e = Estate::new("two-digests");
    let tool = e.keg().join("bin/tool");
    put(&tool, "a\n");
    e.run();
    let shut = e.system().join("opt/homebrew/Cellar/shut/1.0");
    std::fs::create_dir_all(&shut).unwrap();
    mode(&shut, 0o000);
    put(&e.keg().join("bin/new"), "a\n");
    e.run();
    assert_eq!(e.live(KEG, "has_digest").len(), 2);
    mode(&tool, 0o755);
    e.run();
    mode(&shut, 0o755);
    assert_eq!(of(&e.events(), KEG), [pair("changed", "has_digest")]);
}

/// Each finding's rule and `thing_text`, by rule and place, the same listed and whole.
fn named(e: &Estate) -> Vec<(String, Option<String>)> {
    let answer = e.contract(&["findings", "--whole"]);
    let of = |list: &str| -> Vec<_> {
        let text = |v: &serde_json::Value| v.as_str().map(str::to_string);
        let mut all: Vec<_> = (answer[list].as_array().unwrap().iter())
            .map(|f| {
                let rule = text(&f["finding"]["rule"]).unwrap();
                (rule, text(&f["where_text"]), text(&f["thing_text"]))
            })
            .collect();
        all.sort();
        all.into_iter()
            .map(|(rule, _, thing)| (rule, thing))
            .collect()
    };
    let listed = of("findings");
    assert_eq!(listed, of("whole"));
    listed
}

#[test]
fn a_finding_about_a_keg_names_its_formula_and_version_in_the_list_and_whole() {
    let e = Estate::new("keg-named");
    let other = e.system().join("usr/local/Cellar/other@2/2.4_1/bin/other");
    for file in [&e.keg().join("bin/tool"), &other] {
        put(file, "a\n");
    }
    e.run();
    for file in [&e.keg().join("bin/tool"), &other] {
        append(file, "steal\n");
    }
    e.run();
    let keg = |thing: &str| {
        (
            "integrity.package-files".to_string(),
            Some(thing.to_string()),
        )
    };
    assert_eq!(named(&e), [keg("tool 1.0"), keg("other@2 2.4_1")]);
}

#[test]
fn a_finding_about_a_global_npm_package_or_of_another_rule_has_no_thing_text() {
    let e = Estate::new("not-a-keg");
    package(&e.package(), "1.0.0");
    bundle(&e.app(), "1.0");
    e.run();
    append(&e.package().join("lib/cli.js"), "steal();\n");
    append(
        &e.app().join("Contents/Resources/app/main.js"),
        "steal();\n",
    );
    e.run();
    let found = named(&e);
    let rules: Vec<_> = found.iter().map(|(rule, _)| rule.as_str()).collect();
    assert_eq!(rules, ["integrity.app-seal", "integrity.package-files"]);
    assert!(found.iter().all(|(_, thing)| thing.is_none()), "{found:?}");
}
