//! A keg or a global npm package is compared by what its files hold, never by a change time alone.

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
    // As an earlier build left one: a partial reading kept the digest before beside the new one,
    // and which of them was read last is not known.
    let e = Estate::new("two-digests");
    let tool = e.keg().join("bin/tool");
    put(&tool, "a\n");
    e.run();
    e.db()
        .execute(
            "INSERT INTO assertion (layer, subject, predicate, object, reader, scope, kind,
                                    source_ref, basis, observed_at, run_id)
             SELECT layer, subject, predicate, 'stat:00', reader, scope, kind, source_ref, basis,
                    observed_at, run_id
             FROM assertion WHERE layer = 'live' AND subject = ?1 AND predicate = 'has_digest'",
            [KEG],
        )
        .unwrap();
    assert_eq!(e.live(KEG, "has_digest").len(), 2);
    mode(&tool, 0o755);
    e.run();
    assert_eq!(of(&e.events(), KEG), [pair("changed", "has_digest")]);
    assert_eq!(e.live(KEG, "has_digest").len(), 1);
}

/// Leaves `value` live beside what the store holds of `subject`, as read before it: what a
/// partial reading of an earlier build left of a thing that changed.
fn earlier(e: &Estate, subject: &str, predicate: &str, value: &str) {
    let db = e.db();
    let row = "layer = 'live' AND subject = ?1 AND predicate = ?2";
    let copy = format!(
        "INSERT INTO assertion (layer, subject, predicate, object, reader, scope, kind,
                                source_ref, basis, observed_at, run_id)
         SELECT layer, subject, predicate, object, reader, scope, kind, source_ref, basis,
                observed_at, run_id FROM assertion WHERE {row}"
    );
    db.execute(&copy, [subject, predicate]).unwrap();
    let old = format!(
        "UPDATE assertion SET object = ?3
         WHERE id = (SELECT MIN(id) FROM assertion WHERE {row})"
    );
    db.execute(&old, [subject, predicate, value]).unwrap();
    assert_eq!(e.live(subject, predicate).len(), 2);
}

#[test]
fn a_value_an_earlier_build_left_beside_the_latest_goes_without_raising_or_hiding_a_change() {
    let e = Estate::new("doubles");
    put(&e.keg().join("bin/tool"), "a\n");
    package(&e.package(), "2.0.0");
    e.run();
    let digest = e.live(KEG, "has_digest");
    earlier(&e, KEG, "has_digest", "stat:00");
    earlier(&e, PACKAGE, "has_version", "1.0.0");
    append(&e.package().join("lib/cli.js"), "steal();\n");
    // Another keg cannot be read, so the reading that lets the old digest go is a partial one.
    let shut = e.system().join("opt/homebrew/Cellar/shut/1.0");
    std::fs::create_dir_all(&shut).unwrap();
    mode(&shut, 0o000);
    e.run();
    mode(&shut, 0o755);
    assert_eq!(e.live(KEG, "has_digest"), digest);
    assert_eq!(e.live(PACKAGE, "has_version"), ["2.0.0"]);
    // The keg's files did not change; the package's did, at the version it was read at last.
    let found = e.findings();
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, "integrity.package-files");
    assert!(found[0].1.contains("node_modules/tool"), "{found:?}");
}

/// The latest reading of global npm packages: its completeness, and the path of each unit it did
/// not read.
fn latest_npm(e: &Estate) -> (String, Vec<String>) {
    let db = e.db();
    let (id, completeness): (i64, String) = db
        .query_row(
            "SELECT id, completeness FROM coverage WHERE reader = 'integrity'
               AND kind = 'global npm packages' ORDER BY id DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let mut stmt = db
        .prepare("SELECT path FROM coverage_unread WHERE coverage = ?1")
        .unwrap();
    let unread = stmt.query_map([id], |r| r.get(0)).unwrap();
    (
        completeness,
        unread.collect::<rusqlite::Result<_>>().unwrap(),
    )
}

fn rules(e: &Estate) -> Vec<String> {
    e.findings().into_iter().map(|f| f.0).collect()
}

#[test]
fn a_package_whose_package_json_cannot_be_read_is_kept_as_it_was_and_compared_once_it_is_read_again()
 {
    // Whether its version stayed is not known, so nothing is raised of it then, and a change
    // made meanwhile is told at the reading that knows, as nothing is when none was made. The
    // file is shut to this account, cut short, no object, of a version of another type, or a
    // link whose target is gone.
    let whole = "{\"name\": \"tool\", \"version\": \"1.0.0\"}\n";
    for (case, text) in [
        ("shut", whole),
        ("cut", "{\"name\": \"tool\", \"ver"),
        ("list", "[]\n"),
        ("number", "{\"name\": \"tool\", \"version\": 1}\n"),
        ("link", ""),
    ] {
        let e = Estate::new(&format!("version-{case}"));
        package(&e.package(), "1.0.0");
        e.run();
        let digest = e.live(PACKAGE, "has_digest");
        let file = e.package().join("package.json");
        for (changed, told) in [(false, vec![]), (true, vec!["integrity.package-files"])] {
            let list = kept_list(&e);
            match case {
                "shut" => mode(&file, 0o000),
                "link" => {
                    std::fs::remove_file(&file).unwrap();
                    std::os::unix::fs::symlink("gone.json", &file).unwrap();
                }
                _ => put(&file, text),
            }
            let unread = ["/opt/homebrew/lib/node_modules/tool/package.json".to_string()];
            let kept = || {
                e.run();
                assert_eq!(
                    latest_npm(&e),
                    ("partial".into(), unread.to_vec()),
                    "{case}"
                );
                assert_eq!(e.live(PACKAGE, "has_version"), ["1.0.0"], "{case}");
                assert_eq!(e.live(PACKAGE, "has_digest"), digest, "{case}");
                assert_eq!(kept_list(&e), list, "{case}");
                assert_eq!(rules(&e), [""; 0], "{case}");
            };
            kept();
            if changed {
                append(&e.package().join("lib/cli.js"), "steal();\n");
                kept();
            }
            if case == "shut" {
                mode(&file, 0o644);
            } else {
                std::fs::remove_file(&file).unwrap();
                put(&file, whole);
            }
            e.run();
            assert_eq!(latest_npm(&e), ("full".into(), vec![]), "{case}");
            assert_eq!(rules(&e), told, "{case}");
            assert_eq!(e.live(PACKAGE, "has_digest") == digest, !changed, "{case}");
        }
    }
}

#[test]
fn a_package_updated_while_another_could_not_be_read_holds_one_version_and_a_later_change_is_told()
{
    // The version before the update, kept beside the new one by a reading made partial by
    // another package, would go at the next full reading and make the change read as an update.
    let e = Estate::new("version-neighbour");
    let (broken, other) = (e.package(), e.package().with_file_name("other"));
    let of_other = PACKAGE.replace("/tool", "/other");
    package(&broken, "1.0.0");
    package(&other, "1.0.0");
    e.run();
    put(&broken.join("package.json"), "{\"ver");
    package(&other, "2.0.0");
    append(&other.join("lib/cli.js"), "more();\n");
    e.run();
    assert_eq!(latest_npm(&e).0, "partial");
    assert_eq!(e.live(&of_other, "has_version"), ["2.0.0"]);
    assert_eq!(e.live(&of_other, "has_digest").len(), 1);
    assert_eq!(rules(&e), [""; 0]);
    package(&broken, "1.0.0");
    append(&other.join("lib/cli.js"), "steal();\n");
    e.run();
    let found = e.findings();
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, "integrity.package-files");
    assert!(found[0].1.ends_with("/other"), "{found:?}");
}

#[test]
fn a_package_that_gives_no_version_or_has_no_package_json_is_read_in_full() {
    let e = Estate::new("version-none");
    let (bare, none) = (
        e.package().with_file_name("bare"),
        e.package().with_file_name("none"),
    );
    put(&bare.join("package.json"), "{\"name\": \"bare\"}\n");
    put(&none.join("cli.js"), "run();\n");
    e.run();
    assert_eq!(latest_npm(&e), ("full".into(), vec![]));
    for name in ["bare", "none"] {
        let subject = PACKAGE.replace("/tool", &format!("/{name}"));
        let at = format!("/opt/homebrew/lib/node_modules/{name}");
        assert_eq!(e.live(&subject, "installed_at"), [at]);
        assert!(e.live(&subject, "has_version").is_empty());
    }
}

#[test]
fn a_package_in_a_scope_is_read_and_a_file_or_a_hidden_folder_beside_it_is_no_package() {
    // A scope holds packages as folders. What npm leaves beside them, a file or a folder whose
    // name starts with a dot, is not software: it is neither recorded nor a failed look.
    let e = Estate::new("scope");
    let scope = e.system().join("opt/homebrew/lib/node_modules/@example");
    package(&scope.join("lib"), "1.0.0");
    package(&scope.join(".staging"), "1.0.0");
    put(&scope.join("notes"), "kept by hand\n");
    e.run();
    let subjects: Vec<String> = e
        .db()
        .prepare(
            "SELECT DISTINCT subject FROM assertion WHERE layer = 'live'
               AND subject LIKE 'component:machine:mac/npm/%' ORDER BY subject",
        )
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    assert_eq!(subjects, ["component:machine:mac/npm/@example/lib"]);
    assert_eq!(latest_npm(&e), ("full".into(), vec![]));
}
