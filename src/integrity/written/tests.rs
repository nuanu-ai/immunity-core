use super::{Look, Program, Record, Written, pass, resolve, spellings, team};
use crate::integrity::{APP_SUPPORT, BUNDLES, KEGS, Kind, Thing};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// A program by its executable and team.
fn program(executable: &str, team: Option<&str>) -> Program {
    Program {
        executable: executable.to_string(),
        signing_id: None,
        team_id: team.map(str::to_string),
        platform_binary: None,
        codesigning_flags: None,
        signature: true,
    }
}

/// What the pass looks for of a thing at `folder`, asked from `since`.
fn look(folder: &str, since: i64, team: Option<&str>) -> Look {
    Look {
        folders: vec![folder.as_bytes().to_vec()],
        since,
        team: team.map(str::to_string),
    }
}

/// A file created at a path (`None`), or renamed there from inside the folder (`Some(Some)`) or
/// from outside it (`Some(None)`).
fn record(order: u64, program: u32, rename: Option<Option<&str>>) -> Record {
    Record {
        order,
        program,
        rename: rename.map(|r| r.map(|s| s.as_bytes().to_vec())),
    }
}

/// Records at their paths, each path's in the order of the log, as the pass keeps them.
fn records(of: &[(&str, Record)]) -> HashMap<Vec<u8>, Vec<Record>> {
    let mut sorted: Vec<_> = of.iter().collect();
    sorted.sort_by_key(|(_, r)| r.order);
    let mut out: HashMap<Vec<u8>, Vec<Record>> = HashMap::new();
    for (p, r) in sorted {
        let rename = r.rename.clone();
        let r = Record { rename, ..*r };
        out.entry(p.as_bytes().to_vec()).or_default().push(r);
    }
    out
}

fn paths(of: &[&str]) -> Vec<Vec<u8>> {
    of.iter().map(|p| p.as_bytes().to_vec()).collect()
}

/// Each writer as executable, created and moved.
fn writers(w: &Written) -> Vec<(&str, u64, u64)> {
    w.writers
        .iter()
        .map(|w| (w.program.executable.as_str(), w.created, w.moved))
        .collect()
}

#[test]
fn a_file_is_named_by_whoever_made_it_at_its_path_or_its_earlier_path_and_moved_in_or_from_outside_or_no_record()
 {
    let programs = vec![
        program("/usr/bin/p0", None),
        program("/usr/bin/p1", None),
        program("/usr/bin/p2", None),
        program("/usr/bin/p3", None),
    ];
    let records = records(&[
        ("/lib/a.js", record(1, 0, None)),
        // Made at its path before the folder above it was renamed in: no longer the file there.
        ("/pkg/g.js", record(2, 3, None)),
        ("/tmp/b.js", record(3, 1, None)),
        ("/tmp/g.js", record(4, 1, None)),
        ("/pkg", record(5, 2, Some(Some("/tmp")))),
        ("/vendor", record(6, 3, Some(None))),
        // A folder made after anything else: what is in it was not recorded at its path.
        ("/fresh", record(7, 0, None)),
        ("/fresh/f.js", record(8, 1, None)),
    ]);
    let touched = paths(&[
        "/lib/a.js",
        "/pkg/b.js",
        "/pkg/g.js",
        "/vendor/c.js",
        "/lib/d.js",
        "/fresh/e.js",
        "/fresh/f.js",
    ]);
    let w = resolve(&look("/k", 100, None), &records, &programs, &touched);
    assert_eq!(
        writers(&w),
        [
            ("/usr/bin/p1", 3, 0),
            ("/usr/bin/p2", 0, 2),
            ("/usr/bin/p0", 1, 0),
            ("/usr/bin/p3", 0, 1),
        ]
    );
    assert_eq!((w.from_outside, w.no_record, w.since), (1, 2, 100));
    // Each file counts once.
    assert!(w.message(5, 2).is_some());
    // The thing's folder itself renamed into place from outside brings every file with it.
    let whole = self::records(&[("", record(1, 0, Some(None)))]);
    let w = resolve(&look("/k", 100, None), &whole, &programs, &touched[..2]);
    assert_eq!(
        (writers(&w), w.from_outside),
        (vec![("/usr/bin/p0", 0, 2)], 2)
    );
}

#[test]
fn a_record_at_the_old_name_made_after_the_rename_is_not_taken_for_the_file_that_moved() {
    let programs = vec![
        program("/usr/bin/first", None),
        program("/bin/mv", None),
        program("/usr/bin/later", None),
    ];
    let records = records(&[
        ("/tmp/x.py", record(1, 0, None)),
        ("/live/a", record(2, 1, Some(Some("/tmp")))),
        // The staging folder made again: a folder above made after the file, but after the
        // rename too.
        ("/tmp", record(3, 2, None)),
        ("/tmp/x.py", record(4, 2, None)),
        // Only a write after the rename at the old name: nobody is named.
        ("/live/b", record(5, 1, Some(Some("/stage")))),
        ("/stage/y.py", record(6, 2, None)),
        // Renames that lead back to their own old names end, as each takes only what came before.
        ("/d", record(7, 1, Some(Some("/c")))),
        ("/c", record(8, 1, Some(Some("/d")))),
        ("/d/z.py", record(9, 2, None)),
        // A rename is not taken again for the path it leads back to, even in a log no kernel
        // writes, where a folder came from below itself.
        ("/e", record(10, 1, Some(Some("/e/f")))),
    ]);
    let touched = paths(&["/live/a/x.py", "/live/b/y.py", "/c/z.py", "/e/w.py"]);
    let w = resolve(&look("/k", 0, None), &records, &programs, &touched);
    assert_eq!(writers(&w), [("/bin/mv", 0, 4), ("/usr/bin/first", 1, 0)]);
    assert_eq!((w.from_outside, w.no_record), (0, 3));
}

#[test]
fn writers_are_listed_most_files_first_created_and_moved_together() {
    let programs = vec![program("/usr/bin/b", None), program("/usr/bin/a", None)];
    let records = records(&[
        ("/n/1", record(1, 0, None)),
        ("/n/2", record(2, 0, None)),
        ("/m", record(3, 0, Some(Some("/n")))),
        ("/a1", record(4, 1, None)),
        ("/a2", record(5, 1, None)),
        ("/a3", record(6, 1, None)),
    ]);
    let touched = paths(&["/m/1", "/m/2", "/a1", "/a2", "/a3"]);
    let w = resolve(&look("/k", 0, None), &records, &programs, &touched);
    assert_eq!(writers(&w), [("/usr/bin/b", 2, 2), ("/usr/bin/a", 3, 0)]);
}

#[test]
fn a_file_moved_through_more_renames_than_a_compared_file_has_folders_above_it_names_nobody() {
    // `/s0/x.py` made, then `/s0` renamed to `/s1`, `/s1` to `/s2` and so on, `n` times.
    let chain = |n: usize| {
        let mut list = vec![(String::from("/s0/x.py"), record(1, 0, None))];
        for i in 1..=n {
            let from = format!("/s{}", i - 1);
            list.push((format!("/s{i}"), record(i as u64 + 1, 1, Some(Some(&from)))));
        }
        let list: Vec<(&str, Record)> = list
            .iter()
            .map(|(p, r)| {
                (
                    p.as_str(),
                    Record {
                        rename: r.rename.clone(),
                        ..*r
                    },
                )
            })
            .collect();
        let w = resolve(
            &look("/k", 0, None),
            &records(&list),
            &[program("/usr/bin/tool", None), program("/bin/mv", None)],
            &paths(&[&format!("/s{n}/x.py")]),
        );
        let named: Vec<(String, u64, u64)> = (writers(&w).into_iter())
            .map(|(p, c, m)| (p.to_string(), c, m))
            .collect();
        (named, w.no_record)
    };
    let most = crate::integrity::MAX_DEPTH;
    let named = |list: &[(&str, u64, u64)]| {
        (list.iter())
            .map(|(p, c, m)| (p.to_string(), *c, *m))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        chain(most),
        (named(&[("/bin/mv", 0, 1), ("/usr/bin/tool", 1, 0)]), 0)
    );
    assert_eq!(chain(most + 1), (vec![], 1));
    // A folder renamed back and forth five hundred times (well past `MAX_DEPTH`) with sixty-four
    // files in it: each file is followed no further than `MAX_DEPTH`, and the resolution ends.
    let mut list = Vec::new();
    for i in 0..500u64 {
        let (to, from) = if i % 2 == 0 {
            ("/a", "/b")
        } else {
            ("/b", "/a")
        };
        list.push((to, record(i + 1, 0, Some(Some(from)))));
    }
    let files: Vec<String> = (0..64).map(|i| format!("/a/f{i}.py")).collect();
    let files: Vec<&str> = files.iter().map(String::as_str).collect();
    let w = resolve(
        &look("/k", 0, None),
        &records(&list),
        &[program("/bin/mv", None)],
        &paths(&files),
    );
    assert_eq!((writers(&w), w.no_record), (vec![], 64));
}

#[test]
fn a_file_whose_path_followed_back_grows_past_the_longest_the_log_gives_names_nobody() {
    // `/d/x.py`, with `/d` renamed from `/<a>/d`, `/<a>` from `/<b>/<a>` and `/<b>` from
    // `/<c>/<b>`: three hops, each source of two names of `n` bytes, and a record at the path
    // they lead back to.
    let chain = |n: usize| {
        let [a, b, c] = ['a', 'b', 'c'].map(|l| format!("/{}", l.to_string().repeat(n)));
        let last = format!("{c}{b}{a}/d/x.py");
        let (ad, ba, cb) = (format!("{a}/d"), format!("{b}{a}"), format!("{c}{b}"));
        let list = [
            (last.as_str(), record(1, 0, None)),
            (b.as_str(), record(2, 1, Some(Some(&cb)))),
            (a.as_str(), record(3, 1, Some(Some(&ba)))),
            ("/d", record(4, 1, Some(Some(&ad)))),
        ];
        let w = resolve(
            &look("/k", 0, None),
            &records(&list),
            &[program("/usr/bin/tool", None), program("/bin/mv", None)],
            &paths(&["/d/x.py"]),
        );
        (writers(&w).len(), w.no_record)
    };
    // Sources of 802 bytes, each a path the log can give, lead back to one of 1,210.
    assert_eq!(chain(400), (0, 1));
    assert_eq!(chain(10), (2, 0));
}

#[test]
fn a_folder_above_the_things_folder_swapped_after_its_files_were_made_brings_them_from_outside() {
    let dir = crate::common::Scratch::new("written-swap");
    let since = now() - 3_600;
    let lines = [
        line(
            "create",
            "/usr/bin/tool",
            "/x/cellar/keg/lib/a.js",
            None,
            since,
        ),
        line(
            "rename",
            "/bin/mv",
            "/x/cellar",
            Some("/x/cellar.new"),
            since + 2,
        ),
        line(
            "create",
            "/usr/bin/tool",
            "/x/cellar/keg/lib/b.js",
            None,
            since + 3,
        ),
        // Folders named like the one above and like the thing's, neither above the thing's
        // folder, renamed after every file was made: they bring nothing.
        line("rename", "/bin/mv", "/x/cell", Some("/x/other"), since + 4),
        line(
            "rename",
            "/bin/mv",
            "/x/cellar/keg2",
            Some("/x/other2"),
            since + 5,
        ),
    ];
    std::fs::write(dir.join(LOG), lines.concat()).unwrap();
    let (files, _) = crate::events::list(&dir).unwrap();
    let looks = [Some(look("/x/cellar/keg", since, None))];
    let held = pass(&looks, &files, super::HELD).unwrap();
    let w = resolve(
        looks[0].as_ref().unwrap(),
        &held.records[0],
        &held.programs,
        &paths(&["/lib/a.js", "/lib/b.js"]),
    );
    assert_eq!(writers(&w), [("/bin/mv", 0, 1), ("/usr/bin/tool", 1, 0)]);
    assert_eq!((w.from_outside, w.no_record), (1, 0));
}

#[test]
fn whether_a_writer_is_of_the_applications_team_is_said_only_of_a_line_that_kept_the_signer() {
    let dir = crate::common::Scratch::new("written-signer");
    let since = now() - 3_600;
    let bare = line("create", "/usr/bin/bare", "/x/app/a.js", None, since)
        .replace(r#","signing_id":"com.example.tool","team_id":null"#, "");
    let lines = [
        bare,
        line("create", "/usr/bin/kept", "/x/app/b.js", None, since),
    ];
    std::fs::write(dir.join(LOG), lines.concat()).unwrap();
    let (files, _) = crate::events::list(&dir).unwrap();
    let looks = [Some(look("/x/app", since, Some("ABCDE12345")))];
    let held = pass(&looks, &files, super::HELD).unwrap();
    let w = resolve(
        looks[0].as_ref().unwrap(),
        &held.records[0],
        &held.programs,
        &paths(&["/a.js", "/b.js"]),
    );
    let said: Vec<_> = (w.writers.iter())
        .map(|w| (w.program.executable.as_str(), w.application_team))
        .collect();
    assert_eq!(
        said,
        [("/usr/bin/bare", None), ("/usr/bin/kept", Some(false))]
    );
}

/// A line of the log as the root side's filter writes a file event, at `at`.
fn line(kind: &str, program: &str, path: &str, from: Option<&str>, at: i64) -> String {
    let source = from
        .map(|s| format!(r#","source":"{s}""#))
        .unwrap_or_default();
    format!(
        r#"{{"schema_version":1,"seq_num":1,"time":"{}","process":{{"executable":{{"path":"{program}"}},"signing_id":"com.example.tool","team_id":null}},"event":{{"{kind}":{{"destination":"{path}"{source}}}}}}}"#,
        crate::figures::iso(at)
    ) + "\n"
}

const LOG: &str = "exec-20261004T000013-20261004T000000.jsonl";

fn now() -> i64 {
    crate::figures::now_secs()
}

#[test]
fn files_of_the_same_names_staged_twice_under_one_name_and_moved_to_two_folders_each_name_who_created_them()
 {
    let dir = crate::common::Scratch::new("written-staged");
    let since = now() - 3_600;
    let lines = [
        line("create", "/usr/bin/first", "/x/app/tmp/x.py", None, since),
        line(
            "rename",
            "/bin/mv",
            "/x/app/a",
            Some("/x/app/tmp"),
            since + 1,
        ),
        line(
            "create",
            "/usr/bin/second",
            "/x/app/tmp/x.py",
            None,
            since + 2,
        ),
        line(
            "rename",
            "/bin/mv",
            "/x/app/b",
            Some("/x/app/tmp"),
            since + 3,
        ),
    ];
    std::fs::write(dir.join(LOG), lines.concat()).unwrap();
    let (files, _) = crate::events::list(&dir).unwrap();
    let looks = [Some(look("/x/app", since, None))];
    let held = pass(&looks, &files, super::HELD).unwrap();
    let w = resolve(
        looks[0].as_ref().unwrap(),
        &held.records[0],
        &held.programs,
        &paths(&["/a/x.py", "/b/x.py"]),
    );
    assert_eq!(
        writers(&w),
        [
            ("/bin/mv", 0, 2),
            ("/usr/bin/first", 1, 0),
            ("/usr/bin/second", 1, 0),
        ]
    );
    assert_eq!((w.from_outside, w.no_record), (0, 0));
}

#[test]
fn a_record_outside_the_folder_in_a_sibling_named_alike_or_before_the_time_asked_names_nobody() {
    let dir = crate::common::Scratch::new("written-outside");
    let since = now() - 3_600;
    let lines = [
        r#"{"schema_version":1,"event":{"fork":{}}}"#.to_string() + "\n",
        "not json\n".to_string(),
        line(
            "create",
            "/usr/bin/early",
            "/x/keg/lib/a.js",
            None,
            since - 10,
        ),
        line(
            "create",
            "/usr/bin/sibling",
            "/x/keg2/lib/a.js",
            None,
            since + 1,
        ),
        line("create", "/usr/bin/outside", "/x/lib/a.js", None, since + 2),
        line(
            "create",
            "/usr/bin/tool",
            "/x/keg/lib/b.js",
            None,
            since + 3,
        ),
        line(
            "rename",
            "/bin/mv",
            "/x/keg/vendor",
            Some("/x/keg2/vendor"),
            since + 4,
        ),
        // Made after the folder above it came in: it is the file there now.
        line(
            "create",
            "/usr/bin/tool",
            "/x/keg/vendor/w.js",
            None,
            since + 4,
        ),
    ];
    std::fs::write(dir.join(LOG), lines.concat()).unwrap();
    // A file last written before the time asked is not read, whatever it holds.
    let old = dir.join("exec-20261003T000013-20261003T000000.jsonl");
    std::fs::write(
        &old,
        line("create", "/usr/bin/old", "/x/keg/lib/c.js", None, since + 5),
    )
    .unwrap();
    let back = std::time::UNIX_EPOCH + std::time::Duration::from_secs((since - 100) as u64);
    std::fs::File::options()
        .write(true)
        .open(&old)
        .unwrap()
        .set_modified(back)
        .unwrap();
    let (files, _) = crate::events::list(&dir).unwrap();
    let looks = [Some(look("/x/keg", since, None))];
    let held = pass(&looks, &files, super::HELD).unwrap();
    assert_eq!(held.log_from, Some(since - 10));
    let touched = paths(&[
        "/lib/a.js",
        "/lib/b.js",
        "/lib/c.js",
        "/vendor/v.js",
        "/vendor/w.js",
    ]);
    let w = resolve(
        looks[0].as_ref().unwrap(),
        &held.records[0],
        &held.programs,
        &touched,
    );
    assert_eq!(writers(&w), [("/usr/bin/tool", 2, 0), ("/bin/mv", 0, 1)]);
    assert_eq!((w.from_outside, w.no_record), (1, 2));
    // A thing that is not asked holds nothing.
    let held = pass(
        &[
            None,
            looks[0].as_ref().map(|l| look("/x/keg", l.since, None)),
        ],
        &files,
        super::HELD,
    )
    .unwrap();
    assert_eq!((held.records[0].len(), held.records[1].len()), (0, 3));
}

#[test]
fn past_what_the_pass_may_hold_or_on_a_line_or_a_file_it_cannot_read_it_says_nothing() {
    let dir = crate::common::Scratch::new("written-fuse");
    let since = now() - 3_600;
    // Each record counts, a path written again too, and a rename holds its source as well.
    let mut again: String = (0..2)
        .map(|i| line("create", "/usr/bin/tool", "/x/keg/a.js", None, since + i))
        .collect();
    let looks = [Some(look("/x/keg", since, None))];
    let held = |most| {
        let (files, _) = crate::events::list(&dir).unwrap();
        pass(&looks, &files, most).map(|h| h.records[0].values().map(Vec::len).sum::<usize>())
    };
    // A path, and a program by its executable and signing id, each with `RECORD` more.
    let tool = "/usr/bin/tool".len() + "com.example.tool".len() + super::RECORD;
    let one = 2 * ("/a.js".len() + super::RECORD) + tool;
    std::fs::write(dir.join(LOG), &again).unwrap();
    assert_eq!(held(one), Some(2));
    assert_eq!(held(one - 1), None);
    let rename = line("rename", "/bin/mv", "/x/keg/b", Some("/x/keg/c"), since);
    again.push_str(&rename.replace(r#""team_id":null"#, r#""team_id":"ABCDE12345""#));
    again.push_str(&line("create", "/usr/bin/tool", "/x/keg/a.js", None, since));
    let mv = "/bin/mv".len() + "com.example.tool".len() + "ABCDE12345".len() + super::RECORD;
    let two = one + mv + "/b".len() + "/c".len() + "/a.js".len() + 2 * super::RECORD;
    std::fs::write(dir.join(LOG), &again).unwrap();
    assert_eq!(held(two), Some(4));
    assert_eq!(held(two - 1), None);
    // A line of a format this build does not read.
    let changed = r#"{"schema_version":2,"seq_num":1,"time":"x","event":{}}"#;
    std::fs::write(dir.join(LOG), format!("{again}{changed}\n")).unwrap();
    assert_eq!(held(super::HELD), None);
    // A log file that cannot be read.
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(dir.join(LOG), &again).unwrap();
    std::fs::set_permissions(dir.join(LOG), std::fs::Permissions::from_mode(0o000)).unwrap();
    assert_eq!(held(super::HELD), None);
}

#[test]
fn a_folder_under_the_home_folder_is_matched_through_the_home_folder_made_real_and_by_no_other_spelling()
 {
    let dir = crate::common::Scratch::new("written-home");
    let real = dir.join("real");
    std::fs::create_dir_all(&real).unwrap();
    let home = dir.join("home");
    std::os::unix::fs::symlink(&real, &home).unwrap();
    let [given, made_real] = crate::watched::homes(&home);
    let folder = home.join("Library/Application Support/Tiny");
    let look = Look {
        folders: spellings(&folder, &given, &made_real),
        since: 0,
        team: None,
    };
    let at = |p: &Path| p.as_os_str().as_encoded_bytes().to_vec();
    let inside = real.join("Library/Application Support/Tiny");
    assert_eq!(look.inside(&at(&inside.join("x.js"))), Some(&b"/x.js"[..]));
    assert_eq!(look.inside(&at(&folder.join("x.js"))), Some(&b"/x.js"[..]));
    assert_eq!(look.inside(&at(&inside)), Some(&b""[..]));
    for other in [
        "Library/Application Support/tiny/x.js",
        "Library/Application Support/Tiny2/x.js",
    ] {
        assert_eq!(look.inside(&at(&real.join(other))), None, "{other}");
    }
    // A folder outside the home folder has one name.
    assert_eq!(
        spellings(
            Path::new("/opt/homebrew/Cellar/tool/1.0"),
            &given,
            &made_real
        )
        .len(),
        1
    );
}

/// A thing of the integrity reader, with its facts.
fn thing(subject: &str, shown: &str, facts: &[(&'static str, &str)]) -> Thing {
    Thing {
        subject: subject.to_string(),
        shown: shown.to_string(),
        folder: PathBuf::new(),
        facts: facts.iter().map(|(p, o)| (*p, o.to_string())).collect(),
        how: String::new(),
        list: None,
        changes: None,
    }
}

/// An application bundle named Tiny, signed as `signed`.
fn app(identifier: &str, signed: Option<&str>) -> Thing {
    let facts: Vec<(&'static str, &str)> = signed.map(|s| ("signed_by", s)).into_iter().collect();
    thing(
        &format!("component:machine:mac/macos-app/{identifier}"),
        &format!("/Applications/{identifier}.app"),
        &facts,
    )
}

#[test]
fn the_team_of_an_applications_folder_is_said_only_when_one_team_signed_the_applications_it_is_matched_to()
 {
    let folder = thing(
        "file:machine:mac/Library/Application Support/tiny",
        "Library/Application Support/tiny",
        &[],
    );
    let team_of = |apps: Vec<Thing>, kind: &'static str| {
        let mut bundles = Kind::new(BUNDLES, "");
        bundles.things = apps;
        team(&[bundles], kind, &folder)
    };
    let ours = || app("Tiny", Some("developer id, team ABCDE12345"));
    assert_eq!(
        team_of(vec![ours()], APP_SUPPORT),
        Some("ABCDE12345".to_string())
    );
    // Apple's own applications are never matched, and one of another name is not this folder's.
    let apple = app("Tiny", Some("apple"));
    let other = app("Other", Some("developer id, team ZZZZZ99999"));
    assert_eq!(
        team_of(vec![ours(), apple, other], APP_SUPPORT),
        Some("ABCDE12345".to_string())
    );
    for second in [
        app("TINY", Some("developer id, team ZZZZZ99999")),
        app("Tiny", Some("ad hoc, cdhash 00")),
        app("Tiny", None),
    ] {
        assert_eq!(team_of(vec![ours(), second], APP_SUPPORT), None);
    }
    assert_eq!(team_of(vec![], APP_SUPPORT), None);
    assert_eq!(team_of(vec![ours()], KEGS), None);
    // A writer of that team is the application's, any other is not, and with no team it is not said.
    let programs = vec![
        program(
            "/Applications/Tiny.app/Contents/MacOS/Tiny",
            Some("ABCDE12345"),
        ),
        program("/usr/bin/curl", None),
    ];
    let records = records(&[("/a.js", record(1, 0, None)), ("/b.js", record(2, 1, None))]);
    let said = |team: Option<&str>| {
        let w = resolve(
            &look("/k", 0, team),
            &records,
            &programs,
            &paths(&["/a.js", "/b.js"]),
        );
        w.writers
            .iter()
            .map(|w| w.application_team)
            .collect::<Vec<_>>()
    };
    assert_eq!(said(Some("ABCDE12345")), [Some(true), Some(false)]);
    assert_eq!(said(None), [None, None]);
}

#[test]
fn a_record_of_writers_that_does_not_add_up_to_the_files_once_each_is_not_told() {
    let w = |created: u64, moved: u64, left_out: u64| Written {
        writers: vec![super::Writer {
            program: program("/usr/bin/tool", None),
            created,
            moved,
            application_team: None,
        }],
        left_out,
        from_outside: 1,
        no_record: 1,
        ..Written::default()
    };
    assert!(w(3, 5, 0).message(4, 1).is_some());
    assert!(w(2, 0, 0).message(4, 1).is_none());
    assert!(w(4, 0, 0).message(4, 1).is_none());
    assert!(w(3, 6, 0).message(4, 1).is_none());
    assert!(w(2, 0, 1).message(4, 1).is_some());
    assert!(w(u64::MAX, 0, 1).message(4, 1).is_none());
    assert!(w(0, 0, 1).message(u64::MAX, 1).is_none());
}

#[test]
fn the_record_with_the_evidence_fits_its_cap_and_the_writers_left_out_are_counted() {
    // Every kind of change past its part of the cap, and more writers than the rest holds.
    let list = |files: &[String], time: &str| -> Vec<u8> {
        files
            .iter()
            .flat_map(|p| format!("/{p}\0{time}\n").into_bytes())
            .collect()
    };
    let names =
        |tag: &str| -> Vec<String> { (0..3_000).map(|i| format!("d{i:04}/{tag}.js")).collect() };
    let (kept, gone, new) = (names("kept"), names("gone"), names("new"));
    let before = [list(&kept, "1"), list(&gone, "1")].concat();
    let now = [list(&kept, "2"), list(&new, "1")].concat();
    let fill = |changes: &mut super::Changes, writers: u64| {
        let w = Written {
            writers: (0..writers)
                .map(|i| super::Writer {
                    program: program(&format!("/usr/local/bin/{}{i:05}", "p".repeat(200)), None),
                    created: writers - i,
                    moved: 0,
                    application_team: None,
                })
                .collect(),
            ..Written::default()
        };
        changes.keep_written(w);
        serde_json::to_value(&*changes).unwrap()
    };
    let mut full = crate::integrity::compared(&before, &now).unwrap();
    let v = fill(&mut full, 100);
    let size = serde_json::to_vec(&full).unwrap().len() as u64;
    assert!(size <= crate::integrity::changes::CHANGES_CAP, "{size}");
    let told = v["written"]["writers"].as_array().unwrap().len() as u64;
    assert!(told > 0 && told < 100, "{told}");
    assert_eq!(v["written"]["left_out"], 100 - told);
    // The next writer would not have fitted.
    let mut more = v.clone();
    let next = super::Writer {
        program: program(
            &format!("/usr/local/bin/{}{told:05}", "p".repeat(200)),
            None,
        ),
        created: 100 - told,
        moved: 0,
        application_team: None,
    };
    (more["written"]["writers"].as_array_mut().unwrap()).push(serde_json::to_value(next).unwrap());
    let over = serde_json::to_vec(&more).unwrap().len() as u64;
    assert!(over > crate::integrity::changes::CHANGES_CAP, "{over}");
    // The most files first are the ones kept.
    assert_eq!(v["written"]["writers"][0]["created"], 100);
    // A small change keeps every writer.
    let mut small = crate::integrity::compared(b"/a\x001\n", b"/a\x002\n").unwrap();
    let v = fill(&mut small, 3);
    assert_eq!(
        (
            v["written"]["writers"].as_array().unwrap().len(),
            &v["written"]["left_out"]
        ),
        (3, &0.into())
    );
}

#[test]
fn rare_file_event_kinds_are_not_credited_as_creating_or_moving_a_file() {
    let dir = crate::common::Scratch::new("written-rare-kinds");
    let since = now() - 3_600;
    let create = line(
        "create",
        "/usr/bin/tool",
        "/x/keg/lib/new.js",
        None,
        since + 1,
    );
    let del = format!(
        r#"{{"schema_version":1,"seq_num":2,"time":"{}","process":{{"executable":{{"path":"/usr/bin/xattr"}}}},"event":{{"deleteextattr":{{"target":"/x/keg/lib/a.js","extattr":"com.apple.quarantine"}}}}}}"#,
        crate::figures::iso(since + 2)
    );
    let gk = format!(
        r#"{{"schema_version":1,"seq_num":3,"time":"{}","process":{{"executable":{{"path":"/usr/sbin/spctl"}}}},"event":{{"gatekeeper_user_override":{{"file":"/x/keg/lib/b.js"}}}}}}"#,
        crate::figures::iso(since + 3)
    );
    std::fs::write(dir.join(LOG), format!("{create}{del}\n{gk}\n")).unwrap();
    let (files, _) = crate::events::list(&dir).unwrap();
    let looks = [Some(look("/x/keg", since, None))];
    let held = pass(&looks, &files, super::HELD).unwrap();
    let written = resolve(
        looks[0].as_ref().unwrap(),
        &held.records[0],
        &held.programs,
        &paths(&["/lib/new.js", "/lib/a.js", "/lib/b.js"]),
    );
    assert_eq!(writers(&written), [("/usr/bin/tool", 1, 0)]);
    assert_eq!(written.no_record, 2);
}
