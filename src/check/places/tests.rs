use super::super::{Settle, settled};
use super::*;
use crate::contract::v1::evidence::Body;
use crate::{answer, common, covered, plist, status};

/// A check of the machine `mac` that asks nothing outside the test's folders.
fn args_at(store: PathBuf, home: PathBuf, system_root: PathBuf) -> Args {
    Args {
        store,
        machine: "mac".into(),
        brew: None,
        brew_input: None,
        servers_input: None,
        home,
        checkouts_root: None,
        sessions_root: None,
        tailscale: None,
        dscl: Some(PathBuf::from(crate::common::DSCL)),
        crontab: Some(PathBuf::from(crate::common::CRONTAB)),
        security: Some(PathBuf::from(crate::common::SECURITY)),
        threats_input: None,
        osv_crates_input: None,
        osv_npm_input: None,
        osv_pypi_input: None,
        osv_go_input: None,
        curl: None,
        system_root,
        indicators: None,
        form: answer::Form::Text,
        #[cfg(debug_assertions)]
        test_gate: None,
    }
}

#[test]
fn read_watched_counts_first_reads_and_reports_changed_only_for_existing_changed_files() {
    use std::os::unix::fs::PermissionsExt;
    let dir = common::Scratch::new("main-read-watched");
    let home = dir.join("home");
    let sys = dir.join("sys");
    let agents = home.join("Library/LaunchAgents");
    std::fs::create_dir_all(&agents).unwrap();
    std::fs::create_dir_all(&sys).unwrap();
    let store_path = dir.join("store.db");
    let mut conn = store::open_or_make(&store_path).unwrap();
    let tx = conn.transaction().unwrap();
    store::put_entity(&tx, "machine:mac").unwrap();
    let kind_of = |path: &str| {
        let found = autorun::places().find(|(p, _)| p.paths.contains(&path));
        found.unwrap().1.1.to_string()
    };
    // A prior check that read both kinds, so that what they hold is judged FirstRead
    // rather than as the silent first reading of a kind.
    let (zshrc_kind, agents_kind) = (kind_of(".zshrc"), kind_of("Library/LaunchAgents"));
    let (w, prior) = (watched::READER, [(checkouts::READER, checkouts::KIND)]);
    for (reader, kind) in prior
        .into_iter()
        .chain([(w, &*zshrc_kind), (w, &*agents_kind)])
    {
        let (scope, run_id) = ("machine:mac", "run-0");
        let (at, observed_at) = (1, 1);
        let r = Reading {
            reader,
            scope,
            kind,
            run_id,
            at,
            observed_at,
        };
        store::put_coverage(&tx, &r, "full", None, &Gap::default()).unwrap();
    }
    tx.commit().unwrap();

    let args = args_at(store_path.clone(), home.clone(), sys);
    let only = BTreeSet::from([
        ("machine:mac".to_string(), zshrc_kind),
        ("machine:mac".to_string(), agents_kind),
    ]);
    let pass = |conn: &mut rusqlite::Connection, run_id: &str, at: i64| {
        let tx = conn.transaction().unwrap();
        let mut run = Run {
            tx: &tx,
            home: &dir,
            run_id,
            at,
            machine: "machine:mac",
            notes: Vec::new(),
            readers: 0,
            settle: Settle::default(),
        };
        let mut parsed = git_hooks::Parsed::default();
        let (rows, _) =
            read_watched(&mut run, &args, &[], Some(&only), None, &mut parsed, None).unwrap();
        let first_reads: Vec<(String, String)> = tx
            .prepare(
                "SELECT subject, new_value FROM journal
                     WHERE run_id = ?1 AND entry = 'place_first_read' ORDER BY subject",
            )
            .unwrap()
            .query_map([run_id], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        tx.commit().unwrap();
        (rows, first_reads)
    };

    // Run 1: closed `LaunchAgents` folder (unread first-read) and unreadable `.zshrc`
    // (watched_as recorded, content unread).
    let zshrc = home.join(".zshrc");
    std::fs::write(&zshrc, "echo 1\n").unwrap();
    std::fs::set_permissions(&zshrc, std::fs::Permissions::from_mode(0o000)).unwrap();
    std::fs::set_permissions(&agents, std::fs::Permissions::from_mode(0o000)).unwrap();
    let (_, fr1) = pass(&mut conn, "run-1", 10);
    std::fs::set_permissions(&zshrc, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::set_permissions(&agents, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        fr1.iter()
            .any(|(s, n)| s.ends_with("/Library/LaunchAgents") && n == "1"),
        "{fr1:?}"
    );

    // Run 2: `.zshrc` becomes readable (content first-read on a known entry, not reported as
    // changed).
    let (rows2, fr2) = pass(&mut conn, "run-2", 20);
    assert!(
        fr2.iter().any(|(s, n)| s.ends_with("/.zshrc") && n == "1"),
        "{fr2:?}"
    );
    assert!(!rows2.contains(&["changed"]), "{rows2:?}");

    // Run 3: unchanged files report no change; a brand-new `.zprofile` is only "new".
    std::fs::write(home.join(".zprofile"), "echo p\n").unwrap();
    let (rows3, _) = pass(&mut conn, "run-3", 30);
    assert!(rows3.contains(&["new"]), "{rows3:?}");
    assert!(!rows3.contains(&["changed"]), "{rows3:?}");

    // Run 4: modifying an existing watched file reports "changed".
    std::fs::write(&zshrc, "echo 2\n").unwrap();
    let (rows4, _) = pass(&mut conn, "run-4", 40);
    assert!(rows4.contains(&["changed"]), "{rows4:?}");
}

#[test]
fn own_collector_daemons_added_and_changed_journal_without_autostart_finding_and_anything_else_raises()
 {
    use std::os::unix::fs::PermissionsExt;
    let dir = common::Scratch::new("main-own-collector-daemons");
    let home = dir.join("home");
    let sys = dir.join("sys");
    let daemons = sys.join("Library/LaunchDaemons");
    let sys_agents = sys.join("Library/LaunchAgents");
    let user_agents = home.join("Library/LaunchAgents");
    for folder in [&daemons, &sys_agents, &user_agents] {
        std::fs::create_dir_all(folder).unwrap();
    }
    let store_path = dir.join("store.db");
    let mut conn = store::open_or_make(&store_path).unwrap();
    {
        let tx = conn.transaction().unwrap();
        store::put_entity(&tx, "machine:mac").unwrap();
        tx.commit().unwrap();
    }
    let args = args_at(store_path.clone(), home.clone(), sys.clone());
    let only = BTreeSet::from([(
        "machine:mac".to_string(),
        watched::AUTOSTART_KIND.to_string(),
    )]);
    let pass = |conn: &mut rusqlite::Connection, run_id: &str, at: i64| -> usize {
        let tx = conn.transaction().unwrap();
        store::journal_note(&tx, at, run_id, "run_started", "").unwrap();
        let mut run = Run {
            tx: &tx,
            home: &dir,
            run_id,
            at,
            machine: "machine:mac",
            notes: Vec::new(),
            readers: 0,
            settle: Settle::default(),
        };
        let mut parsed = git_hooks::Parsed::default();
        let (mut rows, mut opened) =
            watch_places(&mut run, &args, &[], Some(&only), None, &mut parsed, None).unwrap();
        opened += settled(&mut run, &mut rows).unwrap();
        store::journal_note(&tx, at, run_id, "run_finished", "").unwrap();
        tx.commit().unwrap();
        opened
    };
    let autostart_findings = |conn: &rusqlite::Connection| -> Vec<(String, String, String)> {
        findings::all(conn, 1000)
            .unwrap()
            .into_iter()
            .filter(|f| f.rule == "watched.autostart")
            .map(|f| (f.about, f.state, f.last_seen.1))
            .collect()
    };
    let journal_notes = |conn: &rusqlite::Connection,
                         run_id: &str,
                         subject: &str|
     -> Vec<(String, String, Option<String>)> {
        conn.prepare(
            "SELECT entry, predicate, text FROM journal
                 WHERE run_id = ?1 AND subject = ?2 AND entry IN ('added', 'changed', 'removed')
                 ORDER BY seq",
        )
        .unwrap()
        .query_map(rusqlite::params![run_id, subject], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
    };

    let filter_bytes: &[u8] =
        include_bytes!("../../../scripts/event-level/ai.nuanu.immunity.core.event-filter.plist");
    let eslogger_bytes: &[u8] =
        include_bytes!("../../../scripts/event-level/ai.nuanu.immunity.core.eslogger.plist");
    let tidy_bytes: &[u8] =
        include_bytes!("../../../scripts/event-level/ai.nuanu.immunity.core.event-tidy.plist");

    // Run 1: baseline with empty launch folders.
    assert_eq!(pass(&mut conn, "run-1", 10), 0);
    assert!(autostart_findings(&conn).is_empty());

    // Run 2: add all three collector daemons with exact build content -> no findings,
    // journaled with OWN_DAEMON_NOTE and visible in status's watched changes.
    for (rel, bytes) in [
        (events::FILTER_PLIST, filter_bytes),
        (events::PLIST, eslogger_bytes),
        (events::TIDY_PLIST, tidy_bytes),
    ] {
        std::fs::write(sys.join(rel), bytes).unwrap();
    }
    assert_eq!(pass(&mut conn, "run-2", 20), 0);
    assert!(autostart_findings(&conn).is_empty());
    for rel in [events::FILTER_PLIST, events::PLIST, events::TIDY_PLIST] {
        let subject = format!("file:machine:mac//{rel}");
        let notes = journal_notes(&conn, "run-2", &subject);
        assert!(
            notes.iter().any(|(e, p, t)| e == "added"
                && p == "watched_as"
                && t.as_deref() == Some(events::OWN_DAEMON_NOTE)),
            "{rel}: {notes:?}"
        );
        assert!(
            notes.iter().any(|(e, p, t)| e == "added"
                && p == "has_content"
                && t.as_deref() == Some(events::OWN_DAEMON_NOTE)),
            "{rel}: {notes:?}"
        );
    }
    let st = status::state(&conn, &dir, &sys, 20).unwrap();
    let summary = st.summary.as_ref().unwrap();
    for rel in [events::FILTER_PLIST, events::PLIST, events::TIDY_PLIST] {
        let path = format!("/{rel}");
        assert!(
            summary
                .changes
                .iter()
                .any(|c| c.run_id == "run-2" && c.change == "new" && c.path == path),
            "{path} missing from watched changes"
        );
    }

    // Run 3: change all three to different valid build content -> no findings, journaled with
    // OWN_DAEMON_NOTE.
    std::fs::write(
        sys.join(events::FILTER_PLIST),
        plist::binary_of(filter_bytes),
    )
    .unwrap();
    let eslogger_req = std::str::from_utf8(eslogger_bytes)
        .unwrap()
        .replace("\t\t<string>deleteextattr</string>\n", "")
        .replace("\t\t<string>gatekeeper_user_override</string>\n", "");
    std::fs::write(sys.join(events::PLIST), eslogger_req.as_bytes()).unwrap();
    let tidy_3gib = std::str::from_utf8(tidy_bytes)
        .unwrap()
        .replace("2147483648", "3221225472");
    std::fs::write(sys.join(events::TIDY_PLIST), tidy_3gib.as_bytes()).unwrap();
    assert_eq!(pass(&mut conn, "run-3", 30), 0);
    assert!(autostart_findings(&conn).is_empty());
    for rel in [events::FILTER_PLIST, events::PLIST, events::TIDY_PLIST] {
        let subject = format!("file:machine:mac//{rel}");
        let notes = journal_notes(&conn, "run-3", &subject);
        assert!(
            notes.iter().any(|(e, p, t)| e == "changed"
                && p == "has_content"
                && t.as_deref() == Some(events::OWN_DAEMON_NOTE)),
            "{rel}: {notes:?}"
        );
    }

    // Run 4: tamper eslogger with an extra key -> finding raised, no OWN_DAEMON_NOTE.
    let eslogger_tampered = std::str::from_utf8(eslogger_bytes)
        .unwrap()
        .replace("</dict>", "<key>Extra</key><true/></dict>");
    std::fs::write(sys.join(events::PLIST), eslogger_tampered.as_bytes()).unwrap();
    assert_eq!(pass(&mut conn, "run-4", 40), 1);
    let eslogger_id = format!("file:machine:mac//{}", events::PLIST);
    assert_eq!(
        autostart_findings(&conn),
        vec![(eslogger_id.clone(), "open".to_string(), "run-4".to_string())]
    );
    assert!(
        journal_notes(&conn, "run-4", &eslogger_id)
            .iter()
            .all(|(_, _, t)| t.is_none())
    );

    // Run 5: put eslogger right again -> no new finding, existing finding stays open and
    // unchanged at run-4, change journaled with OWN_DAEMON_NOTE.
    std::fs::write(sys.join(events::PLIST), eslogger_bytes).unwrap();
    assert_eq!(pass(&mut conn, "run-5", 50), 0);
    assert_eq!(
        autostart_findings(&conn),
        vec![(eslogger_id.clone(), "open".to_string(), "run-4".to_string())]
    );
    assert!(
        journal_notes(&conn, "run-5", &eslogger_id)
            .iter()
            .any(|(e, p, t)| e == "changed"
                && p == "has_content"
                && t.as_deref() == Some(events::OWN_DAEMON_NOTE))
    );

    // Run 6: replace event-filter with a symlink to valid bytes -> finding raised.
    let outside = dir.join("outside-filter.plist");
    std::fs::write(&outside, filter_bytes).unwrap();
    std::fs::remove_file(sys.join(events::FILTER_PLIST)).unwrap();
    std::os::unix::fs::symlink(&outside, sys.join(events::FILTER_PLIST)).unwrap();
    assert_eq!(pass(&mut conn, "run-6", 60), 1);
    let filter_id = format!("file:machine:mac//{}", events::FILTER_PLIST);
    assert!(
        autostart_findings(&conn)
            .iter()
            .any(|(a, s, r)| a == &filter_id && s == "open" && r == "run-6")
    );

    // Run 7: replace the symlink with the real regular file -> no new finding, existing
    // finding stays at run-6, link removal journaled with OWN_DAEMON_NOTE.
    std::fs::remove_file(sys.join(events::FILTER_PLIST)).unwrap();
    std::fs::write(sys.join(events::FILTER_PLIST), filter_bytes).unwrap();
    assert_eq!(pass(&mut conn, "run-7", 70), 0);
    assert!(
        autostart_findings(&conn)
            .iter()
            .any(|(a, s, r)| a == &filter_id && s == "open" && r == "run-6")
    );
    assert!(
        journal_notes(&conn, "run-7", &filter_id)
            .iter()
            .any(|(e, p, t)| e == "removed"
                && p == "links_to"
                && t.as_deref() == Some(events::OWN_DAEMON_NOTE))
    );

    // Run 8: same names in ~/Library/LaunchAgents and /Library/LaunchAgents raise findings.
    std::fs::write(
        user_agents.join("ai.nuanu.immunity.core.eslogger.plist"),
        eslogger_bytes,
    )
    .unwrap();
    std::fs::write(
        sys_agents.join("ai.nuanu.immunity.core.eslogger.plist"),
        eslogger_bytes,
    )
    .unwrap();
    assert_eq!(pass(&mut conn, "run-8", 80), 2);
    let found = autostart_findings(&conn);
    assert!(found.iter().any(|(a, _, _)| a
        == "file:machine:mac/Library/LaunchAgents/ai.nuanu.immunity.core.eslogger.plist"));
    assert!(found.iter().any(|(a, _, _)| a
        == "file:machine:mac//Library/LaunchAgents/ai.nuanu.immunity.core.eslogger.plist"));

    // Run 9: unreadable event-tidy raises finding, and unparsable bytes raise finding.
    let tidy_path = sys.join(events::TIDY_PLIST);
    std::fs::set_permissions(&tidy_path, std::fs::Permissions::from_mode(0o000)).unwrap();
    assert_eq!(pass(&mut conn, "run-9", 90), 1);
    std::fs::set_permissions(&tidy_path, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(&tidy_path, b"not a plist").unwrap();
    let _ = pass(&mut conn, "run-10", 100);
    let tidy_id = format!("file:machine:mac//{}", events::TIDY_PLIST);
    assert!(
        autostart_findings(&conn)
            .iter()
            .any(|(a, s, r)| a == &tidy_id && s == "open" && r == "run-10")
    );

    // Removing the jobs without a replacement updates the open findings.
    for rel in [events::FILTER_PLIST, events::PLIST, events::TIDY_PLIST] {
        std::fs::remove_file(sys.join(rel)).unwrap();
    }
    pass(&mut conn, "run-11", 110);
    let found = autostart_findings(&conn);
    for rel in [events::FILTER_PLIST, events::PLIST, events::TIDY_PLIST] {
        let subject = format!("file:machine:mac//{rel}");
        assert!(found.contains(&(subject, "open".into(), "run-11".into())));
    }
}

fn removed_jobs(gone: &[&str], kept: &[&str]) -> (Closed, PathBuf, String) {
    let mut mac = Closed::new("collector-takeover", watched::AUTOSTART_KIND);
    let collector = mac.sys.join(COLLECTOR_PLIST);
    std::fs::create_dir_all(collector.parent().unwrap()).unwrap();
    let installed =
        include_str!("../../../scripts/collector/ai.nuanu.immunity.core.collector.plist")
            .replace("@NAME@", "Immunity Events")
            .replace("@GIB@", "5");
    for rel in gone.iter().chain(kept) {
        std::fs::write(mac.sys.join(rel), "<plist/>").unwrap();
    }
    if !kept.is_empty() {
        std::fs::write(&collector, &installed).unwrap();
    }
    assert_eq!(mac.pass("baseline", 10), 0);
    for rel in gone {
        std::fs::remove_file(mac.sys.join(rel)).unwrap();
    }
    (mac, collector, installed)
}

#[test]
fn a_collector_takeover_journals_each_removal_without_a_finding() {
    let (mut mac, path, installed) = removed_jobs(&EARLIER_PLISTS, &[]);
    std::fs::write(&path, &installed).unwrap();
    assert_eq!(mac.pass("takeover", 20), 0);
    assert!(mac.findings().is_empty());
    let sql = "SELECT count(*) FROM journal WHERE run_id = 'takeover' AND subject = ?1
                   AND entry = 'removed' AND predicate = 'watched_as'";
    for rel in EARLIER_PLISTS {
        let id = format!("file:machine:mac//{rel}");
        let count: i64 = mac.conn.query_row(sql, [id], |r| r.get(0)).unwrap();
        assert_eq!(count, 1, "{rel}");
    }
    std::fs::write(&path, installed.replace("<true/>", "<false/>")).unwrap();
    assert_eq!(mac.pass("changed", 30), 1);
    assert_eq!(mac.findings()[0].2.as_deref(), Some("changed"));
    std::fs::remove_file(path).unwrap();
    mac.pass("removed", 40);
    assert_eq!(mac.findings()[0].2.as_deref(), Some("gone"));
}

#[test]
fn each_removed_job_raises_when_the_replacement_is_absent_tampered_or_still_waiting() {
    let all = EARLIER_PLISTS.as_slice();
    let recording = &[events::PLIST, events::FILTER_PLIST];
    for (gone, kept, tampered) in [
        (all, &[][..], false),
        (all, &[], true),
        (recording, &[events::TIDY_PLIST], false),
        (recording, &[events::SWITCH_PLIST], false),
    ] {
        let (mut mac, path, installed) = removed_jobs(gone, kept);
        let mut expected: Vec<_> = gone.iter().map(|&rel| (rel, "gone")).collect();
        if tampered {
            std::fs::write(path, installed.replace("<true/>", "<false/>")).unwrap();
            expected.push((COLLECTOR_PLIST, "new"));
        }
        assert_eq!(mac.pass("removed", 20), expected.len());
        let found = mac.findings();
        for (rel, change) in expected {
            let id = format!("file:machine:mac//{rel}");
            let rule = "watched.autostart".into();
            assert!(found.contains(&(rule, id, Some(change.into()), "removed".into())));
        }
    }
}

#[test]
fn own_collector_daemons_first_read_behaves_as_today() {
    use std::os::unix::fs::PermissionsExt;
    let dir = common::Scratch::new("main-own-collector-first-read");
    let home = dir.join("home");
    let sys = dir.join("sys");
    let daemons = sys.join("Library/LaunchDaemons");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&daemons).unwrap();
    std::fs::write(
        sys.join(events::FILTER_PLIST),
        include_bytes!("../../../scripts/event-level/ai.nuanu.immunity.core.event-filter.plist"),
    )
    .unwrap();
    std::fs::set_permissions(&daemons, std::fs::Permissions::from_mode(0o000)).unwrap();

    let store_path = dir.join("store.db");
    let mut conn = store::open_or_make(&store_path).unwrap();
    {
        let tx = conn.transaction().unwrap();
        store::put_entity(&tx, "machine:mac").unwrap();
        // Prior full check so newly readable places are judged FirstRead, not Baseline.
        store::put_coverage(
            &tx,
            &Reading {
                reader: checkouts::READER,
                scope: "machine:mac",
                kind: checkouts::KIND,
                run_id: "run-0",
                at: 1,
                observed_at: 1,
            },
            "full",
            None,
            &Gap::default(),
        )
        .unwrap();
        tx.commit().unwrap();
    }
    let args = args_at(store_path.clone(), home, sys);
    let only = BTreeSet::from([(
        "machine:mac".to_string(),
        watched::AUTOSTART_KIND.to_string(),
    )]);
    let pass = |conn: &mut rusqlite::Connection, run_id: &str, at: i64| {
        let tx = conn.transaction().unwrap();
        let mut run = Run {
            tx: &tx,
            home: &dir,
            run_id,
            at,
            machine: "machine:mac",
            notes: Vec::new(),
            readers: 0,
            settle: Settle::default(),
        };
        let mut parsed = git_hooks::Parsed::default();
        watch_places(&mut run, &args, &[], Some(&only), None, &mut parsed, None).unwrap();
        tx.commit().unwrap();
    };

    // Run 1: LaunchDaemons unreadable -> cannot read collector plist.
    pass(&mut conn, "run-1", 10);
    // Run 2: LaunchDaemons readable -> collector plist is FirstRead, raising watched.first-read
    // and recording READ_FIRST (not OWN_DAEMON_NOTE).
    std::fs::set_permissions(&daemons, std::fs::Permissions::from_mode(0o755)).unwrap();
    pass(&mut conn, "run-2", 20);
    let found = findings::all(&conn, 100).unwrap();
    assert!(found.iter().any(|f| f.rule == findings::FIRST_READ_RULE));
    assert!(!found.iter().any(|f| f.rule == "watched.autostart"));
    let note: Option<String> = conn
        .query_row(
            "SELECT text FROM journal
                 WHERE run_id = 'run-2' AND entry = 'added' AND predicate = 'watched_as'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(note.as_deref(), Some(store::READ_FIRST));
}

#[test]
fn login_job_plist_raises_watched_autostart_on_add_change_and_removal() {
    // Establishes that the core's own login job (`ai.nuanu.immunity.core.watch.plist` in
    // `~/Library/LaunchAgents`) raises `watched.autostart` when written after baseline,
    // rewritten with new content, or removed.
    let dir = common::Scratch::new("main-login-job-autostart");
    let home = dir.join("home");
    let sys = dir.join("sys");
    let agents = home.join("Library/LaunchAgents");
    std::fs::create_dir_all(&agents).unwrap();
    std::fs::create_dir_all(&sys).unwrap();
    let store_path = dir.join("store.db");
    let mut conn = store::open_or_make(&store_path).unwrap();
    {
        let tx = conn.transaction().unwrap();
        store::put_entity(&tx, "machine:mac").unwrap();
        tx.commit().unwrap();
    }
    let args = args_at(store_path, home.clone(), sys);
    let only = BTreeSet::from([(
        "machine:mac".to_string(),
        watched::AUTOSTART_KIND.to_string(),
    )]);
    let pass = |conn: &mut rusqlite::Connection, run_id: &str, at: i64| {
        let tx = conn.transaction().unwrap();
        let mut run = Run {
            tx: &tx,
            home: &dir,
            run_id,
            at,
            machine: "machine:mac",
            notes: Vec::new(),
            readers: 0,
            settle: Settle::default(),
        };
        let mut parsed = git_hooks::Parsed::default();
        let (mut rows, mut opened) =
            watch_places(&mut run, &args, &[], Some(&only), None, &mut parsed, None).unwrap();
        opened += settled(&mut run, &mut rows).unwrap();
        tx.commit().unwrap();
        opened
    };
    let plist = agents.join(format!("{}.plist", status::LABEL));
    let job_id = format!(
        "file:machine:mac/Library/LaunchAgents/{}.plist",
        status::LABEL
    );
    let sample = |program: &str| {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>{}</string>
<key>ProgramArguments</key><array><string>{program}</string><string>watch</string><string>--background</string></array>
<key>EnvironmentVariables</key><dict><key>HOME</key><string>/Users/example</string></dict>
<key>StandardOutPath</key><string>/dev/null</string>
<key>StandardErrorPath</key><string>/dev/null</string>
<key>KeepAlive</key><true/>
<key>ThrottleInterval</key><integer>30</integer>
<key>AssociatedBundleIdentifiers</key><array><string>ai.nuanu.immunity.core</string></array>
</dict></plist>"#,
            status::LABEL
        )
    };

    // Baseline: empty LaunchAgents.
    assert_eq!(pass(&mut conn, "run-1", 10), 0);
    // Add login job plist -> raises watched.autostart (`new`).
    std::fs::write(&plist, sample("/Users/example/bin/immunity")).unwrap();
    assert_eq!(pass(&mut conn, "run-2", 20), 1);
    let f = findings::all(&conn, 100)
        .unwrap()
        .into_iter()
        .find(|f| f.rule == "watched.autostart" && f.about == job_id)
        .unwrap();
    assert_eq!(f.change.as_deref(), Some("new"));
    // Rewrite login job plist -> updates finding (`changed`).
    std::fs::write(
        &plist,
        sample("/Applications/Immunity.app/Contents/MacOS/immunity"),
    )
    .unwrap();
    pass(&mut conn, "run-3", 30);
    let f = findings::all(&conn, 100)
        .unwrap()
        .into_iter()
        .find(|f| f.rule == "watched.autostart" && f.about == job_id)
        .unwrap();
    assert_eq!(f.change.as_deref(), Some("changed"));
    // Remove login job plist -> updates finding (`gone`).
    std::fs::remove_file(&plist).unwrap();
    pass(&mut conn, "run-4", 40);
    let f = findings::all(&conn, 100)
        .unwrap()
        .into_iter()
        .find(|f| f.rule == "watched.autostart" && f.about == job_id)
        .unwrap();
    assert_eq!(f.change.as_deref(), Some("gone"));
}

/// A store and an invented Mac, with the watched places of `kind` read in a pass as another
/// account would read them (`closed::READ_AS`): a file closed by its mode is then another
/// account's file, closed to this one, as only root could make it otherwise. With `owner`, a
/// pass reads as the account the files belong to, which a closed file then refuses as a
/// failure.
struct Closed {
    dir: common::Scratch,
    sys: PathBuf,
    conn: rusqlite::Connection,
    args: Args,
    kind: &'static str,
    owner: bool,
}

impl Closed {
    fn new(tag: &str, kind: &'static str) -> Closed {
        let dir = common::Scratch::new(tag);
        let (home, sys) = (dir.join("home"), dir.join("sys"));
        for folder in [&home, &sys] {
            std::fs::create_dir_all(folder).unwrap();
        }
        let store = dir.join("store.db");
        let mut conn = store::open_or_make(&store).unwrap();
        let tx = conn.transaction().unwrap();
        store::put_entity(&tx, "machine:mac").unwrap();
        tx.commit().unwrap();
        let args = args_at(store, home, sys.clone());
        Closed {
            dir,
            sys,
            conn,
            args,
            kind,
            owner: false,
        }
    }

    /// A pass of the kind's reading; returns how many findings it opened.
    fn pass(&mut self, run_id: &str, at: i64) -> usize {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        closed::READ_AS.set((!self.owner).then_some(euid + 1));
        let tx = self.conn.transaction().unwrap();
        store::journal_note(&tx, at, run_id, "run_started", "").unwrap();
        let mut run = Run {
            tx: &tx,
            home: &self.dir,
            run_id,
            at,
            machine: "machine:mac",
            notes: Vec::new(),
            readers: 0,
            settle: Settle::default(),
        };
        let only = BTreeSet::from([("machine:mac".to_string(), self.kind.to_string())]);
        let parsed = &mut git_hooks::Parsed::default();
        let (mut rows, mut opened) =
            watch_places(&mut run, &self.args, &[], Some(&only), None, parsed, None).unwrap();
        opened += settled(&mut run, &mut rows).unwrap();
        store::journal_note(&tx, at, run_id, "run_finished", "").unwrap();
        tx.commit().unwrap();
        closed::READ_AS.set(None);
        opened
    }

    /// The watched places as the status gives them at `at`.
    fn watched(&self, at: i64) -> crate::contract::v1::WatchedPlaces {
        let st = status::state(&self.conn, &self.dir, &self.sys, at).unwrap();
        let s = st.summary.as_ref().unwrap();
        covered::watched_message(&st, s, s.watched.as_ref().unwrap(), at)
    }

    /// The live `has_content` of a system path.
    fn content(&self, path: &str) -> Option<String> {
        use rusqlite::OptionalExtension;
        self.conn
            .query_row(
                "SELECT object FROM assertion WHERE layer = 'live' AND subject = ?1
                       AND predicate = 'has_content'",
                [format!("file:machine:mac/{path}")],
                |r| r.get(0),
            )
            .optional()
            .unwrap()
    }

    /// Each finding as its rule, what it is about, its change and the run it was last seen in.
    fn findings(&self) -> Vec<(String, String, Option<String>, String)> {
        (findings::all(&self.conn, 1000).unwrap().into_iter())
            .map(|f| (f.rule, f.about, f.change, f.last_seen.1))
            .collect()
    }
}

/// Writes `bytes` into a file of this account's and closes it by its mode.
fn closed_file(path: &Path, bytes: &str) {
    use std::os::unix::fs::PermissionsExt;
    if path.exists() {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
}

#[test]
fn a_closed_launch_daemon_a_store_of_today_holds_with_no_content_raises_nothing_when_first_read_by_its_attributes()
 {
    let mut mac = Closed::new("places-closed-daemon", watched::AUTOSTART_KIND);
    let daemons = mac.sys.join("Library/LaunchDaemons");
    std::fs::create_dir_all(&daemons).unwrap();
    closed_file(&daemons.join("org.example.helper.plist"), "<plist/>\n");
    assert_eq!(mac.pass("run-1", 10), 0);
    // The store as a build before attributes wrote it: the file placed, its content a
    // reading of nothing that another account's closed file was not given.
    let tx = mac.conn.transaction().unwrap();
    tx.execute("DELETE FROM assertion WHERE predicate = 'has_content'", [])
        .unwrap();
    tx.execute(
        "UPDATE coverage SET completeness = 'none', reason = ?1, cause = ?2 WHERE kind = ?3",
        [watched::CLOSED, Cause::NotGiven.literal(), watched::CONTENT],
    )
    .unwrap();
    tx.commit().unwrap();
    let path = "/Library/LaunchDaemons/org.example.helper.plist";
    assert_eq!(mac.pass("run-2", 20), 0);
    assert_eq!(mac.findings(), vec![]);
    let read = mac.content(path).unwrap();
    assert!(read.starts_with(watched::ATTRIBUTES), "{read}");
    // Read again unchanged, it stays quiet; a change of its bytes is a change of the entry.
    assert_eq!(mac.pass("run-3", 30), 0);
    closed_file(
        &daemons.join("org.example.helper.plist"),
        "<plist></plist>\n",
    );
    assert_eq!(mac.pass("run-4", 40), 1);
    let about = format!("file:machine:mac/{path}");
    let changed = (
        "watched.autostart".into(),
        about,
        Some("changed".into()),
        "run-4".into(),
    );
    assert_eq!(mac.findings(), vec![changed]);
}

#[test]
fn a_known_closed_file_replaced_by_a_link_to_another_closed_file_is_told_as_first_read() {
    // Its first reading by attributes quiets only itself: where it now leads is told.
    let mut mac = Closed::new("places-closed-link", watched::AUTOSTART_KIND);
    let daemons = mac.sys.join("Library/LaunchDaemons");
    let elsewhere = mac.sys.join("Library/Example");
    for folder in [&daemons, &elsewhere] {
        std::fs::create_dir_all(folder).unwrap();
    }
    let plist = daemons.join("org.example.helper.plist");
    closed_file(&plist, "<plist/>\n");
    mac.pass("run-1", 10);
    // The store as a build before attributes wrote it: the file placed, its content a
    // reading of nothing that another account's closed file was not given.
    let tx = mac.conn.transaction().unwrap();
    tx.execute("DELETE FROM assertion WHERE predicate = 'has_content'", [])
        .unwrap();
    tx.execute(
        "UPDATE coverage SET completeness = 'none', reason = ?1, cause = ?2 WHERE kind = ?3",
        [watched::CLOSED, Cause::NotGiven.literal(), watched::CONTENT],
    )
    .unwrap();
    tx.commit().unwrap();
    let target = elsewhere.join("helper.plist");
    closed_file(&target, "<plist><dict/></plist>\n");
    std::fs::remove_file(&plist).unwrap();
    std::os::unix::fs::symlink(&target, &plist).unwrap();
    mac.pass("run-2", 20);
    let read = mac
        .content("/Library/LaunchDaemons/org.example.helper.plist")
        .unwrap();
    assert!(read.starts_with(watched::ATTRIBUTES), "{read}");
    let rules: Vec<String> = mac.findings().into_iter().map(|f| f.0).collect();
    assert_eq!(rules, ["watched.first-read"]);
}

#[test]
fn a_file_read_by_its_attributes_is_a_file_whose_content_was_not_read_until_a_reading_fails() {
    // A client that knows nothing of attributes must not take such a file for one read.
    let mut mac = Closed::new("places-closed-count", watched::SUDO_KIND);
    let policy = mac.sys.join("etc/sudoers");
    std::fs::create_dir_all(policy.parent().unwrap()).unwrap();
    closed_file(&policy, "root ALL = (ALL) ALL\n");
    mac.pass("run-1", 10);
    let counts = |w: &crate::contract::v1::WatchedPlaces| {
        let kind = (w.kinds.iter()).find(|k| k.kind == watched::SUDO).unwrap();
        let noted = kind.attributes_only_note.is_some();
        (w.content_not_read, kind.attributes_only, noted)
    };
    assert_eq!(counts(&mac.watched(10)), (1, 1, true));
    // Among the status's problems the reading by attributes is a content not given, and a
    // full reading of a kind with nothing there, which also has a note, read nothing.
    mac.kind = watched::AUTH_KIND;
    mac.pass("run-1b", 15);
    let st = status::state(&mac.conn, &mac.dir, &mac.sys, 15).unwrap();
    let class_of = |kind: &str| {
        (st.problems.groups.iter())
            .find(|g| g.reader == watched::READER && g.kind == kind)
            .map(|g| (g.class, g.reason.clone()))
    };
    let content = class_of(watched::CONTENT);
    assert_eq!(
        content,
        Some(("not_given", Some(watched::ATTRIBUTES_ONLY.into())))
    );
    assert_eq!(class_of(watched::AUTH_KIND).unwrap().0, "read_nothing");
    mac.kind = watched::SUDO_KIND;
    // Read by the account it belongs to, the closed file fails: still not read, and no
    // longer read by its attributes, though the fact that reading left stays.
    mac.owner = true;
    mac.pass("run-2", 20);
    assert!(mac.content("/etc/sudoers").is_some());
    assert_eq!(counts(&mac.watched(20)), (1, 0, false));
}

#[test]
fn a_finding_about_an_entry_last_seen_as_a_dangling_link_claims_neither_content_nor_attributes() {
    // What its last observation saw was neither the content, nor its presence alone, nor its
    // attributes: the finding leaves each unsaid.
    let mut mac = Closed::new("places-dangling", watched::AUTOSTART_KIND);
    mac.owner = true;
    let daemons = mac.sys.join("Library/LaunchDaemons");
    std::fs::create_dir_all(&daemons).unwrap();
    let plist = daemons.join("org.example.helper.plist");
    std::fs::write(&plist, "<plist/>\n").unwrap();
    mac.pass("run-1", 10);
    std::fs::remove_file(&plist).unwrap();
    std::os::unix::fs::symlink(mac.sys.join("Library/Missing.plist"), &plist).unwrap();
    assert_eq!(mac.pass("run-2", 20), 1);
    let path = "/Library/LaunchDaemons/org.example.helper.plist";
    assert_eq!(mac.content(path).as_deref(), Some("dangling link"));
    let id = (findings::all(&mac.conn, 1000).unwrap().into_iter())
        .next()
        .unwrap()
        .id;
    let one = crate::finding_answer::one(&mac.conn, &id, &[], false, 20)
        .unwrap()
        .unwrap();
    let Some(Body::PlaceChanged(p)) = one.evidence.and_then(|e| e.body) else {
        panic!("place changed");
    };
    assert_eq!((p.presence_only, p.attributes_only), (None, None));
}

#[test]
fn a_change_of_mode_alone_of_a_file_still_closed_is_a_change_of_it() {
    use std::os::unix::fs::PermissionsExt;
    let mut mac = Closed::new("places-closed-mode", watched::SUDO_KIND);
    let policy = mac.sys.join("etc/sudoers");
    std::fs::create_dir_all(policy.parent().unwrap()).unwrap();
    closed_file(&policy, "root ALL = (ALL) ALL\n");
    assert_eq!(mac.pass("run-1", 10), 0);
    // Its group may now read it; its owner, and so this account, still may not.
    std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o040)).unwrap();
    assert_eq!(mac.pass("run-2", 20), 1);
    // The row of the store holds the permission bits as they are now, and nothing else.
    let read = mac.content("/etc/sudoers").unwrap();
    assert!(read.starts_with(watched::ATTRIBUTES), "{read}");
    assert!(read.contains(", mode 0040, "), "{read}");
    let about = "file:machine:mac//etc/sudoers".to_string();
    let changed = (
        "watched.sudo-policy".into(),
        about,
        Some("changed".into()),
        "run-2".into(),
    );
    assert_eq!(mac.findings(), vec![changed]);
}

#[test]
fn the_sudoers_policy_closed_to_this_account_is_watched_by_its_attributes() {
    use std::os::unix::fs::PermissionsExt;
    let mut mac = Closed::new("places-sudoers", watched::SUDO_KIND);
    let (policy, folder) = (mac.sys.join("etc/sudoers"), mac.sys.join("etc/sudoers.d"));
    std::fs::create_dir_all(&folder).unwrap();
    closed_file(&policy, "root ALL = (ALL) ALL\n");
    assert_eq!(mac.pass("run-1", 10), 0);
    let read = mac.content("/etc/sudoers").unwrap();
    assert!(read.starts_with(watched::ATTRIBUTES), "{read}");
    // Its content reading is full, with what it rests on, and nothing of it is presence only.
    let row: (String, Option<String>) = mac
        .conn
        .query_row(
            "SELECT completeness, reason FROM coverage WHERE kind = ?1 AND scope = ?2",
            [watched::CONTENT, "file:machine:mac//etc/sudoers"],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(row, ("full".into(), Some(watched::ATTRIBUTES_ONLY.into())));
    // Read unchanged again and again, it raises nothing.
    for (run, at) in [("run-2", 20), ("run-3", 30)] {
        assert_eq!(mac.pass(run, at), 0);
    }
    let w = mac.watched(30);
    let kind = (w.kinds.iter()).find(|k| k.kind == watched::SUDO).unwrap();
    let counted = (kind.files, kind.attributes_only, kind.presence_only);
    assert_eq!(counted, (1, 1, 0));
    assert_eq!(
        kind.attributes_only_note.as_deref(),
        Some(watched::ATTRIBUTES_ONLY)
    );
    assert_eq!(kind.presence_only_note.as_deref(), None);

    let entry = folder.join("example");
    let about = |path: &str| format!("file:machine:mac/{path}");
    let found = |path: &str, change: &str, run: &str| {
        let rule = "watched.sudo-policy".to_string();
        (rule, about(path), Some(change.to_string()), run.to_string())
    };
    // A new file in the folder, then a change of the policy's size, then the file gone.
    closed_file(&entry, "example ALL = (ALL) NOPASSWD: ALL\n");
    assert_eq!(mac.pass("run-4", 40), 1);
    closed_file(&policy, "root ALL = (ALL) ALL\nexample ALL = (ALL) ALL\n");
    assert_eq!(mac.pass("run-5", 50), 1);
    std::fs::remove_file(&entry).unwrap();
    mac.pass("run-6", 60);
    let expected = vec![
        found("/etc/sudoers", "changed", "run-5"),
        found("/etc/sudoers.d/example", "gone", "run-6"),
    ];
    let mut all = mac.findings();
    all.sort();
    assert_eq!(all, expected);
    // The finding on the policy says its content was not read, and never that it was.
    let id = (findings::all(&mac.conn, 1000).unwrap().into_iter())
        .find(|f| f.about == about("/etc/sudoers"))
        .unwrap()
        .id;
    let one = crate::finding_answer::one(&mac.conn, &id, &[], false, 60)
        .unwrap()
        .unwrap();
    let Some(Body::PlaceChanged(p)) = one.evidence.and_then(|e| e.body) else {
        panic!("place changed");
    };
    assert_eq!((p.attributes_only, p.presence_only), (Some(true), None));
    // Opened to this account, its mode changes and its content is read: a change.
    std::fs::set_permissions(&policy, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(mac.pass("run-7", 70), 0);
    let read = mac.content("/etc/sudoers").unwrap();
    assert!(read.starts_with("sha256:"), "{read}");
    let mut all = mac.findings();
    all.sort();
    assert_eq!(all[0], found("/etc/sudoers", "changed", "run-7"));
}
