use super::*;

/// A calm store at `NOW` with a finished full check, current vulnerability feeds, an installed
/// collector and a live watcher that read `quiet_log`, so nothing else keeps `status` from calm.
fn calm_scene(
    tag: &str,
) -> (
    crate::common::Scratch,
    PathBuf,
    PathBuf,
    std::fs::File,
    String,
) {
    let (dir, root) = installed_root(tag);
    let store = dir.join("store.db");
    let watcher = watching(&dir, &root);
    let quiet_log = git(1, "kept") + &created("kept");
    log_file(&root, NAME, &quiet_log, 10);
    core_reads_at(&store, &root, NOW);
    {
        let mut conn = store::open(&store).unwrap();
        let tx = conn.transaction().unwrap();
        let modified = crate::figures::iso(NOW);
        tx.execute(
            "INSERT OR REPLACE INTO meta (key, value)
             VALUES ('machine', 'machine:mac'), ('machine_name', 'mac')",
            [],
        )
        .unwrap();
        store::put_entity(&tx, "machine:mac").unwrap();
        for feed in crate::osv::FEEDS {
            tx.execute(
                "INSERT INTO feed_reading (source, run_id, at, outcome, entries)
                 VALUES (?1, 'run-1', ?2, 'read', 1)",
                rusqlite::params![feed.source, NOW],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO advisory (source, id, modified, kind, summary, severity, cvss,
                     aliases, cwe_ids, first_run, first_seen_at, written_run, written_at)
                 VALUES (?1, 'GHSA-0000-0000-0001', ?2, 'vulnerability', 'invented', 'LOW',
                     '[]', '[]', '[]', 'run-1', ?3, 'run-1', ?3)",
                rusqlite::params![feed.source, modified, NOW],
            )
            .unwrap();
        }
        store::journal_note(&tx, NOW, "run-1", "run_started", "").unwrap();
        store::journal_note(&tx, NOW, "run-1", "run_finished", "").unwrap();
        tx.commit().unwrap();
    }
    (dir, root, store, watcher, quiet_log)
}

/// The evaluator fields of a `Status` message, in the shape `matches` gives them.
fn status_evaluator(s: &v1::Status) -> (Option<i32>, Option<i32>, Option<String>) {
    let l = s.event_level.as_ref().unwrap();
    (
        l.evaluator_state,
        l.evaluator_behind,
        l.evaluator_reason_text.clone(),
    )
}

#[test]
fn a_status_is_not_calm_while_lines_of_the_event_log_wait_unread() {
    let (dir, root, store, _watcher, quiet_log) = calm_scene("status-held-unread");
    // Baseline: evaluator is current and status is calm.
    assert_eq!(
        evaluator_of(&asked(&dir, &root, None, LIMIT, NOW)).0,
        v1::EvaluatorState::Current
    );
    let before = crate::status_answer(&store, NOW).unwrap();
    assert_eq!(
        (before.headline, before.headline_because.clone()),
        (v1::Headline::Calm as i32, vec![]),
        "baseline not calm: not_covered={:?}, this_mac={:?}, event_level={:?}",
        before.not_covered,
        before.this_mac,
        before.event_level
    );

    // A full check starts and holds the store (check lock, run lock, open write transaction).
    std::fs::create_dir_all(dir.join(crate::osv::FOLDER)).unwrap();
    let mut check = crate::osv::lock_check(&dir, "run-2").unwrap();
    check.stage(v1::CheckStage::Downloading, NOW);
    {
        let conn = store::open(&store).unwrap();
        store::journal_note(&conn, NOW, "run-2", "run_started", "").unwrap();
    }
    let _run_lock = store::lock_run(&store).unwrap().unwrap();
    check.stage(v1::CheckStage::Packages, NOW);
    check.hold_store();
    let mut writer = store::open(&store).unwrap();
    let _tx = writer.transaction().unwrap();

    // One matching line arrives past where the store says the evaluator read, older than LATE.
    log_file(&root, NAME, &(quiet_log + &dd(2, "kept")), 0);
    let late = NOW + LATE + 1;

    // `immunity matches` reports the evaluator behind because the check holds the store.
    assert_eq!(
        evaluator_of(&asked(&dir, &root, None, LIMIT, late)),
        (v1::EvaluatorState::Behind, v1::BehindReason::StoreHeld)
    );

    // `immunity status` judges over the watcher's root and reports `catching_up` for `evaluator`.
    let status = crate::status_answer(&store, late).unwrap();
    assert!(status.running);
    assert_eq!(
        (status.headline, status.headline_because.clone()),
        (
            v1::Headline::CatchingUp as i32,
            vec![v1::HeadlineBecause::Evaluator as i32]
        )
    );
    assert_eq!(
        status_evaluator(&status),
        (
            Some(v1::EvaluatorState::Behind as i32),
            Some(v1::BehindReason::StoreHeld as i32),
            None
        )
    );
}

#[test]
fn a_running_check_with_no_waiting_line_stays_calm() {
    let (dir, root, store, _watcher, quiet_log) = calm_scene("status-held-quiet");
    std::fs::create_dir_all(dir.join(crate::osv::FOLDER)).unwrap();
    let mut check = crate::osv::lock_check(&dir, "run-2").unwrap();
    check.stage(v1::CheckStage::Downloading, NOW);
    {
        let conn = store::open(&store).unwrap();
        store::journal_note(&conn, NOW, "run-2", "run_started", "").unwrap();
    }
    let _run_lock = store::lock_run(&store).unwrap().unwrap();
    check.stage(v1::CheckStage::Packages, NOW);
    check.hold_store();
    let mut writer = store::open(&store).unwrap();
    let _tx = writer.transaction().unwrap();
    // An incomplete line without a newline is not a whole line waiting.
    log_file(&root, NAME, &(quiet_log + "{\"schema"), 0);
    let status = crate::status_answer(&store, NOW + LATE + 1).unwrap();
    assert!(status.running);
    assert_eq!(
        (status.headline, status.headline_because.clone()),
        (v1::Headline::Calm as i32, vec![])
    );
    assert_eq!(
        status_evaluator(&status),
        (Some(v1::EvaluatorState::Current as i32), None, None)
    );
}

#[test]
fn status_and_matches_agree_on_every_evaluator_state_and_reason() {
    // One table over every state the evaluator can report: both commands read the same store,
    // watcher lock and watcher's system root and return the same state, behind reason and failure
    // reason.
    let same = |dir: &Path, root: &Path, now: i64| {
        let m = asked(dir, root, None, LIMIT, now).evaluated.unwrap();
        let m_behind = (m.state == v1::EvaluatorState::Behind as i32).then_some(m.behind);
        let s = crate::status_answer(&dir.join("store.db"), now).unwrap();
        let got = status_evaluator(&s);
        assert_eq!(got, (Some(m.state), m_behind, m.reason_text), "{s:?}");
        got
    };
    let late = NOW + LATE + 1;
    // current
    let (dir, root, _, _w, quiet_log) = calm_scene("agree-current");
    assert_eq!(
        same(&dir, &root, NOW),
        (Some(v1::EvaluatorState::Current as i32), None, None)
    );
    // no_watcher
    let (dir, root, _, w, _) = calm_scene("agree-no-watcher");
    drop(w);
    assert_eq!(
        same(&dir, &root, NOW),
        (
            Some(v1::EvaluatorState::Behind as i32),
            Some(v1::BehindReason::NoWatcher as i32),
            None
        )
    );
    // catching_up
    let (dir, root, _, w, _) = calm_scene("agree-catching-up");
    drop(w);
    let _lock = store::lock_watch(&dir).unwrap().unwrap();
    std::fs::write(
        dir.join(store::WATCH_LOCK),
        format!("1791000000\nheartbeat 9 {}\nready", root.display()),
    )
    .unwrap();
    assert_eq!(
        same(&dir, &root, NOW),
        (
            Some(v1::EvaluatorState::Behind as i32),
            Some(v1::BehindReason::CatchingUp as i32),
            None
        )
    );
    // not_advancing, including while `packages` gathers before taking the store, then store_held
    // once the check takes the store.
    let (dir, root, store, _w, _) = calm_scene("agree-waiting");
    log_file(&root, NAME, &(quiet_log.clone() + &dd(2, "kept")), 0);
    assert_eq!(
        same(&dir, &root, late),
        (
            Some(v1::EvaluatorState::Behind as i32),
            Some(v1::BehindReason::NotAdvancing as i32),
            None
        )
    );
    std::fs::create_dir_all(dir.join(crate::osv::FOLDER)).unwrap();
    let mut check = crate::osv::lock_check(&dir, "run-2").unwrap();
    {
        let conn = store::open(&store).unwrap();
        store::journal_note(&conn, NOW, "run-2", "run_started", "").unwrap();
    }
    check.stage(v1::CheckStage::Downloading, NOW);
    check.stage(v1::CheckStage::Packages, NOW);
    assert_eq!(
        same(&dir, &root, late),
        (
            Some(v1::EvaluatorState::Behind as i32),
            Some(v1::BehindReason::NotAdvancing as i32),
            None
        )
    );
    check.hold_store();
    assert_eq!(
        same(&dir, &root, late),
        (
            Some(v1::EvaluatorState::Behind as i32),
            Some(v1::BehindReason::StoreHeld as i32),
            None
        )
    );
    // failed (watcher failure)
    let (dir, root, store, _w, _) = calm_scene("agree-failed");
    store::open(&store)
        .unwrap()
        .execute(
            "INSERT INTO watcher_failed (what, at, detail) VALUES ('events', ?1, 'invented')",
            [NOW],
        )
        .unwrap();
    assert_eq!(
        same(&dir, &root, NOW),
        (
            Some(v1::EvaluatorState::Failed as i32),
            None,
            Some("invented".to_string())
        )
    );
}

#[test]
fn during_downloading_a_silent_evaluator_with_a_line_waiting_is_not_advancing_in_both_commands() {
    let (dir, root, store, _w, quiet_log) = calm_scene("status-downloading");
    std::fs::create_dir_all(dir.join(crate::osv::FOLDER)).unwrap();
    let mut check = crate::osv::lock_check(&dir, "run-2").unwrap();
    {
        let conn = store::open(&store).unwrap();
        store::journal_note(&conn, NOW, "run-2", "run_started", "").unwrap();
    }
    log_file(&root, NAME, &(quiet_log + &dd(2, "kept")), 0);
    let late = NOW + LATE + 1;
    // Before any stage is written, and during `downloading`, the check does not hold the run lock.
    for noted in [false, true] {
        if noted {
            check.stage(v1::CheckStage::Downloading, NOW);
        }
        assert_eq!(
            evaluator_of(&asked(&dir, &root, None, LIMIT, late)),
            (v1::EvaluatorState::Behind, v1::BehindReason::NotAdvancing),
            "{noted}"
        );
        let status = crate::status_answer(&store, late).unwrap();
        assert!(status.running, "{noted}");
        assert_eq!(
            (status.headline, status.headline_because.clone()),
            (
                v1::Headline::InPart as i32,
                vec![v1::HeadlineBecause::Evaluator as i32]
            ),
            "{noted}"
        );
        assert_eq!(
            status_evaluator(&status),
            (
                Some(v1::EvaluatorState::Behind as i32),
                Some(v1::BehindReason::NotAdvancing as i32),
                None
            ),
            "{noted}"
        );
    }
}

#[test]
fn between_a_checks_commit_and_the_end_of_tidying_a_waiting_line_keeps_status_out_of_calm() {
    let (dir, root, store, _w, quiet_log) = calm_scene("status-tidying");
    std::fs::create_dir_all(dir.join(crate::osv::FOLDER)).unwrap();
    let mut check = crate::osv::lock_check(&dir, "run-2").unwrap();
    for stage in [
        v1::CheckStage::Downloading,
        v1::CheckStage::Packages,
        v1::CheckStage::Projects,
        v1::CheckStage::Lockfiles,
        v1::CheckStage::Places,
        v1::CheckStage::Software,
        v1::CheckStage::Events,
        v1::CheckStage::Saving,
    ] {
        check.stage(stage, NOW);
        if stage == v1::CheckStage::Packages {
            check.hold_store();
        }
    }
    {
        let conn = store::open(&store).unwrap();
        store::journal_note(&conn, NOW, "run-2", "run_started", "").unwrap();
        store::journal_note(&conn, NOW, "run-2", "run_finished", "").unwrap();
    }
    let run_lock = store::lock_run(&store).unwrap().unwrap();
    log_file(&root, NAME, &(quiet_log + &dd(2, "kept")), 0);
    let status = crate::status_answer(&store, NOW + LATE + 1).unwrap();
    assert!(!status.running);
    assert_eq!(
        (status.headline, status.headline_because.clone()),
        (
            v1::Headline::CatchingUp as i32,
            vec![v1::HeadlineBecause::Evaluator as i32]
        )
    );
    assert_eq!(
        status_evaluator(&status),
        (
            Some(v1::EvaluatorState::Behind as i32),
            Some(v1::BehindReason::StoreHeld as i32),
            None
        )
    );
    // Once tidying ends and the locks drop, the stage file remains on disk, and a silent
    // evaluator is no longer `store_held`: it is `not_advancing`.
    run_lock.unlock().unwrap();
    check.release_for_test();
    let after = crate::status_answer(&store, NOW + LATE + 1).unwrap();
    assert_eq!(
        status_evaluator(&after),
        (
            Some(v1::EvaluatorState::Behind as i32),
            Some(v1::BehindReason::NotAdvancing as i32),
            None
        )
    );
}

#[test]
fn a_silent_evaluator_while_another_writer_holds_the_run_lock_asks_for_no_turn_on_for_as_long_as_a_watcher_s_pass_may_take()
 {
    // A reading of the watcher's or a command holds the run lock, and the evaluator waits for it
    // to write: turning on again does nothing for that. Past the time a watcher's pass may take, the
    // wait is a stall whoever holds the lock, as the watcher judges its own evaluator.
    let (_dir, root, store, _w, quiet_log) = calm_scene("status-run-lock-held");
    log_file(&root, NAME, &(quiet_log + &dd(2, "kept")), 0);
    let _run_lock = store::lock_run(&store).unwrap().unwrap();
    let evaluator = |now: i64| {
        let s = crate::status_answer(&store, now).unwrap();
        let c = s
            .conditions
            .iter()
            .find(|c| c.because == v1::HeadlineBecause::Evaluator as i32)
            .unwrap();
        (c.reason.clone(), c.course, c.recovery.clone())
    };
    assert_eq!(
        evaluator(NOW + LATE + 1),
        (
            crate::headline::reason::EVALUATOR_CATCHING_UP.to_string(),
            v1::Course::Passing as i32,
            None
        )
    );
    let past = NOW + crate::watcher::STALLED.as_secs() as i64 + 1;
    assert_eq!(
        evaluator(past),
        (
            crate::headline::reason::EVALUATOR_NOT_ADVANCING.to_string(),
            v1::Course::Standing as i32,
            Some(crate::headline::recovery::TURN_ON.to_string())
        )
    );
}

#[test]
fn without_an_installed_event_level_status_omits_evaluator_fields_and_keeps_its_headline() {
    let (dir, root, store, w, _) = calm_scene("status-not-installed");
    // Collector not installed under the watcher's root (even though the store recorded `running`
    // from another root).
    let empty_root = dir.join("empty-root");
    std::fs::create_dir_all(&empty_root).unwrap();
    drop(w);
    let w = watching(&dir, &empty_root);
    let absent = crate::status_answer(&store, NOW + LATE + 1).unwrap();
    assert_eq!(
        (absent.headline, absent.headline_because.clone()),
        (v1::Headline::Calm as i32, vec![])
    );
    assert_eq!(status_evaluator(&absent), (None, None, None));
    // Collector recorded as `not_installed` in the store too.
    drop(w);
    let _w = watching(&dir, &root);
    std::fs::remove_file(root.join(events::PLIST)).unwrap();
    core_reads_at(&store, &root, NOW + 1);
    let not_installed = crate::status_answer(&store, NOW + 1).unwrap();
    assert_eq!(
        not_installed.event_level.as_ref().unwrap().state,
        v1::CollectorState::NotInstalled as i32
    );
    assert_eq!(
        (
            not_installed.headline,
            not_installed.headline_because.clone()
        ),
        (v1::Headline::Calm as i32, vec![])
    );
    assert_eq!(status_evaluator(&not_installed), (None, None, None));
}

#[test]
fn an_unreadable_or_missing_log_folder_keeps_status_in_part_with_the_reason_and_never_calm() {
    use std::os::unix::fs::PermissionsExt;
    for gone in [false, true] {
        let (_dir, root, store, _w, _) = calm_scene(&format!("status-log-unreadable-{gone}"));
        let log = root.join(events::LOG);
        match gone {
            true => std::fs::remove_dir_all(&log).unwrap(),
            false => {
                std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o000)).unwrap()
            }
        }
        let status = crate::status_answer(&store, NOW).unwrap();
        if !gone {
            std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert_eq!(
            (status.headline, status.headline_because.clone()),
            (
                v1::Headline::InPart as i32,
                vec![v1::HeadlineBecause::Evaluator as i32]
            ),
            "{gone}"
        );
        let (st, behind, reason) = status_evaluator(&status);
        assert_eq!(
            (st, behind),
            (Some(v1::EvaluatorState::Failed as i32), None),
            "{gone}"
        );
        assert!(reason.is_some_and(|r| !r.is_empty()), "{gone}");
    }
}

#[test]
fn a_status_with_no_live_watcher_says_no_watcher_and_reads_no_system_root() {
    use std::os::unix::fs::PermissionsExt;
    let (_dir, root, store, w, quiet_log) = calm_scene("status-no-watcher-reads-nothing");
    drop(w);
    let log = root.join(events::LOG);
    let want = (
        Some(v1::EvaluatorState::Behind as i32),
        Some(v1::BehindReason::NoWatcher as i32),
        None,
    );
    let check = || {
        let s = crate::status_answer(&store, NOW + LATE + 1).unwrap();
        assert_eq!(status_evaluator(&s), want);
    };
    log_file(&root, NAME, &(quiet_log + &dd(2, "kept")), 0);
    check();
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o000)).unwrap();
    check();
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::remove_dir_all(&log).unwrap();
    check();
    std::fs::remove_file(root.join(events::PLIST)).unwrap();
    check();
}

#[test]
fn a_status_judges_the_evaluator_over_the_root_its_watcher_s_lock_file_names() {
    let (dir, root_a, store, w, quiet_log) = calm_scene("status-watchers-root");
    let (_dir_b, root_b) = installed_root("status-watchers-root-b");
    log_file(&root_b, NAME, &(quiet_log.clone() + &dd(2, "kept")), 0);
    let late = NOW + LATE + 1;
    let current = (Some(v1::EvaluatorState::Current as i32), None, None);
    let stalled = (
        Some(v1::EvaluatorState::Behind as i32),
        Some(v1::BehindReason::NotAdvancing as i32),
        None,
    );
    assert_eq!(
        status_evaluator(&crate::status_answer(&store, late).unwrap()),
        current
    );
    drop(w);
    let w = watching(&dir, &root_b);
    assert_eq!(
        status_evaluator(&crate::status_answer(&store, late).unwrap()),
        stalled
    );
    // Flip: root_a gets a waiting line and root_b has none; status still follows the watcher.
    log_file(&root_a, NAME, &(quiet_log + &dd(2, "kept")), 0);
    std::fs::remove_file(root_b.join(events::LOG).join(NAME)).unwrap();
    assert_eq!(
        status_evaluator(&crate::status_answer(&store, late).unwrap()),
        current
    );
    drop(w);
    let _w = watching(&dir, &root_a);
    assert_eq!(
        status_evaluator(&crate::status_answer(&store, late).unwrap()),
        stalled
    );
}
