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
    let before = crate::status_answer(&store, &root, NOW).unwrap();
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

    // `immunity status` judges over the root it is given and reports `catching_up` for `evaluator`.
    let status = crate::status_answer(&store, &root, late).unwrap();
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
fn a_server_set_aside_is_no_fault_whatever_its_last_visit_left() {
    // The check does not visit a machine the person retired or disowned, so a fault of its last
    // visit would stand for good. The same of a server no statement covers stays a fault.
    let (_dir, root, store, _watcher, _) = calm_scene("status-set-aside");
    let web = "machine:web-1";
    let read = |scope: &str, kind: &str, completeness: &str, cause| {
        let mut conn = store::open(&store).unwrap();
        let tx = conn.transaction().unwrap();
        store::put_entity(&tx, scope).unwrap();
        tx.execute(
            "INSERT OR IGNORE INTO coverage_kind (name) VALUES (?1)",
            [kind],
        )
        .unwrap();
        let r = store::Reading {
            reader: crate::servers::READER,
            scope,
            kind,
            // The container's reading is of an earlier check, and this one did not repeat it.
            run_id: if scope.starts_with("container:") {
                "run-0"
            } else {
                "run-1"
            },
            at: NOW,
            observed_at: NOW - 10,
        };
        let gap = store::Gap::of(cause);
        store::put_coverage(&tx, &r, completeness, Some("not read"), &gap).unwrap();
        tx.commit().unwrap();
    };
    let failed = store::Cause::Failed;
    read(web, crate::servers::VISIT, "none", failed);
    read(web, crate::servers::PACKAGES, "none", failed);
    read(
        &format!("container:{web}/blog"),
        crate::servers::VARIABLES,
        "none",
        failed,
    );
    let status = || crate::status_answer(&store, &root, NOW).unwrap();
    let gaps = |s: &v1::Status| {
        let r = s.last_finished_run.as_ref().unwrap().readings.unwrap();
        (r.failed, r.machines_unread, r.not_repeated)
    };
    assert_eq!(status().headline, v1::Headline::InPart as i32);
    assert_eq!(gaps(&status()), (2, 1, 3));
    let say = |at: i64| {
        let mut conn = store::open(&store).unwrap();
        let tx = conn.transaction().unwrap();
        let machine = [web.to_string()];
        let (said, via) = (crate::owner::RETIRED, store::Via::Command);
        crate::owner::say(&tx, web, &machine, said, "moved", via, at, "owner-1").unwrap();
        tx.commit().unwrap();
    };
    say(NOW);
    let set_aside = status();
    assert_eq!(
        (set_aside.headline, set_aside.conditions.len()),
        (v1::Headline::Calm as i32, 0),
        "{:?}",
        set_aside.conditions
    );
    // Nor is it a gap of the check that carries it: the two left are of this Mac.
    assert_eq!(gaps(&set_aside), (0, 0, 2));
    // Seen alive after the statement it is counted again and still not visited: no fault either.
    say(NOW - 60);
    read(web, crate::servers::PACKAGES, "partial", failed);
    let seen = status();
    let alive = seen.estate.unwrap().machines_seen_after_owner_word_text;
    assert_eq!(alive, ["web-1"]);
    assert_eq!(seen.headline, v1::Headline::Calm as i32);
    // Another server's failed visit is a fault as before.
    read("machine:web-2", crate::servers::VISIT, "none", failed);
    assert_eq!(status().headline, v1::Headline::InPart as i32);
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
    let status = crate::status_answer(&store, &root, NOW + LATE + 1).unwrap();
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
        let s = crate::status_answer(&dir.join("store.db"), root, now).unwrap();
        let got = status_evaluator(&s);
        assert_eq!(got, (Some(m.state), m_behind, m.reason_text), "{s:?}");
        // The collector records all along: the rules watch only while something reads its log, so
        // not before a watcher that starts has its evaluator, though it is catching up by then.
        let unread = crate::watcher::Lock::read(dir).evaluator().is_none()
            || got.0 == Some(v1::EvaluatorState::Failed as i32)
            || [v1::BehindReason::NoWatcher, v1::BehindReason::NotAdvancing]
                .iter()
                .any(|why| got.1 == Some(*why as i32));
        let rules = s.rules.unwrap();
        let watching = rules.watching == Some(true) && rules.watching_rules > Some(0);
        let judged = rules.judged != v1::Judged::None as i32;
        assert_eq!((watching, judged), (!unread, !unread), "{got:?}");
        got
    };
    let late = NOW + STALLED + 1;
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
    // The same of a watcher that starts and has no evaluator yet: nobody reads the log.
    std::fs::write(
        dir.join(store::WATCH_LOCK),
        format!("1791000000\nheartbeat - {}\nready", root.display()),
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
    let late = NOW + STALLED + 1;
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
        let status = crate::status_answer(&store, &root, late).unwrap();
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
fn an_evaluator_silent_for_less_than_the_watchers_own_stall_is_behind_and_asks_for_nothing() {
    // It had read to the end of the log, and one line waits since: behind, never current, and
    // no step for the person until its watcher would take it as stalled.
    let (dir, root, store, _w, quiet_log) = calm_scene("status-short-silence");
    log_file(&root, NAME, &(quiet_log + &dd(2, "kept")), 0);
    let turn_on = Some("turn_on".to_string());
    for (silent, headline, why, recovery) in [
        (
            LATE + 1,
            v1::Headline::CatchingUp,
            v1::BehindReason::CatchingUp,
            None,
        ),
        (
            30,
            v1::Headline::CatchingUp,
            v1::BehindReason::CatchingUp,
            None,
        ),
        (
            31,
            v1::Headline::InPart,
            v1::BehindReason::NotAdvancing,
            turn_on,
        ),
    ] {
        assert_eq!(
            evaluator_of(&asked(&dir, &root, None, LIMIT, NOW + silent)),
            (v1::EvaluatorState::Behind, why),
            "{silent}"
        );
        let s = crate::status_answer(&store, &root, NOW + silent).unwrap();
        assert_eq!(s.headline(), headline, "{silent}");
        assert_eq!(s.conditions.len(), 1, "{silent}");
        assert_eq!(s.conditions[0].recovery, recovery, "{silent}");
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
    let status = crate::status_answer(&store, &root, NOW + LATE + 1).unwrap();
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
    let after = crate::status_answer(&store, &root, NOW + STALLED + 1).unwrap();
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
fn a_silent_evaluator_while_another_writer_holds_the_run_lock_asks_for_no_turn_on_for_as_long_as_the_holder_may_take()
 {
    // A reading of the watcher's or a command holds the run lock, and the evaluator waits for it
    // to write: turning on again does nothing for that. Past the time a watcher that is ready
    // may go untouched, it is a stall whoever holds the lock, the evaluator itself included.
    let (dir, root, store, _w, quiet_log) = calm_scene("status-run-lock-held");
    log_file(&root, NAME, &(quiet_log + &dd(2, "kept")), 0);
    let _run_lock = store::lock_run(&store).unwrap().unwrap();
    let evaluator = |now: i64| {
        let s = crate::status_answer(&store, &root, now).unwrap();
        let c = s
            .conditions
            .iter()
            .find(|c| c.because == v1::HeadlineBecause::Evaluator as i32)
            .unwrap();
        (c.reason.clone(), c.course, c.recovery.clone())
    };
    assert_eq!(
        evaluator(NOW + STALLED + 1),
        (
            crate::headline::reason::EVALUATOR_CATCHING_UP.to_string(),
            v1::Course::Passing as i32,
            None
        )
    );
    let not_advancing = (
        crate::headline::reason::EVALUATOR_NOT_ADVANCING.to_string(),
        v1::Course::Standing as i32,
        Some("turn_on".to_string()),
    );
    let untouched = NOW + crate::watcher::UNTOUCHED.as_secs() as i64;
    let catching_up = crate::headline::reason::EVALUATOR_CATCHING_UP;
    assert_eq!(evaluator(untouched).0, catching_up);
    assert_eq!(evaluator(untouched + 1), not_advancing);
    // While the watcher starts, its first reading marks its progress and holds the run lock for
    // as long as it takes, up to the wait the watcher gives its own evaluator for that lock.
    let starting = format!("1791000000\nheartbeat {EVALUATOR} {}", root.display());
    std::fs::write(dir.join(store::WATCH_LOCK), starting).unwrap();
    let limit = NOW + crate::watcher::CHECK_LIMIT.as_secs() as i64;
    assert_eq!(evaluator(limit).0, catching_up);
    assert_eq!(evaluator(limit + 1), not_advancing);
}

#[test]
fn without_an_installed_event_level_status_omits_evaluator_fields_and_keeps_its_headline() {
    let (dir, root, store, w, _) = calm_scene("status-not-installed");
    // Collector not installed under the root status looks at (even though the store recorded
    // `running` from another root).
    let empty_root = dir.join("empty-root");
    std::fs::create_dir_all(&empty_root).unwrap();
    drop(w);
    let w = watching(&dir, &empty_root);
    let absent = crate::status_answer(&store, &empty_root, NOW + LATE + 1).unwrap();
    assert_eq!(
        (absent.headline, absent.headline_because.clone()),
        (v1::Headline::Calm as i32, vec![])
    );
    assert_eq!(status_evaluator(&absent), (None, None, None));
    // Collector recorded as `not_installed` in the store too.
    drop(w);
    let _w = watching(&dir, &root);
    std::fs::remove_file(root.join(events::PLIST)).unwrap();
    let _ = std::fs::remove_file(
        root.join(events::PLIST)
            .with_file_name("ai.nuanu.immunity.core.event-filter.plist"),
    );
    core_reads_at(&store, &root, NOW + 1);
    let not_installed = crate::status_answer(&store, &root, NOW + 1).unwrap();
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
        let status = crate::status_answer(&store, &root, NOW).unwrap();
        if !gone {
            std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        // The look that cannot read the log serves the level failed, with its reason.
        assert_eq!(
            (status.headline, status.headline_because.clone()),
            (
                v1::Headline::InPart as i32,
                vec![
                    v1::HeadlineBecause::NotCovered as i32,
                    v1::HeadlineBecause::EventLevel as i32
                ]
            ),
            "{gone}"
        );
        let level = status.event_level.as_ref().unwrap();
        assert_eq!(level.state, v1::CollectorState::Failed as i32, "{gone}");
        assert!(
            level.reason_text.as_deref().is_some_and(|r| !r.is_empty()),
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

/// `line`, one line of these tests, as of an event that happened `ago` seconds before `NOW`.
fn happened(line: &str, ago: i64) -> String {
    let (before, rest) = line.split_once(r#""time":""#).unwrap();
    let (_, after) = rest.split_once('"').unwrap();
    let time = crate::figures::iso(NOW - ago).replace('Z', ".000002Z");
    format!(r#"{before}"time":"{time}"{after}"#)
}

/// The sensor's delay and when it was measured, as `immunity matches` and `immunity status`
/// both give them.
fn sensor_delay_of(dir: &Path, root: &Path) -> (Option<u64>, Option<i64>) {
    let c = asked(dir, root, None, LIMIT, NOW).collector.unwrap();
    let s = crate::status_answer(&dir.join("store.db"), root, NOW).unwrap();
    let l = s.event_level.unwrap();
    let matches = (c.sensor_delay_seconds, c.sensor_delay_at);
    assert_eq!((l.sensor_delay_seconds, l.sensor_delay_at), matches);
    matches
}

#[test]
fn both_answers_give_the_time_from_the_newest_event_to_the_log_s_last_write() {
    let (dir, root, ..) = calm_scene("sensor-delay");
    let old = happened(&git(1, "kept"), 900);
    log_file(
        &root,
        NAME,
        &(old.clone() + &happened(&git(2, "kept"), 32)),
        10,
    );
    assert_eq!(sensor_delay_of(&dir, &root), (Some(22), Some(NOW - 10)));
    // Written in the second it happened: a delay of 0 is known.
    log_file(
        &root,
        NAME,
        &(old.clone() + &happened(&git(2, "kept"), 10)),
        10,
    );
    assert_eq!(sensor_delay_of(&dir, &root), (Some(0), Some(NOW - 10)));
    // A file event the filter let go while the sensor held too much holds its time alone.
    let let_go = r#"{"schema_version":1,"seq_num":2,"time":"","event":{"create":{}}}"#;
    let text = old + &happened(let_go, 32) + "\n";
    log_file(&root, NAME, &text, 10);
    assert_eq!(sensor_delay_of(&dir, &root), (Some(22), Some(NOW - 10)));
}

#[test]
fn the_delay_is_of_the_last_whole_line_with_a_time_however_long_what_follows_it() {
    let (dir, root, ..) = calm_scene("sensor-delay-tail");
    let whole = happened(&git(1, "kept"), 900) + &happened(&git(2, "kept"), 32);
    let cut = happened(&git(3, "kept"), 11);
    let half = &cut[..cut.len() / 2];
    // A long line, and one still being written, each longer than the first part of the end read.
    let long = |n: usize| "a".repeat(n);
    let marker = "{\"unreadable\":true}\n";
    for after in [
        half.to_string(),
        cut.trim_end().to_string(),
        marker.to_string(),
        format!("{half}{}", long(1 << 20)),
        format!("{marker}{}", long(5 << 20)),
    ] {
        log_file(&root, NAME, &(whole.clone() + &after), 10);
        assert_eq!(sensor_delay_of(&dir, &root).0, Some(22), "{}", after.len());
    }
}

#[test]
fn the_delay_is_of_the_file_written_last_that_holds_anything() {
    let (dir, root, ..) = calm_scene("sensor-delay-files");
    let next = "exec-20261004T000013-20261004T040000.jsonl";
    log_file(&root, NAME, &happened(&git(1, "kept"), 300), 100);
    log_file(&root, next, &happened(&git(2, "kept"), 15), 10);
    assert_eq!(sensor_delay_of(&dir, &root), (Some(5), Some(NOW - 10)));
    // The collector went on to a new file and has written nothing there.
    log_file(&root, next, "", 10);
    assert_eq!(sensor_delay_of(&dir, &root), (Some(200), Some(NOW - 100)));
}

#[test]
fn a_delay_that_cannot_be_established_is_absent_and_never_0() {
    let (dir, root, ..) = calm_scene("sensor-delay-unknown");
    let line = happened(&git(1, "kept"), 32);
    let absent = (None, None);
    for (what, text) in [
        ("an empty log", String::new()),
        ("no whole line", line.trim_end().to_string()),
        ("no time", "{\"unreadable\":true}\n".to_string()),
        ("a time ahead of the file's", happened(&git(1, "kept"), 9)),
        (
            "nothing with a time in the longest line's length",
            format!("{line}{}", "a".repeat(crate::event_log::files::LINE)),
        ),
    ] {
        log_file(&root, NAME, &text, 10);
        assert_eq!(sensor_delay_of(&dir, &root), absent, "{what}");
    }
    log_file(&root, NAME, &line, 10);
    let file = root.join(events::LOG).join(NAME);
    let mode = std::os::unix::fs::PermissionsExt::from_mode;
    std::fs::set_permissions(&file, mode(0o000)).unwrap();
    assert_eq!(sensor_delay_of(&dir, &root), absent, "a log not readable");
    std::fs::remove_file(&file).unwrap();
    assert_eq!(sensor_delay_of(&dir, &root), absent, "no log file");
}

#[test]
fn a_collector_that_does_not_run_gives_no_delay() {
    let (dir, root, ..) = calm_scene("sensor-delay-stopped");
    let line = happened(&git(1, "kept"), 32);
    log_file(&root, NAME, &line, 10);
    assert_eq!(sensor_delay_of(&dir, &root).0, Some(22));
    let state = || {
        let c = asked(&dir, &root, None, LIMIT, NOW).collector.unwrap();
        c.state()
    };
    // Refused: `eslogger` printed it after the last write.
    let said = root.join(events::LOG).join(events::ESLOGGER_SAID);
    std::fs::write(&said, "ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED\n").unwrap();
    assert_eq!(state(), v1::CollectorState::Refused);
    assert_eq!(sensor_delay_of(&dir, &root), (None, None));
    std::fs::remove_file(&said).unwrap();
    // Silent: nothing written for longer than the limit, by the calendar alone.
    let conn = store::open(&dir.join("store.db")).unwrap();
    conn.execute("DELETE FROM meta WHERE key = 'event_level_awake'", [])
        .unwrap();
    log_file(&root, NAME, &happened(&line, 7200), 3600);
    assert_eq!(state(), v1::CollectorState::Silent);
    assert_eq!(sensor_delay_of(&dir, &root), (None, None));
    // Paused, then removed whole.
    log_file(&root, NAME, &line, 10);
    let tidy = root.join(events::TIDY_PLIST);
    std::fs::write(&tidy, "<plist/>").unwrap();
    for plist in [events::PLIST, events::FILTER_PLIST] {
        std::fs::remove_file(root.join(plist)).unwrap();
    }
    assert_eq!(state(), v1::CollectorState::Paused);
    assert_eq!(sensor_delay_of(&dir, &root), (None, None));
    std::fs::remove_file(&tidy).unwrap();
    assert_eq!(state(), v1::CollectorState::NotInstalled);
    assert_eq!(sensor_delay_of(&dir, &root), (None, None));
}

#[test]
fn polling_an_empty_page_costs_the_same_with_many_unrelated_findings() {
    let (dir, root, path, _watcher, _) = calm_scene("matches-empty-history");
    let poll = || store::steps::counted(|| asked(&dir, &root, None, LIMIT, NOW));
    let (before, steps) = poll();
    assert!(before.matches.is_empty() && before.not_judged.is_empty());

    let mut conn = store::open(&path).unwrap();
    let tx = conn.transaction().unwrap();
    for i in 0..100 {
        let file = format!("file:machine:mac/item-{i}");
        store::put_entity(&tx, &file).unwrap();
        findings::occur(&tx, "watched.autostart", &file, "new", "run-1", NOW).unwrap();
    }
    tx.commit().unwrap();
    let (after, cost) = poll();
    assert_eq!(after, before);
    assert!(
        steps > 0 && cost <= steps,
        "{cost} steps with history, {steps} without"
    );
}

#[test]
fn a_lost_fork_alone_keeps_the_collector_from_running_and_the_rules_from_having_judged_all() {
    let (dir, root, store, _watcher, mut log) = calm_scene("fork-lost-alone");
    let mut forked = |seq: u64, after: Option<&str>| {
        log += &format!(
            r#"{{"schema_version":1,"seq_num":{seq},"time":"2026-10-04T00:05:02.000002Z","event":{{"fork":{{"child":{{"audit_token":{{"pid":402,"pidversion":{}}},"start_time":null,"executable":{{"path":"/bin/zsh"}}}}}}}},"process":{{"audit_token":{{"pid":401,"pidversion":9401}}}}}}"#,
            9401 + seq
        );
        log += "\n";
        // Each reading in a row of counts of its own, so each answer holds one fork.
        let at = NOW + 20 * seq as i64;
        log_file(&root, NAME, &log, 0);
        core_reads_at(&store, &root, at);
        let m = asked(&dir, &root, after, LIMIT, at);
        let s = crate::status_answer(&store, &root, at).unwrap();
        let lost = s.event_level.unwrap().forks_lost.unwrap().last_day;
        let said = (
            m.evaluated.unwrap().forks_lost,
            m.collector.unwrap().state(),
            lost,
            s.rules.unwrap().judged(),
        );
        (said, m.continue_after.unwrap())
    };
    use v1::{CollectorState as C, Judged};
    let (_, place) = forked(1, None);
    let (said, place) = forked(2, Some(&place));
    assert_eq!(said, (0, C::Running, 0, Judged::All));
    let (said, _) = forked(4, Some(&place));
    assert_eq!(said, (1, C::Behind, 1, Judged::Part));
}
