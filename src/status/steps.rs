//! The steps of the status: what `state` reads of the event level and what that makes of this Mac,
//! the sections `message` fills, and what the rules judge now for `rules_now_of`.

use super::*;

/// The event level served at `now` from what the store holds of it and one look at the
/// collector's files under `root`, and that look.
pub(super) fn served_level(
    conn: &Connection,
    root: &Path,
    failed: &[crate::watcher::Failure],
    now: i64,
) -> Res<(Option<crate::events::Level>, Option<crate::events::Source>)> {
    // One look at the collector's files under `root` once a reading of it is stored: whether it
    // is there is served from the look, never from the store (`events::serve`), as right after
    // `immunity off`, which stops the watcher first; and the evaluator is judged by it.
    let stored = crate::events::level(conn, now)?;
    let look = match &stored {
        Some(_) => Some(crate::events::source_now(conn, root, now)?),
        None => None,
    };
    let mut event_level = crate::events::serve(
        stored,
        crate::watcher::events_failed(failed),
        look.as_ref(),
        now,
    );
    // A takeover can precede the next stored reading. Never report the earlier job's
    // cap alongside the single daemon, even when its cap cannot be read.
    if let Some(level) = &mut event_level
        && let Some(job) = crate::events::collector_job(root)
    {
        level.silent_after = job.silent_after;
        level.cap = Some(job.cap);
    }
    Ok((event_level, look))
}

/// Lowers `this_mac` to watched in part, from what failed in the watcher and from the event level
/// as it is served, and adds the events the level records.
pub(super) fn judge_by_events(
    this_mac: &mut crate::covered::ThisMac,
    event_level: Option<&crate::events::Level>,
    failed: &[crate::watcher::Failure],
) {
    let events_failed = failed.iter().any(|f| f.what == crate::watcher::EVENTS);
    let full_check_failed = failed.iter().any(|f| f.what == crate::watcher::FULL_CHECK);
    // A collector that cannot be read, records nothing, or lost events since the latest
    // full check leaves this Mac watched in part. A later full check reads what the unseen
    // moment could have left. The day's caveats and `rules.judged` still report the loss.
    // Deleting a log file after it was read is no loss. An uninstalled or paused collector
    // is a limit that `not_covered` reports.
    if this_mac.state == "watched"
        && (events_failed
            || full_check_failed
            || event_level.is_some_and(|l| {
                [
                    crate::events::FAILED,
                    crate::events::REFUSED,
                    crate::events::FAILING,
                    crate::events::SILENT,
                ]
                .contains(&l.state.as_str())
                    || (l.state == crate::events::RUNNING && l.lost_since_check())
            }))
    {
        this_mac.state = "watched_in_part";
    }
    // Events (program starts and file events) are watched only while the level records them.
    if let Some(l) = event_level.filter(|l| l.state == crate::events::RUNNING) {
        this_mac.watched.push((
            crate::covered::EVENTS,
            l.last_day.starts + l.files.last_day.files,
            "events",
        ));
    }
}

/// What the answer says with a store or without one: the fixed limits, the rules, the watcher, the
/// login job and the store's file, with every other section absent.
pub(super) fn base_message(
    conn: Option<&Connection>,
    state: Option<&State>,
    running: bool,
    path: &Path,
    now: i64,
) -> Res<crate::contract::v1::Status> {
    use crate::contract::v1;
    use crate::escaped::whole;
    // The state's one reading of the watcher's lock file; without a store, a reading of its own.
    let watcher = match state {
        Some(st) => &st.watcher,
        None => &crate::watcher::Lock::read(&store::home(path)),
    };
    let mut out = v1::Status {
        format: CONTRACT_FORMAT,
        answered_at: now,
        running,
        // The fixed limits, then the autorun points not checked on the macOS this Mac runs.
        cannot_judge: CANNOT_JUDGE
            .iter()
            .map(|s| s.to_string())
            .chain(crate::autorun::not_checked_said(
                crate::autorun::MacOs::this_mac(),
            ))
            .collect(),
        rules: Some(rules_now(
            state.and_then(|s| s.event_level.as_ref()),
            state.is_some_and(State::log_read),
        )),
        watching: crate::watcher::watcher(watcher, conn)?,
        answers_note: findings::ANSWERS_NOTE.to_string(),
        login_job_installed: login_job_installed(path),
        watcher_restarting_since_at: watcher.restarting_since(now),
        ..Default::default()
    };
    out.store = Some(v1::StoreFile {
        path_text: whole(&path.display().to_string()),
        exists: state.is_some(),
        view_sections: match state {
            Some(_) => view_paths::section_files(path)
                .into_iter()
                .map(|(anchor, file)| v1::ViewSection {
                    section: anchor.to_string(),
                    path_text: whole(&file.display().to_string()),
                })
                .collect(),
            None => Vec::new(),
        },
    });
    Ok(out)
}

/// What the store says of itself, into `out`: its id and history, how far its journal goes, and
/// when the login job was last turned on and off.
pub(super) fn store_sections(conn: &Connection, out: &mut crate::contract::v1::Status) -> Res<()> {
    use crate::contract::v1;
    use crate::escaped::whole;
    out.store_id = Some(crate::store::id(conn)?);
    let history = crate::store::history(conn)?;
    out.history = Some(v1::StoreHistory {
        since: history.since,
        reset: history.reset.map(|so| v1::StoreReset {
            at: so.at,
            via: crate::contract::value_of::<v1::Via>(so.via.literal()),
            reason_text: so.reason.as_ref().map(crate::secrets::Text::said),
            set_aside_text: whole(&so.set_aside),
            reason_cuts: so
                .reason
                .as_ref()
                .map(crate::secrets::reason_cuts)
                .unwrap_or_default(),
        }),
    });
    // Of the same state of the store as what needs a look: the caller reads `state` and this in
    // one transaction.
    out.journal_seq = Some(findings::journal_seq(conn)?);
    let latest = |entry: &str| {
        conn.query_row(
            "SELECT seq, at FROM journal WHERE run_id = ?1 AND entry = ?2
             ORDER BY seq DESC LIMIT 1",
            [JOURNAL_RUN, entry],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
        )
        .optional()
    };
    let (on, off) = (latest("turned_on")?, latest("turned_off")?);
    (out.turned_on_at, out.turned_off_at) = (on.map(|e| e.1), off.map(|e| e.1));
    // Which came last by the journal's order: a clock set back between the two changes nothing.
    out.turned_on_latest = on.or(off).map(|_| on > off);
    Ok(())
}

/// The sections that rest on the latest finished run, into `out`, from its summary `s`; one never
/// read is given to `absent` with the reason.
pub(super) fn finished_run_sections(
    conn: &Connection,
    st: &State,
    s: &Summary,
    now: i64,
    out: &mut crate::contract::v1::Status,
    absent: &mut dyn FnMut(&str, &str),
) -> Res<()> {
    use crate::contract::v1;
    use crate::escaped::whole;
    let t = &s.totals;
    out.last_finished_run = Some(v1::FinishedCheck {
        check: Some(mark(&s.run)),
        first_run: s.first_run,
        readings: Some(v1::CheckReadings {
            partial: n(t.partial),
            failed: n(t.none),
            not_repeated: n(t.not_repeated),
            machines_unread: n(t.machines_unread),
        }),
        since_previous_run: (!s.first_run).then(|| v1::SinceCheck {
            added: n(s.since.added),
            changed: n(s.since.changed),
            removed: n(s.since.removed),
        }),
        unknown: if s.first_run {
            Vec::new()
        } else {
            unknown(t).into_iter().map(str::to_string).collect()
        },
        set_aside: s.set_aside,
    });
    let sv = &s.servers;
    out.estate = Some(v1::Estate {
        machines: n(t.machines),
        servers: n(sv.known),
        servers_offered: n(sv.offered),
        servers_read: n(sv.read),
        servers_in_last_check: n(sv.in_last_check),
        servers_checked_in_last_check: n(sv.checked_in_last_check),
        server_check_at: sv.last_check_at,
        server_check_oldest_at: sv.oldest_check_at,
        servers_system_not_given: n(sv.system_not_given),
        own_devices: n(sv.own_devices),
        other_devices: n(sv.other_devices),
        machines_set_aside: n(sv.set_aside),
        machines_seen_after_owner_word_text: sv.seen.iter().map(|m| whole(m)).collect(),
        checkouts: n(t.checkouts),
        components: n(t.components),
    });
    match &s.watched {
        Some(w) => out.watched = Some(covered::watched_message(st, s, w, now)),
        None => absent("watched", "watched places have never been read"),
    }
    let compared = &s.vulnerabilities.catalogue_compared;
    out.threats = Some(threats_message(s.catalogue.as_ref(), compared));
    let feeds: Vec<v1::FeedState> = s.feeds.iter().map(|f| feed_message(f, &s.run.id)).collect();
    out.vulnerability_data = Some(v1::VulnerabilityData {
        matched: feeds.iter().all(|f| f.matched),
        feeds,
    });
    out.vulnerabilities = Some(crate::vulnerability_answer::totals_of_with(
        conn,
        now,
        &s.vulnerabilities,
        Some(&st.coverage),
        Some(st.this_mac.machine.as_deref()),
    )?);
    match &s.integrity {
        Some(i) => out.integrity = Some(crate::integrity::message(i)),
        None => absent("integrity", "installed software has never been read"),
    }
    out.no_reader_for = Some(v1::NoReaderFor {
        items: s
            .no_reader_for
            .iter()
            .take(NO_READER_SHOWN)
            .map(|r| v1::NoReader {
                what: r.what.clone(),
                what_text: r.name.as_deref().map(whole),
                where_count: n(r.places),
            })
            .collect(),
    });
    Ok(())
}

/// What needs a look, with its evidence and totals, and what was answered outside the app, into
/// `out`, from the findings of `st`.
pub(super) fn findings_sections(
    conn: &Connection,
    st: &State,
    now: i64,
    out: &mut crate::contract::v1::Status,
) -> Res<()> {
    use crate::contract::v1;
    use crate::escaped::whole;
    // Every finding, so that a finding named from another (a verdict's) is given by reference.
    let found = &st.found;
    let items: Vec<findings::Item> = found.iter().map(findings::item).collect();
    let refs = crate::finding_answer::refs(&items);
    let prepared =
        crate::finding_answer::Prepared::with_affecting(conn, found, Some(&st.affecting), now)?;
    let all = &st.needs;
    let judged = prepared.judged_harmless(conn, all)?;
    // The cut is taken per source, in the one order, urgent first: up to `NEEDS_SHOWN` of
    // the core's findings and up to as many of the responder's, so that neither source
    // can push the other's findings out of the list. Within a source the order puts urgent
    // findings first, so its cut never drops an urgent finding while it keeps one that is
    // not; `urgent_total` says how many urgent ones there are over both.
    let mut taken = [0; 2];
    let mut kept: Vec<&findings::Item> = Vec::new();
    for i in all {
        let source = usize::from(i.rule == crate::verdict::RULE);
        taken[source] += 1;
        if taken[source] <= NEEDS_SHOWN {
            kept.push(i);
        }
    }
    let of = kept.iter().filter_map(|i| prepared.found(&i.id));
    let rests = crate::finding_answer::Rests::of(conn, of, &prepared.checkouts)?;
    let mut shown = Vec::new();
    for i in kept {
        let evidence = match prepared.found(&i.id) {
            Some(f) => (crate::finding_answer::evidence_with(&prepared, conn, f, &rests)?)
                .map(|body| v1::Evidence { body: Some(body) }),
            None => None,
        };
        shown.push(v1::LookFinding {
            finding: Some(prepared.listed(conn, i, &refs, &judged)?),
            meaning: i.words.meaning.to_string(),
            advice: i.words.advice.to_string(),
            value_text: i.value.as_deref().map(whole),
            technique_text: i.technique.map(whole),
            change: i.change.as_deref().map(crate::finding_answer::change_of),
            evidence,
        });
    }
    out.needs_a_look = Some(v1::NeedsALook {
        items: shown,
        total: n(all.len()),
        urgent_total: n(all.iter().filter(|i| i.urgent()).count()),
        by_rule: by_rule(all),
        grouped_total: Some(n(grouped_count(all.iter()))),
        urgent_grouped_total: Some(n(grouped_count(all.iter().filter(|i| i.urgent())))),
        judged_harmless_total: n(judged.len()),
    });
    let outside: Vec<&findings::Item> = st
        .answered
        .iter()
        .filter(|i| i.answer.as_ref().is_some_and(|a| a.via.outside_app()))
        .collect();
    out.answered_outside_app = Some(v1::AnsweredOutsideApp {
        total: n(outside.len()),
        items: outside
            .iter()
            .take(NEEDS_SHOWN)
            .map(|i| prepared.listed(conn, i, &refs, &judged))
            .collect::<rusqlite::Result<_>>()?,
    });
    Ok(())
}

/// How much of the last day's events the rules judged, and the sentence that says why not all:
/// from the event level while it is `running`, and while its log is also read, `watching`.
pub(super) fn judged_now(
    running: Option<&crate::events::Level>,
    watching: Option<&crate::events::Level>,
) -> (crate::contract::v1::Judged, Option<&'static str>) {
    use crate::contract::v1;
    let starts_whole = watching.is_none_or(|l| l.last_day.starts_whole());
    let files_whole = watching.is_none_or(crate::events::Level::files_whole);
    match watching {
        None => (
            v1::Judged::None,
            Some(match running {
                Some(_) => "Nothing reads the event log, so no event is judged now.",
                None => "The event level is not running, so no event is judged now.",
            }),
        ),
        Some(_) => match (starts_whole, files_whole) {
            (true, true) if watching.is_none_or(|l| l.last_day.forks_lost == 0) => {
                (v1::Judged::All, None)
            }
            (true, true) => (
                v1::Judged::Part,
                Some(
                    "Over the last day some forks of processes were lost, so a rule that reads the arguments of a program's parent could not judge every program start.",
                ),
            ),
            (false, true) => (
                v1::Judged::Part,
                Some(
                    "Over the last day some program starts were lost, could not be read or were deleted before they were read, so the rules judged only those that were read.",
                ),
            ),
            (true, false) => (
                v1::Judged::Part,
                Some(
                    "Over the last day some file events were lost, could not be read or were deleted before they were read, so the rules judged only those that were read.",
                ),
            ),
            (false, false) => (
                v1::Judged::Part,
                Some(
                    "Over the last day some program starts and file events were lost, could not be read or were deleted before they were read, so the rules judged only those that were read.",
                ),
            ),
        },
    }
}
