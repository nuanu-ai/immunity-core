//! Case `first_check_with_sessions` of the hard-conditions stand.
//!
//! Question: on a Mac whose coding agents left many large session files, does a full check on a
//! new store (and the check after it) finish without holding the store for more than two seconds
//! in the `projects` stage?

use crate::env::{StandMac, build_large_mac, developer_git};
use crate::large_mac::SMALL_SPEC;
use crate::measure::{Figures, is_small};
use crate::phase::{PhaseResult, PhaseSpec, phase_figure, phase_status_word, run_phase};
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

const FULL_SESSION_FILES: usize = 2_544;
const FULL_SESSION_BYTES: usize = 3_300_000;
const SMALL_SESSION_FILES: usize = 16;
const SMALL_SESSION_BYTES: usize = 300_000;

const PROJECTS_STAGE_LIMIT_MS: u64 = 2_000;
const FULL_CHECK_LIMIT: Duration = Duration::from_secs(300);
const SMALL_CHECK_LIMIT: Duration = Duration::from_secs(60);
/// Wait past `agent_folders::SETTLE_NS` (1 s) after writing the invented session files so the
/// first check records them as settled and the second check can trust their unchanged stat.
const SESSION_SETTLE_WAIT: Duration = Duration::from_millis(1_100);

#[test]
#[ignore]
pub fn first_check_with_sessions() {
    let Some(git) = developer_git() else {
        eprintln!(
            "first_check_with_sessions: not run: no developer folder with git answered /usr/bin/xcode-select --print-path"
        );
        return;
    };

    let small = is_small();
    let spec = SMALL_SPEC;
    let (session_files, session_bytes, check_limit) = if small {
        (SMALL_SESSION_FILES, SMALL_SESSION_BYTES, SMALL_CHECK_LIMIT)
    } else {
        (FULL_SESSION_FILES, FULL_SESSION_BYTES, FULL_CHECK_LIMIT)
    };

    let mac = StandMac::new("stand-first-check-with-sessions");
    let layout = build_large_mac(&mac, &git, spec);
    let checkouts_count = layout.checkouts.len();
    let folders_made = layout.folders_made;

    let session_total_bytes = write_session_files(
        &mac.home().join("dev"),
        &layout.sessions_root,
        spec.repos,
        session_files,
        session_bytes,
    );
    std::thread::sleep(SESSION_SETTLE_WAIT);

    let store_dir = mac.scratch.join("store-sessions");
    fs::create_dir_all(&store_dir).unwrap();
    let store = store_dir.join("store.db");

    let mut figs = Figures::create("first_check_with_sessions");
    let mut results: Vec<PhaseResult> = Vec::with_capacity(2);

    for (name, first) in [("first", true), ("second", false)] {
        let res = run_phase(
            &mac,
            &store,
            &layout.sessions_root,
            &layout.checkouts,
            PhaseSpec {
                name,
                busy: false,
                first,
                limit: check_limit,
            },
        );

        let projects_ms = res.stage_ms.get("projects").copied().unwrap_or(0);
        let lockfiles_ms = res.stage_ms.get("lockfiles").copied().unwrap_or(0);
        let status_word = phase_status_word(&res);
        let note = format!(
            "{status_word} projects={projects_ms}ms lockfiles={:.1}s sessions={session_files}x{:.1}M checkouts={checkouts_count} tracked={}",
            lockfiles_ms as f64 / 1000.0,
            session_bytes as f64 / 1_000_000.0,
            if res.tracked_lockfiles_ok {
                "ok"
            } else {
                "DIFF"
            }
        );

        let mut fig = phase_figure(
            "first_check_with_sessions",
            spec,
            checkouts_count,
            folders_made,
            &res,
            note,
        );
        let obj = fig.as_object_mut().unwrap();
        obj.insert("projects_stage_ms".to_string(), json!(projects_ms));
        obj.insert("session_files".to_string(), json!(session_files));
        obj.insert("session_file_bytes".to_string(), json!(session_bytes));
        obj.insert(
            "session_total_bytes".to_string(),
            json!(session_total_bytes),
        );
        figs.write(&fig);

        results.push(res);
    }

    for r in &results {
        assert!(
            r.finished && !r.stopped && r.outcome_ok,
            "first_check_with_sessions phase {} did not finish with a finished-check outcome (finished={} stopped={} outcome_ok={} wall_ms={} projects_ms={})",
            r.name,
            r.finished,
            r.stopped,
            r.outcome_ok,
            r.usage.wall_ms,
            r.stage_ms.get("projects").copied().unwrap_or(0),
        );
    }
    for r in &results {
        assert!(
            r.tracked_lockfiles_ok,
            "first_check_with_sessions phase {}: tracked lockfiles not accounted for in immunity project answers: {:?}",
            r.name, r.tracked_missing
        );
    }
    if !small {
        let violations: Vec<String> = results
            .iter()
            .filter_map(|r| {
                let projects_ms = r.stage_ms.get("projects").copied().unwrap_or(0);
                (projects_ms > PROJECTS_STAGE_LIMIT_MS).then(|| {
                    format!(
                        "{}: projects_stage_ms={} > limit {}ms",
                        r.name, projects_ms, PROJECTS_STAGE_LIMIT_MS
                    )
                })
            })
            .collect();
        assert!(
            violations.is_empty(),
            "first_check_with_sessions full-mode projects stage limit exceeded: {}",
            violations.join("; ")
        );
    }
}

/// Writes `total_files` session files of at least `target_bytes` each, spread evenly across the
/// `repos` repository session folders under `sessions_root`. Each line is about 4 KB of invented
/// JSON naming that repository's working folder (`"cwd"`). Returns total bytes written.
fn write_session_files(
    dev_dir: &Path,
    sessions_root: &Path,
    repos: usize,
    total_files: usize,
    target_bytes: usize,
) -> u64 {
    assert!(repos > 0, "repos must be non-zero");
    let filler = "an invented line of a session, said by nobody. ".repeat(85);
    let mut repo_templates: Vec<(PathBuf, String)> = Vec::with_capacity(repos);
    for r in 0..repos {
        let repo_name = format!("repo-{r:03}");
        let repo_dir = dev_dir.join(&repo_name);
        let sess_dir = sessions_root.join(&repo_name);
        fs::create_dir_all(&sess_dir).unwrap();
        let line = format!(
            "{{\"type\":\"assistant\",\"cwd\":\"{}\",\"message\":{{\"content\":\"{filler}\"}}}}\n",
            repo_dir.display()
        );
        let text = line.repeat(target_bytes / line.len() + 1);
        repo_templates.push((sess_dir, text));
    }

    let next = AtomicUsize::new(0);
    let total_bytes = AtomicU64::new(0);
    let workers = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(4)
        .min(8)
        .min(total_files.max(1));

    std::thread::scope(|s| {
        for _ in 0..workers {
            let next = &next;
            let total_bytes = &total_bytes;
            let repo_templates = &repo_templates;
            s.spawn(move || {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= total_files {
                        break;
                    }
                    let r = i % repos;
                    let f = i / repos;
                    let (sess_dir, text) = &repo_templates[r];
                    fs::write(sess_dir.join(format!("extra-{f:05}.jsonl")), text).unwrap();
                    total_bytes.fetch_add(text.len() as u64, Ordering::Relaxed);
                }
            });
        }
    });

    total_bytes.load(Ordering::Relaxed)
}
