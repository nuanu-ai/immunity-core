//! The latest run in the journal: started, finished, and full check.

use rusqlite::{Connection, OptionalExtension};

/// A run as the journal records it.
pub struct RunMark {
    pub id: String,
    pub started_at: i64,
    pub finished_at: Option<i64>,
}

/// The latest run that started, by the order of the journal, finished or not.
pub fn latest_run(conn: &Connection) -> rusqlite::Result<Option<RunMark>> {
    let started: Option<(String, i64)> = conn
        .query_row(
            "SELECT run_id, at FROM journal WHERE entry = 'run_started' ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((id, started_at)) = started else {
        return Ok(None);
    };
    let finished_at = conn.query_row(
        "SELECT MAX(at) FROM journal WHERE entry = 'run_finished' AND run_id = ?1",
        [&id],
        |r| r.get(0),
    )?;
    Ok(Some(RunMark {
        id,
        started_at,
        finished_at,
    }))
}

/// The `run_finished` entries of full checks, as rows of the journal, read `FROM (FULL_CHECKS)`:
/// a run told to read less than a full check reads says so with `run_narrowed` and is not one
/// (`main::narrowed`). Everything that asks for the latest full check asks it here.
pub const FULL_CHECKS: &str = "SELECT * FROM journal WHERE entry = 'run_finished'
    AND run_id NOT IN (SELECT run_id FROM journal WHERE entry = 'run_narrowed')";

/// The latest run that finished, a full check or not. A run writes in one transaction, so what
/// the store holds is what this run left, with the owner's word since.
pub fn latest_finished(conn: &Connection) -> rusqlite::Result<Option<RunMark>> {
    latest_of(conn, "SELECT * FROM journal WHERE entry = 'run_finished'")
}

/// The latest full check that finished (`FULL_CHECKS`): what the status is as fresh as, and
/// what the event level counts since.
pub fn latest_check(conn: &Connection) -> rusqlite::Result<Option<RunMark>> {
    latest_of(conn, FULL_CHECKS)
}

/// The latest run of the `run_finished` entries `finished` selects.
fn latest_of(conn: &Connection, finished: &str) -> rusqlite::Result<Option<RunMark>> {
    let finished: Option<(String, i64)> = conn
        .query_row(
            &format!("SELECT run_id, at FROM ({finished}) ORDER BY seq DESC LIMIT 1"),
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((id, at)) = finished else {
        return Ok(None);
    };
    let started: Option<i64> = conn.query_row(
        "SELECT MIN(at) FROM journal WHERE entry = 'run_started' AND run_id = ?1",
        [&id],
        |r| r.get(0),
    )?;
    Ok(Some(RunMark {
        id,
        started_at: started.unwrap_or(at),
        finished_at: Some(at),
    }))
}
