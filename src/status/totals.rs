//! What the status says about the store after a run. Counted here because which readings
//! count as having read nothing is the answer's choice, not the store's.

use crate::store;
use rusqlite::{Connection, params};

/// What the status says about the store after a run.
pub struct Totals {
    /// Machines, each counted once however many names it has.
    pub machines: i64,
    pub checkouts: i64,
    pub components: i64,
    pub partial: i64,
    pub none: i64,
    /// Machines this run tried to read and could read nothing on.
    pub machines_unread: i64,
    /// Readings made by earlier runs whose scope this run did not read at all:
    /// nothing is known about what changed in them. A scope that is gone is not counted.
    pub not_repeated: i64,
}

pub fn totals(
    tx: &Connection,
    run_id: &str,
    groups: &[Vec<String>],
    latest: &[crate::store::Latest],
) -> rusqlite::Result<Totals> {
    let one = |sql: &str| tx.query_row(sql, [run_id], |row| row.get::<_, i64>(0));
    let run_scopes: std::collections::HashSet<String> = tx
        .prepare("SELECT DISTINCT scope FROM coverage WHERE run_id = ?1")?
        .query_map([run_id], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let not_repeated = latest
        .iter()
        .filter(|r| !run_scopes.contains(&r.scope))
        .count() as i64;
    Ok(Totals {
        machines: groups.len() as i64,
        checkouts: store::checkouts(tx)?,
        // Read through the live facts, which are as many as the Mac holds things. The range of
        // component ids in `assertion_subject` reads every `part_of` the history keeps, which
        // grows with each check: 2.5 s on a store of 1 GiB that is mostly history. Only the
        // readers that write it are named, so the index passes over the facts of the others,
        // most of them of watched files.
        components: tx.query_row(
            "SELECT COUNT(DISTINCT subject) FROM assertion
             WHERE layer = 'live' AND reader IN (?1, ?2, ?3, ?4) AND predicate = 'part_of'",
            store::COMPONENT_READERS,
            |row| row.get(0),
        )?,
        // A partial reading that never made an assertion has nothing that could be removed.
        partial: one("SELECT COUNT(*) FROM coverage c
             WHERE run_id = ?1 AND completeness = 'partial'
               AND EXISTS (SELECT 1 FROM assertion a WHERE a.layer IN ('live', 'retracted')
                             AND a.reader = c.reader
                             AND a.scope = c.scope AND a.kind = c.kind)")?,
        // Folders macOS asks permission for were not looked into, which is not a reading
        // that read nothing: they are told apart, under what is not covered. The event level
        // keeps no facts, so a reading of it that read nothing hides no change of one.
        none: tx.query_row(
            "SELECT COUNT(*) FROM coverage WHERE run_id = ?1 AND completeness = 'none'
               AND kind NOT IN (?2, ?3, ?4)",
            params![
                run_id,
                crate::guarded::KIND,
                crate::events::KIND,
                crate::events::KIND_FILES
            ],
            |row| row.get::<_, i64>(0),
        )?,
        // Every machine's id begins with `machine:`, up to `;`, the character after `:`. The `+`
        // keeps SQLite on the run's own rows, not on every reading of every machine.
        machines_unread: one("SELECT COUNT(*) FROM (SELECT scope FROM coverage
             WHERE run_id = ?1 AND +scope >= 'machine:' AND +scope < 'machine;'
             GROUP BY scope HAVING MAX(completeness != 'none') = 0)")?,
        not_repeated,
    })
}
