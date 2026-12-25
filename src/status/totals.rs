//! What the status says about the store after a run. Counted here because which readings
//! count as having read nothing is the answer's choice, not the store's.

use crate::store;
use rusqlite::Connection;

/// What the status says about the store after a run. The server check's readings of a machine set
/// aside are in no count of what was not read (`of_set_aside`).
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
    standing: &[crate::owner::Standing],
) -> rusqlite::Result<Totals> {
    let all = |sql: &str| tx.query_row(sql, [], |row| row.get::<_, i64>(0));
    let aside: std::collections::BTreeSet<&str> = (latest.iter())
        .filter(|r| super::of_set_aside(r, standing))
        .map(|r| r.scope.as_str())
        .collect();
    let aside = serde_json::json!(aside).to_string();
    // The readings of the run, `c`, that count here.
    let one = |sql: &str, more: &[&str]| {
        let counted = "SELECT * FROM coverage WHERE run_id = ?1
             AND NOT (reader = ?2 AND scope IN (SELECT value FROM json_each(?3)))";
        tx.query_row(
            &format!("WITH c AS ({counted}) {sql}"),
            rusqlite::params_from_iter([run_id, crate::servers::READER, &aside].iter().chain(more)),
            |row| row.get::<_, i64>(0),
        )
    };
    let run_scopes: std::collections::HashSet<String> = tx
        .prepare("SELECT DISTINCT scope FROM coverage WHERE run_id = ?1")?
        .query_map([run_id], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let not_repeated = latest
        .iter()
        .filter(|r| !run_scopes.contains(&r.scope) && !super::of_set_aside(r, standing))
        .count() as i64;
    Ok(Totals {
        machines: groups.len() as i64,
        checkouts: store::checkouts(tx)?,
        // Read through the live facts, which are as many as the Mac holds things. The range of
        // component ids in `assertion_subject` reads every `part_of` the history keeps, which
        // grows with each check: 2.5 s on a store of 1 GiB that is mostly history.
        components: all("SELECT COUNT(DISTINCT subject) FROM assertion
             WHERE layer = 'live' AND predicate = 'part_of'")?,
        // A partial reading that never made an assertion has nothing that could be removed.
        partial: one(
            "SELECT COUNT(*) FROM c
             WHERE completeness = 'partial'
               AND EXISTS (SELECT 1 FROM assertion a WHERE a.layer IN ('live', 'retracted')
                             AND a.reader = c.reader
                             AND a.scope = c.scope AND a.kind = c.kind)",
            &[],
        )?,
        // Folders macOS asks permission for were not looked into, which is not a reading
        // that read nothing: they are told apart, under what is not covered. The event level
        // keeps no facts, so a reading of it that read nothing hides no change of one.
        none: one(
            "SELECT COUNT(*) FROM c WHERE completeness = 'none'
               AND kind NOT IN (?4, ?5, ?6)",
            &[
                crate::guarded::KIND,
                crate::events::KIND,
                crate::events::KIND_FILES,
            ],
        )?,
        machines_unread: one(
            "SELECT COUNT(*) FROM (SELECT scope FROM c
             WHERE scope IN (SELECT id FROM entity WHERE type = 'machine')
             GROUP BY scope HAVING MAX(completeness != 'none') = 0)",
            &[],
        )?,
        not_repeated,
    })
}
