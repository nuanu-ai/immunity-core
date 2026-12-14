//! The latest reading of each reader, scope and kind, which the status, `covered`, `known` and
//! `vulnerabilities` count coverage from.

use rusqlite::{Connection, OptionalExtension, params};

/// The reader of the places where persistence lives (`watched::READER`), named here so that
/// `this_machine` can ask for its readings from the store's layer.
pub(crate) const WATCHED_READER: &str = "watched-places";

/// The latest coverage record of one reader, scope and kind.
#[derive(Clone, Default)]
pub struct Latest {
    /// Its row of `coverage`.
    pub id: i64,
    pub reader: String,
    pub scope: String,
    pub kind: String,
    pub completeness: String,
    pub reason: Option<String>,
    /// Why it is incomplete, as `coverage.cause` holds it; `None` on a full reading and on
    /// a reading written before causes were kept.
    pub cause: Option<String>,
    pub at: i64,
    pub last_full: Option<i64>,
    /// The run that took it.
    pub run: String,
    /// What it did not read (`store::unread_of`); none on a full reading.
    pub unread: Vec<crate::store::Unread>,
}

/// The latest record for each reader, scope and kind, and its latest full one, with what each
/// did not read.
/// Readings that are not full come first. Readings inside a container or checkout that
/// is gone no longer count and are left out. `immunity status` counts coverage from this too.
pub fn latest_coverage(conn: &Connection) -> rusqlite::Result<Vec<Latest>> {
    read(
        conn,
        Some(&format!(
            "WHERE NOT {}",
            crate::store::gone_entity("c.scope")
        )),
        "c.completeness = 'full', c.completeness, c.reader, c.scope, c.kind",
    )
}

/// The latest reading of every reader, scope and kind, including readings of entities now gone,
/// ordered by scope, reader and kind, with what each did not read.
pub(crate) fn latest_all(conn: &Connection) -> rusqlite::Result<Vec<Latest>> {
    read(conn, None, "c.scope, c.reader, c.kind")
}

fn read(conn: &Connection, filter: Option<&str>, order: &str) -> rusqlite::Result<Vec<Latest>> {
    let filter = filter.unwrap_or_default();
    let mut latest: Vec<Latest> = conn
        .prepare(&format!(
            "{latest}
         SELECT c.reader, c.scope, c.kind, c.completeness, c.reason, c.observed_at,
                (SELECT MAX(f.observed_at) FROM coverage f
                 WHERE f.reader = c.reader AND f.scope = c.scope AND f.kind = c.kind
                   AND f.completeness = 'full'),
                c.cause, c.id, c.run_id
         FROM latest c
         {filter}
         ORDER BY {order}",
            latest = crate::store::LATEST,
        ))?
        .query_map([], |r| {
            Ok(Latest {
                reader: r.get(0)?,
                scope: r.get(1)?,
                kind: r.get(2)?,
                completeness: r.get(3)?,
                reason: r.get(4)?,
                at: r.get(5)?,
                last_full: r.get(6)?,
                cause: r.get(7)?,
                id: r.get(8)?,
                run: r.get(9)?,
                unread: Vec::new(),
            })
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut not_full: Vec<&mut Latest> = (latest.iter_mut())
        .filter(|r| r.completeness != "full")
        .collect();
    let ids: Vec<i64> = not_full.iter().map(|r| r.id).collect();
    for (r, rows) in not_full
        .iter_mut()
        .zip(crate::store::unread_of(conn, &ids)?)
    {
        r.unread = rows;
    }
    Ok(latest)
}

/// The id of the latest reading of one kind that a reader made of one scope, as an SQL
/// sub-select: null when there is none. `reader`, `scope` and `kind` are SQL, a placeholder such
/// as `?1` or a column of the query around it. One step in the index on reader, scope and kind.
pub(crate) fn latest_id_of(reader: &str, scope: &str, kind: &str) -> String {
    format!(
        "(SELECT MAX(latest_l.id) FROM coverage latest_l
          WHERE latest_l.reader = {reader} AND latest_l.scope = {scope} AND latest_l.kind = {kind})"
    )
}

/// The condition that `c`, a row of `coverage` named by its alias, is the latest reading of the
/// kind `kind` that the reader `reader` made of its scope. `reader` and `kind` are SQL, such as
/// `?1`. One reader may write more than one kind: the lockfiles reader writes each checkout's
/// lockfiles and, under the Mac's scope, the folders macOS asks permission for that it did not
/// enter (`guarded::KIND`). A query that asks for one of them names its kind, or it takes the
/// other one for it. Scopes of entities that are gone are not left out here (`gone_entity`).
pub(crate) fn latest_reading_of(c: &str, reader: &str, kind: &str) -> String {
    let (of_reader, of_scope, of_kind) = (
        format!("{c}.reader"),
        format!("{c}.scope"),
        format!("{c}.kind"),
    );
    format!(
        "{of_reader} = {reader} AND {of_kind} = {kind} AND {c}.id = {}",
        latest_id_of(&of_reader, &of_scope, &of_kind)
    )
}

/// The start of a query that names `of_kind`: the coverage row, with every column of `coverage`,
/// of the latest reading of the kind `kind` that the reader `reader` made of each scope, which is
/// what `coverage c WHERE` `latest_reading_of("c", reader, kind)` gives. It is found a step for
/// each scope the reader read, from one to the next in `coverage_reading` and the latest of each
/// in the same index, so its cost follows the scopes and not the readings of every run, which
/// the condition goes through. `reader` and `kind` are SQL, such as `?1`. Scopes of entities that
/// are gone are not left out here (`gone_entity`).
pub(crate) fn latest_of_kind(reader: &str, kind: &str) -> String {
    format!(
        "WITH RECURSIVE of_scope (scope) AS (
             SELECT (SELECT f.scope FROM coverage f WHERE f.reader = {reader}
                     ORDER BY f.reader, f.scope LIMIT 1)
             UNION ALL
             SELECT (SELECT n.scope FROM coverage n WHERE n.reader = {reader} AND n.scope > s.scope
                     ORDER BY n.reader, n.scope LIMIT 1)
             FROM of_scope s WHERE s.scope IS NOT NULL
         ),
         of_kind AS (
             SELECT l.* FROM of_scope s CROSS JOIN coverage l
             ON l.id = (SELECT MAX(m.id) FROM coverage m
                        WHERE m.reader = {reader} AND m.scope = s.scope AND m.kind = {kind})
         )"
    )
}

/// The machine the store's readings of this Mac are scoped to: the id the store keeps for it
/// (`held_mac`), else that of the latest reading of the resolver, which every full run makes,
/// else that of the watched places, which a watcher makes. `None` before any of them.
pub fn this_machine(conn: &Connection) -> rusqlite::Result<Option<String>> {
    // The id the store keeps for this Mac, whatever its name is now.
    if let Some((id, _)) = crate::store::held_mac(conn)? {
        return Ok(Some(id));
    }
    // The latest row of a reader is the latest reading of one of its scopes and kinds.
    conn.query_row(
        &format!(
            "{}
             SELECT scope FROM latest
             WHERE reader IN (?1, ?2) AND scope LIKE 'machine:%'
             ORDER BY reader = ?1 DESC, id DESC LIMIT 1",
            crate::store::LATEST
        ),
        params![crate::resolver::READER, WATCHED_READER],
        |r| r.get(0),
    )
    .optional()
}

/// What the latest readings `latest` (`latest_coverage`) found this version has no reader for:
/// the scope it was found in, what it is and its name, each triple once in `(reader, scope, kind)`
/// order via `coverage_lack_of`.
pub(crate) fn lacks_of(
    conn: &Connection,
    latest: &[Latest],
) -> rusqlite::Result<Vec<(String, String, Option<String>)>> {
    if !conn.query_row("SELECT EXISTS (SELECT 1 FROM coverage_lack)", [], |r| {
        r.get::<_, bool>(0)
    })? {
        return Ok(Vec::new());
    }
    let mut ordered: Vec<&Latest> = latest.iter().collect();
    ordered.sort_by(|a, b| (&a.reader, &a.scope, &a.kind).cmp(&(&b.reader, &b.scope, &b.kind)));
    let mut stmt = conn.prepare("SELECT what, name FROM coverage_lack WHERE coverage = ?1")?;
    let mut seen: std::collections::HashSet<(String, String, Option<String>)> = Default::default();
    let mut out = Vec::new();
    for r in ordered {
        for row in stmt.query_map([r.id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
        })? {
            let (what, name) = row?;
            let triple = (r.scope.clone(), what, name);
            if seen.insert(triple.clone()) {
                out.push(triple);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use crate::store::{Gap, Reading, open_or_make, put_coverage};

    #[test]
    fn the_latest_reading_of_a_kind_is_the_newest_of_that_kind_alone_in_each_scope() {
        // The lockfiles reader reads a checkout's lockfiles and, under the Mac's scope, the
        // folders macOS asks permission for that it did not enter. Asked for one kind, the
        // read gives that kind's newest reading of each scope, never the other kind's, even
        // where the other kind is newer in the same scope, and never another reader's.
        let dir = crate::common::Scratch::new("latest-of-kind");
        let conn = open_or_make(&dir.join("store.db")).unwrap();
        let (a, b, mac) = (
            "checkout:machine:mac/a",
            "checkout:machine:mac/b",
            "machine:mac",
        );
        let (lockfiles, guarded) = (crate::lockfiles::KIND, crate::guarded::KIND);
        let tx = conn.unchecked_transaction().unwrap();
        for id in [a, b, mac] {
            crate::store::put_entity(&tx, id).unwrap();
        }
        for (reader, scope, kind, run_id) in [
            (crate::lockfiles::READER, a, lockfiles, "r1"),
            (crate::lockfiles::READER, b, lockfiles, "r1"),
            (crate::lockfiles::READER, mac, guarded, "r1"),
            (crate::lockfiles::READER, a, lockfiles, "r2"),
            (crate::lockfiles::READER, a, guarded, "r3"),
            (crate::checkouts::READER, b, lockfiles, "r4"),
        ] {
            let r = Reading {
                reader,
                scope,
                kind,
                run_id,
                at: 1,
                observed_at: 1,
            };
            put_coverage(&tx, &r, "full", None, &Gap::default()).unwrap();
        }
        tx.commit().unwrap();
        let latest = |kind: &str| -> Vec<(String, String)> {
            conn.prepare(&format!(
                "SELECT c.scope, c.run_id FROM coverage c WHERE {} ORDER BY c.scope",
                super::latest_reading_of("c", "?1", "?2")
            ))
            .unwrap()
            .query_map([crate::lockfiles::READER, kind], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
        };
        let said = |rows: &[(&str, &str)]| -> Vec<(String, String)> {
            (rows.iter())
                .map(|(s, r)| (s.to_string(), r.to_string()))
                .collect()
        };
        assert_eq!(latest(lockfiles), said(&[(a, "r2"), (b, "r1")]));
        assert_eq!(latest(guarded), said(&[(a, "r3"), (mac, "r1")]));
    }
}
