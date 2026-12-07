//! The latest reading of each reader, scope and kind, which the status, `covered`, `known` and
//! `vulnerabilities` count coverage from.

use rusqlite::Connection;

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
