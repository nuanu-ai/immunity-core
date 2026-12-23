//! Which records are of one vulnerability, for its answer (`vulnerability_answer::one`) and for
//! the matching of an ecosystem whose records are compared as a group.

use super::{Named, Record};
use rusqlite::{Connection, params};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// The ecosystem whose records of one vulnerability are each compared by what all of them name.
/// Go's archive holds most vulnerabilities twice, as a `GO-` and a `GHSA-` record, and the two may
/// name the module differently (a package inside it, a fork, another case): compared apart, one
/// would say "affected" and the other "does not affect" for one project.
pub const GROUPED: &str = "Go";

/// A record's id and its `aliases`.
pub type Aliased = (String, Vec<String>);

/// The records of every feed that can link others, withdrawn and gone ones too: those with an alias.
pub fn aliased(conn: &Connection) -> rusqlite::Result<Vec<Aliased>> {
    conn.prepare("SELECT id, aliases FROM advisory WHERE aliases != '[]'")?
        .query_map([], |r| Ok((r.get(0)?, names_in(&r.get::<_, String>(1)?))))?
        .collect()
}

fn names_in(aliases: &str) -> Vec<String> {
    serde_json::from_str(aliases).unwrap_or_default()
}

/// The names of vulnerabilities, each with the records that carry it. One vulnerability has a
/// record in each database, and a record names others in `aliases`, often one way only: a PYSEC
/// record names the GHSA one, which does not name it. As OSV-Scanner does, records that share a
/// name, in either direction and through one another, are one group, a name no record is held of
/// among them. Names match whole, never in part.
pub struct Names<'a> {
    records: &'a [Aliased],
    /// The records that carry each name, by their places in `records`.
    carrying: HashMap<&'a str, Vec<usize>>,
}

impl<'a> Names<'a> {
    pub fn of(records: &'a [Aliased]) -> Self {
        let mut carrying: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, (own, aliases)) in records.iter().enumerate() {
            for name in std::iter::once(own).chain(aliases) {
                carrying.entry(name).or_default().push(i);
            }
        }
        Names { records, carrying }
    }

    /// Every name of the vulnerability `id` names, `id` among them. Every name met brings in the
    /// names of the records that carry it, each record once, until none is new.
    pub fn group(&self, id: &'a str) -> BTreeSet<&'a str> {
        let (mut names, mut next) = (BTreeSet::from([id]), vec![id]);
        let mut taken = BTreeSet::new();
        while let Some(name) = next.pop() {
            for &i in self.carrying.get(name).into_iter().flatten() {
                if taken.insert(i) {
                    let (own, aliases) = &self.records[i];
                    let of_it = std::iter::once(own).chain(aliases);
                    next.extend(of_it.map(String::as_str).filter(|n| names.insert(n)));
                }
            }
        }
        names
    }
}

/// What makes a row `a` of `advisory` a record that is answered.
const ANSWERED: &str = "a.withdrawn IS NULL AND a.gone_at IS NULL AND a.kind != 'informational'";

/// The answered records of one feed in their groups, by the names those records give. One that is
/// withdrawn or gone joins nothing: it may have been withdrawn for the very link it made.
pub struct Groups {
    groups: Vec<Vec<Record>>,
    /// The group of each record, by its id.
    of: HashMap<String, usize>,
}

impl Groups {
    pub fn of(conn: &Connection, source: &str) -> rusqlite::Result<Groups> {
        let (records, aliased): (Vec<Record>, Vec<Aliased>) = conn
            .prepare(&format!(
                "SELECT a.id, a.modified, a.kind, a.aliases FROM advisory a
                 WHERE a.source = ?1 AND {ANSWERED} ORDER BY a.id"
            ))?
            .query_map([source], |r| {
                let record = Record {
                    advisory: r.get(0)?,
                    modified: r.get(1)?,
                    kind: r.get(2)?,
                };
                let aliased = (r.get(0)?, names_in(&r.get::<_, String>(3)?));
                Ok((record, aliased))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?
            .into_iter()
            .unzip();
        let names = Names::of(&aliased);
        let mut group_of: HashMap<&str, usize> = HashMap::new();
        let (mut groups, mut of): (Vec<Vec<Record>>, _) = (Vec::new(), HashMap::new());
        for record in &records {
            let id = record.advisory.as_str();
            let group = *group_of.entry(id).or_insert(groups.len());
            if group == groups.len() {
                groups.push(Vec::new());
                group_of.extend(names.group(id).into_iter().map(|n| (n, group)));
            }
            groups[group].push(record.clone());
            of.insert(record.advisory.clone(), group);
        }
        Ok(Groups { groups, of })
    }

    /// What the records say of one package, each given to every record of its group.
    pub fn share(&self, named: Vec<Named>) -> Vec<Named> {
        let mut out: BTreeMap<usize, Named> = BTreeMap::new();
        for n in named {
            let Some(&group) = self.of.get(&n.records[0].advisory) else {
                continue;
            };
            let all = out.entry(group).or_insert_with(|| Named {
                source: n.source,
                records: self.groups[group].clone(),
                affects: Vec::new(),
                fixed: Vec::new(),
            });
            all.affects.extend(n.affects);
            for fix in n.fixed {
                if !all.fixed.contains(&fix) {
                    all.fixed.push(fix);
                }
            }
        }
        out.into_values().collect()
    }
}

/// Whether an answered record names a package of its feed's ecosystem, or one of its group does
/// where records are compared as a group.
pub fn names_a_package(
    conn: &Connection,
    source: &str,
    ecosystem: &str,
    id: &str,
) -> rusqlite::Result<bool> {
    let mut stmt = conn.prepare(
        "SELECT EXISTS (SELECT 1 FROM advisory_affects WHERE source = ?1 AND advisory = ?2)",
    )?;
    let mut names = |id: &str| stmt.query_row(params![source, id], |r| r.get::<_, bool>(0));
    if names(id)? || ecosystem != GROUPED {
        return names(id);
    }
    let groups = Groups::of(conn, source)?;
    for record in groups.of.get(id).map_or(&[][..], |g| &groups.groups[*g]) {
        if names(&record.advisory)? {
            return Ok(true);
        }
    }
    Ok(false)
}
