//! The owner's word: the owner says that a machine is retired or not theirs. A statement is
//! kept next to the facts and never edits them: readers go on writing what they see.
//!
//! A statement names one entity, and covers the machine as the resolver groups it. While it
//! stands, the machine is not offered for the sweep and is not counted among the servers.
//! It never hides a machine seen alive after it: anything a reader other than the resolver
//! learned about the machine later than the statement contradicts it, and the machine is
//! counted and shown again. Only a withdrawal or a later statement clears that.

use crate::store::Via;
use crate::{resolver, store};
use rusqlite::{Connection, OptionalExtension, Transaction, params};

pub const RETIRED: &str = "retired";
pub const NOT_MINE: &str = "not mine";

/// The readings that find machines, as reader and kind. Their latest reading of this Mac speaks
/// for every machine, known or not.
pub const MACHINES_FOUND_BY: [(&str, &str); 3] = [
    (crate::ssh_config::READER, crate::ssh_config::KIND),
    (crate::known_hosts::READER, crate::known_hosts::KIND),
    (crate::tailnet::READER, crate::tailnet::KIND),
];

/// One statement as it was made.
pub struct Word {
    pub entity: String,
    pub said: String,
    /// Cut, as `secrets::Kept::OwnerReason` keeps it.
    pub reason: crate::secrets::Text,
    pub made_at: i64,
    /// How it was given; `Unknown` for a value this build does not know.
    pub via: Via,
}

/// Something read about the machine after the statement.
pub struct Evidence {
    pub at: i64,
    pub what: String,
}

/// A statement that stands, with the machine it covers.
pub struct Standing {
    pub word: Word,
    /// The entities the resolver found to be the machine the statement names.
    pub machine: Vec<String>,
    /// Every name and address the store knows the machine by, the statement's own first.
    pub names: Vec<String>,
    /// Something seen alive after the statement, if anything was.
    pub seen: Option<Evidence>,
}

impl Standing {
    pub fn covers(&self, id: &str) -> bool {
        self.machine.iter().any(|m| m == id)
    }

    /// The name the statement was made under.
    pub fn name(&self) -> &str {
        bare(&self.word.entity)
    }

    /// `retired by the owner on <date>: <reason>`.
    pub fn summary(&self) -> String {
        format!(
            "{} by the owner on {}: {}",
            self.word.said,
            crate::figures::utc(self.word.made_at),
            self.word.reason.said()
        )
    }

    /// `<date>, <what was seen>`, when the statement is contradicted.
    pub fn contradiction(&self) -> Option<String> {
        self.seen
            .as_ref()
            .map(|e| format!("{}, {}", crate::figures::utc(e.at), e.what))
    }
}

pub fn bare(id: &str) -> &str {
    id.strip_prefix("machine:").unwrap_or(id)
}

/// Reads every standing `Word` from `owner_statement`.
fn standing_words(conn: &Connection) -> rusqlite::Result<Vec<Word>> {
    conn.prepare(
        "SELECT entity, said, reason, made_at, via FROM owner_statement
         WHERE withdrawn_at IS NULL",
    )?
    .query_map([], |r| {
        Ok(Word {
            entity: r.get(0)?,
            said: r.get(1)?,
            reason: crate::secrets::Kept::OwnerReason.read(&r.get::<_, String>(2)?),
            made_at: r.get(3)?,
            via: Via::stored(r.get::<_, Option<String>>(4)?.as_deref()),
        })
    })?
    .collect()
}

/// The statements that stand.
pub fn standing(conn: &Connection) -> rusqlite::Result<Vec<Standing>> {
    standing_with(conn, None, None)
}

/// The statements that stand, reusing already-computed `groups` (`store::machine_groups`) and
/// `known_as` (`store::live_known_as`) when given.
pub(crate) fn standing_with(
    conn: &Connection,
    groups: Option<&[Vec<String>]>,
    known_as: Option<&[crate::resolver::Known]>,
) -> rusqlite::Result<Vec<Standing>> {
    let words = standing_words(conn)?;
    // Without a word in force there is nothing to place on a machine, and finding the
    // machines reads every live assertion.
    if words.is_empty() {
        return Ok(Vec::new());
    }
    let owned_groups;
    let groups = match groups {
        Some(g) => g,
        None => {
            owned_groups = store::machine_groups(conn)?;
            &owned_groups
        }
    };
    let owned_known;
    let known_as = match known_as {
        Some(k) => k,
        None => {
            owned_known = store::live_known_as(conn)?;
            &owned_known
        }
    };
    let index = EvidenceIndex::read(conn)?;
    let mut out: Vec<Standing> = Vec::new();
    for word in words {
        let machine = groups
            .iter()
            .find(|g| g.contains(&word.entity))
            .cloned()
            .unwrap_or_else(|| vec![word.entity.clone()]);
        let mut names = vec![bare(&word.entity).to_string()];
        let others = machine.iter().map(|m| bare(m).to_string()).chain(
            known_as
                .iter()
                .filter(|k| machine.contains(&k.entity))
                .map(|k| k.value.clone()),
        );
        for name in others {
            if !names.contains(&name) {
                names.push(name);
            }
        }
        names[1..].sort();
        let seen = evidence(conn, &index, &machine, word.made_at)?;
        out.push(Standing {
            word,
            machine,
            names,
            seen,
        });
    }
    out.sort_by(|a, b| a.name().cmp(b.name()));
    Ok(out)
}

/// The standing word that covers any entity in `group`, without reading evidence or names.
pub(crate) fn standing_word_for(
    conn: &Connection,
    group: &[String],
    groups: Option<&[Vec<String>]>,
) -> rusqlite::Result<Option<Word>> {
    if group.is_empty() {
        return Ok(None);
    }
    let mut words = standing_words(conn)?;
    if words.is_empty() {
        return Ok(None);
    }
    words.sort_by(|a, b| bare(&a.entity).cmp(bare(&b.entity)));
    let owned_groups;
    let groups = match groups {
        Some(g) => g,
        None => {
            owned_groups = store::machine_groups(conn)?;
            &owned_groups
        }
    };
    for word in words {
        let covers = match groups.iter().find(|g| g.contains(&word.entity)) {
            Some(machine) => group.iter().any(|m| machine.contains(m)),
            None => group.iter().any(|m| m == &word.entity),
        };
        if covers {
            return Ok(Some(word));
        }
    }
    Ok(None)
}

/// Distinct index prefixes discovered once per `standing` call so `evidence` looks up `coverage`
/// through `coverage_reading (reader, scope, kind)` and `assertion` through `assertion_subject
/// (subject, predicate)` and `assertion_reading (layer, reader, scope, kind)` without scanning
/// either table.
struct EvidenceIndex {
    coverage_readers: Vec<String>,
    assertion_readers: Vec<(String, String)>,
}

impl EvidenceIndex {
    fn read(conn: &Connection) -> rusqlite::Result<Self> {
        let coverage_readers = conn
            .prepare(
                "WITH RECURSIVE r (reader) AS (
                     SELECT * FROM (SELECT reader FROM coverage ORDER BY reader LIMIT 1)
                     UNION ALL
                     SELECT n.reader FROM r JOIN coverage n ON n.id = (
                         SELECT id FROM coverage WHERE reader > r.reader ORDER BY reader LIMIT 1
                     )
                 )
                 SELECT reader FROM r",
            )?
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        let assertion_readers = conn
            .prepare(
                "WITH RECURSIVE lr (layer, reader) AS (
                     SELECT * FROM (SELECT layer, reader FROM assertion ORDER BY layer, reader LIMIT 1)
                     UNION ALL
                     SELECT n.layer, n.reader FROM lr JOIN assertion n ON n.id = COALESCE(
                         (SELECT id FROM assertion WHERE layer = lr.layer AND reader > lr.reader
                          ORDER BY layer, reader LIMIT 1),
                         (SELECT id FROM assertion WHERE layer > lr.layer
                          ORDER BY layer, reader LIMIT 1)
                     )
                 )
                 SELECT layer, reader FROM lr WHERE reader != ?1",
            )?
            .query_map([resolver::READER], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Self {
            coverage_readers,
            assertion_readers,
        })
    }
}

/// Something a reader other than the resolver learned about the machine after the time: a
/// reading of it that read something, or an assertion first made then, whether it is still
/// made or was retracted since. A link the resolver makes later is not a sign of life, and
/// its readings are never of a server.
fn evidence(
    conn: &Connection,
    index: &EvidenceIndex,
    machine: &[String],
    after: i64,
) -> rusqlite::Result<Option<Evidence>> {
    let mut cov_stmt = conn.prepare(
        "SELECT id, observed_at, reader, kind FROM coverage
         WHERE reader = ?1 AND scope = ?2 AND completeness != 'none' AND observed_at > ?3
         ORDER BY observed_at DESC, id DESC LIMIT 1",
    )?;
    let mut subj_stmt = conn.prepare(
        "SELECT id, observed_at, reader, subject, predicate, object FROM assertion
         WHERE subject = ?1 AND reader != ?2 AND observed_at > ?3
         ORDER BY observed_at DESC, id DESC LIMIT 1",
    )?;
    let mut scope_stmt = conn.prepare(
        "SELECT id, observed_at, reader, subject, predicate, object FROM assertion
         WHERE layer = ?1 AND reader = ?2 AND scope = ?3 AND observed_at > ?4
         ORDER BY observed_at DESC, id DESC LIMIT 1",
    )?;
    for m in machine {
        let mut best_cov: Option<(i64, i64, String, String)> = None;
        for reader in &index.coverage_readers {
            let cand: Option<(i64, i64, String, String)> = cov_stmt
                .query_row(params![reader, m, after], |r| {
                    Ok((r.get(1)?, r.get(0)?, r.get(2)?, r.get(3)?))
                })
                .optional()?;
            if let Some(c) = cand
                && best_cov.as_ref().is_none_or(|b| (c.0, c.1) > (b.0, b.1))
            {
                best_cov = Some(c);
            }
        }
        if let Some((at, _, reader, kind)) = best_cov {
            return Ok(Some(Evidence {
                at,
                what: format!("{reader} read {kind} on {}", bare(m)),
            }));
        }
        let read_assertion = |r: &rusqlite::Row| {
            Ok((
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(0)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
            ))
        };
        let mut best_assert = subj_stmt
            .query_row(params![m, resolver::READER, after], read_assertion)
            .optional()?;
        for (layer, reader) in &index.assertion_readers {
            let cand = scope_stmt
                .query_row(params![layer, reader, m, after], read_assertion)
                .optional()?;
            if let Some(c) = cand
                && best_assert.as_ref().is_none_or(|b| (c.0, c.1) > (b.0, b.1))
            {
                best_assert = Some(c);
            }
        }
        if let Some((at, _, reader, subject, predicate, object)) = best_assert {
            return Ok(Some(Evidence {
                at,
                what: format!(
                    "{reader} saw {} {predicate} {}",
                    bare(&subject),
                    bare(&object)
                ),
            }));
        }
    }
    Ok(None)
}

/// What a name given by the owner fits.
pub enum Found {
    /// One machine: the entity the statement names, and the machine as grouped.
    One(String, Vec<String>),
    Unknown,
    /// Several machines that are not known to be one.
    Several(Vec<Vec<String>>),
}

/// The machine a name or address fits, or a full entity id. Names compare the way the
/// resolver compares them. Nothing is guessed: a name that fits several machines is not one.
pub fn find(conn: &Connection, name: &str) -> rusqlite::Result<Found> {
    find_with(conn, name, None, None, None)
}

/// As `find`, reusing preloaded machine groups, `live_known_as` rows and standing statement
/// entities when given, without reading statement evidence.
pub(crate) fn find_with(
    conn: &Connection,
    name: &str,
    machine_groups: Option<&[Vec<String>]>,
    known_as: Option<&[resolver::Known]>,
    standing_entities: Option<&[String]>,
) -> rusqlite::Result<Found> {
    let mut groups = match machine_groups {
        Some(g) => g.to_vec(),
        None => store::machine_groups(conn)?,
    };
    // A machine no trace names any more can still have a statement to withdraw.
    let owned_entities;
    let entities = match standing_entities {
        Some(e) => e,
        None => {
            let mut list: Vec<String> = conn
                .prepare("SELECT entity FROM owner_statement WHERE withdrawn_at IS NULL")?
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            list.sort_by(|a, b| bare(a).cmp(bare(b)));
            owned_entities = list;
            &owned_entities
        }
    };
    for entity in entities {
        if !groups.iter().any(|g| g.contains(entity)) {
            groups.push(vec![entity.clone()]);
        }
    }
    if let Some(g) = groups.iter().find(|g| g.iter().any(|m| m == name)) {
        return Ok(Found::One(name.to_string(), g.clone()));
    }
    let norm = |v: &str| resolver::key(v).unwrap_or_else(|| v.trim().to_string());
    // A machine's id is compared as its bare name is, so `machine:<name>` fits as `<name>` does.
    let wanted = norm(bare(name));
    let mut hits: Vec<String> = Vec::new();
    for m in groups.iter().flatten() {
        if norm(bare(m)) == wanted {
            hits.push(m.clone());
        }
    }
    let owned_known;
    let known_as = match known_as {
        Some(k) => k,
        None => {
            owned_known = store::live_known_as(conn)?;
            &owned_known
        }
    };
    for k in known_as {
        if norm(&k.value) == wanted && !hits.contains(&k.entity) {
            hits.push(k.entity.clone());
        }
    }
    let fits: Vec<&Vec<String>> = groups
        .iter()
        .filter(|g| g.iter().any(|m| hits.contains(m)))
        .collect();
    Ok(match fits.as_slice() {
        [] => Found::Unknown,
        [machine] => {
            let named = hits.iter().find(|h| machine.contains(h)).unwrap();
            Found::One(named.clone(), machine.to_vec())
        }
        several => Found::Several(several.iter().map(|g| g.to_vec()).collect()),
    })
}

/// Withdraws every statement that stands about the machine, journals each with how it was
/// withdrawn, and returns what each said and about which entity. They are kept, with the
/// time of withdrawal.
fn withdraw_in(
    tx: &Transaction,
    machine: &[String],
    at: i64,
    run_id: &str,
    how: &str,
    via: Via,
) -> rusqlite::Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for m in machine {
        let said: Vec<(i64, String)> = tx
            .prepare(
                "SELECT id, said FROM owner_statement WHERE entity = ?1 AND withdrawn_at IS NULL",
            )?
            .query_map([m], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        for (id, said) in said {
            tx.execute(
                "UPDATE owner_statement SET withdrawn_at = ?1 WHERE id = ?2",
                params![at, id],
            )?;
            store::journal_owner(
                tx,
                at,
                run_id,
                "owner_withdrew",
                m,
                &said,
                how,
                via.literal(),
            )?;
            out.push((m.clone(), said));
        }
    }
    Ok(out)
}

/// Makes a statement about the entity. One that stood about the same machine is withdrawn
/// in the same transaction: a machine has one standing statement. The reason is taken whatever
/// it holds and kept cut, in its row and its journal entry (`secrets::Kept::OwnerReason`);
/// returned with how many statements it replaced, as it is kept.
#[allow(clippy::too_many_arguments)]
pub fn say(
    tx: &Transaction,
    entity: &str,
    machine: &[String],
    said: &str,
    reason: &str,
    via: Via,
    at: i64,
    run_id: &str,
) -> rusqlite::Result<(usize, crate::secrets::Text)> {
    let kept = crate::secrets::Text::source(reason);
    let reason = kept.store();
    let reason = reason.as_str();
    let replaced = withdraw_in(
        tx,
        machine,
        at,
        run_id,
        "replaced by a later statement",
        via,
    )?
    .len();
    tx.execute(
        "INSERT INTO owner_statement (entity, said, reason, made_at, via)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![entity, said, reason, at, via.literal()],
    )?;
    store::journal_owner(
        tx,
        at,
        run_id,
        "owner_said",
        entity,
        said,
        reason,
        via.literal(),
    )?;
    Ok((replaced, kept))
}

/// Withdraws what stands about the machine. Returns what was withdrawn: entity and what was
/// said about it.
pub fn withdraw(
    tx: &Transaction,
    machine: &[String],
    via: Via,
    at: i64,
    run_id: &str,
) -> rusqlite::Result<Vec<(String, String)>> {
    withdraw_in(tx, machine, at, run_id, "withdrawn by the owner", via)
}

/// How many statements were withdrawn and are kept.
pub fn withdrawn(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row(
        "SELECT COUNT(*) FROM owner_statement WHERE withdrawn_at IS NOT NULL",
        [],
        |r| r.get(0),
    )
}

/// A statement that stands, as the contract gives it. The machine's names are the owner's or a
/// source's text, so they are only in `_text` fields, whole.
pub fn statement(s: &Standing) -> crate::contract::v1::Statement {
    use crate::contract::{v1, value_of};
    use crate::escaped::whole;
    v1::Statement {
        machine_text: whole(s.name()),
        entity_text: whole(&s.word.entity),
        said: s.word.said.clone(),
        via: value_of::<v1::Via>(s.word.via.literal()),
        at: s.word.made_at,
        reason_text: s.word.reason.said(),
        reason_cuts: crate::secrets::reason_cuts(&s.word.reason),
        names_text: s.names.iter().skip(1).map(|n| whole(n)).collect(),
        seen_after: s.seen.as_ref().map(|e| v1::SeenAfter {
            at: e.at,
            what_text: whole(&e.what),
        }),
    }
}

/// The answer of `immunity owner` without a statement: the statements that stand, and the machines
/// beyond this Mac a statement can be made about, told apart once, here (`beyond::split`). The
/// pages are drawn from it too.
pub fn statements(
    conn: &Connection,
    now: i64,
) -> rusqlite::Result<crate::contract::v1::Statements> {
    statements_with(conn, now, None, None, &Default::default())
}

/// As `statements`, reusing already-computed `groups` (`store::machine_groups`) and `standing`
/// (`owner::standing`) when given.
pub(crate) fn statements_with(
    conn: &Connection,
    now: i64,
    preloaded_groups: Option<&[Vec<String>]>,
    preloaded_standing: Option<&[Standing]>,
    shared: &crate::known::Shared,
) -> rusqlite::Result<crate::contract::v1::Statements> {
    use crate::contract::v1;
    use crate::escaped::whole;
    let this = crate::covered::this_machine(conn)?.unwrap_or_default();
    let owned_groups;
    let groups = match preloaded_groups {
        Some(g) => g,
        None => {
            owned_groups = store::machine_groups(conn)?;
            &owned_groups
        }
    };
    // One scan of live `known_as` feeds both the names and the reading kinds that named each
    // machine, and `standing_with` below when not preloaded.
    let mut known_as: Vec<resolver::Known> = Vec::new();
    let mut named_by: Vec<(String, String)> = Vec::new();
    let mut stmt = conn.prepare(
        "SELECT subject, object, basis, reader, kind FROM assertion
         WHERE layer = 'live' AND predicate = 'known_as' ORDER BY subject, object",
    )?;
    for row in stmt.query_map([], |r| {
        Ok((
            resolver::Known {
                entity: r.get(0)?,
                value: r.get(1)?,
                basis: r.get(2)?,
                reader: r.get(3)?,
            },
            r.get::<_, String>(4)?,
        ))
    })? {
        let (k, kind) = row?;
        named_by.push((k.entity.clone(), kind));
        known_as.push(k);
    }
    let owned_standing;
    let standing = match preloaded_standing {
        Some(s) => s,
        None => {
            owned_standing = standing_with(conn, Some(groups), Some(&known_as))?;
            &owned_standing
        }
    };
    let split = crate::beyond::split(conn, &this, groups, standing)?;
    let visited: Vec<String> = conn
        .prepare("SELECT DISTINCT scope FROM coverage WHERE reader = ?1 AND kind = ?2")?
        .query_map([crate::servers::READER, crate::servers::VISIT], |r| {
            r.get(0)
        })?
        .collect::<rusqlite::Result<_>>()?;
    let kinds = [
        (v1::MachineKind::Server, &split.servers),
        (v1::MachineKind::OwnDevice, &split.own_devices),
        (v1::MachineKind::OtherDevice, &split.other_devices),
    ];
    let mut machines: Vec<v1::KnownMachine> = Vec::new();
    for (kind, groups) in kinds {
        let first = machines.len();
        for (i, group) in groups.iter().enumerate() {
            let shown = (group.iter().find(|m| visited.contains(m)))
                .or(group.first())
                .map_or("", |m| bare(m));
            let known: Vec<&str> = (known_as.iter())
                .filter(|k| group.contains(&k.entity))
                .map(|k| k.value.as_str())
                .collect();
            let mut names: Vec<&str> = group.iter().map(|m| bare(m)).chain(known).collect();
            names.sort();
            names.dedup();
            let known_from: std::collections::BTreeSet<&String> = (named_by.iter())
                .filter(|(m, _)| group.contains(m))
                .map(|(_, k)| k)
                .collect();
            machines.push(v1::KnownMachine {
                machine_text: whole(shown),
                entities_text: group.iter().map(|m| whole(m)).collect(),
                names_text: (names.iter())
                    .filter(|n| **n != shown)
                    .map(|n| whole(n))
                    .collect(),
                kind: kind as i32,
                system_text: group
                    .iter()
                    .find_map(|m| split.platform.get(m))
                    .map(|p| whole(p)),
                system_not_given: kind == v1::MachineKind::Server
                    && split.system_not_given.contains(&i),
                known_from: known_from.into_iter().cloned().collect(),
            });
        }
        machines[first..].sort_by(|a, b| a.machine_text.cmp(&b.machine_text));
    }
    // What the list rests on: the readings on this Mac that find machines, each taken in full by
    // the latest run that finished, or it may not be whole.
    let latest_run = crate::store::latest_finished(conn)?.map(|r| r.started_at);
    let mut machines_not_read = Vec::new();
    let mut taken = Vec::new();
    for r in shared.latest(conn)? {
        let key = (r.reader.clone(), r.kind.clone());
        let finds = MACHINES_FOUND_BY.contains(&(key.0.as_str(), key.1.as_str()));
        // A reading under a former id of this Mac neither stands for this Mac's nor is its gap.
        if !finds || r.scope != this {
            continue;
        }
        taken.push(key);
        if r.completeness != "full" || !crate::look::fresh(r.at, latest_run, now) {
            machines_not_read.push(crate::known::coverage(conn, r.clone())?);
        }
    }
    for (reader, kind) in MACHINES_FOUND_BY {
        if !taken.contains(&(reader.to_string(), kind.to_string())) {
            machines_not_read.push(v1::Coverage {
                reader: reader.to_string(),
                kind: kind.to_string(),
                scope_text: whole(&this),
                completeness: v1::Completeness::None as i32,
                ..Default::default()
            });
        }
    }
    Ok(v1::Statements {
        format: 1,
        answered_at: now,
        store_id: Some(store::id(conn)?),
        statements: standing.iter().map(statement).collect(),
        withdrawn: withdrawn(conn)?.max(0) as u64,
        machines,
        machines_not_read,
    })
}

/// `statements_outside_app` of the contract's `Status`: the statements that stand and are known
/// to have been made outside the app, the latest first, at most `shown`, with their total.
pub fn outside_app(
    standing: &[Standing],
    shown: usize,
) -> crate::contract::v1::StatementsOutsideApp {
    let mut outside: Vec<&Standing> = standing
        .iter()
        .filter(|s| s.word.via.outside_app())
        .collect();
    outside.sort_by(|a, b| {
        b.word
            .made_at
            .cmp(&a.word.made_at)
            .then_with(|| a.name().cmp(b.name()))
    });
    crate::contract::v1::StatementsOutsideApp {
        total: outside.len() as u64,
        items: outside.iter().take(shown).map(|s| statement(s)).collect(),
    }
}

#[cfg(test)]
mod tests {
    use crate::contract::v1;
    use crate::store::{Gap, Reading, journal_note, put_coverage};

    #[test]
    fn the_list_of_machines_names_each_reading_that_finds_them_and_was_not_read_in_full_by_the_latest_run()
     {
        // "None known" rests on the readings that find machines: one not full, one older than
        // the latest run and one never taken each keep the list from being called whole.
        let scratch = crate::common::Scratch::new("owner-not-read");
        let mut conn = crate::store::open_or_make(&scratch.0.join("store.db")).unwrap();
        let (at, run_id) = (1_900_000_000, "1900000000-000000000");
        let tx = conn.transaction().unwrap();
        tx.execute_batch(
            "INSERT INTO meta (key, value) VALUES ('machine', 'machine:mac'), ('machine_name', 'mac')",
        )
        .unwrap();
        crate::store::put_entity(&tx, "machine:mac").unwrap();
        journal_note(&tx, at, run_id, "run_started", "").unwrap();
        let read = |reader, kind, observed_at, completeness, reason| {
            let r = Reading {
                reader,
                scope: "machine:mac",
                kind,
                run_id,
                at,
                observed_at,
            };
            let gap = match completeness {
                "full" => Gap::default(),
                _ => Gap::of(crate::store::Cause::Failed),
            };
            put_coverage(&tx, &r, completeness, reason, &gap).unwrap();
        };
        use crate::{known_hosts, ssh_config, tailnet};
        read(ssh_config::READER, ssh_config::KIND, at - 50, "full", None);
        read(ssh_config::READER, ssh_config::KIND, at, "full", None);
        read(
            known_hosts::READER,
            known_hosts::KIND,
            at - 100,
            "full",
            None,
        );
        journal_note(&tx, at + 1, run_id, "run_finished", "").unwrap();
        tx.commit().unwrap();
        let not_read = |conn: &rusqlite::Connection| {
            let m = super::statements(conn, at + 60).unwrap();
            (m.machines_not_read.iter())
                .map(|c| {
                    (
                        c.reader.clone(),
                        c.completeness,
                        c.observed_at,
                        c.last_full_at,
                    )
                })
                .collect::<Vec<_>>()
        };
        let none = v1::Completeness::None as i32;
        assert_eq!(
            not_read(&conn),
            [
                (
                    known_hosts::READER.to_string(),
                    v1::Completeness::Full as i32,
                    Some(at - 100),
                    Some(at - 100)
                ),
                (tailnet::READER.to_string(), none, None, None),
            ]
        );
        // A reading that failed after a full one says when that one was.
        let tx = conn.transaction().unwrap();
        journal_note(&tx, at + 2, "1900000002-000000000", "run_started", "").unwrap();
        let r = Reading {
            reader: ssh_config::READER,
            scope: "machine:mac",
            kind: ssh_config::KIND,
            run_id: "1900000002-000000000",
            at: at + 2,
            observed_at: at + 2,
        };
        put_coverage(
            &tx,
            &r,
            "none",
            Some("refused"),
            &Gap::of(crate::store::Cause::Failed),
        )
        .unwrap();
        tx.commit().unwrap();
        assert!(
            not_read(&conn).contains(&(
                ssh_config::READER.to_string(),
                none,
                Some(at + 2),
                Some(at)
            )),
            "{:?}",
            not_read(&conn)
        );
    }

    #[test]
    fn a_full_reading_under_another_machines_id_neither_stands_for_this_macs_missing_one_nor_is_named_as_its_gap()
     {
        // A Mac whose name changed keeps readings under its former id: they say nothing of
        // whether this Mac's list of machines is whole.
        let scratch = crate::common::Scratch::new("owner-former-id");
        let mut conn = crate::store::open_or_make(&scratch.0.join("store.db")).unwrap();
        let (at, run_id) = (1_900_000_000, "1900000000-000000000");
        let tx = conn.transaction().unwrap();
        tx.execute_batch(
            "INSERT INTO meta (key, value) VALUES ('machine', 'machine:mac'), ('machine_name', 'mac')",
        )
        .unwrap();
        journal_note(&tx, at, run_id, "run_started", "").unwrap();
        use crate::{known_hosts, ssh_config, tailnet};
        for (reader, kind, scope, completeness) in [
            (ssh_config::READER, ssh_config::KIND, "machine:mac", "full"),
            (
                known_hosts::READER,
                known_hosts::KIND,
                "machine:mac",
                "full",
            ),
            (tailnet::READER, tailnet::KIND, "machine:old-mac", "full"),
            (
                known_hosts::READER,
                known_hosts::KIND,
                "machine:old-mac",
                "none",
            ),
        ] {
            crate::store::put_entity(&tx, scope).unwrap();
            let r = Reading {
                reader,
                scope,
                kind,
                run_id,
                at,
                observed_at: at,
            };
            let gap = match completeness {
                "full" => Gap::default(),
                _ => Gap::of(crate::store::Cause::Failed),
            };
            put_coverage(
                &tx,
                &r,
                completeness,
                (completeness != "full").then_some("refused"),
                &gap,
            )
            .unwrap();
        }
        journal_note(&tx, at + 1, run_id, "run_finished", "").unwrap();
        tx.commit().unwrap();
        let m = super::statements(&conn, at + 60).unwrap();
        let not_read: Vec<(&str, &str, Option<i64>)> = (m.machines_not_read.iter())
            .map(|c| (c.reader.as_str(), c.scope_text.as_str(), c.observed_at))
            .collect();
        assert_eq!(not_read, [(tailnet::READER, "machine:mac", None)]);
    }

    #[test]
    fn standing_evidence_picks_latest_reading_or_assertion_across_readers_layers_and_scope_ignoring_resolver()
     {
        let scratch = crate::common::Scratch::new("owner-evidence-index");
        let mut conn = crate::store::open_or_make(&scratch.0.join("store.db")).unwrap();
        let at = 1_900_000_000;
        let tx = conn.transaction().unwrap();
        for id in [
            "machine:cov-host",
            "machine:assert-host",
            "machine:assert-alias",
            "machine:gone-host",
            "component:machine:assert-host/pkg",
        ] {
            crate::store::put_entity(&tx, id).unwrap();
        }
        // Group `assert-host` and `assert-alias` via `same_as`, and give `assert-alias` a `known_as`.
        tx.execute(
            "INSERT INTO assertion (layer, subject, predicate, object, reader, scope, kind,
                                    source_ref, basis, observed_at, run_id)
             VALUES ('live', 'machine:assert-alias', 'same_as', 'machine:assert-host',
                     'resolver', 'machine:assert-host', 'machines under several names',
                     'r', 'observed', ?1, 'run-1'),
                    ('live', 'machine:assert-alias', 'known_as', 'alias.example',
                     'ssh-config', 'machine:assert-host', 'ssh configuration',
                     's', 'declared', ?1, 'run-1')",
            [at - 10],
        )
        .unwrap();
        // Make statements on `cov-host`, `assert-host` and `gone-host` at `at`.
        for (entity, machine, said) in [
            (
                "machine:cov-host",
                vec!["machine:cov-host".to_string()],
                super::RETIRED,
            ),
            (
                "machine:assert-host",
                vec![
                    "machine:assert-alias".to_string(),
                    "machine:assert-host".to_string(),
                ],
                super::NOT_MINE,
            ),
            (
                "machine:gone-host",
                vec!["machine:gone-host".to_string()],
                super::RETIRED,
            ),
        ] {
            super::say(
                &tx,
                entity,
                &machine,
                said,
                "invented",
                crate::store::Via::Command,
                at,
                "owner-1",
            )
            .unwrap();
        }
        // Coverage on `cov-host`: two readers after `at` at same timestamp; the second reader
        // alphabetically (`beta-reader`) has the higher id and must win, while a newer
        // `completeness = 'none'` reading is ignored.
        for (reader, kind, obs, comp) in [
            ("alpha-reader", "sweep visit", at + 5, "full"),
            ("alpha-reader", "system packages", at + 10, "partial"),
            ("beta-reader", "system release", at + 10, "full"),
            ("gamma-reader", "sweep visit", at + 20, "none"),
        ] {
            let r = Reading {
                reader,
                scope: "machine:cov-host",
                kind,
                run_id: "run-2",
                at: obs,
                observed_at: obs,
            };
            let gap = if comp == "full" {
                Gap::default()
            } else {
                Gap::of(crate::store::Cause::Failed)
            };
            put_coverage(&tx, &r, comp, (comp != "full").then_some("err"), &gap).unwrap();
        }
        // Assertions on `assert-host`:
        // 1) `subject = machine:assert-host` at `at + 5` (live)
        // 2) `scope = machine:assert-host` (different subject!) at `at + 10` (retracted!) -> must win
        // 3) `resolver` assertion at `at + 50` -> must be ignored
        tx.execute(
            "INSERT INTO assertion (layer, subject, predicate, object, reader, scope, kind,
                                    source_ref, basis, observed_at, run_id, retracted_at)
             VALUES ('live', 'machine:assert-host', 'known_as', 'seen.example',
                     'ssh-config', 'machine:cov-host', 'ssh configuration',
                     's', 'declared', ?1, 'run-2', NULL),
                    ('retracted', 'component:machine:assert-host/pkg', 'part_of', 'machine:assert-host',
                     'servers', 'machine:assert-host', 'system packages',
                     's', 'observed', ?2, 'run-2', ?2),
                    ('live', 'machine:assert-host', 'same_as', 'machine:assert-alias',
                     'resolver', 'machine:assert-host', 'machines under several names',
                     'r', 'observed', ?3, 'run-3', NULL)",
            rusqlite::params![at + 5, at + 10, at + 50],
        )
        .unwrap();
        tx.commit().unwrap();

        let standing = super::standing(&conn).unwrap();
        let cov = standing.iter().find(|s| s.name() == "cov-host").unwrap();
        let cov_seen = cov.seen.as_ref().unwrap();
        assert_eq!(cov_seen.at, at + 10);
        assert_eq!(cov_seen.what, "beta-reader read system release on cov-host");

        let ass = standing.iter().find(|s| s.name() == "assert-host").unwrap();
        let ass_seen = ass.seen.as_ref().unwrap();
        assert_eq!(ass_seen.at, at + 10);
        assert_eq!(
            ass_seen.what,
            "servers saw component:machine:assert-host/pkg part_of assert-host"
        );

        let gone = standing.iter().find(|s| s.name() == "gone-host").unwrap();
        assert!(gone.seen.is_none());

        // `find` locates a machine known only from its standing statement, and one by `known_as`.
        match super::find(&conn, "gone-host").unwrap() {
            super::Found::One(id, group) => {
                assert_eq!(id, "machine:gone-host");
                assert_eq!(group, ["machine:gone-host"]);
            }
            other => panic!(
                "expected gone-host, got {}",
                matches!(other, super::Found::Unknown)
            ),
        }
        match super::find(&conn, "alias.example").unwrap() {
            super::Found::One(id, _) => assert_eq!(id, "machine:assert-alias"),
            _ => panic!("expected alias.example to match assert-alias"),
        }

        // `standing_word_for` matches via a grouped entity, matches a gone entity not in `groups`,
        // and returns None for an empty group or an unrelated entity.
        assert!(
            super::standing_word_for(&conn, &[], None)
                .unwrap()
                .is_none()
        );
        assert!(
            super::standing_word_for(&conn, &["machine:other".to_string()], None)
                .unwrap()
                .is_none()
        );
        let w = super::standing_word_for(&conn, &["machine:assert-alias".to_string()], None)
            .unwrap()
            .unwrap();
        assert_eq!(w.entity, "machine:assert-host");
        assert_eq!(w.said, super::NOT_MINE);
        let gw = super::standing_word_for(&conn, &["machine:gone-host".to_string()], None)
            .unwrap()
            .unwrap();
        assert_eq!(gw.entity, "machine:gone-host");
        assert_eq!(gw.said, super::RETIRED);
    }

    #[test]
    fn a_full_machine_reading_from_the_latest_run_older_than_fresh_for_is_listed_as_not_read() {
        // Even if every machine-finding reading ran in the latest finished check, one whose
        // observation is older than `FRESH_FOR` does not speak for now.
        let scratch = crate::common::Scratch::new("owner-stale-latest");
        let mut conn = crate::store::open_or_make(&scratch.0.join("store.db")).unwrap();
        let now = 1_900_000_000;
        let stale = now - crate::store::FRESH_FOR - 10;
        let run_id = "stale-run";
        let tx = conn.transaction().unwrap();
        tx.execute_batch(
            "INSERT INTO meta (key, value) VALUES ('machine', 'machine:mac'), ('machine_name', 'mac')",
        )
        .unwrap();
        crate::store::put_entity(&tx, "machine:mac").unwrap();
        journal_note(&tx, stale, run_id, "run_started", "").unwrap();
        for (reader, kind) in super::MACHINES_FOUND_BY {
            let r = Reading {
                reader,
                scope: "machine:mac",
                kind,
                run_id,
                at: stale,
                observed_at: stale,
            };
            put_coverage(&tx, &r, "full", None, &Gap::default()).unwrap();
        }
        journal_note(&tx, now - 1, run_id, "run_finished", "").unwrap();
        tx.commit().unwrap();

        let m = super::statements(&conn, now).unwrap();
        assert_eq!(m.machines_not_read.len(), super::MACHINES_FOUND_BY.len());
    }
}
