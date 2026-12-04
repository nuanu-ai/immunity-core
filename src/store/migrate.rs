//! Migrating a store in place: the one place after `store::schema` that changes a table. The
//! first open of a store of a format a release carried, older than this build's, brings it to
//! this build's format. The steps from its format run in one transaction under the run lock, and
//! they are committed only when the store is then exactly this format's schema with no broken
//! reference. Anything else rolls back, and the file is as it was. Nothing is kept beside the
//! store: no copy, no file of its own and no table of the migrations applied. The journal says
//! `migrated`.
//!
//! Adopted: versioned steps in one transaction, rolled back on any failure (Android's
//! `SQLiteOpenHelper`, Firefox's Places); foreign keys off during the steps and checked before the
//! commit (GRDB, and SQLite's own procedure for making a table again); the schema compared after
//! the steps with the one expected (Room); a step never changed once its format is released.
//! Immunity Core's own: the store's shape checked against its release's before any step, and what
//! a step may carry (docs/how-it-works.md).

use super::{Res, Shape};
use crate::outcome::{Code, Kind, Outcome};
use rusqlite::{OptionalExtension, Transaction, params};
use std::path::Path;

/// A step from one format to the next: literal SQL written for the published shape it starts
/// from, and never changed once that format is released. What a person said and what the core
/// concluded is carried whole; what was read is carried exactly or let go with the record of its
/// reading; a new column means not known.
pub type Step = fn(&Transaction) -> rusqlite::Result<()>;

/// The formats a release carried, each with the SHA-256 of its shape as `hash` gives it. Only a
/// store of one of these is migrated from; a store of any other older format is refused. A
/// format goes on the list in the change that adds its sample, `tests/stores/format-<n>.sql`.
pub const PUBLISHED: &[(u32, &str)] = &[
    // Release 0.4.0.
    (
        11,
        "1b229cea3d3c2ea04bec99e6eb11d9af618b3545d60facf021b885f4bd5308d1",
    ),
];

/// From format 11 (release 0.4.0) to format 12: keeps the responsible process's program beside
/// each row of the record (`rule_line`) and each start in a finding's evidence (`rule_evidence`),
/// and adds the composite journal index `journal_entry_seq`. A new column means not known, so
/// carried rows hold NULL.
fn to_12(tx: &Transaction) -> rusqlite::Result<()> {
    tx.execute_batch(
        "ALTER TABLE rule_line ADD COLUMN responsible_program TEXT;
         ALTER TABLE rule_evidence ADD COLUMN responsible_program TEXT;
         CREATE INDEX journal_entry_seq ON journal (entry, seq);",
    )
}

/// The step from each format to the next, by the format it starts from: one for every format
/// from the oldest on `PUBLISHED` to the one before this build's.
pub(super) const STEPS: &[(u32, Step)] = &[(11, to_12)];

/// The run id of the journal entry `migrated`.
const JOURNAL_RUN: &str = "migration";

/// What a migration brings a store to, and from what: a format, its shape, the formats migrated
/// from with their hashes, and the steps.
pub struct Plan<'a> {
    pub version: u32,
    pub shape: &'a Shape,
    pub published: &'a [(u32, &'a str)],
    pub steps: &'a [(u32, Step)],
}

/// This build's: `FORMAT_VERSION`, the schema `store::schema` makes, `PUBLISHED` and `STEPS`.
pub fn this() -> Plan<'static> {
    Plan {
        version: super::FORMAT_VERSION
            .parse()
            .expect("the format is a number"),
        shape: super::expected(),
        published: PUBLISHED,
        steps: STEPS,
    }
}

impl Plan<'_> {
    /// Whether a store of format `found` is migrated: one a release carried, older than this.
    pub fn migrates(&self, found: u32) -> bool {
        found < self.version && self.published.iter().any(|(f, _)| *f == found)
    }
}

/// The SHA-256 of a shape: each object and its text as the check compares them, a line each, in
/// the order of their names.
pub fn hash(shape: &Shape) -> String {
    let mut hashed = crate::sha256::Hasher::new();
    for (object, detail) in shape {
        hashed.update(format!("{object}\n{detail}\n").as_bytes());
    }
    hashed.hex()
}

/// Migrates the store at `path`, which its open found of format `found`, to `plan`'s format, as
/// the module's head says. The run lock is waited for as a short write waits for it
/// (`LOCK_WAIT`), and held until the commit or the rollback. The format is read again once the
/// lock is held, so a store another process migrated meanwhile is left as it is. `Ok` means the
/// store is at `plan`'s format.
pub fn run(path: &Path, found: u32, plan: &Plan) -> Res<()> {
    let _lock = super::lock_folder_waiting(&crate::home(path), super::LOCK_WAIT)
        .map_err(|e| crate::outcome::of(&e))?
        .ok_or_else(|| Outcome::new(Code::RunLockHeld, ""))?;
    migrated(path, plan).map_err(|e| told(path, found, plan, &*e).into())
}

fn migrated(path: &Path, plan: &Plan) -> Res<()> {
    let mut conn = super::writer(path)?;
    // Neither has an effect inside a transaction. With `legacy_alter_table` a table renamed to be
    // made again takes its own indexes and triggers with it and leaves every other statement that
    // names it as it is (`remake`).
    conn.pragma_update(None, "foreign_keys", false)?;
    conn.pragma_update(None, "legacy_alter_table", true)?;
    let tx = conn.transaction()?;
    let Some(found) = super::check(&tx, path, plan)? else {
        return Ok(());
    };
    // A step turns only the shape it was written for into the next: one of any other shape is
    // refused before any step, never made right by a step's copy of its rows.
    let published = plan.published.iter().find(|(f, _)| *f == found);
    let want = published.map_or("", |(_, hashed)| *hashed);
    let other =
        |got: &Shape| (hash(got) != want).then(|| format!("its schema is not format {found}'s"));
    if let Some(why) = super::unfit(&tx, other)? {
        let refusal = Outcome::new(Code::Damaged, super::damaged(path, found, &why));
        return Err(refusal.into());
    }
    for from in found..plan.version {
        let (_, step) = plan
            .steps
            .iter()
            .find(|(f, _)| *f == from)
            .ok_or_else(|| format!("this build has no step from format {from}"))?;
        step(&tx)?;
        tx.execute(
            "UPDATE meta SET value = ?1 WHERE key = 'format_version'",
            [(from + 1).to_string()],
        )?;
    }
    super::seed(&tx)?;
    let text = format!("from format {found} to format {}", plan.version);
    super::journal_note(&tx, crate::now_secs(), JOURNAL_RUN, "migrated", &text)?;
    if let Some(why) = left(&tx, path, plan)? {
        return Err(format!("it did not end in format {}'s schema: {why}", plan.version).into());
    }
    tx.commit()?;
    Ok(())
}

/// Why the store, after the steps, is not a store of `plan`'s format as a new one is: today's
/// whole check of the store, and then no row that names one that is not there.
fn left(tx: &Transaction, path: &Path, plan: &Plan) -> Res<Option<String>> {
    let format = super::format(tx, path)?;
    if format != plan.version {
        return Ok(Some(format!("it names format {format}")));
    }
    if let Some(why) = super::unfit(tx, |got| super::differs(plan.shape, got))? {
        return Ok(Some(why));
    }
    let broken = tx
        .query_row("PRAGMA foreign_key_check", [], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(2)?))
        })
        .optional()?;
    Ok(broken.map(|(table, parent)| {
        format!("a row of {table} names a row of {parent} that is not there")
    }))
}

/// What a failed migration tells: a refusal of the store or a skip as they are, and anything
/// else with the store left as it was and what to do.
fn told(path: &Path, found: u32, plan: &Plan, e: &(dyn std::error::Error + 'static)) -> Outcome {
    let outcome = crate::outcome::of(e);
    let at = path.display();
    let to = plan.version;
    match outcome.code {
        _ if e.is::<Outcome>() || outcome.kind == Kind::Skip => outcome,
        code @ (Code::NotWritable | Code::CannotOpen) => Outcome::new(
            code,
            format!(
                "the store at {at} is of format {found}, which this version migrates to format \
                 {to}, and that needs to write its folder, which this process cannot. Nothing was \
                 changed. Run a command that may write it, or use the release that made it."
            ),
        ),
        code => Outcome::new(
            code,
            format!(
                "migrating the store at {at} from format {found} to format {to} failed: {}. The \
                 store is left as it was, and the release that made it still reads it. Or move it \
                 aside with its -wal and -shm files to start over, losing what it holds.",
                outcome.detail
            ),
        ),
    }
}

/// Makes `table` again, for a change `ALTER TABLE … ADD COLUMN` cannot make: as `create` makes
/// it, with its rows as `select` gives them from `old_<table>` into `columns`, and its indexes and
/// triggers as `after` makes them. This is SQLite's own procedure for a change of a table's
/// shape, in an order that keeps the text of `create` exactly, as the schema's source writes it;
/// a rename of the new table would keep its name quoted. Every other statement that names the
/// table, a reference of another table, a view or another table's trigger, is left as it is and
/// names the new one. The largest number SQLite gave a row of an AUTOINCREMENT table stays given:
/// dropping the table drops its counter, so the counter is written back, never lower than the
/// largest number the rows carried.
// No step of a published format makes a table again yet; the tests' steps do.
#[cfg_attr(not(test), allow(dead_code))]
pub fn remake(
    tx: &Transaction,
    table: &str,
    create: &str,
    columns: &str,
    select: &str,
    after: &str,
) -> rusqlite::Result<()> {
    // Every store of a published format has `sqlite_sequence`: the journal is AUTOINCREMENT.
    let given: Option<i64> = tx
        .query_row(
            "SELECT seq FROM sqlite_sequence WHERE name = ?1",
            [table],
            |r| r.get(0),
        )
        .optional()?;
    tx.execute_batch(&format!(
        "ALTER TABLE {table} RENAME TO old_{table};
         {create};
         INSERT INTO {table} ({columns}) SELECT {select} FROM old_{table};
         DROP TABLE old_{table};
         {after}"
    ))?;
    if let Some(given) = given {
        tx.execute("DELETE FROM sqlite_sequence WHERE name = ?1", [table])?;
        tx.execute(
            &format!(
                "INSERT INTO sqlite_sequence (name, seq)
                 SELECT ?1, MAX(?2, COALESCE(MAX(rowid), 0)) FROM {table}"
            ),
            params![table, given],
        )?;
    }
    Ok(())
}
