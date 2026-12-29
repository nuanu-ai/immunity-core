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
use crate::outcome::{Cause, Code, Kind, Outcome};
use rusqlite::{OptionalExtension, Transaction, params};
use std::path::Path;

/// A step from one format to the next: literal SQL written for the published shape it starts
/// from, and never changed once that format is released. What a person said and what the core
/// concluded is carried whole; what was read is carried exactly or let go with the record of its
/// reading; a new column means not known.
pub type Step = fn(&Transaction) -> rusqlite::Result<()>;

/// The formats `main` carried since the first one a release did, each with the SHA-256 of its
/// shape as `hash` gives it. Only a store of one of these is migrated from; a store of any other
/// older format is refused. A format goes on the list in the change that makes it, with its
/// sample, `tests/stores/format-<n>.sql`.
pub const PUBLISHED: &[(u32, &str)] = &[
    // Release 0.4.0.
    (
        11,
        "1b229cea3d3c2ea04bec99e6eb11d9af618b3545d60facf021b885f4bd5308d1",
    ),
    // Release 0.4.2.
    (
        12,
        "f459a37fd4169bf28ddf63cf8c4d3b6877500505919f5f6e669f545507c0763f",
    ),
    // Format 13: per-kind `event_files` and `rule_file_evidence.attribute`.
    (
        13,
        "3d66c65698fdef9f1059347a223c9cd21352be20dc35db409e32f01858715717",
    ),
    // Format 14: `event_level.last_run`.
    (
        14,
        "920d8e482c61e55b0975cbcdb7d45955e073b3680fe04e011342dc17be57556b",
    ),
    // Format 15: live assertions and coverage by scope.
    (
        15,
        "6cdddfcbfc9a7de4064490b90874b228f4bf7b80dacb6b5048260895b1edda5a",
    ),
    // Format 16: the changes of watched places and the live parts of things.
    (
        16,
        "d7f8326ce3828be5f86d15aa9efa777b3e68f7da00763d738a4cd8afe124768b",
    ),
    // Format 17: lost forks, and parents found through a fork.
    (
        17,
        "9a4ee3cf9ce60d358b4179d966ddeaa64663dce2758d48c2d24b9cb88f10ffa1",
    ),
    // Format 18: events a rule could not judge as totals.
    (
        18,
        "2bc3df3fdaf57e850314c9ffe5890c42e4f6b68ba962af66c733fc18793d729c",
    ),
    // Format 19: the filter's ends at its bound.
    (
        19,
        "613b65e48804945c81cd08bbe1ae6ea3cbbb6629c27dc3b4a9aaf06e5791881b",
    ),
];

/// From the pre-release draft of format 12 (commits `038a537` through `f8f5c2e`) to format 12 as
/// released: adds the composite journal index `journal_entry_seq`.
fn from_12_draft(tx: &Transaction) -> rusqlite::Result<()> {
    tx.execute_batch("CREATE INDEX journal_entry_seq ON journal (entry, seq);")
}

/// Shapes packages carried under a format number before its release, each with the SHA-256 of its
/// shape (`hash`) and the step that brings it to that release's shape. Only a store with that
/// exact shape is migrated; any other difference is refused as damaged.
pub const DRAFTS: &[(u32, &str, Step)] = &[
    // Format 12 before commit 143f2b5 added `journal_entry_seq`.
    (
        12,
        "b27b06b4eda50944e6e0f913162a83f27a1ea05902d974344e85fc074426fc25",
        from_12_draft,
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

/// From format 12 (release 0.4.2) to format 13: replaces `event_files` with one row per file
/// event kind (carrying `create` and `rename`'s collected state, reason and latest sequence
/// numbers, and starting `deleteextattr` and `gatekeeper_user_override` as not collected until
/// the next reading of the record), and adds `attribute` to `rule_file_evidence` (NULL on
/// carried rows).
fn to_13(tx: &Transaction) -> rusqlite::Result<()> {
    tx.execute_batch(
        "ALTER TABLE event_files RENAME TO old_event_files;
CREATE TABLE event_files (
    kind      TEXT PRIMARY KEY,
    collected INTEGER NOT NULL,
    why       TEXT,              -- why it is not counted as collected, the program's words
    last_seq  INTEGER
);
INSERT INTO event_files (kind, collected, why, last_seq)
SELECT 'create', collected, why, last_create FROM old_event_files
UNION ALL
SELECT 'rename', collected, why, last_rename FROM old_event_files
UNION ALL
SELECT 'deleteextattr', 0,
    CASE WHEN collected = 0 AND why IS NOT NULL
              AND why != 'the collector installed here records program starts only; installing the event level again adds files created and renamed'
         THEN why
         ELSE 'the collector installed here is an earlier one and installing the event level again adds it, or this macOS does not give it'
    END, NULL FROM old_event_files
UNION ALL
SELECT 'gatekeeper_user_override', 0,
    CASE WHEN collected = 0 AND why IS NOT NULL
              AND why != 'the collector installed here records program starts only; installing the event level again adds files created and renamed'
         THEN why
         ELSE 'the collector installed here is an earlier one and installing the event level again adds it, or this macOS does not give it'
    END, NULL FROM old_event_files;
DROP TABLE old_event_files;
ALTER TABLE rule_file_evidence ADD COLUMN attribute TEXT;",
    )
}

/// From format 13 to format 14: adds `last_run` to `event_level` so the filter's run is kept
/// beside the held sequence numbers (NULL on carried rows, meaning not known).
fn to_14(tx: &Transaction) -> rusqlite::Result<()> {
    tx.execute_batch("ALTER TABLE event_level ADD COLUMN last_run INTEGER;")
}

/// From format 14 to format 15: index the lookups for each watched file that went away.
/// The migration writer marks progress within each CREATE INDEX through `store::connect`.
fn to_15(tx: &Transaction) -> rusqlite::Result<()> {
    tx.execute_batch(
        "CREATE INDEX assertion_live_scope ON assertion (scope) WHERE layer = 'live';
         CREATE INDEX coverage_scope ON coverage (scope);",
    )
}

/// From format 15 to format 16: index the changes of watched places and the parts of things, which
/// `immunity status` asks for at every call.
fn to_16(tx: &Transaction) -> rusqlite::Result<()> {
    tx.execute_batch(
        "CREATE INDEX journal_watched ON journal (seq)
             WHERE reader IN ('watched-places', 'hook-executable')
               AND entry IN ('added', 'changed', 'removed');
         CREATE INDEX assertion_live_part ON assertion (subject)
             WHERE layer = 'live' AND predicate = 'part_of';",
    )
}

/// From format 16 to format 17: the counts of lost forks and of parents found through a fork, 0 since
/// no fork was read, and with a row of the record the process whose start its parent's arguments
/// are read from (NULL on carried rows: none was found through a fork). The filter's markers still
/// waiting for a gap are let go: which numberings had passed them was not kept, and a gap one could
/// not belong to would hide a loss.
fn to_17(tx: &Transaction) -> rusqlite::Result<()> {
    tx.execute_batch(
        "ALTER TABLE event_count ADD COLUMN forks_lost INTEGER NOT NULL DEFAULT 0;
         ALTER TABLE event_total ADD COLUMN forks_lost INTEGER NOT NULL DEFAULT 0;
         ALTER TABLE event_total ADD COLUMN parents_forked INTEGER NOT NULL DEFAULT 0;
         ALTER TABLE rule_line ADD COLUMN parent_pid INTEGER;
         ALTER TABLE rule_line ADD COLUMN parent_pid_version INTEGER;
         ALTER TABLE event_files ADD COLUMN passed INTEGER NOT NULL DEFAULT 0;
         ALTER TABLE event_marks ADD COLUMN passed INTEGER NOT NULL DEFAULT 0;
         UPDATE event_marks SET pending = 0;",
    )
}

/// From format 17 to format 18: a pair of an event and a rule that could not judge it is a number in
/// the totals by why and no row. The rows of such pairs are counted there and deleted, those rows
/// alone, and the column that marked them goes; a pair whose row went with its file before is not
/// known and not counted. Every other row keeps its number, and the largest number given stays.
fn to_18(tx: &Transaction) -> rusqlite::Result<()> {
    tx.execute_batch(
        "ALTER TABLE event_total ADD COLUMN not_judged_parent INTEGER NOT NULL DEFAULT 0;
         ALTER TABLE event_total ADD COLUMN not_judged_effective_parent INTEGER NOT NULL DEFAULT 0;
         ALTER TABLE event_total ADD COLUMN not_judged_signer INTEGER NOT NULL DEFAULT 0;
         ALTER TABLE event_total ADD COLUMN not_judged_connection INTEGER NOT NULL DEFAULT 0;
         INSERT INTO event_total
             SELECT 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 0, 0, 0
             WHERE EXISTS (SELECT 1 FROM rule_line WHERE not_judged IS NOT NULL)
               AND NOT EXISTS (SELECT 1 FROM event_total);
         UPDATE event_total SET (not_judged_parent, not_judged_effective_parent,
                                 not_judged_signer, not_judged_connection) =
             (SELECT COUNT(*) FILTER (WHERE not_judged = 'parent_not_known'),
                     COUNT(*) FILTER (WHERE not_judged = 'effective_parent_not_known'),
                     COUNT(*) FILTER (WHERE not_judged = 'signer_not_known'),
                     COUNT(*) FILTER (WHERE not_judged = 'connection_not_known')
              FROM rule_line);
         DELETE FROM rule_line WHERE not_judged IS NOT NULL;
         ALTER TABLE rule_line DROP COLUMN not_judged;",
    )
}

/// From format 18 to format 19: the count of the filter's ends at its bound, 0 since none was told
/// before.
fn to_19(tx: &Transaction) -> rusqlite::Result<()> {
    tx.execute_batch(
        "ALTER TABLE event_count ADD COLUMN ended_at_bound INTEGER NOT NULL DEFAULT 0;
         ALTER TABLE event_total ADD COLUMN ended_at_bound INTEGER NOT NULL DEFAULT 0;",
    )
}

/// The step from each format to the next, by the format it starts from: one for every format
/// from the oldest on `PUBLISHED` to the one before this build's.
pub(super) const STEPS: &[(u32, Step)] = &[
    (11, to_12),
    (12, to_13),
    (13, to_14),
    (14, to_15),
    (15, to_16),
    (16, to_17),
    (17, to_18),
    (18, to_19),
];

/// The run id of the journal entry `migrated`.
const JOURNAL_RUN: &str = "migration";

/// What a migration brings a store to, and from what: a format, its shape, the formats migrated
/// from with their hashes, any pre-release draft shapes with their steps, and the steps.
pub struct Plan<'a> {
    pub version: u32,
    pub shape: &'a Shape,
    pub published: &'a [(u32, &'a str)],
    pub drafts: &'a [(u32, &'a str, Step)],
    pub steps: &'a [(u32, Step)],
}

/// This build's: `FORMAT_VERSION`, the schema `store::schema` makes, `PUBLISHED`, `DRAFTS` and
/// `STEPS`.
pub fn this() -> Plan<'static> {
    Plan {
        version: super::FORMAT_VERSION
            .parse()
            .expect("the format is a number"),
        shape: super::expected(),
        published: PUBLISHED,
        drafts: DRAFTS,
        steps: STEPS,
    }
}

impl Plan<'_> {
    /// Whether a store of format `found` is migrated: one a release carried, older than this.
    pub fn migrates(&self, found: u32) -> bool {
        found < self.version && self.published.iter().any(|(f, _)| *f == found)
    }

    /// The step that brings `shape` from a registered pre-release draft of `found` to `found`'s
    /// released shape, if `shape` is one.
    pub fn draft_step(&self, found: u32, shape: &Shape) -> Option<Step> {
        let hashed = hash(shape);
        self.drafts
            .iter()
            .find(|(f, h, _)| *f == found && *h == hashed)
            .map(|(_, _, step)| *step)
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
    let _lock = super::lock_folder_waiting(&super::home(path), super::LOCK_WAIT)
        .map_err(|e| crate::outcome::of(&e))?
        .ok_or_else(|| Outcome::new(Code::RunLockHeld, ""))?;
    run_held(path, found, plan)
}

/// Migrates the store at `path` under the run lock the caller already holds.
pub(super) fn run_held(path: &Path, found: u32, plan: &Plan) -> Res<()> {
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
    let mut draft = None;
    let other = |got: &Shape| {
        if let Some(step) = plan.draft_step(found, got) {
            draft = Some(step);
            return None;
        }
        let published = plan.published.iter().find(|(f, _)| *f == found);
        let want = published.map_or("", |(_, hashed)| *hashed);
        (hash(got) != want).then(|| {
            (
                Cause::PublishedShapeMismatch,
                format!("its schema is not format {found}'s"),
            )
        })
    };
    if let Some((cause, why)) = super::unfit(&tx, other)? {
        let refusal = Outcome::with_cause(Code::Damaged, cause, super::damaged(path, found, &why));
        return Err(refusal.into());
    }
    if let Some(step) = draft {
        step(&tx)?;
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
    super::journal_note(
        &tx,
        crate::figures::now_secs(),
        JOURNAL_RUN,
        "migrated",
        &text,
    )?;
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
    if let Some((_, why)) = super::unfit(tx, |got| super::differs(plan.shape, got))? {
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
        code @ (Code::NotWritable | Code::CannotOpen) => Outcome::with_cause(
            code,
            Cause::MigrationRequiresWrite,
            format!(
                "the store at {at} is of format {found}, which this version migrates to format \
                 {to}, and that needs to write its folder, which this process cannot. Nothing was \
                 changed. Run a command that may write it."
            ),
        ),
        code => Outcome {
            cause: outcome.cause,
            ..Outcome::new(
                code,
                format!(
                    "migrating the store at {at} from format {found} to format {to} failed: {}. The \
                     store is left as it was, and the release that made it still reads it.",
                    outcome.detail
                ),
            )
        },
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
