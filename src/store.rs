//! The store: vocabulary, entities, the three assertion layers, coverage and the journal.
//! The shape is described in docs/how-it-works.md.

use crate::outcome::{Cause as OutcomeCause, Code, Outcome};
use rusqlite::config::DbConfig;
use rusqlite::{
    Connection, FileControl, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use std::fs::{File, TryLockError};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The store's format. This build reads only what a build of format 17 wrote, with every table
/// and column this build reads, text from a source kept cut, in the store's form (see `secrets`),
/// and every match of every rule kept by the place of its line (`schema::EVENTS`, `rule_line`). A
/// store of an older format a release carried is migrated to it in place (`migrate`); a store of
/// any other format is refused and left as it is.
pub const FORMAT_VERSION: &str = "17";

/// The store's folder inside the home folder, where every default path points.
pub const STORE_FOLDER: &str = "Library/Application Support/ai.nuanu.immunity.core";
/// The default store's name in `STORE_FOLDER`.
pub const STORE_FILE: &str = "store.db";

pub fn user_home() -> Result<PathBuf, String> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "HOME is not set".to_string())
}

pub fn default_store() -> Result<PathBuf, String> {
    Ok(user_home()?.join(STORE_FOLDER).join(STORE_FILE))
}

/// The store's folder: raw input and the view live next to the store.
pub fn home(store: &Path) -> PathBuf {
    match store.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// How many of SQLite's instructions a statement runs between two marks of progress
/// (`crate::progress`). Under heavy paging one instruction can wait on a page read, so the count
/// is kept small enough that marks come seconds apart at the slow end; a mark every 1,000
/// instructions costs little.
const PROGRESS_OPS: std::ffi::c_int = 1_000;

/// A connection to the store's file. Opened on a thread that marks its progress
/// (`crate::progress`), the watcher's, a statement it runs marks the progress of the thread that
/// runs it every `PROGRESS_OPS` instructions, so a statement SQLite is executing on the
/// watcher's thread counts as its progress however long it runs. On a thread that marks nothing,
/// as the evaluator's, the mark does nothing, so its statements never put off the watcher's
/// stall; a connection opened on such a thread, as every command's, gets no handler at all. The
/// handler never interrupts a statement. Every connection to a store's file is opened here.
fn connect(path: &Path, flags: OpenFlags) -> rusqlite::Result<Connection> {
    let mut conn = Connection::open_with_flags(path, flags)?;
    // On macOS `fsync` hands the data to the drive and does not wait for it to be written, so
    // after a power cut the file can be without the pages a checkpoint copied into it while
    // the log is already cut: a store SQLite calls malformed. With this the syncs of a
    // checkpoint ask the drive to write (`F_FULLFSYNC`), as macOS's own SQLite does by default.
    // A commit is still synced the ordinary way: what a power cut can then lose is the last
    // commits, whole.
    conn.pragma_update(None, "checkpoint_fullfsync", true)?;
    if crate::progress::here() {
        conn.progress_handler(
            PROGRESS_OPS,
            Some(|| {
                crate::progress::mark(crate::progress::Place::Statement);
                false
            }),
        )?;
    }
    #[cfg(feature = "sql-profile")]
    profile(&mut conn)?;
    Ok(conn)
}

/// The stand's query profile, built only with the feature `sql-profile`, never into the shipped
/// program. When `IMMUNITY_SQL_PROFILE` names a file, each statement that finishes appends one
/// line to it: its time in nanoseconds, a tab, and its text as prepared, a line break in it
/// written as `\n` and a backslash doubled, so a comment in the text still ends where it did. Never the text with its values bound in: values are data. Several processes append
/// to one file, so each line goes in one write. A file that cannot be opened leaves no profile.
#[cfg(feature = "sql-profile")]
fn profile(conn: &mut Connection) -> rusqlite::Result<()> {
    use rusqlite::trace::{TraceEvent, TraceEventCodes};
    use std::io::Write;
    let Some(to) = std::env::var_os("IMMUNITY_SQL_PROFILE") else {
        return Ok(());
    };
    let Ok(mut file) = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(to)
    else {
        return Ok(());
    };
    let line = move |event: TraceEvent<'_>| {
        if let TraceEvent::Profile(statement, took) = event {
            let text = statement
                .sql()
                .replace('\\', "\\\\")
                .replace('\n', "\\n")
                .replace('\r', "\\r");
            let _ = file.write_all(format!("{}\t{text}\n", took.as_nanos()).as_bytes());
        }
    };
    conn.trace_v2(TraceEventCodes::SQLITE_TRACE_PROFILE, Some(line))
}

mod facts;
mod latest;
pub(crate) mod migrate;
pub(crate) mod reset;
mod runs;
mod schema;
pub use facts::*;
pub use latest::{Latest, latest_coverage, this_machine};
pub(crate) use latest::{
    WATCHED_READER, lacks_of, latest_all, latest_id_of, latest_of_kind, latest_reading_of,
};
pub use runs::{FULL_CHECKS, RunMark, latest_check, latest_finished, latest_run};

/// The reader of what is installed on servers (`servers::READER`), named here for the store's layer.
pub const SERVERS_READER: &str = "servers";
/// The reader of whether a git hook is executable (`watched::HOOK_READER`), named here for the
/// index of the journal's changes of watched places.
pub(crate) const HOOK_READER: &str = "hook-executable";

const SCHEMA: &str = "
CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- Vocabulary is data: a new type or predicate is a new row, not a new table.
CREATE TABLE entity_type (
    name   TEXT PRIMARY KEY,
    status TEXT NOT NULL CHECK (status IN ('used', 'reserved'))
);
CREATE TABLE predicate (
    name        TEXT PRIMARY KEY,
    object_kind TEXT CHECK (object_kind IN ('entity', 'literal')),
    status      TEXT NOT NULL CHECK (status IN ('used', 'reserved'))
);
CREATE TABLE basis_kind (
    name     TEXT PRIMARY KEY,
    strength INTEGER NOT NULL UNIQUE  -- 1 is strongest
);
-- What a reading looks for in its scope. A reading of an unknown kind cannot be written.
CREATE TABLE coverage_kind (
    name TEXT PRIMARY KEY
);

CREATE TABLE entity (
    id   TEXT PRIMARY KEY,
    type TEXT NOT NULL REFERENCES entity_type (name)
);

-- One row is one assertion in one layer. scope and kind tie it to the coverage
-- record of the reading that made it; the lifecycle compares within them.
CREATE TABLE assertion (
    id           INTEGER PRIMARY KEY,
    layer        TEXT NOT NULL CHECK (layer IN ('draft', 'live', 'retracted')),
    subject      TEXT NOT NULL REFERENCES entity (id),
    predicate    TEXT NOT NULL REFERENCES predicate (name),
    object       TEXT NOT NULL,
    reader       TEXT NOT NULL,
    scope        TEXT NOT NULL REFERENCES entity (id),
    kind         TEXT NOT NULL REFERENCES coverage_kind (name),
    source_ref   TEXT NOT NULL,
    basis        TEXT NOT NULL REFERENCES basis_kind (name),
    observed_at  INTEGER NOT NULL,  -- UTC seconds
    run_id       TEXT NOT NULL,
    retracted_at INTEGER,           -- UTC seconds
    retracted_by TEXT,              -- run id
    CHECK ((layer = 'retracted') = (retracted_at IS NOT NULL))
);
CREATE INDEX assertion_reading ON assertion (layer, reader, scope, kind);

CREATE TABLE coverage (
    id           INTEGER PRIMARY KEY,
    reader       TEXT NOT NULL,
    run_id       TEXT NOT NULL,
    observed_at  INTEGER NOT NULL,
    scope        TEXT NOT NULL REFERENCES entity (id),
    kind         TEXT NOT NULL REFERENCES coverage_kind (name),
    completeness TEXT NOT NULL CHECK (completeness IN ('full', 'partial', 'none')),
    -- Why the reading was not full. On a full reading it is a note: why there was
    -- nothing to read, such as a tool that is not installed.
    reason       TEXT,
    -- Why the reading is incomplete, from a closed set (`Cause`); none on a full reading.
    cause        TEXT CHECK (cause IN ('failed', 'no_reader', 'not_given')),
    CHECK (completeness = 'full' OR reason IS NOT NULL)
);
-- What a reading found that this build has no reader for (`Lack`).
CREATE TABLE coverage_lack (
    coverage INTEGER NOT NULL REFERENCES coverage (id),
    what     TEXT NOT NULL,
    name     TEXT  -- as the source gives it, where it names one
);
-- How a thing was not read. Vocabulary: a new word is a seeded row.
CREATE TABLE unread_how (
    name TEXT PRIMARY KEY
);
-- What one reading did not read (`NotRead`): a row for each unit, and a row with no unit for what
-- is no unit of the reading. A full reading has none, and the cause of any other is the worst of
-- its rows.
CREATE TABLE coverage_unread (
    coverage INTEGER NOT NULL REFERENCES coverage (id) ON DELETE CASCADE,
    path     TEXT,                      -- the unit as the reading's ids name it; NULL: no unit
    part     TEXT NOT NULL DEFAULT '',  -- a part of the file, such as an entry's key
    cause    TEXT NOT NULL CHECK (cause IN ('failed', 'no_reader', 'not_given')),
    how      TEXT NOT NULL REFERENCES unread_how (name),
    errno    INTEGER,                   -- the system's error number, when it gave one
    said     TEXT,                      -- what the source said, cut, in the store's form
    CHECK (path IS NOT NULL OR part = '')
);

-- Containers and checkouts that were somewhere and are no longer anywhere. What was read
-- inside them was retracted with them, and their readings no longer count.
CREATE VIEW gone_entity AS
    SELECT DISTINCT r.subject AS id FROM assertion r
    WHERE r.layer = 'retracted' AND r.predicate = 'located_on'
      AND NOT EXISTS (SELECT 1 FROM assertion l
                      WHERE l.layer = 'live' AND l.predicate = 'located_on'
                        AND l.subject = r.subject);

-- The last saved copy of each raw input, so that unchanged input is not copied again.
CREATE TABLE raw_input (
    reader TEXT NOT NULL,
    input  TEXT NOT NULL,
    path   TEXT NOT NULL,  -- relative to the store's folder
    run_id TEXT NOT NULL,
    PRIMARY KEY (reader, input)
);
";

/// What the journal records: the words `journal_entry` is seeded with. A new kind of entry is a new
/// word here, which a store of this format learns at its next open, as it learns any vocabulary.
const JOURNAL_ENTRIES: [&str; 28] = [
    "run_started",
    "added",
    "changed",
    "removed",
    "report",
    "run_finished",
    // A run told to read less than a full check reads, with what it did not read: it is not a
    // full check (`store::FULL_CHECKS`).
    "run_narrowed",
    "owner_said",
    "owner_withdrew",
    "threat_added",
    "threat_gone",
    "threats_first_read",
    "finding_raised",
    "finding_reopened",
    "finding_cleared",
    "finding_expected",
    "finding_seen",
    // What a sample saw that a finding rests on, see `processes.rs`.
    "sampled",
    // One reading of a vulnerability data feed with its counts, see `osv.rs`.
    "advisories_read",
    // A reading in which a published rule matched: the rule and a count, see `events.rs`. The
    // finding rests on the one that raised it.
    "matched",
    // A place new in a worktree that is the same as in another checkout of its repository,
    // and so raised no finding, see `worktrees.rs`.
    "same_as_sibling",
    // A place read for the first time, with how many things it held that were taken as its
    // baseline, see `baseline.rs`.
    "place_first_read",
    // Something an earlier reading read in full that is there and could not be read, with why,
    // see `baseline.rs`.
    "not_read",
    // A fact of a kind this version no longer reads, closed with why: not a removal, see
    // `lifecycle::retire`.
    "retired",
    // A verdict of the responder about a match or a finding, see `verdict.rs`.
    "verdict",
    // `immunity on` loaded the login job, and `immunity off` stopped it or removed its property
    // list: the time alone, see `service.rs`.
    "turned_on",
    "turned_off",
    // A store brought from the format a release carried to this build's, see `migrate`.
    "migrated",
];

/// The journal. It cannot be rebuilt from raw input, so it only grows. Its entries are the
/// differences a run finds, the run's own notes, the owner's word, the threat list's
/// changes, and findings raised and answered. Its words are vocabulary: an entry whose word is not
/// in `journal_entry` cannot be written.
const JOURNAL: &str = "
CREATE TABLE journal_entry (
    name TEXT PRIMARY KEY
);
CREATE TABLE journal (
    seq       INTEGER PRIMARY KEY AUTOINCREMENT,
    at        INTEGER NOT NULL,
    run_id    TEXT NOT NULL,
    entry     TEXT NOT NULL REFERENCES journal_entry (name),
    reader    TEXT,
    scope     TEXT,
    kind      TEXT,
    subject   TEXT,
    predicate TEXT,
    old_value TEXT,
    new_value TEXT,
    text      TEXT
);
CREATE TRIGGER journal_no_update BEFORE UPDATE ON journal
    BEGIN SELECT RAISE(ABORT, 'journal is append-only'); END;
CREATE TRIGGER journal_no_delete BEFORE DELETE ON journal
    BEGIN SELECT RAISE(ABORT, 'journal is append-only'); END;
";

/// The seed of `journal_entry`, applied with the rest of the vocabulary.
fn journal_seed() -> String {
    let entries: Vec<String> = JOURNAL_ENTRIES.iter().map(|e| format!("('{e}')")).collect();
    format!(
        "INSERT OR IGNORE INTO journal_entry (name) VALUES {};",
        entries.join(", ")
    )
}

/// The owner's word: what the owner said about an entity, next to the facts and never an
/// edit of them. A withdrawn statement is kept with the time it was withdrawn.
const OWNER: &str = "
CREATE TABLE owner_statement (
    id           INTEGER PRIMARY KEY,
    entity       TEXT NOT NULL REFERENCES entity (id),
    said         TEXT NOT NULL CHECK (said IN ('retired', 'not mine')),
    reason       TEXT NOT NULL,
    made_at      INTEGER NOT NULL,  -- UTC seconds
    withdrawn_at INTEGER,           -- UTC seconds
    via          TEXT               -- how it was given: app, agent or command
);
";

/// The threat list and its readings, see docs/threats.md. Threats are not facts: they live
/// in their own tables and never touch assertions. Text in `threat` is the catalogue's own and is partly written by an attacker.
const THREATS: &str = "
CREATE TABLE threat (
    source        TEXT NOT NULL,     -- which list, such as 'cisa-kev'
    id            TEXT NOT NULL,     -- the CVE id
    vendor        TEXT NOT NULL,
    product       TEXT NOT NULL,
    name          TEXT NOT NULL,
    date_added    TEXT NOT NULL,     -- as the list gives it
    first_run     TEXT NOT NULL,
    first_seen_at INTEGER NOT NULL,  -- UTC seconds
    gone_at       INTEGER,           -- when it left the list, UTC seconds
    gone_run      TEXT,
    PRIMARY KEY (source, id),
    CHECK ((gone_at IS NULL) = (gone_run IS NULL))
);
CREATE TABLE feed_reading (
    id       INTEGER PRIMARY KEY,
    source   TEXT NOT NULL,
    run_id   TEXT NOT NULL,
    at       INTEGER NOT NULL,       -- UTC seconds
    outcome  TEXT NOT NULL CHECK (outcome IN ('read', 'unchanged', 'failed')),
    reason   TEXT,
    etag     TEXT,                   -- what the source sent, for the next conditional request
    sha256   TEXT,                   -- of the raw copy
    raw_path TEXT,                   -- relative to the store's folder
    entries  INTEGER,                -- how many entries the list held
    CHECK ((outcome = 'failed') = (reason IS NOT NULL))
);
";

/// The vocabulary seed. It is data, not format: it is applied on every open that may write, so
/// a store of the current format learns a new row without being rebuilt, and a row is never
/// removed.
const VOCABULARY: &str = "
INSERT OR IGNORE INTO entity_type (name, status) VALUES
    ('machine', 'used'), ('container', 'used'), ('checkout', 'used'), ('component', 'used'),
    ('repository', 'reserved'), ('service', 'reserved'), ('account', 'reserved'),
    ('domain', 'reserved'), ('key', 'reserved'), ('party', 'reserved'), ('file', 'used'),
    ('check', 'used');
INSERT OR IGNORE INTO predicate (name, object_kind, status) VALUES
    ('located_on', 'entity', 'used'), ('part_of', 'entity', 'used'),
    ('has_version', 'literal', 'used'), ('runs_os', 'literal', 'used'),
    ('runs_kernel', 'literal', 'used'), ('runs_image', 'literal', 'used'),
    ('known_as', 'literal', 'used'), ('same_as', 'entity', 'used'),
    ('relation_to_owner', 'literal', 'used'), ('built_from', 'literal', 'used'),
    ('runs_release', 'literal', 'used'), ('release_codename', 'literal', 'used'),
    ('runs_kernel_package', 'literal', 'used'), ('watched_as', 'literal', 'used'),
    ('has_content', 'literal', 'used'), ('links_to', 'literal', 'used'),
    ('executable', 'literal', 'used'),
    ('copy_of', NULL, 'reserved'), ('reachable_from', NULL, 'reserved');
INSERT OR IGNORE INTO basis_kind (name, strength) VALUES
    ('observed', 1), ('declared', 2), ('mentioned', 3);
INSERT OR IGNORE INTO coverage_kind (name) VALUES
    ('brew packages'), ('checkouts under the home folder'), ('lockfile dependencies'),
    ('system packages'), ('containers'), ('container version variables'),
    ('wordpress core version'), ('container contents'),
    ('ssh configuration'), ('known hosts'), ('tailnet peers'),
    ('machines under several names'), ('checkouts in agent working folders'),
    ('own names and addresses'), ('sweep visit'), ('system package sources'),
    ('system release'), ('running kernel package'), ('launch agents and daemons'),
    ('shell profiles of zsh and bash'), ('ssh access files'),
    ('hooks in the checkout''s .git folder'), ('content of a watched file'),
    ('whether a git hook is executable');
-- Integrity of what is installed, see src/integrity.rs.
INSERT OR IGNORE INTO predicate (name, object_kind, status) VALUES
    ('installed_at', 'literal', 'used'), ('signed_by', 'literal', 'used'),
    ('has_seal', 'literal', 'used'), ('has_digest', 'literal', 'used');
INSERT OR IGNORE INTO coverage_kind (name) VALUES
    ('application bundles in /Applications and ~/Applications'), ('Homebrew kegs'),
    ('global npm packages'),
    ('code kept by applications not signed by Apple under ~/Library/Application Support'),
    ('software of package managers this version does not read');
-- What runs by itself, see src/autorun.rs, and indicators, see src/indicators.rs.
INSERT OR IGNORE INTO predicate (name, object_kind, status) VALUES
    ('matches_indicator', 'literal', 'used');
-- Which startup item runs a program, see src/targets.rs.
INSERT OR IGNORE INTO predicate (name, object_kind, status) VALUES
    ('started_by', 'entity', 'used');
-- A peer's system as the private network names it, see src/tailnet.rs.
INSERT OR IGNORE INTO predicate (name, object_kind, status) VALUES
    ('runs_platform', 'literal', 'used');
INSERT OR IGNORE INTO coverage_kind (name) VALUES
    ('editor tasks set to run when a checkout''s folder is opened'),
    ('other ways a checkout runs code by itself'),
    ('indicator list given as a file'),
    ('indicators matched against watched files and texts read in checkouts'),
    ('indicators against what this build does not match them with');
-- A lockfile found in a checkout, see src/lockfiles.rs.
INSERT OR IGNORE INTO predicate (name, object_kind, status) VALUES
    ('has_lockfile', 'literal', 'used');
-- The local accounts, the administrators' group, root and the guest account, see
-- src/accounts.rs.
INSERT OR IGNORE INTO predicate (name, object_kind, status) VALUES
    ('account_on', 'entity', 'used'), ('has_uid', 'literal', 'used'),
    ('hidden_from_login_window', 'literal', 'used'),
    ('in_administrators_group', 'literal', 'used'),
    ('authentication_authority', 'literal', 'used'), ('password_attribute', 'literal', 'used'),
    ('guest_account', 'literal', 'used');
-- An entry of the administrators' group that names no local account (`accounts::entry`).
INSERT OR IGNORE INTO entity_type (name, status) VALUES ('admin_entry', 'used');
INSERT OR IGNORE INTO coverage_kind (name) VALUES ('local accounts');
INSERT OR IGNORE INTO entity_type (name, status) VALUES ('trust', 'used');
INSERT OR IGNORE INTO coverage_kind (name) VALUES ('trusted certificates');
-- An account signed in to over SSH from one address (`events::records::Thing`).
INSERT OR IGNORE INTO entity_type (name, status) VALUES ('ssh_sign_in', 'used');
-- A program in a project or folder, whose starts published rules matched (`events::group`).
INSERT OR IGNORE INTO entity_type (name, status) VALUES ('program', 'used');
-- Folders macOS asks the owner's permission for, see src/guarded.rs.
INSERT OR IGNORE INTO coverage_kind (name) VALUES ('folders macOS asks permission for');
-- How a thing a reading did not read was not read: the words of `look::Said::word` for a unit,
-- and of `NotRead::short` for what a reading said as a whole.
INSERT OR IGNORE INTO unread_how (name) VALUES
    ('unreadable'), ('unparsed'), ('unlisted'), ('kept'), ('same_name'), ('past_limit'),
    ('guarded'), ('untold'), ('no_reader'), ('source');
-- A place a tool read before was looked for and not found (`tools::LOOKED_FOR`), and a walk
-- for checkouts limited to the folder given (`checkouts::GIVEN`).
INSERT OR IGNORE INTO unread_how (name) VALUES ('looked_for'), ('only_given');
";

/// Indexes what `immunity status` and the view read by. Without them the status of a store of tens of thousands of
/// things took seconds: each finding looked up its subject and its basis by a full scan, and
/// each latest reading looked for its last full one the same way.
///
/// Every reading adds coverage rows, a watcher's too; only those older than the runs kept whole
/// are folded (`fold`), so the runs kept whole and what came after them can be many. The latest
/// reading of a kind, which a watcher asks for at every reading to know which machine it
/// reads, is found through `coverage_latest_of_kind`. Without it a watcher's reading looked
/// through every reading before it: 3 ms after ten readings, 124 ms after ten thousand,
/// measured when it also counted every earlier failed reading, which it no longer does.
///
/// The status and the view ask for the latest reading of each reader, scope and kind, when
/// each was last read in full, and what one run read. `LATEST` finds the first through
/// `coverage_reading`, `coverage_full` answers the second in one look-up and `coverage_run`
/// the third; `coverage_lack_of` and `coverage_unread_of` find what a latest reading names as not read. Without them `immunity status` took 8 ms after ten watcher readings and 325 ms after
/// ten thousand, and `immunity view` 9 ms and 589 ms.
///
/// When a watched file goes away, its scope alone finds its facts and readings. A checkout
/// going away also retracts the live facts of each thing inside it.
const INDEXES: &str = "
CREATE INDEX assertion_live_scope ON assertion (scope) WHERE layer = 'live';
CREATE INDEX coverage_scope ON coverage (scope);
CREATE INDEX coverage_reading ON coverage (reader, scope, kind);
CREATE INDEX coverage_latest_of_kind ON coverage (reader, kind);
CREATE INDEX coverage_full ON coverage (reader, scope, kind, completeness, observed_at);
CREATE INDEX coverage_run ON coverage (run_id);
CREATE INDEX coverage_lack_of ON coverage_lack (coverage);
CREATE INDEX coverage_unread_of ON coverage_unread (coverage);
CREATE INDEX assertion_subject ON assertion (subject, predicate);
CREATE INDEX finding_basis_finding ON finding_basis (finding);
";

/// Indexes on the append-only `journal` table. Every run, watcher reading and sample adds rows
/// and nothing is ever removed, so without them queries for one run or the latest entry of a
/// kind scan the whole table.
///
/// `journal_run (run_id, entry)` answers per-run questions (`status`, `findings`,
/// `vulnerabilities`, `service`), such as what one run found, how it started and ended, and what
/// a reading of a feed or the catalogue changed; without it, the page of threats asked the whole
/// journal once for each of the catalogue's 1,450 entries, 2.5 s of a full `immunity view` on a
/// journal of 40,000 entries. `journal_entry_seq (entry, seq)` answers latest-by-entry lookups
/// (`run_started`, `run_finished`, `run_narrowed`, `advisories_read`, `migrated`) without
/// scanning every `matched` row in the journal; bulk passes over `added` and `changed` rows use
/// unary `+entry` where primary-key order is faster.
const JOURNAL_INDEXES: &str = "
CREATE INDEX journal_run ON journal (run_id, entry);
CREATE INDEX journal_entry_seq ON journal (entry, seq);
";

/// The journal's changes of watched places, by both of their readers. It is the condition of the
/// index `journal_watched` and of the statement that reads through it, from this one text: SQLite
/// uses a partial index only for a statement whose condition holds the index's own.
pub(crate) fn watched_changes() -> String {
    format!(
        "reader IN ('{WATCHED_READER}', '{HOOK_READER}') AND entry IN ('added', 'changed', 'removed')"
    )
}

/// The facts in force that a thing is part of another: the condition of `assertion_live_part` and
/// of the counts that read it, as `watched_changes` is of its index.
const LIVE_PARTS: &str = "layer = 'live' AND predicate = 'part_of'";

/// The indexes on part of a table that `immunity status` counts and lists by at every call, so
/// that what it reads grows with what is watched and held, and not with the journal and the
/// history of facts.
fn partial_indexes() -> String {
    format!(
        "CREATE INDEX journal_watched ON journal (seq) WHERE {};
         CREATE INDEX assertion_live_part ON assertion (subject) WHERE {LIVE_PARTS};",
        watched_changes()
    )
}

/// The start of a query that names two tables: `reading (reader, scope, kind)`, one row for
/// each reader, scope and kind ever read, and `latest`, the coverage row of the latest
/// reading of each, with every column of `coverage`. It is what `coverage WHERE id IN (SELECT
/// MAX(id) FROM coverage GROUP BY reader, scope, kind)` says, asked so that its cost follows
/// the number of things read and not the number of readings: `reading` steps through
/// `coverage_reading` from one reader, scope and kind to the next (a loose index scan), and
/// `latest` takes the last row of each from the same index. A query starts from `latest`, not
/// from `coverage`, so that SQLite never goes through every reading to match it.
pub const LATEST: &str = "
WITH RECURSIVE reading (reader, scope, kind) AS (
    SELECT * FROM (SELECT reader, scope, kind FROM coverage ORDER BY reader, scope, kind LIMIT 1)
    UNION ALL
    SELECT n.reader, n.scope, n.kind FROM reading r JOIN coverage n ON n.id = COALESCE(
        (SELECT id FROM coverage WHERE reader = r.reader AND scope = r.scope AND kind > r.kind
         ORDER BY reader, scope, kind LIMIT 1),
        (SELECT id FROM coverage WHERE reader = r.reader AND scope > r.scope
         ORDER BY reader, scope, kind LIMIT 1),
        (SELECT id FROM coverage WHERE reader > r.reader ORDER BY reader, scope, kind LIMIT 1))
),
latest AS (
    SELECT c.* FROM reading r CROSS JOIN coverage c
    ON c.id = (SELECT l.id FROM coverage l
               WHERE l.reader = r.reader AND l.scope = r.scope AND l.kind = r.kind
               ORDER BY l.id DESC LIMIT 1)
)
";

/// The condition that the entity `x` names is gone: what `x IN (SELECT id FROM gone_entity)`
/// says for an `x` that is never NULL, asked of that one id through `assertion_subject`. The
/// view reads every retracted fact through `assertion_reading`, about 130 ms on an invented
/// store a year old; the unary `+` keeps the planner off that index. `x` is qualified by a table
/// of the statement, since an unqualified name such as `scope` would be read as a column of
/// `assertion` here, and the aliases are unlike any a statement around it uses.
pub fn gone_entity(x: &str) -> String {
    format!(
        "(EXISTS (SELECT 1 FROM assertion gone_r WHERE gone_r.subject = {x}
                  AND gone_r.predicate = 'located_on' AND +gone_r.layer = 'retracted')
          AND NOT EXISTS (SELECT 1 FROM assertion gone_l WHERE gone_l.subject = {x}
                          AND gone_l.predicate = 'located_on' AND +gone_l.layer = 'live'))"
    )
}

/// When `entity` was found gone (`gone_entity`): the latest `retracted_at` of its `located_on`
/// assertions when none is live, `None` while it is held or never had one. Uses
/// `assertion_subject` with the unary `+` as `gone_entity` does.
pub fn gone_at(conn: &Connection, entity: &str) -> rusqlite::Result<Option<i64>> {
    conn.query_row(
        "SELECT MAX(r.retracted_at) FROM assertion r
         WHERE r.subject = ?1 AND r.predicate = 'located_on' AND +r.layer = 'retracted'
           AND NOT EXISTS (SELECT 1 FROM assertion l
                           WHERE l.subject = ?1 AND l.predicate = 'located_on'
                             AND +l.layer = 'live')",
        [entity],
        |r| r.get(0),
    )
}

/// Why a reading is incomplete. The order is from worst: a reading incomplete for several
/// reasons takes the worst of them, so that it never looks better than it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cause {
    /// The reader tried and could not: no access, an error, a visit that failed or did not
    /// complete, a file that could not be opened.
    Failed,
    /// The thing is there and this build has no reader for it.
    NoReader,
    /// The source was read and does not hold this.
    NotGiven,
}

impl Cause {
    /// The literal kept in `coverage.cause`.
    pub fn literal(self) -> &'static str {
        match self {
            Cause::Failed => "failed",
            Cause::NoReader => "no_reader",
            Cause::NotGiven => "not_given",
        }
    }

    /// The worst of several causes, or `None` when there is none.
    pub fn worst(causes: impl IntoIterator<Item = Cause>) -> Option<Cause> {
        causes.into_iter().min()
    }
}

/// Something this build has no reader for, found in a reading: what it is in the program's
/// words, and its name where the source gives one, such as a lockfile's or a package
/// manager's. It is recorded whatever the reading's worst cause is.
#[derive(Clone, Debug, PartialEq)]
pub struct Lack {
    pub what: &'static str,
    pub name: Option<String>,
}

impl Lack {
    pub fn new(what: &'static str, name: Option<&str>) -> Lack {
        Lack {
            what,
            name: name.map(str::to_string),
        }
    }
}

/// One thing a reading did not read, as `coverage_unread` keeps it: a unit, by the path and part
/// the reading's ids name it by, or no unit for what is no unit of the reading; its cause; how it
/// was not read, a word of `unread_how`; the system's error number; and what the source said,
/// cut, in the store's form.
#[derive(Clone, Debug, PartialEq)]
pub struct NotRead {
    pub unit: Option<crate::unit::Unit>,
    pub cause: Cause,
    pub how: &'static str,
    pub errno: Option<i32>,
    pub said: Option<String>,
}

impl NotRead {
    /// What a reading said as a whole, of a unit or of none: with no reader, or else said by the
    /// reading's source.
    pub fn short(unit: Option<crate::unit::Unit>, cause: Cause) -> NotRead {
        NotRead::said(unit, cause, NotRead::word(cause))
    }

    /// The same, said by `how`, a word of `unread_how` of its own.
    pub fn said(unit: Option<crate::unit::Unit>, cause: Cause, how: &'static str) -> NotRead {
        NotRead {
            unit,
            cause,
            how,
            errno: None,
            said: None,
        }
    }

    /// The word of what a reading said as a whole with this cause.
    pub fn word(cause: Cause) -> &'static str {
        match cause {
            Cause::NoReader => "no_reader",
            Cause::Failed | Cause::NotGiven => "source",
        }
    }
}

/// One row of `coverage_unread` as it is read back (`unread_of`): what a reading did not read.
/// What a reading did not read is decided from these rows, never from its reason, which names
/// places in prose a name from the Mac can break.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Unread {
    /// The unit, as the reading's ids name it; `None` for what is no unit of the reading.
    pub path: Option<String>,
    pub part: String,
    /// As `Cause::literal` writes it.
    pub cause: String,
    /// A word of `unread_how`.
    pub how: String,
    pub errno: Option<i32>,
}

impl Unread {
    /// Whether it failed because the system refused for want of permission, which the person can
    /// change: EPERM or EACCES. A file of another account closed to this one keeps no number
    /// (`closed::Failure::errno`), as its reason is the core's.
    pub fn refused(&self) -> bool {
        self.cause == Cause::Failed.literal()
            && matches!(self.errno, Some(libc::EPERM | libc::EACCES))
    }

    /// Whether its unit is the place at `path`, as ids name it, or holds it.
    pub fn hides(&self, path: &str) -> bool {
        use crate::unit::Unit;
        (self.path.as_ref()).is_some_and(|p| Unit::part(p, &self.part).hides(&Unit::whole(path)))
    }

    /// The row a reading writes for `n`, as it is read back.
    pub fn of(n: &NotRead) -> Unread {
        Unread {
            path: n.unit.as_ref().map(|u| u.path.clone()),
            part: n.unit.as_ref().map(|u| u.part.clone()).unwrap_or_default(),
            cause: n.cause.literal().to_string(),
            how: n.how.to_string(),
            errno: n.errno,
        }
    }
}

/// What the reading `coverage` did not read, in the order it was written.
pub fn unread_of(conn: &Connection, coverage: i64) -> rusqlite::Result<Vec<Unread>> {
    conn.prepare(
        "SELECT path, part, cause, how, errno FROM coverage_unread WHERE coverage = ?1
         ORDER BY rowid",
    )?
    .query_map([coverage], |r| {
        Ok(Unread {
            path: r.get(0)?,
            part: r.get(1)?,
            cause: r.get(2)?,
            how: r.get(3)?,
            errno: r.get(4)?,
        })
    })?
    .collect()
}

/// Why a reading is incomplete, what this build has no reader for in it, and what it did not
/// read. Empty on a full reading.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Gap {
    pub cause: Option<Cause>,
    pub lacks: Vec<Lack>,
    pub not_read: Vec<NotRead>,
}

impl Gap {
    pub fn of(cause: Cause) -> Gap {
        Gap::when(Some(cause))
    }

    /// The gap of a reading that failed as a whole, with the system's error number when it gave
    /// one, kept on its row.
    pub fn failed(errno: Option<i32>) -> Gap {
        let row = NotRead {
            errno,
            ..NotRead::short(None, Cause::Failed)
        };
        Gap {
            not_read: vec![row],
            ..Gap::of(Cause::Failed)
        }
    }

    /// The gap of a reading with this cause, if it is incomplete at all.
    pub fn when(cause: Option<Cause>) -> Gap {
        Gap {
            cause,
            ..Gap::default()
        }
    }

    /// The rows the store keeps of what the reading did not read (`put_coverage`): `not_read`, and
    /// where none of them has the reading's cause, a row with no unit that has it.
    pub fn rows(&self) -> impl Iterator<Item = NotRead> + '_ {
        let worst = Cause::worst(self.not_read.iter().map(|n| n.cause));
        debug_assert!(worst.is_none_or(|w| Some(w) >= self.cause), "{self:?}");
        let own = self.cause.filter(|own| worst != Some(*own));
        let own = own.map(|own| NotRead::short(None, own));
        self.not_read.iter().cloned().chain(own)
    }
}

/// One reading: which reader looked for which kind of thing in which scope.
/// `at` is the time of the run; `observed_at` is when the source itself was read,
/// which for a server file is when the sweep wrote it.
pub struct Reading<'a> {
    pub reader: &'a str,
    pub scope: &'a str,
    pub kind: &'a str,
    pub run_id: &'a str,
    pub at: i64,
    pub observed_at: i64,
}

/// A statement as a reader makes it, before it becomes a draft assertion.
pub struct Statement {
    pub subject: String,
    pub predicate: &'static str,
    pub object: String,
    pub source_ref: String,
}

/// A difference between draft and live for one subject and predicate.
#[derive(Clone)]
pub struct Event {
    pub kind: &'static str,
    pub subject: String,
    pub predicate: String,
    pub old: Option<String>,
    pub new: Option<String>,
}

type Res<T> = Result<T, Box<dyn std::error::Error>>;

/// Every statement that makes a store of this format: every table, index, view and trigger of
/// every part of the program. It is the one place the schema is made from: a new store is made
/// from it, in one transaction, and every open compares a store with what it makes (`check`).
/// No other code creates, alters or drops a table of the store, except a step that migrates a
/// store of a published format to this one (`migrate`). It holds no row: the vocabulary is
/// applied at open (`seed`).
fn schema() -> String {
    [
        SCHEMA,
        JOURNAL,
        OWNER,
        THREATS,
        schema::OSV,
        schema::VULNERABILITIES,
        schema::FINDINGS,
        schema::AGENT_FOLDERS,
        schema::VERDICT,
        schema::EVENTS,
        schema::PROCESSES,
        schema::BASELINE,
        schema::WATCH,
        crate::unchanged::SCHEMA,
        INDEXES,
        JOURNAL_INDEXES,
        &partial_indexes(),
    ]
    .join("\n")
}

/// Opens the store, making it first where no file is: what `immunity run`, `immunity sample` and
/// the start of `immunity watch` do. Every other command, and a watcher already running, only
/// opens (`open`).
pub fn open_or_make(path: &Path) -> Result<Connection, Outcome> {
    make_if_absent(path).map_err(Outcome::from)?;
    open(path)
}

/// Makes a store where no file is, and leaves alone whatever is at the path.
pub fn make_if_absent(path: &Path) -> Res<()> {
    match exists(path)? {
        true => Ok(()),
        false => make(path),
    }
}

/// Whether anything is at the path, a file of any kind or a link, even one that leads nowhere.
/// A look that failed is `Code::Io` with the system's error, never false.
pub fn exists(path: &Path) -> Result<bool, Outcome> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(Outcome::of_io(
            Code::Io,
            &e,
            format!("cannot look at {}: {e}", path.display()),
        )),
    }
}

/// The two files SQLite keeps beside a store in write-ahead mode: the log of what was committed
/// since the last checkpoint (`-wal`) and its index (`-shm`). They are part of the store.
pub fn beside(path: &Path) -> [PathBuf; 2] {
    ["-wal", "-shm"].map(|end| ended(path, end))
}

fn ended(path: &Path, end: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(end);
    PathBuf::from(name)
}

/// A store of this format never has a rollback journal beside it. One that is there is the
/// unfinished write of a store an earlier build made in rollback mode, or of something else, and
/// SQLite plays it back into the file it opens at the path before anything can be checked, a
/// store just made included. So where one stands nothing is opened or made, by any command.
fn no_journal(path: &Path) -> Res<()> {
    let journal = ended(path, "-journal");
    if !exists(&journal)? {
        return Ok(());
    }
    let said = format!(
        "{} is beside {}: the unfinished write of a store an earlier build of Immunity Core \
         made, or of something else, which SQLite would play back into the store. A store of \
         this build never has one. Nothing was opened, made or changed. Run immunity reset \
         --refused unknown_format to set the store and its journal files aside and start a new \
         one; it deletes nothing. Or pass another --store.",
        journal.display(),
        path.display()
    );
    Err(Outcome::with_cause(
        Code::UnknownFormat,
        OutcomeCause::RollbackJournalPresent,
        said,
    )
    .into())
}

/// A `-wal` or `-shm` already beside a path that holds no store was left by a store moved or
/// deleted without it, and SQLite would read it as part of a new store.
fn no_orphan_wal(path: &Path) -> Res<()> {
    for left in beside(path) {
        if exists(&left)? && !exists(path)? {
            let said = format!(
                "there is no store at {}, but {} is beside it, left by a store moved or deleted \
                 without it, and SQLite would read it as part of a new store. Nothing was made. \
                 Run immunity reset --refused not_a_store to set it aside and start a new \
                 store; it deletes nothing. Or pass another --store.",
                path.display(),
                left.display()
            );
            return Err(
                Outcome::with_cause(Code::NotAStore, OutcomeCause::OrphanWalOrShm, said).into(),
            );
        }
    }
    Ok(())
}

/// Makes a whole store where there was no file. It is made under a name of its own in the same
/// folder, committed and closed, and then linked to the path with link(2), which fails if
/// anything is at the path: so the path holds no file or a whole store, never a half-made one,
/// whether the process dies part way or two commands make a store at once. The one that links
/// second finds the other's store, keeps it and removes its own. A process killed before the
/// link leaves only files named `.<store>.making-…` beside the store, which no command reads.
///
/// The store is in write-ahead mode from its making. The making connection keeps none of its
/// own `-wal` and `-shm`: it checkpoints and removes them as it closes, so the file linked holds
/// everything. The store is then opened once to write, which makes its `-wal` and `-shm` and
/// keeps them (`writer`). A `-wal` or `-shm` already beside a path that holds no store was left
/// by a store moved or deleted without it, and SQLite would read it as part of the new store,
/// so nothing is made there, nor where a rollback journal stands (`no_journal`).
fn make(path: &Path) -> Res<()> {
    make_at(path, crate::figures::now_secs())
}

fn make_at(path: &Path, at: i64) -> Res<()> {
    no_journal(path)?;
    no_orphan_wal(path)?;
    let folder = path.parent().filter(|p| !p.as_os_str().is_empty());
    let folder = folder.unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy())
        .unwrap_or_default();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    let making = folder.join(format!(
        ".{name}.making-{}-{}",
        std::process::id(),
        now.as_nanos()
    ));
    let made = (|| -> Res<()> {
        let mut conn = connect(
            &making,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )?;
        let mode: String =
            conn.pragma_update_and_check(None, "journal_mode", "wal", |r| r.get(0))?;
        if mode != "wal" {
            return Err(
                format!("SQLite did not put the new store in write-ahead mode: {mode}").into(),
            );
        }
        let tx = conn.transaction()?;
        tx.execute_batch(&schema())?;
        tx.execute(
            "INSERT INTO meta (key, value) VALUES ('format_version', ?1), ('made_at', ?2)",
            params![FORMAT_VERSION, at.to_string()],
        )?;
        give_id(&tx)?;
        tx.commit()?;
        conn.close().map_err(|(_, e)| e)?;
        match std::fs::hard_link(&making, path) {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(e) => Err(e.into()),
            // Its first read makes the `-wal` and `-shm`, which its close keeps.
            Ok(()) => {
                writer(path)?.query_row("PRAGMA journal_mode", [], |_| Ok(()))?;
                Ok(())
            }
        }
    })();
    for file in [making.clone()].into_iter().chain(beside(&making)) {
        let _ = std::fs::remove_file(file);
    }
    made
}

/// Opens a store that is there. It never makes a store or a table, whatever the file holds:
/// a file that is not a store of this format, or one that does not hold exactly the schema of
/// this format and its id, is refused before anything is written and is left as it is. A store of
/// an older format a release carried is migrated first (`migrate`); a store of any other format
/// is refused, and a damaged one is not repaired.
///
/// The store is in write-ahead mode, SQLite's design for one writer beside readers in other
/// processes: a reader reads the last committed state from the file and its `-wal`, and never
/// waits for a writer, and a writer never waits for a reader, however long either holds its
/// transaction. A run writes in one transaction that lasts the whole run, and `immunity status`
/// reads what was committed before it all that time. Two writers still meet: a writer begins
/// every transaction by taking the write lock (`writer`), and waits for it up to rusqlite's
/// busy timeout of five seconds.
///
/// Every command and every step of a watcher opens the store and closes it again. A writer that
/// closes while no other connection is open copies the log into the file, as SQLite does by
/// default, and keeps the `-wal`, cut to nothing, and the `-shm` (`opened`). So the next open
/// finds no log to read through before it answers, unless a writer died or another connection
/// was open when the last writer closed; then the first open reads the log through to rebuild
/// its index, and a reader or writer that comes in that moment waits for it, as for a writer.
pub fn open(path: &Path) -> Result<Connection, Outcome> {
    opened(path, &migrate::this()).map_err(Outcome::from)
}

fn opened(path: &Path, plan: &migrate::Plan) -> Res<Connection> {
    if !exists(path)? {
        return Err(absent(path).into());
    }
    no_journal(path)?;
    let conn = checked(path, plan, || {
        let conn = writer(path)?;
        conn.pragma_update(None, "foreign_keys", true)?;
        Ok(conn)
    })?;
    // Only now that the store is this build's does the close copy the log into the file. The
    // `-wal` and `-shm` are kept, for a reader that cannot make them, and the `-wal` is cut to
    // nothing at that close (`journal_size_limit`, which also cuts it back to the size the
    // automatic checkpoint lets it reach while the connection is open).
    let page: i64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
    let pages: i64 = conn.query_row("PRAGMA wal_autocheckpoint", [], |r| r.get(0))?;
    conn.pragma_update(None, "journal_size_limit", page * pages)?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    // `synchronous` stays SQLite's default, FULL: a commit is synced to the log before the
    // command answers. With NORMAL an answer, a verdict or an answer taken back that a command
    // said it recorded could be lost whole to a crash of the system before the next checkpoint,
    // and nothing would say so.
    conn.file_control(Some(rusqlite::MAIN_DB), FileControl::PersistWal(&mut 1))?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, false)?;
    seed(&conn)?;
    Ok(conn)
}

/// The vocabulary every open that may write applies, and a migration before its commit.
fn seed(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(VOCABULARY)?;
    conn.execute_batch(&journal_seed())?;
    conn.execute_batch(schema::PROCESS_KINDS)?;
    conn.execute_batch(schema::EVENT_KINDS)?;
    crate::autorun::add_kinds(conn)?;
    crate::watched::add_kinds(conn)
}

/// A connection `open` makes, once the store passed its check (`check`). A store of a published
/// older format is migrated (`migrate::run`, or `migrate::run_held` when the caller already holds
/// the folder lock) and opened and checked again.
fn checked(
    path: &Path,
    plan: &migrate::Plan,
    open: impl Fn() -> Res<Connection>,
) -> Res<Connection> {
    checked_with(path, plan, open, migrate::run)
}

fn checked_with(
    path: &Path,
    plan: &migrate::Plan,
    open: impl Fn() -> Res<Connection>,
    run_migrate: fn(&Path, u32, &migrate::Plan) -> Res<()>,
) -> Res<Connection> {
    let conn = open()?;
    let Some(found) = check(&conn, path, plan)? else {
        return Ok(conn);
    };
    drop(conn);
    run_migrate(path, found, plan)?;
    let conn = open()?;
    match check(&conn, path, plan)? {
        None => Ok(conn),
        Some(again) => {
            let said = format!(
                "the store at {} is of format {again} again after it was migrated: another file \
                 was put in its place",
                path.display()
            );
            Err(Outcome::new(Code::Moved, said).into())
        }
    }
}

/// A connection that may write the store, opened without making it. Its close copies nothing
/// into the file (`SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE`) until `opened` has found the store this
/// build's, so a refused store's file is left as it was, and SQLite removes no `-wal` or `-shm`
/// it did not copy. Every transaction takes the write lock as it begins (`BEGIN IMMEDIATE`): one
/// that read first and wrote after another writer's commit would fail on a snapshot that is no
/// longer the latest, and waiting does not end that.
fn writer(path: &Path) -> rusqlite::Result<Connection> {
    let mut conn = connect(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    conn.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    conn.set_transaction_behavior(TransactionBehavior::Immediate);
    Ok(conn)
}

/// The store's own id, as every message of the contract carries it (`store_id`): a finding's id
/// is unique only within one store. A new finding's id is made with it (`findings::short_id`),
/// but a store made before that holds ids another store can give again. Every store of this
/// format holds one from when it is made; a store without it fails to read.
pub fn id(conn: &Connection) -> rusqlite::Result<String> {
    conn.query_row("SELECT value FROM meta WHERE key = 'store_id'", [], |r| {
        r.get(0)
    })
}

/// The store's own id if the path currently holds a readable store of this build's format,
/// checked read-only without migrating or taking any lock. `None` when nothing is there, the file
/// is refused or needs migration, or it cannot be opened.
pub fn id_if_current(path: &Path) -> Option<String> {
    if !exists(path).ok()? || no_journal(path).is_err() {
        return None;
    }
    let conn = connect(path, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
    conn.execute_batch("BEGIN").ok()?;
    if check(&conn, path, &migrate::this()).ok()?.is_some() {
        return None;
    }
    id(&conn).ok()
}

/// What the store remembers about when its history begins, from `meta`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct History {
    pub since: Option<i64>,
    pub reset: Option<ResetRecord>,
}

/// How an answer was given: in the app, by the owner's agent with their agreement, or from
/// the command line, which is what an answer that names neither is. `Unknown` is an answer
/// given before this was kept: most were given in the app, so it is never taken for one given
/// outside it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    App,
    Agent,
    Command,
    Unknown,
}

impl Via {
    pub fn literal(self) -> &'static str {
        match self {
            Via::App => "app",
            Via::Agent => "agent",
            Via::Command => "command",
            Via::Unknown => "unknown",
        }
    }

    /// How a stored answer or statement was given: none, or a value this build does not know,
    /// is `Unknown`.
    pub fn stored(v: Option<&str>) -> Via {
        match v {
            Some("app") => Via::App,
            Some("agent") => Via::Agent,
            Some("command") => Via::Command,
            _ => Via::Unknown,
        }
    }

    /// Given outside the app, as far as is known: by an agent or from the command line.
    pub fn outside_app(self) -> bool {
        matches!(self, Via::Agent | Via::Command)
    }
}

/// The record of the `immunity reset` that made this store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResetRecord {
    pub at: i64,
    pub via: Via,
    pub reason: Option<crate::secrets::Text>,
    pub set_aside: String,
}

/// Reads the store's history metadata (`made_at` and any `reset_*` rows) from `meta`.
pub fn history(conn: &Connection) -> rusqlite::Result<History> {
    let get = |key: &str| {
        conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| {
            r.get::<_, String>(0)
        })
        .optional()
    };
    let since = get("made_at")?.and_then(|v| v.parse::<i64>().ok());
    let reset = match (
        get("reset_at")?.and_then(|v| v.parse::<i64>().ok()),
        get("reset_set_aside")?,
    ) {
        (Some(at), Some(set_aside)) => Some(ResetRecord {
            at,
            via: Via::stored(get("reset_via")?.as_deref()),
            reason: get("reset_reason")?.map(|r| crate::secrets::Kept::ResetReason.read(&r)),
            set_aside,
        }),
        _ => None,
    };
    Ok(History { since, reset })
}

/// Gives the store its id, in the transaction that makes it. 16 random bytes from `getentropy`,
/// which macOS ships, as hexadecimal. It is never derived from anything on the Mac, so it says
/// nothing about it.
fn give_id(conn: &Connection) -> Res<()> {
    let mut bytes = [0u8; 16];
    // SAFETY: the pointer and the length are those of `bytes`, which outlives the call;
    // getentropy fills at most 256 bytes and writes nothing else.
    if unsafe { libc::getentropy(bytes.as_mut_ptr().cast(), bytes.len()) } != 0 {
        return Err(format!(
            "no random bytes for the store's id: {}",
            std::io::Error::last_os_error()
        )
        .into());
    }
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    conn.execute(
        "INSERT INTO meta (key, value) VALUES ('store_id', ?1)",
        [hex],
    )?;
    Ok(())
}

/// One read of the store, as every command that only reads it reads: the store opened read-only
/// (`open_read_only`) and its check and `f` run in one read transaction, so that everything `f`
/// reads is of the one state of the store the check passed and a writer commits before it or
/// after it, never between two of its reads. No store at the path is refused as `open` refuses it (`absent`). Every error, the
/// opening's and each of `f`'s, is told by the one mapping (`outcome::of`): another process that
/// holds the store past the busy timeout is `store_busy`, whichever read met it.
pub fn read<T>(path: &Path, f: impl FnOnce(&Connection) -> Res<T>) -> Result<T, Outcome> {
    read_with(path, &migrate::this(), f)
}

/// `read` under `plan`.
fn read_with<T>(
    path: &Path,
    plan: &migrate::Plan,
    f: impl FnOnce(&Connection) -> Res<T>,
) -> Result<T, Outcome> {
    if !exists(path)? {
        return Err(absent(path));
    }
    let conn = read_only(path, plan, true)?;
    f(&conn).map_err(Outcome::from)
}

/// Checks whether `path` opens as a store under the folder lock the caller already holds: if the
/// store is of a published older format, migrates it in place through `migrate::run_held` without
/// waiting for the lock this process holds. Then reads it with `f`.
fn read_held(path: &Path, f: impl FnOnce(&Connection) -> Res<()>) -> Result<(), Outcome> {
    if !exists(path)? {
        return Err(absent(path));
    }
    let conn = read_only_with(path, &migrate::this(), true, migrate::run_held)?;
    f(&conn).map_err(Outcome::from)
}

/// One short write of the store, as every command that writes a little writes it: an answer, a
/// verdict, a statement about a machine, the entry of `immunity off`, a sample, a check's start.
/// `lock_run_waiting` brings a store that is there to this build's format, or refuses it, before
/// taking the run lock, so one this build refuses is told at once and never as a skip. Then
/// `open` opens the store under the lock: `open_or_make` for a command that makes the store where
/// there is none. `f` runs in one transaction, which takes the write lock as it begins, and is
/// committed only when `f` returns `Ok`. The check, the lock and the opening fail with their
/// `Outcome`; SQLite's error at the transaction's start or commit is given as SQLite gave it, for
/// the caller's mapping (`outcome::of`), as `f`'s own errors are.
pub fn write<T, E: From<Outcome> + From<rusqlite::Error>>(
    path: &Path,
    wait: Duration,
    open: fn(&Path) -> Result<Connection, Outcome>,
    f: impl FnOnce(&Transaction) -> Result<T, E>,
) -> Result<T, E> {
    let _lock = lock_run_waiting(path, wait)?.ok_or_else(|| Outcome::new(Code::RunLockHeld, ""))?;
    committed(open(path)?, f)
}

/// A write by the watcher, which holds the run lock across its steps, in one transaction as
/// `write` runs it.
pub fn write_held<T, E: From<Outcome> + From<rusqlite::Error>>(
    path: &Path,
    f: impl FnOnce(&Transaction) -> Result<T, E>,
) -> Result<T, E> {
    committed(open(path)?, f)
}

fn committed<T, E: From<Outcome> + From<rusqlite::Error>>(
    mut conn: Connection,
    f: impl FnOnce(&Transaction) -> Result<T, E>,
) -> Result<T, E> {
    let tx = conn.transaction()?;
    let done = f(&tx)?;
    tx.commit()?;
    Ok(done)
}

/// Opens an existing store so that nothing can be written to it. A command that only reads the
/// store reads it through `read`.
///
/// It reads the last committed state, from the store's file and its `-wal`. A writer killed
/// inside its transaction, a run or a watcher stopped by a crash or a forced restart, may have
/// left pages of it in the `-wal`, but no commit names them, so no reader reads them and
/// nothing has to be undone first. In a folder this process cannot write, SQLite reads the
/// store as long as its `-wal` and `-shm` are beside it, which every writer keeps (`opened`).
/// Without one, SQLite says only that it cannot write or open, so the refusal names the file.
pub fn open_read_only(path: &Path) -> Result<Connection, Outcome> {
    read_only(path, &migrate::this(), false)
}

/// `open_read_only`, in a read transaction begun before the check when `begin`.
fn read_only(path: &Path, plan: &migrate::Plan, begin: bool) -> Result<Connection, Outcome> {
    read_only_with(path, plan, begin, migrate::run)
}

fn read_only_with(
    path: &Path,
    plan: &migrate::Plan,
    begin: bool,
    run_migrate: fn(&Path, u32, &migrate::Plan) -> Res<()>,
) -> Result<Connection, Outcome> {
    no_journal(path).map_err(Outcome::from)?;
    let open = || -> Res<Connection> {
        let conn = connect(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        if begin {
            conn.execute_batch("BEGIN")?;
        }
        Ok(conn)
    };
    let conn = checked_with(path, plan, open, run_migrate).map_err(|e| {
        let refused = Outcome::from(e);
        if matches!(refused.code, Code::NotWritable | Code::CannotOpen)
            && let Some(gone) = beside(path)
                .into_iter()
                .find(|f| matches!(exists(f), Ok(false)))
        {
            return Outcome::new(
                refused.code,
                format!(
                    "SQLite reads the store at {} only with {} beside it, which is not there, and \
                     this process cannot make it in that folder. Nothing was changed. A command \
                     that may write the folder makes it, such as `immunity run`.",
                    path.display(),
                    gone.display()
                ),
            );
        }
        refused
    })?;
    conn.pragma_update(None, "cache_size", -65536)
        .map_err(|e| crate::outcome::of(&e))?;
    conn.pragma_update(None, "temp_store", "MEMORY")
        .map_err(|e| crate::outcome::of(&e))?;
    Ok(conn)
}

/// The refusal of a path that holds no store, as every command gives it: the same words wherever
/// it is found that there is none.
pub fn absent(path: &Path) -> Outcome {
    let said = format!(
        "there is no store at {}; `immunity run` makes it",
        path.display()
    );
    Outcome::new(Code::NoStore, said)
}

/// Why a part of an answer was not computed when there is no store (`not_computed`), as every
/// message of the contract gives it.
pub const NO_STORE_REASON: &str = "there is no store yet; `immunity run` makes it";

/// What every command tells a person when there is no store at the path, in one wording: the
/// headline or the cause, and what makes one. A span in backticks is a command.
pub const NO_STORE: &str = "there is no store here yet";
pub const NO_STORE_FIX: &str =
    "`immunity run` makes one, or `immunity on`, which also keeps it checked.";

/// What every command tells a person about a store an older build made, in one wording.
pub const OTHER_FORMAT: &str = "this store was made by another build of Immunity Core";
pub const OTHER_FORMAT_FIX: &str = "It was left unchanged. Run `immunity reset --refused \
                                    older_format` to set this store aside and start a new one; \
                                    it deletes nothing. Or pass another --store.";

/// What every command tells a person about a file that is not a store, in one wording.
pub const NOT_A_STORE_CAUSE: &str = "the path does not hold a store";
pub const NOT_A_STORE_FIX: &str = "It was left unchanged. Run `immunity reset --refused \
                                   not_a_store` to set it aside and start a new store; it deletes \
                                   nothing. Or pass another --store.";

/// What every command tells a person about a store whose format this build does not know.
pub const UNKNOWN_FORMAT: &str = "the store's format is not one this build knows";
pub const UNKNOWN_FORMAT_FIX: &str = "It was left unchanged. Run `immunity reset --refused \
                                      unknown_format` to set this store aside and start a new \
                                      one; it deletes nothing. Or pass another --store.";

/// What every command tells a person about a damaged store.
pub const DAMAGED: &str = "the store is damaged";
pub const DAMAGED_FIX: &str = "It was left unchanged. Run `immunity reset --refused \
                               damaged` to set this store aside and start a new one; it deletes \
                               nothing. Or pass another --store.";

/// What every command tells a person about a store a newer build made, in one wording.
pub const NEWER_FORMAT: &str = "this store was made by a newer build of Immunity Core";
pub const NEWER_FORMAT_FIX: &str = "It was left unchanged. A newer build of Immunity Core reads \
                                    it, or `immunity reset --refused newer_format` sets it aside \
                                    and starts a new store with no history; it deletes nothing. \
                                    Or pass another --store.";

/// What every refusal of a store whose recovery is `review_replacement` ends with: what was done
/// to it and the exact `immunity reset --refused <outcome>` command.
fn reset_note(code: Code) -> String {
    let outcome = code.literal();
    format!(
        "Nothing was changed. Run immunity reset --refused {outcome} to set the store aside \
         and start a new one; it deletes nothing. Or pass another --store."
    )
}

/// What the refusal of a file that holds no store says to do.
const NOT_A_STORE: &str = "Nothing was changed. Run immunity reset --refused not_a_store to \
                           set it aside and start a new store; it deletes nothing. Or pass \
                           another --store.";

/// Checks a store before anything else is done with it: that the file is a store at all, its
/// format, that it is in write-ahead mode, that it holds exactly the schema of this format, and
/// its id. A store that fails is refused with what to do and is not touched. So no answer ever
/// rests on a table that is not there, and no command makes again, empty, a table or a store
/// that was lost with what it held. A store of a format `plan` migrates from is not refused: its
/// format is returned, and the migration checks the rest (`migrate::run`).
fn check(conn: &Connection, path: &Path, plan: &migrate::Plan) -> Res<Option<u32>> {
    let at = path.display();
    let refused =
        |code, said: String| -> Box<dyn std::error::Error> { Outcome::new(code, said).into() };
    let ours = plan.version;
    match format(conn, path)? {
        found if plan.migrates(found) => return Ok(Some(found)),
        found if found < ours => {
            let note = reset_note(Code::OlderFormat);
            return Err(refused(
                Code::OlderFormat,
                format!(
                    "the store at {at} is from an older format ({found}); this version uses \
                     format {ours} and does not migrate a store of format {found}. {note}"
                ),
            ));
        }
        found if found > ours => {
            return Err(refused(
                Code::NewerFormat,
                format!(
                    "the store at {at} is from a newer format ({found}) than this version knows \
                     ({ours}). Nothing was changed. Use the version of Immunity Core that made it, \
                     or run immunity reset --refused newer_format to set the store aside and start \
                     a new one with no history; it deletes nothing. Or pass another --store."
                ),
            ));
        }
        _ => {}
    }
    let mut draft = false;
    let other = |got: &Shape| match differs(plan.shape, got) {
        None => None,
        Some(_) if plan.draft_step(ours, got).is_some() => {
            draft = true;
            None
        }
        Some(why) => Some(why),
    };
    match unfit(conn, other)? {
        Some((cause, why)) => {
            Err(Outcome::with_cause(Code::Damaged, cause, damaged(path, ours, &why)).into())
        }
        None => Ok(draft.then_some(ours)),
    }
}

/// The format a store names, once the file is found to be a store at all: refused as not a
/// store, or as of no format this version knows the form of.
fn format(conn: &Connection, path: &Path) -> Res<u32> {
    let at = path.display();
    let refused =
        |code, said: String| -> Box<dyn std::error::Error> { Outcome::new(code, said).into() };
    let objects: i64 = match conn.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| r.get(0))
    {
        Err(e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::NotADatabase) => {
            return Err(refused(
                Code::NotAStore,
                format!("{at} is not a store: it is not an SQLite file. {NOT_A_STORE}"),
            ));
        }
        other => other?,
    };
    if objects == 0 {
        let empty = std::fs::metadata(path).is_ok_and(|m| m.len() == 0);
        return Err(refused(
            Code::NotAStore,
            match empty {
                true => format!("{at} is an empty file, not a store. {NOT_A_STORE}"),
                false => format!(
                    "{at} is an SQLite file that holds no tables, not a store. {NOT_A_STORE}"
                ),
            },
        ));
    }
    let Some(version) = meta(conn, "format_version")? else {
        let note = reset_note(Code::UnknownFormat);
        return Err(Outcome::with_cause(
            Code::UnknownFormat,
            OutcomeCause::InvalidFormatMarker,
            format!(
                "{at} is not a store of this tool: it does not name exactly one format. \
                 {note}"
            ),
        )
        .into());
    };
    // A format is a number written as `FORMAT_VERSION` is: digits, with no sign or leading zero.
    match version
        .parse::<u32>()
        .ok()
        .filter(|n| n.to_string() == version)
    {
        Some(found) => Ok(found),
        None => {
            let note = reset_note(Code::UnknownFormat);
            Err(Outcome::with_cause(
                Code::UnknownFormat,
                OutcomeCause::InvalidFormatMarker,
                format!(
                    "the store at {at} names a format this version does not know ({version:?}). \
                     {note}"
                ),
            )
            .into())
        }
    }
}

/// The one value of `key` in `meta`, as text: `None` when there is none, more than one, or a
/// table `meta` without the columns `key` and `value`. Any other failure is returned as it is.
fn meta(conn: &Connection, key: &str) -> rusqlite::Result<Option<String>> {
    let readable: bool = conn.query_row(
        "SELECT COUNT(*) = 2 FROM pragma_table_info('meta') WHERE name IN ('key', 'value')",
        [],
        |r| r.get(0),
    )?;
    if !readable {
        return Ok(None);
    }
    let (rows, value): (i64, Option<String>) = conn.query_row(
        "SELECT COUNT(*), MAX(CASE WHEN typeof(value) = 'text' THEN value END)
         FROM meta WHERE key = ?1",
        [key],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(value.filter(|_| rows == 1))
}

/// Why a store is not as its format makes it, with its cause and in words: not in write-ahead
/// mode, a shape that `other` says is not the format's, or no id of the form Immunity Core gives
/// one. `None` when it is as made.
fn unfit(
    conn: &Connection,
    other: impl FnOnce(&Shape) -> Option<(OutcomeCause, String)>,
) -> Res<Option<(OutcomeCause, String)>> {
    // The journal mode is written in the file and is part of the format: a store in another
    // was changed by something else, and converting it would be a write at open.
    let mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
    if mode != "wal" {
        let why = format!("it is in the journal mode {mode:?}, not in write-ahead mode");
        return Ok(Some((OutcomeCause::WrongJournalMode, why)));
    }
    if let Some(bad) = other(&shape(conn)?) {
        return Ok(Some(bad));
    }
    let id = meta(conn, "store_id")?;
    let why = "it has no id of the form Immunity Core gives one";
    Ok((!id.is_some_and(|id| is_id(&id))).then(|| (OutcomeCause::InvalidStoreId, why.to_string())))
}

/// Whether `id` has the form `give_id` writes: 32 lower-case hexadecimal characters.
fn is_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn damaged(path: &Path, format: u32, why: &str) -> String {
    let note = reset_note(Code::Damaged);
    format!(
        "the store at {} is damaged: {why}. A store of format {format} is exactly as that \
         format makes it, and this one is not. {note}",
        path.display()
    )
}

/// What a store of this format holds, made once in each process from `schema` in a store in
/// memory, so that the check and the making of a store can never disagree.
fn expected() -> &'static Shape {
    static SHAPE: std::sync::OnceLock<Shape> = std::sync::OnceLock::new();
    SHAPE.get_or_init(|| {
        let conn = Connection::open_in_memory().expect("SQLite opens a store in memory");
        conn.execute_batch(&schema())
            .expect("the schema of this format makes a store");
        shape(&conn).expect("SQLite describes a store it made")
    })
}

/// A store's schema as the check compares it: every object `sqlite_master` holds, SQLite's own
/// among them (the indexes it makes for a UNIQUE or a primary key, the table that keeps
/// AUTOINCREMENT's counters), by its type and name, with its table and its text. The text is
/// the statement that made it, so it holds every column, type, constraint, collation, key and
/// option, `WITHOUT ROWID` and AUTOINCREMENT among them. It is compared as `normal` gives it,
/// with comments taken out and blank space evened, so that a comment or the layout of the
/// schema's source is not a change of format.
type Shape = std::collections::BTreeMap<String, String>;

fn shape(conn: &Connection) -> rusqlite::Result<Shape> {
    conn.prepare("SELECT type, name, tbl_name, sql FROM sqlite_master")?
        .query_map([], |r| {
            let (kind, name): (String, String) = (r.get(0)?, r.get(1)?);
            let (table, sql): (String, Option<String>) = (r.get(2)?, r.get(3)?);
            Ok((
                format!("{kind} {name}"),
                format!("on {table}: {}", normal(sql.as_deref().unwrap_or_default())),
            ))
        })?
        .collect()
}

/// A statement of the schema with its comments, from `--` to the end of the line, taken out,
/// every run of blank space made one space, and none left before `,` and `)` or after `(`. So a
/// column `ALTER TABLE … ADD COLUMN` adds, which SQLite writes as `, name TYPE` just before the
/// table's closing `)`, compares equal to the same column in the schema's source. The source
/// holds no `--`, no run of blank space and no blank space beside those characters inside a
/// quoted string, which a test pins, so this changes no string.
fn normal(sql: &str) -> String {
    sql.lines()
        .map(|line| line.split_once("--").map_or(line, |(code, _)| code))
        .flat_map(str::split_whitespace)
        .collect::<Vec<_>>()
        .join(" ")
        .replace(" ,", ",")
        .replace(" )", ")")
        .replace("( ", "(")
}

/// The first way a store's schema is not the one this format makes, with its cause and in words;
/// `None` when it is the same.
fn differs(want: &Shape, got: &Shape) -> Option<(OutcomeCause, String)> {
    // A missing table is said before what went with it.
    let mut objects: Vec<(&String, &String)> = want.iter().collect();
    objects.sort_by_key(|(object, _)| !object.starts_with("table "));
    for (object, detail) in objects {
        match got.get(object) {
            None => {
                return Some((
                    OutcomeCause::MissingSchemaObject,
                    format!("it lacks the {object}"),
                ));
            }
            Some(d) if d != detail => {
                return Some((
                    OutcomeCause::ChangedSchemaObject,
                    format!("its {object} is not as this format makes it"),
                ));
            }
            Some(_) => {}
        }
    }
    got.keys()
        .find(|object| !want.contains_key(*object))
        .map(|object| {
            (
                OutcomeCause::ExtraSchemaObject,
                format!("it holds a {object} this format does not"),
            )
        })
}

/// How long a command waits for the run lock before it says another holds it. A `immunity
/// status` holds the lock shared for a moment only; a check holds it for minutes.
pub const LOCK_WAIT: Duration = Duration::from_secs(2);

/// Brings the store at `path`, when a file is there, to `plan`'s format, or refuses it, before
/// the run lock is taken.
///
/// Rule: every command that works on a store brings it to this build's format, or refuses it,
/// before taking the run lock, because a migration takes the run lock itself. Every command that
/// takes the run lock passes here through `lock_run` or `lock_run_waiting`, and every open of a
/// store without the lock passes `checked`. On a store already of `plan`'s format, this opens it
/// read-only, takes no lock and writes nothing.
fn ready(path: &Path, plan: &migrate::Plan) -> Result<(), Outcome> {
    if exists(path)? {
        read_only(path, plan, true).map(drop)?;
    }
    Ok(())
}

/// Takes the kernel's run lock on `folder`, waiting up to `LOCK_WAIT`. Only `lock_folder_waiting`
/// and `migrate::run` take the lock without running `ready` first.
fn lock_folder(folder: &Path) -> std::io::Result<Option<File>> {
    lock_waiting(File::open(folder)?)
}

/// Takes the kernel's run lock on `folder`, waiting up to `wait`.
pub(super) fn lock_folder_waiting(folder: &Path, wait: Duration) -> std::io::Result<Option<File>> {
    let start = Instant::now();
    loop {
        if let Some(lock) = lock_folder(folder)? {
            return Ok(Some(lock));
        }
        if start.elapsed() >= wait {
            return Ok(None);
        }
        crate::progress::mark(crate::progress::Place::Wait);
    }
}

/// Takes the run lock on the folder of the store at `path`, for as long as the handle returned
/// stays open, or `None` when another run holds it. Brings a store that is there to this build's
/// format, or refuses it, before taking the lock (`ready`), so no command waits on its own lock
/// during a migration. The lock is flock(2) on the folder: on macOS flock and the record locks
/// SQLite takes on the database file are one mechanism, so the file itself cannot carry it, and a
/// folder needs no file of its own. It is the kernel's lock: it goes when the process ends,
/// however it ends, so a run that died never looks like one in progress. Two stores in one folder
/// share it.
pub fn lock_run(path: &Path) -> Result<Option<File>, Outcome> {
    lock_run_waiting(path, LOCK_WAIT)
}

/// Takes the kernel's lock on `handle`, waiting up to `LOCK_WAIT` for whoever holds it, or
/// `None` when it is still held. The wait is also what lets `held` look at a lock without
/// turning away a process that takes it at that moment.
pub fn lock_waiting(handle: File) -> std::io::Result<Option<File>> {
    let start = Instant::now();
    loop {
        match handle.try_lock() {
            Ok(()) => return Ok(Some(handle)),
            Err(TryLockError::WouldBlock) if start.elapsed() < LOCK_WAIT => {
                crate::progress::mark(crate::progress::Place::Wait);
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(TryLockError::Error(e)) => return Err(e),
        }
    }
}

/// Whether a process holds the lock taken by `lock_waiting` on the file at `path` now. It opens
/// it only to read (`open::open`), creates nothing, and holds the lock shared for a moment,
/// which a process taking it meanwhile waits out. Nothing at the path is no lock held; anything
/// but a regular file there is an error.
pub fn held(path: &Path) -> std::io::Result<bool> {
    use crate::open::Refused;
    let handle = match crate::open::open(path, crate::open::Reach::Own, crate::open::UNCAPPED) {
        Ok((handle, _)) => handle,
        Err(Refused::Look(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(Refused::Look(e) | Refused::Failed(e)) => return Err(e),
        Err(refused) => return Err(std::io::Error::other(refused)),
    };
    match handle.try_lock_shared() {
        Ok(()) => Ok(false),
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

/// Whether a process holds the run lock on the store's folder `folder` now, asked without
/// waiting: the lock held shared for a moment, as `held` holds a file's.
pub fn run_held(folder: &Path) -> std::io::Result<bool> {
    match File::open(folder)?.try_lock_shared() {
        Ok(()) => Ok(false),
        Err(TryLockError::WouldBlock) => Ok(true),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

// --- The watcher's lock, for `immunity watch` (src/watch.rs). ---

/// The file in the store's folder that the watcher holds locked while it runs. The run lock is
/// on the folder itself, so the watcher's needs a file of its own.
pub const WATCH_LOCK: &str = "watch.lock";

/// Takes the watcher's lock on the store's folder for as long as the handle returned stays
/// open, or `None` when another watcher holds it. The same kernel lock as the run lock: it
/// goes when the process ends, however it ends, so a watcher that died never looks alive.
pub fn lock_watch(folder: &Path) -> std::io::Result<Option<File>> {
    lock_waiting(
        File::options()
            .create(true)
            .append(true)
            .open(folder.join(WATCH_LOCK))?,
    )
}

/// Whether a watcher holds its lock on the store's folder now (`held`).
pub fn watch_in_progress(folder: &Path) -> std::io::Result<bool> {
    held(&folder.join(WATCH_LOCK))
}

/// How long a full run waits for the run lock, held by a watcher's reading or a command. Measured on a store of 30,000 things: a watcher's
/// reading holds the lock 0.03 s when one of 40 watched files changed, 0.3 s when all 40 did,
/// and about 1 s and 8 s with 1,000 watched files. It leaves at least a second between
/// readings, so a run waiting gets the lock. A reading under a heavy load of the Mac has held
/// the store for 12 s.
pub const CHECK_WAIT: Duration = Duration::from_secs(60);

/// The run lock for the store at `path`, waited for up to `wait`, then `None`: `LOCK_WAIT` for a
/// command, `CHECK_WAIT` for a full run. Brings a store that is there to this build's format, or
/// refuses it, before taking the lock (`ready`). A full run holds the lock on the downloads
/// (`osv::lock_fetch`), so whoever holds the run lock it waits for is a reading or a command,
/// never another full run.
pub fn lock_run_waiting(path: &Path, wait: Duration) -> Result<Option<File>, Outcome> {
    lock_run_waiting_with(path, wait, &migrate::this())
}

/// `lock_run_waiting` under `plan`.
fn lock_run_waiting_with(
    path: &Path,
    wait: Duration,
    plan: &migrate::Plan,
) -> Result<Option<File>, Outcome> {
    ready(path, plan)?;
    lock_folder_waiting(&home(path), wait).map_err(|e| crate::outcome::of(&e))
}

// --- End of the watcher's lock. ---

/// For tests: the work SQLite does, counted in steps of its virtual machine, so that a promise
/// that some work does not grow is pinned without the clock. The clock on a loaded machine runs
/// a reading several times longer for nothing; the steps of a statement are the same on every
/// machine for the same store, and a statement that looks through every row takes a step for
/// each.
///
/// Nothing in the code needs to change for it. Every connection opened on this thread while
/// `counted` runs gets SQLite's progress handler, called at every step (an interval of one),
/// through an automatic extension, which SQLite runs at every open. A connection opened on
/// another thread, or outside `counted`, is left as it was, so tests running side by side do
/// not count each other's work. The connections opened are counted the same way (`opened_by`).
#[cfg(test)]
pub mod steps {
    use rusqlite::ffi;
    use std::cell::Cell;
    use std::ffi::{c_char, c_int, c_void};

    thread_local! {
        static COUNTING: Cell<bool> = const { Cell::new(false) };
        static STEPS: Cell<u64> = const { Cell::new(0) };
        static OPENS: Cell<u64> = const { Cell::new(0) };
    }

    unsafe extern "C" fn step(_: *mut c_void) -> c_int {
        STEPS.with(|s| s.set(s.get() + 1));
        0
    }

    unsafe extern "C" fn opened(
        db: *mut ffi::sqlite3,
        _: *mut *mut c_char,
        _: *const ffi::sqlite3_api_routines,
    ) -> c_int {
        if COUNTING.with(Cell::get) {
            OPENS.with(|o| o.set(o.get() + 1));
            // SAFETY: `db` is the connection SQLite is opening, valid for this call.
            unsafe { ffi::sqlite3_progress_handler(db, 1, Some(step), std::ptr::null_mut()) };
        }
        ffi::SQLITE_OK
    }

    /// What `f` returns, and the steps SQLite took for it on the connections it opened.
    pub fn counted<T>(f: impl FnOnce() -> T) -> (T, u64) {
        static REGISTERED: std::sync::Once = std::sync::Once::new();
        REGISTERED.call_once(|| {
            // SAFETY: `opened` has the signature SQLite calls an automatic extension with.
            let rc = unsafe { ffi::sqlite3_auto_extension(Some(opened)) };
            assert_eq!(rc, ffi::SQLITE_OK);
        });
        STEPS.with(|s| s.set(0));
        COUNTING.with(|c| c.set(true));
        let out = f();
        COUNTING.with(|c| c.set(false));
        (out, STEPS.with(Cell::get))
    }

    /// What `f` returns, and how many connections it opened.
    pub fn opened_by<T>(f: impl FnOnce() -> T) -> (T, u64) {
        OPENS.with(|o| o.set(0));
        let (out, _) = counted(f);
        (out, OPENS.with(Cell::get))
    }
}

#[cfg(test)]
pub(crate) mod tests;
