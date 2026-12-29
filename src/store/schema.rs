//! The parts of the schema of the tables that modules above the store read and write, kept here
//! because the store makes, checks and migrates them. Each part is named for the module that
//! queries it; the store's own tables are in `store.rs`. A part changes only with the format
//! (`AGENTS.md`). It also holds names seeded for some of those modules.

/// The tables of the vulnerability data. Advisories are not facts: like threats they live in
/// their own tables and never touch assertions. Part of the store's schema (`store::schema`). Text in them is the
/// feed's own and is partly written by an attacker.
pub(super) const OSV: &str = "
CREATE TABLE advisory (
    source        TEXT NOT NULL,     -- the feed, such as 'osv-npm'
    id            TEXT NOT NULL,
    modified      TEXT NOT NULL,     -- as the record gives it
    withdrawn     TEXT,              -- as the record gives it, when it is withdrawn
    kind          TEXT NOT NULL CHECK (kind IN ('malicious', 'informational', 'vulnerability')),
    summary       TEXT,
    severity      TEXT,              -- GitHub's label, database_specific.severity
    cvss          TEXT NOT NULL,     -- severity[] as a JSON array of {type, score}
    aliases       TEXT NOT NULL,     -- JSON array
    cwe_ids       TEXT NOT NULL,     -- JSON array, database_specific.cwe_ids
    first_run     TEXT NOT NULL,
    first_seen_at INTEGER NOT NULL,  -- UTC seconds
    written_run   TEXT NOT NULL,     -- the reading that wrote this version of it
    written_at    INTEGER NOT NULL,
    gone_at       INTEGER,           -- when it left the feed, UTC seconds
    gone_run      TEXT,
    PRIMARY KEY (source, id),
    CHECK ((gone_at IS NULL) = (gone_run IS NULL))
);
-- What an advisory affects, one row per affected package of the feed's own ecosystem.
CREATE TABLE advisory_affects (
    source        TEXT NOT NULL,
    advisory      TEXT NOT NULL,
    ecosystem     TEXT NOT NULL,     -- as the record gives it
    name          TEXT NOT NULL,     -- as the record gives it
    normalized    TEXT NOT NULL,     -- what a lockfile's name is compared with
    ranges        TEXT NOT NULL,     -- JSON array of {type, events, repo}, events as given
    versions      TEXT NOT NULL,     -- JSON array, as given
    informational TEXT,              -- RustSec's kind of informational advisory
    FOREIGN KEY (source, advisory) REFERENCES advisory (source, id)
);
CREATE INDEX advisory_affects_name ON advisory_affects (ecosystem, normalized);
CREATE INDEX advisory_affects_advisory ON advisory_affects (source, advisory);
-- What the status, the view and every run ask of the records held now: how many there are of
-- each kind (`held`), the newest change (`freshness`) and how many are informational. Each was
-- a read of the whole table, about 235,000 rows and 40 MB for npm, several times per
-- `immunity status`. Each index holds what its question reads, so it is answered from the index
-- alone: `advisory_held` by a pass over its entries for one feed, the other two by a look-up.
CREATE INDEX advisory_held ON advisory (source, gone_at, kind, withdrawn);
CREATE INDEX advisory_newest ON advisory (source, gone_at, modified);
CREATE INDEX advisory_informational ON advisory (kind, withdrawn, gone_at);
";

/// The tables of the answers, part of the store's schema (`store::schema`).
pub(super) const VULNERABILITIES: &str = "
-- One answer per advisory, checkout and package the checkout's lockfiles hold, as the latest
-- run gave it.
CREATE TABLE vulnerability_answer (
    checkout   TEXT NOT NULL,      -- the checkout's entity id
    ecosystem  TEXT NOT NULL,
    package    TEXT NOT NULL,      -- the package's name in the registry
    source     TEXT NOT NULL,      -- the feed, such as 'osv-npm'
    advisory   TEXT NOT NULL,
    modified   TEXT NOT NULL,      -- the record's `modified` the answer rests on
    answer     TEXT NOT NULL CHECK (answer IN ('affected', 'unknown', 'not_affected')),
    -- unknown: one of the closed list of reasons; not_affected: 'fixed' or 'not_in_range'
    reason     TEXT NOT NULL,
    detail     TEXT NOT NULL,      -- in the program's words
    entries    TEXT NOT NULL,      -- JSON: [{version, at, from, affected}], at as the lockfile's line
    fixed      TEXT NOT NULL,      -- JSON: the releases the record names as fixing it here
    reading    INTEGER,            -- the feed_reading the data rests on
    read_at    INTEGER,            -- when that reading was made, UTC seconds
    since_run  TEXT NOT NULL,      -- when this answer began
    since_at   INTEGER NOT NULL,
    run_id     TEXT NOT NULL,      -- the run that last gave it
    at         INTEGER NOT NULL,
    PRIMARY KEY (checkout, ecosystem, package, source, advisory)
);
-- An 'affected' answer that changed or went, with when it stopped holding. A store of an earlier
-- build can hold other answers here too, which nothing reads.
CREATE TABLE vulnerability_answer_past (
    checkout   TEXT NOT NULL,
    ecosystem  TEXT NOT NULL,
    package    TEXT NOT NULL,
    source     TEXT NOT NULL,
    advisory   TEXT NOT NULL,
    modified   TEXT NOT NULL,
    answer     TEXT NOT NULL,
    reason     TEXT NOT NULL,
    detail     TEXT NOT NULL,
    entries    TEXT NOT NULL,
    fixed      TEXT NOT NULL,
    reading    INTEGER,
    read_at    INTEGER,
    since_run  TEXT NOT NULL,
    since_at   INTEGER NOT NULL,
    run_id     TEXT NOT NULL,
    at         INTEGER NOT NULL,
    until_run  TEXT NOT NULL,
    until_at   INTEGER NOT NULL
);
-- One row per checkout and matched ecosystem: whether the conditions for 'does not affect me,
-- known for certain' hold there, so the answer for any advisory is derived on demand.
CREATE TABLE vulnerability_place (
    checkout        TEXT NOT NULL,
    ecosystem       TEXT NOT NULL,
    lockfiles       TEXT NOT NULL CHECK (lockfiles IN ('full', 'partial', 'not_read')),
    lockfiles_why   TEXT,
    feed            TEXT NOT NULL CHECK (feed IN ('current', 'not_current')),
    feed_why        TEXT,
    reading         INTEGER,
    read_at         INTEGER,
    run_id          TEXT NOT NULL,
    at              INTEGER NOT NULL,
    PRIMARY KEY (checkout, ecosystem)
);
-- The catalogue's exploited CVEs that records of the data are linked to through aliases.
CREATE TABLE vulnerability_linked (
    cve       TEXT NOT NULL,
    source    TEXT NOT NULL,
    advisory  TEXT NOT NULL,
    PRIMARY KEY (cve, source, advisory)
);
";

/// Part of the store's schema (`store::schema`).
pub(super) const FINDINGS: &str = "
CREATE TABLE finding (
    id             TEXT PRIMARY KEY,
    rule           TEXT NOT NULL,
    about          TEXT NOT NULL REFERENCES entity (id),
    -- 1 for the first finding of a rule about a thing; one more each time it is found again
    -- after the owner has seen the one before.
    occurrence     INTEGER NOT NULL,
    state          TEXT NOT NULL CHECK (state IN ('open', 'expected', 'seen', 'cleared')),
    change         TEXT,  -- what the latest occurrence was: new, changed, gone, not read or
                          -- first read
    first_seen_at  INTEGER NOT NULL,
    first_seen_run TEXT NOT NULL,
    last_seen_at   INTEGER NOT NULL,
    last_seen_run  TEXT NOT NULL,
    answered_at    INTEGER,  -- the owner's latest answer
    -- 1 once it was found again after that answer, whatever the clock; an answer sets it to 0.
    found_since_answer INTEGER NOT NULL DEFAULT 0 CHECK (found_since_answer IN (0, 1)),
    reason         TEXT,     -- given with `expected`, and with `seen` when one was given
    until_at       INTEGER,  -- when an `expected` mark ends
    via            TEXT,     -- how the answer was given: app, agent or command
    UNIQUE (rule, about, occurrence)
);
-- What a finding rests on: journal entries by their sequence number.
CREATE TABLE finding_basis (
    finding TEXT NOT NULL REFERENCES finding (id),
    journal INTEGER NOT NULL
);
";

/// Part of the store's schema (`store::schema`). A new store has no positions, so its first
/// reading is from the first byte of every file.
pub(super) const AGENT_FOLDERS: &str = "
-- Where each agent session file was read up to, see agent_folders.rs. Every byte before
-- `position` is whole lines already read; `digest` is the SHA-256 of those bytes; `folders`
-- are the working folders they name, as a JSON array, and `unparsed` their lines with a
-- working folder that are not JSON. The inode and change time are the file's at that
-- reading; `settled` is 0 when the file had changed too shortly before for an unchanged
-- change time to stand for it.
CREATE TABLE session_file (
    path     BLOB PRIMARY KEY,
    inode    INTEGER NOT NULL,
    ctime_ns INTEGER NOT NULL,
    settled  INTEGER NOT NULL,
    position INTEGER NOT NULL,
    digest   TEXT NOT NULL,
    folders  TEXT NOT NULL,
    unparsed INTEGER NOT NULL
);
";

/// Part of the store's schema (`store::schema`).
pub(super) const VERDICT: &str = "
CREATE TABLE verdict (
    id         INTEGER PRIMARY KEY,
    at         INTEGER NOT NULL,
    journal    INTEGER NOT NULL,  -- its entry in the journal, `verdict`
    kind       TEXT NOT NULL CHECK (kind IN ('suspicious', 'harmless')),
    named      TEXT,              -- the finding it named, as sent
    position   TEXT,              -- or the match it named: its position and its rule, as sent
    rule       TEXT,
    finding    TEXT REFERENCES finding (id),  -- the `verdict.suspicious` finding; NULL when harmless
    raised     INTEGER NOT NULL,  -- it raised that occurrence
    severity   TEXT,
    confidence TEXT,
    reason     TEXT NOT NULL,     -- text from the response layer
    case_ref   TEXT NOT NULL,     -- text from the response layer
    verdict_id TEXT,              -- the response layer's id for it, a token kept as sent; NULL when not given
    event_gone INTEGER NOT NULL,  -- about a match whose line was no longer in the log: no event read
    CHECK ((named IS NULL) = (position IS NOT NULL AND rule IS NOT NULL))
);
CREATE INDEX verdict_named ON verdict (named);
CREATE INDEX verdict_finding ON verdict (finding);
CREATE INDEX verdict_match ON verdict (position, rule);
CREATE UNIQUE INDEX verdict_by_id ON verdict (verdict_id) WHERE verdict_id IS NOT NULL;
";

/// The level's tables, part of the store's schema (`store::schema`). Empty until the first reading.
pub(super) const EVENTS: &str = "
CREATE TABLE event_level (
    id        INTEGER PRIMARY KEY CHECK (id = 1),
    read_at   INTEGER NOT NULL,  -- the latest reading, UTC seconds
    state     TEXT NOT NULL,     -- not_installed, paused, running, refused, failing, silent, failed; begun: no conclusion yet
    written   INTEGER,           -- when the log was last written to, UTC seconds
    said_by   TEXT,              -- eslogger or scripts, when refused or failing
    said      TEXT,              -- the last line it printed, text from a source
    reason    TEXT,              -- why the reading failed
    last_seq  INTEGER,           -- seq_num of the latest exec read, NULL before any
    version   INTEGER,           -- the message version of the latest exec read
    counted   TEXT,              -- the SHA-256 of the last note of a deletion counted
    evaluated_at INTEGER,        -- when how far the log was read was last committed
    evaluator INTEGER,           -- the evaluator that wrote last, new at each start of its thread
    evaluator_at_end INTEGER,    -- whether its last write reached the end of the log, nothing left
    evaluator_at INTEGER,        -- when it wrote last, UTC seconds
    removed_seq INTEGER NOT NULL DEFAULT 0,  -- the largest seq of rule_line ever removed
    last_run  INTEGER            -- run of the filter the held sequence numbers were taken in, NULL before any or after migration
);
-- Where each log file was read up to: every byte before `offset` is whole lines already read. A
-- file is its name, its inode and the hash of its first bytes, so a file made again under the name is
-- another row, a generation of the name; ids are never given twice, so a row of the record never
-- names a later file.
CREATE TABLE event_file (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    name   TEXT NOT NULL UNIQUE,
    inode  INTEGER NOT NULL,
    head_len INTEGER NOT NULL, -- how many of its first bytes were hashed, at most `HEAD`
    head   TEXT NOT NULL,     -- their SHA-256: nothing of a line is kept
    offset INTEGER NOT NULL,
    ended  INTEGER NOT NULL,  -- it was read to its end once its hour was over (`FileAt::ended`)
    gone   INTEGER NOT NULL   -- it left the folder and was charged then; a note for it is not counted
);
-- What the log's readers read, a row for each ten seconds (`COUNT_EVERY`) in which they read
-- anything, begun anew at the start of a full check, kept for two days, and from the latest
-- finished full check on whatever its time.
CREATE TABLE event_count (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    journal_seq  INTEGER NOT NULL,  -- the journal's largest seq when the row was begun
    at           INTEGER NOT NULL,  -- when it was begun
    starts       INTEGER NOT NULL,  -- program starts read
    lost         INTEGER NOT NULL,  -- program starts missing from the numbering
    unknown_gaps INTEGER NOT NULL,  -- times the numbering started again: losses of unknown size
    unreadable   INTEGER NOT NULL,  -- lines that could not be read or were longer than `LINE`
    other        INTEGER NOT NULL,  -- messages of a kind this reader does not read
    removed_cap  INTEGER NOT NULL,  -- log files deleted to stay under the size cap
    removed_unread INTEGER NOT NULL, -- log files deleted before they were read to their end
    files        INTEGER NOT NULL,  -- file events read
    files_lost   INTEGER NOT NULL,  -- file events missing from the numbering
    files_unknown_gaps INTEGER NOT NULL, -- times their numbering started again
    files_unreadable INTEGER NOT NULL, -- file events that could not be made out
    seq_shadowed INTEGER NOT NULL,  -- events judged in a shadow, where a sequence may be cut (`sequences`)
    forks_lost   INTEGER NOT NULL DEFAULT 0, -- forks missing from their numbering or not made out
    ended_at_bound INTEGER NOT NULL DEFAULT 0 -- times the filter ended a run at its bound
);
-- Every count of `event_count` since the store was made, as running totals that only grow, raised
-- in the transaction that reads: a caller's place holds the totals its answer reached
-- (`immunity matches`). For each of `MARKS`, `lacked_<n>` counts the writes in which some judged
-- line did not give it. `parents_<way>` count the program starts whose parent the reader found
-- each way (`parents::Found`), so that together they are `starts`. `not_judged_<why>` count the
-- pairs of an event and a rule that could not judge it, by why (`crate::sigma::unknown::Why`): such
-- a pair is counted here and has no row. Nothing takes from them, a file that leaves neither.
CREATE TABLE event_total (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    starts       INTEGER NOT NULL,
    lost         INTEGER NOT NULL,
    unknown_gaps INTEGER NOT NULL,
    unreadable   INTEGER NOT NULL,
    other        INTEGER NOT NULL,
    removed_cap  INTEGER NOT NULL,
    removed_unread INTEGER NOT NULL,
    files        INTEGER NOT NULL,
    files_lost   INTEGER NOT NULL,
    files_unknown_gaps INTEGER NOT NULL,
    files_unreadable INTEGER NOT NULL,
    seq_shadowed INTEGER NOT NULL,
    lacked_0     INTEGER NOT NULL,
    lacked_1     INTEGER NOT NULL,
    lacked_2     INTEGER NOT NULL,
    lacked_3     INTEGER NOT NULL,
    lacked_4     INTEGER NOT NULL,
    parents_own_start     INTEGER NOT NULL,
    parents_launchd       INTEGER NOT NULL,
    parents_image_at_fork INTEGER NOT NULL,
    parents_not_found     INTEGER NOT NULL,
    forks_lost            INTEGER NOT NULL DEFAULT 0,
    parents_forked        INTEGER NOT NULL DEFAULT 0,
    not_judged_parent           INTEGER NOT NULL DEFAULT 0,
    not_judged_effective_parent INTEGER NOT NULL DEFAULT 0,
    not_judged_signer           INTEGER NOT NULL DEFAULT 0,
    not_judged_connection       INTEGER NOT NULL DEFAULT 0,
    ended_at_bound              INTEGER NOT NULL DEFAULT 0
);
-- How many program starts matched each published rule, by the hour of the reading that read
-- them, kept a week. A rule's id and a number: nothing of the start.
CREATE TABLE rule_match (
    hour    INTEGER NOT NULL,  -- the reading's time, UTC seconds divided by 3600
    rule    TEXT NOT NULL,     -- the rule's id
    matches INTEGER NOT NULL,
    PRIMARY KEY (hour, rule)
);
-- How many program starts a finding from a published rule counts since it was raised.
CREATE TABLE rule_finding (
    finding TEXT PRIMARY KEY REFERENCES finding (id),
    matches INTEGER NOT NULL
);
-- The program starts a finding from a published rule rests on: of its occurrences, the first,
-- which raised it, and the latest five, each start with the parent the rule judged it by. An
-- occurrence is one event, or for a sequence rule one completion with every step's event read
-- again at its place, the last one included, and its earlier steps without a parent: a step whose
-- line left has no row. Arguments enter the store here, the start's and its parent's, cut, and in
-- the journal entry `sampled` of a detached interpreter (`processes.rs`); the environment never
-- does. Field names are the Elastic Common Schema's; `parent_executable` is the image before the
-- `exec`, the instigator.
CREATE TABLE rule_evidence (
    finding           TEXT NOT NULL REFERENCES finding (id),
    read_at           INTEGER NOT NULL,
    timestamp         TEXT NOT NULL,
    executable        TEXT NOT NULL,
    args              TEXT NOT NULL,  -- a JSON array of strings
    parent_executable TEXT,
    working_directory TEXT,
    pid               INTEGER NOT NULL,
    parent_pid        INTEGER,
    user_id           INTEGER,
    signing_id        TEXT,
    team_id           TEXT,
    platform_binary   INTEGER,
    who               TEXT NOT NULL,  -- the rest of who the processes are, `Who` as JSON
    parent_found      TEXT,           -- how the parent was found, a word of `parents::Found`
    parent_program    TEXT,           -- its program, when known
    parent_cause      TEXT,           -- why its arguments are not known, a word of `parents::Cause`
    parent_args       TEXT,           -- its arguments, cut, a JSON array of strings, when known
    occurrence        INTEGER,        -- a sequence's completion, its row of the record; NULL for one event
    step              INTEGER,        -- and the step, from 0, the last included; NULL for one event
    responsible_program TEXT          -- the stand-in the rule judged the start by, when found
);
-- File events, one row per kind in `FILE_KINDS`: whether the collector installed here is
-- established to record the kind, why not, and the latest sequence number of the kind read,
-- NULL before any.
CREATE TABLE event_files (
    kind      TEXT PRIMARY KEY,
    collected INTEGER NOT NULL,
    why       TEXT,              -- why it is not counted as collected, the program's words; of a connection collected, since when, in seconds
    last_seq  INTEGER,
    passed    INTEGER NOT NULL DEFAULT 0  -- of `event_marks.pending`, how many were read before its latest line
);
-- The record: every match of every rule, of every level, in the order it was judged, by a
-- number never given twice, the place of its line (the generation of its log file it was read in
-- and the offset where the line begins), the hash of the line judged, the rule by its name, its
-- set and its id, and the finding it went to, for a rule that raises one. No copy of the event:
-- the line is read again at its place, and taken only when its hash is the one judged. For a
-- program start, the parent the reader found (`parents`): how, its program when known, why its
-- arguments are not known, and for its own start the place of its line, never the line.
-- A row goes with its file, and the largest number of a row that went is
-- `event_level.removed_seq`.
CREATE TABLE rule_line (
    seq     INTEGER PRIMARY KEY AUTOINCREMENT,
    file    INTEGER NOT NULL REFERENCES event_file (id),
    offset  INTEGER NOT NULL,
    line    TEXT NOT NULL,   -- the first `LINE_HASH` characters of the line's SHA-256
    rule    TEXT NOT NULL,
    finding TEXT REFERENCES finding (id),
    parent_found   TEXT,     -- a word of `parents::Found`; NULL for a file event
    parent_program TEXT,     -- the parent's program, when known
    parent_cause   TEXT,     -- why its arguments are not known, a word of `parents::Cause`
    parent_file    TEXT,     -- the line its arguments are read from: the log file's name,
    parent_inode   INTEGER,  -- its inode
    parent_offset  INTEGER,  -- and where the line begins
    responsible_program TEXT, -- the responsible process's program, when found; NULL for a file event
    parent_pid         INTEGER, -- for forked, the pid of the process whose start is at that line,
    parent_pid_version INTEGER, -- and its pid version
    UNIQUE (file, offset, rule)
);
-- The earlier events of a sequence a row of the record completed (`sequences`), which is at its
-- last event: by step, from 0, each by its log file's name and inode, as a parent's place is kept,
-- and where its line begins, with the hash of the line. Nothing of the line. Written with its row,
-- and gone with it; a step whose file left is read as gone while its row stays.
CREATE TABLE rule_step (
    seq     INTEGER NOT NULL REFERENCES rule_line (seq),
    step    INTEGER NOT NULL,
    file    TEXT NOT NULL,
    inode   INTEGER NOT NULL,
    offset  INTEGER NOT NULL,
    line    TEXT NOT NULL,   -- the first `LINE_HASH` characters of the line's SHA-256
    PRIMARY KEY (seq, step)
);
-- The file events a finding from a published rule rests on, of its occurrences the first, which
-- raised it, and the latest five, as `rule_evidence` keeps them: the file, the program, who it is
-- and who signed it, as the line gave them.
CREATE TABLE rule_file_evidence (
    finding         TEXT NOT NULL REFERENCES finding (id),
    read_at         INTEGER NOT NULL,
    timestamp       TEXT NOT NULL,
    action          TEXT NOT NULL,  -- a kind of `FILE_KINDS`
    path            TEXT NOT NULL,  -- the file created, renamed to, whose attribute was removed or whose Gatekeeper check was overridden, or the item added to what starts by itself; empty for openssh_login and connection, which name no file
    source          TEXT,           -- a rename's source
    executable      TEXT NOT NULL,  -- the program that did it
    signing_id      TEXT,
    team_id         TEXT,
    platform_binary INTEGER,
    codesigning_flags INTEGER,
    instigator      TEXT NOT NULL,  -- who the program is, `Identity` as JSON
    occurrence      INTEGER,        -- as in `rule_evidence`
    step            INTEGER,
    attribute       TEXT            -- the extended attribute removed, for deleteextattr; the item, `LaunchItem` as JSON, for btm_launch_item_add; the sign-in, `SshSignIn` as JSON, for openssh_login; the connection, `Connection` as JSON, for connection
);
-- What the lines read say of each of `KEEPS`, by kind of event (`MARKS`): a row once a line of
-- the kind was read, none before.
CREATE TABLE event_arrival (
    kind   TEXT NOT NULL,     -- program_start or file_event
    keep   TEXT NOT NULL,     -- identity, script or signature
    kept   INTEGER NOT NULL,  -- whether the latest line of the kind holds its key
    filled INTEGER,           -- while it arrives, the time of the first line that gave it a value
    stopped INTEGER,          -- when it no longer arrives, since when
    quiet  INTEGER NOT NULL DEFAULT 0,  -- while it arrives, lines in a row since without a value
    quiet_from INTEGER NOT NULL,  -- and the time of the first of them, 0 while there are none
    PRIMARY KEY (kind, keep)
);
-- The filter's markers read whose number in eslogger's numbering no gap has taken in yet.
CREATE TABLE event_marks (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    pending INTEGER NOT NULL,
    passed  INTEGER NOT NULL DEFAULT 0  -- how many of them were read before the latest program start
);
-- The cap of the log, as the latest reading of an installed collector found it in the tidy
-- job's launch daemon: its bytes, or why it could not be read.
CREATE TABLE event_cap (
    id    INTEGER PRIMARY KEY CHECK (id = 1),
    bytes INTEGER,  -- NULL when it could not be read
    why   TEXT      -- the program's words, NULL when it was read
);
";

/// Part of the store's schema (`store::schema`). One row per process the rule is tracking: an
/// interpreter given code on its command line whose parent was gone or was launchd when a
/// sample saw it.
pub(super) const PROCESSES: &str = "
CREATE TABLE tracked_process (
    pid            INTEGER NOT NULL,  -- process.pid
    start          INTEGER NOT NULL,  -- process.start, microseconds since the epoch
    executable     TEXT NOT NULL,     -- process.executable
    interpreter    TEXT NOT NULL,     -- the kind in the interpreter table
    shape          TEXT NOT NULL,     -- what the rule derived from the command line
    -- process.interactive: some sample saw it with a controlling terminal.
    interactive    INTEGER NOT NULL,
    code_signature TEXT,              -- who signed the executable, as `signed_by` says it
    first_seen_at  INTEGER NOT NULL,
    first_seen_run TEXT NOT NULL,
    last_seen_at   INTEGER NOT NULL,
    last_seen_run  TEXT NOT NULL,
    PRIMARY KEY (pid, start)
);
-- A connection of a process to an address on the indicator list, once per process and
-- indicator, so that a connection that stays raises its finding once.
CREATE TABLE matched_connection (
    pid           INTEGER NOT NULL,
    start         INTEGER NOT NULL,
    indicator     TEXT NOT NULL,     -- the STIX comparison it matched
    executable    TEXT NOT NULL,
    first_seen_at INTEGER NOT NULL,
    last_seen_at  INTEGER NOT NULL,
    PRIMARY KEY (pid, start, indicator)
);
-- The latest sample, for the status: when, and how many processes and connections it read.
CREATE TABLE last_sample (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    at          INTEGER NOT NULL,
    processes   INTEGER NOT NULL,
    connections INTEGER NOT NULL
);
";

/// The baseline's tables, part of the store's schema (`store::schema`).
pub(super) const BASELINE: &str = "
-- Every unit a reader met, by the first run that read it in full and the first that saw it
-- present. Rows are only added; their order is the order units were first met.
CREATE TABLE unit_read (
    reader TEXT NOT NULL,
    kind   TEXT NOT NULL,
    unit   TEXT NOT NULL,     -- a path as ids name it: a file, or a folder that was listed
    how    TEXT NOT NULL CHECK (how IN ('read', 'seen')),
    run_id TEXT NOT NULL,     -- the first run that did
    at     INTEGER NOT NULL,  -- UTC seconds
    PRIMARY KEY (reader, kind, unit, how)
);
-- Every unit that was there and could not be read when a reading judged it. It is judged once
-- while it stays so; the row goes when the unit is read again.
CREATE TABLE unit_unread (
    reader TEXT NOT NULL,
    kind   TEXT NOT NULL,
    unit   TEXT NOT NULL,
    run_id TEXT NOT NULL,     -- the run that judged it
    PRIMARY KEY (reader, kind, unit)
);
-- A selected part of a file read, or that could not be read, apart from whole units.
CREATE TABLE part_read (
    reader TEXT NOT NULL,
    kind TEXT NOT NULL,
    unit TEXT NOT NULL,
    part TEXT NOT NULL,
    run_id TEXT NOT NULL,
    PRIMARY KEY (reader, kind, unit, part)
);
CREATE TABLE part_unread (
    reader TEXT NOT NULL,
    kind TEXT NOT NULL,
    unit TEXT NOT NULL,
    part TEXT NOT NULL,
    run_id TEXT NOT NULL,
    PRIMARY KEY (reader, kind, unit, part)
);
-- The physical unit of a watched assertion, scoped to the reading that made it.
CREATE TABLE watched_unit (
    kind TEXT NOT NULL,
    scope TEXT NOT NULL,
    subject TEXT NOT NULL,
    path TEXT NOT NULL,
    part TEXT NOT NULL,
    PRIMARY KEY (kind, scope, subject)
);
";

/// The watcher's tables, part of the store's schema (`store::schema`).
pub(super) const WATCH: &str = "
-- The watcher's state: one row, written by its first reading, in the reading's transaction.
-- When the watcher started is not here but in its lock file, which it writes as it takes the
-- lock, so that nothing is written to the store outside the run lock.
CREATE TABLE watcher (
    id        INTEGER PRIMARY KEY CHECK (id = 1),
    last_read INTEGER NOT NULL   -- when a watcher last read every watched place, UTC seconds
);
-- What failed in a watcher and has not succeeded since: one row per kind, written by its first
-- failure, under the run lock, as `watcher` is. A row older than the watcher that holds the
-- lock now is a past watcher's and is not read.
CREATE TABLE watcher_failed (
    what   TEXT PRIMARY KEY,  -- `read`, `sample`, `resubscribe`, `places`, `events` or `full_check`
    at     INTEGER NOT NULL,  -- when it failed, UTC seconds
    detail TEXT NOT NULL      -- what the failure said
);
";

/// The record of the files a full reading opened, beside its coverage.
pub(super) const UNCHANGED: &str = "
CREATE TABLE coverage_file (
    coverage INTEGER NOT NULL REFERENCES coverage (id) ON DELETE CASCADE,
    path     TEXT NOT NULL,     -- as the reading's ids name it
    sha256   TEXT NOT NULL,     -- of its bytes as read
    build    TEXT NOT NULL,     -- the build that read them (`unchanged::build`)
    PRIMARY KEY (coverage, path)
) WITHOUT ROWID;
";

/// The coverage kinds of a sample, vocabulary applied on every open that may write.
pub(super) const PROCESS_KINDS: &str = "
INSERT OR IGNORE INTO coverage_kind (name) VALUES
    ('running programs of this user, sampled'),
    ('internet connections of this user''s programs, sampled');
";

/// The coverage kinds of the event level, vocabulary applied on every open that may write.
pub(super) const EVENT_KINDS: &str = "
INSERT OR IGNORE INTO coverage_kind (name) VALUES
    ('program starts on this Mac, from Apple''s eslogger'),
    ('file events on this Mac, from Apple''s eslogger');
";

/// The coverage kinds and the predicate of what makes code run by itself, vocabulary applied on
/// every open that may write: of each row of `autorun::POINTS` read there, of which ways are
/// present, and of the watched places (`watched::kinds`). Those tables make the names; a test of
/// the store holds that these are the same.
pub(super) const AUTORUN_NAMES: &str = "
INSERT OR IGNORE INTO coverage_kind (name) VALUES
    ('editor tasks set to run when a checkout''s folder is opened'),
    ('.vscode/settings.json of each checkout, the part that runs by itself'),
    ('*.code-workspace of each checkout, the part that runs by itself'),
    ('.vscode/mcp.json of each checkout, the part that runs by itself'),
    ('.claude/settings.json of each checkout, the part that runs by itself'),
    ('.claude/settings.local.json of each checkout, the part that runs by itself'),
    ('.mcp.json of each checkout, the part that runs by itself'),
    ('.cursor/mcp.json of each checkout, the part that runs by itself'),
    ('.cursor/hooks.json of each checkout, the part that runs by itself'),
    ('.codex/config.toml of each checkout, the part that runs by itself'),
    ('.codex/hooks.json of each checkout, the part that runs by itself'),
    ('.gemini/settings.json of each checkout, the part that runs by itself'),
    ('package.json of each checkout, the part that runs by itself'),
    ('.pnpmfile.cjs, .pnpmfile.mjs of each checkout, the part that runs by itself'),
    ('.pre-commit-config.yaml, .pre-commit-config.yml, prek.toml of each checkout, the part \
     that runs by itself'),
    ('.husky/_/h, .husky/pre-commit, .husky/pre-merge-commit, .husky/prepare-commit-msg, \
     .husky/commit-msg, .husky/post-commit, .husky/applypatch-msg, .husky/pre-applypatch, \
     .husky/post-applypatch, .husky/pre-rebase, .husky/post-rewrite, .husky/post-checkout, \
     .husky/post-merge, .husky/pre-push, .husky/pre-auto-gc of each checkout, the part that \
     runs by itself'),
    ('.husky/_/husky.sh of each checkout, the part that runs by itself'),
    ('lefthook.yml, lefthook.yaml, lefthook.json, lefthook.jsonc, lefthook.toml, \
     .lefthook.yml, .lefthook.yaml, .lefthook.json, .lefthook.jsonc, .lefthook.toml, \
     .config/lefthook.yml, .config/lefthook.yaml, .config/lefthook.json, \
     .config/lefthook.jsonc, .config/lefthook.toml, lefthook-local.yml, lefthook-local.yaml, \
     lefthook-local.json, lefthook-local.jsonc, lefthook-local.toml, .lefthook-local.yml, \
     .lefthook-local.yaml, .lefthook-local.json, .lefthook-local.jsonc, .lefthook-local.toml, \
     .config/lefthook-local.yml, .config/lefthook-local.yaml, .config/lefthook-local.json, \
     .config/lefthook-local.jsonc, .config/lefthook-local.toml of each checkout, the part \
     that runs by itself'),
    ('.devcontainer/devcontainer.json, .devcontainer.json of each checkout, the part that \
     runs by itself'),
    ('~/.claude/settings.json, the part that runs by itself'),
    ('~/.claude.json, the part that runs by itself'),
    ('~/Library/Application Support/Claude/claude_desktop_config.json, the part that runs by \
     itself'),
    ('~/.cursor/mcp.json, the part that runs by itself'),
    ('~/.cursor/hooks.json, the part that runs by itself'),
    ('~/.gemini/settings.json, the part that runs by itself'),
    ('~/.codex/config.toml, the part that runs by itself'),
    ('~/.codex/hooks.json, the part that runs by itself'),
    ('~/.config/husky/init.sh, ~/.huskyrc, the part that runs by itself'),
    ('~/.vscode/extensions, every folder by name'),
    ('ways a checkout runs code by itself, as present in each'),
    ('other places in the home folder where a tool''s settings run code by itself'),
    ('launch agents and daemons'),
    ('login and logout hooks in the login window''s preferences'),
    ('shell profiles of zsh and bash'),
    ('ssh access files'),
    ('PAM policies and modules, and authorization plugins'),
    ('the sudo policy'),
    ('remote access settings'),
    ('proxy settings'),
    ('cron tables'),
    ('hooks in the checkout''s .git folder'),
    ('programs that launch agents, daemons and login hooks run');
INSERT OR IGNORE INTO predicate (name, object_kind, status) VALUES
    ('holds_autorun_point', 'literal', 'used');
";
