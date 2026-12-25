//! How an access to the store ended: one mapping, for every command and the watcher.
//!
//! An access ends in a skip (another holds the store or a lock, so it is asked again), a refusal
//! (no store, or a file this build does not read), a failure of the store (it cannot be written,
//! the disk is full, the system failed a read) or a failure of the work. Which one is decided by
//! SQLite's primary and extended result codes, the refusal `store::check` returns, the locks and
//! the type `std::io::Error`, never by the words of a message. The list is closed, and each
//! outcome has one code, one exit code and one wording.
//!
//! Adopted: SQLite's codes, read as its documentation reads them (the primary code is the low 8
//! bits of the extended one; `SQLITE_LOCKED` is a conflict inside one connection that waiting
//! does not end, so a failure and not a skip), and a skip as a kind apart from a failure, as
//! systemd's `ExecCondition=` keeps it. Immunity Core's own: the four kinds over those sources.

use crate::contract::v1;
use std::error::Error;

/// Misuse of the command line.
pub const EXIT_USAGE: u8 = 2;
/// The store is there and cannot be read.
pub const EXIT_STORE: u8 = 3;
/// Another run holds the store.
pub const EXIT_RUN_IN_PROGRESS: u8 = 4;
/// Another watcher holds the store.
pub const EXIT_WATCHING: u8 = 5;

/// What an outcome is, for whoever acts on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Another process holds the store or a lock: nothing was done, and it is asked again.
    Skip,
    /// The store is not there, or is a file this build does not read: it is left as it is.
    Refusal,
    /// The store is there and this build's, and the system failed to read or write it.
    StoreFailed,
    /// Anything else: the work itself failed.
    Failed,
}

/// The closed list of outcomes of a failed access, by the word the contract gives it
/// (`Error.outcome`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    /// `SQLITE_BUSY` and its extended codes past the busy timeout, and `SQLITE_READONLY_RECOVERY`.
    StoreBusy,
    /// The run lock, still held after its wait.
    RunLockHeld,
    /// The lock on the downloads: another full check runs.
    CheckRunning,
    /// The watcher's lock: another watcher runs.
    WatchRunning,
    NoStore,
    /// A file that is not an SQLite file, or holds no table: `SQLITE_NOTADB` among them.
    NotAStore,
    OlderFormat,
    NewerFormat,
    /// A file that names no format, or one this build does not know the form of.
    UnknownFormat,
    /// A store of this format whose schema or id is not as the format makes it; `SQLITE_CORRUPT`.
    Damaged,
    /// `SQLITE_READONLY` and its other extended codes, and `SQLITE_PERM`.
    NotWritable,
    /// `SQLITE_READONLY_DBMOVED`, and a store replaced while it was read.
    Moved,
    /// `SQLITE_FULL`, and an `std::io::Error` with `ENOSPC`, `EDQUOT` or `StorageFull`.
    DiskFull,
    /// `SQLITE_IOERR` and its extended codes, and an `std::io::Error` met on the store.
    Io,
    /// `SQLITE_CANTOPEN`.
    CannotOpen,
    /// The store's folder could not be made.
    Folder,
    /// Anything else, `SQLITE_LOCKED` included.
    Failed,
}

/// What exactly the outcome is, where an outcome covers more than one thing (`Error.cause`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// A `-journal` file stands beside the store path.
    RollbackJournalPresent,
    /// No store file is at the path, while a `-wal` or `-shm` file stands beside it.
    OrphanWalOrShm,
    /// The file has tables, and `meta` holds no single canonical format number.
    InvalidFormatMarker,
    /// The store's journal mode is not write-ahead mode (`wal`).
    WrongJournalMode,
    /// The store holds no valid 32-character hexadecimal `store_id`.
    InvalidStoreId,
    /// A table, index, view or trigger of this format's schema is missing.
    MissingSchemaObject,
    /// A table, index, view or trigger differs from this format's schema.
    ChangedSchemaObject,
    /// The store holds a table, index, view or trigger this format does not.
    ExtraSchemaObject,
    /// A store of a published older format does not match that format's schema.
    PublishedShapeMismatch,
    /// SQLite reported corruption (`SQLITE_CORRUPT` or one of its extended codes).
    SqliteCorrupt,
    /// Opening a store of a published older format needed write access to migrate it.
    MigrationRequiresWrite,
    /// The operating system refused access (`EACCES` or `EPERM`).
    AccessDenied,
    /// The store lies on a read-only file system (`EROFS`).
    ReadOnlyVolume,
}

impl Cause {
    /// The word the contract gives it (`Error.cause`).
    pub fn literal(self) -> &'static str {
        match self {
            Cause::RollbackJournalPresent => "rollback_journal_present",
            Cause::OrphanWalOrShm => "orphan_wal_or_shm",
            Cause::InvalidFormatMarker => "invalid_format_marker",
            Cause::WrongJournalMode => "wrong_journal_mode",
            Cause::InvalidStoreId => "invalid_store_id",
            Cause::MissingSchemaObject => "missing_schema_object",
            Cause::ChangedSchemaObject => "changed_schema_object",
            Cause::ExtraSchemaObject => "extra_schema_object",
            Cause::PublishedShapeMismatch => "published_shape_mismatch",
            Cause::SqliteCorrupt => "sqlite_corrupt",
            Cause::MigrationRequiresWrite => "migration_requires_write",
            Cause::AccessDenied => "access_denied",
            Cause::ReadOnlyVolume => "read_only_volume",
        }
    }

    /// The cause an operating system error itself names (`EACCES`, `EPERM`, `EROFS`), or `None`.
    pub fn of_io(e: &std::io::Error) -> Option<Cause> {
        match e.raw_os_error() {
            Some(libc::EACCES | libc::EPERM) => Some(Cause::AccessDenied),
            Some(libc::EROFS) => Some(Cause::ReadOnlyVolume),
            _ => None,
        }
    }
}

/// What gets out of the outcome, as a hint (`Error.recovery`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recovery {
    /// Try the command again once what held or interrupted the store passes.
    Retry,
    /// Free space on the volume holding the store.
    FreeSpace,
    /// Restore read or write access to the store and its folder.
    RestoreStorageAccess,
    /// Use a build of Immunity Core that reads this store's format.
    UseCompatibleBuild,
    /// Show the person the choice to set this store aside and start a new one; only the person makes it.
    ReviewReplacement,
}

impl Recovery {
    /// The word the contract gives it (`Error.recovery`).
    pub fn literal(self) -> &'static str {
        match self {
            Recovery::Retry => "retry",
            Recovery::FreeSpace => "free_space",
            Recovery::RestoreStorageAccess => "restore_storage_access",
            Recovery::UseCompatibleBuild => "use_compatible_build",
            Recovery::ReviewReplacement => "review_replacement",
        }
    }
}

impl Code {
    /// The word the contract gives it.
    pub fn literal(self) -> &'static str {
        match self {
            Code::StoreBusy => "store_busy",
            Code::RunLockHeld => "run_lock_held",
            Code::CheckRunning => "check_running",
            Code::WatchRunning => "watch_running",
            Code::NoStore => "no_store",
            Code::NotAStore => "not_a_store",
            Code::OlderFormat => "older_format",
            Code::NewerFormat => "newer_format",
            Code::UnknownFormat => "unknown_format",
            Code::Damaged => "damaged",
            Code::NotWritable => "not_writable",
            Code::Moved => "moved",
            Code::DiskFull => "disk_full",
            Code::Io => "io",
            Code::CannotOpen => "cannot_open",
            Code::Folder => "folder",
            Code::Failed => "failed",
        }
    }

    pub fn kind(self) -> Kind {
        match self {
            Code::StoreBusy | Code::RunLockHeld | Code::CheckRunning | Code::WatchRunning => {
                Kind::Skip
            }
            Code::NoStore
            | Code::NotAStore
            | Code::OlderFormat
            | Code::NewerFormat
            | Code::UnknownFormat
            | Code::Damaged => Kind::Refusal,
            Code::NotWritable
            | Code::Moved
            | Code::DiskFull
            | Code::Io
            | Code::CannotOpen
            | Code::Folder => Kind::StoreFailed,
            Code::Failed => Kind::Failed,
        }
    }

    pub fn recovery(self) -> Option<Recovery> {
        match self {
            Code::StoreBusy
            | Code::RunLockHeld
            | Code::CheckRunning
            | Code::Io
            | Code::Moved
            | Code::CannotOpen => Some(Recovery::Retry),
            Code::DiskFull => Some(Recovery::FreeSpace),
            Code::NotWritable | Code::Folder => Some(Recovery::RestoreStorageAccess),
            Code::NewerFormat => Some(Recovery::UseCompatibleBuild),
            Code::NotAStore | Code::OlderFormat | Code::UnknownFormat | Code::Damaged => {
                Some(Recovery::ReviewReplacement)
            }
            Code::WatchRunning | Code::NoStore | Code::Failed => None,
        }
    }

    /// What happened, in the core's own words, with what was done after "; nothing was " when
    /// nothing was. A failure of the work is worded by its command (`Outcome::error`).
    pub(crate) fn words(self) -> &'static str {
        match self {
            Code::StoreBusy => {
                "another process held the store for longer than it was waited for; nothing was done"
            }
            Code::RunLockHeld => {
                "another check or command is writing to this store; nothing was done"
            }
            Code::CheckRunning => "another check is running on this store; nothing was done",
            Code::WatchRunning => "another watcher is running on this store; nothing was done",
            Code::NoStore => "there is no store at the path; nothing was changed",
            Code::NotAStore => "the path does not hold a store; nothing was changed",
            Code::OlderFormat => {
                "the store is of an older format this build does not read; nothing was changed"
            }
            Code::NewerFormat => {
                "the store is of a newer format than this build reads; nothing was changed"
            }
            Code::UnknownFormat => {
                "the store's format is not one this build knows; nothing was changed"
            }
            Code::Damaged => "the store is damaged; nothing was changed",
            Code::NotWritable => "the store cannot be written; nothing was changed",
            Code::Moved => "the store was moved or replaced; nothing was changed",
            Code::DiskFull => "the disk holding the store is full",
            Code::Io => "the system failed to access the store; nothing was changed",
            Code::CannotOpen => "the store could not be opened; nothing was changed",
            Code::Folder => "the store's folder could not be made; nothing was changed",
            Code::Failed => "the store operation failed",
        }
    }
}

/// How one access to the store ended.
#[derive(Clone, Debug)]
pub struct Outcome {
    pub kind: Kind,
    pub code: Code,
    /// What exactly the outcome is, where `code` covers more than one thing. Decided where the
    /// core establishes it, never from `detail`.
    pub cause: Option<Cause>,
    /// What the source said: SQLite's or the system's message, or the store's refusal in full.
    /// Data, never one of the core's sentences.
    pub detail: String,
}

impl Outcome {
    pub fn new(code: Code, detail: impl Into<String>) -> Outcome {
        Outcome {
            kind: code.kind(),
            code,
            cause: None,
            detail: detail.into(),
        }
    }

    pub fn with_cause(code: Code, cause: Cause, detail: impl Into<String>) -> Outcome {
        Outcome {
            cause: Some(cause),
            ..Outcome::new(code, detail)
        }
    }

    pub fn of_io(code: Code, e: &std::io::Error, detail: impl Into<String>) -> Outcome {
        if is_disk_full(e) {
            return Outcome::new(Code::DiskFull, detail);
        }
        Outcome {
            cause: Cause::of_io(e),
            ..Outcome::new(code, detail)
        }
    }

    /// The exit code of the contract: 4 for a skip, 5 for another watcher, 3 for a refusal or a
    /// failure of the store, 1 for a failure of the work.
    pub fn exit(&self) -> u8 {
        match self.kind {
            Kind::Skip if self.code == Code::WatchRunning => EXIT_WATCHING,
            Kind::Skip => EXIT_RUN_IN_PROGRESS,
            Kind::Refusal | Kind::StoreFailed => EXIT_STORE,
            Kind::Failed => 1,
        }
    }

    /// The failure of command `op`, with `example`. Its `code` is the contract's word for the
    /// kind, as every command gave it before `outcome` was added: `run_in_progress` for a skip
    /// (`watch_in_progress` for another watcher), `store_unreadable` for a refusal or a failure
    /// of the store, `command_failed` for a failure of the work.
    pub fn error(&self, op: &str, example: &str) -> v1::Error {
        let code = match self.kind {
            Kind::Skip if self.code == Code::WatchRunning => "watch_in_progress",
            Kind::Skip => "run_in_progress",
            Kind::Refusal | Kind::StoreFailed => "store_unreadable",
            Kind::Failed => "command_failed",
        };
        let message = match self.kind {
            Kind::Failed => format!("immunity {op} could not finish"),
            _ => self.code.words().to_string(),
        };
        let mut error = error(code, &message, example, &self.detail);
        error.outcome = Some(self.code.literal().to_string());
        error.cause = self.cause.map(|c| c.literal().to_string());
        error.recovery = self.code.recovery().map(|r| r.literal().to_string());
        error
    }
}

/// One reason a command did not answer. `detail` is what the failure quotes, escaped one to one
/// and given whole; empty when it quotes nothing.
pub fn error(code: &str, message: &str, example: &str, detail: &str) -> v1::Error {
    v1::Error {
        code: code.to_string(),
        message: message.to_string(),
        example: (!example.is_empty()).then(|| example.to_string()),
        detail_text: (!detail.is_empty()).then(|| crate::escaped::whole(detail)),
        ids_text: Vec::new(),
        outcome: None,
        cause: None,
        recovery: None,
    }
}

impl std::fmt::Display for Outcome {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self.detail.is_empty() {
            true => f.write_str(self.code.words()),
            false => f.write_str(&self.detail),
        }
    }
}

impl Error for Outcome {}

impl From<rusqlite::Error> for Outcome {
    fn from(e: rusqlite::Error) -> Outcome {
        of(&e)
    }
}

impl From<Box<dyn Error>> for Outcome {
    fn from(e: Box<dyn Error>) -> Outcome {
        of(&*e)
    }
}

/// Whether the operating system reported no space left or quota exceeded (`ENOSPC`, `EDQUOT`),
/// or Rust's `StorageFull` kind.
pub fn is_disk_full(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT))
        || e.kind() == std::io::ErrorKind::StorageFull
}

/// The outcome of an error met on the store. An `Outcome` already made passes as it is.
pub fn of(e: &(dyn Error + 'static)) -> Outcome {
    if let Some(outcome) = e.downcast_ref::<Outcome>() {
        return outcome.clone();
    }
    if let Some(sqlite) = e.downcast_ref::<rusqlite::Error>() {
        return of_sqlite(sqlite);
    }
    if let Some(io) = e.downcast_ref::<std::io::Error>() {
        return Outcome::of_io(Code::Io, io, io.to_string());
    }
    Outcome::new(Code::Failed, e.to_string())
}

/// The outcome of a failure of a command's work, which reads and writes more than the store. An
/// `Outcome` already made passes as it is, and a skip and a full disk are what they are wherever
/// the work met them. Anything else is a failure of the work: a file it could not read says
/// nothing of the store.
pub fn of_work(e: &(dyn Error + 'static)) -> Outcome {
    let o = of(e);
    if e.is::<Outcome>() || o.kind == Kind::Skip || o.code == Code::DiskFull {
        return o;
    }
    Outcome::new(Code::Failed, e.to_string())
}

/// By SQLite's extended code where one names the case, else by its primary code, the low 8 bits.
fn of_sqlite(e: &rusqlite::Error) -> Outcome {
    use rusqlite::ffi;
    let Some(extended) = e.sqlite_error().map(|f| f.extended_code) else {
        return Outcome::new(Code::Failed, e.to_string());
    };
    let (code, cause) = match extended {
        ffi::SQLITE_READONLY_DBMOVED => (Code::Moved, None),
        // A reader that cannot write the `-shm` came while another connection rebuilds it from
        // the log: a moment, which a retry ends.
        ffi::SQLITE_READONLY_RECOVERY => (Code::StoreBusy, None),
        _ => match extended & 0xff {
            ffi::SQLITE_BUSY => (Code::StoreBusy, None),
            ffi::SQLITE_NOTADB => (Code::NotAStore, None),
            ffi::SQLITE_CORRUPT => (Code::Damaged, Some(Cause::SqliteCorrupt)),
            ffi::SQLITE_READONLY | ffi::SQLITE_PERM => (Code::NotWritable, None),
            ffi::SQLITE_FULL => (Code::DiskFull, None),
            ffi::SQLITE_IOERR => (Code::Io, None),
            ffi::SQLITE_CANTOPEN => (Code::CannotOpen, None),
            _ => (Code::Failed, None),
        },
    };
    Outcome {
        cause,
        ..Outcome::new(code, e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{Connection, ffi};
    use std::os::unix::fs::PermissionsExt;

    /// An error as SQLite gives it, for a cause no test can make in a temporary folder.
    fn sqlite(extended: i32) -> Outcome {
        of(&rusqlite::Error::SqliteFailure(
            ffi::Error::new(extended),
            None,
        ))
    }

    #[test]
    fn every_outcome_of_the_closed_list_has_its_kind_exit_and_code_and_none_comes_from_words() {
        let dir = crate::common::Scratch::new("outcome-table");
        // Busy: another connection holds the store's file itself, and the reader does not wait.
        let path = dir.join("held.db");
        drop(crate::store::open_or_make(&path).unwrap());
        let holder = Connection::open(&path).unwrap();
        holder
            .execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE")
            .unwrap();
        let reader = Connection::open(&path).unwrap();
        reader.busy_timeout(std::time::Duration::ZERO).unwrap();
        let busy = || {
            reader
                .query_row("SELECT 1 FROM meta", [], |_| Ok(()))
                .unwrap_err()
        };
        // Locked: a connection drops a table one of its own statements is still reading.
        let mem = Connection::open_in_memory().unwrap();
        mem.execute_batch("CREATE TABLE t (x); INSERT INTO t VALUES (1)")
            .unwrap();
        let mut read = mem.prepare("SELECT x FROM t").unwrap();
        let mut rows = read.query([]).unwrap();
        rows.next().unwrap();
        let locked = mem.execute_batch("DROP TABLE t").unwrap_err();
        let missing = mem.execute_batch("SELECT * FROM nowhere").unwrap_err();
        // Not a store: a file that is not SQLite's.
        let notes = dir.join("notes.db");
        std::fs::write(&notes, "invented notes, not a database\n").unwrap();
        // Older: a store whose format is a number below this build's.
        let older = dir.join("older.db");
        drop(crate::store::open_or_make(&older).unwrap());
        Connection::open(&older)
            .unwrap()
            .execute(
                "UPDATE meta SET value = '5' WHERE key = 'format_version'",
                [],
            )
            .unwrap();
        // A store whose files and folder cannot be written, opened to write.
        let shut = dir.join("shut");
        std::fs::create_dir(&shut).unwrap();
        let store = shut.join("store.db");
        drop(crate::store::open_or_make(&store).unwrap());
        for file in [store.clone()]
            .into_iter()
            .chain(crate::store::beside(&store))
        {
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o444)).unwrap();
        }
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o555)).unwrap();
        let unwritable = crate::store::open(&store).unwrap_err();
        let gone = std::fs::File::open(dir.join("no folder")).unwrap_err();
        let words: Box<dyn Error> = "database is locked".into();
        let held = Outcome::new(Code::RunLockHeld, "");
        let skip = |o: Outcome, c| (o, c, Kind::Skip, 4, "run_in_progress");
        let refused = |o: Outcome, c| (o, c, Kind::Refusal, 3, "store_unreadable");
        let store = |o: Outcome, c| (o, c, Kind::StoreFailed, 3, "store_unreadable");
        let work = |o: Outcome| (o, Code::Failed, Kind::Failed, 1, "command_failed");
        let rows = [
            ("busy", skip(of(&busy()), Code::StoreBusy)),
            (
                "BUSY_RECOVERY",
                skip(sqlite(ffi::SQLITE_BUSY_RECOVERY), Code::StoreBusy),
            ),
            (
                "BUSY_SNAPSHOT",
                skip(sqlite(ffi::SQLITE_BUSY_SNAPSHOT), Code::StoreBusy),
            ),
            (
                "READONLY_RECOVERY",
                skip(sqlite(ffi::SQLITE_READONLY_RECOVERY), Code::StoreBusy),
            ),
            (
                "busy, boxed",
                skip(Box::<dyn Error>::from(busy()).into(), Code::StoreBusy),
            ),
            ("run lock", skip(held.clone(), Code::RunLockHeld)),
            (
                "an outcome passes as it is",
                skip(of(&held), Code::RunLockHeld),
            ),
            (
                "downloads",
                skip(Outcome::new(Code::CheckRunning, ""), Code::CheckRunning),
            ),
            (
                "watcher",
                (
                    Outcome::new(Code::WatchRunning, ""),
                    Code::WatchRunning,
                    Kind::Skip,
                    5,
                    "watch_in_progress",
                ),
            ),
            (
                "no store",
                refused(
                    crate::store::open(&dir.join("none.db")).unwrap_err(),
                    Code::NoStore,
                ),
            ),
            (
                "no store, in a read access",
                refused(
                    crate::store::read(&dir.join("none.db"), |_| Ok(())).unwrap_err(),
                    Code::NoStore,
                ),
            ),
            (
                "not a store",
                refused(
                    crate::store::open_read_only(&notes).unwrap_err(),
                    Code::NotAStore,
                ),
            ),
            (
                "NOTADB",
                refused(sqlite(ffi::SQLITE_NOTADB), Code::NotAStore),
            ),
            (
                "older",
                refused(
                    crate::store::open_read_only(&older).unwrap_err(),
                    Code::OlderFormat,
                ),
            ),
            (
                "CORRUPT",
                refused(sqlite(ffi::SQLITE_CORRUPT_INDEX), Code::Damaged),
            ),
            (
                "folder not writable",
                store(of(&unwritable), Code::NotWritable),
            ),
            (
                "READONLY",
                store(sqlite(ffi::SQLITE_READONLY), Code::NotWritable),
            ),
            (
                "READONLY_ROLLBACK",
                store(sqlite(ffi::SQLITE_READONLY_ROLLBACK), Code::NotWritable),
            ),
            (
                "READONLY_CANTINIT",
                store(sqlite(ffi::SQLITE_READONLY_CANTINIT), Code::NotWritable),
            ),
            ("PERM", store(sqlite(ffi::SQLITE_PERM), Code::NotWritable)),
            (
                "moved",
                store(sqlite(ffi::SQLITE_READONLY_DBMOVED), Code::Moved),
            ),
            ("disk full", store(sqlite(ffi::SQLITE_FULL), Code::DiskFull)),
            ("IOERR", store(sqlite(ffi::SQLITE_IOERR_READ), Code::Io)),
            ("the system", store(of(&gone), Code::Io)),
            (
                "CANTOPEN",
                store(sqlite(ffi::SQLITE_CANTOPEN), Code::CannotOpen),
            ),
            (
                "folder",
                store(Outcome::new(Code::Folder, "x"), Code::Folder),
            ),
            ("LOCKED", work(of(&locked))),
            ("PROTOCOL", work(sqlite(ffi::SQLITE_PROTOCOL))),
            ("an error of the work", work(of(&missing))),
            ("the words of busy", work(words.into())),
        ];
        for (row, (got, code, kind, exit, contract)) in rows {
            assert_eq!(
                (got.code, got.kind, got.exit()),
                (code, kind, exit),
                "{row}: {got}"
            );
            let error = got.error("status", "immunity status --json");
            assert_eq!(error.code, contract, "{row}");
            assert_eq!(error.outcome.as_deref(), Some(code.literal()), "{row}");
        }
    }

    #[test]
    fn a_failure_of_the_work_is_told_of_the_store_only_when_it_was_held_or_its_disk_is_full() {
        let sqlite = |code| rusqlite::Error::SqliteFailure(ffi::Error::new(code), None);
        assert_eq!(of_work(&sqlite(ffi::SQLITE_BUSY)).code, Code::StoreBusy);
        let system = |errno| of_work(&std::io::Error::from_raw_os_error(errno)).code;
        assert_eq!(system(libc::ENOSPC), Code::DiskFull);
        assert_eq!(system(libc::EDQUOT), Code::DiskFull);
        assert_eq!(system(libc::ENOENT), Code::Failed);
        // An outcome already made is the store's own word.
        assert_eq!(
            of_work(&Outcome::new(Code::NoStore, "")).code,
            Code::NoStore
        );
    }

    #[test]
    fn each_word_of_the_closed_list_is_its_own_and_the_source_s_words_are_only_the_detail() {
        use Code::*;
        let all = [
            StoreBusy,
            RunLockHeld,
            CheckRunning,
            WatchRunning,
            NoStore,
            NotAStore,
            OlderFormat,
            NewerFormat,
            UnknownFormat,
            Damaged,
            NotWritable,
            Moved,
            DiskFull,
            Io,
            CannotOpen,
            Folder,
            Failed,
        ];
        let words: std::collections::BTreeSet<&str> = all.iter().map(|c| c.literal()).collect();
        assert_eq!(words.len(), all.len());
        // Each skip says what holds the store; a failure of the work names its command.
        let said = |c: Code| {
            Outcome::new(c, "what SQLite said")
                .error("matches", "")
                .message
        };
        let skips: std::collections::BTreeSet<String> =
            [StoreBusy, RunLockHeld, CheckRunning, WatchRunning]
                .map(said)
                .into();
        assert_eq!(skips.len(), 4);
        let messages: std::collections::BTreeSet<String> =
            all.iter().map(|c| c.words().to_string()).collect();
        assert_eq!(messages.len(), all.len());
        assert_eq!(said(Failed), "immunity matches could not finish");
        let e = Outcome::new(Io, "what SQLite said").error("status", "");
        assert_eq!(e.detail_text.as_deref(), Some("what SQLite said"));
        assert!(!e.message.contains("SQLite"));
    }

    #[test]
    fn every_store_refusal_and_failure_carries_its_outcome_cause_and_recovery() {
        use std::collections::BTreeSet;
        let dir = crate::common::Scratch::new("outcome-cause-table");
        let fresh = |name: &str| {
            let p = dir.join(name);
            drop(crate::store::open_or_make(&p).unwrap());
            p
        };

        // Busy: another connection holds the store exclusively.
        let held_path = fresh("held.db");
        let holder = Connection::open(&held_path).unwrap();
        holder
            .execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE")
            .unwrap();
        let reader = Connection::open(&held_path).unwrap();
        reader.busy_timeout(std::time::Duration::ZERO).unwrap();
        let busy = reader
            .query_row("SELECT 1 FROM meta", [], |_| Ok(()))
            .unwrap_err();

        // Rollback journal beside a store.
        let with_journal = fresh("with-journal.db");
        std::fs::write(format!("{}-journal", with_journal.display()), b"journal").unwrap();

        // Orphan -wal and -shm beside an absent store path.
        let orphan_wal = dir.join("orphan-wal.db");
        std::fs::write(format!("{}-wal", orphan_wal.display()), b"wal").unwrap();
        let orphan_shm = dir.join("orphan-shm.db");
        std::fs::write(format!("{}-shm", orphan_shm.display()), b"shm").unwrap();

        // Non-store files: text, empty, SQLite with no tables.
        let text_file = dir.join("text.db");
        std::fs::write(&text_file, "invented notes\n").unwrap();
        let empty_file = dir.join("empty.db");
        std::fs::write(&empty_file, b"").unwrap();
        let no_tables = dir.join("no-tables.db");
        {
            let c = Connection::open(&no_tables).unwrap();
            c.execute_batch("CREATE TABLE t (x); DROP TABLE t;")
                .unwrap();
        }

        // Invalid format markers: missing format_version and non-canonical '012'.
        let missing_format = fresh("missing-format.db");
        Connection::open(&missing_format)
            .unwrap()
            .execute("DELETE FROM meta WHERE key = 'format_version'", [])
            .unwrap();
        let bad_format = fresh("bad-format.db");
        Connection::open(&bad_format)
            .unwrap()
            .execute(
                "UPDATE meta SET value = '012' WHERE key = 'format_version'",
                [],
            )
            .unwrap();

        // Older (not migrated) and newer formats.
        let older = fresh("older.db");
        Connection::open(&older)
            .unwrap()
            .execute(
                "UPDATE meta SET value = '5' WHERE key = 'format_version'",
                [],
            )
            .unwrap();
        let newer = fresh("newer.db");
        Connection::open(&newer)
            .unwrap()
            .execute(
                "UPDATE meta SET value = '999' WHERE key = 'format_version'",
                [],
            )
            .unwrap();

        // Damaged stores: wrong journal mode, invalid store id, missing/changed/extra object.
        let wrong_mode = fresh("wrong-mode.db");
        Connection::open(&wrong_mode)
            .unwrap()
            .pragma_update(None, "journal_mode", "delete")
            .unwrap();
        let bad_id = fresh("bad-id.db");
        Connection::open(&bad_id)
            .unwrap()
            .execute(
                "UPDATE meta SET value = 'not-hex' WHERE key = 'store_id'",
                [],
            )
            .unwrap();
        let missing_obj = fresh("missing-obj.db");
        Connection::open(&missing_obj)
            .unwrap()
            .execute_batch("DROP TABLE watcher")
            .unwrap();
        let changed_obj = fresh("changed-obj.db");
        Connection::open(&changed_obj)
            .unwrap()
            .execute_batch("ALTER TABLE watcher ADD COLUMN extra INTEGER")
            .unwrap();
        let extra_obj = fresh("extra-obj.db");
        Connection::open(&extra_obj)
            .unwrap()
            .execute_batch("CREATE TABLE extra_tbl (x INTEGER)")
            .unwrap();

        // Published older format whose schema does not match its published shape.
        let published_mismatch = fresh("published-mismatch.db");
        Connection::open(&published_mismatch)
            .unwrap()
            .execute(
                "UPDATE meta SET value = '11' WHERE key = 'format_version'",
                [],
            )
            .unwrap();

        // Published older format in a folder that cannot be written: migration needs write access.
        let (_migrate_dir, migrate_ro) = crate::store::tests::migration::store_11();
        for file in [migrate_ro.clone()]
            .into_iter()
            .chain(crate::store::beside(&migrate_ro))
        {
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o444)).unwrap();
        }
        std::fs::set_permissions(
            migrate_ro.parent().unwrap(),
            std::fs::Permissions::from_mode(0o555),
        )
        .unwrap();

        // Current format store in an unwritable folder opened to write.
        let shut = dir.join("shut");
        std::fs::create_dir(&shut).unwrap();
        let unwritable = shut.join("store.db");
        drop(crate::store::open_or_make(&unwritable).unwrap());
        for file in [unwritable.clone()]
            .into_iter()
            .chain(crate::store::beside(&unwritable))
        {
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o444)).unwrap();
        }
        std::fs::set_permissions(&shut, std::fs::Permissions::from_mode(0o555)).unwrap();

        // Unreadable folder: looking at the store fails with EACCES.
        let closed = dir.join("closed");
        std::fs::create_dir(&closed).unwrap();
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
        let look_denied = crate::store::exists(&closed.join("store.db")).unwrap_err();
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o755)).unwrap();

        let eperm = std::io::Error::from_raw_os_error(libc::EPERM);
        let eacces = std::io::Error::from_raw_os_error(libc::EACCES);
        let erofs = std::io::Error::from_raw_os_error(libc::EROFS);
        let enotdir = std::io::Error::from_raw_os_error(libc::ENOTDIR);

        let rows = [
            ("store busy", of(&busy), "store_busy", None, Some("retry")),
            (
                "run lock held",
                Outcome::new(Code::RunLockHeld, ""),
                "run_lock_held",
                None,
                Some("retry"),
            ),
            (
                "check running",
                Outcome::new(Code::CheckRunning, ""),
                "check_running",
                None,
                Some("retry"),
            ),
            (
                "watch running",
                Outcome::new(Code::WatchRunning, ""),
                "watch_running",
                None,
                None,
            ),
            (
                "no store",
                crate::store::open(&dir.join("none.db")).unwrap_err(),
                "no_store",
                None,
                None,
            ),
            (
                "not SQLite",
                crate::store::open_read_only(&text_file).unwrap_err(),
                "not_a_store",
                None,
                Some("review_replacement"),
            ),
            (
                "empty file",
                crate::store::open_read_only(&empty_file).unwrap_err(),
                "not_a_store",
                None,
                Some("review_replacement"),
            ),
            (
                "SQLite with no tables",
                crate::store::open_read_only(&no_tables).unwrap_err(),
                "not_a_store",
                None,
                Some("review_replacement"),
            ),
            (
                "orphan -wal",
                crate::store::open_or_make(&orphan_wal).unwrap_err(),
                "not_a_store",
                Some("orphan_wal_or_shm"),
                Some("review_replacement"),
            ),
            (
                "orphan -shm",
                crate::store::open_or_make(&orphan_shm).unwrap_err(),
                "not_a_store",
                Some("orphan_wal_or_shm"),
                Some("review_replacement"),
            ),
            (
                "rollback journal present",
                crate::store::open_read_only(&with_journal).unwrap_err(),
                "unknown_format",
                Some("rollback_journal_present"),
                Some("review_replacement"),
            ),
            (
                "missing format marker",
                crate::store::open_read_only(&missing_format).unwrap_err(),
                "unknown_format",
                Some("invalid_format_marker"),
                Some("review_replacement"),
            ),
            (
                "non-canonical format marker",
                crate::store::open_read_only(&bad_format).unwrap_err(),
                "unknown_format",
                Some("invalid_format_marker"),
                Some("review_replacement"),
            ),
            (
                "older format",
                crate::store::open_read_only(&older).unwrap_err(),
                "older_format",
                None,
                Some("review_replacement"),
            ),
            (
                "newer format",
                crate::store::open_read_only(&newer).unwrap_err(),
                "newer_format",
                None,
                Some("use_compatible_build"),
            ),
            (
                "wrong journal mode",
                crate::store::open_read_only(&wrong_mode).unwrap_err(),
                "damaged",
                Some("wrong_journal_mode"),
                Some("review_replacement"),
            ),
            (
                "invalid store id",
                crate::store::open_read_only(&bad_id).unwrap_err(),
                "damaged",
                Some("invalid_store_id"),
                Some("review_replacement"),
            ),
            (
                "missing schema object",
                crate::store::open_read_only(&missing_obj).unwrap_err(),
                "damaged",
                Some("missing_schema_object"),
                Some("review_replacement"),
            ),
            (
                "changed schema object",
                crate::store::open_read_only(&changed_obj).unwrap_err(),
                "damaged",
                Some("changed_schema_object"),
                Some("review_replacement"),
            ),
            (
                "extra schema object",
                crate::store::open_read_only(&extra_obj).unwrap_err(),
                "damaged",
                Some("extra_schema_object"),
                Some("review_replacement"),
            ),
            (
                "published shape mismatch",
                crate::store::open_read_only(&published_mismatch).unwrap_err(),
                "damaged",
                Some("published_shape_mismatch"),
                Some("review_replacement"),
            ),
            (
                "SQLITE_CORRUPT",
                sqlite(ffi::SQLITE_CORRUPT_INDEX),
                "damaged",
                Some("sqlite_corrupt"),
                Some("review_replacement"),
            ),
            (
                "migration requires write",
                crate::store::open_read_only(&migrate_ro).unwrap_err(),
                "not_writable",
                Some("migration_requires_write"),
                Some("restore_storage_access"),
            ),
            (
                "not writable",
                crate::store::open(&unwritable).unwrap_err(),
                "not_writable",
                None,
                Some("restore_storage_access"),
            ),
            (
                "moved",
                sqlite(ffi::SQLITE_READONLY_DBMOVED),
                "moved",
                None,
                Some("retry"),
            ),
            (
                "disk full",
                sqlite(ffi::SQLITE_FULL),
                "disk_full",
                None,
                Some("free_space"),
            ),
            (
                "io look denied (EACCES)",
                look_denied,
                "io",
                Some("access_denied"),
                Some("retry"),
            ),
            (
                "io EPERM",
                of(&eperm),
                "io",
                Some("access_denied"),
                Some("retry"),
            ),
            (
                "io EROFS",
                of(&erofs),
                "io",
                Some("read_only_volume"),
                Some("retry"),
            ),
            ("io ENOTDIR", of(&enotdir), "io", None, Some("retry")),
            (
                "SQLITE_IOERR",
                sqlite(ffi::SQLITE_IOERR_READ),
                "io",
                None,
                Some("retry"),
            ),
            (
                "cannot open",
                sqlite(ffi::SQLITE_CANTOPEN),
                "cannot_open",
                None,
                Some("retry"),
            ),
            (
                "folder EACCES",
                Outcome::of_io(Code::Folder, &eacces, "denied"),
                "folder",
                Some("access_denied"),
                Some("restore_storage_access"),
            ),
            (
                "folder EROFS",
                Outcome::of_io(Code::Folder, &erofs, "rofs"),
                "folder",
                Some("read_only_volume"),
                Some("restore_storage_access"),
            ),
            (
                "folder ENOTDIR",
                Outcome::of_io(Code::Folder, &enotdir, "not a dir"),
                "folder",
                None,
                Some("restore_storage_access"),
            ),
            ("failed", sqlite(ffi::SQLITE_PROTOCOL), "failed", None, None),
        ];

        let mut seen_causes = BTreeSet::new();
        let mut seen_outcomes = BTreeSet::new();
        let mut seen_recoveries = BTreeSet::new();
        for (name, got, outcome, cause, recovery) in rows {
            let err = got.error("status", "immunity status --json");
            assert_eq!(
                (
                    err.outcome.as_deref(),
                    err.cause.as_deref(),
                    err.recovery.as_deref(),
                ),
                (Some(outcome), cause, recovery),
                "{name}: {got}"
            );
            if outcome == "damaged" && cause != Some("sqlite_corrupt") {
                let detail = err.detail_text.as_deref().unwrap_or_default();
                assert!(
                    !detail.contains("something other than Immunity Core"),
                    "{name}: {detail}"
                );
                assert!(
                    detail.contains("is exactly as that format makes it, and this one is not"),
                    "{name}: {detail}"
                );
            }
            seen_outcomes.insert(outcome);
            if let Some(c) = cause {
                seen_causes.insert(c);
            }
            if let Some(r) = recovery {
                seen_recoveries.insert(r);
            }
        }
        assert_eq!(
            seen_causes,
            BTreeSet::from([
                "rollback_journal_present",
                "orphan_wal_or_shm",
                "invalid_format_marker",
                "wrong_journal_mode",
                "invalid_store_id",
                "missing_schema_object",
                "changed_schema_object",
                "extra_schema_object",
                "published_shape_mismatch",
                "sqlite_corrupt",
                "migration_requires_write",
                "access_denied",
                "read_only_volume",
            ])
        );
        assert_eq!(seen_outcomes.len(), 17);
        assert_eq!(
            seen_recoveries,
            BTreeSet::from([
                "retry",
                "free_space",
                "restore_storage_access",
                "use_compatible_build",
                "review_replacement",
            ])
        );
    }

    #[test]
    fn a_no_space_or_quota_exceeded_io_error_reaches_the_answer_as_disk_full() {
        let cases = [
            ("ENOSPC", std::io::Error::from_raw_os_error(libc::ENOSPC)),
            ("EDQUOT", std::io::Error::from_raw_os_error(libc::EDQUOT)),
            (
                "StorageFull",
                std::io::Error::from(std::io::ErrorKind::StorageFull),
            ),
        ];
        for (name, io) in cases {
            assert!(is_disk_full(&io), "{name}");
            let boxed: Box<dyn Error> = Box::new(std::io::Error::new(io.kind(), io.to_string()));
            let via = [
                ("of", of(&io)),
                ("of_io(Io)", Outcome::of_io(Code::Io, &io, io.to_string())),
                (
                    "of_io(Folder)",
                    Outcome::of_io(Code::Folder, &io, io.to_string()),
                ),
            ];
            for (path, got) in via {
                assert_eq!(
                    (got.code, got.kind, got.cause, got.exit()),
                    (Code::DiskFull, Kind::StoreFailed, None, 3),
                    "{name} via {path}: {got}"
                );
                let err = got.error("status", "immunity status --json");
                assert_eq!(
                    (
                        err.code.as_str(),
                        err.outcome.as_deref(),
                        err.cause.as_deref(),
                        err.recovery.as_deref(),
                    ),
                    (
                        "store_unreadable",
                        Some("disk_full"),
                        None,
                        Some("free_space")
                    ),
                    "{name} via {path}"
                );
            }
            if io.kind() == std::io::ErrorKind::StorageFull {
                let from_boxed = Outcome::from(boxed);
                assert_eq!(from_boxed.code, Code::DiskFull, "{name}");
            }
        }
        // Unrelated I/O errors keep their own code and cause.
        let eio = std::io::Error::from_raw_os_error(libc::EIO);
        assert!(!is_disk_full(&eio));
        assert_eq!(of(&eio).code, Code::Io);
        assert_eq!(Outcome::of_io(Code::Folder, &eio, "eio").code, Code::Folder);
    }
}
