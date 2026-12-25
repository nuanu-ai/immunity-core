//! `immunity reset`: sets a refused store aside under another name in its folder and makes
//! a new empty store at the path, recording who decided and why in the new store's `meta` table.
//!
//! Nothing is deleted and nothing is carried over. A store that opens, including one migrated
//! from a published format, is never moved. A store of a newer format is taken too, for a person
//! who has no build that reads it; such a build still reads it under its new name. Each file is
//! moved by linking it to the set-aside name and then removing the old name, so nothing is
//! overwritten and a folder at the store's path is never moved. A stop between the link and the removal leaves the refused store whole at
//! its path with one more name for the same file.

use super::Via;
use crate::outcome::{Cause as OutcomeCause, Code, Outcome, Recovery};
use rusqlite::params;
use std::path::{Path, PathBuf};

/// The four files a store can hold at its path, in the order they leave in step 4: the main file
/// first so a new store can never meet an old `-wal`, and a store without its `-wal` is never
/// left at the path.
const SUFFIXES: [&str; 4] = ["", "-wal", "-shm", "-journal"];

/// The caller's request to reset the store at `path`.
pub struct Request<'a> {
    pub path: &'a Path,
    /// The `outcome` word the person was shown.
    pub refused: &'a str,
    pub via: Via,
    pub reason: Option<&'a str>,
}

/// What a completed reset left behind and made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Done {
    pub store_id: String,
    pub at: i64,
    /// The file name the refused store was moved to, in the same folder.
    pub set_aside: String,
    pub outcome: Code,
    pub cause: Option<OutcomeCause>,
}

/// Which step failed after the refused store was set aside.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AfterSetAside {
    /// Moving a file beside the store (`-wal`, `-shm`, `-journal`) failed.
    Sidecar(PathBuf),
    /// Making the new store at the path failed.
    MakeStore,
    /// Writing the reset record into the new store failed.
    Record,
}

/// Why `reset` did not finish.
#[derive(Debug)]
pub enum Error {
    /// The store opens (including after migrating a published older format); nothing was set aside.
    StoreReadable,
    /// One of the four target names already exists; nothing was moved.
    NameTaken(PathBuf),
    /// The store was set aside as `set_aside`, then `step` failed.
    AfterSetAside {
        set_aside: String,
        step: AfterSetAside,
        outcome: Outcome,
    },
    /// Any refusal or failure of the store or lock, answered as it is.
    Outcome(Outcome),
    /// A test seam stopped the operation between two steps.
    #[cfg(test)]
    Stopped,
}

/// Stages where a test may intervene or stop to verify crash invariants.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    BeforeLock,
    BeforeMove,
    AfterMainMove,
    AfterMove,
    AfterMake,
}

/// Sets the refused store at `req.path` aside and makes a new store with the reset record.
pub fn run(req: &Request) -> Result<Done, Error> {
    execute(
        req,
        crate::figures::now_secs(),
        #[cfg(test)]
        &mut |_| true,
    )
}

/// `run` with an explicit UTC timestamp and a test hook between steps.
#[cfg(test)]
pub fn run_at(req: &Request, at: i64, hook: &mut dyn FnMut(Stage) -> bool) -> Result<Done, Error> {
    execute(req, at, hook)
}

fn execute(
    req: &Request,
    at: i64,
    #[cfg(test)] hook: &mut dyn FnMut(Stage) -> bool,
) -> Result<Done, Error> {
    let first = inspect(req.path, req.refused, false)?;
    #[cfg(test)]
    if !hook(Stage::BeforeLock) {
        return Err(Error::Stopped);
    }
    let folder = super::home(req.path);
    let _lock = super::lock_folder_waiting(&folder, super::LOCK_WAIT)
        .map_err(|e| Error::Outcome(crate::outcome::of(&e)))?
        .ok_or_else(|| Error::Outcome(Outcome::new(Code::RunLockHeld, "")))?;
    let second = inspect(req.path, req.refused, true)?;
    if second.code != first.code {
        return Err(Error::Outcome(second));
    }
    let (target, set_aside) = plan_target(req.path, at)?;
    #[cfg(test)]
    if !hook(Stage::BeforeMove) {
        return Err(Error::Stopped);
    }
    let main_moved = move_if_present(req.path, &target, SUFFIXES[0])?;
    #[cfg(test)]
    if !hook(Stage::AfterMainMove) {
        return Err(Error::Stopped);
    }
    for end in &SUFFIXES[1..] {
        if let Err(err) = move_if_present(req.path, &target, end) {
            if main_moved {
                let file = super::ended(req.path, end);
                let outcome = match err {
                    Error::Outcome(o) => o,
                    Error::NameTaken(taken) => Outcome::new(
                        Code::Io,
                        format!(
                            "cannot move {} to {}: destination already exists",
                            file.display(),
                            taken.display()
                        ),
                    ),
                    other => return Err(other),
                };
                return Err(Error::AfterSetAside {
                    set_aside,
                    step: AfterSetAside::Sidecar(file),
                    outcome,
                });
            }
            return Err(err);
        }
    }
    #[cfg(test)]
    if !hook(Stage::AfterMove) {
        return Err(Error::Stopped);
    }
    super::make_at(req.path, at).map_err(|e| Error::AfterSetAside {
        set_aside: set_aside.clone(),
        step: AfterSetAside::MakeStore,
        outcome: Outcome::from(e),
    })?;
    #[cfg(test)]
    if !hook(Stage::AfterMake) {
        return Err(Error::Stopped);
    }
    let store_id = finish(req, at, &set_aside).map_err(|outcome| Error::AfterSetAside {
        set_aside: set_aside.clone(),
        step: AfterSetAside::Record,
        outcome,
    })?;
    Ok(Done {
        store_id,
        at,
        set_aside,
        outcome: second.code,
        cause: second.cause,
    })
}

/// The refusals `reset` takes: every one whose recovery is `review_replacement`, and
/// `newer_format`. That one's recovery is a build that reads the store; reset is for a person who
/// has no such build.
const TAKEN: [Code; 5] = [
    Code::NotAStore,
    Code::OlderFormat,
    Code::NewerFormat,
    Code::UnknownFormat,
    Code::Damaged,
];

/// Whether `reset` takes a store refused with `code`.
pub fn takes(code: Code) -> bool {
    TAKEN.contains(&code)
}

/// Whether `word` names an outcome `reset` takes.
fn is_replaceable(word: &str) -> bool {
    TAKEN.iter().any(|code| code.literal() == word)
}

/// Step 1 (with `held = false`) and the re-check in step 2 (with `held = true`, under the folder
/// lock). A readable store (including one migrated from a published older format) ends with
/// `StoreReadable`; one refused as damaged is read whole for that, since a store with a damaged
/// page opens and refuses only whoever reads that page (`whole`). An absent main file with orphan
/// `-wal`, `-shm` or `-journal` files beside it is accepted for any outcome `reset` takes, so an
/// interrupted reset finishes when run again with the same command.
fn inspect(path: &Path, refused: &str, held: bool) -> Result<Outcome, Error> {
    let read = if held {
        super::read_held(path, &super::migrate::this())
    } else {
        super::read(path, |_| Ok(()))
    };
    // Whoever holds the lock here has brought the store to this format above, so this read
    // migrates nothing and waits for no lock.
    let read = read.and_then(|()| match refused == Code::Damaged.literal() {
        true => super::read(path, whole),
        false => Ok(()),
    });
    match read {
        Ok(()) => Err(Error::StoreReadable),
        Err(o) if o.code == Code::NoStore => {
            if let Err(e) = super::no_journal(path).and_then(|()| super::no_orphan_wal(path)) {
                let sidecar = Outcome::from(e);
                if sidecar.code.recovery() == Some(Recovery::ReviewReplacement)
                    && is_replaceable(refused)
                {
                    Ok(sidecar)
                } else {
                    Err(Error::Outcome(sidecar))
                }
            } else {
                Err(Error::Outcome(o))
            }
        }
        Err(o) => {
            if takes(o.code) && o.code.literal() == refused {
                Ok(o)
            } else {
                Err(Error::Outcome(o))
            }
        }
    }
}

/// Reads every page of the store with SQLite's own `integrity_check`: `damaged` with the first
/// thing it found wrong, as a statement that met the page is.
fn whole(conn: &rusqlite::Connection) -> super::Res<()> {
    let said: String = conn.query_row("PRAGMA integrity_check(1)", [], |r| r.get(0))?;
    match said == "ok" {
        true => Ok(()),
        false => Err(Outcome::with_cause(Code::Damaged, OutcomeCause::SqliteCorrupt, said).into()),
    }
}

/// Step 3: picks `<name>.aside-<YYYYMMDDTHHMMSSZ>` in the store's folder and verifies that none
/// of the four names it may need is taken.
fn plan_target(path: &Path, at: i64) -> Result<(PathBuf, String), Error> {
    let stamp = crate::figures::iso(at).replace(['-', ':'], "");
    let target = super::ended(path, &format!(".aside-{stamp}"));
    let set_aside = target
        .file_name()
        .ok_or_else(|| {
            Error::Outcome(Outcome::new(
                Code::Failed,
                format!("the store path has no file name: {}", path.display()),
            ))
        })?
        .to_string_lossy()
        .into_owned();
    for end in SUFFIXES {
        let candidate = super::ended(&target, end);
        if super::exists(&candidate).map_err(Error::Outcome)? {
            return Err(Error::NameTaken(candidate));
        }
    }
    Ok((target, set_aside))
}

/// Moves one file of the store (main file or sidecar `end`) if it is present. Returns whether a
/// file was moved. When removing the old name fails after linking to the new name, removes the new
/// name again so nothing was changed; if removing the new name also fails, says both names stand.
pub(super) fn move_if_present(path: &Path, target: &Path, end: &str) -> Result<bool, Error> {
    let src = super::ended(path, end);
    if !super::exists(&src).map_err(Error::Outcome)? {
        return Ok(false);
    }
    let dst = super::ended(target, end);
    // `hard_link` fails when `dst` exists, so nothing is ever overwritten, and fails on a folder,
    // so a folder at the store's path is never moved.
    std::fs::hard_link(&src, &dst).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            Error::NameTaken(dst.clone())
        } else {
            Error::Outcome(Outcome::of_io(
                Code::Io,
                &e,
                format!("cannot move {} to {}: {e}", src.display(), dst.display()),
            ))
        }
    })?;
    if let Err(e) = std::fs::remove_file(&src) {
        let detail = match std::fs::remove_file(&dst) {
            Ok(()) => format!("cannot remove {}: {e}", src.display()),
            Err(undo) => format!(
                "cannot remove {} ({e}); removing {} also failed ({undo}); both names stand",
                src.display(),
                dst.display()
            ),
        };
        return Err(Error::Outcome(Outcome::of_io(Code::Io, &e, detail)));
    }
    Ok(true)
}

/// Second half of step 5: writes the reset record into the new store's `meta` table in one
/// transaction and returns the new store's id.
fn finish(req: &Request, at: i64, set_aside: &str) -> Result<String, Outcome> {
    let mut conn = super::opened(req.path, &super::migrate::this())?;
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO meta (key, value) VALUES
             ('reset_at', ?1),
             ('reset_set_aside', ?2),
             ('reset_via', ?3)",
        params![at.to_string(), set_aside, req.via.literal()],
    )?;
    if let Some(reason) = req.reason {
        let kept = crate::secrets::Text::source(reason).store();
        tx.execute(
            "INSERT INTO meta (key, value) VALUES ('reset_reason', ?1)",
            [kept],
        )?;
    }
    let store_id = super::id(&tx)?;
    tx.commit()?;
    Ok(store_id)
}
