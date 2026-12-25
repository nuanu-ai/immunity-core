//! Promises of `immunity reset` (`store::reset`) and of store history metadata.

use super::*;
use crate::outcome::{Cause, Code};
use crate::store::reset::{self, AfterSetAside, Error, Request, Stage};
use std::os::unix::fs::PermissionsExt;

const T0: i64 = 1_795_000_000;
const STAMP_T0: &str = "20261118T110640Z";
const T1: i64 = 1_795_000_001;
const STAMP_T1: &str = "20261118T110641Z";

/// A format-5 WAL store at `path` with `-wal` and `-shm` beside it so step 4 has sidecars to move.
fn older_wal_store(path: &Path) {
    let conn = open_or_make(path).unwrap();
    conn.execute(
        "UPDATE meta SET value = '5' WHERE key = 'format_version'",
        [],
    )
    .unwrap();
    drop(conn);
    assert!(ended(path, "-wal").exists());
    assert!(ended(path, "-shm").exists());
}

fn req<'a>(path: &'a Path, refused: &'a str) -> Request<'a> {
    Request {
        path,
        refused,
        via: Via::Command,
        reason: Some("invented: replacing refused store"),
    }
}

#[test]
fn each_crash_between_steps_leaves_the_promised_state_and_no_partial_old_store() {
    // Row 1: stopped before step 4 — refused store whole; status/run/findings refuse as before;
    // retrying the same command succeeds.
    {
        let dir = crate::common::Scratch::new("reset-crash-before-move");
        let path = dir.join("store.db");
        older_wal_store(&path);
        let before = std::fs::read(&path).unwrap();
        let err = reset::run_at(&req(&path, "older_format"), T0, &mut |s| {
            s != Stage::BeforeMove
        })
        .unwrap_err();
        assert!(matches!(err, Error::Stopped));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(read(&path, |_| Ok(())).unwrap_err().code, Code::OlderFormat);
        assert_eq!(open_or_make(&path).unwrap_err().code, Code::OlderFormat);
        let done = reset::run_at(&req(&path, "older_format"), T0, &mut |_| true).unwrap();
        assert_eq!(done.set_aside, format!("store.db.aside-{STAMP_T0}"));
        assert_eq!(read(&path, |c| Ok(id(c)?)).unwrap(), done.store_id);
    }

    // Row 2: stopped inside step 4 (after main file moved, -wal/-shm still beside path) —
    // makers refuse as not_a_store; retrying the same command moves what is left under a NEW
    // name of its own (never joining to the earlier set-aside file) and makes a new store.
    {
        let dir = crate::common::Scratch::new("reset-crash-after-main");
        let path = dir.join("store.db");
        older_wal_store(&path);
        let wal_bytes = std::fs::read(ended(&path, "-wal")).unwrap();
        let err = reset::run_at(&req(&path, "older_format"), T0, &mut |s| {
            s != Stage::AfterMainMove
        })
        .unwrap_err();
        assert!(matches!(err, Error::Stopped));
        assert!(!path.exists());
        assert!(dir.join(format!("store.db.aside-{STAMP_T0}")).exists());
        assert!(ended(&path, "-wal").exists());
        assert!(ended(&path, "-shm").exists());
        // Read the orphan -shm bytes left after step 1/2 read the store; the retry must move
        // both orphan files byte-for-byte without touching them.
        let shm_bytes = std::fs::read(ended(&path, "-shm")).unwrap();
        // Readers see no main store; makers refuse the orphan sidecars.
        assert_eq!(read(&path, |_| Ok(())).unwrap_err().code, Code::NoStore);
        let made_err = open_or_make(&path).unwrap_err();
        assert_eq!(
            (made_err.code, made_err.cause),
            (Code::NotAStore, Some(Cause::OrphanWalOrShm))
        );
        // Same timestamp would collide with the earlier set-aside main file.
        let taken = reset::run_at(&req(&path, "older_format"), T0, &mut |_| true).unwrap_err();
        assert!(matches!(taken, Error::NameTaken(_)));
        // Next second: same command moves the leftover sidecars under a new name of their own.
        let done = reset::run_at(&req(&path, "older_format"), T1, &mut |_| true).unwrap();
        assert_eq!(done.set_aside, format!("store.db.aside-{STAMP_T1}"));
        assert_eq!(done.outcome, Code::NotAStore);
        assert_eq!(done.cause, Some(Cause::OrphanWalOrShm));
        assert!(!dir.join(format!("store.db.aside-{STAMP_T0}-wal")).exists());
        assert_eq!(
            std::fs::read(dir.join(format!("store.db.aside-{STAMP_T1}-wal"))).unwrap(),
            wal_bytes
        );
        assert_eq!(
            std::fs::read(dir.join(format!("store.db.aside-{STAMP_T1}-shm"))).unwrap(),
            shm_bytes
        );
        let h = read(&path, |c| Ok(history(c)?)).unwrap();
        assert_eq!(h.since, Some(T1));
        assert_eq!(
            h.reset.unwrap().set_aside,
            format!("store.db.aside-{STAMP_T1}")
        );
    }

    // Row 2b: orphan rollback -journal left after main file moved — makers refuse as
    // unknown_format; retrying the same command moves -journal under its own new name.
    {
        let dir = crate::common::Scratch::new("reset-crash-orphan-journal");
        let path = dir.join("store.db");
        std::fs::write(&path, b"not sqlite").unwrap();
        std::fs::write(ended(&path, "-journal"), b"rollback bytes").unwrap();
        let err = reset::run_at(&req(&path, "unknown_format"), T0, &mut |s| {
            s != Stage::AfterMainMove
        })
        .unwrap_err();
        assert!(matches!(err, Error::Stopped));
        assert_eq!(
            open_or_make(&path).unwrap_err().cause,
            Some(Cause::RollbackJournalPresent)
        );
        let done = reset::run_at(&req(&path, "unknown_format"), T1, &mut |_| true).unwrap();
        assert_eq!(done.outcome, Code::UnknownFormat);
        assert_eq!(done.cause, Some(Cause::RollbackJournalPresent));
        assert_eq!(
            std::fs::read(dir.join(format!("store.db.aside-{STAMP_T1}-journal"))).unwrap(),
            b"rollback bytes"
        );
    }

    // Row 3: stopped after step 4 — nothing at the path; readers see no_store; next maker
    // makes a fresh store with made_at and no reset record.
    {
        let dir = crate::common::Scratch::new("reset-crash-after-move");
        let path = dir.join("store.db");
        older_wal_store(&path);
        let err = reset::run_at(&req(&path, "older_format"), T0, &mut |s| {
            s != Stage::AfterMove
        })
        .unwrap_err();
        assert!(matches!(err, Error::Stopped));
        assert!(!path.exists());
        assert!(!ended(&path, "-wal").exists());
        assert!(!ended(&path, "-shm").exists());
        assert_eq!(read(&path, |_| Ok(())).unwrap_err().code, Code::NoStore);
        // Retrying reset on an empty path refuses as no_store and creates nothing.
        let retry = reset::run_at(&req(&path, "older_format"), T1, &mut |_| true).unwrap_err();
        assert!(matches!(retry, Error::Outcome(o) if o.code == Code::NoStore));
        assert!(!path.exists());
        // Next maker makes a clean store with made_at and no reset.
        let conn = open_or_make(&path).unwrap();
        let h = history(&conn).unwrap();
        assert!(h.since.is_some());
        assert!(h.reset.is_none());
    }

    // Row 4: stopped inside step 5 (after make, before writing reset record) — new store
    // opens with made_at and no reset record; retrying reset refuses as store_readable.
    {
        let dir = crate::common::Scratch::new("reset-crash-after-make");
        let path = dir.join("store.db");
        older_wal_store(&path);
        let err = reset::run_at(&req(&path, "older_format"), T0, &mut |s| {
            s != Stage::AfterMake
        })
        .unwrap_err();
        assert!(matches!(err, Error::Stopped));
        let h = read(&path, |c| Ok(history(c)?)).unwrap();
        assert_eq!(h.since, Some(T0));
        assert!(h.reset.is_none());
        let retry = reset::run_at(&req(&path, "older_format"), T1, &mut |_| true).unwrap_err();
        assert!(matches!(retry, Error::StoreReadable));
    }
}

#[test]
fn a_store_swapped_for_a_published_older_format_under_the_lock_migrates_without_deadlock_and_moves_nothing()
 {
    let dir = crate::common::Scratch::new("reset-swap-format-11");
    let path = dir.join("store.db");
    older_wal_store(&path);
    let err = reset::run_at(&req(&path, "older_format"), T0, &mut |stage| {
        if stage == Stage::BeforeLock {
            // Replace the refused format-5 store with a valid published format-11 store before
            // step 2 takes the folder lock.
            for end in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(ended(&path, end));
            }
            published::loaded(published::FORMAT_11, &path);
        }
        true
    })
    .unwrap_err();
    assert!(matches!(err, Error::StoreReadable), "{err:?}");
    // Nothing was set aside, and the published format-11 store migrated cleanly to format 12.
    // Read `meta` directly with SQLite before any command opens the store again.
    assert!(!dir.join(format!("store.db.aside-{STAMP_T0}")).exists());
    let format: String = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .unwrap()
        .query_row(
            "SELECT value FROM meta WHERE key = 'format_version'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(format, FORMAT_VERSION);
}

#[test]
fn a_published_older_format_with_damaged_shape_starts_over_under_the_lock_without_deadlock() {
    let dir = crate::common::Scratch::new("reset-damaged-format-11");
    let path = dir.join("store.db");
    published::loaded(published::FORMAT_11, &path);
    Connection::open(&path)
        .unwrap()
        .execute_batch("DROP TABLE coverage_lack")
        .unwrap();
    let done = reset::run_at(&req(&path, "damaged"), T0, &mut |_| true).unwrap();
    assert_eq!(done.outcome, Code::Damaged);
    assert_eq!(done.cause, Some(Cause::PublishedShapeMismatch));
    assert_eq!(done.set_aside, format!("store.db.aside-{STAMP_T0}"));
    assert!(dir.join(&done.set_aside).exists());
    assert_eq!(read(&path, |c| Ok(id(c)?)).unwrap(), done.store_id);
}

#[test]
fn a_store_that_opens_with_a_damaged_page_is_set_aside_as_damaged_and_a_whole_one_is_not() {
    // A store with one damaged page opens; a command that reads the page is refused `damaged` and
    // sends the person here.
    let dir = crate::common::Scratch::new("reset-damaged-page");
    let path = dir.join("store.db");
    let conn = open_or_make(&path).unwrap();
    conn.execute(
        "INSERT INTO journal (at, run_id, entry) VALUES (1, 'r1', 'run_started')",
        [],
    )
    .unwrap();
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .unwrap();
    let number = |sql: &str| conn.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap() as u64;
    let size = number("PRAGMA page_size");
    let page = number("SELECT rootpage FROM sqlite_master WHERE name = 'journal'");
    drop(conn);
    let readable = |refused| {
        let done = reset::run_at(&req(&path, refused), T0, &mut |_| true);
        assert!(matches!(done, Err(Error::StoreReadable)), "{done:?}");
    };
    readable("damaged");

    let file = std::fs::File::options().write(true).open(&path).unwrap();
    let junk = vec![0xff; size as usize];
    std::os::unix::fs::FileExt::write_all_at(&file, &junk, (page - 1) * size).unwrap();
    drop(file);
    read(&path, |_| Ok(())).unwrap();
    let count = "SELECT COUNT(*) FROM journal WHERE at > 0";
    let met = read(&path, |c| {
        Ok(c.query_row(count, [], |r| r.get::<_, i64>(0))?)
    })
    .unwrap_err();
    assert_eq!(met.code, Code::Damaged);

    // The person was shown `damaged`; another word is still no reason to move a store that opens.
    readable("older_format");
    let done = reset::run_at(&req(&path, "damaged"), T0, &mut |_| true).unwrap();
    assert_eq!(
        (done.outcome, done.cause),
        (Code::Damaged, Some(Cause::SqliteCorrupt))
    );
    assert!(dir.join(&done.set_aside).exists());
    assert_eq!(read(&path, |c| Ok(id(c)?)).unwrap(), done.store_id);
}

#[test]
fn a_store_whose_refusal_changes_before_the_lock_moves_nothing() {
    let dir = crate::common::Scratch::new("reset-changed-refusal");
    let path = dir.join("store.db");
    let conn = open_or_make(&path).unwrap();
    conn.execute_batch("DROP TABLE coverage_lack").unwrap();
    drop(conn);
    let err = reset::run_at(&req(&path, "damaged"), T0, &mut |stage| {
        if stage == Stage::BeforeLock {
            std::fs::remove_file(&path).unwrap();
        }
        true
    })
    .unwrap_err();
    assert!(matches!(err, Error::Outcome(o) if o.code == Code::NotAStore));
    assert!(ended(&path, "-wal").exists());
    assert!(!dir.join(format!("store.db.aside-{STAMP_T0}-wal")).exists());
}

#[test]
fn two_resets_that_saw_the_same_refused_store_set_it_aside_once() {
    let dir = crate::common::Scratch::new("reset-race");
    let path = dir.join("store.db");
    older_wal_store(&path);
    let request = req(&path, "older_format");
    let mut winner = None;
    // Let the other reset finish between inspection and taking the lock.
    let err = reset::run_at(&request, T1, &mut |stage| {
        if stage == Stage::BeforeLock {
            winner = Some(reset::run_at(&request, T0, &mut |_| true).unwrap());
        }
        true
    })
    .unwrap_err();
    assert!(matches!(err, Error::StoreReadable), "{err:?}");
    let done = winner.unwrap();
    assert_eq!(read(&path, |conn| Ok(id(conn)?)).unwrap(), done.store_id);
    assert!(dir.join(&done.set_aside).is_file());
    assert!(!dir.join(format!("store.db.aside-{STAMP_T1}")).exists());
}

#[test]
fn any_of_the_four_target_names_taken_ends_with_failure_and_moves_nothing() {
    for end in ["", "-wal", "-shm", "-journal"] {
        let dir = crate::common::Scratch::new("reset-taken");
        let path = dir.join("store.db");
        older_wal_store(&path);
        let before = std::fs::read(&path).unwrap();
        let taken = dir.join(format!("store.db.aside-{STAMP_T0}{end}"));
        std::fs::write(&taken, b"already here").unwrap();
        let err = reset::run_at(&req(&path, "older_format"), T0, &mut |_| true).unwrap_err();
        assert!(
            matches!(&err, Error::NameTaken(p) if p == &taken),
            "{end}: {err:?}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before, "{end}");
        assert!(ended(&path, "-wal").exists(), "{end}");
        assert_eq!(std::fs::read(&taken).unwrap(), b"already here", "{end}");
    }
}

#[test]
fn a_store_with_made_at_and_reset_rows_is_accepted_and_read_back_by_history() {
    let dir = crate::common::Scratch::new("reset-history");
    let path = dir.join("store.db");
    older_wal_store(&path);
    let request = Request {
        path: &path,
        refused: "older_format",
        via: Via::Agent,
        reason: Some("invented: owner agreed after running tool --password=secretvalue12345678"),
    };
    let done = reset::run_at(&request, T0, &mut |_| true).unwrap();
    let conn = open(&path).unwrap();
    let h = history(&conn).unwrap();
    assert_eq!(h.since, Some(T0));
    let so = h.reset.unwrap();
    assert_eq!(so.at, T0);
    assert_eq!(so.via, Via::Agent);
    assert_eq!(so.set_aside, done.set_aside);
    let reason = so.reason.unwrap();
    assert!(!reason.said().contains("secretvalue12345678"));
    assert!(!reason.cuts().is_empty());

    // Without made_at (a store made before this build), since is absent.
    conn.execute("DELETE FROM meta WHERE key = 'made_at'", [])
        .unwrap();
    assert_eq!(history(&conn).unwrap().since, None);
    drop(conn);

    // id_if_current reads the id only for a readable current-format store with no rollback journal.
    assert_eq!(
        id_if_current(&path).as_deref(),
        Some(done.store_id.as_str())
    );
    std::fs::write(ended(&path, "-journal"), b"rollback").unwrap();
    assert_eq!(id_if_current(&path), None);
    std::fs::remove_file(ended(&path, "-journal")).unwrap();
    let f11 = dir.join("f11.db");
    published::loaded(published::FORMAT_11, &f11);
    assert_eq!(id_if_current(&f11), None);
    assert_eq!(id_if_current(&dir.join("absent.db")), None);
}

#[test]
fn a_destination_appearing_before_the_move_is_never_overwritten_and_leaves_the_store_at_its_path() {
    let dir = crate::common::Scratch::new("reset-no-overwrite");
    let path = dir.join("store.db");
    older_wal_store(&path);
    let before = std::fs::read(&path).unwrap();
    let dst = dir.join(format!("store.db.aside-{STAMP_T0}"));
    let err = reset::run_at(&req(&path, "older_format"), T0, &mut |stage| {
        if stage == Stage::BeforeMove {
            std::fs::write(&dst, b"destination bytes kept").unwrap();
        }
        true
    })
    .unwrap_err();
    assert!(matches!(&err, Error::NameTaken(p) if p == &dst), "{err:?}");
    assert_eq!(std::fs::read(&dst).unwrap(), b"destination bytes kept");
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(ended(&path, "-wal").exists());
}

#[test]
fn a_folder_at_the_store_path_is_never_moved_whatever_stands_beside_it() {
    // Plain folder at the store path: refused, never moved.
    {
        let dir = crate::common::Scratch::new("reset-folder-plain");
        let path = dir.join("store.db");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("inside.txt"), b"keep").unwrap();
        let err = reset::run_at(&req(&path, "not_a_store"), T0, &mut |_| true).unwrap_err();
        assert!(matches!(err, Error::Outcome(_)), "{err:?}");
        assert!(path.is_dir());
        assert_eq!(std::fs::read(path.join("inside.txt")).unwrap(), b"keep");
        assert!(!dir.join(format!("store.db.aside-{STAMP_T0}")).exists());
    }

    // Folder at the store path with a `-journal` beside it: `inspect` sees `unknown_format`,
    // then `hard_link` refuses the folder, so neither the folder nor `-journal` moves.
    {
        let dir = crate::common::Scratch::new("reset-folder-journal");
        let path = dir.join("store.db");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("inside.txt"), b"keep").unwrap();
        let journal = ended(&path, "-journal");
        std::fs::write(&journal, b"rollback").unwrap();
        let err = reset::run_at(&req(&path, "unknown_format"), T0, &mut |_| true).unwrap_err();
        assert!(
            matches!(&err, Error::Outcome(o) if o.code == Code::Io),
            "{err:?}"
        );
        assert!(path.is_dir());
        assert_eq!(std::fs::read(path.join("inside.txt")).unwrap(), b"keep");
        assert_eq!(std::fs::read(&journal).unwrap(), b"rollback");
        assert!(!dir.join(format!("store.db.aside-{STAMP_T0}")).exists());
        assert!(
            !dir.join(format!("store.db.aside-{STAMP_T0}-journal"))
                .exists()
        );
    }
}

#[test]
fn a_sidecar_move_failure_after_the_store_file_moved_reports_both_and_a_retry_finishes() {
    let dir = crate::common::Scratch::new("reset-sidecar-fail");
    let path = dir.join("store.db");
    older_wal_store(&path);
    let aside_wal = dir.join(format!("store.db.aside-{STAMP_T0}-wal"));
    let err = reset::run_at(&req(&path, "older_format"), T0, &mut |stage| {
        if stage == Stage::AfterMainMove {
            std::fs::write(&aside_wal, b"existing target").unwrap();
        }
        true
    })
    .unwrap_err();
    match err {
        Error::AfterSetAside {
            set_aside,
            step: AfterSetAside::Sidecar(file),
            outcome,
        } => {
            assert_eq!(set_aside, format!("store.db.aside-{STAMP_T0}"));
            assert_eq!(file, ended(&path, "-wal"));
            assert_eq!(outcome.code, Code::Io);
            assert!(
                outcome.detail.contains(&file.display().to_string()),
                "{}",
                outcome.detail
            );
        }
        other => panic!("expected AfterSetAside::Sidecar, got {other:?}"),
    }
    assert!(!path.exists());
    assert!(dir.join(format!("store.db.aside-{STAMP_T0}")).exists());
    assert_eq!(std::fs::read(&aside_wal).unwrap(), b"existing target");
    assert!(ended(&path, "-wal").exists());

    // Running the same command again at a later timestamp moves the remaining sidecars and makes
    // the new store.
    let done = reset::run_at(&req(&path, "older_format"), T1, &mut |_| true).unwrap();
    assert_eq!(done.set_aside, format!("store.db.aside-{STAMP_T1}"));
    assert_eq!(read(&path, |c| Ok(id(c)?)).unwrap(), done.store_id);
}

#[test]
fn leftovers_check_io_failure_is_answered_as_io_and_moves_nothing() {
    // A 250-byte name does not exist (`NoStore`), while appending `-journal` exceeds `NAME_MAX`
    // (255 bytes on APFS) so the leftovers check fails with `Code::Io` (`ENAMETOOLONG`). That is
    // not a `review_replacement` refusal and must be answered as `Code::Io`.
    let dir = crate::common::Scratch::new("reset-leftover-io");
    let long_name = "a".repeat(250);
    let path = dir.join(&long_name);
    let err = reset::run_at(&req(&path, "older_format"), T0, &mut |_| true).unwrap_err();
    assert!(
        matches!(&err, Error::Outcome(o) if o.code == Code::Io),
        "{err:?}"
    );
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
}

struct ModeGuard {
    path: PathBuf,
    mode: u32,
}

impl Drop for ModeGuard {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(self.mode));
    }
}

struct AclGuard(PathBuf);

impl Drop for AclGuard {
    fn drop(&mut self) {
        let _ = std::process::Command::new("/bin/chmod")
            .args(["-N"])
            .arg(&self.0)
            .status();
    }
}

#[test]
fn a_move_that_cannot_remove_the_old_name_undoes_its_link_and_reports_if_both_names_stand() {
    // Clean undo: linking from a read-only folder to a writable folder succeeds, removing the
    // old name fails, and removing the new link succeeds so nothing was changed.
    {
        let dir = crate::common::Scratch::new("reset-move-undo");
        let src_dir = dir.join("src");
        let dst_dir = dir.join("dst");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&dst_dir).unwrap();
        let src = src_dir.join("store.db");
        let dst = dst_dir.join("store.db.aside");
        std::fs::write(&src, b"refused bytes").unwrap();
        std::fs::set_permissions(&src_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let _restore = ModeGuard {
            path: src_dir.clone(),
            mode: 0o755,
        };

        let err = reset::move_if_present(&src, &dst, "").unwrap_err();
        match err {
            Error::Outcome(o) => {
                assert_eq!(o.code, Code::Io);
                assert_eq!(o.cause, Some(Cause::AccessDenied));
                assert!(!o.detail.contains("both names stand"), "{}", o.detail);
            }
            other => panic!("expected Outcome, got {other:?}"),
        }
        assert!(!dst.exists(), "link must be removed on clean undo");
        assert_eq!(std::fs::read(&src).unwrap(), b"refused bytes");
    }

    // Undo also fails: a folder whose entries cannot be removed lets hard_link succeed, then
    // refuses both removals and reports that both names stand.
    {
        let dir = crate::common::Scratch::new("reset-move-both-stand");
        let path = dir.join("store.db");
        std::fs::write(&path, b"not sqlite").unwrap();
        let aside = dir.join(format!("store.db.aside-{STAMP_T0}"));
        let status = std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone deny delete_child"])
            .arg(&*dir)
            .status()
            .unwrap();
        assert!(status.success(), "chmod +a failed: {status:?}");
        let _restore = AclGuard(dir.to_path_buf());

        let err = reset::run_at(&req(&path, "not_a_store"), T0, &mut |_| true).unwrap_err();
        match err {
            Error::Outcome(o) => {
                assert_eq!(o.code, Code::Io);
                assert_eq!(o.cause, Some(Cause::AccessDenied));
                assert!(o.detail.contains("both names stand"), "{}", o.detail);
                assert!(
                    o.detail.contains(&path.display().to_string()),
                    "{}",
                    o.detail
                );
                assert!(
                    o.detail.contains(&aside.display().to_string()),
                    "{}",
                    o.detail
                );
            }
            other => panic!("expected Outcome, got {other:?}"),
        }
        assert_eq!(std::fs::read(&path).unwrap(), b"not sqlite");
        assert_eq!(std::fs::read(&aside).unwrap(), b"not sqlite");
    }
}

#[test]
fn a_failure_making_the_new_store_or_writing_its_record_reports_after_set_aside() {
    // Making the new store fails after every file moved.
    {
        let dir = crate::common::Scratch::new("reset-make-fail");
        let path = dir.join("store.db");
        older_wal_store(&path);
        let _restore = ModeGuard {
            path: dir.to_path_buf(),
            mode: 0o755,
        };
        let err = reset::run_at(&req(&path, "older_format"), T0, &mut |stage| {
            if stage == Stage::AfterMove {
                std::fs::set_permissions(&*dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            }
            true
        })
        .unwrap_err();
        drop(_restore);
        match err {
            Error::AfterSetAside {
                set_aside,
                step: AfterSetAside::MakeStore,
                outcome,
            } => {
                assert_eq!(set_aside, format!("store.db.aside-{STAMP_T0}"));
                assert!(
                    matches!(
                        outcome.code,
                        Code::NotWritable | Code::CannotOpen | Code::Io
                    ),
                    "{outcome:?}"
                );
            }
            other => panic!("expected AfterSetAside::MakeStore, got {other:?}"),
        }
        assert!(!path.exists());
        assert!(dir.join(format!("store.db.aside-{STAMP_T0}")).exists());
    }

    // Writing the reset record fails after the new store was made.
    {
        let dir = crate::common::Scratch::new("reset-record-fail");
        let path = dir.join("store.db");
        older_wal_store(&path);
        let _restore_main = ModeGuard {
            path: path.clone(),
            mode: 0o644,
        };
        let err = reset::run_at(&req(&path, "older_format"), T0, &mut |stage| {
            if stage == Stage::AfterMake {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
            }
            true
        })
        .unwrap_err();
        drop(_restore_main);
        match err {
            Error::AfterSetAside {
                set_aside,
                step: AfterSetAside::Record,
                outcome,
            } => {
                assert_eq!(set_aside, format!("store.db.aside-{STAMP_T0}"));
                assert!(
                    matches!(
                        outcome.code,
                        Code::NotWritable | Code::CannotOpen | Code::Io
                    ),
                    "{outcome:?}"
                );
            }
            other => panic!("expected AfterSetAside::Record, got {other:?}"),
        }
        assert!(dir.join(format!("store.db.aside-{STAMP_T0}")).exists());
        let h = read(&path, |c| Ok(history(c)?)).unwrap();
        assert_eq!(h.since, Some(T0));
        assert!(h.reset.is_none());
    }
}

#[test]
fn a_reset_of_a_newer_store_stopped_after_its_file_moved_finishes_when_run_again() {
    let dir = crate::common::Scratch::new("reset-newer-after-main");
    let path = dir.join("store.db");
    let conn = open_or_make(&path).unwrap();
    conn.execute(
        "UPDATE meta SET value = '99' WHERE key = 'format_version'",
        [],
    )
    .unwrap();
    drop(conn);
    assert!(ended(&path, "-wal").exists());
    assert_eq!(read(&path, |_| Ok(())).unwrap_err().code, Code::NewerFormat);
    let err = reset::run_at(&req(&path, "newer_format"), T0, &mut |s| {
        s != Stage::AfterMainMove
    })
    .unwrap_err();
    assert!(matches!(err, Error::Stopped));
    assert!(ended(&path, "-wal").exists());
    let done = reset::run_at(&req(&path, "newer_format"), T1, &mut |_| true).unwrap();
    assert_eq!(done.set_aside, format!("store.db.aside-{STAMP_T1}"));
    assert_eq!(read(&path, |c| Ok(id(c)?)).unwrap(), done.store_id);
}
