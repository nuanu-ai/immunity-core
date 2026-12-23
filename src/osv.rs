//! Open vulnerability data of the ecosystems whose lockfiles are read: OSV.dev's export of
//! each, `crates.io/all.zip`, `npm/all.zip`, `PyPI/all.zip` and `Go/all.zip`, fetched whole. The
//! contract is in docs/threats.md.
//!
//! What is asked of the network never depends on the estate: each request is built from the
//! feed's address and its own downloads (ETag, generation, bytes received and time last read),
//! never from facts. Nothing here reads a fact.
//!
//! The archive is untrusted. It is unpacked by `/usr/bin/bsdtar`, which macOS ships, to
//! stdout only, so nothing in it ever becomes a path or a command; its entries are checked
//! against its own listing, and every record against a fixed shape. A reading that fails in
//! any way changes nothing: the data read before stays in force, with its age, and the reason
//! is named. Text from a record is kept as the record gives it and escaped wherever shown.
//!
//! Nothing is matched here: the projects' lockfiles are matched against this data in
//! `vulnerabilities.rs`.

use crate::contract::v1::CheckStage;
use crate::sha256;
use crate::threats;
use crate::tools::{Failed, Run, Stream, StreamFailed};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitStatus;
use std::time::Duration;

// The tables are defined in `store/schema.rs` (`OSV`).

/// One feed of vulnerability data.
pub struct Feed {
    /// Its name in `feed_reading` and the journal.
    pub source: &'static str,
    /// The ecosystem as OSV and the lockfiles reader name it.
    pub ecosystem: &'static str,
    pub url: &'static str,
    /// The archive is not read above this many bytes, however it arrives.
    pub cap: u64,
    /// Seconds curl may take.
    pub max_time: u32,
    /// How long its last good reading stands before it is asked for again, in seconds; 0:
    /// every run.
    pub every: i64,
    /// How often it is asked for, in words.
    pub asked: &'static str,
    /// How long its last good reading counts as current for "does not affect me, known for
    /// certain", in seconds: `CURRENT_FOR_EVERY_CHECK` where it is asked for on every run, a day
    /// and two hours where once a day.
    pub current_for: i64,
}

/// How long data asked for at every check stays current after the start of the check whose
/// reading was good: two hours, twice the period of the background check. With the service, one
/// check whose download failed leaves it current until the next check asks again. The bound is
/// time and not a count of checks: two checks run by hand a few minutes apart can both fail while
/// it is current, and after a long sleep the first failure finds it not current. The OSV data of
/// crates.io and the CISA catalogue (`threats::CURRENT_FOR`) are both asked for at every check.
pub const CURRENT_FOR_EVERY_CHECK: i64 = 2 * crate::store::CHECK_EVERY;

// Each download has its own wait, shorter than the stall limit of a background check.
pub const FEEDS: [Feed; 4] = [
    // About 4 MB in 2026.
    Feed {
        source: "osv-crates.io",
        ecosystem: "crates.io",
        url: "https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip",
        cap: 64 * 1024 * 1024,
        max_time: 120,
        every: 0,
        asked: "on every run",
        current_for: CURRENT_FOR_EVERY_CHECK,
    },
    // About 220 MB in 2026, 93% of it malicious-package reports: asked for once a day.
    Feed {
        source: "osv-npm",
        ecosystem: "npm",
        url: "https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip",
        cap: 512 * 1024 * 1024,
        max_time: 900,
        every: 24 * 3600,
        asked: "once a day",
        current_for: 26 * 3600,
    },
    // 38.3 MB on 24 November 2026, too much for every run: asked for once a day. The cap is a
    // little over three times that.
    Feed {
        source: "osv-pypi",
        ecosystem: "PyPI",
        url: "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip",
        cap: 128 * 1024 * 1024,
        max_time: 180,
        every: 24 * 3600,
        asked: "once a day",
        current_for: 26 * 3600,
    },
    // 13.4 MB on 22 December 2026: asked for once a day. The cap is a little under five times
    // that. 4,707 vulnerabilities are in it twice, as a `GO-` and a `GHSA-` record that name each
    // other, and in 288 of them the two do not name the same modules.
    Feed {
        source: "osv-go",
        ecosystem: "Go",
        url: "https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip",
        cap: 64 * 1024 * 1024,
        max_time: 120,
        every: 24 * 3600,
        asked: "once a day",
        current_for: 26 * 3600,
    },
];

/// The names under which Go's records speak of Go itself, its standard library and its command. As
/// the runtimes of the other ecosystems, it is no package a project declares: what a record says
/// of it is not taken from Go's archive, and that it is not judged is a limit
/// (`status::GO_MOD_ONLY`).
const GO_ITSELF: [&str; 2] = ["stdlib", "toolchain"];

/// Takes what a record says of Go itself out of it. Whether anything was taken out and nothing
/// of a module is left.
fn only_go_itself(record: &mut Record) -> bool {
    let named = record.affected.len();
    let itself = |a: &Affected| a.ecosystem == "Go" && GO_ITSELF.contains(&a.name.as_str());
    record.affected.retain(|a| !itself(a));
    record.affected.len() < named && !record.affected.iter().any(|a| a.ecosystem == "Go")
}

/// What a feed's own clause says after its counts when its ecosystem is not matched
/// (`vulnerabilities::matched_feeds`), wherever the clause is printed; nothing when it is.
pub fn not_compared(ecosystem: &str, matched: bool) -> String {
    if matched {
        String::new()
    } else {
        format!(", not compared with anything: no lockfile of {ecosystem} packages is read")
    }
}

/// The folder next to the store where each feed's archive is kept.
pub const FOLDER: &str = "feeds";
/// The most bytes the unpacked records of one archive may take: 391 MB for npm in 2026.
pub const STREAM_CAP: u64 = 1024 * 1024 * 1024;
/// The most bytes one record may take: the largest was 1.15 MB in 2026.
pub const RECORD_CAP: usize = 4 * 1024 * 1024;
/// The unpacker macOS ships. No other is looked for.
const BSDTAR: &str = "/usr/bin/bsdtar";
/// The most bytes of the archive's listing read: 6 MB for npm in 2026.
const LISTING_CAP: u64 = 64 * 1024 * 1024;
/// What curl or bsdtar may say on stderr before it is cut.
const SAID_CAP: u64 = 64 * 1024;

/// The archive of a feed's latest reading that read it, relative to the store's folder. Only
/// the latest is kept: an exception to keeping every changed copy of raw input, since npm's
/// would be about 80 GB a year. Beside it, what that reading read, one line per record with
/// `id`, `modified` and the SHA-256 of its text (`kept_lines`), also the latest only, since
/// npm's is 23 MB: both are overwritten by the next reading that changes them, so nothing
/// grows by the day. History is in the public sources behind OSV, which keep theirs.
pub fn kept(feed: &Feed) -> String {
    format!("{FOLDER}/{}.zip", feed.source)
}

/// The lines of what the latest reading of a feed read, relative to the store's folder.
pub fn kept_lines(feed: &Feed) -> String {
    format!("{FOLDER}/{}.records.txt", feed.source)
}

/// The archive of a reading that failed, kept until a reading succeeds, so that the reason can
/// be looked into and a server that says it has not changed since is not asked again.
fn kept_failed(feed: &Feed) -> String {
    format!("{FOLDER}/{}.failed.zip", feed.source)
}

/// The most that is kept across all feeds prepared before the store is taken, counted as the
/// bytes of each kept record's JSON text and of each gone id. A parsed record takes more than
/// its text by the fixed size of each of its strings and lists.
pub const PREPARE_BUDGET: usize = 32 * 1024 * 1024;

/// One feed's prepared update, carried with its `Got::Archive` and applied once under the run
/// lock when the feed's latest successful reading has not moved on.
pub struct Prepared {
    last_good_id: i64,
    sha256: String,
    /// `None` when the downloaded archive matches the last good SHA-256 unchanged.
    counts: Option<Counts>,
    writes: Vec<(Record, bool)>,
    gone: Vec<String>,
    lines_part: Option<PathBuf>,
}

/// What asking for a feed brought.
pub enum Got {
    /// An archive to read: a file given, or what curl downloaded, with the ETag it came with
    /// and an optional delta prepared before the store was taken.
    Archive {
        path: PathBuf,
        etag: Option<String>,
        /// When the download began, absent for a supplied file.
        downloaded_at: Option<i64>,
        prepared: Option<Prepared>,
    },
    /// The server said the archive has not changed since the ETag it was asked with.
    Unchanged,
    /// Not asked: its last good reading is recent enough.
    NotDue,
    Failed(String),
}

/// The ETag to ask with and whether the reading that brought it failed.
fn last_etag(conn: &Connection, source: &str) -> rusqlite::Result<Option<(String, bool)>> {
    conn.query_row(
        "SELECT etag, outcome = 'failed' FROM feed_reading
         WHERE source = ?1 AND etag IS NOT NULL ORDER BY id DESC LIMIT 1",
        [source],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
}

/// The feed's latest successful reading, read whole or found unchanged: its id and time.
/// Latest by the store's order: after a clock set back the largest time is not the latest.
pub fn last_good_at(conn: &Connection, source: &str) -> rusqlite::Result<Option<(i64, i64)>> {
    conn.query_row(
        "SELECT id, at FROM feed_reading WHERE source = ?1 AND outcome != 'failed'
         ORDER BY id DESC LIMIT 1",
        [source],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
}

/// Why the feed's latest reading failed, when it did.
pub fn last_failure(conn: &Connection, source: &str) -> rusqlite::Result<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT reason FROM feed_reading WHERE source = ?1 AND outcome = 'failed'
               AND id = (SELECT MAX(id) FROM feed_reading WHERE source = ?1)",
            [source],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten())
}

/// The lock a full run holds on the feeds' folder from its first step, before its downloads,
/// until it ends, so that two runs never write the same partial download. It is not the run
/// lock: a download, which can take minutes, holds up no watcher's reading and no `immunity
/// status`. Only a full run takes it, so whoever holds the run lock meanwhile is never another
/// full run. `None` when another run holds it.
pub fn lock_fetch(home: &Path) -> std::io::Result<Option<std::fs::File>> {
    let dir = home.join(FOLDER);
    std::fs::create_dir_all(&dir)?;
    crate::store::lock_waiting(
        std::fs::File::options()
            .create(true)
            .append(true)
            .open(dir.join("fetch.lock"))?,
    )
}

/// The lock a full run holds on a file named by its run id, taken under `lock_fetch` before its
/// start is written and held until it ends, so that a status says a check is running only of the
/// latest start in the store's journal (`check_in_progress`): a check killed before is never taken
/// for the one waiting to write its start, nor a check of another store in the same folder for
/// this store's. Every other such file is of a run that has ended, held by none, and is removed;
/// one that cannot be is left, and says nothing.
pub fn lock_check(home: &Path, run_id: &str) -> std::io::Result<Check> {
    for entry in std::fs::read_dir(home.join(FOLDER))? {
        let path = entry?.path();
        if path
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with("check-"))
        {
            let _ = std::fs::remove_file(path);
        }
    }
    let file = std::fs::File::create(check_lock(home, run_id))?;
    file.lock()?;
    Ok(Check {
        file,
        current: None,
        holds_store: false,
    })
}

const STORE_HELD: &str = "store_held";
const STORE_FREE: &str = "store_free";

/// A full run's lock on its file (`lock_check`), held while this lives, and what the run noted
/// last in the file: its stage, when it entered it, and whether it holds the store now.
pub struct Check {
    file: std::fs::File,
    current: Option<(CheckStage, i64)>,
    holds_store: bool,
}

impl Check {
    /// Releases a fixture's lock immediately, even when a child inherits its file descriptor.
    #[cfg(test)]
    pub(crate) fn release_for_test(self) {
        self.file.unlock().unwrap();
    }

    /// Notes that the run entered `stage` at `at`, keeping whether it holds the store.
    pub fn stage(&mut self, stage: CheckStage, at: i64) {
        crate::progress::mark(crate::progress::Place::Step);
        let prev = self.current.map_or(0, |(s, _)| s as i32);
        debug_assert_eq!(stage as i32, prev + 1, "a check notes its stages in order");
        self.current = Some((stage, at));
        self.write(stage, at);
    }

    /// Notes that the run now holds the run lock on the store, until this lock drops.
    pub fn hold_store(&mut self) {
        self.holds_store = true;
        if let Some((stage, at)) = self.current {
            self.write(stage, at);
        }
    }

    /// Writes `<at>\n<stage>\nstore_held|store_free`. Empties the file first so a reader meanwhile
    /// or after a failed write finds no note rather than an earlier one or a mix of two.
    fn write(&self, stage: CheckStage, at: i64) {
        let held = if self.holds_store {
            STORE_HELD
        } else {
            STORE_FREE
        };
        let text = format!("{at}\n{}\n{held}", stage.as_str_name());
        let _ = self.file.set_len(0).and_then(|()| {
            std::os::unix::fs::FileExt::write_all_at(&self.file, text.as_bytes(), 0)
        });
    }
}

/// The stage `run_id` noted last in its file, and when it entered it, read as data. With
/// `unlocked`, the file is read only while no process holds its lock.
pub fn check_stage(home: &Path, run_id: &str, unlocked: bool) -> Option<(CheckStage, i64)> {
    read_note(home, run_id, unlocked).map(|(stage, at, _)| (stage, at))
}

/// Whether `run_id` is running and its note says it holds the store now. A note written by an
/// older build without that mark is read by its rule (every stage after `Downloading`); a missing
/// or unreadable note says it does not hold the store.
pub fn check_holds_store(home: &Path, run_id: &str) -> bool {
    check_in_progress(home, run_id).unwrap_or(false)
        && read_note(home, run_id, false).is_some_and(|(_, _, holds)| holds)
}

fn read_note(home: &Path, run_id: &str, unlocked: bool) -> Option<(CheckStage, i64, bool)> {
    // The longest text written is under 64 bytes, so a file of megabytes is never read whole.
    let (file, _) =
        crate::open::open(&check_lock(home, run_id), crate::open::Reach::Own, 64).ok()?;
    if unlocked && file.try_lock_shared().is_err() {
        return None;
    }
    let text = String::from_utf8(crate::open::bounded(file, 64).ok()?).ok()?;
    let mut lines = text.split('\n');
    let at: i64 = lines.next()?.parse().ok()?;
    let stage =
        CheckStage::from_str_name(lines.next()?).filter(|s| *s != CheckStage::Unspecified)?;
    let holds = match (lines.next(), lines.next()) {
        (Some(STORE_HELD), None) => true,
        (Some(STORE_FREE), None) => false,
        // A note written by an older build carries no third line: read by its rule.
        (None, None) => stage != CheckStage::Downloading,
        _ => return None,
    };
    Some((stage, at, holds))
}

fn check_lock(home: &Path, run_id: &str) -> PathBuf {
    home.join(FOLDER).join(format!("check-{run_id}.lock"))
}

/// Whether the full run that started as `run_id` on the store in `home` is under way. The
/// kernel's lock goes with the process however it ends, so a run killed part way is not.
pub fn check_in_progress(home: &Path, run_id: &str) -> std::io::Result<bool> {
    crate::store::held(&check_lock(home, run_id))
}

/// Asks for a feed, or takes the archive given instead. Run before the run lock is taken, with
/// the store open only to read, or with no store yet: what it needs of the store, the ETag
/// and when the feed was last read, is read first, and the download touches nothing in it.
pub fn get(
    conn: Option<&Connection>,
    feed: &Feed,
    input: Option<&Path>,
    curl: &Path,
    home: &Path,
    now: i64,
) -> rusqlite::Result<Got> {
    if let Some(path) = input {
        return Ok(Got::Archive {
            path: path.to_path_buf(),
            etag: None,
            downloaded_at: None,
            prepared: None,
        });
    }
    if feed.every > 0
        && let Some(conn) = conn
        && let Some((_, at)) = last_good_at(conn, feed.source)?
        && crate::store::age(at, now).is_some_and(|age| age <= feed.every)
    {
        return Ok(Got::NotDue);
    }
    // The ETag of the archive held: the one last read, or the one that failed, while it is
    // still there to be read again.
    let etag = match conn {
        Some(conn) => last_etag(conn, feed.source)?,
        None => None,
    }
    .filter(|(_, failed)| !failed || home.join(kept_failed(feed)).is_file())
    .map(|(etag, _)| etag);
    let dir = home.join(FOLDER);
    if let Err(e) = std::fs::create_dir_all(&dir) {
        return Ok(Got::Failed(format!("cannot make {}: {e}", dir.display())));
    }
    let part = dir.join(format!("{}.zip.part", feed.source));
    let _ = std::fs::remove_file(&part);
    let got = download(feed, curl, &dir, &part, etag.as_deref(), now)
        .unwrap_or_else(|e| Got::Failed(format!("cannot update {}: {e}", dir.display())));
    if !matches!(got, Got::Archive { .. }) {
        let _ = std::fs::remove_file(&part);
    }
    Ok(got)
}

fn download(
    feed: &Feed,
    curl: &Path,
    dir: &Path,
    part: &Path,
    etag: Option<&str>,
    now: i64,
) -> std::io::Result<Got> {
    let prefix = format!("{}.", feed.source);
    let mut resume = None;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(saved) = name
            .to_str()
            .and_then(|n| n.strip_prefix(&prefix)?.strip_suffix(".zip.part"))
        else {
            continue;
        };
        let meta = entry.metadata()?;
        if resume.is_none()
            && let Some((number, begun)) = saved.split_once('.')
            && number.parse::<u64>().is_ok()
            && let Ok(begun) = begun.parse::<i64>()
            && begun >= 0
            && crate::store::age(begun, now).is_some_and(|age| age <= feed.current_for)
            && meta.is_file()
            && (1..feed.cap).contains(&meta.len())
        {
            resume = Some((entry.path(), number.to_owned(), begun, meta.len()));
        } else {
            std::fs::remove_file(entry.path())?;
        }
    }
    let (path, url, size, begun, asked) = match &resume {
        Some((path, number, begun, size)) => {
            let url = format!("{}?generation={number}", feed.url);
            (path.as_path(), url, *size, *begun, None)
        }
        None => (part, feed.url.to_owned(), 0, now, etag),
    };
    let extra = " %header{x-goog-generation}";
    let cap = feed.cap - size;
    let mut args = threats::curl_args(&url, cap, feed.max_time, Some(path), asked, extra);
    if size > 0 {
        args.splice(1..1, ["--continue-at".to_string(), size.to_string()]);
    }
    // Grace past curl's own `--max-time` (`feed.max_time`: 120 s to 900 s) so curl exits 28
    // on a slow server while a wedged curl is stopped. Stdout is `/dev/null` (body goes to
    // `--output <part>`); stderr is capped at `SAID_CAP` (64 KiB). Never run by the watcher.
    const CURL_GRACE_SECS: u64 = 15;
    let limit = Duration::from_secs(u64::from(feed.max_time) + CURL_GRACE_SECS);
    let out = match Run::new(curl, limit).args(args).stderr(SAID_CAP).output() {
        Ok(out) => out,
        Err(e) => return Ok(Got::Failed(threats::curl_failed(curl, e))),
    };
    let said = String::from_utf8_lossy(&out.stderr);
    let line = said.lines().next_back().unwrap_or("000");
    let (code, headers) = line.split_once(' ').unwrap_or((line, ""));
    let (sent, number) = headers.rsplit_once(' ').unwrap_or((headers, ""));
    let expected = match &resume {
        Some((_, want, ..)) => code == "206" && number == want,
        None => code == "200",
    };
    if resume.is_some() && !expected && code != "000" {
        std::fs::remove_file(path)?;
        if code == "404" {
            return download(feed, curl, dir, part, etag, now);
        }
    } else if resume.is_none()
        && !out.status.success()
        && expected
        && number.parse::<u64>().is_ok()
        && part.exists()
    {
        let saved = dir.join(format!("{prefix}{number}.{now}.zip.part"));
        std::fs::rename(part, saved)?;
    }
    Ok(if !out.status.success() {
        Got::Failed(threats::curl_error(out.status, &said))
    } else if expected {
        Got::Archive {
            path: path.to_path_buf(),
            etag: threats::valid_etag(sent),
            downloaded_at: Some(begun),
            prepared: None,
        }
    } else if code == "304" && asked.is_some() {
        Got::Unchanged
    } else {
        Got::Failed(format!("the server answered HTTP {code}"))
    })
}

/// What reading a feed changed in the advisories it holds. The first reading is a baseline.
#[derive(Default, Debug, PartialEq)]
pub struct Counts {
    pub first: bool,
    pub records: usize,
    /// Not held before, or held as gone.
    pub new: usize,
    /// Held, and its `modified` is not what it was.
    pub changed: usize,
    /// Of those changed, the ones withdrawn in this reading.
    pub withdrawn: usize,
    /// Held, and not in the archive any more.
    pub gone: usize,
}

/// One reading as `feed_reading` keeps it.
#[derive(Default)]
pub struct Reading {
    pub outcome: &'static str,
    pub reason: Option<String>,
    pub etag: Option<String>,
    pub sha256: Option<String>,
    pub raw_path: Option<String>,
    pub entries: Option<usize>,
}

fn put_reading(
    tx: &Transaction,
    source: &str,
    run_id: &str,
    at: i64,
    r: &Reading,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO feed_reading (source, run_id, at, outcome, reason, etag, sha256,
                                   raw_path, entries)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            source,
            run_id,
            at,
            r.outcome,
            r.reason,
            r.etag,
            r.sha256,
            r.raw_path,
            r.entries.map(|n| n as i64)
        ],
    )?;
    Ok(())
}

/// The latest reading of a feed that read it or found it unchanged.
fn last_good(tx: &Transaction, source: &str) -> rusqlite::Result<Option<Reading>> {
    tx.query_row(
        "SELECT sha256, raw_path, entries FROM feed_reading
         WHERE source = ?1 AND outcome != 'failed' ORDER BY id DESC LIMIT 1",
        [source],
        |r| {
            Ok(Reading {
                sha256: r.get(0)?,
                raw_path: r.get(1)?,
                entries: r.get::<_, Option<i64>>(2)?.map(|n| n as usize),
                ..Reading::default()
            })
        },
    )
    .optional()
}

/// The latest reading that brought an archive with an ETag, its outcome and its reason.
fn last_with_etag(tx: &Transaction, source: &str) -> rusqlite::Result<Option<(String, String)>> {
    tx.query_row(
        "SELECT outcome, COALESCE(reason, '') FROM feed_reading
         WHERE source = ?1 AND etag IS NOT NULL ORDER BY id DESC LIMIT 1",
        [source],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
}

/// What the store holds of a feed now: records present, and of them malicious and withdrawn.
pub fn held(conn: &Connection, source: &str) -> rusqlite::Result<(usize, usize, usize)> {
    conn.query_row(
        "SELECT COUNT(*),
                COALESCE(SUM(kind = 'malicious' AND withdrawn IS NULL), 0),
                COALESCE(SUM(withdrawn IS NOT NULL), 0)
         FROM advisory WHERE source = ?1 AND gone_at IS NULL",
        [source],
        |r| {
            Ok((
                r.get::<_, i64>(0)? as usize,
                r.get::<_, i64>(1)? as usize,
                r.get::<_, i64>(2)? as usize,
            ))
        },
    )
}

/// Prepares each downloaded feed whose data the store already holds, before the run lock is
/// taken. Any preparation failure or exceeding `budget` drops that feed's preparation.
pub fn prepare_all(
    feeds: &mut [Got],
    store_path: &Path,
    home: &Path,
    budget: usize,
    #[cfg(debug_assertions)] gate: Option<&crate::gate::Gate>,
) -> Result<(), String> {
    let mut remaining = budget;
    #[cfg(debug_assertions)]
    let mut waited = false;
    for (feed, got) in FEEDS.iter().zip(feeds) {
        crate::progress::mark(crate::progress::Place::Step);
        let Got::Archive {
            path,
            downloaded_at: Some(_),
            prepared,
            ..
        } = got
        else {
            continue;
        };
        let Some((id, sha, held)) = crate::store::read(store_path, |conn| {
            let Some((id, sha)) = conn
                .query_row(
                    "SELECT id, sha256 FROM feed_reading
                     WHERE source = ?1 AND outcome != 'failed' ORDER BY id DESC LIMIT 1",
                    [feed.source],
                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?)),
                )
                .optional()?
            else {
                return Ok(None);
            };
            let held = load_held(conn, feed.source)?;
            Ok((!held.is_empty()).then_some((id, sha, held)))
        })
        .ok()
        .flatten() else {
            continue;
        };
        #[cfg(debug_assertions)]
        if let Some(gate) = gate {
            if !waited {
                waited = true;
                gate.wait("before-feeds-prepare")?;
            }
            gate.note_gather(feed.source);
        }
        *prepared = prepare_one(feed, path, home, (id, sha.as_deref()), held, &mut remaining);
    }
    Ok(())
}

fn prepare_one(
    feed: &Feed,
    archive: &Path,
    home: &Path,
    last_good: (i64, Option<&str>),
    mut held: HashMap<String, Held>,
    budget: &mut usize,
) -> Option<Prepared> {
    let (last_good_id, last_good_sha) = last_good;
    let sha = archive_sha(archive, feed.cap).ok()?;
    if last_good_sha == Some(sha.as_str()) {
        return Some(Prepared {
            last_good_id,
            sha256: sha,
            counts: None,
            writes: Vec::new(),
            gone: Vec::new(),
            lines_part: None,
        });
    }
    let (mut writes, mut gone, mut kept_bytes, limit) = (Vec::new(), Vec::new(), 0usize, *budget);
    let (mut counts, buf, spans) = scan_archive(
        feed,
        archive,
        (STREAM_CAP, RECORD_CAP),
        &mut held,
        |record, was_held, add| {
            if kept_bytes.saturating_add(add) > limit {
                return Err(Stop::Feed(String::new()));
            }
            kept_bytes += add;
            writes.push((record, was_held));
            Ok(())
        },
    )
    .ok()?;
    for (id, _) in held.iter().filter(|(_, h)| !h.gone && !h.seen) {
        let add = id.len();
        if kept_bytes.saturating_add(add) > limit {
            return None;
        }
        kept_bytes += add;
        gone.push(id.clone());
        counts.gone += 1;
    }
    drop(held);
    let part = write_lines_part(home, feed, &buf, &spans).ok()?;
    *budget -= kept_bytes;
    Some(Prepared {
        last_good_id,
        sha256: sha,
        counts: Some(counts),
        writes,
        gone,
        lines_part: Some(part),
    })
}

fn write_lines_part(
    home: &Path,
    feed: &Feed,
    buf: &[u8],
    spans: &[(usize, usize)],
) -> std::io::Result<PathBuf> {
    let part = home.join(kept_lines(feed)).with_extension("txt.part");
    std::fs::File::create(&part)
        .and_then(|file| {
            let mut out = std::io::BufWriter::new(file);
            for &(start, end) in spans {
                out.write_all(&buf[start..end])?;
            }
            out.flush()
        })
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&part);
        })?;
    Ok(part)
}

fn finish_read(
    tx: &Transaction,
    run_id: &str,
    at: i64,
    feed: &Feed,
    etag: Option<String>,
    sha: String,
    counts: &Counts,
) -> rusqlite::Result<()> {
    let text = json!({
        "first": counts.first, "records": counts.records, "new": counts.new,
        "changed": counts.changed, "withdrawn": counts.withdrawn, "gone": counts.gone,
    });
    tx.execute(
        "INSERT INTO journal (at, run_id, entry, reader, text)
         VALUES (?1, ?2, 'advisories_read', ?3, ?4)",
        params![at, run_id, feed.source, text.to_string()],
    )?;
    put_reading(
        tx,
        feed.source,
        run_id,
        at,
        &Reading {
            outcome: "read",
            etag,
            sha256: Some(sha),
            raw_path: Some(kept(feed)),
            entries: Some(counts.records),
            ..Reading::default()
        },
    )
}

/// Records what was got for a feed, in the run's transaction. A reading that failed changes
/// no advisory. An archive read whole is kept, with its lines (see `kept`).
pub fn record(
    tx: &Transaction,
    run_id: &str,
    at: i64,
    home: &Path,
    feed: &Feed,
    got: Got,
    #[cfg(debug_assertions)] gate: Option<&crate::gate::Gate>,
) -> Result<(), Box<dyn std::error::Error>> {
    let at = match got {
        Got::Archive { downloaded_at, .. } => downloaded_at.unwrap_or(at),
        _ => at,
    };
    let put = |r: Reading| put_reading(tx, feed.source, run_id, at, &r);
    let unchanged = |etag, before| -> rusqlite::Result<()> {
        put(Reading {
            outcome: "unchanged",
            etag,
            entries: Some(held(tx, feed.source)?.0),
            ..before
        })
    };
    let failed = |reason: String| Reading {
        outcome: "failed",
        reason: Some(reason),
        ..Reading::default()
    };
    let (path, etag, downloaded, prepared) = match got {
        Got::NotDue => return Ok(()),
        Got::Failed(reason) => {
            put(failed(reason))?;
            return Ok(());
        }
        Got::Unchanged => match last_with_etag(tx, feed.source)? {
            // The archive that failed has not changed: it is read again, never taken as good.
            Some((outcome, _)) if outcome == "failed" => (
                home.join(kept_failed(feed)),
                last_etag(tx, feed.source)?.map(|(e, _)| e),
                false,
                None,
            ),
            _ => {
                unchanged(
                    last_etag(tx, feed.source)?.map(|(e, _)| e),
                    last_good(tx, feed.source)?.unwrap_or_default(),
                )?;
                return Ok(());
            }
        },
        Got::Archive {
            path,
            etag,
            downloaded_at,
            prepared,
        } => (path, etag, downloaded_at.is_some(), prepared),
    };
    let failed_path = home.join(kept_failed(feed));
    if let Some(mut prepared) = prepared {
        if last_good_at(tx, feed.source)?.map(|(id, _)| id) == Some(prepared.last_good_id) {
            let Some(counts) = prepared.counts.take() else {
                let _ = std::fs::remove_file(&path);
                unchanged(etag, last_good(tx, feed.source)?.unwrap_or_default())?;
                return Ok(());
            };
            let mut writer = Writer::new(tx)?;
            for (record, was_held) in &prepared.writes {
                put_advisory(&mut writer, run_id, at, feed, record, *was_held)?;
            }
            drop(writer);
            if !prepared.gone.is_empty() {
                let mut mark = tx.prepare(
                    "UPDATE advisory SET gone_at = ?1, gone_run = ?2 WHERE source = ?3 AND id = ?4",
                )?;
                for id in &prepared.gone {
                    mark.execute(params![at, run_id, feed.source, id])?;
                }
            }
            std::fs::rename(&path, home.join(kept(feed)))?;
            let _ = std::fs::remove_file(&failed_path);
            if let Some(part) = prepared.lines_part.as_deref() {
                std::fs::rename(part, home.join(kept_lines(feed)))?;
            }
            finish_read(tx, run_id, at, feed, etag, prepared.sha256.clone(), &counts)?;
            return Ok(());
        }
        drop(prepared);
    }
    let reread = path == failed_path;
    let sha = match archive_sha(&path, feed.cap) {
        Ok(sha) => sha,
        Err(reason) => {
            if downloaded {
                let _ = std::fs::remove_file(&path);
            }
            put(Reading {
                etag: None,
                ..failed(reason)
            })?;
            return Ok(());
        }
    };
    // The same bytes as the archive last read: nothing to read again.
    if let Some(before) = last_good(tx, feed.source)?
        && before.sha256.as_deref() == Some(sha.as_str())
    {
        if downloaded {
            let _ = std::fs::remove_file(&path);
        }
        unchanged(etag, before)?;
        return Ok(());
    }
    #[cfg(debug_assertions)]
    if let Some(gate) = gate {
        gate.note_under_lock(feed.source);
    }
    match ingest(tx, run_id, at, feed, &path, STREAM_CAP, RECORD_CAP)? {
        Err(reason) => {
            // Kept for a look, and for the next conditional request.
            let raw_path = if downloaded || reread {
                if !reread {
                    std::fs::rename(&path, &failed_path)?;
                }
                Some(kept_failed(feed))
            } else {
                None
            };
            put(Reading {
                outcome: "failed",
                reason: Some(reason),
                etag: etag.filter(|_| raw_path.is_some()),
                sha256: Some(sha),
                raw_path,
                entries: None,
            })?;
            Ok(())
        }
        Ok((counts, buf, spans)) => {
            let keep = home.join(kept(feed));
            if downloaded || reread {
                std::fs::rename(&path, &keep)?;
            } else {
                std::fs::create_dir_all(home.join(FOLDER))?;
                std::fs::copy(&path, &keep)?;
            }
            let _ = std::fs::remove_file(&failed_path);
            // What was read, one line per record, in place of the one before.
            let part = write_lines_part(home, feed, &buf, &spans)?;
            std::fs::rename(&part, home.join(kept_lines(feed)))?;
            finish_read(tx, run_id, at, feed, etag, sha, &counts)?;
            Ok(())
        }
    }
}

/// The SHA-256 of the archive, if it is a zip archive under the cap. Read in pieces, so that
/// the archive is never held in memory.
fn archive_sha(path: &Path, cap: u64) -> Result<String, String> {
    let cannot = |e: &dyn std::fmt::Display| format!("cannot read {}: {e}", path.display());
    let mut file = match crate::open::open(path, crate::open::Reach::Given, cap) {
        Err(crate::open::Refused::Over(_)) => return Err(larger(cap)),
        Err(refused) => return Err(cannot(&refused)),
        Ok((file, _)) => file.take(cap + 1),
    };
    let mut hasher = sha256::Hasher::new();
    let mut piece = vec![0u8; 1024 * 1024];
    let (mut total, mut head) = (0u64, Vec::<u8>::with_capacity(4));
    loop {
        let n = match file.read(&mut piece) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(cannot(&e)),
        };
        let want = 4 - head.len();
        head.extend(piece[..n].iter().take(want));
        hasher.update(&piece[..n]);
        total += n as u64;
    }
    if total > cap {
        return Err(larger(cap));
    }
    if head != b"PK\x03\x04" {
        return Err("not a zip archive".to_string());
    }
    Ok(hasher.hex())
}

fn larger(cap: u64) -> String {
    format!("the archive is larger than the cap of {cap} bytes")
}

/// Why a reading stopped: the feed, named for a person, or the store.
pub enum Stop {
    Feed(String),
    Store(rusqlite::Error),
}

impl From<rusqlite::Error> for Stop {
    fn from(e: rusqlite::Error) -> Stop {
        Stop::Store(e)
    }
}

impl From<String> for Stop {
    fn from(reason: String) -> Stop {
        Stop::Feed(reason)
    }
}

/// Reads every record of an archive into the advisories, inside a savepoint of the run's
/// transaction, so that a reading that fails halfway writes nothing. Returns what it changed
/// and the lines of what it read; a reason when the feed failed.
type Ingested = (Counts, Vec<u8>, Vec<(usize, usize)>);

fn ingest(
    tx: &Transaction,
    run_id: &str,
    at: i64,
    feed: &Feed,
    archive: &Path,
    stream_cap: u64,
    record_cap: usize,
) -> rusqlite::Result<Result<Ingested, String>> {
    tx.execute_batch("SAVEPOINT advisories")?;
    let done = write_all(tx, run_id, at, feed, archive, stream_cap, record_cap);
    match done {
        Ok(ok) => {
            tx.execute_batch("RELEASE advisories")?;
            Ok(Ok(ok))
        }
        Err(stop) => {
            tx.execute_batch("ROLLBACK TO advisories; RELEASE advisories")?;
            match stop {
                Stop::Feed(reason) => Ok(Err(reason)),
                Stop::Store(e) => Err(e),
            }
        }
    }
}

/// What the store held of one advisory before this reading.
struct Held {
    modified: String,
    withdrawn: bool,
    gone: bool,
    seen: bool,
}

fn load_held(conn: &Connection, source: &str) -> rusqlite::Result<HashMap<String, Held>> {
    conn.prepare(
        "SELECT id, modified, withdrawn IS NOT NULL, gone_at IS NOT NULL FROM advisory
         WHERE source = ?1",
    )?
    .query_map([source], |r| {
        Ok((
            r.get(0)?,
            Held {
                modified: r.get(1)?,
                withdrawn: r.get(2)?,
                gone: r.get(3)?,
                seen: false,
            },
        ))
    })?
    .collect()
}

fn scan_archive(
    feed: &Feed,
    archive: &Path,
    (stream_cap, record_cap): (u64, usize),
    held: &mut HashMap<String, Held>,
    mut on_write: impl FnMut(Record, bool, usize) -> Result<(), Stop>,
) -> Result<Ingested, Stop> {
    let mut counts = Counts {
        first: held.is_empty(),
        ..Counts::default()
    };
    let mut buf = Vec::new();
    let mut spans = Vec::with_capacity(held.len());
    let mut left_out = 0;
    counts.records = each_record(archive, stream_cap, record_cap, |text, mut record| {
        if feed.ecosystem == "Go" && only_go_itself(&mut record) {
            left_out += 1;
            return Ok(());
        }
        let start = buf.len();
        let _ = writeln!(
            &mut buf,
            "{}\t{}\t{}",
            record.id,
            record.modified,
            sha256::hex(text)
        );
        spans.push((start, buf.len()));
        let before = held.get_mut(&record.id).map(|h| {
            h.seen = true;
            &*h
        });
        let write = match before {
            None => {
                counts.new += 1;
                true
            }
            Some(h) if h.gone => {
                counts.new += 1;
                true
            }
            Some(h) if h.modified != record.modified => {
                if !h.withdrawn && record.withdrawn.is_some() {
                    counts.withdrawn += 1;
                }
                counts.changed += 1;
                true
            }
            Some(_) => false,
        };
        if write {
            on_write(record, before.is_some(), text.len())?;
        }
        Ok(())
    })?;
    counts.records -= left_out;
    if counts.first {
        // The first reading is the baseline: nothing in it is news.
        counts.new = 0;
    }
    spans.sort_unstable_by(|&(a0, a1), &(b0, b1)| buf[a0..a1].cmp(&buf[b0..b1]));
    Ok((counts, buf, spans))
}

fn write_all(
    tx: &Transaction,
    run_id: &str,
    at: i64,
    feed: &Feed,
    archive: &Path,
    stream_cap: u64,
    record_cap: usize,
) -> Result<Ingested, Stop> {
    let mut held = load_held(tx, feed.source)?;
    let mut writer = Writer::new(tx)?;
    let (mut counts, buf, spans) = scan_archive(
        feed,
        archive,
        (stream_cap, record_cap),
        &mut held,
        |record, was_held, _| {
            Ok(put_advisory(
                &mut writer,
                run_id,
                at,
                feed,
                &record,
                was_held,
            )?)
        },
    )?;
    let mut gone = tx
        .prepare("UPDATE advisory SET gone_at = ?1, gone_run = ?2 WHERE source = ?3 AND id = ?4")?;
    for (id, _) in held.iter().filter(|(_, h)| !h.gone && !h.seen) {
        gone.execute(params![at, run_id, feed.source, id])?;
        counts.gone += 1;
    }
    Ok((counts, buf, spans))
}

/// The statements that write advisories, prepared once for a reading.
struct Writer<'a> {
    upsert: rusqlite::Statement<'a>,
    delete: rusqlite::Statement<'a>,
    insert: rusqlite::Statement<'a>,
}

impl<'a> Writer<'a> {
    fn new(tx: &'a Transaction) -> rusqlite::Result<Writer<'a>> {
        Ok(Writer {
            upsert: tx.prepare(UPSERT)?,
            delete: tx
                .prepare("DELETE FROM advisory_affects WHERE source = ?1 AND advisory = ?2")?,
            insert: tx.prepare(
                "INSERT INTO advisory_affects (source, advisory, ecosystem, name, normalized,
                                               ranges, versions, informational)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?,
        })
    }
}

const UPSERT: &str =
    "INSERT INTO advisory (source, id, modified, withdrawn, kind, summary, severity, cvss,
                               aliases, cwe_ids, first_run, first_seen_at, written_run,
                               written_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?11, ?12)
         ON CONFLICT (source, id) DO UPDATE SET
             modified = excluded.modified, withdrawn = excluded.withdrawn,
             kind = excluded.kind, summary = excluded.summary, severity = excluded.severity,
             cvss = excluded.cvss, aliases = excluded.aliases, cwe_ids = excluded.cwe_ids,
             written_run = excluded.written_run,
             written_at = excluded.written_at, gone_at = NULL, gone_run = NULL";

/// Writes one advisory as the record gives it now, and replaces what it affects.
fn put_advisory(
    w: &mut Writer,
    run_id: &str,
    at: i64,
    feed: &Feed,
    r: &Record,
    held: bool,
) -> rusqlite::Result<()> {
    let cvss: Vec<Value> = r
        .severity
        .iter()
        .map(|(kind, score)| json!({ "type": kind, "score": score }))
        .collect();
    w.upsert.execute(params![
        feed.source,
        r.id,
        r.modified,
        r.withdrawn,
        r.kind(),
        r.summary,
        r.label,
        Value::from(cvss).to_string(),
        json!(r.aliases).to_string(),
        json!(r.cwe_ids).to_string(),
        run_id,
        at
    ])?;
    if held {
        w.delete.execute(params![feed.source, r.id])?;
    }
    // Only the feed's own ecosystem: a record that also affects another is in that
    // ecosystem's feed too, and is answered from there.
    for a in r.affected.iter().filter(|a| a.ecosystem == feed.ecosystem) {
        let ranges: Vec<Value> = a
            .ranges
            .iter()
            .map(|range| {
                let events: Vec<Value> = range
                    .events
                    .iter()
                    .map(|(event, version)| json!({ *event: version }))
                    .collect();
                let mut v = json!({ "type": range.kind, "events": events });
                if let Some(repo) = &range.repo {
                    v["repo"] = json!(repo);
                }
                v
            })
            .collect();
        w.insert.execute(params![
            feed.source,
            r.id,
            a.ecosystem,
            a.name,
            normalized(feed.ecosystem, &a.name),
            Value::from(ranges).to_string(),
            json!(a.versions).to_string(),
            a.informational
        ])?;
    }
    Ok(())
}

/// The name a lockfile's name is compared with: crates.io compares names without case and
/// with `_` as `-`, as Cargo does; PyPI by the rule of "Names and normalization" (PEP 503),
/// `lockfiles::pypi_normalized`; npm and Go compare them exactly.
pub fn normalized(ecosystem: &str, name: &str) -> String {
    match ecosystem {
        "crates.io" => name.to_ascii_lowercase().replace('_', "-"),
        "PyPI" => crate::lockfiles::pypi_normalized(name),
        _ => name.to_string(),
    }
}

// ---- Unpacking and checking an archive. ----

/// bsdtar with an empty environment, so that nothing such as `TAR_READER_OPTIONS` changes how
/// it reads, and nothing to read on stdin.
fn bsdtar(args: &[&str], archive: &Path, limit: Duration) -> Run {
    let mut run = Run::new(BSDTAR, limit);
    run.env_clear()
        .args(args)
        .arg("-f")
        .arg(archive)
        .stderr(SAID_CAP);
    run
}

/// That bsdtar finished cleanly: exit 0 and nothing said. A warning is a failure too.
fn finished(status: ExitStatus, said: &[u8]) -> Result<(), String> {
    let first = String::from_utf8_lossy(said);
    let first = first.lines().map(str::trim).find(|l| !l.is_empty());
    match (status.success(), first) {
        (true, None) => Ok(()),
        (_, Some(line)) => Err(format!("bsdtar said: {}", cut(line))),
        (false, None) => Err(format!("bsdtar failed, {status}")),
    }
}

fn bsdtar_failed(err: Failed) -> String {
    match err {
        Failed::Start(e) => format!("cannot run {BSDTAR}: {e}"),
        Failed::TimedOut {
            limit,
            output_held_open: false,
        } => format!("bsdtar did not finish in {} seconds", limit.as_secs()),
        Failed::TimedOut { .. } | Failed::Signaled(_) => format!("bsdtar {err}"),
        Failed::Over { stream, cap } => {
            let what = match stream {
                Stream::Stdout => "the archive's listing",
                Stream::Stderr => "bsdtar's error output",
            };
            format!("{what} is larger than the cap of {cap} bytes")
        }
        Failed::Io(e) => format!("bsdtar did not finish: {e}"),
    }
}

/// Text from the feed or a tool, cut to a length that fits a reason.
fn cut(text: &str) -> String {
    const MOST: usize = 120;
    if text.chars().count() <= MOST {
        return text.to_string();
    }
    let mut s: String = text.chars().take(MOST - 1).collect();
    s.push('…');
    s
}

/// An id as the OSV schema allows it: `^[a-zA-Z0-9:_.-]+$`.
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b":_.-".contains(&b))
}

/// The archive's own listing, under `LISTING_CAP` bytes.
fn listing(archive: &Path) -> Result<Vec<u8>, String> {
    // Reading the central directory of a local zip up to 512 MiB takes seconds; 30 s covers a
    // busy disk inside the 240 s check-reader budget. Stdout is capped at `LISTING_CAP` (64 MiB),
    // stderr at `SAID_CAP` (64 KiB). Never run by the watcher.
    const LISTING_LIMIT: Duration = Duration::from_secs(30);
    let out = bsdtar(&["-t"], archive, LISTING_LIMIT)
        .stdout(LISTING_CAP)
        .output()
        .map_err(bsdtar_failed)?;
    finished(out.status, &out.stderr)?;
    Ok(out.stdout)
}

/// Calls `each` with every record of the archive, its text and its parsed form, one record in
/// memory at a time, and returns how many there were. The archive's own listing must name
/// exactly the records it holds, one entry each: no record is added, lost, doubled or merged
/// unnoticed. Unpacked to stdout only, under `stream_cap` bytes in all and `record_cap` each.
pub fn each_record(
    archive: &Path,
    stream_cap: u64,
    record_cap: usize,
    mut each: impl FnMut(&[u8], Record) -> Result<(), Stop>,
) -> Result<usize, Stop> {
    let raw = listing(archive)?;
    let text = String::from_utf8_lossy(&raw);
    let mut ids: HashMap<&str, bool> = HashMap::new();
    for name in text.split_terminator('\n') {
        let Some(id) = name.strip_suffix(".json").filter(|id| valid_id(id)) else {
            return Err(Stop::Feed(format!(
                "an entry of the archive is not a record: {}",
                cut(name)
            )));
        };
        if ids.insert(id, false).is_some() {
            return Err(Stop::Feed(format!(
                "the archive holds {id}.json more than once"
            )));
        }
    }
    if ids.is_empty() {
        return Err(Stop::Feed("the archive holds no records".to_string()));
    }
    // Per-wait limit on `bsdtar -x` delivering the next byte (consumer JSON parsing and SQLite
    // writes between reads are not counted). Total work is bounded by `stream_cap` (1 GiB,
    // 391 MB for npm in 2026) and `record_cap` (4 MiB); stderr by `SAID_CAP` (64 KiB). Never run
    // by the watcher.
    const EXTRACT_LIMIT: Duration = Duration::from_secs(120);
    let streamed = bsdtar(&["-x", "-O"], archive, EXTRACT_LIMIT)
        .stream(|stdout| {
            let mut seen = 0usize;
            stream(stdout, stream_cap, record_cap, |text, value| {
                let r = parse(&value).map_err(Stop::Feed)?;
                let Some(hit) = ids.get_mut(r.id.as_str()) else {
                    return Err(format!("record {} is not the record its entry names", r.id).into());
                };
                if std::mem::replace(hit, true) {
                    return Err(format!("record {} is in the archive more than once", r.id).into());
                }
                seen += 1;
                each(text, r)
            })?;
            Ok(seen)
        })
        .map_err(|e| match e {
            StreamFailed::Tool(f) => Stop::Feed(bsdtar_failed(f)),
            StreamFailed::Consumer(stop) => stop,
        })?;
    let seen = streamed.value;
    finished(streamed.status, &streamed.stderr)?;
    let missing = ids.len() - seen;
    if missing > 0 {
        return Err(Stop::Feed(format!(
            "{missing} of the archive's {} entries hold no record",
            ids.len()
        )));
    }
    Ok(seen)
}

/// Splits a stream of JSON values written one after another into values, one at a time, each
/// with its own text. Records are self-delimiting objects, so no separator is needed between
/// them. What is buffered never holds more than one record and one chunk.
fn stream(
    mut from: impl Read,
    stream_cap: u64,
    record_cap: usize,
    mut each: impl FnMut(&[u8], Value) -> Result<(), Stop>,
) -> Result<(), Stop> {
    const CHUNK: usize = 256 * 1024;
    let too_large = || format!("a record is larger than the cap of {record_cap} bytes");
    let mut buf: Vec<u8> = Vec::with_capacity(CHUNK * 2);
    let (mut start, mut total, mut eof) = (0usize, 0u64, false);
    loop {
        let rest = &buf[start..];
        let blank = rest.iter().take_while(|b| b.is_ascii_whitespace()).count();
        if blank < rest.len() {
            let text = &rest[blank..];
            let mut values = serde_json::Deserializer::from_slice(text).into_iter::<Value>();
            match values.next() {
                Some(Ok(value)) => {
                    let len = values.byte_offset();
                    if len > record_cap {
                        return Err(Stop::Feed(too_large()));
                    }
                    each(&text[..len], value)?;
                    start += blank + len;
                    continue;
                }
                Some(Err(e)) if !(e.is_eof() && !eof) => {
                    return Err(Stop::Feed(format!("a record is not JSON: {e}")));
                }
                _ => {}
            }
        } else if eof {
            return Ok(());
        }
        // More is needed: the rest is blank or a record not yet whole.
        if buf.len() - start > record_cap {
            return Err(Stop::Feed(too_large()));
        }
        buf.drain(..start);
        start = 0;
        let filled = buf.len();
        buf.resize(filled + CHUNK, 0);
        let n = loop {
            match from.read(&mut buf[filled..]) {
                Ok(n) => break n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(Stop::Feed(format!("the archive could not be read: {e}"))),
            }
        };
        buf.truncate(filled + n);
        total += n as u64;
        if total > stream_cap {
            return Err(Stop::Feed(format!(
                "the unpacked records are larger than the cap of {stream_cap} bytes"
            )));
        }
        eof = n == 0;
    }
}

// ---- The shape of a record. ----

/// The fields of an OSV record that are kept, in a fixed shape. Unknown fields are ignored.
pub struct Record {
    pub id: String,
    pub modified: String,
    pub withdrawn: Option<String>,
    pub aliases: Vec<String>,
    pub summary: Option<String>,
    /// `severity[]`: the kind of score and the vector.
    pub severity: Vec<(String, String)>,
    /// GitHub's label, `database_specific.severity`.
    pub label: Option<String>,
    pub cwe_ids: Vec<String>,
    pub affected: Vec<Affected>,
}

pub struct Affected {
    pub ecosystem: String,
    pub name: String,
    pub ranges: Vec<Range>,
    pub versions: Vec<String>,
    /// RustSec's `affected[].database_specific.informational`, such as `unmaintained`.
    pub informational: Option<String>,
}

pub struct Range {
    pub kind: String,
    pub repo: Option<String>,
    /// Each event's one key, `introduced`, `fixed`, `last_affected` or `limit`, and its
    /// value, in the record's order.
    pub events: Vec<(&'static str, String)>,
}

const EVENTS: [&str; 4] = ["introduced", "fixed", "last_affected", "limit"];

impl Record {
    /// Malicious for a `MAL-` id or CWE-506, "embedded malicious code"; informational where
    /// RustSec says so; otherwise a vulnerability.
    pub fn kind(&self) -> &'static str {
        if self.id.starts_with("MAL-") || self.cwe_ids.iter().any(|c| c == "CWE-506") {
            "malicious"
        } else if self.affected.iter().any(|a| a.informational.is_some()) {
            "informational"
        } else {
            "vulnerability"
        }
    }
}

/// A field, or `None` when it is absent or null.
fn field<'a>(v: &'a Value, key: &str) -> Option<&'a Value> {
    v.get(key).filter(|f| !f.is_null())
}

fn text(v: &Value, key: &str, id: &str) -> Result<Option<String>, String> {
    match field(v, key) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(out_of_shape(id, key)),
    }
}

fn texts(v: &Value, key: &str, id: &str) -> Result<Vec<String>, String> {
    let Some(list) = field(v, key) else {
        return Ok(Vec::new());
    };
    list.as_array()
        .ok_or_else(|| out_of_shape(id, key))?
        .iter()
        .map(|s| {
            s.as_str()
                .map(str::to_string)
                .ok_or_else(|| out_of_shape(id, key))
        })
        .collect()
}

fn list<'a>(v: &'a Value, key: &str, id: &str) -> Result<&'a [Value], String> {
    match field(v, key) {
        None => Ok(&[]),
        Some(Value::Array(a)) => Ok(a),
        Some(_) => Err(out_of_shape(id, key)),
    }
}

fn object<'a>(v: &'a Value, key: &str, id: &str) -> Result<Option<&'a Value>, String> {
    match field(v, key) {
        None => Ok(None),
        Some(o) if o.is_object() => Ok(Some(o)),
        Some(_) => Err(out_of_shape(id, key)),
    }
}

fn out_of_shape(id: &str, key: &str) -> String {
    format!("record {id} is out of shape: {key}")
}

/// A time as OSV writes it: RFC 3339 in UTC, `2026-11-11T15:50:00Z`, with or without a
/// fraction of a second.
fn utc_time(s: &str) -> bool {
    let b = s.as_bytes();
    let digits =
        |r: std::ops::Range<usize>| b.get(r).is_some_and(|d| d.iter().all(u8::is_ascii_digit));
    let at = |i: usize, c: u8| b.get(i) == Some(&c);
    let shape = digits(0..4)
        && at(4, b'-')
        && digits(5..7)
        && at(7, b'-')
        && digits(8..10)
        && at(10, b'T')
        && digits(11..13)
        && at(13, b':')
        && digits(14..16)
        && at(16, b':')
        && digits(17..19);
    let rest = s.get(19..).unwrap_or_default();
    let fraction = match rest.strip_prefix('.') {
        Some(f) => f
            .strip_suffix('Z')
            .is_some_and(|d| !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit())),
        None => rest == "Z",
    };
    shape && fraction
}

/// A record in the fixed shape, or why it is not. Anything out of shape fails the whole
/// reading: a reading that dropped a record would mark it gone.
pub fn parse(v: &Value) -> Result<Record, String> {
    if !v.is_object() {
        return Err("a record is not a JSON object".to_string());
    }
    let id = match field(v, "id") {
        Some(Value::String(id)) if valid_id(id) => id.clone(),
        _ => return Err("a record has no valid id".to_string()),
    };
    let id = id.as_str();
    let time = |key: &str| -> Result<Option<String>, String> {
        let t = text(v, key, id)?;
        match t {
            Some(t) if !utc_time(&t) => Err(out_of_shape(id, key)),
            t => Ok(t),
        }
    };
    let modified = time("modified")?.ok_or_else(|| out_of_shape(id, "modified"))?;
    let withdrawn = time("withdrawn")?;
    let mut severity = Vec::new();
    for s in list(v, "severity", id)? {
        let kind = text(s, "type", id)?.ok_or_else(|| out_of_shape(id, "severity"))?;
        let score = text(s, "score", id)?.ok_or_else(|| out_of_shape(id, "severity"))?;
        severity.push((kind, score));
    }
    let specific = object(v, "database_specific", id)?;
    let (label, cwe_ids) = match specific {
        Some(d) => (text(d, "severity", id)?, texts(d, "cwe_ids", id)?),
        None => (None, Vec::new()),
    };
    let mut affected = Vec::new();
    for a in list(v, "affected", id)? {
        if !a.is_object() {
            return Err(out_of_shape(id, "affected"));
        }
        // The schema lets an affected entry name no package, as for a range of commits alone.
        // It names nothing a lockfile holds, so there is nothing of it to keep.
        let Some(package) = object(a, "package", id)? else {
            continue;
        };
        let ecosystem =
            text(package, "ecosystem", id)?.ok_or_else(|| out_of_shape(id, "package"))?;
        let name = text(package, "name", id)?
            .filter(|n| !n.is_empty())
            .ok_or_else(|| out_of_shape(id, "package"))?;
        let mut ranges = Vec::new();
        for r in list(a, "ranges", id)? {
            let kind = text(r, "type", id)?.ok_or_else(|| out_of_shape(id, "ranges"))?;
            let repo = text(r, "repo", id)?;
            let mut events = Vec::new();
            for e in list(r, "events", id)? {
                let mut one = EVENTS
                    .iter()
                    .filter_map(|key| e.get(*key).map(|value| (*key, value)));
                let (Some((key, Value::String(value))), None) = (one.next(), one.next()) else {
                    return Err(out_of_shape(id, "events"));
                };
                events.push((key, value.clone()));
            }
            ranges.push(Range { kind, repo, events });
        }
        let informational = match object(a, "database_specific", id)? {
            Some(d) => text(d, "informational", id)?,
            None => None,
        };
        affected.push(Affected {
            ecosystem,
            name,
            ranges,
            versions: texts(a, "versions", id)?,
            informational,
        });
    }
    Ok(Record {
        id: id.to_string(),
        modified,
        withdrawn,
        aliases: texts(v, "aliases", id)?,
        summary: text(v, "summary", id)?,
        severity,
        label,
        cwe_ids,
        affected,
    })
}

// ---- What a person and an agent are told. ----

/// The state of one feed after a run, from the store alone.
pub struct State {
    pub feed: &'static Feed,
    /// The latest reading: its run, when, its outcome and reason. `None`: never asked.
    pub latest: Option<(String, i64, String, Option<String>)>,
    /// When it was last read successfully, and when its content last changed.
    pub good_at: Option<i64>,
    pub changed_at: Option<i64>,
    pub records: usize,
    pub malicious: usize,
    pub withdrawn: usize,
    /// What the latest reading that read an archive changed, from its journal entry.
    pub counts: Option<Counts>,
}

impl State {
    /// Whether the run asked for this feed: a run that did not had its last good reading
    /// recent enough.
    pub fn asked_in(&self, run_id: &str) -> bool {
        self.latest.as_ref().is_some_and(|(run, ..)| run == run_id)
    }
}

/// The state of every feed.
pub fn states(conn: &Connection) -> rusqlite::Result<Vec<State>> {
    let mut out = Vec::new();
    for feed in &FEEDS {
        let latest = conn
            .query_row(
                "SELECT run_id, at, outcome, reason FROM feed_reading
                 WHERE source = ?1 ORDER BY id DESC LIMIT 1",
                [feed.source],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let changed: Option<(i64, String)> = conn
            .query_row(
                "SELECT at, run_id FROM feed_reading
                 WHERE source = ?1 AND outcome = 'read' ORDER BY id DESC LIMIT 1",
                [feed.source],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let counts = match &changed {
            None => None,
            Some((_, run)) => conn
                .query_row(
                    "SELECT text FROM journal
                     WHERE entry = 'advisories_read' AND reader = ?1 AND run_id = ?2
                     ORDER BY seq DESC LIMIT 1",
                    params![feed.source, run],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                .map(|v| {
                    let n = |k: &str| v[k].as_u64().unwrap_or_default() as usize;
                    Counts {
                        first: v["first"].as_bool().unwrap_or_default(),
                        records: n("records"),
                        new: n("new"),
                        changed: n("changed"),
                        withdrawn: n("withdrawn"),
                        gone: n("gone"),
                    }
                }),
        };
        let (records, malicious, withdrawn) = held(conn, feed.source)?;
        out.push(State {
            feed,
            latest,
            good_at: last_good_at(conn, feed.source)?.map(|(_, at)| at),
            changed_at: changed.map(|(at, _)| at),
            records,
            malicious,
            withdrawn,
            counts,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
