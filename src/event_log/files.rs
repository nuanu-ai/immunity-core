//! The collector's files as they lie on the disk: the log's folder and the names in it, the
//! listing of its files, a file read by position and line by line, a line joined across two
//! files, the record of what the collector records and the notes of what the root side removed.

use super::FILE_KINDS;
use crate::store::Cause;
use serde_json::Value;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// The eslogger arguments as a JSON list, written by the installer or the single daemon.
pub const COLLECTS: &str =
    "Library/Application Support/ai.nuanu.immunity.core/event-level/collects";
/// Why file events are not counted as collected, in the program's words.
pub const STARTS_ONLY: &str = "the collector installed here records program starts only; installing the event level again adds files created and renamed";
pub const REPLACED: &str = "the collector's launch daemon was replaced after the record of what it collects was written, so file events are not counted as collected; installing the event level again settles it";
pub const KIND_NOT_COLLECTED: &str = "the collector installed here is an earlier one and installing the event level again adds it, or this macOS does not give it";
/// Why the record does not name a kind of `FILE_KINDS` at index `k`.
pub(crate) fn missing_kind_why(k: usize) -> &'static str {
    match k {
        0 | 1 => STARTS_ONLY,
        _ => KIND_NOT_COLLECTED,
    }
}
/// Why, when the record of what the collector records is there and could not be read: what the
/// system said follows apart (`NotCollected`). Not a JSON list is the program's words alone.
pub(crate) const UNREAD_RECORD: &str = "what the collector records could not be read";
pub(crate) const NOT_A_LIST: &str =
    "what the collector records could not be read: it is not a JSON list";
/// The sensor's launch daemon's property list, under the system root: there, with the filter's
/// (`FILTER_PLIST`), when the level is installed and recording.
pub const PLIST: &str = "Library/LaunchDaemons/ai.nuanu.immunity.core.eslogger.plist";
/// The filter's launch daemon, under the system root. `immunity off` moves it and `PLIST` out of
/// `/Library/LaunchDaemons`, and `immunity on` moves them back.
pub const FILTER_PLIST: &str = "Library/LaunchDaemons/ai.nuanu.immunity.core.event-filter.plist";
/// Why a reading of the level fails while one of the two recording property lists is in place
/// and the other is not.
pub const PARTWAY: &str = "only one of the two property lists of the recording (eslogger's and the filter's) is in /Library/LaunchDaemons: the recording is partway between on and off, as after a switch cut short by a restart, or while the collector is installed or removed; immunity on or immunity off finishes a switch";
/// The cleanup job's launch daemon, under the system root. Its fourth argument is the cap of the
/// log in bytes, which only the installer writes there; `uninstall --keep-log` leaves this
/// property list in place when it removes `PLIST`.
pub const TIDY_PLIST: &str = "Library/LaunchDaemons/ai.nuanu.immunity.core.event-tidy.plist";
/// The recording switch's launch daemon, under the system root: holds `SWITCH_SOCKET` and stops
/// or starts recording on request from the collector's reading account.
pub const SWITCH_PLIST: &str = "Library/LaunchDaemons/ai.nuanu.immunity.core.event-switch.plist";
pub const EARLIER_PLISTS: [&str; 4] = [PLIST, FILTER_PLIST, TIDY_PLIST, SWITCH_PLIST];
/// The single daemon replaces all four earlier jobs.
pub const COLLECTOR_PLIST: &str = "Library/LaunchDaemons/ai.nuanu.immunity.core.collector.plist";
pub const RECORDING: &str =
    "Library/Application Support/ai.nuanu.immunity.core/event-level/recording";
/// The recording switch's Unix socket, under the system root (75 bytes with leading `/`, within
/// the 104-byte Unix socket address limit).
pub const SWITCH_SOCKET: &str =
    "Library/Application Support/ai.nuanu.immunity.core/event-level/switch/sock";
/// The log folder, under the system root.
pub const LOG: &str = "Library/Application Support/ai.nuanu.immunity.core/event-level/log";
/// The folder of the connections, beside the log's: a writer outside this repository writes its
/// files there, `connections-<run>-<start>.jsonl`, each line as `docs/event-level.md` gives it.
pub const CONNECTIONS: &str =
    "Library/Application Support/ai.nuanu.immunity.core/event-level/connections";
pub(crate) const CONNECTIONS_PREFIX: &str = "connections-";
/// What `eslogger` prints, and what the root side's own scripts print, in the log folder.
pub const ESLOGGER_SAID: &str = "eslogger.err";
pub const SCRIPTS_SAID: &str = "scripts.err";
/// The root side's notes of what it deleted: `<when> <file> <bytes> age|cap`, one a line.
pub const REMOVED: &str = "removed";
/// The log files: `exec-<run>-<start>.jsonl`, or an earlier collector's `exec-YYYYMMDDTHH.jsonl`
/// (`Key`).
pub(crate) const PREFIX: &str = "exec-";
pub(crate) const SUFFIX: &str = ".jsonl";
/// The most bytes read from the end of what `eslogger` or the scripts printed.
const SAID_TAIL: u64 = 4096;

/// How many of a log file's first bytes tell it from another file under its name. A name and an
/// inode do not: macOS gives a freed inode to the next file made, and rotatelogs empties a file
/// and writes it again from its start after a failed write. The first line does, since it holds
/// eslogger's numbers and the time of its message, which the filter writes in its first 64 bytes,
/// before the program and any argument. Only their SHA-256 is kept, never the bytes: nothing of a
/// line reaches the store. A file whose first bytes are not those is another file, read from its
/// start, and the rows of the record on the one it replaced go with it.
pub(crate) const HEAD: usize = 64;

/// Whether the collector installed here is established to record each kind in `FILE_KINDS`,
/// decided from `collects` alone (`collects`).
#[derive(Clone, Debug)]
pub(crate) struct FileCollects(pub(crate) [Result<(), NotCollected>; FILE_KINDS.len()]);

impl Default for FileCollects {
    fn default() -> Self {
        FileCollects(std::array::from_fn(|_| Ok(())))
    }
}

impl FileCollects {
    /// Whether `create` and `rename` are both collected, or why not.
    pub(crate) fn create_rename(&self) -> Result<(), &NotCollected> {
        for k in 0..2 {
            if let Err(e) = &self.0[k] {
                return Err(e);
            }
        }
        Ok(())
    }
}

/// Whether the collector installed here is established to record each kind in `FILE_KINDS`: the
/// installer's record of what it collects names the kind and was written no earlier than the
/// launch daemon now installed. Otherwise why not, per kind: not given, or a record that is there
/// and cannot be read, a failed reading with what failed.
pub(crate) fn collects(root: &Path, daemon: &std::fs::Metadata) -> FileCollects {
    let path = root.join(COLLECTS);
    let not = |cause, why, said| NotCollected {
        cause,
        why,
        said,
        errno: None,
    };
    let all_err = |n: NotCollected| FileCollects(std::array::from_fn(|_| Err(n.clone())));
    let unread = |e: std::io::Error| {
        all_err(NotCollected {
            errno: e.raw_os_error(),
            ..not(Cause::Failed, UNREAD_RECORD, Some(e.to_string()))
        })
    };
    let meta = match std::fs::metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return FileCollects(std::array::from_fn(|k| {
                Err(not(Cause::NotGiven, missing_kind_why(k), None))
            }));
        }
        Err(e) => return unread(e),
    };
    if (meta.mtime(), meta.mtime_nsec()) < (daemon.mtime(), daemon.mtime_nsec()) {
        return all_err(not(Cause::NotGiven, REPLACED, None));
    }
    let bytes = match std::fs::read(&path) {
        Ok(b) => b,
        Err(e) => return unread(e),
    };
    let Ok(Value::Array(names)) = serde_json::from_slice::<Value>(&bytes) else {
        return all_err(not(Cause::Failed, NOT_A_LIST, None));
    };
    FileCollects(std::array::from_fn(|k| {
        if names.iter().any(|n| n.as_str() == Some(FILE_KINDS[k])) {
            Ok(())
        } else {
            Err(not(Cause::NotGiven, missing_kind_why(k), None))
        }
    }))
}

/// Why file events are not counted as collected: the cause, why in the program's words, and
/// apart what the system said, so that only the program's words reach `event_files.why` and
/// `FileEvents.not_collected_reason`.
#[derive(Clone, Debug)]
pub struct NotCollected {
    pub cause: Cause,
    pub why: &'static str,
    pub said: Option<String>,
    /// The system's error number, when it said why.
    pub errno: Option<i32>,
}

impl NotCollected {
    /// The reading's reason: why, then what the system said, cut where it is printed.
    pub fn reason(&self) -> String {
        match &self.said {
            Some(said) => format!("{}: {said}", self.why),
            None => self.why.to_string(),
        }
    }
}

/// A note of the root side's: its whole line's SHA-256, and the file, its size and why when the
/// note is in its form.
pub(crate) type Note = (String, Option<(String, u64, String)>);

/// The root side's notes of what it deleted, `<when> <file> <bytes> age|cap` a line. A line still
/// being written is not taken. Empty when it has deleted nothing.
pub(crate) fn notes(dir: &Path) -> std::io::Result<Vec<Note>> {
    let text = match std::fs::read_to_string(dir.join(REMOVED)) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    Ok(text
        .split_inclusive('\n')
        .filter_map(|note| note.strip_suffix('\n'))
        .map(|note| {
            let words: Vec<&str> = note.split(' ').collect();
            let said = match words[..] {
                [when, name, bytes, why] if when.parse::<i64>().is_ok() => bytes
                    .parse()
                    .ok()
                    .map(|b| (name.to_string(), b, why.to_string())),
                _ => None,
            };
            (crate::sha256::hex(note.as_bytes()), said)
        })
        .collect())
}

/// The longest line read. A program start's arguments and environment together are at most
/// `ARG_MAX`, 1 MiB on macOS (`sysctl kern.argmax`), the filter keeps no environment, and JSON
/// writes a byte in at most six (`\u0000`), so no whole line the filter writes is longer than
/// about 6 MiB, the rest of the message with it. A longer line is no message of the filter's: it
/// is counted as a line that could not be read, and so not judged, and passed over to its end
/// without being kept in memory whole.
pub(crate) const LINE: usize = 8 << 20;

/// What the next line of a log file is.
pub(crate) enum Next {
    /// A whole line, its newline included, of this many bytes, in the buffer.
    Line(usize),
    /// A whole line longer than `LINE`, of this many bytes, not kept.
    Long(usize),
    /// The end, or a line still being written.
    End,
}

/// Appends `chunk` to `buf` while the line stays within `LINE`; once longer, clears `buf` and
/// marks `long`.
fn append_chunk(buf: &mut Vec<u8>, chunk: &[u8], long: &mut bool) {
    *long |= buf.len() + chunk.len() > LINE;
    if *long {
        buf.clear();
    } else {
        buf.extend_from_slice(chunk);
    }
}

/// Reads the next line of `lines` into `buf`, keeping at most `LINE` bytes of it.
pub(crate) fn next_line(lines: &mut impl BufRead, buf: &mut Vec<u8>) -> std::io::Result<Next> {
    buf.clear();
    let (mut n, mut long) = (0, false);
    loop {
        let available = lines.fill_buf()?;
        if available.is_empty() {
            return Ok(Next::End);
        }
        let (take, ends) = match available.iter().position(|b| *b == b'\n') {
            Some(i) => (i + 1, true),
            None => (available.len(), false),
        };
        append_chunk(buf, &available[..take], &mut long);
        n += take;
        lines.consume(take);
        if ends {
            return Ok(if long { Next::Long(n) } else { Next::Line(n) });
        }
    }
}

/// What a line split across two log files of the same run came to.
pub(crate) enum Joined {
    /// A whole line, its newline included, of `head` bytes from the first file and `tail` bytes
    /// from the next, held in `buf` with its newline.
    Line { head: u64, tail: u64 },
    /// A whole line longer than `LINE`, not kept: `head` bytes from the first file and `tail`
    /// bytes from the next.
    Long { head: u64, tail: u64 },
    /// The next file holds no newline yet: `head` bytes from the first file and `tail` bytes from
    /// the next, not kept.
    Waiting { head: u64, tail: u64 },
}

/// Reads from `head_offset` to the end of `head_file` followed by the start of `tail_file` up to
/// its first newline, keeping at most `LINE` bytes in `buf`.
pub(crate) fn join_line(
    head_file: &std::fs::File,
    head_offset: u64,
    tail_file: &std::fs::File,
    buf: &mut Vec<u8>,
) -> std::io::Result<Joined> {
    buf.clear();
    let (mut head, mut long) = (0u64, false);
    let mut r = BufReader::new(At {
        file: head_file,
        pos: head_offset,
    });
    loop {
        let avail = r.fill_buf()?;
        if avail.is_empty() {
            break;
        }
        append_chunk(buf, avail, &mut long);
        let n = avail.len();
        head += n as u64;
        r.consume(n);
    }
    let mut tail = 0u64;
    let mut r = BufReader::new(At {
        file: tail_file,
        pos: 0,
    });
    loop {
        let avail = r.fill_buf()?;
        if avail.is_empty() {
            buf.clear();
            return Ok(Joined::Waiting { head, tail });
        }
        let (take, ends) = match avail.iter().position(|b| *b == b'\n') {
            Some(i) => (i + 1, true),
            None => (avail.len(), false),
        };
        append_chunk(buf, &avail[..take], &mut long);
        tail += take as u64;
        r.consume(take);
        if ends {
            return Ok(if long {
                Joined::Long { head, tail }
            } else {
                Joined::Line { head, tail }
            });
        }
    }
}

/// How a walk over the lines of a log file ended (`walk_file`).
pub(crate) enum Ended<'a, B> {
    /// Its whole lines end at this place. What follows, if anything, is a line still being
    /// written: the file is not over, or the walk had a bound.
    End(u64),
    /// At the bound: its whole lines before it end at this place.
    Bound(u64),
    /// The caller stopped it, saying this.
    Stopped(B),
    /// The file is over and a piece of a line follows its whole lines from `at`, joined with the
    /// start of the next file of its run, `next`, whose metadata `meta` was taken before the join,
    /// as `joined` says. A `Line` or a `Long` was handed to the caller as the line at `at`.
    Joined {
        at: u64,
        next: &'a LogFile,
        meta: std::fs::Metadata,
        joined: Joined,
    },
    /// The file is over and a piece of a line follows its whole lines, with no next file of its
    /// run to go on in.
    Cut,
}

/// Walks the lines of `log[k]` from `from`, through its handle, as a reading takes them
/// (`next_line`), up to `upto` when given: each line to `each` with its place, its newline left
/// out, or `None` for one longer than `LINE`, until `each` says to stop. A bound ends the walk
/// before a line that would cross it and joins nothing. Without one, a piece of a line after the
/// whole lines of a file that is over, by the length `len` gives, is joined with the start of the
/// next file of its run (`next_of`, `join_line`). It decides nothing about what an ending means.
pub(crate) fn walk_file<'a, B>(
    log: &'a [LogFile],
    k: usize,
    from: u64,
    upto: Option<u64>,
    len: impl FnOnce() -> std::io::Result<u64>,
    mut each: impl FnMut(u64, Option<&[u8]>) -> std::ops::ControlFlow<B>,
) -> std::io::Result<Ended<'a, B>> {
    use std::ops::ControlFlow::Break;
    let f = &log[k];
    let file = f.handle()?;
    let mut lines = BufReader::new(At { file, pos: from });
    let (mut at, mut buf) = (from, Vec::new());
    loop {
        if upto.is_some_and(|u| at >= u) {
            return Ok(Ended::Bound(at));
        }
        let (n, line) = match next_line(&mut lines, &mut buf)? {
            Next::End => break,
            Next::Long(n) => (n as u64, None),
            Next::Line(n) => (n as u64, Some(&buf[..n - 1])),
        };
        if upto.is_some_and(|u| at + n > u) {
            return Ok(Ended::Bound(at));
        }
        if let Break(said) = each(at, line) {
            return Ok(Ended::Stopped(said));
        }
        at += n;
    }
    if upto.is_some() || !f.over || at >= len()? {
        return Ok(Ended::End(at));
    }
    let Some(next) = next_of(log, k) else {
        return Ok(Ended::Cut);
    };
    let next_file = next.handle()?;
    let meta = next_file.metadata()?;
    let joined = join_line(file, at, next_file, &mut buf)?;
    let line = match joined {
        Joined::Line { .. } => Some(Some(&buf[..buf.len() - 1])),
        Joined::Long { .. } => Some(None),
        Joined::Waiting { .. } => None,
    };
    if let Some(Break(said)) = line.map(|line| each(at, line)) {
        return Ok(Ended::Stopped(said));
    }
    Ok(Ended::Joined {
        at,
        next,
        meta,
        joined,
    })
}

/// Whether two log files belong to the same run of the collector's filter: both carry a run id
/// (`exec-<run>-<start>.jsonl`) and it is the same. Earlier collector files (`run == 0`) carry no
/// run id and are never joined.
fn same_run(a: Key, b: Key) -> bool {
    a.run != 0 && a.run == b.run
}

/// The next log file in the order files are written when it belongs to the same run as `files[k]`
/// and was written at or after it (`next.mtime >= f.mtime`): a line cut at the end of `files[k]`
/// continues at the start of this file.
pub(crate) fn next_of(files: &[LogFile], k: usize) -> Option<&LogFile> {
    let f = files.get(k)?;
    let next = files.get(k + 1)?;
    (same_run(f.key, next.key) && next.mtime >= f.mtime).then_some(next)
}

/// One of the collector's log files, as listed.
pub(crate) struct LogFile {
    pub(crate) name: String,
    /// The file, opened once where the look listed the folder, or what kept it from being
    /// opened. Everything the look does with the file goes through this handle and never through
    /// its name again, so one unlinked or replaced under its name since is read whole as it was
    /// listed. It lives as long as the listing, the look's.
    file: std::io::Result<std::fs::File>,
    /// Where its name puts it in the order files are written (`Key`).
    pub(crate) key: Key,
    /// When it was last written to: seconds, and nanoseconds within the second.
    pub(crate) mtime: (i64, i64),
    /// Its inode and length when it was listed, from its handle.
    pub(crate) inode: u64,
    pub(crate) len: u64,
    /// It is over: a file later in the order was written to at or after this one was last.
    /// rotatelogs moves to the next file and does not come back, so a line left without its
    /// newline at the end of this one is never finished. The last file is never over, nor one
    /// written after it, as when the clock was set back.
    pub(crate) over: bool,
}

impl LogFile {
    /// The file as the look opened it (`file`), or why it could not be opened.
    pub(crate) fn handle(&self) -> std::io::Result<&std::fs::File> {
        self.file.as_ref().map_err(|e| match e.raw_os_error() {
            Some(errno) => std::io::Error::from_raw_os_error(errno),
            None => std::io::Error::new(e.kind(), e.to_string()),
        })
    }

    /// When it was last written to, in seconds.
    pub(crate) fn written_at(&self) -> i64 {
        self.mtime.0
    }

    /// Every whole line of the file from its start, with its newline, as a reading takes them
    /// (`next_line`), until `each` says to stop: a line longer than `LINE` is passed over, and a
    /// line still being written is left.
    pub(crate) fn each_line(&self, mut each: impl FnMut(&[u8]) -> bool) -> std::io::Result<()> {
        let mut lines = BufReader::new(At {
            file: self.handle()?,
            pos: 0,
        });
        let mut buf = Vec::new();
        loop {
            match next_line(&mut lines, &mut buf)? {
                Next::End => return Ok(()),
                Next::Long(_) => {}
                Next::Line(n) if !each(&buf[..n]) => return Ok(()),
                Next::Line(_) => {}
            }
        }
    }
}

/// The collector's log files under the system root `root`, listed as a reading lists them
/// (`list`), for what reads file events outside a reading of the level (`integrity::written`):
/// `None` when the level is not installed, when its collector is not established to record file
/// events (`collects`), and when the launch daemon or the log cannot be looked at.
pub(crate) fn file_log(root: &Path) -> Option<Vec<LogFile>> {
    // Earlier installations need only the sensor list here, even during a switch.
    let daemon = match std::fs::metadata(root.join(PLIST)) {
        Ok(m) => m,
        Err(_) => match presence(root).ok()? {
            Presence::Installed(m) => m,
            _ => return None,
        },
    };
    collects(root, &daemon).create_rename().ok()?;
    list(&root.join(LOG)).ok().map(|(files, _)| files)
}

/// A reader of a log file by position, over the one handle a look opened (`LogFile::file`): each
/// read reads where this reader stands, whatever another use of the handle read before, so a
/// reading and the walk that builds the memory of processes in its midst share the handle.
pub(crate) struct At<'a> {
    pub(crate) file: &'a std::fs::File,
    pub(crate) pos: u64,
}

impl Read for At<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::os::unix::fs::FileExt;
        let n = self.file.read_at(buf, self.pos)?;
        self.pos += n as u64;
        Ok(n)
    }
}

/// Where a log file's name puts it in the order files are written. The collector names a file
/// `exec-<run>-<start>.jsonl`, when its run of the filter began and when the file was started,
/// each `YYYYMMDDTHHMMSS` in UTC (`scripts/event-level/collect.sh`); `run` and `at` are those as
/// numbers, `YYYYMMDDHHMMSS`. An earlier collector named a file by its hour alone,
/// `exec-YYYYMMDDTHH.jsonl`: `run` is 0 and `at` the hour, `YYYYMMDDHH`, so its files come
/// before any of a later collector's, as they were written before it was installed. Ordered by
/// run, then by start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Key {
    pub(crate) run: u64,
    pub(crate) at: u64,
}

impl Key {
    /// A key some log file's name can give: an hour of a date for an earlier collector's, a
    /// second of a date for both of a later one's numbers.
    fn real(&self) -> bool {
        match self.run {
            0 => real_hour(self.at),
            run => real_second(run) && real_second(self.at),
        }
    }
}

/// The files the root side writes in the log folder beside the log: what eslogger and the
/// scripts print, and the notes of deletions. tidy.sh shortens each through a copy named with
/// `.new` added.
const SIDE_FILES: [&str; 4] = [ESLOGGER_SAID, SCRIPTS_SAID, REMOVED, "tidy.lock"];

/// The number the digits of `b` write, for bytes that are digits but for a `T` at `t`; `None`
/// for any others.
fn stamp(b: &[u8], t: usize) -> Option<u64> {
    let form = b.iter().enumerate().all(|(i, c)| match i {
        _ if i == t => *c == b'T',
        _ => c.is_ascii_digit(),
    });
    form.then(|| {
        b.iter()
            .filter(|c| c.is_ascii_digit())
            .fold(0, |n, c| n * 10 + u64::from(c - b'0'))
    })
}

/// Where a log file's name puts it (`Key`), for a name in exactly a form a collector writes,
/// of a real date and time; `None` for any other name: such a file is not the collector's and
/// is never read. A file of connections is named as a later collector's, with its own prefix.
pub(crate) fn key_of(name: &str) -> Option<Key> {
    let b = (name.strip_prefix(PREFIX))
        .or_else(|| name.strip_prefix(CONNECTIONS_PREFIX))?
        .strip_suffix(SUFFIX)?
        .as_bytes();
    let key = match b.len() {
        11 => Key {
            run: 0,
            at: stamp(b, 8)?,
        },
        31 if b[15] == b'-' => Key {
            run: stamp(&b[..15], 8)?,
            at: stamp(&b[16..], 8)?,
        },
        _ => return None,
    };
    key.real().then_some(key)
}

/// The folder, under the system root, a log file of this name lies in.
fn folder_of(name: &str) -> &'static str {
    match name.starts_with(CONNECTIONS_PREFIX) {
        true => CONNECTIONS,
        false => LOG,
    }
}

/// Whether `YYYYMMDDHH` is an hour of a date: a month from 1 to 12, a day from 1 to 31, an hour
/// from 0 to 23.
fn real_hour(hour: u64) -> bool {
    let (month, day, h) = (hour / 10_000 % 100, hour / 100 % 100, hour % 100);
    hour < 10_000_000_000 && (1..=12).contains(&month) && (1..=31).contains(&day) && h < 24
}

/// Whether `YYYYMMDDHHMMSS` is a second of a date: an hour of a date, a minute from 0 to 59 and
/// a second from 0 to 60, as `strftime(3)` writes a leap second.
fn real_second(second: u64) -> bool {
    real_hour(second / 10_000) && second / 100 % 100 < 60 && second % 100 <= 60
}

/// Which of `files` the collector is writing now, as far as a look can tell: of those holding
/// bytes past where a reading left them (`read`, by inode and offset; a file of another inode is
/// read from its start), the one written last, and of two written at once the later in the
/// order of names. Only its lines say what arrives (`Arrival`). After a downgrade the earlier
/// collector writes files whose names sort first, and the later collector's files, written
/// before, sort after them; names also sort out of the order of writing after a clock was set
/// back. A file nobody writes any more holds nothing new, so from the second reading on only the
/// file being written is a candidate, whatever its name and whatever the clock said. When a
/// reading finds several, at the first reading or across a new file, the time each was last
/// written decides, as `tidy.sh` keeps the one written last. The file the look before told
/// (`told`) stays a candidate when it holds nothing new, so a file it read is not passed over for
/// an older one, and a newer file, as after a rotation, takes over.
pub(crate) fn writing(
    files: &[LogFile],
    read: impl Fn(&LogFile) -> Option<(u64, u64)>,
    told: Option<Key>,
) -> Option<usize> {
    files
        .iter()
        .enumerate()
        .filter(|(_, f)| unread(f, read(f)) || Some(f.key) == told)
        .max_by_key(|(i, f)| (f.mtime, *i))
        .map(|(i, _)| i)
}

/// The length a file is listed at after a reading of it: at least where the reading stopped, and
/// past that place when the reading saw a byte there (`more`), whatever length the file had when
/// the reading began. The collector appends while a piece is read, and a file listed as read to
/// its end is passed over by the pieces that follow (`unread`).
pub(crate) fn listed_len(len: u64, to: u64, more: bool) -> u64 {
    len.max(to + u64::from(more))
}

/// Whether `f` holds bytes past `read`, where a reading left it, by inode and offset; a file of
/// another inode, or shorter than that, is read from its start.
pub(crate) fn unread(f: &LogFile, read: Option<(u64, u64)>) -> bool {
    match read {
        Some((inode, offset)) if inode == f.inode && offset <= f.len => f.len > offset,
        _ => f.len > 0,
    }
}

/// A look holds every log file it lists open, so that it has one view of the log
/// (`LogFile::file`), and launchd starts a job allowed 256 open files, fewer than a busy log with a
/// large cap holds. The soft limit of open files is raised toward the hard limit, once per process
/// (`list`), within `kern.maxfilesperproc`: setrlimit(2) on macOS refuses a soft limit above the
/// kernel's maximum for a process, and that sysctl is where the kernel gives it (the `OPEN_MAX`
/// the man page names is a constant of the headers that `libc` does not carry for macOS). It is
/// never lowered. When it cannot be raised, the listing goes on with the limit it has, and a file
/// that cannot be opened is listed with why.
pub(crate) fn raise_open_files() {
    let Some(most) = open_files_most() else {
        return;
    };
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a plain C structure that getrlimit fills, and it outlives the call.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return;
    }
    // Never lower than it is.
    limit.rlim_cur = limit.rlim_cur.max(limit.rlim_max.min(most));
    // SAFETY: as above; a refusal leaves the limit as it was.
    unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) };
}

/// The most files the kernel lets one process hold open, `kern.maxfilesperproc`; `None` when it
/// cannot be read.
pub(crate) fn open_files_most() -> Option<libc::rlim_t> {
    let mut most: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>();
    // SAFETY: the name ends in NUL, `most` holds `len` bytes, and nothing is set.
    let r = unsafe {
        libc::sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            (&raw mut most).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (r == 0).then_some(most as libc::rlim_t)
}

/// The collector's log files in the log folder `dir` (`list_of`).
pub(crate) fn list(dir: &Path) -> std::io::Result<(Vec<LogFile>, u64)> {
    list_of(dir, PREFIX)
}

/// The log files in the folder `dir` whose names begin with `prefix`, in the order of their names,
/// each told whether it is over (`LogFile::over`), and how many other files there are.
pub(crate) fn list_of(dir: &Path, prefix: &str) -> std::io::Result<(Vec<LogFile>, u64)> {
    static RAISED: std::sync::Once = std::sync::Once::new();
    RAISED.call_once(raise_open_files);
    let mut files: Vec<LogFile> = Vec::new();
    let mut foreign = 0;
    for entry in std::fs::read_dir(dir)? {
        let name = entry?.file_name();
        // A log file's name is ASCII, so a name that is not text is another file.
        let name = name.to_string_lossy();
        let Some(key) = key_of(&name).filter(|_| name.starts_with(prefix)) else {
            let side = |s: &&str| name == *s || name.strip_suffix(".new") == Some(*s);
            if !SIDE_FILES.iter().any(side) {
                foreign += 1;
            }
            continue;
        };
        // Opened here, once (`LogFile::file`). One there that cannot be opened is listed as the
        // folder gives it, and its reading fails with why; one gone by now is not listed.
        let path = dir.join(&*name);
        let (file, meta) = match std::fs::File::open(&path) {
            Ok(file) => {
                let meta = file.metadata()?;
                (Ok(file), meta)
            }
            Err(e) => match std::fs::metadata(&path) {
                Ok(meta) => (Err(e), meta),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            },
        };
        files.push(LogFile {
            name: name.to_string(),
            file,
            key,
            mtime: (meta.mtime(), meta.mtime_nsec()),
            inode: meta.ino(),
            len: meta.len(),
            over: false,
        });
    }
    files.sort_by_key(|f| f.key);
    for i in 0..files.len() {
        files[i].over = files[i + 1..].iter().any(|g| g.mtime >= files[i].mtime);
    }
    Ok((files, foreign))
}

/// The last `SAID_TAIL` bytes of a file, as text.
pub(crate) fn tail(path: &Path) -> std::io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let len = file.metadata()?.len();
    file.seek(SeekFrom::Start(len.saturating_sub(SAID_TAIL)))?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// What the log holds at a place.
pub enum Held {
    /// The file is gone, or a file of that name now is another one, by its inode.
    Gone,
    /// The file is there and no whole line begins at the place.
    NoLine,
    /// The whole line that begins there, its newline left out.
    Line(Vec<u8>),
}

/// Reads the one whole line that begins at `offset` in the log file `file` under `root`, when the
/// file is the one of `inode`: the one way a line is read again at its place, for a match's own
/// line (`at_line`), a sequence step (`in_step_order`, `matches`) and a parent's own start
/// (`parents::arguments`). When the line has no newline before the end of `file` and the next
/// file in the order belongs to the same run of the filter and was written at or after `file`,
/// returns the joined bytes up to its first newline. A failure is the reason, in the program's
/// words.
pub fn line_at(root: &Path, file: &str, inode: u64, offset: u64) -> Result<Held, String> {
    let failed = |e: &dyn std::fmt::Display| format!("{file} in the event level's log: {e}");
    let dir = root.join(folder_of(file));
    let opened = match std::fs::File::open(dir.join(file)) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Held::Gone),
        Err(e) => return Err(failed(&e)),
    };
    let meta = opened.metadata().map_err(|e| failed(&e))?;
    if meta.ino() != inode {
        return Ok(Held::Gone);
    }
    // A log file is only appended to: a position past its end was never a line in it.
    if offset >= meta.len() {
        return Ok(Held::NoLine);
    }
    let mut lines = BufReader::new(At {
        file: &opened,
        pos: offset.saturating_sub(1),
    });
    // A line begins at the start of the file or right after a newline.
    if offset > 0 {
        let mut before = [0u8; 1];
        lines.read_exact(&mut before).map_err(|e| failed(&e))?;
        if before[0] != b'\n' {
            return Ok(Held::NoLine);
        }
    }
    let mut buf = Vec::new();
    match next_line(&mut lines, &mut buf).map_err(|e| failed(&e))? {
        Next::Line(n) => {
            buf.truncate(n - 1);
            Ok(Held::Line(buf))
        }
        Next::Long(_) => Ok(Held::NoLine),
        Next::End => {
            let Some((next_name, next_file)) =
                next_file_in(&dir, file, (meta.mtime(), meta.mtime_nsec()))
                    .map_err(|(n, e)| format!("{n} in the event level's log: {e}"))?
            else {
                return Ok(Held::NoLine);
            };
            let joined = join_line(&opened, offset, &next_file, &mut buf)
                .map_err(|e| format!("{next_name} in the event level's log: {e}"))?;
            match joined {
                Joined::Line { .. } => {
                    buf.pop();
                    Ok(Held::Line(buf))
                }
                Joined::Long { .. } | Joined::Waiting { .. } => Ok(Held::NoLine),
            }
        }
    }
}

/// The next log file in `dir` in the order files are written after `name`, when it belongs to the
/// same run of the filter and was written at or after `mtime`.
fn next_file_in(
    dir: &Path,
    name: &str,
    mtime: (i64, i64),
) -> Result<Option<(String, std::fs::File)>, (String, std::io::Error)> {
    let Some(key) = key_of(name).filter(|k| k.run != 0) else {
        return Ok(None);
    };
    let mut later = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| (name.to_string(), e))? {
        let entry = entry.map_err(|e| (name.to_string(), e))?;
        let entry_name = entry.file_name();
        let entry_name = entry_name.to_string_lossy();
        if let Some(k) = key_of(&entry_name).filter(|k| *k > key) {
            later.push((k, entry_name.into_owned()));
        }
    }
    let Some((next_key, next_name)) = later.into_iter().min_by_key(|(k, _)| *k) else {
        return Ok(None);
    };
    if !same_run(key, next_key) {
        return Ok(None);
    }
    let f = match std::fs::File::open(dir.join(&next_name)) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err((next_name, e)),
    };
    let meta = f.metadata().map_err(|e| (next_name.clone(), e))?;
    if (meta.mtime(), meta.mtime_nsec()) < mtime {
        return Ok(None);
    }
    Ok(Some((next_name, f)))
}

/// The first bytes of `file`, of `len` bytes, as many as `FileAt::goes_on` compares.
pub(crate) fn head_of(file: &std::fs::File, len: u64) -> std::io::Result<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    let mut head = vec![0; HEAD.min(len as usize)];
    let got = file.read_at(&mut head, 0)?;
    head.truncate(got);
    Ok(head)
}

/// Whether `file` holds a newline at or after `from`: a whole line begins there.
pub(crate) fn whole_line_from(file: &std::fs::File, from: u64) -> std::io::Result<bool> {
    let mut bytes = BufReader::new(At { file, pos: from });
    loop {
        let buf = bytes.fill_buf()?;
        if buf.is_empty() {
            return Ok(false);
        }
        if buf.contains(&b'\n') {
            return Ok(true);
        }
        let n = buf.len();
        bytes.consume(n);
    }
}

/// Whether the collector records, keeps its log paused, or is absent.
pub(crate) enum Presence {
    /// Metadata of the recording daemon's property list, for install time and `collects`.
    Installed(std::fs::Metadata),
    Paused,
    Removed,
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum OpenStep {
    /// Inside `presence`, after both recording lists were not found and before `TIDY_PLIST` is
    /// looked at.
    AfterPlistAbsent,
    /// Inside `open`, after the first `presence` look and before notes and the log are read.
    BeforeList,
}
#[cfg(test)]
type OpenHook = Box<dyn FnMut(OpenStep)>;

#[cfg(test)]
std::thread_local! {
    static OPEN_HOOK: std::cell::RefCell<Option<OpenHook>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn with_open_hook<T>(hook: impl FnMut(OpenStep) + 'static, f: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            OPEN_HOOK.with(|h| *h.borrow_mut() = None);
        }
    }
    OPEN_HOOK.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    let _reset = Reset;
    f()
}

#[cfg(test)]
pub(crate) fn open_hook(step: OpenStep) {
    OPEN_HOOK.with(|h| {
        if let Some(f) = h.borrow_mut().as_mut() {
            f(step);
        }
    });
}

/// Free bytes on the log volume. The collector writes as root, so count even
/// blocks reserved for root. A failed query gives no evidence of a full disk.
pub(crate) fn log_free_bytes(root: &Path) -> Option<u64> {
    let dir = std::fs::File::open(root.join(LOG)).ok()?;
    let volume = crate::open::statfs(&dir)?;
    volume.f_bfree.checked_mul(u64::from(volume.f_bsize))
}

/// How far the log's last write is from the newest event with a time in the log.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct SensorDelay {
    /// From the event to the write, both taken in whole seconds.
    pub(crate) seconds: u64,
    /// When the log was last written to.
    pub(crate) at: i64,
}

/// The delay of the newest event in the log under `root`: in the file written last, of those that
/// hold bytes and whose time is not ahead of `now` (as `last_write` takes them). `None` when the
/// log cannot be read, when no whole line near the file's end holds a time, and when that time's
/// second is later than the file's, as after the clock was set. It says nothing of whether the
/// collector runs.
pub(crate) fn sensor_delay(root: &Path, now: i64) -> Option<SensorDelay> {
    let (files, _) = list(&root.join(LOG)).ok()?;
    let newest = files
        .iter()
        .filter(|f| f.len > 0 && crate::store::age(f.written_at(), now).is_some())
        .max_by_key(|f| (f.mtime, f.key))?;
    let at = newest.written_at();
    let happened = last_happened(newest.handle().ok()?, newest.len).ok()??;
    let seconds = u64::try_from(at - happened).ok()?;
    Some(SensorDelay { seconds, at })
}

/// When the event of the last whole line with a time happened, in the first `len` bytes of `file`.
/// At most the last `LINE` bytes are read, the longest line there is, and fewer first, since a
/// line is seldom longer than a few KiB.
fn last_happened(file: &std::fs::File, len: u64) -> std::io::Result<Option<i64>> {
    use std::os::unix::fs::FileExt;
    let mut most = 64 << 10;
    loop {
        let from = len.saturating_sub(most);
        let mut bytes = vec![0; (len - from) as usize];
        file.read_exact_at(&mut bytes, from)?;
        // The last piece is still being written. The first may have begun before what was read:
        // a line cut at its start is no whole JSON value, so it gives no time.
        let mut lines = bytes.rsplit(|b| *b == b'\n').skip(1);
        let found = lines.find_map(super::decode::happened);
        if found.is_some() || from == 0 || most >= LINE as u64 {
            return Ok(found);
        }
        most = (most * 8).min(LINE as u64);
    }
}

enum Collector {
    Earlier(Result<Presence, (String, Option<i32>)>),
    Single(std::fs::Metadata),
}

/// Only the recording and cleanup lists count. A switch left behind cannot record.
fn collector(root: &Path) -> Collector {
    match (
        earlier_presence(root),
        std::fs::metadata(root.join(COLLECTOR_PLIST)),
    ) {
        (Ok(Presence::Removed), Ok(daemon)) => Collector::Single(daemon),
        // A folder that refuses a look was met at the earlier lists.
        (earlier, _) => Collector::Earlier(earlier),
    }
}

pub(crate) fn single_daemon(root: &Path) -> bool {
    matches!(collector(root), Collector::Single(_))
}

pub(crate) fn presence(root: &Path) -> Result<Presence, (String, Option<i32>)> {
    let daemon = match collector(root) {
        Collector::Earlier(earlier) => return earlier,
        Collector::Single(daemon) => daemon,
    };
    use crate::open::{CAP, Reach, Refused, read};
    match read(&root.join(RECORDING), Reach::Own, CAP) {
        Err(Refused::Look(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            Ok(Presence::Installed(daemon))
        }
        Err(e) => Err((format!("the collector's recording state: {e}"), e.errno())),
        Ok(bytes) => match std::str::from_utf8(&bytes).map(str::trim_end) {
            Ok("off" | "paused") => Ok(Presence::Paused),
            _ => Err((
                "unknown recording state in the collector's recording file".into(),
                None,
            )),
        },
    }
}

/// Tells installed, paused and removed apart for the earlier jobs under `root`.
/// Installed needs both recording lists, `eslogger`'s and the filter's: one of them alone is a
/// failed reading (`PARTWAY`), never installed, since nothing records without the filter, and never
/// paused. `immunity off` moves the filter's list out of `/Library/LaunchDaemons` first and
/// `eslogger`'s last, and `immunity on` moves `eslogger`'s back first and the filter's last, so a
/// look in the middle of a switch, or after one cut short by a crash or a restart, reads that
/// failure until the switch finishes, and reads paused only once both lists are out.
/// `uninstall --keep-log` stops and deletes `event-filter` and `eslogger`, leaving `event-tidy`
/// and the log folder in place; full `uninstall` deletes `event-tidy`, `event-filter` and
/// `eslogger` in that order (`LABELS` in `scripts/event-level/uninstall`) before touching the
/// event-level folder, so no look during a full removal sees the paused form, and a look between
/// the filter's and `eslogger`'s deletion reads the failure. `install` writes `eslogger`, then the
/// filter, and replaces `event-tidy` after them (`/usr/bin/install` unlinks before creating), so a
/// look between two of its writes may read the failure, and `Removed` is concluded only after a
/// second confirmed not-found of both recording lists following `event-tidy`'s not-found. Any
/// error other than not-found is a failed reading, never absence.
fn earlier_presence(root: &Path) -> Result<Presence, (String, Option<i32>)> {
    let probe = |rel: &str, what: &str| match std::fs::metadata(root.join(rel)) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err((format!("{what}: {e}"), e.raw_os_error())),
    };
    let recording = || -> Result<Option<Presence>, (String, Option<i32>)> {
        let sensor = probe(PLIST, "the event level's launch daemon")?;
        let filter = probe(FILTER_PLIST, "the event level's filter's launch daemon")?;
        match (sensor, filter) {
            (Some(m), Some(_)) => Ok(Some(Presence::Installed(m))),
            (None, None) => Ok(None),
            _ => Err((PARTWAY.to_string(), None)),
        }
    };
    if let Some(installed) = recording()? {
        return Ok(installed);
    }
    #[cfg(test)]
    open_hook(OpenStep::AfterPlistAbsent);
    if probe(TIDY_PLIST, "the tidy job's launch daemon")?.is_some() {
        return Ok(Presence::Paused);
    }
    Ok(recording()?.unwrap_or(Presence::Removed))
}

#[cfg(test)]
mod tests;
