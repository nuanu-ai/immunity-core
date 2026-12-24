//! What a file of a keg or a global package holds, for its record in the thing's list: the
//! SHA-256 of a regular file's content or of a symbolic link's text, each under its own word, and
//! beside it the mode, owner and group when a set-user-ID or set-group-ID bit is on, since those
//! decide as whom the same content runs. The content itself is never kept.

use crate::open::{Reach, UNCAPPED, open};
use crate::sha256::{Hasher, hex};
use std::fs::Metadata;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// A change time, in seconds and nanoseconds.
pub(super) type Time = (i64, i64);

pub(super) fn time(m: &Metadata) -> Time {
    (m.ctime(), m.ctime_nsec())
}

/// A file's change time and what it holds, `m` being the walk's look at it. `path` passes no
/// link but in its last part, which is not followed. Nothing is said of what it holds when it
/// cannot be read, when it is neither a regular file nor a link, and when it was written during
/// both of two readings: the time is then the later one, so the next reading reads it again.
pub(super) fn held(path: &Path, m: &Metadata) -> (Time, Option<Vec<u8>>) {
    let mut at = time(m);
    let read = match m.file_type() {
        t if t.is_file() => file,
        t if t.is_symlink() => link,
        _ => return (at, None),
    };
    for _ in 0..2 {
        let Some((before, held, after)) = read(path) else {
            break;
        };
        if before == after {
            return (before, Some(held.into_bytes()));
        }
        at = after;
    }
    (at, None)
}

/// What one reading found: the change time before it, what the file holds, and the time after.
type Reading = Option<(Time, String, Time)>;

fn file(path: &Path) -> Reading {
    let (mut from, m) = open(path, Reach::Place, UNCAPPED).ok()?;
    let mut hasher = Marked(Hasher::new());
    std::io::copy(&mut from, &mut hasher).ok()?;
    let mut held = format!("file:{}", hasher.0.hex());
    if m.mode() & 0o6000 != 0 {
        held.push_str(&format!(" {:o}:{}:{}", m.mode() & 0o7777, m.uid(), m.gid()));
    }
    Some((time(&m), held, time(&from.metadata().ok()?)))
}

fn link(path: &Path) -> Reading {
    let look = || std::fs::symlink_metadata(path).ok().map(|m| time(&m));
    let before = look()?;
    let to = std::fs::read_link(path).ok()?;
    let held = format!("link:{}", hex(to.as_os_str().as_bytes()));
    Some((before, held, look()?))
}

/// A hash that marks progress at every piece, so that a large file on a slow Mac is not taken
/// for a reading that is stuck.
struct Marked(Hasher);

impl Write for Marked {
    fn write(&mut self, piece: &[u8]) -> std::io::Result<usize> {
        crate::progress::mark(crate::progress::Place::Entry);
        self.0.write(piece)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
