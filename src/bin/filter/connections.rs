//! The connections a program gives by a named pipe, put in their place between eslogger's lines
//! (`immunity-filter`, whose comment says why).

use super::{MAX_WHOLE, write_out};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::FileTypeExt;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The most one line of a connection takes: a name is at most 253 bytes, and the rest is short.
const CONNECTION_LINE: u64 = 4 << 10;
/// How long a connection waits for eslogger to pass its time: the time after which the core calls
/// the collector silent. One eslogger is further behind than that is written as it is, and its
/// program may then not be known.
pub(crate) const HOLD: Duration = Duration::from_secs(180);
/// The most bytes of connections held, before a flood takes the memory of a small Mac. What comes
/// while more is held is let go, and `LOST` stands for it.
const HOLD_BYTES: usize = 16 << 20;
/// In the place of connections that were lost here, how many is not known. It is not the marker
/// of a line of eslogger's, whose numbering says nothing of these.
const LOST: &[u8] = br#"{"schema_version":1,"event":{"connections_lost":{}}}"#;

/// One line of the writer's, read and written with these names alone.
#[derive(Serialize, Deserialize)]
struct ConnectionLine<'a> {
    schema_version: u64,
    seq_num: u64,
    #[serde(borrow)]
    time: Cow<'a, str>,
    #[serde(borrow)]
    event: ConnectionEvent<'a>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ConnectionEvent<'a> {
    /// The writer started, and its numbering begins again after this number.
    Started {},
    Connection(#[serde(borrow)] Box<Connection<'a>>),
}

#[derive(Serialize, Deserialize)]
struct Connection<'a> {
    pid: u32,
    pid_version: u32,
    direction: Direction,
    protocol: u8,
    #[serde(borrow)]
    remote_address: Cow<'a, str>,
    remote_port: u16,
    #[serde(borrow, default, skip_serializing_if = "Option::is_none")]
    local_address: Option<Cow<'a, str>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local_port: Option<u16>,
    #[serde(borrow, default, skip_serializing_if = "Option::is_none")]
    remote_name: Option<Cow<'a, str>>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Direction {
    In,
    Out,
}

/// A time as eslogger writes one, `2026-10-04T00:00:02.000002Z`, without what does not change it,
/// so that two are in the order of their texts whatever the precision of each.
pub(super) fn instant(time: &str) -> Option<&str> {
    let whole = time.strip_suffix('Z')?;
    let form = whole.bytes().enumerate().all(|(i, b)| match i {
        4 | 7 => b == b'-',
        10 => b == b'T',
        13 | 16 => b == b':',
        19 => b == b'.',
        _ => b.is_ascii_digit(),
    });
    (form && whole.len() >= 19).then(|| match whole.len() {
        19 => whole,
        _ => whole.trim_end_matches('0').trim_end_matches('.'),
    })
}

/// The line kept of one of the writer's and its time (`instant`); `None` for one not of the form.
fn connection_line(line: &[u8]) -> Option<(Vec<u8>, String)> {
    let c: ConnectionLine = serde_json::from_slice(line).ok()?;
    let address = |a: &str| {
        let a = a.split('%').next().unwrap_or_default();
        a.parse::<std::net::IpAddr>().is_ok()
    };
    let formed = match &c.event {
        ConnectionEvent::Started {} => true,
        ConnectionEvent::Connection(c) => {
            address(&c.remote_address) && c.local_address.as_deref().is_none_or(address)
        }
    };
    let at = instant(&c.time)?.to_owned();
    let mut out = Vec::new();
    (formed && c.schema_version == 1 && c.seq_num <= MAX_WHOLE && write_out(&mut out, &c))
        .then_some((out, at))
}

struct Held {
    line: Vec<u8>,
    /// `None` for a line that waits for no time (`Queue::note`).
    at: Option<String>,
    came: Instant,
}

struct Queue {
    /// A run of the filter writes. Between two runs nothing is taken.
    open: bool,
    /// Since when a writer is on the pipe, in seconds since the epoch.
    attached: Option<u64>,
    /// The latest time eslogger gave in this run, empty before the first.
    passed: String,
    held: VecDeque<Held>,
    bytes: usize,
}

/// The connections between their pipe and the log. They are written in the order they came, so
/// their numbering stands, and only with a line of eslogger: while it says nothing the log is not
/// written to, by which the core knows that nothing is recorded.
pub(crate) struct Connections {
    hold: Duration,
    queue: Mutex<Queue>,
}

impl Connections {
    pub(crate) const fn new(hold: Duration) -> Self {
        Self {
            hold,
            queue: Mutex::new(Queue {
                open: false,
                attached: None,
                passed: String::new(),
                held: VecDeque::new(),
                bytes: 0,
            }),
        }
    }

    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Reads the pipe at `path` for as long as the process lives, each writer after the other.
    pub(crate) fn listen(&self, path: &Path) -> std::io::Result<()> {
        // Returns once a writer is there. The end read before stays open until then, so a writer
        // that comes in between finds a reader and loses nothing.
        let mut pipe = File::open(path)?;
        while pipe.metadata()?.file_type().is_fifo() {
            self.session(&pipe)?;
            pipe = File::open(path)?;
        }
        Err(std::io::Error::other("it is not a FIFO"))
    }

    /// Reads one writer to its end. However that comes, the writer went.
    fn session(&self, pipe: impl Read) -> std::io::Result<()> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH);
        self.attached(Some(now.unwrap_or_default().as_secs()));
        let read = self.lines(BufReader::new(pipe));
        self.attached(None);
        read
    }

    fn lines(&self, mut lines: impl BufRead) -> std::io::Result<()> {
        let mut line = Vec::new();
        // Whether what is read goes on a line too long to take.
        let mut long = false;
        while (&mut lines)
            .take(CONNECTION_LINE)
            .read_until(b'\n', &mut line)?
            > 0
        {
            let whole = line.pop_if(|b| *b == b'\n').is_some();
            if !long {
                self.take(connection_line(&line).filter(|_| whole));
            }
            long = !whole;
            line.clear();
        }
        Ok(())
    }

    fn attached(&self, since: Option<u64>) {
        let mut queue = self.queue();
        let at = since.or(queue.attached).unwrap_or_default();
        queue.attached = since;
        queue.said(at, since.is_some());
    }

    /// Takes in one line of the writer's, `None` for one that is not of the form.
    fn take(&self, line: Option<(Vec<u8>, String)>) {
        let mut queue = self.queue();
        match line {
            Some((line, at)) if queue.bytes <= HOLD_BYTES => queue.push(line, Some(at)),
            _ => queue.note(LOST.to_vec()),
        }
    }

    /// Before a line of eslogger with the time `at` is written: what it lets go into `out`.
    pub(super) fn pass(&self, at: &str, out: &mut Vec<u8>) {
        let mut queue = self.queue();
        if !at.is_empty() {
            queue.passed.clear();
            queue.passed.push_str(at);
        }
        queue.due(self.hold, out);
    }

    /// A run begins: with the writer that is there already.
    pub(super) fn begin(&self) {
        let mut queue = self.queue();
        queue.open = true;
        if let Some(at) = queue.attached {
            queue.said(at, true);
        }
    }

    /// The run ends, and with it eslogger's lines: what is held is not recorded.
    pub(super) fn end(&self) {
        let mut queue = self.queue();
        queue.open = false;
        (queue.held, queue.bytes) = Default::default();
        queue.passed.clear();
    }

    /// How many lines are held.
    #[cfg(test)]
    fn held(&self) -> usize {
        self.queue().held.len()
    }
}

impl Queue {
    fn push(&mut self, line: Vec<u8>, at: Option<String>) {
        if !self.open {
            return;
        }
        self.bytes += line.len();
        self.held.push_back(Held {
            line,
            at,
            came: Instant::now(),
        });
    }

    /// Holds the line that says a writer came at `at`, or that the one that came then went.
    fn said(&mut self, at: u64, attached: bool) {
        let line = format!(
            r#"{{"schema_version":1,"event":{{"connections":{{"at":{at},"attached":{attached}}}}}}}"#
        );
        self.note(line.into_bytes());
    }

    /// Holds a line that is no connection. After the last connection held stands at most one
    /// `LOST` and one of `said`, the latest of each, so what comes without a connection takes no
    /// more memory however often it comes.
    fn note(&mut self, line: Vec<u8>) {
        let same = |h: &&Held| (h.line == LOST) == (line == LOST);
        let notes = self.held.iter().rev().take_while(|h| h.at.is_none());
        if let Some(back) = notes.take(2).position(|h| same(&h)) {
            let old = self.held.remove(self.held.len() - 1 - back);
            self.bytes -= old.map_or(0, |h| h.line.len());
        }
        self.push(line, None);
    }

    /// Moves into `out` the lines held first that wait for nothing more.
    fn due(&mut self, hold: Duration, out: &mut Vec<u8>) {
        while self.held.front().is_some_and(|h| {
            let passed = h.at.as_ref().is_none_or(|at| *at < self.passed);
            passed || h.came.elapsed() >= hold
        }) && let Some(held) = self.held.pop_front()
        {
            self.bytes -= held.line.len();
            out.extend_from_slice(&held.line);
            out.push(b'\n');
        }
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
