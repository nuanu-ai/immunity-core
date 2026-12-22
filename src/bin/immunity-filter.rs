//! The event level's filter, run as root by `scripts/event-level/collect.sh` between Apple's
//! eslogger and Apple's rotatelogs:
//!
//!   immunity-filter --sensor <pid> --bound <MiB> [--connections <FIFO>]
//!
//! One line of eslogger in, one line out that keeps only what the reader uses: what follows is a
//! list of what is kept, not of what is removed. A program's environment and file descriptors,
//! and every field Apple adds later, never reach a disk.
//!
//! Why a program of our own. The filter was Apple's jq running a filter of ours. jq builds the
//! whole of every line as a value tree and then throws most of it away; on invented lines like
//! eslogger's this program does the same work in less than a tenth of jq's processor time, so the
//! collector keeps up with about ten times more events before it falls behind. It reads text an
//! attacker can shape (paths, arguments, environments) and runs as root, so it is small on
//! purpose: it shares no module with `immunity`, reads every line with `serde` and `serde_json`,
//! and uses `libc` for one call alone, which asks macOS how much memory eslogger holds (below):
//! macOS gives that only through a C function, and libc declares the function and its structure,
//! so no layout is written here. That call, in one small function, is its only unsafe code.
//! Every byte of JSON is read by serde_json, into types that name only the fields kept:
//! everything else is skipped by the parser without being built. serde_json's limit on nesting
//! stays on, and what it skips it skips without recursion.
//!
//! What is kept. A program start (exec) keeps eslogger's own names and nesting: the numbers that
//! count losses, the time, its image, arguments, working directory, ids, signer and parent image.
//! A field eslogger no longer gives is written as null, and the reader takes a missing field it
//! needs as a change of format.
//!
//! Who a process is, beside its pid: the pid's version from its audit token and its start time,
//! for the process a program start creates (event.exec.target), for the process that acted
//! (process) in a program start and in a file event, and the pid and pid version of the parent
//! (event.exec.target.parent_audit_token) and of the process responsible for the one started
//! (responsible_audit_token). The users and groups of an audit token (euid, egid, ruid, rgid) are
//! kept for the process started and the process that acted, and the process group (group_id) of
//! the one started. A program start also keeps the script it names (event.exec.script.path) and
//! the code-signing flags of the program started; of the process that acted, in a program start
//! and in a file event, the signer is kept: signing_id, team_id, is_platform_binary and
//! codesigning_flags.
//!
//! Every value kept has one of four shapes: a text, a whole number written as one, digits only,
//! from 0 to 2^53 - 1, true or false, or a list of texts. A value of any other shape is written as
//! null, so nothing else is ever carried under these names: a number with a fraction, an exponent
//! or a minus sign is null whatever its value (`1.0`, `1e3`, `-0`). An audit token is an object,
//! of which the named numbers are kept, or the eight numbers of audit_token_t, kept as they are
//! under the same rule.
//!
//! A file event (create, rename, deleteextattr, gatekeeper_user_override, btm_launch_item_add,
//! openssh_login)
//! keeps less than a program start: schema_version, seq_num and time, the path of the program that did it
//! (process.executable.path) and who it is, and of the event only its path and what names it. For
//! create and rename, eslogger gives a destination as an existing file, `existing_file.path`, or
//! as a new path, `new_path.dir.path` and `new_path.filename`, which are joined here, with a
//! rename's `source`. For deleteextattr, it keeps `target` as a path and `extattr` as a text. For
//! gatekeeper_user_override, Endpoint Security's header gives `file` as a union: a path as text,
//! or a file with a path. No public sample of eslogger's JSON for this event is known to this
//! project, so the shape is taken from the header's union and not from a sample: it takes a
//! non-empty text under `file`, or an object with a path, and keeps `sha256` only when it arrives
//! as a text. For btm_launch_item_add, it keeps `item` and `executable_path` as they are, and of
//! `instigator` and `app` the path, signing_id and team_id. For openssh_login, a sign-in to this Mac
//! over SSH, it keeps the six fields of the event. A file event whose shape this does not know, or whose path eslogger marks as
//! truncated, is written as its kind with nothing in it, the numbers kept, so the reader counts it
//! as an unreadable file event and never as nothing.
//!
//! A line that is not JSON, not an object or has no event, and one that cannot be shaped for any
//! other reason, is written as the marker {"unreadable":true}: the reader counts it as a line that
//! could not be read, apart from what the kernel dropped, and the stream goes on. Nothing here
//! decides which event matters: it only keeps fields. It never ends by a panic on any input.
//!
//! How much eslogger may hold. eslogger never waits for its reader and drops nothing: what the
//! filter has not taken it holds in its own memory, with no bound, and on a Mac too busy to give
//! the filter its share it was seen to hold gigabytes. So the filter bounds that memory itself,
//! with the two numbers collect.sh gives it: `--sensor`, the pid launchd names for eslogger's
//! job, and `--bound`, in MiB (HELD_MIB there). How far behind the log falls is not measured.
//!
//! Every fiftieth line (the first line among them) is a look: it is always read and written
//! whole, and the filter asks macOS for the sensor's physical footprint (`ri_phys_footprint` of
//! `proc_pid_rusage`), the memory macOS counts as the process's own. What the sensor holds past
//! the bound is then seen at most fifty lines late. A footprint that cannot be read, as for a
//! process that is gone, changes nothing; the input ends by itself when the sensor is gone. A
//! footprint exactly at the bound, or at half of it, is not over it.
//!
//! A look whose footprint is over half the bound turns letting go on, and one at or under half
//! turns it off. While letting go, a line that is not a look and whose kind is create or rename is
//! written as its kind and numbers only
//! (`{"schema_version":N,"seq_num":N,"time":T,"event":{"<kind>":{}}}`), so the reader advances
//! that kind's numbering, counts one unreadable file event and opens uncertainty at once, while
//! program starts and the other file events are still written whole.
//!
//! A look whose footprint is over the bound ends the run: the filter writes the line it read at
//! that look and ends in silence with status 0. Such an end is the bound at work and no failure
//! of the scripts, and a line on the error stream would have the core call the level failing
//! until the next run wrote. collect.sh then asks launchd to stop eslogger, and what eslogger
//! held goes with it; launchd starts the filter again, which starts a new eslogger. The reader
//! counts the new run as a loss of unknown size for program starts and for file events. One look
//! is enough: a footprint is measured now, where a line's time may be an old line's.
//!
//! Connections. eslogger gives none. A writer outside this repository may write them into a named
//! pipe, `--connections`, one line each in the form docs/event-level.md gives, and what is kept of
//! them is a list as above (`ConnectionLine`). They go into the log in the order they came, each
//! held in memory until a line of eslogger with a later time was read, so the start of its process
//! stands before it, and written only with a line of eslogger, so that a log eslogger no longer
//! writes to is not kept fresh by them (`Connections`). Whether a writer is there is what the kernel says: the open
//! of the pipe returns when one opens it, and a read of nothing is that it went. Each is a line
//! of its own in the log, `{"schema_version":1,"event":{"connections":{"at":N,"attached":B}}}`,
//! and a run that begins with a writer there says so first.
//!
//! It writes what it holds whenever what its input had ready holds no whole line more, so no
//! line waits for a later one, and lines that arrive together leave together.
//!
//! Nothing here bounds the length of a line. A line holds what one event holds, and the largest
//! is a program start with its arguments and environment, which the kernel bounds (ARG_MAX, 1 MiB
//! on macOS), several times that once written as JSON.
//!
//! Where it differs from the jq filter it replaced (`filter.jq`), whose lines are otherwise the
//! same, byte for byte:
//! - A key the filter reads, the event's kind among them, given twice in its object makes the
//!   line the marker; jq took the last.
//! - A number kept is a whole number written as one, digits only, from 0 to 2^53 - 1. One with a
//!   fraction, an exponent or a minus sign is null whatever its value; jq took `1.0` and `1e3` as
//!   whole. A number serde_json cannot read at all, such as `1e400` past a double or `01`, makes
//!   the line the marker; jq wrote null for the first and read the second.
//! - A line that begins with a UTF-8 byte-order mark is the marker; jq read it.
//! - DEL in a text is written as the byte itself, where jq wrote `\u007f`.
//! - A lone UTF-16 surrogate escape (`\ud800`) in a text it reads, a key of an object it reads
//!   included, makes the line the marker; in a value it skips it changes nothing. jq refused the
//!   whole line for a lone leading one anywhere and read a lone trailing one as U+FFFD.
//! - Bytes that are not UTF-8 are read as U+FFFD, as jq did, but how many U+FFFD stand for one
//!   broken sequence may differ.
//! - jq refused a line nested deeper than about 250 levels anywhere. Here a value skipped is
//!   skipped whatever its depth, and a value kept that holds such nesting is of a shape not kept
//!   (null).

#![deny(unsafe_code)]

#[path = "filter/connections.rs"]
mod connections;

use connections::instant;
pub(crate) use connections::{Connections, HOLD};
use serde::Serialize;
use serde::de::{self, Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::borrow::Cow;
use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::marker::PhantomData;
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "usage: immunity-filter --sensor <pid> --bound <MiB> [--connections <FIFO>]";

/// The largest whole number the reader holds exactly: 2^53 - 1.
const MAX_WHOLE: u64 = 9_007_199_254_740_991;

/// One line in fifty is a look: the first, and every fiftieth after it.
const LOOK_EVERY: u32 = 50;

/// What the input and output are read and written in: 64 KiB. A pipe on macOS holds 16 to
/// 64 KiB, so a larger read gets no more.
pub(crate) const BUFFER: usize = 64 << 10;

/// How large a buffer of one line read or written may stay after its line: one grown past this
/// by a large line is given back after it. This is how long a large buffer is kept, not a limit
/// on a line.
const KEEP: usize = 1 << 20;

// ---------------------------------------------------------------------------------------------
// Reading: a value of any shape, of which a scalar or an object of shape T is kept.

/// The visitor's answers to scalars for a type that keeps none of them.
macro_rules! no_scalars {
    ($value:expr) => {
        fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
            Ok($value)
        }
        fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
            Ok($value)
        }
        fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
            Ok($value)
        }
        fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
            Ok($value)
        }
        fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
            Ok($value)
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok($value)
        }
    };
}

enum Val<'a, T> {
    Null,
    Bool(bool),
    /// A number: Some when it is written as a whole number, digits only, from 0 to 2^53 - 1.
    Num(Option<u64>),
    Str(Cow<'a, str>),
    Obj(T),
    Other,
}

struct ValVisitor<'a, T>(PhantomData<(&'a (), T)>);

impl<'de: 'a, 'a, T: Deserialize<'de>> Visitor<'de> for ValVisitor<'a, T> {
    type Value = Val<'a, T>;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Val::Bool(v))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Val::Num((v <= MAX_WHOLE).then_some(v)))
    }
    // A number with a minus sign, a fraction or an exponent is of a shape not kept, whatever its
    // value: serde_json gives those alone as i64 or f64.
    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(Val::Num(None))
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(Val::Num(None))
    }
    fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E> {
        Ok(Val::Str(Cow::Borrowed(v)))
    }
    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Val::Str(Cow::Owned(v.to_owned())))
    }
    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(Val::Str(Cow::Owned(v)))
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Val::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Val::Other)
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        T::deserialize(de::value::MapAccessDeserializer::new(map)).map(Val::Obj)
    }
}

impl<'de: 'a, 'a, T: Deserialize<'de>> Deserialize<'de> for Val<'a, T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(ValVisitor(PhantomData))
    }
}

type Scalar<'a> = Val<'a, IgnoredAny>;

fn text<'b, T>(v: &'b Option<Val<'_, T>>) -> Option<&'b str> {
    match v {
        Some(Val::Str(s)) => Some(s),
        _ => None,
    }
}
fn whole<T>(v: &Option<Val<'_, T>>) -> Option<u64> {
    match v {
        Some(Val::Num(n)) => *n,
        _ => None,
    }
}
fn flag<T>(v: &Option<Val<'_, T>>) -> Option<bool> {
    match v {
        Some(Val::Bool(b)) => Some(*b),
        _ => None,
    }
}

/// A list of texts: Some only when every element is a text.
struct Texts<'a>(Option<Vec<Cow<'a, str>>>);

impl<'de: 'a, 'a> Deserialize<'de> for Texts<'a> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<'a>(PhantomData<&'a ()>);
        impl<'de: 'a, 'a> Visitor<'de> for V<'a> {
            type Value = Texts<'a>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Texts<'a>, A::Error> {
                let mut all = Some(Vec::with_capacity(seq.size_hint().unwrap_or(8)));
                while let Some(v) = seq.next_element::<Scalar<'a>>()? {
                    match (v, &mut all) {
                        (Val::Str(s), Some(list)) => list.push(s),
                        _ => all = None,
                    }
                }
                Ok(Texts(all))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Texts<'a>, A::Error> {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(Texts(None))
            }
            no_scalars!(Texts(None));
        }
        d.deserialize_any(V(PhantomData))
    }
}

/// An audit token: an object of numbers, or the eight numbers of audit_token_t.
enum TokenVal<'a> {
    Obj(TokenObj<'a>),
    /// Some when the list has eight elements, each a whole number.
    Arr(Option<[u64; 8]>),
    Other,
}

#[derive(serde::Deserialize, Default)]
struct TokenObj<'a> {
    #[serde(borrow, default)]
    pid: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    pidversion: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    euid: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    egid: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    ruid: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    rgid: Option<Scalar<'a>>,
}

impl<'de: 'a, 'a> Deserialize<'de> for TokenVal<'a> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<'a>(PhantomData<&'a ()>);
        impl<'de: 'a, 'a> Visitor<'de> for V<'a> {
            type Value = TokenVal<'a>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<TokenVal<'a>, A::Error> {
                TokenObj::deserialize(de::value::MapAccessDeserializer::new(map)).map(TokenVal::Obj)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<TokenVal<'a>, A::Error> {
                let mut words = [0u64; 8];
                let mut n = 0usize;
                let mut ok = true;
                // Numbers are read as numbers; a text or anything else makes the list null.
                while let Some(v) = seq.next_element::<Scalar<'de>>()? {
                    match (v, words.get_mut(n)) {
                        (Val::Num(Some(w)), Some(word)) => *word = w,
                        _ => ok = false,
                    }
                    n = n.saturating_add(1);
                }
                Ok(TokenVal::Arr((ok && n == words.len()).then_some(words)))
            }
            no_scalars!(TokenVal::Other);
        }
        d.deserialize_any(V(PhantomData))
    }
}

#[derive(serde::Deserialize, Default)]
struct PathObj<'a> {
    #[serde(borrow, default)]
    path: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    path_truncated: Option<Scalar<'a>>,
}

/// A path: an object whose path is a text and not marked as cut short.
fn path_of<'b>(v: &'b Option<Val<'_, PathObj<'_>>>) -> Option<&'b str> {
    match v {
        Some(Val::Obj(p)) if !matches!(p.path_truncated, Some(Val::Bool(true))) => text(&p.path),
        _ => None,
    }
}

/// The path of an object, whatever its other fields: what a program start keeps.
fn path_in<'b>(v: &'b Option<Val<'_, PathObj<'_>>>) -> Option<&'b str> {
    match v {
        Some(Val::Obj(p)) => text(&p.path),
        _ => None,
    }
}

#[derive(serde::Deserialize, Default)]
struct Process<'a> {
    #[serde(borrow, default)]
    executable: Option<Val<'a, PathObj<'a>>>,
    #[serde(borrow, default)]
    audit_token: Option<TokenVal<'a>>,
    #[serde(borrow, default)]
    start_time: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    signing_id: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    team_id: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    is_platform_binary: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    codesigning_flags: Option<Scalar<'a>>,
}

#[derive(serde::Deserialize, Default)]
struct Target<'a> {
    #[serde(borrow, default)]
    executable: Option<Val<'a, PathObj<'a>>>,
    #[serde(borrow, default)]
    audit_token: Option<TokenVal<'a>>,
    #[serde(borrow, default)]
    start_time: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    parent_audit_token: Option<TokenVal<'a>>,
    #[serde(borrow, default)]
    responsible_audit_token: Option<TokenVal<'a>>,
    #[serde(borrow, default)]
    group_id: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    ppid: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    signing_id: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    team_id: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    is_platform_binary: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    codesigning_flags: Option<Scalar<'a>>,
}

#[derive(serde::Deserialize, Default)]
struct Exec<'a> {
    #[serde(borrow, default)]
    args: Option<Texts<'a>>,
    #[serde(borrow, default)]
    cwd: Option<Val<'a, PathObj<'a>>>,
    #[serde(borrow, default)]
    script: Option<Val<'a, PathObj<'a>>>,
    #[serde(borrow, default)]
    target: Option<Val<'a, Target<'a>>>,
}

#[derive(serde::Deserialize, Default)]
struct NewPath<'a> {
    #[serde(borrow, default)]
    dir: Option<Val<'a, PathObj<'a>>>,
    #[serde(borrow, default)]
    filename: Option<Scalar<'a>>,
}

#[derive(serde::Deserialize, Default)]
struct Destination<'a> {
    #[serde(borrow, default)]
    existing_file: Option<Val<'a, PathObj<'a>>>,
    #[serde(borrow, default)]
    new_path: Option<Val<'a, NewPath<'a>>>,
}

/// The body of every file event: each reads the fields
/// of its own kind.
#[derive(serde::Deserialize, Default)]
struct FileBody<'a> {
    #[serde(borrow, default)]
    destination: Option<Val<'a, Destination<'a>>>,
    #[serde(borrow, default)]
    source: Option<Val<'a, PathObj<'a>>>,
    #[serde(borrow, default)]
    target: Option<Val<'a, PathObj<'a>>>,
    #[serde(borrow, default)]
    extattr: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    file: Option<Val<'a, PathObj<'a>>>,
    #[serde(borrow, default)]
    sha256: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    item: Option<Val<'a, Item<'a>>>,
    #[serde(borrow, default)]
    executable_path: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    instigator: Option<Val<'a, Process<'a>>>,
    #[serde(borrow, default)]
    app: Option<Val<'a, Process<'a>>>,
    #[serde(borrow, default)]
    success: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    result_type: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    username: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    uid: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    source_address: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    source_address_type: Option<Scalar<'a>>,
}

/// `item` of a btm_launch_item_add (`es_btm_launch_item_t`).
#[derive(serde::Deserialize, Default)]
struct Item<'a> {
    #[serde(borrow, default)]
    item_type: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    legacy: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    managed: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    uid: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    item_url: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    app_url: Option<Scalar<'a>>,
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Exec,
    Create,
    Rename,
    DeleteExtattr,
    Gatekeeper,
    LaunchItem,
    SshLogin,
    Other,
}

fn kind_of(name: &str) -> Kind {
    match name {
        "exec" => Kind::Exec,
        "create" => Kind::Create,
        "rename" => Kind::Rename,
        "deleteextattr" => Kind::DeleteExtattr,
        "gatekeeper_user_override" => Kind::Gatekeeper,
        "btm_launch_item_add" => Kind::LaunchItem,
        "openssh_login" => Kind::SshLogin,
        _ => Kind::Other,
    }
}

// One body is read for each line and lives on the stack while the line is written, so its size
// costs nothing, while a box would cost an allocation for every program start.
#[allow(clippy::large_enum_variant)]
enum Body<'a> {
    Exec(Val<'a, Exec<'a>>),
    File(Val<'a, FileBody<'a>>),
    Other,
}

/// The event: its first key is its kind, and only that key's value is read. None when the event
/// is not an object with a key. The kind given twice is refused, as any key read is.
struct Event<'a>(Option<(Cow<'a, str>, Kind, Body<'a>)>);

/// A key of the event, borrowed from the line when it has no escape; a plain `Cow` is always
/// read as owned. An escaped key is owned and compared as decoded.
#[derive(serde::Deserialize)]
#[serde(transparent)]
struct Key<'a>(#[serde(borrow)] Cow<'a, str>);

impl<'de: 'a, 'a> Deserialize<'de> for Event<'a> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<'a>(PhantomData<&'a ()>);
        impl<'de: 'a, 'a> Visitor<'de> for V<'a> {
            type Value = Event<'a>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Event<'a>, A::Error> {
                let Some(Key(name)) = map.next_key::<Key<'a>>()? else {
                    return Ok(Event(None));
                };
                let kind = kind_of(&name);
                let body = match kind {
                    Kind::Exec => Body::Exec(map.next_value()?),
                    Kind::Other => {
                        map.next_value::<IgnoredAny>()?;
                        Body::Other
                    }
                    _ => Body::File(map.next_value()?),
                };
                while let Some(Key(key)) = map.next_key::<Key<'a>>()? {
                    if key == name {
                        return Err(de::Error::custom("the event's kind is given twice"));
                    }
                    map.next_value::<IgnoredAny>()?;
                }
                Ok(Event(Some((name, kind, body))))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Event<'a>, A::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Event(None))
            }
            no_scalars!(Event(None));
        }
        d.deserialize_any(V(PhantomData))
    }
}

#[derive(serde::Deserialize, Default)]
struct Msg<'a> {
    #[serde(borrow, default)]
    schema_version: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    version: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    seq_num: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    global_seq_num: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    time: Option<Scalar<'a>>,
    #[serde(borrow, default)]
    process: Option<Val<'a, Process<'a>>>,
    #[serde(borrow, default)]
    event: Option<Event<'a>>,
}

// ---------------------------------------------------------------------------------------------
// Writing: the line kept, with its keys in the order the reader and jq's lines have them. A
// program start holds `global_seq_num` fourth, which the reader looks for near the start.

#[derive(Serialize)]
struct PathOut<'b> {
    path: Option<&'b str>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum TokenOut {
    Owned {
        pid: Option<u64>,
        pidversion: Option<u64>,
        euid: Option<u64>,
        egid: Option<u64>,
        ruid: Option<u64>,
        rgid: Option<u64>,
    },
    Plain {
        pid: Option<u64>,
        pidversion: Option<u64>,
    },
    Words([u64; 8]),
    Null,
}

/// An audit token as it is kept: with its users and groups when `owned`.
fn token(v: &Option<TokenVal<'_>>, owned: bool) -> TokenOut {
    match v {
        Some(TokenVal::Obj(t)) if owned => TokenOut::Owned {
            pid: whole(&t.pid),
            pidversion: whole(&t.pidversion),
            euid: whole(&t.euid),
            egid: whole(&t.egid),
            ruid: whole(&t.ruid),
            rgid: whole(&t.rgid),
        },
        Some(TokenVal::Obj(t)) => TokenOut::Plain {
            pid: whole(&t.pid),
            pidversion: whole(&t.pidversion),
        },
        Some(TokenVal::Arr(Some(w))) => TokenOut::Words(*w),
        _ => TokenOut::Null,
    }
}

/// The process that acted: its image, who it is, when it started and who signed it.
#[derive(Serialize)]
struct ProcOut<'b> {
    executable: PathOut<'b>,
    audit_token: TokenOut,
    start_time: Option<&'b str>,
    signing_id: Option<&'b str>,
    team_id: Option<&'b str>,
    is_platform_binary: Option<bool>,
    codesigning_flags: Option<u64>,
}

fn proc_out<'b>(p: Option<&'b Process<'_>>, path: Option<&'b str>) -> ProcOut<'b> {
    match p {
        Some(p) => ProcOut {
            executable: PathOut { path },
            audit_token: token(&p.audit_token, true),
            start_time: text(&p.start_time),
            signing_id: text(&p.signing_id),
            team_id: text(&p.team_id),
            is_platform_binary: flag(&p.is_platform_binary),
            codesigning_flags: whole(&p.codesigning_flags),
        },
        None => ProcOut {
            executable: PathOut { path },
            audit_token: TokenOut::Null,
            start_time: None,
            signing_id: None,
            team_id: None,
            is_platform_binary: None,
            codesigning_flags: None,
        },
    }
}

#[derive(Serialize)]
struct TargetOut<'b> {
    executable: PathOut<'b>,
    audit_token: TokenOut,
    start_time: Option<&'b str>,
    parent_audit_token: TokenOut,
    responsible_audit_token: TokenOut,
    group_id: Option<u64>,
    ppid: Option<u64>,
    signing_id: Option<&'b str>,
    team_id: Option<&'b str>,
    is_platform_binary: Option<bool>,
    codesigning_flags: Option<u64>,
}

#[derive(Serialize)]
struct ExecBodyOut<'b> {
    args: Option<&'b [Cow<'b, str>]>,
    cwd: PathOut<'b>,
    script: Option<PathOut<'b>>,
    target: TargetOut<'b>,
}

#[derive(Serialize)]
struct ExecWrap<'b> {
    exec: ExecBodyOut<'b>,
}

#[derive(Serialize)]
struct ExecOut<'b> {
    schema_version: Option<u64>,
    version: Option<u64>,
    seq_num: Option<u64>,
    global_seq_num: Option<u64>,
    time: Option<&'b str>,
    process: ProcOut<'b>,
    event: ExecWrap<'b>,
}

/// `{"<kind>": value}`.
struct One<'b, T>(&'b str, T);

impl<T: Serialize> Serialize for One<'_, T> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut m = s.serialize_map(Some(1))?;
        m.serialize_entry(self.0, &self.1)?;
        m.end()
    }
}

#[derive(Serialize)]
struct Empty {}

/// A message of a kind no reader reads: its numbers and its kind with nothing in it.
#[derive(Serialize)]
struct OtherOut<'b> {
    schema_version: Option<u64>,
    version: Option<u64>,
    seq_num: Option<u64>,
    global_seq_num: Option<u64>,
    time: Option<&'b str>,
    event: One<'b, Empty>,
}

/// A file event it cannot shape, and a create or rename let go: its kind with nothing in it.
#[derive(Serialize)]
struct ShortOut<'b> {
    schema_version: Option<u64>,
    seq_num: Option<u64>,
    time: Option<&'b str>,
    event: One<'b, Empty>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum FileEventOut<'b> {
    Create {
        destination: Cow<'b, str>,
    },
    Rename {
        destination: Cow<'b, str>,
        source: &'b str,
    },
    DeleteExtattr {
        target: &'b str,
        extattr: &'b str,
    },
    Gatekeeper {
        file: &'b str,
        #[serde(skip_serializing_if = "Option::is_none")]
        sha256: Option<&'b str>,
    },
    LaunchItem {
        item: ItemOut<'b>,
        executable_path: Option<&'b str>,
        instigator: Option<SignedOut<'b>>,
        app: Option<SignedOut<'b>>,
    },
    SshLogin {
        success: bool,
        result_type: Option<u64>,
        username: Option<&'b str>,
        uid: Option<u64>,
        source_address: Option<&'b str>,
        source_address_type: Option<u64>,
    },
}

#[derive(Serialize)]
struct ItemOut<'b> {
    item_type: Option<u64>,
    legacy: Option<bool>,
    managed: Option<bool>,
    uid: Option<u64>,
    item_url: &'b str,
    app_url: Option<&'b str>,
}

/// A program an event names beside the process that acted: its image and who signed it.
#[derive(Serialize)]
struct SignedOut<'b> {
    executable: PathOut<'b>,
    signing_id: Option<&'b str>,
    team_id: Option<&'b str>,
}

fn signed_out<'b>(p: &'b Option<Val<'_, Process<'_>>>) -> Option<SignedOut<'b>> {
    let Some(Val::Obj(p)) = p else { return None };
    Some(SignedOut {
        executable: PathOut {
            path: path_of(&p.executable),
        },
        signing_id: text(&p.signing_id),
        team_id: text(&p.team_id),
    })
}

#[derive(Serialize)]
struct FileOut<'b> {
    schema_version: Option<u64>,
    seq_num: Option<u64>,
    time: Option<&'b str>,
    process: ProcOut<'b>,
    event: One<'b, FileEventOut<'b>>,
}

/// A destination: an existing file's path, or a new path's folder and name joined.
fn destination<'b>(v: &'b Option<Val<'_, Destination<'_>>>) -> Option<Cow<'b, str>> {
    let Some(Val::Obj(d)) = v else { return None };
    if let Some(Val::Obj(_)) = d.existing_file {
        return path_of(&d.existing_file).map(Cow::Borrowed);
    }
    let Some(Val::Obj(n)) = &d.new_path else {
        return None;
    };
    let name = text(&n.filename).filter(|s| !s.is_empty())?;
    let dir = path_of(&n.dir)?;
    let mut joined = String::with_capacity(dir.len() + 1 + name.len());
    joined.push_str(dir);
    if !dir.ends_with('/') {
        joined.push('/');
    }
    joined.push_str(name);
    Some(Cow::Owned(joined))
}

fn file_event<'b>(kind: Kind, body: &'b Val<'_, FileBody<'_>>) -> Option<FileEventOut<'b>> {
    let Val::Obj(b) = body else { return None };
    Some(match kind {
        Kind::Create => FileEventOut::Create {
            destination: destination(&b.destination)?,
        },
        Kind::Rename => FileEventOut::Rename {
            destination: destination(&b.destination)?,
            source: path_of(&b.source)?,
        },
        Kind::DeleteExtattr => FileEventOut::DeleteExtattr {
            target: path_of(&b.target)?,
            extattr: text(&b.extattr).filter(|s| !s.is_empty())?,
        },
        Kind::LaunchItem => {
            let Some(Val::Obj(i)) = &b.item else {
                return None;
            };
            FileEventOut::LaunchItem {
                item: ItemOut {
                    item_type: whole(&i.item_type),
                    legacy: flag(&i.legacy),
                    managed: flag(&i.managed),
                    uid: whole(&i.uid),
                    item_url: text(&i.item_url)?,
                    app_url: text(&i.app_url),
                },
                executable_path: text(&b.executable_path),
                instigator: signed_out(&b.instigator),
                app: signed_out(&b.app),
            }
        }
        Kind::SshLogin => FileEventOut::SshLogin {
            success: flag(&b.success)?,
            result_type: whole(&b.result_type),
            username: text(&b.username),
            uid: whole(&b.uid),
            source_address: text(&b.source_address),
            source_address_type: whole(&b.source_address_type),
        },
        _ => FileEventOut::Gatekeeper {
            file: match &b.file {
                Some(Val::Str(s)) if !s.is_empty() => s,
                _ => path_of(&b.file)?,
            },
            sha256: text(&b.sha256),
        },
    })
}

const MARKER: &[u8] = br#"{"unreadable":true}"#;

fn write_out<T: Serialize>(out: &mut Vec<u8>, value: &T) -> bool {
    serde_json::to_writer(out, value).is_ok()
}

/// Writes the line kept of one message, or the short line of a create or rename when `letting`.
/// False when the line is to be the marker.
fn write_kept(m: &Msg<'_>, letting: bool, out: &mut Vec<u8>) -> bool {
    let Some(Event(Some((name, kind, body)))) = &m.event else {
        return false;
    };
    let time = text(&m.time);
    let short = |out: &mut Vec<u8>| {
        write_out(
            out,
            &ShortOut {
                schema_version: whole(&m.schema_version),
                seq_num: whole(&m.seq_num),
                time,
                event: One(name, Empty {}),
            },
        )
    };
    match (kind, body) {
        (Kind::Create | Kind::Rename, _) if letting => short(out),
        (Kind::Exec, Body::Exec(e)) => {
            let empty_exec = Exec::default();
            let e = match e {
                Val::Obj(e) => e,
                _ => &empty_exec,
            };
            let empty_target = Target::default();
            let t = match &e.target {
                Some(Val::Obj(t)) => t,
                _ => &empty_target,
            };
            let (proc_path, proc) = match &m.process {
                Some(Val::Obj(p)) => (path_in(&p.executable), Some(p)),
                _ => (None, None),
            };
            write_out(
                out,
                &ExecOut {
                    schema_version: whole(&m.schema_version),
                    version: whole(&m.version),
                    seq_num: whole(&m.seq_num),
                    global_seq_num: whole(&m.global_seq_num),
                    time,
                    process: proc_out(proc, proc_path),
                    event: ExecWrap {
                        exec: ExecBodyOut {
                            args: e.args.as_ref().and_then(|a| a.0.as_deref()),
                            cwd: PathOut {
                                path: path_in(&e.cwd),
                            },
                            script: match &e.script {
                                Some(Val::Obj(_)) => {
                                    path_of(&e.script).map(|p| PathOut { path: Some(p) })
                                }
                                _ => None,
                            },
                            target: TargetOut {
                                executable: PathOut {
                                    path: path_in(&t.executable),
                                },
                                audit_token: token(&t.audit_token, true),
                                start_time: text(&t.start_time),
                                parent_audit_token: token(&t.parent_audit_token, false),
                                responsible_audit_token: token(&t.responsible_audit_token, false),
                                group_id: whole(&t.group_id),
                                ppid: whole(&t.ppid),
                                signing_id: text(&t.signing_id),
                                team_id: text(&t.team_id),
                                is_platform_binary: flag(&t.is_platform_binary),
                                codesigning_flags: whole(&t.codesigning_flags),
                            },
                        },
                    },
                },
            )
        }
        (_, Body::File(b)) => {
            let shaped = match &m.process {
                Some(Val::Obj(p)) => path_of(&p.executable)
                    .and_then(|path| Some((proc_out(Some(p), Some(path)), file_event(*kind, b)?))),
                _ => None,
            };
            match shaped {
                Some((process, event)) => write_out(
                    out,
                    &FileOut {
                        schema_version: whole(&m.schema_version),
                        seq_num: whole(&m.seq_num),
                        time,
                        process,
                        event: One(name, event),
                    },
                ),
                None => short(out),
            }
        }
        _ => write_out(
            out,
            &OtherOut {
                schema_version: whole(&m.schema_version),
                version: whole(&m.version),
                seq_num: whole(&m.seq_num),
                global_seq_num: whole(&m.global_seq_num),
                time,
                event: One(name, Empty {}),
            },
        ),
    }
}

/// Writes the line kept of one line read into `out`, the short line when `letting`, and its time
/// into `at` as times are compared (`instant`), nothing when it has none. False when the marker is
/// to be written in its place.
fn filter_line(line: &[u8], letting: bool, out: &mut Vec<u8>, at: &mut String) -> bool {
    // Bytes that are not UTF-8 are read as U+FFFD. The lossy reading goes a byte at a time, so
    // it is taken only for a line that is not UTF-8.
    let line = match std::str::from_utf8(line) {
        Ok(text) => Cow::Borrowed(text),
        Err(_) => String::from_utf8_lossy(line),
    };
    let Ok(Val::Obj(m)) = serde_json::from_str::<Val<'_, Msg<'_>>>(&line) else {
        return false;
    };
    at.push_str(text(&m.time).and_then(instant).unwrap_or_default());
    write_kept(&m, letting, out)
}

// ---------------------------------------------------------------------------------------------
// How much the sensor holds.

/// The physical footprint of the process `pid` in bytes, as macOS counts it
/// (`ri_phys_footprint` of `proc_pid_rusage`), or None when it cannot be read, as for a pid that
/// names no process.
#[allow(unsafe_code)]
pub(crate) fn footprint(pid: libc::pid_t) -> Option<u64> {
    let mut info = std::mem::MaybeUninit::<libc::rusage_info_v0>::zeroed();
    // SAFETY: with RUSAGE_INFO_V0, proc_pid_rusage writes at most one rusage_info_v0 into the
    // buffer it is given, and the buffer is one rusage_info_v0 as libc declares it, alive and
    // owned here for the whole call. It starts zeroed, every field is a number or an array of
    // bytes, so any bytes the call leaves are a valid value; it is read only when the call says
    // it succeeded.
    unsafe {
        (libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V0, info.as_mut_ptr().cast()) == 0)
            .then(|| info.assume_init().ri_phys_footprint)
    }
}

// ---------------------------------------------------------------------------------------------
// The run.

pub(crate) enum End {
    Eof,
    Bound,
}

/// Why a run ended other than at the end of its input or by the bound.
pub(crate) enum Failure {
    /// The output's reader is gone, as when rotatelogs ended: nothing is said, as a program
    /// killed by SIGPIPE says nothing.
    Gone,
    Read(std::io::Error),
    Write(std::io::Error),
}

fn failure_of(e: std::io::Error) -> Failure {
    if e.kind() == std::io::ErrorKind::BrokenPipe {
        Failure::Gone
    } else {
        Failure::Write(e)
    }
}

/// Filters every line of `input` into `output` with the bound `bound`, in bytes, on what the
/// sensor holds, which `held` measures, until the input ends or a look finds it over the bound,
/// with the connections that come meanwhile in their place.
pub(crate) fn run<R: Read, W: Write>(
    input: &mut BufReader<R>,
    output: &mut W,
    bound: u64,
    held: impl Fn() -> Option<u64>,
    connections: &Connections,
) -> Result<End, Failure> {
    connections.begin();
    let ended = lines(input, output, bound, held, connections);
    let mut out = Vec::new();
    connections.end(&mut out);
    let ended = ended?;
    output.write_all(&out).map_err(failure_of)?;
    output.flush().map_err(failure_of)?;
    Ok(ended)
}

fn lines<R: Read, W: Write>(
    input: &mut BufReader<R>,
    output: &mut W,
    bound: u64,
    held: impl Fn() -> Option<u64>,
    connections: &Connections,
) -> Result<End, Failure> {
    let half = bound / 2;
    let mut line = Vec::new();
    let mut out = Vec::new();
    let (mut at, mut before) = (String::new(), Vec::new());
    // Between lines: whether create and rename are let go, and how many lines are left before
    // the next look.
    let mut letting = false;
    let mut left = 0;
    loop {
        line.clear();
        // read_until itself reads again after an interrupted read.
        match input.read_until(b'\n', &mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => return Err(Failure::Read(e)),
        }
        if line.last() == Some(&b'\n') {
            line.pop();
        }
        out.clear();
        at.clear();
        before.clear();
        let look = left == 0;
        left = if look { LOOK_EVERY - 1 } else { left - 1 };
        if !filter_line(&line, letting && !look, &mut out, &mut at) {
            out.clear();
            out.extend_from_slice(MARKER);
        }
        // What the sensor holds is measured only at a look.
        let mut ends = false;
        if look {
            match held() {
                None => {}
                Some(h) if h > bound => ends = true,
                Some(h) => letting = h > half,
            }
        }
        out.push(b'\n');
        connections.pass(&at, &mut before);
        output.write_all(&before).map_err(failure_of)?;
        output.write_all(&out).map_err(failure_of)?;
        // What is ready holds no whole line more: one begun waits for the rest of it, and what
        // was kept goes out before.
        if ends || !input.buffer().contains(&b'\n') {
            output.flush().map_err(failure_of)?;
        }
        if ends {
            return Ok(End::Bound);
        }
        given_back(&mut line);
        given_back(&mut out);
        given_back(&mut before);
    }
    Ok(End::Eof)
}

/// Gives back a buffer grown past `KEEP` by a large line.
fn given_back(buffer: &mut Vec<u8>) {
    if buffer.capacity() > KEEP {
        *buffer = Vec::new();
    }
}

/// The sensor's pid, the bound in bytes and the connections' pipe, if any, from the arguments
/// (`USAGE`): a pid above 0 and a whole number of MiB from 0 up. A bound past what a count of bytes holds is
/// the most it holds.
fn args_of(args: &[String]) -> Option<(libc::pid_t, u64, Option<&Path>)> {
    let [sensor, pid, bound, mib, rest @ ..] = args else {
        return None;
    };
    let pipe = match rest {
        [] => None,
        [name, path] if name == "--connections" => Some(Path::new(path)),
        _ => return None,
    };
    (sensor == "--sensor" && bound == "--bound").then_some(())?;
    Some((
        pid.parse::<libc::pid_t>().ok().filter(|p| *p > 0)?,
        mib.parse::<u64>().ok()?.saturating_mul(1 << 20),
        pipe,
    ))
}

fn said(what: fmt::Arguments) {
    // Nothing more can be done when the error stream cannot be written either.
    let _ = writeln!(std::io::stderr(), "immunity-filter: {what}");
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let Some((sensor, bound, pipe)) = args_of(&args) else {
        said(format_args!(
            "{USAGE}, with the pid of the process whose memory is bounded and a whole number of \
             MiB from 0 up"
        ));
        return ExitCode::from(64);
    };
    let mut input = BufReader::with_capacity(BUFFER, std::io::stdin().lock());
    let mut output = std::io::BufWriter::with_capacity(BUFFER, std::io::stdout());
    static CONNECTIONS: Connections = Connections::new(HOLD);
    if let Some(pipe) = pipe.map(Path::to_owned) {
        std::thread::spawn(move || {
            if let Err(e) = CONNECTIONS.listen(&pipe) {
                said(format_args!("reading the connections' pipe: {e}"));
            }
        });
    }
    let held = || footprint(sensor);
    match run(&mut input, &mut output, bound, held, &CONNECTIONS) {
        Ok(_) => ExitCode::SUCCESS,
        Err(Failure::Gone) => ExitCode::from(74),
        Err(Failure::Read(e)) => {
            said(format_args!("reading eslogger's lines: {e}"));
            ExitCode::from(74)
        }
        Err(Failure::Write(e)) => {
            said(format_args!("writing the lines kept: {e}"));
            ExitCode::from(74)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::connections::{CONNECTION_LINE, connection_line};
    use super::*;
    use std::fs::File;
    use std::sync::Mutex;
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    /// A program start as eslogger writes one, keys in its order, with invented content and an
    /// environment.
    const START: &str = concat!(
        r#"{"schema_version":1,"version":10,"seq_num":1,"global_seq_num":1,"#,
        r#""time":"2026-10-04T00:00:02.000002Z","process":{"executable":{"path":"/bin/zsh","#,
        r#""path_truncated":false},"audit_token":{"pid":401,"pidversion":9401,"euid":501,"#,
        r#""egid":20,"ruid":501,"rgid":20}},"event":{"exec":{"env":["HOME=/Users/example","#,
        r#""INVENTED=value"],"args":["git","status"],"cwd":{"path":"/Users/example/dev/site"},"#,
        r#""target":{"executable":{"path":"/usr/bin/git"}}}}}"#
    );

    /// The time of the invented file events.
    const TIME: &str = "2026-10-04T00:00:02.000002Z";

    /// A program start numbered `seq`: `START` with its numbers changed.
    fn started(seq: u64) -> String {
        START.replacen(
            r#""seq_num":1,"global_seq_num":1,"#,
            &format!(r#""seq_num":{seq},"global_seq_num":{seq},"#),
            1,
        )
    }

    /// A file created, as eslogger writes one.
    fn created(seq: u64) -> String {
        format!(
            r#"{{"schema_version":1,"version":10,"seq_num":{seq},"global_seq_num":{seq},"time":"{TIME}","process":{{"executable":{{"path":"/usr/bin/touch","path_truncated":false}}}},"event":{{"create":{{"destination_type":0,"destination":{{"existing_file":{{"path":"/Users/example/a","path_truncated":false}}}}}}}}}}"#
        )
    }

    /// A file renamed, as eslogger writes one.
    fn renamed(seq: u64) -> String {
        format!(
            r#"{{"schema_version":1,"version":10,"seq_num":{seq},"global_seq_num":{seq},"time":"{TIME}","process":{{"executable":{{"path":"/bin/mv","path_truncated":false}}}},"event":{{"rename":{{"source":{{"path":"/Users/example/c","path_truncated":false}},"destination_type":0,"destination":{{"existing_file":{{"path":"/Users/example/b","path_truncated":false}}}}}}}}}}"#
        )
    }

    /// An extended attribute deleted, as eslogger writes one.
    fn unquarantined(seq: u64) -> String {
        format!(
            r#"{{"schema_version":1,"version":10,"seq_num":{seq},"global_seq_num":{seq},"time":"{TIME}","process":{{"executable":{{"path":"/usr/bin/xattr","path_truncated":false}}}},"event":{{"deleteextattr":{{"target":{{"path":"/Users/example/tool.dmg","path_truncated":false}},"extattr":"com.apple.quarantine"}}}}}}"#
        )
    }

    /// A Gatekeeper override, in the shape the filter takes.
    fn overridden(seq: u64) -> String {
        format!(
            r#"{{"schema_version":1,"version":10,"seq_num":{seq},"global_seq_num":{seq},"time":"{TIME}","process":{{"executable":{{"path":"/usr/libexec/syspolicyd","path_truncated":false}}}},"event":{{"gatekeeper_user_override":{{"file":"/Applications/Invented.app","sha256":"0011"}}}}}}"#
        )
    }

    /// `count` lines from `make`, numbered from 1, each with its newline.
    fn lines(count: u64, make: impl Fn(u64) -> String) -> Vec<u8> {
        (1..=count)
            .flat_map(|n| format!("{}\n", make(n)).into_bytes())
            .collect()
    }

    /// A bound for the tests of the rules, in bytes, and half of it.
    const BOUND: u64 = 64 << 20;
    const HALF: u64 = BOUND / 2;

    /// The lines written for `input`, run with `bound` in bytes and, at each look in turn, the
    /// footprint `held` gives, none once it gives no more.
    fn filtered(input: &[u8], bound: u64, held: &[Option<u64>]) -> Vec<String> {
        let looks = std::cell::Cell::new(0);
        let measure = || {
            let n = looks.get();
            looks.set(n + 1);
            held.get(n).copied().flatten()
        };
        let mut output = Vec::new();
        let none = Connections::new(HOLD);
        let ended = run(
            &mut BufReader::new(input),
            &mut output,
            bound,
            measure,
            &none,
        );
        assert!(ended.is_ok());
        String::from_utf8(output)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// The line kept of `line`, written whole.
    fn whole(line: &str) -> String {
        filtered(line.as_bytes(), u64::MAX, &[]).remove(0)
    }

    /// The short line of a create or rename let go, numbered `seq`.
    fn short(kind: &str, seq: u64) -> String {
        format!(
            r#"{{"schema_version":1,"seq_num":{seq},"time":"{TIME}","event":{{"{kind}":{{}}}}}}"#
        )
    }

    /// The output of a run, shared with the input that looks at it.
    #[derive(Clone, Default)]
    struct Shared(std::sync::Arc<Mutex<Vec<u8>>>);

    impl Write for Shared {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// An input given in `parts`, one a read, that records at each read what the output was
    /// given so far.
    struct Parts {
        parts: Vec<Vec<u8>>,
        output: Shared,
        seen: Vec<Vec<u8>>,
    }

    impl Read for Parts {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.seen.push(self.output.0.lock().unwrap().clone());
            if self.parts.is_empty() {
                return Ok(0);
            }
            let part = self.parts.remove(0);
            buf[..part.len()].copy_from_slice(&part);
            Ok(part.len())
        }
    }

    #[test]
    fn a_whole_line_is_written_before_the_rest_of_the_next_one_arrives() {
        // collect.sh's reader sees a program start as soon as eslogger has written it, even when
        // the first bytes of the next one came with it and the rest of that one is late.
        let (head, tail) = START.split_at(10);
        let output = Shared::default();
        let mut input = BufReader::with_capacity(
            BUFFER,
            Parts {
                parts: vec![
                    format!("{START}\n{head}").into_bytes(),
                    format!("{tail}\n").into_bytes(),
                ],
                output: output.clone(),
                seen: Vec::new(),
            },
        );
        // Written through a buffer, as main writes, so only a flush reaches the output.
        let mut sink = std::io::BufWriter::with_capacity(BUFFER, output.clone());
        let none = Connections::new(HOLD);
        assert!(run(&mut input, &mut sink, BOUND, || None, &none).is_ok());
        let first = format!("{}\n", whole(START));
        assert_eq!(input.get_ref().seen[1], first.as_bytes());
        assert_eq!(
            *output.0.lock().unwrap(),
            [first.as_bytes(), first.as_bytes()].concat()
        );
    }

    #[test]
    fn a_line_it_cannot_take_is_the_marker_and_the_run_goes_on_without_a_panic() {
        // A line an attacker can shape never ends the run: each broken line below is written
        // as the marker, and the program start after it is written whole. Nesting far deeper
        // than serde_json's limit, in a value kept and in one skipped, is read without a panic.
        let text = START;
        let deep = format!("{}{}", "[".repeat(1_000_000), "]".repeat(1_000_000));
        let broken: Vec<Vec<u8>> = vec![
            b"not json {".to_vec(),
            b"".to_vec(),
            b"[1,2]".to_vec(),
            br#"{"event":{}}"#.to_vec(),
            text.as_bytes()[..text.len() / 2].to_vec(),
            // A lone surrogate escape in an argument, which is kept.
            text.replacen(r#""args":["git""#, r#""args":["\ud800git""#, 1)
                .into_bytes(),
            text.replacen(r#""args":["git""#, r#""args":["\udc00git""#, 1)
                .into_bytes(),
            // A key read given twice: a number, and the event's kind.
            text.replacen(r#""seq_num":1,"#, r#""seq_num":1,"seq_num":2,"#, 1)
                .into_bytes(),
            format!(r#"{},"exec":{{}}}}}}"#, &text[..text.len() - 2]).into_bytes(),
            // A number outside a double in a field kept.
            text.replacen(r#""seq_num":1,"#, r#""seq_num":1e400,"#, 1)
                .into_bytes(),
            // A raw control character in a text.
            text.replacen("status", "sta\u{1}tus", 1).into_bytes(),
        ];
        let mut input = Vec::new();
        for line in &broken {
            input.extend_from_slice(line);
            input.push(b'\n');
            input.extend_from_slice(text.as_bytes());
            input.push(b'\n');
        }
        let whole = whole(text);
        let got = filtered(&input, u64::MAX, &[]);
        assert_eq!(got.len(), broken.len() * 2);
        for (n, pair) in got.chunks(2).enumerate() {
            assert_eq!(pair, [r#"{"unreadable":true}"#, whole.as_str()], "line {n}");
        }
        // Nesting, bytes that are not UTF-8 and a lone surrogate in a value skipped keep the line.
        let odd: Vec<Vec<u8>> = vec![
            text.replacen(r#""env":["#, &format!(r#""env":[{deep},"#), 1)
                .into_bytes(),
            text.replacen(
                r#""args":["git","status"]"#,
                &format!(r#""args":{deep}"#),
                1,
            )
            .into_bytes(),
            text.replacen("INVENTED=", r"\ud800INVENTED=", 1)
                .into_bytes(),
            text.replacen("status", "sta\u{1}tus", 1)
                .bytes()
                .map(|b| if b == 1 { 0xff } else { b })
                .collect(),
        ];
        let input: Vec<u8> = odd
            .iter()
            .flat_map(|l| [l.as_slice(), b"\n"].concat())
            .collect();
        let got = filtered(&input, u64::MAX, &[]);
        assert_eq!(got[0], whole);
        assert_eq!(
            got[1],
            whole.replacen(r#""args":["git","status"]"#, r#""args":null"#, 1)
        );
        assert_eq!(got[2], whole);
        assert_eq!(got[3], whole.replacen("status", "sta\u{fffd}tus", 1));
    }

    #[test]
    fn a_look_that_finds_the_sensor_over_the_bound_writes_its_line_and_ends_the_run() {
        // Over the bound at the first look, only line 1 is written. Under half at line 1 and over
        // the bound at line 51, lines 1 to 51 are, the last whole. While letting go, the look's
        // line 51 is still written whole before the end. A look whose line is the marker is a
        // look all the same. With a bound of 0, anything held is over it, and nothing is not.
        let input = lines(120, created);
        assert_eq!(
            filtered(&input, BOUND, &[Some(BOUND + 1)]),
            [whole(&created(1))]
        );
        let got = filtered(&input, BOUND, &[Some(0), Some(BOUND + 1)]);
        let want: Vec<String> = (1..=51).map(|n| whole(&created(n))).collect();
        assert_eq!(got, want);
        let got = filtered(&input, BOUND, &[Some(HALF + 1), Some(BOUND + 1)]);
        assert_eq!(got.len(), 51);
        assert_eq!(got[49], short("create", 50));
        assert_eq!(got[50], whole(&created(51)));
        let unreadable = [b"not json\n".as_slice(), &input].concat();
        assert_eq!(
            filtered(&unreadable, BOUND, &[Some(BOUND + 1)]),
            [r#"{"unreadable":true}"#]
        );
        assert_eq!(filtered(&input, 0, &[Some(1)]).len(), 1);
        assert_eq!(filtered(&input, 0, &[Some(0); 3]).len(), 120);
    }

    #[test]
    fn over_half_the_bound_create_and_rename_are_let_go_and_other_kinds_and_every_look_stay_whole()
    {
        // Over half at lines 1 and 51. Between and after them each create and rename is its kind
        // and numbers only, with its time; program starts, deleteextattr and
        // gatekeeper_user_override are whole, and so are the lines of the looks, renames both.
        let make = |n: u64| match n % 5 {
            0 => created(n),
            1 => renamed(n),
            2 => started(n),
            3 => unquarantined(n),
            _ => overridden(n),
        };
        let got = filtered(&lines(60, make), BOUND, &[Some(HALF + 1), Some(HALF + 1)]);
        let want: Vec<String> = (1..=60)
            .map(|n| match n % 5 {
                0 => short("create", n),
                1 if n != 1 && n != 51 => short("rename", n),
                _ => whole(&make(n)),
            })
            .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn at_or_under_half_the_bound_create_and_rename_are_written_whole_again() {
        // Over half at line 1, exactly at half at line 51, over half at line 101, nothing held at
        // line 151: each look decides alone.
        let got = filtered(
            &lines(200, created),
            BOUND,
            &[Some(HALF + 1), Some(HALF), Some(HALF + 1), Some(0)],
        );
        assert_eq!(got.len(), 200);
        assert_eq!(got[1], short("create", 2));
        assert_eq!(got[51], whole(&created(52)));
        assert_eq!(got[101], short("create", 102));
        assert_eq!(got[151], whole(&created(152)));
    }

    #[test]
    fn a_footprint_exactly_at_half_the_bound_or_at_the_bound_is_not_over_it() {
        // Exactly at half at every look lets nothing go; exactly at the bound at every look ends
        // nothing and lets create and rename go.
        let input = lines(120, created);
        let want: Vec<String> = (1..=120).map(|n| whole(&created(n))).collect();
        assert_eq!(filtered(&input, BOUND, &[Some(HALF); 3]), want);
        let got = filtered(&input, BOUND, &[Some(BOUND); 3]);
        assert_eq!(got.len(), 120);
        assert_eq!(got[119], short("create", 120));
    }

    #[test]
    fn a_footprint_that_cannot_be_read_changes_nothing() {
        // Letting go stays on across a look that reads nothing, and stays off across one, and
        // no such look ends the run, not even with a bound of 0.
        let input = lines(200, created);
        let got = filtered(&input, BOUND, &[Some(HALF + 1), None, Some(0), None]);
        assert_eq!(got.len(), 200);
        assert_eq!(got[51], short("create", 52));
        assert_eq!(got[151], whole(&created(152)));
        assert_eq!(filtered(&input, 0, &[None; 4]).len(), 200);
    }

    #[test]
    fn a_buffer_grown_past_keep_is_given_back_and_a_smaller_one_is_kept() {
        for (capacity, kept) in [(KEEP + 1, false), (KEEP, true), (1_000, true)] {
            let mut buffer = Vec::with_capacity(capacity);
            let before = buffer.capacity();
            given_back(&mut buffer);
            assert_eq!(
                buffer.capacity(),
                if kept { before } else { 0 },
                "{capacity}"
            );
        }
    }

    #[test]
    fn the_arguments_are_the_sensor_s_pid_above_0_and_a_bound_in_whole_mib_from_0_up_and_nothing_else()
     {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let max = u64::MAX.to_string();
        for (given, taken) in [
            (["--sensor", "401", "--bound", "1024"], (401, 1 << 30)),
            (["--sensor", "1", "--bound", "0"], (1, 0)),
            (
                ["--sensor", "401", "--bound", max.as_str()],
                (401, u64::MAX),
            ),
        ] {
            let mut given = args(&given);
            assert_eq!(args_of(&given), Some((taken.0, taken.1, None)), "{given:?}");
            given.extend(args(&["--connections", "/run/a.fifo"]));
            let pipe = Some(Path::new("/run/a.fifo"));
            assert_eq!(args_of(&given), Some((taken.0, taken.1, pipe)), "{given:?}");
        }
        for refused in [
            &["--bound", "30"][..],
            &["--sensor", "401"],
            &["--bound", "1024", "--sensor", "401"],
            &["--sensor", "0", "--bound", "1024"],
            &["--sensor", "-401", "--bound", "1024"],
            &["--sensor", "eslogger", "--bound", "1024"],
            &["--sensor", "401", "--bound", "-1"],
            &["--sensor", "401", "--bound", "1.5"],
            &["--sensor", "401", "--bound", "inf"],
            &["--sensor", "401", "--bound", ""],
            &["--sensor", "401", "--behind", "30"],
            &["--sensor", "401", "--bound", "1024", "--bound"],
            &["--sensor", "401", "--bound", "1024", "--connections"],
            &[],
        ] {
            assert_eq!(args_of(&args(refused)), None, "{refused:?}");
        }
    }

    #[test]
    fn the_footprint_of_a_living_process_is_some_bytes_and_of_a_pid_that_names_no_process_none() {
        let own = footprint(std::process::id() as libc::pid_t);
        assert!(own.is_some_and(|bytes| bytes > 0), "{own:?}");
        let mut ended = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let pid = ended.id() as libc::pid_t;
        ended.wait().unwrap();
        assert_eq!(footprint(pid), None);
    }

    /// An output that fails every write with `kind`.
    struct Failing(std::io::ErrorKind);

    impl Write for Failing {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(self.0.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(self.0.into())
        }
    }

    #[test]
    fn an_output_whose_reader_is_gone_ends_the_run_as_gone_and_any_other_failure_as_a_write() {
        let input = format!("{START}\n");
        let ended = |kind| {
            let mut input = BufReader::new(input.as_bytes());
            let none = Connections::new(HOLD);
            run(&mut input, &mut Failing(kind), BOUND, || None, &none)
        };
        assert!(matches!(
            ended(std::io::ErrorKind::BrokenPipe),
            Err(Failure::Gone)
        ));
        assert!(matches!(
            ended(std::io::ErrorKind::PermissionDenied),
            Err(Failure::Write(_))
        ));
    }

    /// A connection as its writer gives one, numbered `seq`, at `time`, with `more` in it.
    fn connection(seq: u64, time: &str, more: &str) -> String {
        format!(
            r#"{{"schema_version":1,"seq_num":{seq},"time":"{time}","event":{{"connection":{{"pid":402,"pid_version":9002,"direction":"out","protocol":6,"remote_address":"198.51.100.7","remote_port":443{more}}}}}}}"#
        )
    }

    /// The marker without its time.
    fn came(attached: bool) -> String {
        format!(r#""attached":{attached}}}}}}}"#)
    }

    /// A run of the filter in a thread, its sensor a pipe the test writes and its connections'
    /// a FIFO in a folder of its own.
    struct Running {
        dir: std::path::PathBuf,
        sensor: Option<std::io::PipeWriter>,
        output: Shared,
        connections: &'static Connections,
        run: Option<std::thread::JoinHandle<bool>>,
    }

    impl Running {
        fn new(name: &str, hold: Duration) -> Running {
            let dir = std::env::temp_dir().join(format!("filter-{name}-{}", std::process::id()));
            std::fs::create_dir(&dir).unwrap();
            let fifo = dir.join("connections.fifo");
            let made = std::process::Command::new("/usr/bin/mkfifo")
                .arg(&fifo)
                .status();
            assert!(made.unwrap().success());
            let connections: &'static Connections = Box::leak(Box::new(Connections::new(hold)));
            std::thread::spawn(move || connections.listen(&fifo));
            let (input, sensor) = std::io::pipe().unwrap();
            let output = Shared::default();
            let mut sink = output.clone();
            let run = std::thread::spawn(move || {
                let mut input = BufReader::new(input);
                run(&mut input, &mut sink, BOUND, || None, connections).is_ok()
            });
            Running {
                dir,
                sensor: Some(sensor),
                output,
                connections,
                run: Some(run),
            }
        }

        fn says(&mut self, line: &str) {
            writeln!(self.sensor.as_ref().unwrap(), "{line}").unwrap();
        }

        /// A writer that opens the pipe without waiting, as one has to.
        fn writer(&self) -> File {
            use std::os::unix::fs::OpenOptionsExt;
            let fifo = self.dir.join("connections.fifo");
            let begun = Instant::now();
            loop {
                let mut open = std::fs::OpenOptions::new();
                match open.write(true).custom_flags(libc::O_NONBLOCK).open(&fifo) {
                    Ok(f) => return f,
                    Err(e) => assert!(begun.elapsed() < Duration::from_secs(20), "{e}"),
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }

        /// Waits until `n` lines are held.
        fn holds(&self, n: usize) {
            let begun = Instant::now();
            while self.connections.held() != n {
                assert!(begun.elapsed() < Duration::from_secs(20), "{n}");
                std::thread::sleep(Duration::from_millis(1));
            }
        }

        /// The lines written, once there are `n`.
        fn wrote(&self, n: usize) -> Vec<String> {
            let begun = Instant::now();
            loop {
                let text = String::from_utf8(self.output.0.lock().unwrap().clone()).unwrap();
                let lines: Vec<String> = text.lines().map(str::to_string).collect();
                if lines.len() >= n {
                    return lines;
                }
                assert!(begun.elapsed() < Duration::from_secs(20), "{lines:?}");
                std::thread::sleep(Duration::from_millis(1));
            }
        }

        /// The sensor ends, and with it the run: everything written.
        fn ended(mut self) -> Vec<String> {
            self.sensor = None;
            assert!(self.run.take().unwrap().join().unwrap());
            self.wrote(0)
        }
    }

    impl Drop for Running {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn a_connection_is_written_after_the_starts_before_it_though_it_came_first() {
        // Both in one millisecond. A line of the same time does not let it go, one later does,
        // whatever that line is of, and one let go keeps the order it came in.
        let mut r = Running::new("order", HOLD);
        r.says(&started(1));
        r.wrote(1);
        let mut w = r.writer();
        let mine = connection(1, "2026-10-04T00:00:02.0005Z", "");
        let next = connection(2, "2026-10-04T00:00:02.0004Z", r#","local_port":50000"#);
        write!(w, "{mine}\n{next}\n").unwrap();
        r.holds(3);
        let at = |seq, time: &str| started(seq).replacen(TIME, time, 1);
        r.says(&at(2, "2026-10-04T00:00:02.000499Z"));
        r.says(&at(3, "2026-10-04T00:00:02.000500Z"));
        r.says(r#"{"schema_version":1,"time":"2026-10-04T00:00:02.000501Z","event":{"fork":{}}}"#);
        let got = r.ended();
        assert!(got[1].ends_with(&came(true)), "{}", got[1]);
        assert!(got[2].contains(r#""seq_num":2,"global"#), "{}", got[2]);
        assert!(got[3].contains(r#""seq_num":3,"global"#), "{}", got[3]);
        assert_eq!(got[4..6], [mine, next]);
        assert!(got[6].contains("fork"), "{}", got[6]);
    }

    #[test]
    fn a_connection_held_so_long_is_written_with_the_next_line_and_never_while_the_sensor_is_silent()
     {
        // A sensor far behind passes its time too late. A silent one leaves the log not written
        // to, which is what tells that nothing is recorded.
        let hold = Duration::from_millis(200);
        let mut r = Running::new("hold", hold);
        r.says(&started(1));
        r.wrote(1);
        let mut w = r.writer();
        let line = connection(1, "2026-10-04T00:00:03Z", "");
        writeln!(w, "{line}").unwrap();
        r.holds(2);
        std::thread::sleep(2 * hold);
        assert_eq!(r.wrote(0).len(), 1);
        r.says(&started(2));
        let got = r.wrote(4);
        assert!(got[1].ends_with(&came(true)), "{}", got[1]);
        assert_eq!(got[2], line);
        assert!(got[3].contains(r#""seq_num":2,"global"#), "{}", got[3]);
    }

    #[test]
    fn nothing_is_written_of_a_run_in_which_the_sensor_says_nothing() {
        // As an eslogger macOS refuses: the log not written to is what tells it.
        let r = Running::new("refused", HOLD);
        let mut w = r.writer();
        writeln!(w, "{}", connection(1, TIME, "")).unwrap();
        r.holds(2);
        assert!(r.ended().is_empty());
    }

    #[test]
    fn that_a_writer_came_and_went_is_written_each_time_and_nothing_between_two_is_lost() {
        let mut r = Running::new("markers", HOLD);
        r.says(&started(1));
        r.wrote(1);
        for n in 0..3u64 {
            let mut w = r.writer();
            writeln!(w, "{}", connection(n, "2026-10-04T00:00:01Z", "")).unwrap();
            drop(w);
            r.holds(3);
            r.says(&started(2 + n));
            let from = 1 + 4 * n as usize;
            let got = r.wrote(from + 4);
            let got = &got[from..];
            let (at, said) = got[0].split_once(",\"attached\"").unwrap();
            let at = at.rsplit_once(':').unwrap().1.parse::<u64>().unwrap();
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
            assert!(now.as_secs() - at < 60, "{at}");
            assert_eq!(format!("\"attached\"{said}"), came(true));
            assert_eq!(got[1], connection(n, "2026-10-04T00:00:01Z", ""));
            assert!(got[2].ends_with(&came(false)), "{}", got[2]);
        }
    }

    #[test]
    fn a_run_begins_with_the_writer_that_is_there_already() {
        let connections = Connections::new(HOLD);
        connections.attached(Some(7));
        let mut output = Vec::new();
        for _ in 0..2 {
            let line = format!("{START}\n");
            let mut input = BufReader::new(line.as_bytes());
            assert!(run(&mut input, &mut output, BOUND, || None, &connections).is_ok());
        }
        let text = String::from_utf8(output).unwrap();
        let there = r#"{"schema_version":1,"event":{"connections":{"at":7,"attached":true}}}"#;
        assert_eq!(text, format!("{there}\n{}\n", whole(START)).repeat(2));
    }

    #[test]
    fn a_line_of_a_connection_too_long_or_not_of_the_form_is_the_marker_and_the_next_is_read() {
        let good = connection(
            9,
            "2026-10-04T00:00:01Z",
            r#","remote_name":"www.example.com""#,
        );
        let name = |n: usize| {
            let more = format!(r#","remote_name":"{}""#, "a".repeat(n));
            connection(1, TIME, &more)
        };
        let short = CONNECTION_LINE as usize - 1 - name(0).len();
        assert_eq!(
            connection_line(name(short).as_bytes()).unwrap().0.len(),
            4095
        );
        let of = |from: &str, to: &str| good.replacen(from, to, 1);
        for bad in [
            name(short + 1),
            name(20_000),
            "not json".into(),
            of(r#""schema_version":1"#, r#""schema_version":2"#),
            of(r#""seq_num":9"#, r#""seq_num":-9"#),
            of(r#""seq_num":9"#, r#""seq_num":9007199254740992"#),
            of("2026-10-04T00:00:01Z", "2026-10-04 00:00:01Z"),
            of("2026-10-04T00:00:01Z", "2026-10-04T00:00:01"),
            of("2026-10-04T00:00:01Z", "2026-10-04T00:00Z"),
            of(r#""pid":402"#, r#""pid":"402""#),
            of(r#""pid_version":9002,"#, ""),
            of("198.51.100.7", "www.example.com"),
            of(r#""remote_port":443"#, r#""remote_port":65536"#),
            of(
                r#""remote_name":"#,
                r#""local_address":"none","remote_name":"#,
            ),
            of(r#""direction":"out""#, r#""direction":"both""#),
            of(r#""event":{"#, r#""event":{"started":{},"#),
        ] {
            let mut r = Running::new("form", HOLD);
            r.says(&started(1));
            r.wrote(1);
            let mut w = r.writer();
            let (bad, good) = (format!("{bad}\n"), format!("{good}\n"));
            for part in bad.as_bytes().chunks(4096).chain([good.as_bytes()]) {
                while let Err(e) = w.write_all(part) {
                    assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock);
                }
            }
            r.holds(3);
            let got = r.ended();
            assert_eq!(
                got[2..],
                [r#"{"unreadable":true}"#, good.trim_end()],
                "{bad}"
            );
        }
        // What the form does not name is not written on.
        let more = of(r#""pid":402"#, r#""invented":"x","pid":402"#);
        assert_eq!(connection_line(more.as_bytes()).unwrap().0, good.as_bytes());
        let begun = r#"{"schema_version":1,"seq_num":0,"time":"2026-10-04T00:00:01Z","event":{"started":{}}}"#;
        assert_eq!(
            connection_line(begun.as_bytes()).unwrap().0,
            begun.as_bytes()
        );
    }
}
