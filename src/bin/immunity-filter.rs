//! The event level's filter, run as root by `scripts/event-level/collect.sh` between Apple's
//! eslogger and Apple's rotatelogs:
//!
//!   immunity-filter --bound <seconds>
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
//! purpose: it shares no module with `immunity`, uses `serde` and `serde_json` and nothing else,
//! and has no unsafe code. Every byte of JSON is read by serde_json, into types that name only
//! the fields kept: everything else is skipped by the parser without being built. serde_json's
//! limit on nesting stays on, and what it skips it skips without recursion.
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
//! A file event (create, rename, deleteextattr, gatekeeper_user_override) keeps less than a
//! program start: schema_version, seq_num and time, the path of the program that did it
//! (process.executable.path) and who it is, and of the event only its path and what names it. For
//! create and rename, eslogger gives a destination as an existing file, `existing_file.path`, or
//! as a new path, `new_path.dir.path` and `new_path.filename`, which are joined here, with a
//! rename's `source`. For deleteextattr, it keeps `target` as a path and `extattr` as a text. For
//! gatekeeper_user_override, Endpoint Security's header gives `file` as a union: a path as text,
//! or a file with a path. No public sample of eslogger's JSON for this event is known to this
//! project, so the shape is taken from the header's union and not from a sample: it takes a
//! non-empty text under `file`, or an object with a path, and keeps `sha256` only when it arrives
//! as a text. A file event whose shape this does not know, or whose path eslogger marks as
//! truncated, is written as its kind with nothing in it, the numbers kept, so the reader counts it
//! as an unreadable file event and never as nothing.
//!
//! A line that is not JSON, not an object or has no event, and one that cannot be shaped for any
//! other reason, is written as the marker {"unreadable":true}: the reader counts it as a line that
//! could not be read, apart from what the kernel dropped, and the stream goes on. Nothing here
//! decides which event matters: it only keeps fields. It never ends by a panic on any input.
//!
//! How far behind the log may fall. eslogger never waits for its reader and drops nothing: what
//! the filter has not taken it holds in its own memory, with no bound, and on a Mac too busy to
//! give the filter its share it was seen to hold gigabytes while the log fell many minutes behind.
//! So the filter bounds the delay itself, with the one number collect.sh gives it, `--bound`
//! (BEHIND there). The bound holds while the times the filter looks at are ones it can read and
//! the clock does not step: a time it cannot read changes nothing, and a line dated ahead of the
//! clock, as after the clock is set back, is not late.
//!
//! Every fiftieth line (the first line among them) is always read and written whole, and its
//! `time` is compared with the clock, to the second. Only eslogger's form in UTC is read
//! (2026-10-04T00:00:02.910230074Z, with any number of digits after the seconds, or none). A
//! delay is then seen at most fifty lines late.
//!
//! Letting go, like the end of the run, takes two looks in a row over its threshold: two looks in
//! a row more than half the bound behind turn it on, one look at or under half the bound turns it
//! off, and a look whose time gives no delay changes nothing. While letting go, a line that is not
//! a look and whose kind is create or rename is written as its kind and numbers only
//! (`{"schema_version":N,"seq_num":N,"time":T,"event":{"<kind>":{}}}`), so the reader advances
//! that kind's numbering, counts one unreadable file event and opens uncertainty at once, while
//! program starts, deleteextattr and gatekeeper_user_override are still written whole.
//!
//! A look whose time is more than the bound behind the clock is a late look. A look at or under
//! the bound, or ahead of the clock, clears the late look. When two looks in a row are late, the
//! filter writes the line it read at the second one and ends in silence with status 0: such an end
//! is the bound at work and no failure of the scripts, and a line on the error stream would have
//! the core call the level failing until the next run wrote. collect.sh then asks launchd to stop
//! eslogger, and what eslogger held goes with it; launchd starts the filter again, which starts a
//! new eslogger. The reader counts the new run as a loss of unknown size for program starts and
//! for file events. Requiring two looks in a row keeps one old line among fresh ones, as after a
//! Mac wakes from sleep, from letting events go or ending the run.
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
//! - A time before 1970 at a look counts as no delay.
//! - A time whose day does not exist is read as the day it counts to; jq gave no delay.
//! - jq refused a line nested deeper than about 250 levels anywhere. Here a value skipped is
//!   skipped whatever its depth, and a value kept that holds such nesting is of a shape not kept
//!   (null).

#![forbid(unsafe_code)]

use serde::Serialize;
use serde::de::{self, Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::borrow::Cow;
use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::marker::PhantomData;
use std::process::ExitCode;

const USAGE: &str = "usage: immunity-filter --bound <seconds>";

/// The largest whole number the reader holds exactly: 2^53 - 1.
const MAX_WHOLE: u64 = 9_007_199_254_740_991;

/// One line in fifty is a look: the first, and every fiftieth after it.
const LOOK_EVERY: u32 = 50;

/// What the input and output are read and written in: 64 KiB. A pipe on macOS holds 16 to
/// 64 KiB, so a larger read gets no more.
const BUFFER: usize = 64 << 10;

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

/// The body of create, rename, deleteextattr and gatekeeper_user_override: each reads the fields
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
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Exec,
    Create,
    Rename,
    DeleteExtattr,
    Gatekeeper,
    Other,
}

fn kind_of(name: &str) -> Kind {
    match name {
        "exec" => Kind::Exec,
        "create" => Kind::Create,
        "rename" => Kind::Rename,
        "deleteextattr" => Kind::DeleteExtattr,
        "gatekeeper_user_override" => Kind::Gatekeeper,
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

/// What one line read became.
enum Written {
    /// The marker is to be written in its place.
    Marker,
    /// The line kept is in the output, with the seconds since 1970 of its `time` when the line
    /// is a look and that is a time a look reads.
    Kept(Option<i64>),
}

/// Writes the line kept of one line read into `out`, the short line when `letting`; its time is
/// read only when it is a `look`.
fn filter_line(line: &[u8], letting: bool, look: bool, out: &mut Vec<u8>) -> Written {
    // Bytes that are not UTF-8 are read as U+FFFD. The lossy reading goes a byte at a time, so
    // it is taken only for a line that is not UTF-8.
    let line = match std::str::from_utf8(line) {
        Ok(text) => Cow::Borrowed(text),
        Err(_) => String::from_utf8_lossy(line),
    };
    let Ok(Val::Obj(m)) = serde_json::from_str::<Val<'_, Msg<'_>>>(&line) else {
        return Written::Marker;
    };
    if !write_kept(&m, letting, out) {
        return Written::Marker;
    }
    Written::Kept(if look {
        text(&m.time).and_then(epoch_of)
    } else {
        None
    })
}

// ---------------------------------------------------------------------------------------------
// How far behind.

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Seconds since 1970 of eslogger's time in UTC, to the second: `YYYY-MM-DDTHH:MM:SS`, then a
/// fraction of any number of digits or none, then `Z`, and nothing else. None for any other
/// form, or a time that counts to before 1970. A day that does not exist is the day it counts
/// to.
fn epoch_of(t: &str) -> Option<i64> {
    let b = t.as_bytes();
    let digits = |r: std::ops::Range<usize>| -> Option<i64> {
        b.get(r)?.iter().try_fold(0i64, |n, &c| {
            c.is_ascii_digit().then(|| n * 10 + i64::from(c - b'0'))
        })
    };
    let (head, rest) = (b.get(..19)?, b.get(19..)?);
    if [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')]
        .iter()
        .any(|&(i, c)| head[i] != c)
    {
        return None;
    }
    let fraction = rest.strip_suffix(b"Z")?;
    match fraction.split_first() {
        None => {}
        Some((b'.', more)) if !more.is_empty() && more.iter().all(u8::is_ascii_digit) => {}
        Some(_) => return None,
    }
    let (y, mo, d) = (digits(0..4)?, digits(5..7)?, digits(8..10)?);
    let (h, mi, s) = (digits(11..13)?, digits(14..16)?, digits(17..19)?);
    let seconds = days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s;
    (seconds >= 0).then_some(seconds)
}

/// The seconds since 1970 by the system's clock, None before it.
fn clock() -> Option<f64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs_f64())
}

// ---------------------------------------------------------------------------------------------
// The run.

/// Why a run ended other than at the end of its input or by the bound.
enum Failure {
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

/// Filters every line of `input` into `output` with the bound on the delay `bound`, in seconds,
/// and the clock `now`, until the input ends or two looks in a row are late.
fn run<R: Read, W: Write>(
    input: &mut BufReader<R>,
    output: &mut W,
    bound: f64,
    now: impl Fn() -> Option<f64>,
) -> Result<(), Failure> {
    let half = bound / 2.0;
    let mut line = Vec::new();
    let mut out = Vec::new();
    // Between lines: whether the last look was late, whether it was over half the bound, whether
    // create and rename are let go, and how many lines are left before the next look.
    let (mut late, mut half_over, mut letting) = (false, false, false);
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
        let look = left == 0;
        left = if look { LOOK_EVERY - 1 } else { left - 1 };
        let kept = filter_line(&line, letting && !look, look, &mut out);
        let mut ends = false;
        match kept {
            Written::Marker => {
                out.clear();
                out.extend_from_slice(MARKER);
            }
            // A time is read only at a look.
            Written::Kept(at) => {
                let behind = at.zip(now()).map(|(at, now)| now - at as f64);
                match behind {
                    None => {}
                    Some(b) if b > bound => {
                        ends = late;
                        letting = half_over;
                        late = true;
                        half_over = true;
                    }
                    Some(b) if b > half => {
                        letting = half_over;
                        late = false;
                        half_over = true;
                    }
                    Some(_) => {
                        late = false;
                        half_over = false;
                        letting = false;
                    }
                }
            }
        }
        out.push(b'\n');
        output.write_all(&out).map_err(failure_of)?;
        // What is ready holds no whole line more: one begun waits for the rest of it, and what
        // was kept goes out before.
        if ends || !input.buffer().contains(&b'\n') {
            output.flush().map_err(failure_of)?;
        }
        if ends {
            return Ok(());
        }
        given_back(&mut line);
        given_back(&mut out);
    }
    output.flush().map_err(failure_of)
}

/// Gives back a buffer grown past `KEEP` by a large line.
fn given_back(buffer: &mut Vec<u8>) {
    if buffer.capacity() > KEEP {
        *buffer = Vec::new();
    }
}

/// The bound from the arguments: `--bound <seconds>`, a number of seconds from 0 up.
fn bound_of(args: &[String]) -> Option<f64> {
    match args {
        [flag, seconds] if flag == "--bound" => seconds
            .parse::<f64>()
            .ok()
            .filter(|b| b.is_finite() && *b >= 0.0),
        _ => None,
    }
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
    let Some(bound) = bound_of(&args) else {
        said(format_args!("{USAGE}, with a number of seconds from 0 up"));
        return ExitCode::from(64);
    };
    let mut input = BufReader::with_capacity(BUFFER, std::io::stdin().lock());
    let mut output = std::io::BufWriter::with_capacity(BUFFER, std::io::stdout().lock());
    match run(&mut input, &mut output, bound, clock) {
        Ok(()) => ExitCode::SUCCESS,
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
    use super::*;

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

    /// A file created, as eslogger writes one, dated `time`.
    fn created(seq: u64, time: &str) -> String {
        format!(
            r#"{{"schema_version":1,"version":10,"seq_num":{seq},"global_seq_num":{seq},"time":"{time}","process":{{"executable":{{"path":"/usr/bin/touch","path_truncated":false}}}},"event":{{"create":{{"destination_type":0,"destination":{{"existing_file":{{"path":"/Users/example/a","path_truncated":false}}}}}}}}}}"#
        )
    }

    /// The lines written for `input`, run with `bound` and the clock stopped at `now`.
    fn filtered(input: &[u8], bound: f64, now: f64) -> Vec<String> {
        let mut output = Vec::new();
        let ended = run(&mut BufReader::new(input), &mut output, bound, || Some(now));
        assert!(ended.is_ok());
        String::from_utf8(output)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// The output of a run, shared with the input that looks at it.
    #[derive(Clone, Default)]
    struct Shared(std::rc::Rc<std::cell::RefCell<Vec<u8>>>);

    impl Write for Shared {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.borrow_mut().extend_from_slice(b);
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
            self.seen.push(self.output.0.borrow().clone());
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
        assert!(run(&mut input, &mut sink, 30.0, || Some(1_791_072_030.0)).is_ok());
        let first = format!("{}\n", filtered(START.as_bytes(), 30.0, 1_791_072_030.0)[0]);
        assert_eq!(input.get_ref().seen[1], first.as_bytes());
        assert_eq!(
            *output.0.borrow(),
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
        let whole = filtered(text.as_bytes(), 1e9, 0.0).remove(0);
        let got = filtered(&input, 1e9, 0.0);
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
        let got = filtered(&input, 1e9, 0.0);
        assert_eq!(got[0], whole);
        assert_eq!(
            got[1],
            whole.replacen(r#""args":["git","status"]"#, r#""args":null"#, 1)
        );
        assert_eq!(got[2], whole);
        assert_eq!(got[3], whole.replacen("status", "sta\u{fffd}tus", 1));
    }

    #[test]
    fn a_look_exactly_half_the_bound_or_the_bound_behind_is_not_over_it() {
        // The clock stopped at 2026-10-04T00:00:30Z with a bound of 30 seconds, so half the bound
        // is 15 exactly. Looks 16 seconds behind at lines 1 and 51 turn letting go on, a look
        // exactly 15 behind at line 101 turns it off, a look 16 behind at line 151 is only the
        // first again, and the one at line 201 turns it on. Two looks in a row exactly at half
        // never turn it on. Two looks in a row exactly 30 behind do not end the run, and one
        // exactly 30 behind after a late one clears it.
        let now = 1_791_072_030.0;
        let (over, exact) = ("2026-10-04T00:00:14Z", "2026-10-04T00:00:15Z");
        let lines = |time: &dyn Fn(u64) -> &'static str| -> Vec<u8> {
            (1..=210u64)
                .flat_map(|n| format!("{}\n", created(n, time(n))).into_bytes())
                .collect()
        };
        let got = filtered(
            &lines(&|n| {
                if (101..=150).contains(&n) {
                    exact
                } else {
                    over
                }
            }),
            30.0,
            now,
        );
        assert_eq!(got.len(), 210);
        let short = |seq: u64| {
            format!(
                r#"{{"schema_version":1,"seq_num":{seq},"time":"{over}","event":{{"create":{{}}}}}}"#
            )
        };
        let whole = |n: usize| got[n].contains(r#""destination":"/Users/example/a""#);
        assert_eq!(got[51], short(52));
        assert!(whole(101) && whole(102) && whole(151), "{got:?}");
        assert_eq!(got[201], short(202));
        let got = filtered(&lines(&|_| exact), 30.0, now);
        assert!(
            got.iter().all(|l| l.contains("/Users/example/a")),
            "{got:?}"
        );
        let (late, at_bound) = ("2026-10-03T23:59:59Z", "2026-10-04T00:00:00Z");
        assert_eq!(filtered(&lines(&|_| at_bound), 30.0, now).len(), 210);
        let got = filtered(
            &lines(&|n| if (n / 50) % 2 == 0 { late } else { at_bound }),
            30.0,
            now,
        );
        assert_eq!(got.len(), 210);
    }

    #[test]
    fn a_time_in_esloggers_form_is_its_seconds_since_1970_and_any_other_text_is_none() {
        // Worked out by hand: 2000-01-01 is 10,957 days after 1970-01-01 (30 years of 365 days
        // and 7 leap days); with January's 31 days and February 2000's 29, 2000-03-01 is day
        // 11,017, 951,868,800 seconds. 2026-01-01 is day 20,454 (56 years and 14 leap days), and
        // October 4th is 276 days later: day 20,730, 1,791,072,000 seconds. 2100-01-01 is day
        // 47,482 (130 years and 32 leap days), and 2100 is no leap year, so 2100-03-01 is 59 days
        // later: day 47,541, 4,107,542,400 seconds.
        for (text, seconds) in [
            ("1970-01-01T00:00:00Z", 0),
            ("2000-02-29T23:59:59Z", 951_868_799),
            ("2000-03-01T00:00:00.5Z", 951_868_800),
            ("2026-10-04T00:00:02.910230074Z", 1_791_072_002),
            ("2100-03-01T00:00:00Z", 4_107_542_400),
        ] {
            assert_eq!(epoch_of(text), Some(seconds), "{text}");
        }
        for text in [
            "1969-12-31T23:59:59Z",
            "2026-10-04T00:00:02",
            "2026/10-04T00:00:02Z",
            "2026-10/04T00:00:02Z",
            "2026-10-04 00:00:02Z",
            "2026-10-04T00-00:02Z",
            "2026-10-04T00:00-02Z",
            "2026-10-04T00:00:02.Z",
            "2026-10-04T00:00:02.9a1Z",
            "2026-10-04T00:00",
        ] {
            assert_eq!(epoch_of(text), None, "{text}");
        }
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
    fn the_bound_is_a_number_of_seconds_from_0_up_after_bound_and_nothing_else() {
        let args = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(bound_of(&args(&["--bound", "30"])), Some(30.0));
        assert_eq!(bound_of(&args(&["--bound", "0"])), Some(0.0));
        for refused in [
            &["--behind", "30"][..],
            &["--bound", "-1"],
            &["--bound", "inf"],
            &["--bound", "NaN"],
            &["--bound", "thirty"],
            &["--bound"],
            &[],
            &["--bound", "30", "--bound"],
        ] {
            assert_eq!(bound_of(&args(refused)), None, "{refused:?}");
        }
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
            run(&mut input, &mut Failing(kind), 30.0, || None)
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
}
