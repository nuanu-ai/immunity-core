//! The decoder of one line of the log, and the instant an event's time names.

use super::types::{
    Connection, FileEvent, Fork, Identity, LaunchItem, ProcessStart, Signed, SshSignIn, Users, Who,
};
use super::{CONNECTION_AT, FILE_KINDS, IDENTITY, Keeps, SCHEMA_VERSIONS, SCRIPT, SIGNATURE};
use serde::de::{Deserialize, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use std::borrow::Cow;

/// One line of the log, as read.
#[derive(Debug, PartialEq)]
pub enum Line {
    /// An `exec` message: its sequence number, its message version, and the start.
    Exec {
        seq: u64,
        version: Option<u64>,
        start: Box<ProcessStart>,
    },
    /// A file event: its kind by its place in `FILE_KINDS`, its sequence number when the line
    /// has one, and the event, or `None` when the filter or this reader could not make it out.
    File {
        kind: usize,
        seq: Option<u64>,
        event: Option<Box<FileEvent>>,
    },
    /// A fork: its sequence number when the line has one, and the fork, or `None` when the filter or
    /// this reader could not make out who forked whom.
    Fork {
        seq: Option<u64>,
        fork: Option<Box<Fork>>,
    },
    /// The writer of the connections started, and its numbering begins again after this number.
    Started { seq: u64 },
    /// The writer of the connections is on their pipe since this time, or, `None`, went.
    Attached(Option<i64>),
    /// The filter lost connections here, how many is not known.
    ConnectionsLost,
    /// The filter ended its run here, because eslogger held more than its bound.
    EndedAtBound,
    /// A message of another kind.
    Other,
    /// Not a JSON object.
    Unreadable,
    /// The filter's marker, `{"unreadable":true}`: a message of eslogger it could not read or
    /// shape (`src/bin/immunity-filter.rs`). Counted as a line that could not be read, and
    /// the number it took in eslogger's numbering is not counted as lost by the kernel.
    Marker,
}

/// The key every program start the collector's filter writes holds near its start, and no JSON
/// text can hold unescaped (`src/bin/immunity-filter.rs` writes it fourth); a file event and a
/// fork have none.
const KEY: &[u8] = b"\"global_seq_num\":";
/// How far into a line the key is looked for: past the three numbers before it.
const KEY_WITHIN: usize = 128;

/// Whether `bytes` may be a program start, by the key it holds near its start: the cheap test
/// that lets a reader parse only the lines that may be one.
pub(crate) fn keyed(bytes: &[u8]) -> bool {
    bytes[..bytes.len().min(KEY_WITHIN)]
        .windows(KEY.len())
        .any(|w| w == KEY)
}

/// Whether `bytes` is a fork, by the kind the filter writes near its start: with `keyed`, the test
/// that lets a reader parse only the lines that say what a process is.
pub(crate) fn forked(bytes: &[u8]) -> bool {
    kind_of(&bytes[..bytes.len().min(KEY_WITHIN)]) == Some(b"fork")
}

/// When the event of a line happened, in seconds since the epoch, by the time the line holds:
/// of a message of any kind, and of a file event the filter let go with nothing else in it, which
/// `line` gives no event for. `None` for a line without a time, and for one of the connections'
/// pipe, which says nothing of eslogger.
pub(crate) fn happened(bytes: &[u8]) -> Option<i64> {
    if kind_of(bytes).is_some_and(of_connections) {
        return None;
    }
    /// The time alone, so that the arguments and the processes are passed over.
    #[derive(serde::Deserialize)]
    struct Timed {
        time: String,
    }
    let m: Timed = serde_json::from_slice(bytes).ok()?;
    instant(&m.time).map(|(secs, _)| secs)
}

/// Reads one line. `Err` says the format changed: a message without a field this reader
/// needs, or with a `schema_version` it does not know. That fails the reading.
pub fn line(bytes: &[u8]) -> Result<Line, String> {
    let Ok(m) = serde_json::from_slice::<RawLine>(bytes) else {
        return Ok(Line::Unreadable);
    };
    if m.unreadable == Some(true) && m.event.is_none() {
        return Ok(Line::Marker);
    }
    let changed = |what: &str| {
        format!("a message without {what}: the format of eslogger or of its filter has changed")
    };
    let schema = m.schema_version.ok_or_else(|| changed("schema_version"))?;
    if !SCHEMA_VERSIONS.contains(&schema) {
        return Err(format!(
            "eslogger writes schema_version {schema}, which this version does not read"
        ));
    }
    let mut event = m.event.flatten().ok_or_else(|| changed("an event"))?;
    if event.connection {
        return Ok(connection_line(bytes));
    }
    if event.ended_at_bound {
        return Ok(Line::EndedAtBound);
    }
    // A file event without its number is not made out: what was lost around it could not be
    // counted.
    if let Some(kind) = event.files.iter().position(Option::is_some) {
        let seq = m.seq_num;
        let raw = event.files[kind].take().flatten();
        return Ok(Line::File {
            kind,
            seq,
            event: seq
                .and_then(|_| file(m.time, m.process, raw?, FILE_KINDS[kind]))
                .map(Box::new),
        });
    }
    if let Some(child) = event.fork {
        return Ok(Line::Fork {
            seq: m.seq_num,
            fork: m
                .seq_num
                .and_then(|_| fork(child?, m.process?))
                .map(Box::new),
        });
    }
    let Some(exec) = event.exec else {
        return Ok(Line::Other);
    };
    let seq = m.seq_num.ok_or_else(|| changed("seq_num"))?;
    let start = start(m.time, m.process, exec).map_err(changed)?;
    Ok(Line::Exec {
        seq,
        version: m.version,
        start: Box::new(start),
    })
}

/// The fork a line gives; `None` without the program or either process's pid and pid version, by
/// which everything after it is joined to it.
fn fork(child: RawProcess, parent: RawProcess) -> Option<Fork> {
    let token = |t: RawToken| t.pid.zip(t.pid_version);
    Some(Fork {
        child: token(child.audit_token)?,
        started: child.start_time,
        program: child.executable.filter(|p| p.starts_with('/'))?,
        parent: token(parent.audit_token)?,
    })
}

/// The kind of event a line is about, by the first key of its `event`. A key with its quotes cannot
/// stand inside a JSON text, whose quotes are escaped, so the first is the key.
pub(crate) fn kind_of(bytes: &[u8]) -> Option<&[u8]> {
    let key = br#""event":{""#;
    let at = bytes.windows(key.len()).position(|w| w == key)? + key.len();
    let end = bytes[at..].iter().position(|b| *b == b'"')?;
    Some(&bytes[at..at + end])
}

/// Whether a line of this kind (`kind_of`) is of the connections' pipe and not of eslogger: its
/// time and its numbering are its writer's, and say nothing of the sensor.
pub(crate) fn of_connections(kind: &[u8]) -> bool {
    matches!(
        kind,
        b"connection" | b"started" | b"connections" | b"connections_lost"
    )
}

/// Whether a line of the connections' pipe tells that a writer is on it, or that it went; `None` for
/// any other line. The filter writes the kind of such a line near its start (`KEY_WITHIN`).
pub(crate) fn writer_there(bytes: &[u8]) -> Option<bool> {
    let kind = kind_of(&bytes[..bytes.len().min(KEY_WITHIN)]).filter(|k| of_connections(k))?;
    Some(kind != b"connections" || matches!(line(bytes), Ok(Line::Attached(Some(_)))))
}

/// Reads one line of the connections' pipe, as the filter writes it.
fn connection_line(bytes: &[u8]) -> Line {
    #[derive(serde::Deserialize)]
    struct Envelope {
        #[serde(default)]
        seq_num: u64,
        time: Option<String>,
        event: Body,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum Body {
        Connections { at: i64, attached: bool },
        ConnectionsLost {},
        Started {},
        Connection(serde_json::Value),
    }
    let Ok(e) = serde_json::from_slice::<Envelope>(bytes) else {
        return Line::Unreadable;
    };
    match e.event {
        Body::Connections { at, attached } => Line::Attached(attached.then_some(at)),
        Body::ConnectionsLost {} => Line::ConnectionsLost,
        Body::Started {} => Line::Started { seq: e.seq_num },
        Body::Connection(body) => Line::File {
            kind: CONNECTION_AT,
            seq: Some(e.seq_num),
            event: (e.time.filter(|t| instant(t).is_some()))
                .zip(connection(body))
                .map(|(timestamp, c)| {
                    Box::new(FileEvent {
                        timestamp,
                        action: FILE_KINDS[CONNECTION_AT],
                        instigator: Identity {
                            pid: Some(c.pid),
                            pid_version: Some(c.pid_version),
                            ..Identity::default()
                        },
                        connection: Some(Box::new(c)),
                        ..FileEvent::default()
                    })
                }),
        },
    }
}

/// A connection with its addresses in one form; `None` when a part it needs is missing or is not of
/// its kind.
fn connection(body: serde_json::Value) -> Option<Connection> {
    let mut c: Connection = serde_json::from_value(body).ok()?;
    c.remote_address = address(&c.remote_address)?;
    if let Some(local) = &c.local_address {
        c.local_address = Some(address(local)?);
    }
    c.remote_name = c.remote_name.filter(|n| !n.is_empty());
    // What the core adds is never the writer's to give.
    (c.args, c.parent) = (Vec::new(), None);
    Some(c)
}

/// An address without its scope, an IPv4 one never as a mapped IPv6 one.
fn address(text: &str) -> Option<String> {
    let (address, scope) = match text.split_once('%') {
        Some((address, scope)) => (address, Some(scope)),
        None => (text, None),
    };
    let address = address.parse::<std::net::IpAddr>().ok()?;
    let named = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric());
    if scope.is_some_and(|s| !address.is_ipv6() || !named(s)) {
        return None;
    }
    Some(address.to_canonical().to_string())
}

/// The file event a line of one of `FILE_KINDS` describes, as the filter writes it, or `None` when a part it needs is missing or is not an
/// absolute path: the filter writes such a line for an event whose shape it did not know.
fn file(
    time: Option<String>,
    process: Option<RawProcess>,
    e: RawFile,
    action: &'static str,
) -> Option<FileEvent> {
    let path = |s: Option<String>| s.filter(|p| p.starts_with('/'));
    let process = process?;
    let (mut launch_item, mut ssh_sign_in) = (None, None);
    let (file_path, source, attribute) = match action {
        "create" => (path(e.destination)?, None, None),
        "rename" => (path(e.destination)?, Some(path(e.source)?), None),
        "deleteextattr" => (
            path(e.target)?,
            None,
            Some(e.extattr.filter(|a| !a.is_empty())?),
        ),
        "gatekeeper_user_override" => (path(e.file)?, None, None),
        "btm_launch_item_add" => {
            let (path, item) = launch(*e.launch?)?;
            launch_item = Some(Box::new(item));
            (path, None, None)
        }
        "openssh_login" => {
            ssh_sign_in = Some(Box::new(sign_in(*e.login?)?));
            (String::new(), None, None)
        }
        _ => return None,
    };
    Some(FileEvent {
        timestamp: time?,
        action,
        path: file_path,
        source,
        attribute,
        launch_item,
        ssh_sign_in,
        connection: None,
        executable: path(process.executable)?,
        instigator: process.audit_token.into_identity(process.start_time),
        signing_id: process.signing_id,
        team_id: process.team_id,
        platform_binary: process.is_platform_binary,
        codesigning_flags: process.codesigning_flags,
        kept: kept(&[
            (process.has_start_time, IDENTITY),
            (process.has_signing_id, SIGNATURE),
        ]),
    })
}

/// A sign-in over SSH; `None` when it does not say whether it was accepted, which the rules
/// compare, or was accepted with no account named, which its finding is about.
fn sign_in(e: RawLogin) -> Option<SshSignIn> {
    let success = e.success?;
    if success && e.username.as_ref().is_none_or(String::is_empty) {
        return None;
    }
    Some(SshSignIn {
        success,
        result_type: e.result_type,
        username: e.username,
        user_id: e.uid,
        source_address: e.source_address,
        source_address_type: e.source_address_type,
    })
}

/// The path of an item added to what starts by itself, and the item; `None` when its URL gives no
/// path, or when it does not say whether it is `legacy`, which a rule compares: a rule must not
/// be quiet about an item whose answer is not known.
fn launch(e: RawLaunch) -> Option<(String, LaunchItem)> {
    let signed = |p: Option<RawProcess>| {
        let p = p?;
        Some(Signed {
            executable: p.executable?,
            signing_id: p.signing_id,
            team_id: p.team_id,
        })
    };
    let item = e.item?;
    let item_url = item.item_url?;
    let path = crate::file_url::path(&item_url, item.app_url.as_deref())?;
    let app = item.app_url.as_deref();
    let app = app.and_then(|u| crate::file_url::path(u, None));
    let program = e.executable_path.filter(|p| !p.is_empty());
    let program = match (program, app) {
        // One that leads out of its app is no program of it: the event is not made out.
        (Some(p), _) if !p.starts_with('/') && crate::file_url::leads_up(&p) => return None,
        (Some(p), Some(app)) if !p.starts_with('/') => Some(format!("{app}/{p}")),
        (program, _) => program,
    };
    let item = LaunchItem {
        item_type: item.item_type,
        legacy: item.legacy?,
        managed: item.managed,
        user_id: item.uid,
        program,
        item_url,
        app_url: item.app_url,
        instigator: signed(e.instigator),
        app: signed(e.app),
    };
    Some((path, item))
}

/// Which of `KEEPS` a line's collector kept, from the keys the line holds: the filter that keeps
/// one writes its key on every line, null when eslogger gave nothing, and an earlier filter
/// never writes it.
fn kept(marks: &[(bool, Keeps)]) -> Keeps {
    marks
        .iter()
        .filter(|(has, _)| *has)
        .fold(0, |kept, (_, k)| kept | k)
}

/// Which of `KEEPS` a program start gives a value for, by the keys that mark them (`MARKS`).
pub(crate) fn filled_start(s: &ProcessStart) -> Keeps {
    kept(&[
        (s.who.started.is_some(), IDENTITY),
        (s.who.script.is_some(), SCRIPT),
        (s.who.codesigning_flags.is_some(), SIGNATURE),
    ])
}

/// Which of `KEEPS` a file event gives a value for, by the keys that mark them (`MARKS`).
pub(crate) fn filled_file(f: &FileEvent) -> Keeps {
    kept(&[
        (f.instigator.started.is_some(), IDENTITY),
        (f.signing_id.is_some(), SIGNATURE),
    ])
}

/// When a line happened, in seconds, as its time gives it, or else `now`.
pub(crate) fn second_of(timestamp: &str, now: i64) -> i64 {
    instant(timestamp).map_or(now, |(secs, _)| secs)
}

/// The program start an `exec` message describes, or the name of a field it needs and lacks.
fn start(
    time: Option<String>,
    instigator: Option<RawProcess>,
    exec: Option<RawExec>,
) -> Result<ProcessStart, &'static str> {
    const ARGS: &str = "event.exec.args";
    const TOKEN: &str = "event.exec.target.audit_token";
    let exec = exec.ok_or("event.exec.target")?;
    let target = exec.target.ok_or("event.exec.target")?.ok_or(TOKEN)?;
    let pid = target.audit_token.pid.ok_or(TOKEN)?;
    let instigator = instigator.unwrap_or_default();
    let (user_id, users) = target.audit_token.users();
    Ok(ProcessStart {
        timestamp: time.ok_or("time")?,
        executable: target
            .executable
            .ok_or("event.exec.target.executable.path")?,
        args: exec.args.ok_or(ARGS)?,
        parent_executable: instigator.executable,
        working_directory: exec.cwd,
        pid,
        parent_pid: target.ppid,
        user_id,
        signing_id: target.signing_id,
        team_id: target.team_id,
        platform_binary: target.is_platform_binary,
        who: Box::new(Who {
            pid_version: target.audit_token.pid_version,
            started: target.start_time,
            parent: target.parent_audit_token.pid_identity(),
            instigator: instigator.audit_token.into_identity(instigator.start_time),
            script: exec.script,
            codesigning_flags: target.codesigning_flags,
            instigator_codesigning_flags: instigator.codesigning_flags,
            instigator_signing_id: instigator.signing_id,
            instigator_team_id: instigator.team_id,
            instigator_platform_binary: instigator.is_platform_binary,
            users,
            responsible: target.responsible_audit_token.pid_identity(),
            process_group: target.group_id,
        }),
        kept: kept(&[
            (target.has_start_time, IDENTITY),
            (exec.has_script, SCRIPT),
            (target.has_codesigning_flags, SIGNATURE),
        ]),
        parent_seen: None,
        responsible_program: None,
    })
}

/// A JSON object key, borrowed from the input slice whenever it contains no escape sequences.
struct JsonKey<'de>(Cow<'de, str>);

impl<'de> Deserialize<'de> for JsonKey<'de> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = JsonKey<'de>;
            #[allow(clippy::unit_arg)]
            fn expecting(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                Ok(Default::default())
            }
            fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(JsonKey(Cow::Borrowed(v)))
            }
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(JsonKey(Cow::Owned(v.to_owned())))
            }
        }
        d.deserialize_str(V)
    }
}

/// Reads one JSON kind into `Out`, skipping any other valid JSON value as `Out::default()` so a
/// mismatched type on a field leaves it absent instead of making the line `Line::Unreadable`.
trait JsonKind<'de>: Sized {
    type Out: Default;
    fn bool(self, _: bool) -> Self::Out {
        Default::default()
    }
    fn i64(self, _: i64) -> Self::Out {
        Default::default()
    }
    fn u64(self, _: u64) -> Self::Out {
        Default::default()
    }
    fn str(self, _: &str) -> Self::Out {
        Default::default()
    }
    fn seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Out, A::Error> {
        while seq.next_element::<SkipJson>()?.is_some() {}
        Ok(Default::default())
    }
    fn map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Out, A::Error> {
        while map.next_entry::<SkipJson, SkipJson>()?.is_some() {}
        Ok(Default::default())
    }
}

/// Validates and discards a JSON value through `deserialize_any` (rather than `IgnoredAny`'s raw
/// skip path) so lone UTF-16 surrogates, out-of-range floats and excess nesting return `Unreadable`
/// just as `serde_json::Value` did, with zero heap allocations.
#[derive(Default)]
struct SkipJson;
impl<'de> JsonKind<'de> for SkipJson {
    type Out = ();
}
impl<'de> Deserialize<'de> for SkipJson {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Forgiving(SkipJson).deserialize(d).map(|()| SkipJson)
    }
}

struct Forgiving<K>(K);

impl<'de, K: JsonKind<'de>> Visitor<'de> for Forgiving<K> {
    type Value = K::Out;
    #[allow(clippy::unit_arg)]
    fn expecting(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        Ok(Default::default())
    }
    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(self.0.bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(self.0.i64(v))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(self.0.u64(v))
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(Default::default())
    }
    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(self.0.str(v))
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Default::default())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        self.0.seq(seq)
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        self.0.map(map)
    }
}

impl<'de, K: JsonKind<'de>> DeserializeSeed<'de> for Forgiving<K> {
    type Value = K::Out;
    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_any(self)
    }
}

struct OptStr;
impl<'de> JsonKind<'de> for OptStr {
    type Out = Option<String>;
    fn str(self, v: &str) -> Self::Out {
        Some(v.to_owned())
    }
}

struct OptBool;
impl<'de> JsonKind<'de> for OptBool {
    type Out = Option<bool>;
    fn bool(self, v: bool) -> Self::Out {
        Some(v)
    }
}

struct OptU64;
impl<'de> JsonKind<'de> for OptU64 {
    type Out = Option<u64>;
    fn u64(self, v: u64) -> Self::Out {
        Some(v)
    }
}

struct OptI64;
impl<'de> JsonKind<'de> for OptI64 {
    type Out = Option<i64>;
    fn i64(self, v: i64) -> Self::Out {
        Some(v)
    }
    fn u64(self, v: u64) -> Self::Out {
        i64::try_from(v).ok()
    }
}

/// An object carrying a string `"path"` field (such as `executable`, `cwd` or `script`).
struct PathField;
impl<'de> JsonKind<'de> for PathField {
    type Out = Option<String>;
    fn map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Out, A::Error> {
        let mut path = None;
        while let Some(k) = map.next_key::<JsonKey<'de>>()? {
            if k.0 == "path" {
                path = map.next_value_seed(Forgiving(OptStr))?;
            } else {
                map.next_value::<SkipJson>()?;
            }
        }
        Ok(path)
    }
}

/// An array of strings (`event.exec.args`); any non-string element makes the whole list absent.
struct OptArgs;
impl<'de> JsonKind<'de> for OptArgs {
    type Out = Option<Vec<String>>;
    fn seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Out, A::Error> {
        let mut args = Some(Vec::new());
        while let Some(a) = seq.next_element_seed(Forgiving(OptStr))? {
            match (&mut args, a) {
                (Some(list), Some(s)) => list.push(s),
                _ => args = None,
            }
        }
        Ok(args)
    }
}

/// The fields this reader takes from an audit token, parsed from either the named-field object or
/// the eight words of `audit_token_t` (auid, euid, egid, ruid, rgid, pid, asid, pidversion).
/// Mullvad's parser accepts both the same way.
#[derive(Clone, Copy, Default)]
struct RawToken {
    pid: Option<i64>,
    euid: Option<i64>,
    ruid: Option<i64>,
    egid: Option<i64>,
    rgid: Option<i64>,
    pid_version: Option<i64>,
}

impl RawToken {
    fn into_identity(self, started: Option<String>) -> Identity {
        let (user_id, users) = self.users();
        Identity {
            pid: self.pid,
            pid_version: self.pid_version,
            started,
            user_id,
            users,
        }
    }

    fn pid_identity(self) -> Identity {
        Identity {
            pid: self.pid,
            pid_version: self.pid_version,
            ..Identity::default()
        }
    }

    fn users(&self) -> (Option<i64>, Users) {
        (
            self.euid,
            Users {
                real_user_id: self.ruid,
                group_id: self.egid,
                real_group_id: self.rgid,
            },
        )
    }
}

struct OptToken;
impl<'de> JsonKind<'de> for OptToken {
    type Out = RawToken;
    fn map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Out, A::Error> {
        let mut t = RawToken::default();
        while let Some(k) = map.next_key::<JsonKey<'de>>()? {
            match k.0.as_ref() {
                "pid" => t.pid = map.next_value_seed(Forgiving(OptI64))?,
                "euid" => t.euid = map.next_value_seed(Forgiving(OptI64))?,
                "ruid" => t.ruid = map.next_value_seed(Forgiving(OptI64))?,
                "egid" => t.egid = map.next_value_seed(Forgiving(OptI64))?,
                "rgid" => t.rgid = map.next_value_seed(Forgiving(OptI64))?,
                "pidversion" => t.pid_version = map.next_value_seed(Forgiving(OptI64))?,
                _ => {
                    map.next_value::<SkipJson>()?;
                }
            }
        }
        Ok(t)
    }
    fn seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Out, A::Error> {
        let mut words = [None; 8];
        let mut len = 0usize;
        while let Some(v) = seq.next_element_seed(Forgiving(OptI64))? {
            if let Some(slot) = words.get_mut(len) {
                *slot = v;
            }
            len += 1;
        }
        if len != 8 {
            return Ok(RawToken::default());
        }
        Ok(RawToken {
            euid: words[1],
            egid: words[2],
            ruid: words[3],
            rgid: words[4],
            pid: words[5],
            pid_version: words[7],
        })
    }
}

#[derive(Default)]
struct RawFile {
    destination: Option<String>,
    source: Option<String>,
    target: Option<String>,
    extattr: Option<String>,
    file: Option<String>,
    /// Boxed: a line of any other kind holds none.
    launch: Option<Box<RawLaunch>>,
    login: Option<Box<RawLogin>>,
}

/// The parts of an `openssh_login`.
#[derive(Default)]
struct RawLogin {
    success: Option<bool>,
    result_type: Option<i64>,
    username: Option<String>,
    uid: Option<i64>,
    source_address: Option<String>,
    source_address_type: Option<i64>,
}

/// The parts of a `btm_launch_item_add`.
#[derive(Default)]
struct RawLaunch {
    item: Option<RawItem>,
    executable_path: Option<String>,
    instigator: Option<RawProcess>,
    app: Option<RawProcess>,
}

#[derive(Default)]
struct RawItem {
    item_type: Option<i64>,
    legacy: Option<bool>,
    managed: Option<bool>,
    uid: Option<i64>,
    item_url: Option<String>,
    app_url: Option<String>,
}

struct OptItem;
impl<'de> JsonKind<'de> for OptItem {
    type Out = Option<RawItem>;
    fn map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Out, A::Error> {
        let mut i = RawItem::default();
        while let Some(k) = map.next_key::<JsonKey<'de>>()? {
            match k.0.as_ref() {
                "item_type" => i.item_type = map.next_value_seed(Forgiving(OptI64))?,
                "legacy" => i.legacy = map.next_value_seed(Forgiving(OptBool))?,
                "managed" => i.managed = map.next_value_seed(Forgiving(OptBool))?,
                "uid" => i.uid = map.next_value_seed(Forgiving(OptI64))?,
                "item_url" => i.item_url = map.next_value_seed(Forgiving(OptStr))?,
                "app_url" => i.app_url = map.next_value_seed(Forgiving(OptStr))?,
                _ => {
                    map.next_value::<SkipJson>()?;
                }
            }
        }
        Ok(Some(i))
    }
}

struct OptFile;
impl<'de> JsonKind<'de> for OptFile {
    type Out = Option<RawFile>;
    fn map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Out, A::Error> {
        let mut f = RawFile::default();
        while let Some(k) = map.next_key::<JsonKey<'de>>()? {
            match k.0.as_ref() {
                "destination" => f.destination = map.next_value_seed(Forgiving(OptStr))?,
                "source" => f.source = map.next_value_seed(Forgiving(OptStr))?,
                "target" => f.target = map.next_value_seed(Forgiving(OptStr))?,
                "extattr" => f.extattr = map.next_value_seed(Forgiving(OptStr))?,
                "file" => f.file = map.next_value_seed(Forgiving(OptStr))?,
                "item" => {
                    f.launch.get_or_insert_default().item =
                        map.next_value_seed(Forgiving(OptItem))?;
                }
                "executable_path" => {
                    f.launch.get_or_insert_default().executable_path =
                        map.next_value_seed(Forgiving(OptStr))?;
                }
                "instigator" => {
                    f.launch.get_or_insert_default().instigator =
                        map.next_value_seed(Forgiving(OptProcess))?;
                }
                "app" => {
                    f.launch.get_or_insert_default().app =
                        map.next_value_seed(Forgiving(OptProcess))?;
                }
                "success" => {
                    f.login.get_or_insert_default().success =
                        map.next_value_seed(Forgiving(OptBool))?;
                }
                "result_type" => {
                    f.login.get_or_insert_default().result_type =
                        map.next_value_seed(Forgiving(OptI64))?;
                }
                "username" => {
                    f.login.get_or_insert_default().username =
                        map.next_value_seed(Forgiving(OptStr))?;
                }
                "uid" => {
                    f.login.get_or_insert_default().uid = map.next_value_seed(Forgiving(OptI64))?;
                }
                "source_address" => {
                    f.login.get_or_insert_default().source_address =
                        map.next_value_seed(Forgiving(OptStr))?;
                }
                "source_address_type" => {
                    f.login.get_or_insert_default().source_address_type =
                        map.next_value_seed(Forgiving(OptI64))?;
                }
                _ => {
                    map.next_value::<SkipJson>()?;
                }
            }
        }
        Ok(Some(f))
    }
}

#[derive(Default)]
struct RawProcess {
    executable: Option<String>,
    audit_token: RawToken,
    parent_audit_token: RawToken,
    responsible_audit_token: RawToken,
    ppid: Option<i64>,
    group_id: Option<i64>,
    signing_id: Option<String>,
    team_id: Option<String>,
    is_platform_binary: Option<bool>,
    codesigning_flags: Option<i64>,
    start_time: Option<String>,
    has_start_time: bool,
    has_signing_id: bool,
    has_codesigning_flags: bool,
}

struct OptProcess;
impl<'de> JsonKind<'de> for OptProcess {
    type Out = Option<RawProcess>;
    fn map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Out, A::Error> {
        let mut p = RawProcess::default();
        while let Some(k) = map.next_key::<JsonKey<'de>>()? {
            match k.0.as_ref() {
                "executable" => p.executable = map.next_value_seed(Forgiving(PathField))?,
                "audit_token" => p.audit_token = map.next_value_seed(Forgiving(OptToken))?,
                "parent_audit_token" => {
                    p.parent_audit_token = map.next_value_seed(Forgiving(OptToken))?;
                }
                "responsible_audit_token" => {
                    p.responsible_audit_token = map.next_value_seed(Forgiving(OptToken))?;
                }
                "ppid" => p.ppid = map.next_value_seed(Forgiving(OptI64))?,
                "group_id" => p.group_id = map.next_value_seed(Forgiving(OptI64))?,
                "signing_id" => {
                    p.has_signing_id = true;
                    p.signing_id = map.next_value_seed(Forgiving(OptStr))?;
                }
                "team_id" => p.team_id = map.next_value_seed(Forgiving(OptStr))?,
                "is_platform_binary" => {
                    p.is_platform_binary = map.next_value_seed(Forgiving(OptBool))?;
                }
                "codesigning_flags" => {
                    p.has_codesigning_flags = true;
                    p.codesigning_flags = map.next_value_seed(Forgiving(OptI64))?;
                }
                "start_time" => {
                    p.has_start_time = true;
                    p.start_time = map.next_value_seed(Forgiving(OptStr))?;
                }
                _ => {
                    map.next_value::<SkipJson>()?;
                }
            }
        }
        Ok(Some(p))
    }
}

#[derive(Default)]
struct RawExec {
    target: Option<Option<RawProcess>>,
    args: Option<Vec<String>>,
    cwd: Option<String>,
    has_script: bool,
    script: Option<String>,
}

struct OptExec;
impl<'de> JsonKind<'de> for OptExec {
    type Out = Option<RawExec>;
    fn map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Out, A::Error> {
        let mut e = RawExec::default();
        while let Some(k) = map.next_key::<JsonKey<'de>>()? {
            match k.0.as_ref() {
                "target" => e.target = Some(map.next_value_seed(Forgiving(OptProcess))?),
                "args" => e.args = map.next_value_seed(Forgiving(OptArgs))?,
                "cwd" => e.cwd = map.next_value_seed(Forgiving(PathField))?,
                "script" => {
                    e.has_script = true;
                    e.script = map.next_value_seed(Forgiving(PathField))?;
                }
                _ => {
                    map.next_value::<SkipJson>()?;
                }
            }
        }
        Ok(Some(e))
    }
}

/// The process forked, `event.fork.child`.
struct OptFork;
impl<'de> JsonKind<'de> for OptFork {
    type Out = Option<RawProcess>;
    fn map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Out, A::Error> {
        let mut child = None;
        while let Some(k) = map.next_key::<JsonKey<'de>>()? {
            if k.0 == "child" {
                child = map.next_value_seed(Forgiving(OptProcess))?;
            } else {
                map.next_value::<SkipJson>()?;
            }
        }
        Ok(child)
    }
}

#[derive(Default)]
struct RawEvent {
    files: [Option<Option<RawFile>>; FILE_KINDS.len()],
    exec: Option<Option<RawExec>>,
    fork: Option<Option<RawProcess>>,
    /// It has a key only a line of the connections' pipe has (`of_connections`).
    connection: bool,
    ended_at_bound: bool,
}

struct OptEvent;
impl<'de> JsonKind<'de> for OptEvent {
    type Out = Option<RawEvent>;
    fn map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Out, A::Error> {
        let mut e = RawEvent::default();
        while let Some(k) = map.next_key::<JsonKey<'de>>()? {
            match k.0.as_ref() {
                "create" => e.files[0] = Some(map.next_value_seed(Forgiving(OptFile))?),
                "rename" => e.files[1] = Some(map.next_value_seed(Forgiving(OptFile))?),
                "deleteextattr" => e.files[2] = Some(map.next_value_seed(Forgiving(OptFile))?),
                "gatekeeper_user_override" => {
                    e.files[3] = Some(map.next_value_seed(Forgiving(OptFile))?)
                }
                "btm_launch_item_add" => {
                    e.files[4] = Some(map.next_value_seed(Forgiving(OptFile))?)
                }
                "openssh_login" => e.files[5] = Some(map.next_value_seed(Forgiving(OptFile))?),
                "exec" => e.exec = Some(map.next_value_seed(Forgiving(OptExec))?),
                "fork" => e.fork = Some(map.next_value_seed(Forgiving(OptFork))?),
                k if of_connections(k.as_bytes()) => {
                    e.connection = true;
                    map.next_value::<SkipJson>()?;
                }
                "ended_at_bound" => {
                    e.ended_at_bound = true;
                    map.next_value::<SkipJson>()?;
                }
                _ => {
                    map.next_value::<SkipJson>()?;
                }
            }
        }
        Ok(Some(e))
    }
}

#[derive(Default)]
struct RawLine {
    unreadable: Option<bool>,
    schema_version: Option<u64>,
    seq_num: Option<u64>,
    version: Option<u64>,
    time: Option<String>,
    event: Option<Option<RawEvent>>,
    process: Option<RawProcess>,
}

impl<'de> Deserialize<'de> for RawLine {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = RawLine;
            #[allow(clippy::unit_arg)]
            fn expecting(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                Ok(Default::default())
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut line = RawLine::default();
                while let Some(k) = map.next_key::<JsonKey<'de>>()? {
                    match k.0.as_ref() {
                        "unreadable" => {
                            line.unreadable = map.next_value_seed(Forgiving(OptBool))?;
                        }
                        "schema_version" => {
                            line.schema_version = map.next_value_seed(Forgiving(OptU64))?;
                        }
                        "seq_num" => line.seq_num = map.next_value_seed(Forgiving(OptU64))?,
                        "version" => line.version = map.next_value_seed(Forgiving(OptU64))?,
                        "time" => line.time = map.next_value_seed(Forgiving(OptStr))?,
                        "event" => line.event = Some(map.next_value_seed(Forgiving(OptEvent))?),
                        "process" => line.process = map.next_value_seed(Forgiving(OptProcess))?,
                        _ => {
                            map.next_value::<SkipJson>()?;
                        }
                    }
                }
                Ok(line)
            }
        }
        d.deserialize_map(V)
    }
}

/// A time as eslogger writes it, in nanoseconds since the epoch: how a process's start time is
/// compared. `None` for a text that is no time.
pub fn nanos(text: &str) -> Option<i64> {
    let (secs, nanos) = instant(text)?;
    secs.checked_mul(1_000_000_000)?
        .checked_add(i64::from(nanos))
}

/// The time eslogger gives an event, RFC 3339 in UTC as it writes it
/// (`2026-10-04T00:00:02.000002Z`), as seconds since the epoch and the nanoseconds within the
/// second; `None` for any other form. The date and time are read by the C library's
/// `strptime(3)` and `timegm(3)`, which macOS ships; the fraction, up to nine digits, is ours.
pub fn instant(text: &str) -> Option<(i64, u32)> {
    let (whole, rest) = text.split_at_checked(19)?;
    let nanos = match rest.strip_suffix('Z')? {
        "" => 0,
        fraction => {
            let digits = fraction.strip_prefix('.')?;
            if digits.is_empty() || digits.len() > 9 || !digits.bytes().all(|c| c.is_ascii_digit())
            {
                return None;
            }
            digits.parse::<u32>().ok()? * 10u32.pow(9 - digits.len() as u32)
        }
    };
    let key: [u8; 19] = whole.as_bytes().try_into().ok()?;
    thread_local! {
        static LAST: std::cell::Cell<Option<([u8; 19], i64)>> =
            const { std::cell::Cell::new(None) };
    }
    if let Some((prev, secs)) = LAST.get()
        && prev == key
    {
        return Some((secs, nanos));
    }
    let mut buf = [0u8; 20];
    buf[..19].copy_from_slice(&key);
    // SAFETY: `tm` is a plain C structure that strptime fills; `buf` ends in NUL at index 19 and
    // outlives the calls; strptime returns NULL or a pointer into `buf`.
    let secs = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        let start = buf.as_ptr().cast::<libc::c_char>();
        let end = libc::strptime(start, c"%Y-%m-%dT%H:%M:%S".as_ptr(), &mut tm);
        if end.cast_const() != start.add(19) {
            return None;
        }
        libc::timegm(&mut tm)
    };
    LAST.set(Some((key, secs)));
    Some((secs, nanos))
}
