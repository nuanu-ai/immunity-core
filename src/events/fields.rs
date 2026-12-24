//! The fields of an event the published rules read, under Sigma's names and under the Elastic
//! Common Schema's, and which of them a line keeps.

use crate::event_log::types::{Connection, Direction, FileEvent, ProcessStart};
use crate::event_log::{IDENTITY, Keeps, SCRIPT, SIGNATURE};
/// Where a line marks each of `KEEPS`, by the kind of event it is about: a program start carries
/// all three, a file event who the process that acted is and its signer. Each is marked by one
/// key, which the filter that keeps it writes on every line of the kind, null when eslogger gave
/// nothing: `event.exec.target.start_time`, `event.exec.script` and
/// `event.exec.target.codesigning_flags` in a program start; `process.start_time` and
/// `process.signing_id` in a file event. That last one is the field a rule reads
/// (`ECS_KEPT`), so whether it arrives is decided by the field itself.
///
/// Each mark also says how many lines of its kind in a row that carry the key and no value tell
/// that the collector no longer fills it (`Arrival::NoLonger`). The rule is how often eslogger
/// fills the field by nature. A start time, an audit token and code-signing flags belong to
/// every process, and a signing id to all code that runs natively on Apple silicon, which is
/// signed at least ad hoc: on the first install on a Mac each was filled on all 1,060 program
/// starts and 483 file events, so one line without a value is the collector not filling it. An
/// unsigned Intel program run by Rosetta has no signing id, and a file it creates makes the
/// signer of file events not arrive until the next file event that gives one. A script
/// belongs only to an interpreter started on a script file: 33 of those 1,060 starts, about one
/// in 32, gave one. A thousand starts in a row without one, about thirty times that gap, tell
/// that it stopped. A Mac that runs no script for longer is told the same: not watching, which
/// is never calm, until the next script arrives. The lines counted are those of the file the
/// collector is writing, as the core reads it (`writing`): a reading that finds new lines in two
/// files, across a new file, counts only the newer one's, so a run that crosses the turn of a
/// file is told up to that file's starts later.
pub const MARKS: [(crate::sigma::Kind, Keeps, u64); 5] = [
    (crate::sigma::Kind::Process, IDENTITY, 1),
    (crate::sigma::Kind::Process, SCRIPT, 1000),
    (crate::sigma::Kind::Process, SIGNATURE, 1),
    (crate::sigma::Kind::File, IDENTITY, 1),
    (crate::sigma::Kind::File, SIGNATURE, 1),
];
/// The fields rules are given that only a collector that keeps one of `KEEPS` fills, by the
/// kind of event, the field's name under the Elastic Common Schema, and what fills it. A rule
/// that reads one is not asked about a line whose collector did not keep it, and watches only
/// while values of it arrive (`Arrival`); otherwise it is named as not watching, with which.
/// The parent's fields come from the parent's audit token, and the effective parent's from the
/// responsible process's audit token, both of which only a collector that keeps `IDENTITY` writes;
/// where a line that keeps it gives no token, the process is not found and its fields are not
/// known (`crate::sigma::unknown`). Whether the process is signed and trusted comes from its
/// code-signing flags, which only a collector that keeps `SIGNATURE` writes; where a line that
/// keeps it gives none, both are not known (`signature`).
pub const ECS_KEPT: [(crate::sigma::Kind, &str, Keeps); 19] = [
    (
        crate::sigma::Kind::File,
        "process.code_signature.team_id",
        SIGNATURE,
    ),
    (
        crate::sigma::Kind::Process,
        "process.code_signature.team_id",
        SIGNATURE,
    ),
    (
        crate::sigma::Kind::Process,
        "process.code_signature.signing_id",
        SIGNATURE,
    ),
    (
        crate::sigma::Kind::Process,
        "process.parent.code_signature.team_id",
        IDENTITY,
    ),
    (
        crate::sigma::Kind::Process,
        "process.parent.code_signature.signing_id",
        IDENTITY,
    ),
    (
        crate::sigma::Kind::Process,
        "process.parent.code_signature.exists",
        IDENTITY,
    ),
    (
        crate::sigma::Kind::Process,
        "process.parent.code_signature.trusted",
        IDENTITY,
    ),
    (
        crate::sigma::Kind::File,
        "process.code_signature.signing_id",
        SIGNATURE,
    ),
    (
        crate::sigma::Kind::File,
        "process.code_signature.exists",
        SIGNATURE,
    ),
    (
        crate::sigma::Kind::File,
        "process.code_signature.trusted",
        SIGNATURE,
    ),
    (
        crate::sigma::Kind::Process,
        "process.code_signature.exists",
        SIGNATURE,
    ),
    (
        crate::sigma::Kind::Process,
        "process.code_signature.trusted",
        SIGNATURE,
    ),
    (
        crate::sigma::Kind::Process,
        "process.parent.executable",
        IDENTITY,
    ),
    (crate::sigma::Kind::Process, "process.parent.name", IDENTITY),
    (crate::sigma::Kind::Process, "process.parent.args", IDENTITY),
    (
        crate::sigma::Kind::Process,
        "process.parent.args_count",
        IDENTITY,
    ),
    (
        crate::sigma::Kind::Process,
        "process.parent.command_line",
        IDENTITY,
    ),
    (
        crate::sigma::Kind::Process,
        "process.Ext.effective_parent.executable",
        IDENTITY,
    ),
    (
        crate::sigma::Kind::Process,
        "process.Ext.effective_parent.name",
        IDENTITY,
    ),
];
/// The same for SigmaHQ's names.
pub const SIGMA_KEPT: [(crate::sigma::Kind, &str, Keeps); 1] =
    [(crate::sigma::Kind::Process, "ParentImage", IDENTITY)];
/// How a Sigma field's value is taken from a program start; `None` leaves the field absent,
/// and an absent field matches nothing.
pub type Take = fn(&ProcessStart) -> Option<String>;

/// The Sigma fields a program start gives the published rules, and how each is taken. Sigma's
/// taxonomy names no macOS fields; these are the three of Windows' `process_creation` that
/// `eslogger` can fill, as `docs/event-level.md` maps them. A field a rule names that
/// is not here is one this level does not have, and `src/sigma.rs` names such rules.
pub const SIGMA_FIELDS: [(&str, Take); 3] = [
    ("Image", |s| Some(s.executable.clone())),
    // The arguments joined by single spaces, the first included: Sigma's command lines on
    // other systems hold the program too. An argument with no characters adds nothing. An
    // argument holding a space is not quoted, as `eslogger` gives the arguments apart and no
    // shell's quoting is the right one.
    ("CommandLine", command_line),
    // The program of the parent the memory of processes found (`parents`): the process
    // `parent_audit_token` names, Elastic's `process.parent`. Not the image the same process ran
    // before its `exec`, eslogger's `process`, which is the parent only after a fork: a wrapper
    // that replaces itself (`nohup`, `env`, `xcrun`) would be named there. Absent, and not known,
    // when the parent was not found (`crate::sigma::unknown`).
    ("ParentImage", parent_program),
];

/// The command line a rule reads, `CommandLine` and `process.command_line` alike: the arguments
/// joined by single spaces, the first included. An argument with no characters adds nothing,
/// so a program run with an empty argument has no space in its line that no argument holds.
/// An argument that ends in a space, or is only spaces, is kept as it is. This is Immunity
/// Core's own choice; `process.args` keeps every argument.
fn command_line(s: &ProcessStart) -> Option<String> {
    joined(&s.args)
}

/// Arguments joined as a command line is (`command_line`).
fn joined(args: &[String]) -> Option<String> {
    let given: Vec<&str> = args
        .iter()
        .map(String::as_str)
        .filter(|a| !a.is_empty())
        .collect();
    Some(given.join(" "))
}

/// Elastic's `process.args` is an array, and a Sigma field holds one value. The arguments are one
/// text here, each preceded by NUL and the last followed by one, so that a translated rule finds
/// one argument whole between two NULs, or its start after one. Absent when there are none, as
/// Elasticsearch treats an empty array.
fn nul_joined(args: &[String]) -> Option<String> {
    (!args.is_empty()).then(|| {
        let mut text = String::from("\0");
        for a in args {
            text.push_str(a);
            text.push('\0');
        }
        text
    })
}

/// The program of the parent the memory of processes found, when it was found.
fn parent_program(s: &ProcessStart) -> Option<String> {
    s.parent_seen
        .as_deref()?
        .program
        .as_deref()
        .map(str::to_string)
}

/// The arguments of that parent, when they were read from its own line.
fn parent_args(s: &ProcessStart) -> Option<&[String]> {
    s.parent_seen.as_deref()?.args.as_deref()
}

/// The program of the responsible process the memory of processes found, when it was found.
fn responsible_program(s: &ProcessStart) -> Option<String> {
    s.responsible_program.as_deref().map(str::to_string)
}

/// The last component of a path, as Elastic's `process.name` and `file.name` give it.
fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// What follows the last dot of a file's name, as Elastic's `file.extension` gives it: none
/// when the name has no dot, begins with its only one, or ends with one.
fn extension(name: &str) -> Option<&str> {
    match name.rfind('.') {
        Some(i) if i > 0 && i + 1 < name.len() => Some(&name[i + 1..]),
        _ => None,
    }
}

/// The fields a program start gives the rules translated from Elastic's, under the Elastic
/// Common Schema's names, and how each is taken. The translation into Sigma was checked on
/// events built exactly this way (`rules/elastic/NOTICE`), so this is the mapping it rests on.
/// Each is filled from what the event level records, as far as Elastic's own rules for macOS
/// show how Elastic Defend fills it; how Elastic fills `process.name` and `process.command_line`
/// on macOS is not documented, and these are assumptions, said in `docs/event-level.md`. Every
/// text is also given folded (`crate::sigma::ECS`). `process.args_count` is a number, and
/// `process.code_signature.exists` and `.trusted` are booleans.
pub const ECS_FIELDS: [(&str, Take); 25] = [
    // What Elastic Defend writes for every program start on macOS, as Elastic's rules ask for
    // it: `event.type == "start" and event.action == "exec"`.
    ("event.type", |_| Some("start".into())),
    ("event.action", |_| Some("exec".into())),
    ("process.executable", |s| Some(s.executable.clone())),
    ("process.name", |s| {
        Some(basename(&s.executable).to_string())
    }),
    ("process.args", |s| nul_joined(&s.args)),
    ("process.args_count", |s| Some(s.args.len().to_string())),
    // The arguments joined by single spaces, as `CommandLine` is.
    ("process.command_line", command_line),
    // The parent the memory of processes found, as `ParentImage` is: its program, and from its
    // own start line, read again only when a rule asked about the start reads one of them, its
    // arguments as `process.args`, `process.args_count` and `process.command_line` give the
    // start's own. Each is absent, and not known, where `crate::sigma::unknown` says.
    ("process.parent.executable", parent_program),
    ("process.parent.name", |s| {
        parent_program(s).map(|p| basename(&p).to_string())
    }),
    ("process.parent.args", |s| {
        parent_args(s).and_then(nul_joined)
    }),
    ("process.parent.args_count", |s| {
        parent_args(s).map(|a| a.len().to_string())
    }),
    ("process.parent.command_line", |s| {
        parent_args(s).and_then(joined)
    }),
    ("process.parent.code_signature.team_id", |s| {
        s.parent_seen.as_ref()?.signer.as_ref()?.team_id.clone()
    }),
    ("process.parent.code_signature.signing_id", |s| {
        s.parent_seen.as_ref()?.signer.as_ref()?.signing_id.clone()
    }),
    ("process.parent.code_signature.exists", |s| {
        boolean(s.parent_signature()?.exists)
    }),
    ("process.parent.code_signature.trusted", |s| {
        boolean(s.parent_signature()?.trusted)
    }),
    // The program of the process macOS holds responsible (`who.responsible`), as a stand-in for
    // Elastic's `process.Ext.effective_parent`: used only where a wrong value cannot silence a
    // rule (`crate::sigma::unknown`).
    (
        "process.Ext.effective_parent.executable",
        responsible_program,
    ),
    ("process.Ext.effective_parent.name", |s| {
        responsible_program(s).map(|p| basename(&p).to_string())
    }),
    ("process.working_directory", |s| s.working_directory.clone()),
    // The effective user id, as text, as Elastic gives it.
    ("user.id", |s| s.user_id.map(|u| u.to_string())),
    // The name of the same user, `user.id`'s, looked up when the line is read.
    ("user.name", |s| s.user_id.and_then(user_name)),
    // The identifiers are given even where the flags leave trust unknown.
    ("process.code_signature.team_id", |s| s.team_id.clone()),
    ("process.code_signature.signing_id", |s| {
        s.signing_id.clone()
    }),
    // Whether the program started is signed, and signed by Apple as part of macOS, from its
    // signer as the kernel gave it (`signature`); absent, and not known, where it says.
    ("process.code_signature.exists", |s| {
        boolean(s.signature().exists)
    }),
    ("process.code_signature.trusted", |s| {
        boolean(s.signature().trusted)
    }),
];

/// A boolean as the evaluator is given one (`crate::sigma::Schema::booleans`).
fn boolean(b: Option<bool>) -> Option<String> {
    b.map(|b| b.to_string())
}

/// The kernel's code-signing flags a signer is judged by, copied from Apple's `kern/cs_blobs.h`
/// in the macOS SDK.
const CS_VALID: u32 = 0x0000_0001;
const CS_ADHOC: u32 = 0x0000_0002;
const CS_PLATFORM_BINARY: u32 = 0x0400_0000;
const CS_SIGNED: u32 = 0x2000_0000;

/// Elastic's `process.code_signature.exists` and `.trusted` for one process, each `None` where
/// it is not known (`crate::sigma::unknown`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature {
    pub exists: Option<bool>,
    pub trusted: Option<bool>,
}

/// What a process's signer says of `exists` and `trusted`, from its signing id, its team id,
/// whether Endpoint Security calls it a platform binary, and its code-signing flags. Elastic's `trusted`
/// is the signing chain verified, which `eslogger` does not give; it is taken here only from
/// the kernel's own word:
/// - `CS_SIGNED` off: not signed, neither exists nor trusted;
/// - ad hoc (`CS_ADHOC`), which the linker's signature also is, with no team and not a platform
///   binary: it exists and is not trusted, since no chain stands behind it;
/// - a platform binary (`CS_PLATFORM_BINARY`) the kernel holds valid (`CS_VALID`), with no team
///   and not ad hoc: Apple's own code, trusted;
/// - a team's signature, valid or not, a signature by a certificate with no team, and a platform
///   binary not valid: it exists, and whether its chain verifies is not known.
///
/// Values that contradict each other, as ad hoc with a team, a signing id, a team or a platform
/// binary without `CS_SIGNED`, or the two words for a platform binary disagreeing, leave
/// `trusted` not known, and `exists` too where `CS_SIGNED` is off. Flags not given leave both not known.
/// `trusted` is never true but on the kernel's word that the code is Apple's.
pub fn signature(
    signing_id: Option<&str>,
    team_id: Option<&str>,
    platform_binary: Option<bool>,
    flags: Option<i64>,
) -> Signature {
    const NOT_KNOWN: Signature = Signature {
        exists: None,
        trusted: None,
    };
    let Some(f) = flags.and_then(|f| u32::try_from(f).ok()) else {
        return NOT_KNOWN;
    };
    let named = signing_id.is_some_and(|i| !i.is_empty());
    let team = team_id.is_some_and(|t| !t.is_empty());
    let kernel_platform = f & CS_PLATFORM_BINARY != 0;
    let platform = kernel_platform || platform_binary == Some(true);
    let disagree = platform_binary.is_some_and(|p| p != kernel_platform);
    let adhoc = f & CS_ADHOC != 0;
    if f & CS_SIGNED == 0 {
        return match named || team || platform || adhoc {
            true => NOT_KNOWN,
            false => Signature {
                exists: Some(false),
                trusted: Some(false),
            },
        };
    }
    let trusted = match (platform, adhoc, team) {
        (true, false, false) if !disagree && f & CS_VALID != 0 => Some(true),
        (false, true, false) => Some(false),
        _ => None,
    };
    Signature {
        exists: Some(true),
        trusted,
    }
}

impl ProcessStart {
    /// From the parent's own start alone, never the process before this exec.
    pub fn parent_signature(&self) -> Option<Signature> {
        let p = self.parent_seen.as_ref()?.signer.as_ref()?;
        Some(signature(
            p.signing_id.as_deref(),
            p.team_id.as_deref(),
            p.platform_binary,
            p.codesigning_flags,
        ))
    }

    /// The signer of the program started (`signature`).
    pub fn signature(&self) -> Signature {
        signature(
            self.signing_id.as_deref(),
            self.team_id.as_deref(),
            self.platform_binary,
            self.who.codesigning_flags,
        )
    }
}

/// The short name of the account with user id `uid`, as Elastic's `user.name` gives it:
/// `pw_name` in the system's user database, looked up when the log is read, so an account
/// renamed since is given its new name. None for an id that is no account's, and for one that
/// is no user id at all, which is never taken for another by wrapping.
pub(crate) fn user_name(uid: i64) -> Option<String> {
    let name = crate::account::user_database(u32::try_from(uid).ok()?, |e| e.pw_name)?;
    String::from_utf8(name).ok()
}

/// The folders at the top of every Mac that are links into `/private`. Endpoint Security
/// gives the path it resolved, `/private/tmp/x`, while a rule's author writes `/tmp/x`, as a
/// person and a shell do.
pub(crate) const LINKED: [&str; 3] = ["/private/etc/", "/private/tmp/", "/private/var/"];

impl FileEvent {
    /// The names a rule may know the file by: its path as Endpoint Security gives it, and,
    /// under one of macOS's links into `/private`, the same path through the link. A rule
    /// matches the event when it matches either: "Axios NPM Compromise File Creation
    /// Indicators" asks for `/tmp/6202033`, which Endpoint Security reports as
    /// `/private/tmp/6202033`, and "MacOS Emond Launch Daemon" asks for `/private/var/db/…`.
    pub fn names(&self) -> Vec<&str> {
        let mut names = vec![self.path.as_str()];
        if LINKED.iter().any(|l| self.path.starts_with(l)) {
            names.push(&self.path["/private".len()..]);
        }
        names
    }

    /// The signer of the process that acted (`signature`), on the kinds of file event that name
    /// one: none on a Gatekeeper override, where no process is given to rules.
    pub fn signature(&self) -> Option<Signature> {
        match self.action {
            "create" | "rename" | "deleteextattr" | "connection" => Some(signature(
                self.signing_id.as_deref(),
                self.team_id.as_deref(),
                self.platform_binary,
                self.codesigning_flags,
            )),
            _ => None,
        }
    }
}

/// How a Sigma field's value is taken from a file event under one of its names.
pub type FileTake = fn(&FileEvent, &str) -> Option<String>;

/// The Sigma fields a file event gives the rules for file events, and how each is taken; the
/// table above `FileEvent` says why.
pub const FILE_SIGMA_FIELDS: [(&str, FileTake); 4] = [
    // A sign-in over SSH names no file.
    ("TargetFilename", |_, name| {
        (!name.is_empty()).then(|| name.to_string())
    }),
    ("Image", |f, _| Some(f.executable.clone())),
    // Of `btm_launch_item_add` alone, a boolean, as eslogger names it.
    ("item.legacy", |f, _| {
        boolean(f.launch_item.as_ref().map(|i| i.legacy))
    }),
    // Of `openssh_login` alone, as `item.legacy`.
    ("success", |f, _| {
        boolean(f.ssh_sign_in.as_ref().map(|s| s.success))
    }),
];

/// The fields a file event gives the rules translated from Elastic's, as `ECS_FIELDS` does for
/// a program start. The path is given as Endpoint Security gives it, and only so: the translation
/// was checked without a second name through macOS's links into `/private`, and Elastic's rules
/// write `/private/...` where they mean it.
///
/// Where each constant comes from: Elastic's rules name the actions `extended_attributes_delete`
/// and `gatekeeper_override`; a rule of theirs takes `extended_attributes_delete` out of
/// `event.type:change`; and no rule shows an `event.type`, an outcome or a process for a
/// Gatekeeper override, so none is given. The removed attribute's name is not given to rules.
pub const FILE_ECS_FIELDS: [(&str, FileTake); 12] = [
    ("event.type", |f, _| match f.action {
        "create" => Some("creation".into()),
        "rename" | "deleteextattr" => Some("change".into()),
        _ => None,
    }),
    ("event.action", |f, _| match f.action {
        "create" => Some("creation".into()),
        "rename" => Some("rename".into()),
        "deleteextattr" => Some("extended_attributes_delete".into()),
        "gatekeeper_user_override" => Some("gatekeeper_override".into()),
        _ => None,
    }),
    // Endpoint Security reports a file created, renamed or with an attribute removed after it
    // happened, so each is one that succeeded.
    ("event.outcome", |f, _| match f.action {
        "create" | "rename" | "deleteextattr" => Some("success".into()),
        _ => None,
    }),
    ("file.path", |_, name| Some(name.to_string())),
    ("file.name", |_, name| Some(basename(name).to_string())),
    ("file.extension", |_, name| {
        extension(basename(name)).map(str::to_string)
    }),
    ("process.executable", |f, _| match f.action {
        "create" | "rename" | "deleteextattr" => Some(f.executable.clone()),
        _ => None,
    }),
    ("process.name", |f, _| match f.action {
        "create" | "rename" | "deleteextattr" => Some(basename(&f.executable).to_string()),
        _ => None,
    }),
    // The identifiers of the process that acted, as Endpoint Security gives them.
    ("process.code_signature.team_id", |f, _| match f.action {
        "create" | "rename" | "deleteextattr" => f.team_id.clone(),
        _ => None,
    }),
    ("process.code_signature.signing_id", |f, _| match f.action {
        "create" | "rename" | "deleteextattr" => f.signing_id.clone(),
        _ => None,
    }),
    // Whether that program is signed, and signed by Apple as part of macOS, as on a program
    // start (`ECS_FIELDS`).
    ("process.code_signature.exists", |f, _| {
        f.signature().and_then(|s| boolean(s.exists))
    }),
    ("process.code_signature.trusted", |f, _| {
        f.signature().and_then(|s| boolean(s.trusted))
    }),
];

/// The fields a connection gives the rules translated from Elastic's: those of its process from
/// the program start it joined, as `ECS_FIELDS` gives them, and which of them are not known is in
/// `crate::sigma::unknown`. The source is the side that opened it.
pub const CONNECTION_ECS_FIELDS: [(&str, FileTake); 23] = [
    ("event.type", |_, _| Some("start".into())),
    ("event.action", |f, _| {
        Some(match f.connection.as_ref()?.direction {
            Direction::Out => "connection_attempted".into(),
            Direction::In => "connection_accepted".into(),
        })
    }),
    ("network.direction", |f, _| {
        Some(match f.connection.as_ref()?.direction {
            Direction::Out => "egress".into(),
            Direction::In => "ingress".into(),
        })
    }),
    ("network.transport", |f, _| {
        match f.connection.as_ref()?.protocol {
            6 => Some("tcp".into()),
            17 => Some("udp".into()),
            _ => None,
        }
    }),
    ("destination.ip", |f, _| end(f, Direction::Out).0),
    ("destination.address", |f, _| end(f, Direction::Out).0),
    ("destination.port", |f, _| end(f, Direction::Out).1),
    // The name is the other side's.
    ("destination.domain", |f, _| {
        let c = f.connection.as_ref()?;
        (c.remote_name.clone()).filter(|_| c.direction == Direction::Out)
    }),
    ("source.ip", |f, _| end(f, Direction::In).0),
    ("source.port", |f, _| end(f, Direction::In).1),
    ("process.executable", |f, _| {
        start(f).map(|_| f.executable.clone())
    }),
    ("process.name", |f, _| {
        start(f).map(|_| basename(&f.executable).to_string())
    }),
    ("process.args", |f, _| nul_joined(&start(f)?.args)),
    ("process.args_count", |f, _| {
        Some(start(f)?.args.len().to_string())
    }),
    ("process.command_line", |f, _| joined(&start(f)?.args)),
    ("process.parent.executable", |f, _| {
        f.connection.as_ref()?.parent.clone()
    }),
    ("process.parent.name", |f, _| {
        let c = f.connection.as_ref()?;
        c.parent.as_deref().map(|p| basename(p).to_string())
    }),
    ("user.id", |f, _| {
        f.instigator.user_id.map(|u| u.to_string())
    }),
    ("user.name", |f, _| f.instigator.user_id.and_then(user_name)),
    ("process.code_signature.team_id", |f, _| f.team_id.clone()),
    ("process.code_signature.signing_id", |f, _| {
        f.signing_id.clone()
    }),
    ("process.code_signature.exists", |f, _| {
        f.signature().and_then(|s| boolean(s.exists))
    }),
    ("process.code_signature.trusted", |f, _| {
        f.signature().and_then(|s| boolean(s.trusted))
    }),
];

/// The connection, when it joined a program start.
fn start(f: &FileEvent) -> Option<&Connection> {
    (f.connection.as_deref()).filter(|c| c.start.is_some())
}

/// The address and the port of the end that is the other side when the connection went `remote`,
/// and this Mac's when it went the other way.
fn end(f: &FileEvent, remote: Direction) -> (Option<String>, Option<String>) {
    let Some(c) = &f.connection else {
        return (None, None);
    };
    let (address, port) = match c.direction == remote {
        true => (Some(c.remote_address.clone()), Some(c.remote_port)),
        false => (c.local_address.clone(), c.local_port),
    };
    (address, port.map(|p| p.to_string()))
}
