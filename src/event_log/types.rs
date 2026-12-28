//! The typed events: a program start and a file event as a line of the log gives them, and
//! who each names.

use super::Keeps;
use std::sync::Arc;

/// One program start, as the published rules (`src/sigma.rs`) read it and as a finding's
/// evidence keeps it. Built from an `exec` message, whose `event.exec.target` is the program
/// started. Each field is named after the Elastic Common Schema; the rules read some of them
/// under Sigma's names, and `SIGMA_FIELDS` below is the one place that says which. The parent's
/// program and arguments the rules read come from `parent_seen`.
///
/// | eslogger, as the filter projects it | here | ECS | Sigma |
/// |---|---|---|---|
/// | `time` | `timestamp` | `@timestamp` | |
/// | `event.exec.target.executable.path` | `executable` | `process.executable` | `Image` |
/// | `event.exec.args` | `args` | `process.args` | `CommandLine`, the non-empty ones joined by spaces |
/// | `process.executable.path` | `parent_executable` | `process.previous.executable` | |
/// | `event.exec.cwd.path` | `working_directory` | `process.working_directory` | |
/// | the pid of `event.exec.target.audit_token` | `pid` | `process.pid` | |
/// | `event.exec.target.ppid` | `parent_pid` | `process.parent.pid` | |
/// | the euid of `event.exec.target.audit_token` | `user_id` | `process.user.id` | |
/// | `event.exec.target.signing_id`, `.team_id` | `signing_id`, `team_id` | `process.code_signature.*` | |
/// | `event.exec.target.is_platform_binary` | `platform_binary` | none | |
///
/// What a collector that keeps `KEEPS` adds is in `who`, and no rule is given it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProcessStart {
    pub timestamp: String,
    pub executable: String,
    pub args: Vec<String>,
    /// The program the process ran before this `exec`, its instigator, which is its parent only
    /// after a fork: handed over, and read by no rule (`SIGMA_FIELDS`).
    pub parent_executable: Option<String>,
    pub working_directory: Option<String>,
    pub pid: i64,
    pub parent_pid: Option<i64>,
    pub user_id: Option<i64>,
    pub signing_id: Option<String>,
    pub team_id: Option<String>,
    pub platform_binary: Option<bool>,
    pub who: Box<Who>,
    /// Which of `KEEPS` the collector that wrote the line kept.
    pub kept: Keeps,
    /// The parent `who.parent` names, as the memory of processes found it where the line was
    /// read (`parents`); absent for a start read back from the log, which does not keep it. The
    /// rules read its program and its arguments; absent, both are not known
    /// (`crate::sigma::unknown`).
    pub parent_seen: Option<Box<super::parent::Parent>>,
    /// The program of the process `who.responsible` names, as the memory of processes (`parents`)
    /// or else macOS gave it where the line was read (`events::evaluate::responsible`), used as a stand-in for Elastic's
    /// `process.Ext.effective_parent` (`crate::sigma::unknown`); absent when not found or for a
    /// start read back from the log.
    pub responsible_program: Option<Arc<str>>,
}

/// Who the processes of a program start are, the script and the code-signing flags: what a
/// collector that keeps `KEEPS` adds to a start, each absent where the line does not give it.
///
/// | eslogger | here |
/// |---|---|
/// | the pidversion of `event.exec.target.audit_token`, `.start_time` | `pid_version`, `started` |
/// | `event.exec.target.parent_audit_token` | `parent` |
/// | `process.audit_token`, `process.start_time` | `instigator` |
/// | `event.exec.script.path` | `script` |
/// | `event.exec.target.codesigning_flags`, `process.codesigning_flags` | `codesigning_flags`, `instigator_codesigning_flags` |
/// | `process.signing_id`, `.team_id`, `.is_platform_binary` | `instigator_signing_id`, `instigator_team_id`, `instigator_platform_binary` |
/// | the ruid, egid and rgid of `event.exec.target.audit_token` | `users` |
/// | `event.exec.target.responsible_audit_token` | `responsible` |
/// | `event.exec.target.group_id` | `process_group` |
///
/// The users and groups, the process group and the signer of the process before the `exec` are
/// handed to the responder and given to no rule. The responsible process's program, when the
/// memory of processes finds it, is given to Elastic's rules as a stand-in for
/// `process.Ext.effective_parent` (`ECS_FIELDS`).
///
/// A finding's evidence keeps it whole as JSON (`rule_evidence.who`), so a start read back from
/// the store is the start the line gave, but for its arguments.
/// The names of its fields, and of `Identity`'s and `Users`', are what the store holds: a
/// renamed field is a change of the store's shape.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Who {
    pub pid_version: Option<i64>,
    /// When the process started, as eslogger writes it.
    pub started: Option<String>,
    pub parent: Identity,
    /// The same process before this `exec`.
    pub instigator: Identity,
    pub script: Option<String>,
    pub codesigning_flags: Option<i64>,
    pub instigator_codesigning_flags: Option<i64>,
    pub instigator_signing_id: Option<String>,
    pub instigator_team_id: Option<String>,
    pub instigator_platform_binary: Option<bool>,
    /// The users and groups of the process started beside its effective user id, which is
    /// `ProcessStart::user_id`.
    pub users: Users,
    /// The process macOS holds responsible for the one started: its pid and pid version.
    pub responsible: Identity,
    pub process_group: Option<i64>,
}

/// A process that began as a copy of another, from a `fork` message: it runs `program`, the one the
/// other ran, until an `exec` of its own.
#[derive(Clone, Debug, PartialEq)]
pub struct Fork {
    /// Its pid and that pid's version.
    pub child: (i64, i64),
    pub started: Option<String>,
    pub program: String,
    /// The pid of the process that forked, and that pid's version then.
    pub parent: (i64, i64),
}

/// Who a process is, as far as a line of the log says: its pid and the pid's version, from an
/// audit token, when it started, and the users and groups of its audit token. Each is absent
/// where the line does not give it, or gives it in a shape this reader does not know.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Identity {
    pub pid: Option<i64>,
    pub pid_version: Option<i64>,
    pub started: Option<String>,
    /// The effective user id.
    pub user_id: Option<i64>,
    pub users: Users,
}

/// The real user id and the effective and real group ids of an audit token, `ruid`, `egid` and
/// `rgid`, each absent where the line does not give it as a whole number.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Users {
    pub real_user_id: Option<i64>,
    pub group_id: Option<i64>,
    pub real_group_id: Option<i64>,
}

/// One file created or renamed, as the published rules for file events read it and as a
/// finding's evidence keeps it: the file, and the program that did it.
///
/// | eslogger | the filter writes | here | ECS | Sigma |
/// |---|---|---|---|---|
/// | `time` | `time` | `timestamp` | `@timestamp` | |
/// | the event's name | `create` or `rename` | `action` | `event.action` | |
/// | `create.destination`: `existing_file.path`, or `new_path.dir.path` and `.filename` | `create.destination`, one path | `path` | `file.path` | `TargetFilename` |
/// | `rename.destination`, either form | `rename.destination` | `path` | `file.path` | `TargetFilename` |
/// | `rename.source.path` | `rename.source` | `source` | `file.Ext.original.path` | |
/// | `process.executable.path` | the same | `executable` | `process.executable` | `Image` |
/// | `process.team_id`, `.is_platform_binary`, `.codesigning_flags` | the same | `team_id`, `platform_binary`, `codesigning_flags` | none | |
///
/// For a rename, `TargetFilename` is where the file went: Sigma's own `file_rename` category
/// on Windows names the destination so and the source `SourceFilename`; ECS's `file.path` is
/// the destination in Elastic's rename events; pySigma's macOS pipeline for `eslogger` data
/// maps `file_event` to every file event, `TargetFilename` to `file.path`. Every shipped file
/// rule asks where a file appeared, which a rename into place is as much as a create.
///
/// A collector that keeps `KEEPS` also gives who the program that did it is, from
/// `process.audit_token` and `process.start_time` (`instigator`), and its signing id,
/// `process.signing_id` (`signing_id`), which Elastic's rules read as
/// `process.code_signature.signing_id`. The rest of its signer, its team id, whether it is a
/// platform binary and its code-signing flags, is handed to the responder and given to no
/// rule.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FileEvent {
    pub timestamp: String,
    /// One of `FILE_KINDS`.
    pub action: &'static str,
    pub path: String,
    pub source: Option<String>,
    /// The extended attribute removed, for `deleteextattr`.
    pub attribute: Option<String>,
    /// The item registered to start by itself, for `btm_launch_item_add`; `path` is the item's.
    pub launch_item: Option<Box<LaunchItem>>,
    /// The sign-in, for `openssh_login`, which names no file: `path` is then empty.
    pub ssh_sign_in: Option<Box<SshSignIn>>,
    /// The connection, for `connection`, which names no file either: the
    /// process below is then the program start the connection joined, and `executable` is empty
    /// when it joined none.
    pub connection: Option<Box<Connection>>,
    pub executable: String,
    pub instigator: Identity,
    pub signing_id: Option<String>,
    pub team_id: Option<String>,
    pub platform_binary: Option<bool>,
    pub codesigning_flags: Option<i64>,
    /// Which of `KEEPS` the collector that wrote the line kept.
    pub kept: Keeps,
}

/// What an item added to what starts by itself is (`btm_launch_item_add`): `item` of the event and
/// what stands beside it, each absent where the line does not give it. `ESMessage.h` says what
/// each means. A finding's evidence keeps it as JSON (`rule_file_evidence.attribute`), so the
/// names of its fields are what the store holds.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct LaunchItem {
    /// `es_btm_item_type_t`, by its number.
    pub item_type: Option<i64>,
    /// Whether the item is a property list in a launch folder and not registered by an app.
    pub legacy: bool,
    pub managed: Option<bool>,
    pub user_id: Option<i64>,
    /// `executable_path`, made absolute in the app when it is relative and the app is given.
    pub program: Option<String>,
    pub item_url: String,
    pub app_url: Option<String>,
    /// Who asked for the item to be added, and the app that registered it.
    pub instigator: Option<Signed>,
    pub app: Option<Signed>,
}

/// A sign-in to this Mac over SSH, accepted or refused, as macOS's SSH server tells it
/// (`openssh_login`), each part but the first absent where the line does not give it. A finding's
/// evidence keeps it as JSON, as it does a `LaunchItem`.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SshSignIn {
    pub success: bool,
    /// `es_openssh_login_result_type_t`, by its number.
    pub result_type: Option<i64>,
    /// The account asked for. In a refused sign-in it is whatever the other side typed.
    pub username: Option<String>,
    pub user_id: Option<i64>,
    pub source_address: Option<String>,
    /// `es_address_type_t`, by its number.
    pub source_address_type: Option<i64>,
}

impl SshSignIn {
    /// Who came in and from where, `<account>@<address>`, for an accepted sign-in; `None` for a
    /// refused one. The address is written in one form, with the scope a link-local one carries:
    /// two computers on two links may have the same. A text that is no address stands as its
    /// digest, never as given, and `none` where there is no text.
    pub fn who(&self) -> Option<String> {
        use std::net::{IpAddr, Ipv6Addr};
        let account = self.username.as_ref().filter(|_| self.success)?;
        let given = self.source_address.as_deref().unwrap_or_default();
        let scoped = || {
            let (address, scope) = given.split_once('%')?;
            let known =
                (1..=16).contains(&scope.len()) && scope.bytes().all(|b| b.is_ascii_alphanumeric());
            let address = address.parse::<Ipv6Addr>().ok().filter(|_| known)?;
            Some(format!("{address}%{scope}"))
        };
        let address = match given.parse::<IpAddr>() {
            _ if given.is_empty() => "none".to_string(),
            Ok(address) => address.to_canonical().to_string(),
            Err(_) => scoped().unwrap_or_else(|| {
                let digest = crate::sha256::hex(given.as_bytes());
                format!("sha256:{}", &digest[..16])
            }),
        };
        Some(format!("{account}@{address}"))
    }
}

/// One connection of a process of this Mac, as the writer outside this repository gives it
/// (`docs/event-level.md`), with the arguments and the parent's program of the program start it
/// joined. A finding's evidence keeps it as JSON, as it does a `LaunchItem`.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Connection {
    pub pid: i64,
    pub pid_version: i64,
    pub direction: Direction,
    /// The IP protocol number.
    pub protocol: u8,
    pub remote_address: String,
    pub remote_port: u16,
    pub local_address: Option<String>,
    pub local_port: Option<u16>,
    pub remote_name: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub parent: Option<String>,
    /// Where the line of the program start it joined is.
    #[serde(skip)]
    pub start: Option<super::parent::LinePlace>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    In,
    #[default]
    Out,
}

/// A program by its path, with the identifiers of its signer.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Signed {
    pub executable: String,
    pub signing_id: Option<String>,
    pub team_id: Option<String>,
}

/// An opaque word of the core's own that names one image of one process within one run of the
/// collector's filter: `p` and 32 hexadecimal digits of the SHA-256 (128 bits) of the run, pid
/// and pid version. Given only when all three are known, so two processes never share a word.
pub(crate) fn instance(
    run: Option<u64>,
    pid: Option<i64>,
    pid_version: Option<i64>,
) -> Option<String> {
    let (run, pid, version) = (run?, pid?, pid_version?);
    let hex = crate::sha256::hex(format!("p\0{run}\0{pid}\0{version}").as_bytes());
    Some(format!("p{}", &hex[..32]))
}
