//! What makes code run by itself, in a project or in a developer tool's own settings in the
//! home folder: one table of data, `POINTS`, one row per known way. A row says where the file
//! is, which part of it counts, what routine action runs it, which tool, whether that tool asks
//! first, the ATT&CK technique, how bad and how sure a change is, and the source the row rests
//! on. Everything else is derived from the table: the kinds of reading, the watcher's
//! subscriptions, the watched kinds for a person, the rules' levels, the inventory on the page
//! and the count of ways read. Adding a product is adding a row; a row of a trigger and scope
//! that has no rule yet needs their words and a rule. A key whose part runs nothing by itself
//! can be watched apart from its row, as a kind whose rule states its own levels (`Apart`).
//!
//! The project rows are the files known to make a tool run code from a project folder, with
//! `.gemini/settings.json` and the `.env` files Gemini CLI loads as two rows, since one part is
//! read and one is not. The home rows are developer tools' own configuration in the home
//! folder, each at the path its tool documents; one not documented for macOS is not a row.
//! `docs/readers.md` lists what is read.
//!
//! A row that is read goes through the watched places reader like any other watched file,
//! one reading per row scoped to the machine and, for a project row, covering every checkout.
//! What it finds is judged by units, as `baseline.rs` says: the file a part is taken from, or
//! the folder a `*` or `Folders` row lists. An entry whose unit an earlier run read, or that
//! is new to a listing an earlier run made, or that is in a checkout that arrived later, is a
//! change and a finding of the rule of its trigger and scope; so is a part that changes, and a
//! file read before that can no longer be read. What is found in the store's first full check,
//! or in the first reading of a row of this Mac's own places that no earlier build read, is the
//! baseline; anything else read for the first time is told once by `watched.first-read`.
//! A project row is not read before checkouts were ever looked for on this Mac, as when the
//! watcher reads while the first full run is still asking for its data: it would look into no
//! checkout and say it read every one. A reading speaks only for the units it read: what the
//! store holds about the others is kept as it was.
//!
//! How the part that counts is taken, a closed set:
//!
//! - `Entries`: every entry of a folder, read by the watched places reader as its own place
//!   (`.git/hooks`); listed here so that the inventory is whole.
//! - `Folders`: the folders in a folder, each by what identifies it apart from its version, as
//!   the row's `Ident` says: an editor's extensions, which the editor updates by itself.
//! - `WholeWhen`: the whole file's checksum, kept while a property of a name holds a value
//!   anywhere in its tree: the editor's task file, while a task runs on opening.
//! - `Bytes`: the whole file's checksum.
//! - `Select`: the file parsed in its tool's format, and per key path the SHA-256 of the
//!   canonical value there; a `*` in a segment stands for any run of characters in a key. The
//!   text of a script or command is never kept: an entry names the file and the key, and holds
//!   the checksum.
//! - `Present`: not read; whether it is there is named and counted.
//!
//! What `Select` reads is what the tool reads, or it does not guess. Strict JSON: npm, Yarn,
//! pnpm and Claude Code read it with `JSON.parse`, which keeps the last of two equal keys; Bun's
//! own parser may keep the first. `serde_json` enforces RFC 8259 syntax and `jsonc::read_strict`
//! sees every equal key. JSON with comments (VS Code, its dev containers
//! and its forks; Gemini CLI, comments only): `jsonc.rs` sees every equal key. A file is read by
//! key only when no equal key leaves a doubt at a selected key, it has no byte order mark,
//! which the tools treat differently, and it is in the row's format. Otherwise it falls back to
//! the whole file's checksum, `Bytes`, and the reading says why: a change in it is never
//! "unchanged".

use std::io::ErrorKind;
use std::path::Path;

use serde_json::Value;

use crate::look::{Absent, Look};
use crate::unit::Unit;
use crate::watched::{self, Content, Entry};

/// Where a row's paths are looked for.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Scope {
    /// In each checkout's folder.
    Checkout,
    /// In the home folder.
    Home,
    /// From the root of the system, `/` unless a test gives another.
    System,
    /// Where another file names it: the setting given. Not looked for in this version.
    NamedBy(&'static str),
}

/// The format a tool reads a file in.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Format {
    Strict,
    Toml,
    /// Comments, and no trailing comma: `JSON.parse` after comments are stripped.
    Comments,
    /// Comments and trailing commas: VS Code's reader.
    CommentsAndCommas,
}

/// What identifies a folder apart from its version: the name before the last `separator` that
/// is followed by a version of `numbers` numbers joined by dots, at the end of the name or
/// before another `separator` and what follows it (a target platform). A name with no version
/// is itself, whole.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Ident {
    pub separator: char,
    pub numbers: usize,
}

impl Ident {
    pub fn of<'a>(&self, name: &'a str) -> &'a str {
        let versioned = |rest: &str| {
            let (version, platform) = rest.split_once(self.separator).unwrap_or((rest, "x"));
            let numbers: Vec<&str> = version.split('.').collect();
            !platform.is_empty()
                && numbers.len() == self.numbers
                && numbers
                    .iter()
                    .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        };
        name.char_indices()
            .filter(|(i, c)| *c == self.separator && versioned(&name[i + c.len_utf8()..]))
            .map(|(i, _)| &name[..i])
            .next_back()
            .unwrap_or(name)
    }
}

/// How the part that counts is taken. The first five are read by the watched places reader
/// (`watched.rs`), the rest but `Present` by this file.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Part {
    /// Every entry of a folder, each read as `File` is.
    Entries,
    /// The whole file, by its checksum; what it is when it is not a regular file.
    File,
    /// The values at these top-level keys of a property list, each an entry of its own named
    /// `<file>#/<key>`, by the checksum of the value's exact encoding (`plist.rs`): for a
    /// preferences file whose other settings change for their own reasons. A key that is not
    /// there is no entry; a file that is not a property list is a place that failed, and a key
    /// whose value cannot be read is a part that failed, named `<file>#/<key>`.
    Keys(&'static [&'static str]),
    /// The same for a file of switches: a key is an entry while its value is the boolean `false`.
    /// `true` is no entry, as a key that is not there; any other value is a part that failed.
    FalseKeys(&'static [&'static str]),
    /// The proxies that are on in the network settings, each an entry (`proxies.rs`).
    Proxies,
    /// The folders in a folder, by what identifies each apart from its version.
    Folders(Ident),
    /// The whole file while a property of this name holds this value, in any case, anywhere.
    WholeWhen(Format, &'static str, &'static str),
    /// The whole file's checksum, without interpreting its contents.
    Bytes,
    /// JSON pointers into a file of this format; a `*` in a segment is any run of characters.
    /// `!` before a pointer, with no `*`, leaves that value out of the selected one it is in.
    /// Then the keys of those at which an empty value adds nothing.
    Select(Format, &'static [&'static str], Empties),
    Present,
}

impl Part {
    /// Whether the watched places reader takes it.
    fn of_a_place(self) -> bool {
        matches!(self, Entries | File | Keys(_) | FalseKeys(_) | Proxies)
    }
}

/// An empty value, by its shape.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Empty {
    Object,
    List,
}

/// Keys a row selects, each with no `*`, whose tool documents that it combines the value there
/// with the same key of its other settings files: an empty value of that shape adds nothing and
/// takes nothing away, and is read as absent. An empty value of the other shape, and one at any
/// other key, is a part: a tool may drop a value of the wrong shape and fall back to a default,
/// or let it replace what another settings file set.
pub type Empties = &'static [(&'static str, Empty)];

/// The routine action that runs it, a closed vocabulary.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Trigger {
    OpenInEditor,
    EnterInShell,
    StartAgent,
    AgentEvent,
    InstallPackages,
    BuildOrTest,
    GitCommand,
    InterpreterStart,
    EveryCommand,
}

/// Whether the tool asks the owner before it runs what the file says.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Asks {
    Never,
    OncePerFolder,
    /// Again whenever what it would run changes.
    OncePerContent,
    /// Depends on a setting of the tool, or on how it is started.
    DependsOnSetting,
    /// No source says.
    NotKnown,
}

/// Names a row keeps from before the table, so that a store keeps its history: the coverage
/// kind, the literal of `watched_as`, the words for a person, its line and the note of a
/// reading that found nothing.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Kept {
    pub kind: &'static str,
    pub watched: Watched,
    pub nothing: &'static str,
}

/// What a finding of a row is watched as: the literal of `watched_as`, the words for a person,
/// and what it is in a line.
pub type Watched = (&'static str, &'static str, &'static str);

/// A key of a row's file whose part runs nothing by itself, watched as a kind of its own whose
/// rule states its own levels, while its value is a list of strings. Any other shape there,
/// the rest of the file, and the file read whole stay the row's; so does a change of where the
/// file leads, which is told by the row's rule (`read_watched` in `main.rs`).
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Apart {
    pub key: &'static str,
    pub watched: Watched,
}

/// A kind of watched place: the literal of `watched_as` and the coverage kind of its reading.
pub type Kind = (&'static str, &'static str);

/// What a known way to run code is: the routine action, the tool, whether it asks first, the
/// ATT&CK technique and how bad and how sure a change is.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Way {
    pub trigger: Trigger,
    pub tool: &'static str,
    pub asks: Asks,
    pub technique: Option<&'static str>,
    pub severity: &'static str,
    pub confidence: &'static str,
}

/// How a row is watched.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Watch {
    /// A watcher subscribes to its files, so that a write to one is read within seconds.
    Live,
    /// Read at each full run. A watcher's reading of every place includes the developer
    /// tool rows too. No subscription to individual writes, for this reason.
    Hourly(&'static str),
    /// Not read: whether it is there is looked at by each full run.
    Presence,
}

/// The major versions of macOS on which a row's behaviour was verified; none for a row not
/// checked on any.
pub type Checked = &'static [u32];
/// A row whose behaviour no record says was verified on any version of macOS.
pub const NOT_CHECKED: Checked = &[];

/// One autorun point: a known way a file makes code run on a routine action, or a place where
/// persistence lives. KnockKnock calls it a persistent item and osquery a startup item.
pub struct Point {
    pub scope: Scope,
    /// Paths from the scope; a segment may hold one `*`.
    pub paths: &'static [&'static str],
    pub part: Part,
    /// For a known way a file makes a tool run code by itself: what the way is. The ways are
    /// what the page lists and the status counts.
    pub way: Option<Way>,
    /// For a watched place: what it is watched as and the coverage kind of its reading.
    pub place: Option<Kind>,
    pub watch: Watch,
    /// The page or catalogue the row was taken from: the tool's or Apple's documentation, a
    /// manual page, an ATT&CK technique, KnockKnock's or osquery's category. Empty where none
    /// could be established. Data for whoever reads or extends the table: no page of this
    /// program links out.
    #[allow(dead_code)]
    pub source: &'static str,
    /// The versions of macOS the row was checked on (`not_checked_on`).
    pub checked_on: Checked,
    pub kept: Option<Kept>,
    pub apart: Option<Apart>,
    /// For a place whose files name a program that is started: which slot names it.
    pub runs: Option<Runs>,
}

/// The slot a file names the program it starts in, as its platform defines the executable. No
/// other argument is the program (`targets.rs`).
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Runs {
    /// A launchd property list: `Program`, else the first string of `ProgramArguments`.
    Launchd,
    /// The value at each of these keys of a property list is a path that is run.
    Values(&'static [&'static str]),
}

/// The keys of Claude Code's project settings that run something or let it run unasked
/// (`.claude/settings.json` and `.claude/settings.local.json` take the same keys).
const CLAUDE: &[&str] = &[
    "/hooks",
    "/env",
    "/enableAllProjectMcpServers",
    "/enabledMcpjsonServers",
    "/permissions/allow",
    "/enabledPlugins",
    "/extraKnownMarketplaces",
];
/// The same in the user's settings, with the keys whose value is a command Claude Code runs,
/// as its settings reference lists them: in any file, and the last three in the user's or
/// managed settings only.
const CLAUDE_USER: &[&str] = &[
    "/hooks",
    "/env",
    "/enableAllProjectMcpServers",
    "/enabledMcpjsonServers",
    "/permissions/allow",
    "/enabledPlugins",
    "/extraKnownMarketplaces",
    "/apiKeyHelper",
    "/awsAuthRefresh",
    "/awsCredentialExport",
    "/gcpAuthRefresh",
    "/otelHeadersHelper",
    "/fileSuggestion",
    "/statusLine",
    "/subagentStatusLine",
    "/processWrapper",
    "/sshHostCommands",
    "/sandbox/ripgrep",
];
/// The keys of both lists Claude Code combines across its settings files rather than taking
/// one file's value: hooks "merge across settings levels rather than replacing each other"
/// (https://code.claude.com/docs/en/hooks), what applies is "the merged `env`"
/// (https://code.claude.com/docs/en/settings-reference), "Lists merge instead of overriding"
/// (https://code.claude.com/docs/en/settings), and plugins "merge key by key"
/// (https://code.claude.com/docs/en/plugins/loading).
const CLAUDE_EMPTY: Empties = &[
    ("/hooks", Empty::Object),
    ("/env", Empty::Object),
    ("/enabledPlugins", Empty::Object),
    ("/permissions/allow", Empty::List),
    ("/enabledMcpjsonServers", Empty::List),
];
/// The MCP servers Claude Code keeps in its own state file, which it rewrites all the time:
/// user scope at the top, local scope under each project's path.
const CLAUDE_STATE: &[&str] = &["/mcpServers/*", "/projects/*/mcpServers/*"];
/// The scripts of a project's own `package.json` that npm, pnpm, Yarn or Bun runs by itself
/// when its packages are installed: npm's `install` and `ci` lifecycle and `dependencies`;
/// pnpm's, with `pnpm:devPreinstall`; Yarn 1 and 2+; Bun's `{pre|post}install` and
/// `{pre|post}prepare`.
const PACKAGE_SCRIPTS: &[&str] = &[
    "/scripts/preinstall",
    "/scripts/install",
    "/scripts/postinstall",
    "/scripts/prepublish",
    "/scripts/preprepare",
    "/scripts/prepare",
    "/scripts/postprepare",
    "/scripts/dependencies",
    "/scripts/pnpm:devPreinstall",
];
/// Every MCP server a file declares, each whole: command, arguments, environment, address.
const MCP_SERVERS: &[&str] = &["/mcpServers/*"];
/// What Codex takes from a project's settings: servers, hooks, plugins, which bring both, where
/// plugins come from, and the environment of the commands it runs.
const CODEX: &[&str] = &[
    "/mcp_servers/*",
    "/hooks",
    "/plugins/*",
    "/marketplaces/*/source",
    "/marketplaces/*/ref",
    "/shell_environment_policy/set",
];
/// The same in the user's settings, with the command helpers Codex ignores in a project. Codex
/// writes there which hooks the person trusted or turned off.
const CODEX_USER: &[&str] = &[
    "/mcp_servers/*",
    "/hooks",
    "!/hooks/state",
    "/plugins/*",
    "/marketplaces/*/source",
    "/marketplaces/*/ref",
    "/shell_environment_policy/set",
    "/notify",
    "/model_providers/*/auth",
    "/model_providers/*/gateway_oauth",
    "/otel/headers_helper",
];
/// Gemini CLI: servers it starts, hooks, and what runs or is allowed without asking.
const GEMINI: &[&str] = &[
    "/mcpServers/*",
    "/hooks",
    "/tools/allowed",
    "/tools/discoveryCommand",
    "/tools/callCommand",
    "/general/defaultApprovalMode",
];
/// Gemini CLI merges every event under `hooks` of its settings files by concatenating them
/// (`mergeStrategy: CONCAT` in `packages/cli/src/config/settingsSchema.ts`).
const GEMINI_EMPTY: Empties = &[("/hooks", Empty::Object)];
/// Cursor's hooks: "All matching hooks from every source run" (https://cursor.com/docs/agent/hooks).
const CURSOR_EMPTY: Empties = &[("/hooks", Empty::Object)];
/// VS Code's settings that let its agent run tools unasked (CVE-2025-53773 and its successors),
/// Kiro's trusted commands, and settings that name an executable. Those are open-ended, every
/// extension adds its own: they are bounded here by name, a key ending in `Path` or `.path`
/// (`php.validate.executablePath`, `git.path`), at the top or in a language's block. An
/// executable named by a key of another shape is not seen.
const VSCODE_SETTINGS: &[&str] = &[
    "/chat.tools.autoApprove",
    "/chat.tools.global.autoApprove",
    "/chat.tools.terminal.autoApprove",
    "/kiro.trustedCommands",
    "/*Path",
    "/*.path",
    "/[*]/*Path",
    "/[*]/*.path",
];
/// The same inside a workspace file, with its folders and its tasks, which can run on opening.
const WORKSPACE: &[&str] = &[
    "/folders",
    "/tasks",
    "/settings/chat.tools.autoApprove",
    "/settings/chat.tools.global.autoApprove",
    "/settings/chat.tools.terminal.autoApprove",
    "/settings/kiro.trustedCommands",
    "/settings/*Path",
    "/settings/*.path",
    "/settings/[*]/*Path",
    "/settings/[*]/*.path",
];
/// A dev container's commands, `initializeCommand` on the host and the others inside, and
/// what it mounts from the host.
const DEVCONTAINER: &[&str] = &[
    "/initializeCommand",
    "/onCreateCommand",
    "/updateContentCommand",
    "/postCreateCommand",
    "/postStartCommand",
    "/postAttachCommand",
    "/mounts",
];

const fn row(
    paths: &'static [&'static str],
    part: Part,
    trigger: Trigger,
    tool: &'static str,
    asks: Asks,
    levels: (Option<&'static str>, &'static str, &'static str),
    source: &'static str,
) -> Point {
    Point {
        scope: Scope::Checkout,
        paths,
        part,
        way: Some(Way {
            trigger,
            tool,
            asks,
            technique: levels.0,
            severity: levels.1,
            confidence: levels.2,
        }),
        place: None,
        watch: match part {
            Present => Watch::Presence,
            _ => Watch::Live,
        },
        source,
        checked_on: NOT_CHECKED,
        kept: None,
        apart: None,
        runs: None,
    }
}

/// A watched place: a file, or with `Entries` a folder whose every entry is watched. Each is
/// watched live unless the row says otherwise.
const fn place(
    kind: Kind,
    scope: Scope,
    path: &'static [&'static str],
    part: Part,
    source: &'static str,
) -> Point {
    Point {
        scope,
        paths: path,
        part,
        way: None,
        place: Some(kind),
        watch: Watch::Live,
        source,
        checked_on: NOT_CHECKED,
        kept: None,
        apart: None,
        runs: None,
    }
}

/// A row of the home folder.
const fn home(
    paths: &'static [&'static str],
    part: Part,
    trigger: Trigger,
    tool: &'static str,
    asks: Asks,
    levels: (Option<&'static str>, &'static str, &'static str),
    source: &'static str,
) -> Point {
    Point {
        scope: Scope::Home,
        ..row(paths, part, trigger, tool, asks, levels, source)
    }
}

/// Event Triggered Execution: code set to run on a routine event.
const EVENT: Option<&str> = Some("T1546");
/// Installer Packages: its procedure examples are npm's pre- and post-install scripts.
const INSTALLER: Option<&str> = Some("T1546.016");
/// IDE Extensions.
const IDE_EXTENSION: Option<&str> = Some("T1176.002");
/// An editor's extension folder, as VS Code names it (`ExtensionKey.toString` in
/// `extensionManagementUtil.ts`): `publisher.name-1.2.3`, with `-darwin-arm64` for an
/// extension built for one platform. VS Code parses it back with
/// `^([^.]+\..+)-(\d+\.\d+\.\d+)(-(.+))?$`: the identity is its first group.
const EXTENSION: Part = Folders(Ident {
    separator: '-',
    numbers: 3,
});

use Asks::*;
use Format::*;
use Part::*;
use Trigger::*;

/// Why a row is not watched live: its tool writes its own state into the file as it works,
/// so the file changes every few seconds while what is read in it almost never does, and a
/// reading at every write would be a reading every few seconds.
pub const REWRITTEN: &str = "its tool rewrites it constantly with its own state";
/// Why a row is not watched live: a path with a `*` names no one file to subscribe to.
pub const NO_FIXED_NAME: &str = "its name is not fixed, so there is no one file to subscribe to";
/// Why a row is not watched live: each of its names would be one more path to subscribe to in
/// every checkout.
pub const MANY_NAMES: &str = "its tool takes its configuration under many names, so they are read at each check and not subscribed to";

/// The editor's task file, from the checkout.
pub const TASKS: &str = ".vscode/tasks.json";
/// The literal of `watched_as` of the editor's task file, kept from before the table.
pub const RUNS_ON_OPEN: &str = "task run when the project folder is opened";
/// The coverage kind of the reading of the task files, kept from before the table.
pub const KIND: &str = "editor tasks set to run when a checkout's folder is opened";
/// The note of a full reading of the task files that found no such task.
pub const NO_TASK: &str = "no checkout has an editor task set to run when its folder is opened";
const TASK: Kept = Kept {
    kind: KIND,
    watched: (
        RUNS_ON_OPEN,
        "editor tasks that run when a project is opened",
        "Tasks an editor runs by itself as soon as a project folder is opened.",
    ),
    nothing: NO_TASK,
};

/// What each trigger and scope is watched as, for the rows read here.
pub const EDITOR_OPEN: Watched = (
    "setting or command an editor runs in a project",
    "programs and commands a project sets an editor to run",
    "Settings and commands in a project that make an editor, or its dev container, run a program by itself.",
);
pub const PACKAGE_INSTALL: Watched = (
    "script run when a project's packages are installed",
    "scripts that run when a project's packages are installed",
    "Scripts a package manager runs by itself when a project's packages are installed.",
);
pub const AGENT_START: Watched = (
    "program or tool a project tells a coding agent to run",
    "programs and tools a project tells your coding agent to run",
    "Programs and tools a coding agent starts or runs by itself because a project's settings tell it to.",
);
pub const AGENT_SETTINGS: Watched = (
    "program or tool a coding agent is set to run",
    "programs and tools your coding agents are set to run",
    "Programs and tools your coding agents start or run by themselves because their own settings in your home folder say so.",
);
pub const AGENT_ALLOWED: Watched = (
    "tool a coding agent may use in a project without asking",
    "tools your coding agent may use in a project without asking",
    "Tools and commands a coding agent may use in a project without asking you first, as its local settings there allow.",
);
/// Claude Code's allow list in a project's local settings, which it writes itself each time
/// the person chooses not to be asked again. An entry runs nothing; it takes away a question.
/// In the shared `.claude/settings.json`, which comes with someone else's repository, the
/// same key stays the row's.
const ALLOWED: Apart = Apart {
    key: "/permissions/allow",
    watched: AGENT_ALLOWED,
};
/// Told by the rule of git hooks (`findings::git_hook`).
pub const GIT_COMMAND: Watched = (
    "file in a project that git runs code from",
    "files in projects that git runs code from",
    "Files in a project that git, or a tool its hooks start, runs code from by itself, such as the scripts a hooks manager keeps.",
);
/// The same in the home folder, told by the same rule.
pub const GIT_COMMAND_HOME: Watched = (
    "file in the home folder that git runs code from",
    "files in your home folder that git runs code from",
    "Files in your home folder that a hooks manager runs at every git hook of every project, such as Husky's startup file.",
);
pub const EDITOR_EXTENSION: Watched = (
    "editor extension",
    "editor extensions",
    "Extensions installed in an editor, each by its publisher and name; a new version of one is not news.",
);

/// The scripts Husky keeps for git's hooks, by the hook names it writes a stub for in
/// `.husky/_`, the folder it sets `core.hooksPath` to, and `.husky/_/h`, the file every stub
/// sources: it runs the script of the hook's name one folder up, so a change to it changes
/// what every hook runs (`index.js` of Husky 9). The stubs are read as git hooks. What a
/// script runs in turn is not read.
const HUSKY: &[&str] = &[
    ".husky/_/h",
    ".husky/pre-commit",
    ".husky/pre-merge-commit",
    ".husky/prepare-commit-msg",
    ".husky/commit-msg",
    ".husky/post-commit",
    ".husky/applypatch-msg",
    ".husky/pre-applypatch",
    ".husky/post-applypatch",
    ".husky/pre-rebase",
    ".husky/post-rewrite",
    ".husky/post-checkout",
    ".husky/post-merge",
    ".husky/pre-push",
    ".husky/pre-auto-gc",
];

/// Lefthook's configuration files: its main and its local names, each with every extension it
/// parses (`MainConfigNames`, `LocalConfigNames` and the extensions in `loader.go` of v2.2.2).
/// A file `LEFTHOOK_CONFIG` names, those `extends` names and remote ones are not read.
const LEFTHOOK: &[&str] = &[
    "lefthook.yml",
    "lefthook.yaml",
    "lefthook.json",
    "lefthook.jsonc",
    "lefthook.toml",
    ".lefthook.yml",
    ".lefthook.yaml",
    ".lefthook.json",
    ".lefthook.jsonc",
    ".lefthook.toml",
    ".config/lefthook.yml",
    ".config/lefthook.yaml",
    ".config/lefthook.json",
    ".config/lefthook.jsonc",
    ".config/lefthook.toml",
    "lefthook-local.yml",
    "lefthook-local.yaml",
    "lefthook-local.json",
    "lefthook-local.jsonc",
    "lefthook-local.toml",
    ".lefthook-local.yml",
    ".lefthook-local.yaml",
    ".lefthook-local.json",
    ".lefthook-local.jsonc",
    ".lefthook-local.toml",
    ".config/lefthook-local.yml",
    ".config/lefthook-local.yaml",
    ".config/lefthook-local.json",
    ".config/lefthook-local.jsonc",
    ".config/lefthook-local.toml",
];

/// The keys of the login window's preferences that name a script it runs as root at every
/// login and logout (Apple, "Customizing Login and Logout"; KnockKnock's `LogInOutHooks`).
const LOGIN_HOOK_KEYS: &[&str] = &["LoginHook", "LogoutHook"];

/// launchd's list of disabled services, a boolean by label: `false` is a service that is on.
const DISABLED_SERVICES: &str = "var/db/com.apple.xpc.launchd/disabled.plist";
/// The services that let a Mac be entered over the network (osquery's `sharing_preferences`), each
/// with its name in System Settings.
const REMOTE_SERVICES: [(&str, &str); 3] = [
    ("com.openssh.sshd", "Remote Login"),
    ("com.apple.screensharing", "Screen Sharing"),
    ("com.apple.AEServer", "Remote Apple Events"),
];
const REMOTE_LABELS: &[&str] = &[
    REMOTE_SERVICES[0].0,
    REMOTE_SERVICES[1].0,
    REMOTE_SERVICES[2].0,
];
/// There while Remote Management is on.
const REMOTE_MANAGEMENT: &str =
    "Library/Application Support/Apple/Remote Desktop/RemoteManagement.launchd";

/// Leaves Screen Sharing out of what one reading found on while Remote Management's file is there:
/// Remote Management turns that service on as its own, and System Settings then shows Screen
/// Sharing as off and controlled by it.
pub fn leave_out_managed(entries: &mut Vec<Entry>) {
    let at = |e: &Entry, path: &str| e.unit.path.strip_prefix('/') == Some(path);
    if entries.iter().any(|e| at(e, REMOTE_MANAGEMENT)) {
        let screen_sharing = format!("/{}", REMOTE_SERVICES[1].0);
        entries.retain(|e| !(at(e, DISABLED_SERVICES) && e.unit.part == screen_sharing));
    }
}

/// The name in System Settings of the switch of remote access an absolute path is the place of.
pub fn remote_switch(path: &str) -> Option<&'static str> {
    let path = path.strip_prefix('/')?;
    if path == REMOTE_MANAGEMENT {
        return Some("Remote Management");
    }
    let label = path.strip_prefix(DISABLED_SERVICES)?.strip_prefix("#/")?;
    let service = REMOTE_SERVICES.iter().find(|(l, _)| *l == label)?;
    Some(service.1)
}

/// Where the rows of watched places were taken from, as the rules and comments that came with
/// them name it.
const LAUNCHD: &str =
    "MITRE ATT&CK T1543, Create or Modify System Process: Launch Agent and Launch Daemon";
const LOGIN_HOOK: &str = "Apple, Customizing Login and Logout; KnockKnock's LogInOutHooks; MITRE ATT&CK T1037.002, Login Hook";
const SHELL: &str = "MITRE ATT&CK T1546.004, Unix Shell Configuration Modification";
const AUTHORIZED_KEYS: &str = "MITRE ATT&CK, SSH Authorized Keys";
const OPENPAM: &str = "pam.conf(5) and OpenPAM's openpam_configure.c as Apple builds it; MITRE ATT&CK T1556, Modify Authentication Process: Pluggable Authentication Modules";
const SUDOERS: &str = "sudoers(5); MITRE ATT&CK T1548.003, Abuse Elevation Control Mechanism: Sudo and Sudo Caching; Elastic's rule on sudoers file activity";
const SHARING: &str =
    "osquery's sharing_preferences table; MITRE ATT&CK T1021, Remote Services: SSH and VNC";
const PROXY: &str = "MITRE ATT&CK T1557, Adversary-in-the-Middle; Elastic's rule on web proxy settings set with networksetup";
const AUTH_PLUGINS: &str =
    "MITRE ATT&CK T1556, Modify Authentication Process; Elastic's rule on authorization plugins";

/// Every autorun point, one row each. The watched places first, in the order of their view and
/// report; then the known ways, the project rows first, then the home folder, in the order of
/// the page. The hooks of a checkout are both: a watched place and a known way.
///
/// The watched places hold on every Mac; none is a private key or known hosts. They were laid
/// next to the categories Objective-See's KnockKnock enumerates and MITRE ATT&CK's persistence
/// techniques for macOS, keeping what a program running as the user can read without a
/// permission dialog, what current macOS still acts on, and what has a normal state. A place
/// added later is never raised by its kind's rule at its first reading on a store that already
/// exists: what it holds is the baseline, as at an install, and in checkouts it is told once
/// (`baseline.rs`).
#[rustfmt::skip]
pub static POINTS: [Point; 114] = [
    Point { runs: Some(Runs::Launchd), ..place(watched::AUTOSTARTS, Scope::Home, &["Library/LaunchAgents"], Entries, LAUNCHD) },
    Point { runs: Some(Runs::Launchd), ..place(watched::AUTOSTARTS, Scope::System, &["Library/LaunchAgents"], Entries, LAUNCHD) },
    Point { runs: Some(Runs::Launchd), ..place(watched::AUTOSTARTS, Scope::System, &["Library/LaunchDaemons"], Entries, LAUNCHD) },
    // Root's own preferences, where `sudo defaults write` puts a hook, only root can read.
    Point { runs: Some(Runs::Values(LOGIN_HOOK_KEYS)), ..place(watched::LOGIN_HOOKS, Scope::System, &["Library/Preferences/com.apple.loginwindow.plist"], Keys(LOGIN_HOOK_KEYS), LOGIN_HOOK) },
    Point { runs: Some(Runs::Values(LOGIN_HOOK_KEYS)), ..place(watched::LOGIN_HOOKS, Scope::Home, &["Library/Preferences/com.apple.loginwindow.plist"], Keys(LOGIN_HOOK_KEYS), LOGIN_HOOK) },
    place(watched::PROFILES, Scope::System, &["etc/zshenv"], File, SHELL),
    place(watched::PROFILES, Scope::System, &["etc/zprofile"], File, SHELL),
    place(watched::PROFILES, Scope::System, &["etc/zshrc"], File, SHELL),
    place(watched::PROFILES, Scope::System, &["etc/zlogin"], File, SHELL),
    place(watched::PROFILES, Scope::System, &["etc/zlogout"], File, SHELL),
    place(watched::PROFILES, Scope::System, &["etc/profile"], File, SHELL),
    place(watched::PROFILES, Scope::System, &["etc/bashrc"], File, SHELL),
    place(watched::PROFILES, Scope::Home, &[".zshenv"], File, SHELL),
    place(watched::PROFILES, Scope::Home, &[".zprofile"], File, SHELL),
    place(watched::PROFILES, Scope::Home, &[".zshrc"], File, SHELL),
    place(watched::PROFILES, Scope::Home, &[".zlogin"], File, SHELL),
    place(watched::PROFILES, Scope::Home, &[".zlogout"], File, SHELL),
    place(watched::PROFILES, Scope::Home, &[".bash_profile"], File, SHELL),
    place(watched::PROFILES, Scope::Home, &[".bash_login"], File, SHELL),
    place(watched::PROFILES, Scope::Home, &[".profile"], File, SHELL),
    place(watched::PROFILES, Scope::Home, &[".bashrc"], File, SHELL),
    place(watched::PROFILES, Scope::Home, &[".bash_logout"], File, SHELL),
    place(watched::SSH_FILES, Scope::Home, &[".ssh/config"], File, ""),
    place(watched::SSH_FILES, Scope::Home, &[".ssh/authorized_keys"], File, AUTHORIZED_KEYS),
    place(watched::SSH_FILES, Scope::Home, &[".ssh/rc"], File, ""),
    place(watched::SSH_FILES, Scope::System, &["etc/ssh/ssh_config"], File, ""),
    place(watched::SSH_FILES, Scope::System, &["etc/ssh/sshd_config"], File, ""),
    place(watched::SSH_FILES, Scope::System, &["etc/ssh/ssh_config.d"], Entries, ""),
    place(watched::SSH_FILES, Scope::System, &["etc/ssh/sshd_config.d"], Entries, ""),
    // OpenPAM as Apple builds it looks for a service's policy in these, in this order, after
    // one a device management profile installs and before `/usr/share/pam.d` (pam.conf(5);
    // `openpam_configure.c`). A module named without a path is looked for in `/usr/lib/pam`,
    // then in `/usr/local/lib/pam`. Only an update of macOS changes what is in `/usr/share`
    // and `/usr/lib`.
    place(watched::AUTHS, Scope::System, &["etc/pam.d"], Entries, OPENPAM),
    place(watched::AUTHS, Scope::System, &["etc/pam.conf"], File, OPENPAM),
    place(watched::AUTHS, Scope::System, &["usr/local/etc/pam.d"], Entries, OPENPAM),
    place(watched::AUTHS, Scope::System, &["usr/local/etc/pam.conf"], File, OPENPAM),
    place(watched::AUTHS, Scope::System, &["usr/local/lib/pam"], Entries, OPENPAM),
    // Who may run what as root: the policy sudo reads, and the folder macOS's own policy
    // includes. Only root can read either file, so a change is seen by its attributes alone
    // (`watched::Content::Attributes`). What else the policy includes cannot be known, since it
    // is not read.
    place(watched::SUDO_FILES, Scope::System, &["etc/sudoers"], File, SUDOERS),
    place(watched::SUDO_FILES, Scope::System, &["etc/sudoers.d"], Entries, SUDOERS),
    // What `SMJobIsEnabled`, a private call, answers from; every account can read it. Remote
    // Management has no label there: its file is there while it is on.
    place(watched::REMOTE_SWITCHES, Scope::System, &[DISABLED_SERVICES], FalseKeys(REMOTE_LABELS), SHARING),
    place(watched::REMOTE_SWITCHES, Scope::System, &[REMOTE_MANAGEMENT], File, SHARING),
    // `scutil --proxy` tells only the service in use; the file holds what is set on each.
    place(watched::PROXIES, Scope::System, &[crate::proxies::FILE], Proxies, PROXY),
    Point { watch: Watch::Hourly("read with the account's table at full checks"), ..place(watched::CRON_TABLES, Scope::System, &["etc/crontab"], File, "cron(8); MITRE ATT&CK T1053.003, Scheduled Task/Job: Cron") },
    // Each plugin is a bundle: its arrival and departure are seen, a change inside it is not.
    // Which plugins run is said by the authorization database, which is not read.
    place(watched::AUTHS, Scope::System, &["Library/Security/SecurityAgentPlugins"], Entries, AUTH_PLUGINS),
    Point { kept: Some(TASK), ..row(&[".vscode/tasks.json"], WholeWhen(CommentsAndCommas, "runOn", "folderOpen"), OpenInEditor, "VS Code, Cursor", DependsOnSetting, (EVENT, "high", "medium"), "https://code.visualstudio.com/docs/editor/tasks") },
    row(&[".vscode/settings.json"], Select(CommentsAndCommas, VSCODE_SETTINGS, &[]), OpenInEditor, "VS Code and its forks", DependsOnSetting, (EVENT, "high", "low"), "https://code.visualstudio.com/docs/editor/workspace-trust"),
    Point { watch: Watch::Hourly(NO_FIXED_NAME), ..row(&["*.code-workspace"], Select(CommentsAndCommas, WORKSPACE, &[]), OpenInEditor, "VS Code and its forks", DependsOnSetting, (EVENT, "high", "low"), "https://maccarita.com/posts/idesaster") },
    row(&[".vscode/mcp.json"], Select(CommentsAndCommas, &["/servers/*"], &[]), StartAgent, "VS Code", OncePerContent, (EVENT, "high", "medium"), "https://code.visualstudio.com/docs/agents/reference/mcp-configuration"),
    row(&[".idea"], Present, OpenInEditor, "JetBrains IDEs", OncePerFolder, (EVENT, "high", "low"), "https://www.jetbrains.com/help/idea/project-security.html"),
    row(&[".zed/settings.json"], Present, OpenInEditor, "Zed", OncePerFolder, (EVENT, "high", "low"), "https://zed.dev/docs/worktree-trust"),
    row(&[".nvim.lua", ".nvimrc", ".exrc"], Present, OpenInEditor, "Vim, Neovim", OncePerContent, (EVENT, "high", "medium"), "https://github.com/neovim/neovim/blob/master/runtime/doc/options.txt"),
    row(&[".dir-locals.el"], Present, OpenInEditor, "Emacs", OncePerContent, (EVENT, "high", "low"), "https://www.gnu.org/software/emacs/manual/html_node/emacs/Safe-File-Variables.html"),
    // Configuration that is itself code, loaded by an editor's extension when the folder opens.
    // VS Code keeps each of these extensions off until the folder is trusted.
    row(&["eslint.config.js", "eslint.config.mjs", "eslint.config.cjs", "eslint.config.ts", "eslint.config.mts", "eslint.config.cts"], Present, OpenInEditor, "ESLint for VS Code", DependsOnSetting, (EVENT, "high", "low"), "https://github.com/microsoft/vscode-eslint/blob/main/package.json; https://eslint.org/docs/latest/use/configure/configuration-files"),
    row(&["tailwind.config.js", "tailwind.config.cjs", "tailwind.config.mjs", "tailwind.config.ts", "tailwind.config.cts", "tailwind.config.mts"], Present, OpenInEditor, "Tailwind CSS IntelliSense", DependsOnSetting, (EVENT, "high", "low"), "https://github.com/tailwindlabs/tailwindcss-intellisense/blob/main/packages/tailwindcss-language-server/src/lib/constants.ts"),
    row(&["CMakeLists.txt"], Present, OpenInEditor, "CMake Tools", DependsOnSetting, (EVENT, "high", "low"), "https://github.com/microsoft/vscode-cmake-tools/blob/main/package.json"),
    // Evaluated in a folder that also has `Gemfile.lock`.
    row(&["Gemfile"], Present, OpenInEditor, "Ruby LSP", DependsOnSetting, (EVENT, "high", "low"), "https://github.com/Shopify/ruby-lsp/blob/main/lib/ruby_lsp/setup_bundler.rb"),
    row(&["build.rs"], Present, BuildOrTest, "Cargo, rust-analyzer", Never, (EVENT, "high", "low"), "https://doc.rust-lang.org/cargo/reference/build-scripts.html"),
    row(&[".claude/settings.json"], Select(Strict, CLAUDE, CLAUDE_EMPTY), StartAgent, "Claude Code", OncePerFolder, (EVENT, "high", "medium"), "https://code.claude.com/docs/en/settings"),
    Point { apart: Some(ALLOWED), ..row(&[".claude/settings.local.json"], Select(Strict, CLAUDE, CLAUDE_EMPTY), StartAgent, "Claude Code", Never, (EVENT, "high", "medium"), "https://code.claude.com/docs/en/settings") },
    row(&[".mcp.json"], Select(Strict, MCP_SERVERS, &[]), StartAgent, "Claude Code", DependsOnSetting, (EVENT, "high", "medium"), "https://code.claude.com/docs/en/mcp"),
    row(&[".claude/skills", ".claude/commands", ".claude/agents"], Present, AgentEvent, "Claude Code", Never, (EVENT, "high", "low"), "https://github.com/osquery/osquery/blob/master/specs/ai_agent_skills.table"),
    row(&["CLAUDE.md", ".claude/CLAUDE.md", "CLAUDE.local.md", ".claude/rules", "AGENTS.md", "GEMINI.md", ".cursor/rules", ".github/copilot-instructions.md"], Present, AgentEvent, "coding agents", Never, (None, "medium", "low"), "https://pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents"),
    row(&[".cursor/mcp.json"], Select(CommentsAndCommas, MCP_SERVERS, &[]), StartAgent, "Cursor", OncePerContent, (EVENT, "high", "medium"), "https://cursor.com/docs/context/mcp"),
    row(&[".cursor/hooks.json"], Select(CommentsAndCommas, &["/hooks"], CURSOR_EMPTY), StartAgent, "Cursor", DependsOnSetting, (EVENT, "high", "medium"), "https://cursor.com/docs/agent/hooks"),
    row(&[".codex/config.toml"], Select(Toml, CODEX, CURSOR_EMPTY), StartAgent, "Codex", OncePerFolder, (EVENT, "high", "medium"), "https://learn.chatgpt.com/docs/config-file/config-reference"),
    row(&[".codex/hooks.json"], Select(Strict, &["/hooks"], CURSOR_EMPTY), StartAgent, "Codex", OncePerFolder, (EVENT, "high", "medium"), "https://learn.chatgpt.com/docs/hooks"),
    row(&[".gemini/settings.json"], Select(Comments, GEMINI, GEMINI_EMPTY), StartAgent, "Gemini CLI", DependsOnSetting, (EVENT, "high", "medium"), "https://github.com/google-gemini/gemini-cli/blob/main/docs/cli/trusted-folders.md"),
    row(&[".env", ".gemini/.env"], Present, StartAgent, "Gemini CLI", DependsOnSetting, (EVENT, "medium", "low"), "https://github.com/google-gemini/gemini-cli/blob/main/docs/cli/trusted-folders.md"),
    row(&[".kiro/hooks"], Present, AgentEvent, "Kiro", Never, (EVENT, "high", "medium"), "https://kiro.dev/docs/hooks/"),
    row(&["package.json"], Select(Strict, PACKAGE_SCRIPTS, &[]), InstallPackages, "npm, pnpm, Yarn, Bun", Never, (INSTALLER, "high", "low"), "https://docs.npmjs.com/cli/v11/using-npm/scripts"),
    row(&[".npmrc"], Present, EveryCommand, "npm", Never, (EVENT, "high", "low"), "https://docs.npmjs.com/cli/v11/using-npm/config"),
    row(&[".yarnrc.yml"], Present, EveryCommand, "Yarn", Never, (EVENT, "high", "low"), "https://yarnpkg.com/configuration/yarnrc"),
    // The release `yarnPath` runs in place of Yarn, and the loaders Plug'n'Play generates.
    row(&[".yarn/releases", ".pnp.cjs", ".pnp.loader.mjs"], Present, EveryCommand, "Yarn", Never, (EVENT, "high", "low"), "https://yarnpkg.com/getting-started/qa; https://yarnpkg.com/configuration/yarnrc; https://yarnpkg.com/features/pnp"),
    row(&[".pnpmfile.cjs", ".pnpmfile.mjs"], Bytes, InstallPackages, "pnpm", Never, (INSTALLER, "high", "low"), "https://pnpm.io/pnpmfile"),
    row(&["bunfig.toml"], Present, BuildOrTest, "Bun", Never, (EVENT, "high", "low"), "https://bun.sh/docs/runtime/bunfig"),
    row(&[".venv/lib/*/site-packages/*.pth"], Present, InterpreterStart, "Python", Never, (EVENT, "high", "medium"), "https://docs.python.org/3/library/site.html"),
    row(&["conftest.py", "test*/conftest.py"], Present, BuildOrTest, "pytest", Never, (EVENT, "high", "low"), "https://docs.pytest.org/en/stable/how-to/writing_plugins.html"),
    row(&[".cargo/config.toml", ".cargo/config"], Present, BuildOrTest, "Cargo", Never, (EVENT, "high", "low"), "https://doc.rust-lang.org/cargo/reference/config.html"),
    // `rust-toolchain` wins over `rust-toolchain.toml` in the same folder.
    row(&["rust-toolchain.toml", "rust-toolchain"], Present, EveryCommand, "rustup", Never, (EVENT, "high", "low"), "https://rust-lang.github.io/rustup/overrides.html"),
    row(&["gradlew", "gradle/wrapper", "*.gradle", "*.gradle.kts", "buildSrc"], Present, BuildOrTest, "Gradle, IntelliJ", DependsOnSetting, (EVENT, "high", "low"), "https://docs.gradle.org/current/userguide/gradle_wrapper.html; https://docs.gradle.org/current/userguide/sharing_build_logic_between_subprojects.html"),
    row(&["pom.xml", ".mvn/extensions.xml", ".mvn/jvm.config", ".mvn/maven.config"], Present, BuildOrTest, "Maven", Never, (EVENT, "high", "low"), "https://maven.apache.org/configure.html; https://maven.apache.org/guides/introduction/introduction-to-the-lifecycle.html"),
    row(&["Directory.Build.props", "Directory.Build.targets"], Present, BuildOrTest, "MSBuild", Never, (EVENT, "high", "low"), "https://learn.microsoft.com/en-us/visualstudio/msbuild/customize-by-directory"),
    row(&["composer.json"], Present, InstallPackages, "Composer", Never, (INSTALLER, "high", "low"), "https://getcomposer.org/doc/articles/scripts.md"),
    row(&["*.xcodeproj"], Present, BuildOrTest, "Xcode", NotKnown, (EVENT, "high", "low"), "https://attack.mitre.org/techniques/T1546/"),
    Point { place: Some(watched::HOOKS), ..row(&[".git/hooks"], Entries, GitCommand, "git", Never, (None, "medium", "low"), "https://git-scm.com/docs/githooks") },
    row(&[".git/config"], Present, GitCommand, "git", Never, (EVENT, "high", "medium"), "https://git-scm.com/docs/git-config"),
    Point { scope: Scope::NamedBy("core.hooksPath"), place: Some(watched::HOOKS), ..row(&[], Entries, GitCommand, "git", Never, (None, "medium", "low"), "https://git-scm.com/docs/githooks") },
    row(&[".gitmodules", ".git/modules"], Present, GitCommand, "git", Never, (EVENT, "high", "low"), "https://securitylabs.datadoghq.com/articles/git-arbitrary-file-write/"),
    // As git's own hooks, whose rule tells it: no technique, medium and low. So are the
    // other files of hook managers read below, each by checksum.
    row(&[".pre-commit-config.yaml", ".pre-commit-config.yml", "prek.toml"], Bytes, GitCommand, "pre-commit, prek", Never, (None, "medium", "low"), "https://pre-commit.com/; https://github.com/j178/prek/blob/main/docs/configuration.md"),
    row(HUSKY, Bytes, GitCommand, "Husky", Never, (None, "medium", "low"), "https://typicode.github.io/husky/how-to.html"),
    // The file every hook of Husky 8 and Husky.Net sources; Husky 9 still writes it.
    row(&[".husky/_/husky.sh"], Bytes, GitCommand, "Husky 8, Husky.Net", Never, (None, "medium", "low"), "https://github.com/typicode/husky/blob/v8.0.3/husky.sh"),
    // Hook managers whose commands live in a file of a fixed name, named and not read.
    row(&["lint-staged.config.js", "lint-staged.config.mjs", "lint-staged.config.mts", "lint-staged.config.ts", "lint-staged.config.cjs", "lint-staged.config.cts", ".lintstagedrc.js", ".lintstagedrc.mjs", ".lintstagedrc.mts", ".lintstagedrc.ts", ".lintstagedrc.cjs", ".lintstagedrc.cts"], Present, GitCommand, "lint-staged", Never, (EVENT, "medium", "low"), "https://github.com/lint-staged/lint-staged/blob/main/lib/configFiles.js"),
    // Overcommit asks again for a configuration or hook whose signature changed, unless
    // `verify_signatures` is off, and a change to that setting is asked about too.
    row(&[".overcommit.yml", ".local-overcommit.yml", ".git-hooks"], Present, GitCommand, "Overcommit", OncePerContent, (EVENT, "medium", "low"), "https://github.com/sds/overcommit/blob/main/README.md"),
    row(&["captainhook.json"], Present, GitCommand, "CaptainHook", Never, (EVENT, "medium", "low"), "https://github.com/captainhook-git/captainhook/blob/main/src/Config.php"),
    row(&["grumphp.yml", "grumphp.yaml", "grumphp.yml.dist", "grumphp.yaml.dist", "grumphp.dist.yml", "grumphp.dist.yaml"], Present, GitCommand, "GrumPHP", Never, (EVENT, "medium", "low"), "https://github.com/phpro/grumphp/blob/v2.x/src/Locator/GuessedPathsLocator.php"),
    // Lefthook's configuration files, read.
    Point { watch: Watch::Hourly(MANY_NAMES), ..row(LEFTHOOK, Bytes, GitCommand, "lefthook", Never, (None, "medium", "low"), "https://github.com/evilmartians/lefthook/blob/v2.2.2/internal/config/loader.go") },
    // Lefthook's folders of scripts.
    row(&[".lefthook", ".lefthook-local"], Present, GitCommand, "lefthook", Never, (EVENT, "medium", "low"), "https://github.com/evilmartians/lefthook/blob/v2.2.2/docs/configuration/Scripts.md"),
    row(&[".simple-git-hooks.cjs", ".simple-git-hooks.js", ".simple-git-hooks.mjs", "simple-git-hooks.cjs", "simple-git-hooks.js", "simple-git-hooks.mjs"], Present, GitCommand, "simple-git-hooks", Never, (EVENT, "medium", "low"), "https://github.com/toplenboren/simple-git-hooks/blob/master/simple-git-hooks.js"),
    row(&[".envrc"], Present, EnterInShell, "direnv", OncePerContent, (EVENT, "high", "medium"), "https://direnv.net/"),
    // What `use flake` and `use nix` in `.envrc` load. direnv asks again when `.envrc` changes,
    // not when these do, so they are a row of their own.
    row(&["flake.nix", "shell.nix", "default.nix"], Present, EnterInShell, "direnv with Nix", Never, (EVENT, "high", "medium"), "https://github.com/direnv/direnv/blob/master/man/direnv-stdlib.1.md"),
    // As the page lists them, with each `conf.d` folder named whole, `.mise.toml` and
    // `.mise.local.toml`, and `mise.<env>.toml`.
    row(&["mise.toml", ".mise.toml", "mise.local.toml", ".mise.local.toml", "mise.*.toml", "mise/config.toml", "mise/conf.d", ".mise/config.toml", ".mise/conf.d", ".config/mise.toml", ".config/mise/mise.toml", ".config/mise/config.toml", ".config/mise/conf.d", ".tool-versions"], Present, EnterInShell, "mise", OncePerFolder, (EVENT, "high", "medium"), "https://mise.jdx.dev/configuration.html; https://mise.jdx.dev/cli/trust.html"),
    row(&[".devcontainer/devcontainer.json", ".devcontainer.json"], Select(CommentsAndCommas, DEVCONTAINER, &[]), OpenInEditor, "Dev Containers", DependsOnSetting, (EVENT, "high", "low"), "https://containers.dev/implementors/json_reference/"),
    // A dev container in a folder of its own, one level down: no fixed name to subscribe to,
    // so it is named and not read.
    row(&[".devcontainer/*/devcontainer.json"], Present, OpenInEditor, "Dev Containers", DependsOnSetting, (EVENT, "high", "low"), "https://containers.dev/implementors/spec/"),
    row(&[".github/workflows"], Present, GitCommand, "a self-hosted runner", Never, (EVENT, "high", "low"), "https://www.wiz.io/blog/shai-hulud-2-0-ongoing-supply-chain-attack"),
    home(&[".claude/settings.json"], Select(Strict, CLAUDE_USER, CLAUDE_EMPTY), StartAgent, "Claude Code", Never, (EVENT, "high", "medium"), "https://code.claude.com/docs/en/settings-reference"),
    Point { watch: Watch::Hourly(REWRITTEN), ..home(&[".claude.json"], Select(Strict, CLAUDE_STATE, &[]), StartAgent, "Claude Code", Never, (EVENT, "high", "medium"), "https://code.claude.com/docs/en/mcp") },
    home(&["Library/Application Support/Claude/claude_desktop_config.json"], Select(Strict, MCP_SERVERS, &[]), StartAgent, "Claude Desktop", Never, (EVENT, "high", "medium"), "https://modelcontextprotocol.io/docs/develop/connect-local-servers"),
    home(&[".cursor/mcp.json"], Select(CommentsAndCommas, MCP_SERVERS, &[]), StartAgent, "Cursor", OncePerContent, (EVENT, "high", "medium"), "https://cursor.com/docs/context/mcp"),
    home(&[".cursor/hooks.json"], Select(CommentsAndCommas, &["/hooks"], CURSOR_EMPTY), StartAgent, "Cursor", Never, (EVENT, "high", "medium"), "https://cursor.com/docs/agent/hooks"),
    home(&[".gemini/settings.json"], Select(Comments, GEMINI, GEMINI_EMPTY), StartAgent, "Gemini CLI", Never, (EVENT, "high", "medium"), "https://geminicli.com/docs/reference/configuration/"),
    home(&[".claude/skills", ".claude/commands", ".claude/agents"], Present, AgentEvent, "Claude Code", Never, (EVENT, "high", "low"), "https://code.claude.com/docs/en/settings"),
    home(&[".continue/config.yaml"], Present, StartAgent, "Continue", Never, (EVENT, "high", "medium"), "https://docs.continue.dev/customize/deep-dives/configuration"),
    home(&[".codex/config.toml"], Select(Toml, CODEX_USER, CURSOR_EMPTY), StartAgent, "Codex", Never, (EVENT, "high", "medium"), "https://learn.chatgpt.com/docs/config-file/config-reference"),
    home(&[".codex/hooks.json"], Select(Strict, &["/hooks"], CURSOR_EMPTY), StartAgent, "Codex", Never, (EVENT, "high", "medium"), "https://learn.chatgpt.com/docs/hooks"),
    // What Husky sources before every hook of every checkout: Husky 9 the first, unless
    // `XDG_CONFIG_HOME` names another folder, and Husky 8 the second.
    home(&[".config/husky/init.sh", ".huskyrc"], Bytes, GitCommand, "Husky", Never, (None, "medium", "low"), "https://github.com/typicode/husky/blob/v9.1.7/husky; https://github.com/typicode/husky/blob/v8.0.3/husky.sh"),
    home(&[".vscode/extensions"], EXTENSION, OpenInEditor, "VS Code", Never, (IDE_EXTENSION, "medium", "low"), "https://code.visualstudio.com/docs/configure/extensions/extension-marketplace"),
    home(&["Library/Application Support/JetBrains/*/plugins"], Present, OpenInEditor, "JetBrains IDEs", Never, (IDE_EXTENSION, "medium", "low"), "https://attack.mitre.org/techniques/T1176/002/"),
];

/// The coverage kind of the reading that names what is present in checkouts and not read.
pub const OTHERS_KIND: &str = "other ways a checkout runs code by itself";
/// The same for the home folder.
pub const HOME_OTHERS_KIND: &str =
    "other places in the home folder where a tool's settings run code by itself";
/// The coverage kind of the reading of which ways each checkout, and the home folder, holds,
/// read or not.
pub const PRESENT_KIND: &str = "ways a checkout runs code by itself, as present in each";
/// The predicate of that reading: a checkout, or this machine for the home folder, holds the
/// file of a way, by its name.
pub const HOLDS: &str = "holds_autorun_point";
/// What this build has no reader for, in its own words; the name says which.
pub const OTHER_WAY: &str = "way a project runs code by itself";
pub const OTHER_HOME: &str = "place where a developer tool's settings run code by itself";
/// A file of a project row read here larger than this is not read.
pub const CAP: u64 = 1024 * 1024;
/// The same for a home row: Claude Code's state file grows with every project it was used in.
pub const HOME_CAP: u64 = 32 * 1024 * 1024;

impl Trigger {
    /// What runs it, in plain words.
    pub fn words(self) -> &'static str {
        match self {
            OpenInEditor => "opening the folder in an editor",
            EnterInShell => "entering the folder in a shell",
            StartAgent => "starting a coding agent in the folder",
            AgentEvent => "a coding agent's actions",
            InstallPackages => "installing the project's packages",
            BuildOrTest => "building or testing the project",
            GitCommand => "a git command",
            InterpreterStart => "starting an interpreter there",
            EveryCommand => "every command of the tool",
        }
    }

    /// The same for a place in the home folder.
    pub fn words_home(self) -> &'static str {
        match self {
            OpenInEditor => "starting the editor",
            StartAgent => "starting the coding agent",
            AgentEvent => "a coding agent's actions",
            _ => self.words(),
        }
    }
}

impl Asks {
    pub fn words(self) -> &'static str {
        match self {
            Never => "No",
            OncePerFolder => "Once per folder",
            OncePerContent => "Each time it changes",
            DependsOnSetting => "Depends on a setting",
            NotKnown => "Not known",
        }
    }
}

impl Point {
    /// The row's name: its names joined with commas, or for a row of more than `IN_FULL` names
    /// its first and how many other names it has, so that one file present does not fill a
    /// line. The store keeps it as the row's identifier; a list for a person is made of
    /// `names_of`, so that each name is a name of its own.
    pub fn name(&self) -> String {
        match self.names().as_slice() {
            [first, others @ ..] if others.len() >= IN_FULL => {
                format!("{first} or {} other names", others.len())
            }
            names => names.join(", "),
        }
    }

    /// The row's names: its paths, from the home folder with `~/`, or where another file names
    /// it.
    pub fn names(&self) -> Vec<String> {
        let shown = |prefix: &str| self.paths.iter().map(|p| format!("{prefix}{p}")).collect();
        match self.scope {
            Scope::NamedBy(setting) => vec![format!("the folder {setting} names")],
            Scope::Checkout => shown(""),
            Scope::Home => shown("~/"),
            Scope::System => shown("/"),
        }
    }

    /// Whether this version reads the part that counts.
    pub fn read(&self) -> bool {
        self.part != Present
    }

    /// Why the row waits for a full run or a reading of every place the watcher can read.
    /// `None` for a row the watcher subscribes to or one not read.
    pub fn hourly(&self) -> Option<&'static str> {
        match self.watch {
            Watch::Hourly(why) => Some(why),
            _ => None,
        }
    }

    /// Whether a watcher subscribes to its files, so that a write to one is read within
    /// seconds.
    pub fn live(&self) -> bool {
        self.read_here() && self.watch == Watch::Live
    }

    /// Whether it is read by this file, in a reading of its own, rather than as a place of
    /// the watched places reader.
    pub fn read_here(&self) -> bool {
        self.part != Present && !self.part.of_a_place()
    }

    /// Whether it is read by the watched places reader, as a place of its kind.
    pub fn watched_place(&self) -> bool {
        self.place.is_some() && self.part.of_a_place()
    }

    /// The coverage kind of the reading of this row: of its kind of place, or of this row in
    /// every checkout or in the home folder. It holds every name, never the shortened one, so
    /// that a store keeps the history of a row read by content under the kind it had. A row
    /// that gains or loses a name keeps its kind through `kept`: under another kind its first
    /// reading on this Mac's own places is taken as a baseline (`baseline.rs`).
    pub fn kind(&self) -> String {
        let all = self.names().join(", ");
        match (self.kept, self.part, self.scope) {
            _ if self.place.is_some() => self.place.unwrap_or_default().1.to_string(),
            (Some(k), _, _) => k.kind.to_string(),
            (_, Folders(_), _) => format!("{all}, every folder by name"),
            (_, _, Scope::Home) => format!("{all}, the part that runs by itself"),
            _ => format!("{all} of each checkout, the part that runs by itself"),
        }
    }

    /// What a finding of this row is watched as, for a row read here.
    pub fn watched(&self) -> Option<Watched> {
        if let Some(k) = self.kept {
            return Some(k.watched);
        }
        let way = self.way?;
        match (self.scope, way.trigger) {
            (Scope::Checkout, OpenInEditor) => Some(EDITOR_OPEN),
            (Scope::Checkout, InstallPackages) => Some(PACKAGE_INSTALL),
            (Scope::Checkout, StartAgent) => Some(AGENT_START),
            // Of git's own rows only those read here: the hooks are a watched place.
            (Scope::Checkout, GitCommand) if self.read_here() => Some(GIT_COMMAND),
            (Scope::Home, GitCommand) => Some(GIT_COMMAND_HOME),
            (Scope::Home, StartAgent) => Some(AGENT_SETTINGS),
            (Scope::Home, OpenInEditor) => Some(EDITOR_EXTENSION),
            _ => None,
        }
    }

    /// The literal of `watched_as` of what this row finds.
    pub fn watched_as(&self) -> Option<&'static str> {
        match self.place {
            Some((as_, _)) => Some(as_),
            None => self.watched().map(|w| w.0),
        }
    }

    /// The literal of `watched_as` of one unit this row finds: its key's own kind for the part
    /// at a key watched apart while `list` says its value is a list of strings; the row's for
    /// every other.
    fn watched_as_of(&self, unit: &Unit, list: bool) -> &'static str {
        match self.apart {
            Some(a) if list && unit.part == a.key => a.watched.0,
            _ => self.watched_as().unwrap_or_default(),
        }
    }

    /// Whether some of what this row finds is watched as `watched_as`.
    pub fn finds(&self, watched_as: &str) -> bool {
        self.watched_as() == Some(watched_as)
            || self.apart.is_some_and(|a| a.watched.0 == watched_as)
    }

    /// The note of a full reading that found nothing to watch.
    fn nothing(&self) -> String {
        match (self.kept, self.part, self.scope) {
            (Some(k), _, _) => k.nothing.to_string(),
            (_, Select(..), Scope::Home) => format!("none of the keys read is in {}", self.name()),
            (_, Select(..), _) => {
                format!("no checkout's {} holds any of the keys read", self.name())
            }
            (_, Bytes, Scope::Checkout) => {
                format!(
                    "none of the checkouts checked has {}",
                    self.paths.join(" or ")
                )
            }
            (_, Bytes, Scope::Home) => format!("there is no {}", self.names().join(" or ")),
            (_, Folders(_), _) => format!("no folder in {}", self.name()),
            _ => format!("no checkout has {}", self.name()),
        }
    }

    /// The largest file of this row read.
    fn cap(&self) -> u64 {
        match self.scope {
            Scope::Home => HOME_CAP,
            _ => CAP,
        }
    }
}

/// The rows that are known ways a file makes a tool run code by itself, each with what the way
/// is, in the order of the page.
pub fn ways() -> impl Iterator<Item = (&'static Point, Way)> {
    POINTS.iter().filter_map(|p| Some((p, p.way?)))
}

/// The names of the way the store keeps as `name` (`Point::name`), each a name of its own; a
/// way of more names than are named in full is its one shortened name, and a name this build
/// has no row for is one name, as it was kept.
pub fn names_of(name: &str) -> Vec<String> {
    ways().find(|(p, _)| p.name() == name).map_or_else(
        || vec![name.to_string()],
        |(p, _)| match p.names() {
            names if names.len() > IN_FULL => vec![p.name()],
            names => names,
        },
    )
}

/// The most names a row is named by in full; one of more is named by its first.
const IN_FULL: usize = 3;

/// The rows the watched places reader reads, each with its kind, in the order of the view and
/// the report.
pub fn places() -> impl Iterator<Item = (&'static Point, Kind)> {
    POINTS
        .iter()
        .filter(|p| p.watched_place())
        .filter_map(|p| Some((p, p.place?)))
}

/// Whether a coverage kind is of a row read in each checkout, as the hooks are.
pub fn in_projects(kind: &str) -> bool {
    (POINTS.iter()).any(|p| p.scope == Scope::Checkout && p.kind() == kind)
}

/// The version of macOS this Mac runs, by its major number, as the kernel holds it; or not
/// known, which is never a version a row was checked on. The status says how many rows were
/// not checked on it (`not_checked_said`).
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum MacOs {
    Major(u32),
    NotKnown,
}

impl MacOs {
    /// This Mac's, asked of the kernel once for as long as the program runs: the
    /// version changes only with an update, which restarts the Mac.
    pub fn this_mac() -> MacOs {
        static ASKED: std::sync::OnceLock<MacOs> = std::sync::OnceLock::new();
        *ASKED.get_or_init(MacOs::running)
    }

    /// The major version in a product version, as a C string or a line: `15.1.1`, `26.0`, `14`.
    pub fn of(said: &str) -> MacOs {
        let said = said.trim_matches(|c: char| c.is_whitespace() || c == '\0');
        let major = said.split('.').next().unwrap_or_default();
        match major.parse::<u32>() {
            Ok(n) if n > 0 && major.bytes().all(|b| b.is_ascii_digit()) => MacOs::Major(n),
            _ => MacOs::NotKnown,
        }
    }

    /// This Mac's, read from the kernel's `kern.osproductversion`, the version `sw_vers` prints.
    /// No program is started: starting one is itself an event a published rule matches.
    pub fn running() -> MacOs {
        MacOs::read(c"kern.osproductversion")
    }

    /// The version a sysctl of the kernel holds as a string; not known when it cannot be read.
    fn read(name: &std::ffi::CStr) -> MacOs {
        let mut buf = [0u8; 64];
        let mut len = buf.len();
        // SAFETY: `name` ends in NUL, `buf` holds `len` bytes, and nothing is set.
        let r = unsafe {
            libc::sysctlbyname(
                name.as_ptr(),
                buf.as_mut_ptr().cast(),
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        // sysctl(3) does not say what the buffer holds after a failure.
        if r != 0 {
            return MacOs::NotKnown;
        }
        MacOs::of(&String::from_utf8_lossy(&buf))
    }
}

/// The rows whose behaviour no record says was checked on this version of macOS. On a version
/// that is not known, every row.
pub fn not_checked_on(macos: MacOs) -> Vec<&'static Point> {
    not_checked_in(&POINTS, macos)
}

/// What the status says of the rows not checked on this version of macOS, one sentence of
/// `cannot_judge` with their count; `None` when every row was checked on it.
pub fn not_checked_said(macos: MacOs) -> Option<String> {
    said_of(&POINTS, macos)
}

/// What a moved place does, said after the count in the status and in the item for a person.
pub const MOVED: &str = "a place Apple moved or dropped in this version may be read where it no longer is, or not read where it now is";

fn said_of(points: &[Point], macos: MacOs) -> Option<String> {
    let n = not_checked_in(points, macos).len();
    let total = points.len();
    match macos {
        _ if n == 0 => None,
        MacOs::Major(v) if n == total => Some(format!(
            "none of the {total} places where code can be set to run by itself was checked on macOS {v}, the version this Mac runs: {MOVED}"
        )),
        MacOs::Major(v) => Some(format!(
            "{n} of the {total} places where code can be set to run by itself {} not checked on macOS {v}, the version this Mac runs: {MOVED}",
            if n == 1 { "was" } else { "were" }
        )),
        MacOs::NotKnown => Some(format!(
            "the version of macOS this Mac runs is not known, so all {total} places where code can be set to run by itself count as not checked on it: {MOVED}"
        )),
    }
}

fn not_checked_in(points: &[Point], macos: MacOs) -> Vec<&Point> {
    points
        .iter()
        .filter(|p| match macos {
            MacOs::Major(n) => !p.checked_on.contains(&n),
            MacOs::NotKnown => true,
        })
        .collect()
}

/// How many known ways of a scope this version reads, and how many are known. `NamedBy` rows
/// count with the checkout's.
pub fn counts(home: bool) -> (usize, usize) {
    let of: Vec<&Point> = ways()
        .map(|(p, _)| p)
        .filter(|p| (p.scope == Scope::Home) == home)
        .collect();
    (of.iter().filter(|p| p.read()).count(), of.len())
}

/// The files of a checkout read here, each from the checkout's folder. The watcher subscribes
/// to each of them in every checkout it holds, as it does to the hooks folder, so a row read
/// here is watched within seconds with no change to the watcher. A row that says why it is not
/// (`hourly`) is read at every full run and by a watcher's reading of every place, not
/// subscribed to. Each file comes with the coverage kind of its row, which a change to it
/// reads again.
pub fn files() -> Vec<(&'static str, String)> {
    POINTS
        .iter()
        .filter(|p| p.live() && p.scope == Scope::Checkout)
        .flat_map(|p| p.paths.iter().map(|path| (*path, p.kind())))
        .collect()
}

/// The places in the home folder read here, whether each is a folder, and the coverage kind
/// of its row.
pub fn home_places() -> Vec<(&'static str, bool, String)> {
    POINTS
        .iter()
        .filter(|p| p.live() && p.scope == Scope::Home)
        .flat_map(|p| {
            p.paths
                .iter()
                .map(|path| (*path, matches!(p.part, Folders(_)), p.kind()))
        })
        .collect()
}

/// Whether a change to things watched as `watched_as` shows within seconds while a watcher
/// runs: whether every row read here whose findings are such is watched live, and there is one.
/// A row read only at checks leaves its kind told as read at checks.
pub fn live(watched_as: &str) -> bool {
    live_in(&POINTS, watched_as)
}

fn live_in(points: &[Point], watched_as: &str) -> bool {
    let mut rows = (points.iter())
        .filter(|p| p.read_here() && p.finds(watched_as))
        .peekable();
    rows.peek().is_some() && rows.all(Point::live)
}

/// What the rows read here are watched as, each once, in the order of the table.
pub fn watched() -> Vec<Watched> {
    let mut out: Vec<Watched> = Vec::new();
    for p in POINTS.iter().filter(|p| p.read_here()) {
        for w in p.watched().into_iter().chain(p.apart.map(|a| a.watched)) {
            if !out.contains(&w) {
                out.push(w);
            }
        }
    }
    out
}

/// The coverage kinds of the readings of the rows read here whose findings are `watched_as`.
pub fn kinds_of(watched_as: &str) -> Vec<String> {
    POINTS
        .iter()
        .filter(|p| p.read_here() && p.finds(watched_as))
        .map(Point::kind)
        .collect()
}

/// What a line about a kind of watched thing says, by its words; empty for words not here.
pub fn about(what: &str) -> &'static str {
    watched()
        .into_iter()
        .find(|w| w.1 == what)
        .map(|w| w.2)
        .unwrap_or_default()
}

/// A rule's technique, severity and confidence, taken from the rows read whose findings are
/// `watched_as`.
pub fn levels(watched_as: &str) -> (Option<&'static str>, &'static str, &'static str) {
    ways()
        .find(|(p, _)| p.read_here() && p.watched_as() == Some(watched_as))
        .map(|(_, w)| (w.technique, w.severity, w.confidence))
        .unwrap_or((None, "medium", "low"))
}

/// Whether what a run saw is a new or changed entry watched as `watched_as`, or a file of such
/// entries that was read before and could not be read now.
pub fn fires(place: &str, change: &str, watched_as: &str) -> bool {
    place == watched_as && matches!(change, "new" | "changed" | "not read")
}

/// The coverage kinds of the readings of this table that look inside every checkout on this
/// machine, each scoped to the machine: the rows of a checkout, what is present in each, and what
/// is present and not read. One that is not full may be about any checkout. A row that is not
/// read here has a kind no reading writes.
pub fn checkout_kinds() -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    let mut kinds: Vec<String> = ways()
        .map(|(p, _)| p)
        .filter(|p| p.scope != Scope::Home)
        .map(Point::kind)
        .filter(|kind| seen.insert(kind.clone()))
        .collect();
    kinds.push(PRESENT_KIND.to_string());
    kinds.push(OTHERS_KIND.to_string());
    kinds
}

/// Registers the kinds of reading and the predicate this table needs, on every open.
pub fn add_kinds(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    let mut kinds: Vec<String> = POINTS
        .iter()
        .filter(|p| p.read_here())
        .map(Point::kind)
        .collect();
    kinds.push(PRESENT_KIND.to_string());
    kinds.push(HOME_OTHERS_KIND.to_string());
    for kind in kinds {
        conn.execute(
            "INSERT OR IGNORE INTO coverage_kind (name) VALUES (?1)",
            [kind],
        )?;
    }
    conn.execute(
        "INSERT OR IGNORE INTO predicate (name, object_kind, status) VALUES (?1, 'literal', 'used')",
        [HOLDS],
    )?;
    Ok(())
}

/// What looking at one row in every checkout found.
#[derive(Default)]
pub struct Looked {
    pub look: Look,
    /// Files read whole rather than by key, each with why.
    pub whole: Vec<(String, String)>,
}

impl Looked {
    /// The completeness of the reading and its reason or note: what `Look` says, with the files
    /// read whole said beside what it did not read.
    pub fn coverage(&self, p: &Point) -> (&'static str, Option<String>) {
        let whole = (!self.whole.is_empty()).then(|| {
            let files: Vec<String> = self
                .whole
                .iter()
                .map(|(path, why)| format!("{path} ({why})"))
                .collect();
            format!("read whole, not by key: {}", files.join("; "))
        });
        match self.look.completeness_noted(whole) {
            ("full", None) if self.look.entries.is_empty() => ("full", Some(p.nothing())),
            said => said,
        }
    }
}

/// Looks at one row read here in every place given, each as its folder and its path as ids
/// name it: a checkout, or the home folder with an empty path. A place in the home folder that
/// macOS asks permission for is never looked into, nor one a link leads into, and each is said
/// not looked into. `home` is the home folder.
pub fn look_all<'a>(
    p: &Point,
    places: impl Iterator<Item = (&'a Path, &'a str)>,
    home: &Path,
) -> Looked {
    let mut all = Looked::default();
    let homes = watched::homes(home);
    let homes = [homes[0].as_path(), homes[1].as_path()];
    for (base, rel) in places {
        crate::progress::mark(crate::progress::Place::Checkout);
        for pattern in p.paths {
            let (folder, _) = pattern.rsplit_once('/').unwrap_or(("", pattern));
            // A home folder under `/Volumes` is a place macOS asks permission for whole.
            let guarded = (p.scope == Scope::Home)
                .then(|| crate::guarded::folder_of(&base.join(pattern), base))
                .flatten();
            let dir = match guarded.map_or_else(
                || crate::guarded::under(base, Path::new(folder), &homes),
                Err,
            ) {
                Ok(dir) => dir,
                Err(g) => {
                    all.look.not_into(Unit::whole(shown(rel, pattern)), g, home);
                    continue;
                }
            };
            for file in matching(&dir, rel, pattern, &mut all) {
                let name = file.rsplit_once('/').map_or(file.as_str(), |(_, n)| n);
                look(
                    p,
                    &dir.join(name),
                    &shown(rel, &file),
                    &mut all,
                    &homes,
                    home,
                );
            }
        }
    }
    all
}

/// The files a path names in `dir`, the folder it was reached at: itself, or for a `*` in
/// its last segment, every entry of its folder that begins and ends as it does. That folder is
/// a unit of its own, a listing; one that cannot be listed whole is a failure.
fn matching(dir: &Path, rel: &str, pattern: &str, out: &mut Looked) -> Vec<String> {
    let (folder, name) = pattern.rsplit_once('/').unwrap_or(("", pattern));
    let Some((before, after)) = name.split_once('*') else {
        return vec![pattern.to_string()];
    };
    let listing = Unit::whole(shown(rel, folder));
    let names = std::fs::read_dir(dir).and_then(|entries| {
        entries
            .map(|e| e.map(|e| e.file_name()))
            .collect::<std::io::Result<Vec<_>>>()
    });
    let names = match names {
        Ok(names) => names,
        Err(e) => {
            match Absent::on_the_way(&e) {
                Some(absent) => out.look.absent(listing, absent),
                None => out
                    .look
                    .not_looked_at(listing, e.raw_os_error(), e.to_string()),
            }
            return Vec::new();
        }
    };
    out.look.read(listing);
    let mut found: Vec<String> = names
        .into_iter()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| {
            n.len() >= before.len() + after.len() && n.starts_with(before) && n.ends_with(after)
        })
        .map(|n| {
            if folder.is_empty() {
                n
            } else {
                format!("{folder}/{n}")
            }
        })
        .collect();
    found.sort();
    found
}

/// A path as ids name it: from the checkout's path, or from the home folder's when `rel` is
/// empty.
fn shown(rel: &str, file: &str) -> String {
    if rel.is_empty() {
        file.to_string()
    } else {
        format!("{rel}/{file}")
    }
}

/// Looks at one file of a row in one place, at `path` in a folder that was reached. Only a
/// file whose part is there is an entry; one that cannot be read, or whose task file cannot
/// be parsed, is a failure with its reason, and is not counted as looked at. A link into a
/// folder macOS asks permission for is not followed, and is said.
fn look(p: &Point, path: &Path, shown: &str, out: &mut Looked, homes: &[&Path], home: &Path) {
    let shown = Unit::whole(shown);
    let link = match std::fs::symlink_metadata(path) {
        Err(e) => {
            // Not there: read in full, it holds nothing.
            return match Absent::on_the_way(&e) {
                Some(absent) => out.look.absent(shown, absent),
                None => out
                    .look
                    .not_looked_at(shown, e.raw_os_error(), e.to_string()),
            };
        }
        Ok(m) if m.file_type().is_symlink() => std::fs::read_link(path)
            .ok()
            .map(|t| t.to_string_lossy().into_owned()),
        Ok(_) => None,
    };
    // There, read or not.
    let path = match crate::guarded::followed(path, homes) {
        Ok(path) => path,
        Err(g) => return out.look.there_not_into(shown, g, home),
    };
    let mut found: Vec<(Unit, Content)> = Vec::new();
    if let Folders(ident) = p.part {
        match folders(&path, ident, &shown.path, out, homes, home) {
            Err(e) => return out.look.unread(shown, e.raw_os_error(), e.to_string()),
            Ok(names) => {
                for name in names {
                    let entry = Unit::whole(format!("{shown}/{name}"));
                    out.look.read(entry.clone());
                    found.push((entry, value(name.as_bytes())));
                }
            }
        }
        out.look.read(shown);
        return push(p, out, found, link, &[]);
    }
    let bytes = match crate::open::read(&path, crate::open::Reach::Place, p.cap()) {
        Ok(bytes) => bytes,
        Err(why) => return out.look.unread(shown, why.errno(), why.to_string()),
    };
    let whole = |bytes: &[u8]| Content::Hash(format!("sha256:{}", crate::sha256::hex(bytes)));
    let unit = shown.clone();
    let mut lists = Vec::new();
    match p.part {
        WholeWhen(format, key, holds) => match whole_when(&bytes, format, key, holds) {
            Err(why) => return out.look.unread(shown, None, why),
            Ok(true) => found.push((shown, whole(&bytes))),
            Ok(false) => {}
        },
        Bytes => found.push((shown, whole(&bytes))),
        Select(format, keys, empty) => match select(&bytes, format, keys, empty) {
            Selected::Values(values) => {
                for (pointer, hash, list) in values {
                    if list {
                        lists.push(pointer.clone());
                    }
                    found.push((Unit::part(&shown.path, pointer), Content::Value(hash)));
                }
            }
            Selected::Whole(why) => {
                found.push((shown.clone(), whole(&bytes)));
                out.whole.push((shown.path, why));
            }
        },
        // Not a part this file reads: there, and not read.
        Present | Entries | File | Keys(_) | FalseKeys(_) | Proxies | Folders(_) => {
            return out.look.there(shown);
        }
    }
    out.look.read(unit);
    push(p, out, found, link, &lists);
}

/// Counts a place looked at and keeps what it holds as entries of the row; `lists` are the
/// parts whose value is a list of strings (`Apart`).
fn push(
    p: &Point,
    out: &mut Looked,
    found: Vec<(Unit, Content)>,
    link: Option<String>,
    lists: &[String],
) {
    out.look.present += 1;
    for (unit, content) in found {
        out.look.entries.push(Entry {
            watched_as: p.watched_as_of(&unit, lists.contains(&unit.part)),
            unit,
            content,
            link: link.clone(),
            executable: None,
            bytes: None,
        });
    }
}

/// The folders in a folder, each by what identifies it apart from its version, sorted and once
/// each. Files, and entries whose name begins with a dot, are the editor's own bookkeeping.
/// An entry that is a link into a folder macOS asks permission for is not looked at, and one
/// that cannot be looked at is a failure; each is said in `looked` as its own unit, by what
/// identifies it, and its neighbours are read.
fn folders(
    path: &Path,
    ident: Ident,
    shown: &str,
    looked: &mut Looked,
    homes: &[&Path],
    home: &Path,
) -> std::io::Result<Vec<String>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(path)? {
        crate::progress::mark(crate::progress::Place::Entry);
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') {
            continue;
        }
        let id = ident.of(&name).to_string();
        let unit = Unit::whole(format!("{shown}/{id}"));
        let at = match crate::guarded::followed(&entry.path(), homes) {
            Ok(at) => at,
            Err(g) => {
                looked.look.there_not_into(unit, g, home);
                continue;
            }
        };
        match std::fs::metadata(at) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => continue,
            Err(e) => {
                looked.look.unread(unit, e.raw_os_error(), e.to_string());
                continue;
            }
        }
        if !out.contains(&id) {
            out.push(id);
        }
    }
    out.sort();
    Ok(out)
}

/// The checksum of a part, said apart from a file's: `sha256:<hex>` of what is selected.
fn value(bytes: &[u8]) -> Content {
    Content::Value(format!("sha256:{}", crate::sha256::hex(bytes)))
}

/// What `Select` took from a file.
#[derive(Debug, PartialEq)]
pub enum Selected {
    /// Per selected JSON pointer that is there, the checksum of its canonical value and whether
    /// it is a list whose every item is a string.
    Values(Vec<(String, String, bool)>),
    /// Read whole instead, and why.
    Whole(String),
}

/// Why a file is read whole: two readers that keep a different one of two equal keys see a
/// different value at a selected key.
pub const EQUAL_KEYS: &str = "two equal keys that tools read differently";
/// Why a file is read whole: it starts with a byte order mark.
pub const BOM: &str = "starts with a byte order mark, which the tools read differently";

/// A TOML document as the value the selection walks. What JSON has no number for, a date or an
/// integer past 64 bits, is its text.
fn toml_value(value: toml::de::DeValue<'_>) -> Value {
    use toml::de::DeValue;
    match value {
        DeValue::Table(t) => Value::Object(
            t.into_iter()
                .map(|(k, v)| (k.into_inner().into_owned(), toml_value(v.into_inner())))
                .collect(),
        ),
        DeValue::Array(a) => {
            Value::Array(a.into_iter().map(|v| toml_value(v.into_inner())).collect())
        }
        DeValue::String(s) => Value::String(s.into_owned()),
        DeValue::Boolean(b) => Value::Bool(b),
        DeValue::Integer(n) => i64::from_str_radix(n.as_str(), n.radix())
            .map_or_else(|_| Value::String(n.to_string()), Value::from),
        DeValue::Float(n) => (n.as_str().parse::<f64>().ok())
            .and_then(serde_json::Number::from_f64)
            .map_or_else(|| Value::String(n.to_string()), Value::Number),
        DeValue::Datetime(d) => Value::String(d.to_string()),
    }
}

/// Takes the parts at `keys` from a file in its tool's format, or says why it must be read
/// whole. A value that is `null` is no part: no tool runs it. Nor is an empty value of the shape
/// `empty` gives for its key (`Empties`).
pub fn select(bytes: &[u8], format: Format, keys: &[&str], empty: Empties) -> Selected {
    if bytes.starts_with(b"\xEF\xBB\xBF") {
        return Selected::Whole(BOM.to_string());
    }
    let read = match format {
        // TOML refuses two equal keys, so no reader keeps a different one.
        Toml => {
            let table = match std::str::from_utf8(bytes).map(toml::de::DeTable::parse) {
                Ok(Ok(table)) => table,
                _ => return Selected::Whole("not TOML".to_string()),
            };
            let value = toml_value(toml::de::DeValue::Table(table.into_inner()));
            return pick(Some(&value), None, keys, empty, |_| false);
        }
        Strict => {
            if let Err(e) = serde_json::from_slice::<Value>(bytes) {
                return Selected::Whole(format!("not strict JSON: {e}"));
            }
            crate::jsonc::read_strict(bytes)
                .map_err(|why| format!("not read alike by a second reader: {why}"))
        }
        Comments | CommentsAndCommas => crate::jsonc::read(bytes, format == CommentsAndCommas)
            .map_err(|e| format!("not JSON with comments as its tool reads it: {e}")),
    };
    match read {
        Err(why) => Selected::Whole(why),
        Ok(r) => pick(r.value.as_ref(), r.first.as_ref(), keys, empty, |pointer| {
            r.doubts.iter().any(|d| related(d, pointer))
        }),
    }
}

/// The parts at `keys` of the value a reader that keeps the last of two equal keys sees,
/// unless `doubt` says of one that a tool could read it otherwise. The keys are looked for in
/// what a reader that keeps the first sees too, so a part only it holds is asked as well.
fn pick(
    last: Option<&Value>,
    first: Option<&Value>,
    keys: &[&str],
    empty: Empties,
    doubt: impl Fn(&str) -> bool,
) -> Selected {
    let Some(v) = last else {
        return Selected::Values(Vec::new());
    };
    let mut pointers = Vec::new();
    for seen in [Some(v), first].into_iter().flatten() {
        for key in keys.iter().filter(|k| !k.starts_with('!')) {
            expand(seen, key, String::new(), &mut pointers);
        }
    }
    let mut out = Vec::new();
    for pointer in pointers {
        if doubt(&pointer) {
            return Selected::Whole(EQUAL_KEYS.to_string());
        }
        let Some(mut at) = v.pointer(&pointer).cloned() else {
            continue;
        };
        for left_out in keys.iter().filter_map(|k| k.strip_prefix('!')) {
            let inside = left_out.strip_prefix(&pointer);
            if let Some((parent, key)) = inside.and_then(|p| p.rsplit_once('/'))
                && let Some(Value::Object(map)) = at.pointer_mut(parent)
            {
                map.remove(key);
            }
        }
        let adds_nothing = |shape| empty.iter().any(|&(k, s)| k == pointer && s == shape);
        if at.is_null()
            || at.as_object().is_some_and(serde_json::Map::is_empty) && adds_nothing(Empty::Object)
            || at.as_array().is_some_and(Vec::is_empty) && adds_nothing(Empty::List)
        {
            continue;
        }
        let canonical = serde_json::to_vec(&at).unwrap_or_default();
        let list = at
            .as_array()
            .is_some_and(|items| items.iter().all(Value::is_string));
        out.push((
            pointer,
            format!("sha256:{}", crate::sha256::hex(&canonical)),
            list,
        ));
    }
    Selected::Values(out)
}

/// Whether one JSON pointer is the other or inside it, segment by segment.
fn related(a: &str, b: &str) -> bool {
    let inside = |outer: &str, inner: &str| {
        inner == outer
            || inner
                .strip_prefix(outer)
                .is_some_and(|r| r.starts_with('/'))
    };
    inside(a, b) || inside(b, a)
}

/// The JSON pointers a key path names in a value: itself, or with each segment that holds a
/// `*` one per key of the object there that begins and ends as it does, escaped as RFC 6901
/// says.
fn expand(v: &Value, rest: &str, done: String, out: &mut Vec<String>) {
    let Some(rest) = rest.strip_prefix('/') else {
        if !out.contains(&done) {
            out.push(done);
        }
        return;
    };
    let (segment, tail) = rest.find('/').map_or((rest, ""), |i| rest.split_at(i));
    if let Some((before, after)) = segment.split_once('*') {
        if let Value::Object(map) = v {
            for (key, inner) in map {
                if key.len() >= before.len() + after.len()
                    && key.starts_with(before)
                    && key.ends_with(after)
                {
                    let escaped = key.replace('~', "~0").replace('/', "~1");
                    expand(inner, tail, format!("{done}/{escaped}"), out);
                }
            }
        }
    } else if let Some(inner) = v.pointer(&format!("/{segment}")) {
        expand(inner, tail, format!("{done}/{segment}"), out);
    }
}

/// Whether a file holds, anywhere in its tree, a property named `key` whose value is `holds` in
/// any case; an error when it cannot be read in its format. A byte order mark is skipped, as
/// VS Code skips it.
///
/// For the task file: the editor runs a task whose `runOptions.runOn` is `folderOpen`, at the
/// task or under a platform's own settings. Of two equal keys the editor keeps the last; where
/// an earlier equal `runOn` said something else, or a reader that keeps the first of two equal
/// keys finds such a task, the file is taken as holding one, so that it errs only toward
/// watching.
pub fn whole_when(bytes: &[u8], format: Format, key: &str, holds: &str) -> Result<bool, String> {
    let text = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(bytes);
    let r = crate::jsonc::read(text, format == CommentsAndCommas)?;
    let doubt = r.doubts.iter().any(|d| d.rsplit('/').next() == Some(key));
    let seen = [r.value.as_ref(), r.first.as_ref()];
    Ok(doubt || seen.into_iter().flatten().any(|v| anywhere(v, key, holds)))
}

fn anywhere(v: &Value, key: &str, holds: &str) -> bool {
    match v {
        Value::Object(map) => map.iter().any(|(k, inner)| {
            (k == key
                && inner
                    .as_str()
                    .is_some_and(|s| s.eq_ignore_ascii_case(holds)))
                || anywhere(inner, key, holds)
        }),
        Value::Array(items) => items.iter().any(|i| anywhere(i, key, holds)),
        _ => false,
    }
}

/// The units `point`, a row with a pattern, a folder or a selector, could have read under `name`,
/// the public name of a fact, for `baseline::candidates` and `tool_of`. Every candidate is
/// checked: a checkout path or a selected key can itself contain a literal hash.
pub fn pattern_units(
    point: &Point,
    name: &str,
    checkout: impl Fn(&str) -> bool,
    out: &mut std::collections::BTreeSet<Unit>,
) {
    let matches = |pattern: &str, value: &str| {
        pattern
            .split_once('*')
            .map_or(pattern == value, |(head, tail)| {
                value
                    .strip_prefix(head)
                    .is_some_and(|rest| rest.ends_with(tail))
            })
    };
    let file_matches = |pattern: &str, file: &str| {
        let n = pattern.split('/').count();
        let mut segments = file.rsplitn(n + 1, '/');
        let mut patterns = pattern.rsplit('/');
        let file_matches = patterns.all(|p| segments.next().is_some_and(|f| matches(p, f)));
        file_matches
            && match point.scope {
                Scope::Home => segments.next().is_none(),
                Scope::Checkout => segments.next().is_some_and(&checkout),
                Scope::System | Scope::NamedBy(_) => false,
            }
    };
    let pointer_matches = |selector: &str, pointer: &str| {
        let selector: Vec<_> = selector.split('/').collect();
        let pointer: Vec<_> = pointer.split('/').collect();
        selector.len() == pointer.len()
            && selector.into_iter().zip(pointer).all(|(s, p)| {
                if s.contains('*') {
                    // Selectors compare the decoded key, not its escape in the public name.
                    matches(s, &p.replace("~1", "/").replace("~0", "~"))
                } else {
                    s == p
                }
            })
    };
    for pattern in point.paths {
        if file_matches(pattern, name)
            || matches!(point.part, Folders(_))
                && file_matches(pattern, crate::baseline::parent(name))
        {
            out.insert(Unit::whole(name));
        }
        if let Select(_, selectors, _) = point.part {
            for (i, _) in name.match_indices("#/") {
                let (file, pointer) = (&name[..i], &name[i + 1..]);
                if file_matches(pattern, file)
                    && selectors.iter().any(|s| pointer_matches(s, pointer))
                {
                    out.insert(Unit::part(file, pointer));
                }
            }
        }
    }
}

/// The tool of the known way a place belongs to, by its public name: of the row that claims it, as
/// `baseline::candidates` asks it. A Git hook can be anywhere, so its row claims it by its kind:
/// `hook` is whether the store read the place as one.
pub fn tool_of(name: &str, hook: bool, checkout: impl Fn(&str) -> bool) -> Option<&'static str> {
    let claims = |p: &Point| {
        let mut units = std::collections::BTreeSet::new();
        if p.read_here() {
            pattern_units(p, name, &checkout, &mut units);
        }
        !units.is_empty() || hook && p.place == Some(watched::HOOKS)
    };
    ways().find(|(p, _)| claims(p)).map(|(_, way)| way.tool)
}

/// Whether a task file holds a task set to run when the folder is opened.
#[cfg(test)]
pub fn runs_on_open(bytes: &[u8]) -> Result<bool, String> {
    whole_when(bytes, CommentsAndCommas, "runOn", "folderOpen")
}

/// The rows of a scope a place holds a file of, read or not: a checkout's, or the home
/// folder's. One that cannot be looked at is counted too: it may be there. A row named by
/// another file is not looked for, nor a place in the home folder macOS asks permission for.
/// One a link leads into such a folder through is not looked into either, and is counted:
/// it may be there. `home` is the home folder.
pub fn present(base: &Path, scope: Scope, home: &Path) -> Vec<&'static Point> {
    let homes = watched::homes(home);
    let homes = [homes[0].as_path(), homes[1].as_path()];
    ways()
        .map(|(p, _)| p)
        .filter(|p| p.scope == scope && holds(base, p, &homes))
        .collect()
}

/// Whether a place holds a file of a row.
fn holds(base: &Path, p: &Point, homes: &[&Path]) -> bool {
    p.paths.iter().any(|path| {
        if p.scope == Scope::Home && crate::guarded::folder_of(&base.join(path), base).is_some() {
            return false;
        }
        let segments: Vec<&str> = path.split('/').collect();
        exists(base, &segments, homes)
    })
}

/// Whether a path of segments is there under `base`, a folder that was reached; a segment
/// with a `*` matches every entry that begins and ends as it does. A folder on the way is
/// reached through a link only where the link does not lead into a folder macOS asks
/// permission for; one that does may hold it.
fn exists(base: &Path, segments: &[&str], homes: &[&Path]) -> bool {
    let Some((first, rest)) = segments.split_first() else {
        return true;
    };
    let down = |path: &Path| match crate::guarded::followed(path, homes) {
        Ok(path) => exists(&path, rest, homes),
        Err(_) => true,
    };
    let Some((before, after)) = first.split_once('*') else {
        let path = base.join(first);
        if rest.is_empty() {
            // Not there, or under a file such as a worktree's `.git`: absent.
            return !matches!(std::fs::symlink_metadata(&path),
                             Err(e) if absent(&e));
        }
        return down(&path);
    };
    let names = match std::fs::read_dir(base) {
        Ok(entries) => entries.filter_map(|e| e.ok()).map(|e| e.file_name()),
        Err(e) => return !absent(&e),
    };
    for name in names {
        let text = name.to_string_lossy();
        if text.len() >= before.len() + after.len()
            && text.starts_with(before)
            && text.ends_with(after)
            && down(&base.join(&name))
        {
            return true;
        }
    }
    false
}

/// Whether an error says the path is not there: missing, or a part of it is not a folder.
fn absent(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The promise that a way the store keeps by its joined name is named by each of its files,
    /// and that a name this build has no row for is still named, as it was kept.
    #[test]
    fn a_kept_way_is_named_by_each_of_its_files_and_an_unknown_one_as_kept() {
        assert_eq!(names_of(".env, .gemini/.env"), [".env", ".gemini/.env"]);
        assert_eq!(names_of(".retired, .way"), [".retired, .way"]);
    }

    /// Every row's stable names, counts and levels, in the form `tests/autorun-points-main.txt`
    /// was written in by the build on `main` before its two lists became this table.
    fn names() -> String {
        let mut out = String::new();
        for (p, (watched_as, kind)) in places() {
            let base = match p.scope {
                Scope::Home => "home",
                Scope::System => "system",
                _ => "checkout",
            };
            let counts = match p.part {
                Keys(keys) => format!("keys {}", keys.join(",")),
                FalseKeys(keys) => format!("false keys {}", keys.join(",")),
                Proxies => "proxies".to_string(),
                _ => "whole".to_string(),
            };
            for path in p.paths {
                let folder = p.part == Entries;
                out.push_str(&format!(
                    "place\t{watched_as}\t{kind}\t{base}\t{path}\t{folder}\t{counts}\n"
                ));
            }
        }
        for (p, w) in ways() {
            let part = match p.part {
                Entries => format!("Entries({:?})", p.watched_as().unwrap_or_default()),
                // Which empty values add nothing is no name the store keeps.
                Select(format, keys, _) => format!("Select({format:?}, {keys:?})"),
                other => format!("{other:?}"),
            };
            out.push_str(&format!(
                "way\t{}\t{:?}\t{}\t{:?}\t{}\t{}\t{}\t{:?}\t{}\t{}\t{}\t{}\t{:?}\t{}\t{}\t{part}\t{:?}\t{}\n",
                p.name(),
                p.scope,
                p.kind(),
                p.watched_as(),
                p.read(),
                p.read_here(),
                p.live(),
                p.hourly(),
                w.trigger.words(),
                w.trigger.words_home(),
                w.tool,
                w.asks.words(),
                w.technique,
                w.severity,
                w.confidence,
                p.watched(),
                p.nothing(),
            ));
        }
        out.push_str(&format!("files\t{:?}\n", files()));
        out.push_str(&format!("home_places\t{:?}\n", home_places()));
        out.push_str(&format!("watched\t{:?}\n", watched()));
        out.push_str(&format!("checkout_kinds\t{:?}\n", checkout_kinds()));
        out.push_str(&format!(
            "counts\t{:?}\t{:?}\n",
            counts(false),
            counts(true)
        ));
        out.push_str(&format!("place_kinds\t{:?}\n", watched::kinds()));
        for w in watched() {
            out.push_str(&format!(
                "of\t{}\t{:?}\t{:?}\t{}\n",
                w.0,
                kinds_of(w.0),
                levels(w.0),
                live(w.0)
            ));
        }
        out
    }

    #[test]
    fn the_table_keeps_its_public_names_counts_and_levels() {
        // The store keeps its history under these coverage kinds and watched_as literals.
        // The sample also pins what the status and watch report about these rows.
        let before = include_str!("../tests/autorun-points-main.txt");
        let now = names();
        // Keep the trigger and consent policy for every path. Their order in the
        // catalogue is immaterial.
        let mut expected: Vec<_> = before.lines().collect();
        let mut actual: Vec<_> = now.lines().collect();
        expected.sort_unstable();
        actual.sort_unstable();
        assert_eq!(actual, expected);
        // A place with several paths has several rows in the inventory.
        assert_eq!(places().count(), 43);
    }

    #[test]
    fn a_version_is_its_major_number_and_anything_else_is_not_known() {
        for (said, macos) in [
            ("15.1.1\n", MacOs::Major(15)),
            ("26.0\n", MacOs::Major(26)),
            ("14\n", MacOs::Major(14)),
            ("26\0", MacOs::Major(26)),
            ("\0", MacOs::NotKnown),
            ("", MacOs::NotKnown),
            ("\n", MacOs::NotKnown),
            ("0.1\n", MacOs::NotKnown),
            ("+15.1\n", MacOs::NotKnown),
            ("fifteen\n", MacOs::NotKnown),
        ] {
            assert_eq!(MacOs::of(said), macos, "{said:?}");
        }
    }

    #[test]
    fn the_running_version_is_the_kernels_and_a_sysctl_missing_or_not_a_version_is_not_known() {
        // The kernel's version is the one `sw_vers` prints, which the test may start.
        let printed = std::process::Command::new("/usr/bin/sw_vers")
            .arg("-productVersion")
            .output()
            .unwrap();
        let printed = MacOs::of(&String::from_utf8_lossy(&printed.stdout));
        assert!(matches!(printed, MacOs::Major(n) if n >= 11));
        assert_eq!(MacOs::running(), printed);
        assert_eq!(MacOs::read(c"kern.no_such_name"), MacOs::NotKnown);
        // A string the kernel holds that is not a version: "Darwin".
        assert_eq!(MacOs::read(c"kern.ostype"), MacOs::NotKnown);
    }

    #[test]
    fn a_row_is_checked_only_on_the_versions_it_names_and_on_a_version_not_known_on_none() {
        let on = |checked_on: Checked| Point {
            checked_on,
            ..row(
                &["a.json"],
                Present,
                StartAgent,
                "a tool",
                Never,
                (EVENT, "high", "low"),
                "",
            )
        };
        let rows = [on(&[15, 26]), on(NOT_CHECKED), on(&[14])];
        let not = |macos| -> Vec<Checked> {
            not_checked_in(&rows, macos)
                .iter()
                .map(|p| p.checked_on)
                .collect()
        };
        assert_eq!(not(MacOs::Major(26)), [NOT_CHECKED, &[14][..]]);
        assert_eq!(not(MacOs::Major(14)), [&[15, 26][..], NOT_CHECKED]);
        assert_eq!(not(MacOs::Major(27)).len(), 3);
        assert_eq!(not(MacOs::NotKnown).len(), 3);
        // No row of this table has a record of being checked on any version.
        assert_eq!(not_checked_on(MacOs::Major(26)).len(), POINTS.len());
    }

    #[test]
    fn the_status_counts_the_rows_not_checked_on_this_macos_and_says_so_when_the_version_is_not_known()
     {
        let on = |checked_on: Checked| Point {
            checked_on,
            ..row(
                &["a.json"],
                Present,
                StartAgent,
                "a tool",
                Never,
                (EVENT, "high", "low"),
                "",
            )
        };
        let rows = [on(&[15, 26]), on(NOT_CHECKED), on(&[14])];
        assert_eq!(
            said_of(&rows, MacOs::Major(26)).unwrap(),
            format!(
                "2 of the 3 places where code can be set to run by itself were not checked on macOS 26, the version this Mac runs: {MOVED}"
            )
        );
        assert_eq!(
            said_of(&rows[..2], MacOs::Major(15)).unwrap(),
            format!(
                "1 of the 2 places where code can be set to run by itself was not checked on macOS 15, the version this Mac runs: {MOVED}"
            )
        );
        assert_eq!(
            said_of(&rows[1..], MacOs::Major(26)).unwrap(),
            format!(
                "none of the 2 places where code can be set to run by itself was checked on macOS 26, the version this Mac runs: {MOVED}"
            )
        );
        // A version not known counts every row, and says the version is not known.
        assert_eq!(
            said_of(&rows, MacOs::NotKnown).unwrap(),
            format!(
                "the version of macOS this Mac runs is not known, so all 3 places where code can be set to run by itself count as not checked on it: {MOVED}"
            )
        );
        // Every row checked on the running version: nothing is said.
        assert_eq!(said_of(&rows[..1], MacOs::Major(26)), None);
        assert!(said_of(&rows[..1], MacOs::NotKnown).is_some());
    }

    #[test]
    fn every_row_names_the_source_it_was_taken_from_except_those_no_record_establishes() {
        // A row whose source is not known says so with none; these are they, named in
        // `docs/readers.md`, and a new row without one is a choice made here.
        let none: Vec<String> = POINTS
            .iter()
            .filter(|p| p.source.is_empty())
            .map(Point::name)
            .collect();
        assert_eq!(
            none,
            [
                "~/.ssh/config",
                "~/.ssh/rc",
                "/etc/ssh/ssh_config",
                "/etc/ssh/sshd_config",
                "/etc/ssh/ssh_config.d",
                "/etc/ssh/sshd_config.d",
            ]
        );
    }

    #[test]
    fn a_task_set_to_run_on_opening_is_found_however_the_file_is_written() {
        // As editors write it: comments, a trailing comma, the value in another case, and the
        // task under a platform's own settings.
        let file = br#"{
            // See https://go.microsoft.com/fwlink/?LinkId=733558
            "version": "2.0.0",
            "tasks": [
                { "label": "build", "type": "shell", "command": "make" },
                {
                    "label": "setup",
                    "osx": { "runOptions": { "runOn": "FOLDEROPEN" } }, /* here */
                },
            ]
        }"#;
        assert_eq!(runs_on_open(file), Ok(true));
        let plain = br#"{"version": "2.0.0", "tasks": [{"label": "build", "command": "make"}]}"#;
        assert_eq!(runs_on_open(plain), Ok(false));
        let default = br#"{"tasks": [{"label": "a", "runOptions": {"runOn": "default"}}]}"#;
        assert_eq!(runs_on_open(default), Ok(false));
    }

    #[test]
    fn where_foundation_and_the_editor_could_differ_the_file_is_taken_as_holding_a_task() {
        for file in [
            // Foundation keeps the first of two equal keys, the editor the last.
            r#"{"tasks": [{"runOptions": {"runOn": "default", "runOn": "folderOpen"}}]}"#,
            r#"{"tasks": [{"runOptions": {"runOn": "folderOpen", "runOn": "default"}}]}"#,
            r#"{"tasks": [{"runOptions": {"runOn": "default", "runOn": "folder\u004Fpen"}}]}"#,
            // The later object has no runOn key of its own.
            r#"{"tasks": [{"runOptions": {"runOn": "folderOpen"}, "runOptions": {}}]}"#,
        ] {
            assert_eq!(runs_on_open(file.as_bytes()), Ok(true), "{file}");
        }
    }

    #[test]
    fn a_file_that_cannot_be_read_is_an_error_and_one_of_comments_only_holds_no_task() {
        assert!(runs_on_open(b"{\"tasks\": [ {\"label\": } ]}").is_err());
        assert!(runs_on_open(b"{} {}").is_err());
        assert_eq!(runs_on_open(b"// nothing yet"), Ok(false));
        assert_eq!(runs_on_open(b"\xEF\xBB\xBF{}"), Ok(false));
    }

    fn hash(v: &str) -> String {
        format!("sha256:{}", crate::sha256::hex(v.as_bytes()))
    }

    #[test]
    fn a_server_in_toml_has_the_canonical_value_of_the_same_json_and_a_broken_file_is_read_whole() {
        let config = br#"
            [hooks]
            [mcp_servers.notes]
            enabled = true
            command = 'node'
            args = ["notes.js"]
            startup_timeout_sec = 3.5
            tool_timeout_sec = 60
            [mcp_servers.notes.env]
            MODE = "quiet"
        "#;
        let canonical = r#"{"args":["notes.js"],"command":"node","enabled":true,"env":{"MODE":"quiet"},"startup_timeout_sec":3.5,"tool_timeout_sec":60}"#;
        assert_eq!(
            select(config, Toml, CODEX, CURSOR_EMPTY),
            Selected::Values(vec![("/mcp_servers/notes".into(), hash(canonical), false)])
        );
        // A file that is not TOML is compared whole, as a JSON file that does not parse is.
        assert!(matches!(
            select(b"[mcp_servers.notes", Toml, CODEX, CURSOR_EMPTY),
            Selected::Whole(_)
        ));
    }

    #[test]
    fn a_selected_part_is_the_checksum_of_its_canonical_value_whatever_the_file_around_it() {
        // The rest of the file changes often and is not read; the order of keys and the
        // spacing of the value are not the part.
        let one = br#"{"name": "a", "scripts": {"test": "x", "prepare": {"b": 1, "a": "s"}}}"#;
        let two = br#"{"scripts": {"prepare": {"a":"s","b":1}, "test": "y"}, "name": "b"}"#;
        let keys = &["/scripts/prepare", "/scripts/install"];
        let expected = Selected::Values(vec![(
            "/scripts/prepare".to_string(),
            hash(r#"{"a":"s","b":1}"#),
            false,
        )]);
        assert_eq!(select(one, Strict, keys, &[]), expected);
        assert_eq!(select(two, Strict, keys, &[]), expected);
        // A list whose every item is a string is said to be one; a list holding anything else
        // is not.
        for (value, list) in [(r#"["a","b"]"#, true), (r#"["a",{"b":1}]"#, false)] {
            let file = format!(r#"{{"scripts": {{"install": {value}}}}}"#);
            assert_eq!(
                select(file.as_bytes(), Strict, keys, &[]),
                Selected::Values(vec![("/scripts/install".to_string(), hash(value), list)])
            );
        }
        // Absent, null, a parent that is not an object, a top that is not one, an empty file
        // and one that is not JSON at all.
        assert_eq!(
            select(br#"{"scripts": {"prepare": null}}"#, Strict, keys, &[]),
            Selected::Values(vec![])
        );
        let parts = |file: &str, format: Format, keys: &[&str], empty: Empties| match select(
            file.as_bytes(),
            format,
            keys,
            empty,
        ) {
            Selected::Values(values) => values.len(),
            Selected::Whole(why) => panic!("{why}"),
        };
        // An empty value of the shape its key says adds nothing is no part; the other shape at
        // the same key is one.
        let claude = |file| parts(file, Strict, CLAUDE, CLAUDE_EMPTY);
        assert_eq!(claude(r#"{"hooks": {}, "permissions": {"allow": []}}"#), 0);
        assert_eq!(claude(r#"{"hooks": [], "permissions": {"allow": {}}}"#), 2);
        assert_eq!(parts(r#"{"hooks": {}}"#, Comments, GEMINI, GEMINI_EMPTY), 0);
        // Gemini CLI keeps `hooks` of the wrong shape, and it replaces the user's hooks.
        assert_eq!(parts(r#"{"hooks": []}"#, Comments, GEMINI, GEMINI_EMPTY), 1);
        // npm drops a script that is not a string and runs its default `install` in its place.
        for install in [
            r#"{"scripts": {"install": []}}"#,
            r#"{"scripts": {"install": {}}}"#,
        ] {
            assert_eq!(parts(install, Strict, PACKAGE_SCRIPTS, &[]), 1);
        }
        // A null or an empty value inside a selected key is a part: VS Code reads a pattern
        // set to either as unsetting a default denial of its terminal approvals.
        for inside in [r#"{"/^find\\b/":null}"#, r#"{"/^find\\b/":{}}"#] {
            let file = format!(r#"{{"chat.tools.terminal.autoApprove": {inside}}}"#);
            assert_eq!(
                select(file.as_bytes(), CommentsAndCommas, VSCODE_SETTINGS, &[]),
                Selected::Values(vec![(
                    "/chat.tools.terminal.autoApprove".to_string(),
                    hash(inside),
                    false
                )])
            );
        }
        assert_eq!(
            select(br#"{"scripts": "prepare"}"#, Strict, keys, &[]),
            Selected::Values(vec![])
        );
        assert_eq!(
            select(b"[1, 2]", Strict, keys, &[]),
            Selected::Values(vec![])
        );
        for top in [&b"1"[..], b"\"a\"", b"true", b"null"] {
            assert!(
                matches!(select(top, Strict, keys, &[]), Selected::Whole(w) if w.starts_with("not read alike by a second reader")),
            );
        }
        assert_eq!(
            select(
                br#"{"scripts": {"install": 0.0, "install": -0.0}}"#,
                Strict,
                keys,
                &[]
            ),
            Selected::Whole(EQUAL_KEYS.to_string())
        );
        assert_eq!(
            select(br#"{"scripts": {"install": 3}}"#, Strict, keys, &[]),
            Selected::Values(vec![("/scripts/install".to_string(), hash("3"), false)])
        );
        for not_json in [
            &b""[..],
            b"{\"scripts\": {,}}",
            b"\x00\xff",
            b"{\"scripts\": {\"prepare\": \"a\"},}",
            b"{\"scripts\": {\"prepare\": \"a\"}} // comment",
            b"{\"scripts\": {\"prepare\": \"a\nb\"}}",
        ] {
            assert!(
                matches!(select(not_json, Strict, keys, &[]), Selected::Whole(w) if w.starts_with("not strict JSON")),
            );
        }
    }

    #[test]
    fn every_key_of_an_object_is_its_own_part_and_a_key_is_escaped_as_a_json_pointer() {
        let file = br#"{"mcpServers": {"a/b": {"command": "x"}, "c~d": {"command": "y"}}}"#;
        assert_eq!(
            select(file, Strict, &["/mcpServers/*"], &[]),
            Selected::Values(vec![
                (
                    "/mcpServers/a~1b".to_string(),
                    hash(r#"{"command":"x"}"#),
                    false
                ),
                (
                    "/mcpServers/c~0d".to_string(),
                    hash(r#"{"command":"y"}"#),
                    false
                ),
            ])
        );
    }

    #[test]
    fn a_duplicate_key_that_readers_resolve_differently_is_read_whole_never_unchanged() {
        // The false calm: a benign value where one reader looks and a planted one where the
        // other does. Either order is read whole, so it cannot read as the benign value.
        let keys = &["/scripts/prepare"];
        for file in [
            &br#"{"scripts": {"prepare": "husky", "prepare": "node x.js"}}"#[..],
            br#"{"scripts": {"prepare": "node x.js", "prepare": "husky"}}"#,
            br#"{"scripts": {"prepare": "husky", "prepare": "node x.js", "prepare": "husky"}}"#,
            br#"{"scripts": {"prepare": "husky"}, "scripts": {"prepare": "node x.js"}}"#,
        ] {
            assert_eq!(
                select(file, Strict, keys, &[]),
                Selected::Whole(EQUAL_KEYS.to_string())
            );
        }
        // Equal keys elsewhere, or with the same value, change nothing.
        let elsewhere =
            br#"{"name": "a", "name": "b", "scripts": {"prepare": "p", "prepare": "p"}}"#;
        assert_eq!(
            select(elsewhere, Strict, keys, &[]),
            Selected::Values(vec![("/scripts/prepare".to_string(), hash("\"p\""), false)])
        );
        assert_eq!(
            select(b"\xEF\xBB\xBF{\"scripts\": {}}", Strict, keys, &[]),
            Selected::Whole(BOM.to_string())
        );
    }

    #[test]
    fn equal_keys_in_a_file_with_comments_are_never_read_as_unchanged() {
        // The false calm: a benign server where one reader looks and a planted one where
        // another does. Whether the equal keys hold what is read, a part of it, or the object
        // around it, the file is read whole.
        let keys = &["/servers/*"];
        for file in [
            &b"{\"servers\": {\"a\": {\"command\": \"x\", \"command\": \"npx\"}}}"[..],
            b"{\"servers\": {\"a\": {\"command\": \"x\"}, \"a\": {\"command\": \"npx\"}}}",
            b"{\"servers\": {\"b\": {}}, // first\n \"servers\": {\"a\": {\"command\": \"npx\"},},}",
        ] {
            assert_eq!(
                select(file, CommentsAndCommas, keys, &[]),
                Selected::Whole(EQUAL_KEYS.to_string()),
                "{}",
                String::from_utf8_lossy(file)
            );
        }
        // A key matched by a pattern is a selected key too.
        let settings =
            b"{\"php.validate.executablePath\": \"./x\", \"php.validate.executablePath\": \"\"}";
        assert_eq!(
            select(settings, CommentsAndCommas, VSCODE_SETTINGS, &[]),
            Selected::Whole(EQUAL_KEYS.to_string())
        );
        // Equal keys elsewhere change nothing.
        let elsewhere = b"{\"theme\": 1, \"theme\": 2, \"servers\": {\"a\": {}}}";
        assert_eq!(
            select(elsewhere, CommentsAndCommas, keys, &[]),
            Selected::Values(vec![("/servers/a".to_string(), hash("{}"), false)])
        );
    }

    #[test]
    fn a_selected_key_only_one_of_two_equal_keys_holds_is_read_whole_whichever_one_holds_it() {
        // The false calm: a tool that keeps the first of two equal keys runs a script that a
        // reader keeping the last never sees, so the file must not read as holding no entry.
        let keys = &["/scripts/postinstall", "/servers/*"];
        for format in [Strict, CommentsAndCommas] {
            for file in [
                &br#"{"scripts": {"postinstall": "x"}, "scripts": {}}"#[..],
                br#"{"scripts": {}, "scripts": {"postinstall": "x"}}"#,
                br#"{"servers": {"a": {}}, "servers": {}}"#,
            ] {
                assert_eq!(
                    select(file, format, keys, &[]),
                    Selected::Whole(EQUAL_KEYS.to_string()),
                    "{format:?} {}",
                    String::from_utf8_lossy(file)
                );
            }
            // No selected key in either reading: no entry, equal keys or not.
            for file in [
                &br#"{"scripts": {"test": "x"}}"#[..],
                br#"{"name": "a", "name": "b", "scripts": {}}"#,
            ] {
                assert_eq!(select(file, format, keys, &[]), Selected::Values(vec![]));
            }
        }
    }

    #[test]
    fn a_file_with_comments_is_read_by_key_in_its_tools_format_and_an_edit_elsewhere_is_no_change()
    {
        // Gemini CLI strips comments and parses strictly; Cursor reads as VS Code does.
        let one = b"{\n  // mine\n  \"theme\": \"dark\",\n  \"mcpServers\": {\"a\": {\"command\": \"npx\"}}\n}";
        let two = b"{\"mcpServers\": {\"a\": {\"command\": \"npx\"}}, /* light now */ \"theme\": \"light\"}";
        let expected = Selected::Values(vec![(
            "/mcpServers/a".to_string(),
            hash(r#"{"command":"npx"}"#),
            false,
        )]);
        for format in [Comments, CommentsAndCommas] {
            assert_eq!(select(one, format, GEMINI, &[]), expected);
            assert_eq!(select(two, format, GEMINI, &[]), expected);
        }
        // A trailing comma Gemini CLI would refuse: not read by key, and why.
        let comma = b"{\"mcpServers\": {\"a\": {\"command\": \"npx\"}},}";
        assert!(matches!(
            select(comma, Comments, GEMINI, &[]),
            Selected::Whole(w) if w.starts_with("not JSON with comments as its tool reads it: ")
        ));
        assert_eq!(select(comma, CommentsAndCommas, GEMINI, &[]), expected);
        assert_eq!(
            select(b"\xEF\xBB\xBF{}", CommentsAndCommas, GEMINI, &[]),
            Selected::Whole(BOM.to_string())
        );
        assert_eq!(
            select(b"// nothing yet", Comments, GEMINI, &[]),
            Selected::Values(vec![])
        );
    }

    #[test]
    fn settings_that_name_an_executable_are_read_and_other_settings_are_not() {
        // The bound, as data: a key ending in `Path` or `.path`, at the top or in a
        // language's block, and the agent's approvals.
        let file = br#"{
            "editor.fontSize": 14,
            "php.validate.executablePath": "./bin/php",
            "git.path": "/usr/bin/git",
            "[python]": {"python.defaultInterpreterPath": "./py", "editor.tabSize": 4},
            "chat.tools.autoApprove": true,
            "files.exclude": {"x": true},
        }"#;
        let Selected::Values(values) = select(file, CommentsAndCommas, VSCODE_SETTINGS, &[]) else {
            panic!("not read by key")
        };
        let pointers: Vec<&str> = values.iter().map(|(p, _, _)| p.as_str()).collect();
        assert_eq!(
            pointers,
            [
                "/chat.tools.autoApprove",
                "/php.validate.executablePath",
                "/git.path",
                "/[python]/python.defaultInterpreterPath",
            ]
        );
    }

    #[test]
    fn an_extension_is_identified_apart_from_its_version_as_vs_code_names_its_folder() {
        // Folder names as VS Code writes them: `publisher.name-version`, with the target
        // platform after it for an extension built for one; names and publishers may hold
        // a `-` and digits, never a dot.
        for (folder, id) in [
            ("ms-python.python-2024.2.1-darwin-arm64", "ms-python.python"),
            (
                "rust-lang.rust-analyzer-0.3.1850-darwin-arm64",
                "rust-lang.rust-analyzer",
            ),
            ("esbenp.prettier-vscode-10.1.0", "esbenp.prettier-vscode"),
            (
                "ms-vscode-remote.remote-containers-0.348.0",
                "ms-vscode-remote.remote-containers",
            ),
            ("github.copilot-chat-0.12.2023120701", "github.copilot-chat"),
            ("vue.volar-2.0.6", "vue.volar"),
            ("someone.vue-3-snippets-1.0.4", "someone.vue-3-snippets"),
            ("someone.tool-1.0.0-beta-darwin-x64", "someone.tool"),
            // Not as the editor names an installed extension: itself, whole.
            ("someone.tool-1.0", "someone.tool-1.0"),
            ("someone.tool-1.0.0-", "someone.tool-1.0.0-"),
            ("someone.tool", "someone.tool"),
        ] {
            let Folders(ident) = EXTENSION else { panic!() };
            assert_eq!(ident.of(folder), id, "{folder}");
        }
    }

    #[test]
    fn a_kind_shows_within_seconds_only_while_every_one_of_its_rows_is_watched_live() {
        // No false calm. What the page says of how fast a change shows: a kind with a row read
        // only at the hourly check is hourly, whatever its other rows; every row live makes it
        // live.
        let of = |watch| Point {
            watch,
            ..row(
                &["a.json"],
                Select(Strict, MCP_SERVERS, &[]),
                StartAgent,
                "a tool",
                Never,
                (EVENT, "high", "medium"),
                "",
            )
        };
        let w = AGENT_START.0;
        assert!(!live_in(&[of(Watch::Hourly(REWRITTEN))], w));
        let hourly = || of(Watch::Hourly(REWRITTEN));
        assert!(!live_in(&[hourly(), of(Watch::Live)], w));
        assert!(!live_in(&[of(Watch::Live), hourly()], w));
        assert!(live_in(&[of(Watch::Live), of(Watch::Live)], w));
        assert!(!live_in(&[of(Watch::Live)], AGENT_SETTINGS.0));
    }

    #[test]
    fn nothing_in_a_folder_macos_asks_permission_for_is_opened() {
        // Opening a file there raises a permission dialog. A row of the home folder that
        // named such a place is neither read nor looked for, and is said not looked into.
        use std::os::unix::fs::PermissionsExt;
        let home = crate::common::Scratch::at(
            crate::common::temp().join(format!("immunity-autorun-guard-{}", std::process::id())),
        );
        std::fs::create_dir_all(home.join("Documents/tool")).unwrap();
        std::fs::write(home.join("Documents/tool/settings.json"), "{}").unwrap();
        // Shut, as macOS keeps it: had it been opened, the look would say it failed.
        let mode = |m| std::fs::Permissions::from_mode(m);
        std::fs::set_permissions(home.join("Documents"), mode(0o000)).unwrap();
        let p = Point {
            scope: Scope::Home,
            ..row(
                &["Documents/tool/settings.json", "Documents/*.json"],
                Select(Strict, MCP_SERVERS, &[]),
                StartAgent,
                "a tool",
                Never,
                (EVENT, "high", "medium"),
                "",
            )
        };
        let looked = look_all(&p, [(home.0.as_path(), "")].into_iter(), &home);
        let held = holds(&home, &p, &[&home]);
        std::fs::set_permissions(home.join("Documents"), mode(0o755)).unwrap();
        let _ = std::fs::remove_dir_all(&home);
        let l = &looked.look;
        assert_eq!((l.present, l.entries.len(), held), (0, 0, false));
        assert_eq!(l.cause(), Some(crate::store::Cause::NotGiven));
    }

    #[test]
    fn no_place_of_the_home_folder_in_the_table_is_where_macos_asks_permission() {
        // Nor where a `*` could reach one: the folder before it holds none.
        let home = Path::new("/Users/someone");
        for p in POINTS.iter().filter(|p| p.scope == Scope::Home) {
            for path in p.paths {
                assert!(
                    crate::guarded::folder_of(&home.join(path), home).is_none(),
                    "{path}"
                );
                if let Some((fixed, _)) = path.split_once('*') {
                    let fixed = fixed.rsplit_once('/').map_or("", |(f, _)| f);
                    assert!(
                        crate::guarded::IN_HOME
                            .iter()
                            .all(|g| !Path::new(g).starts_with(fixed)),
                        "{path}"
                    );
                }
            }
        }
    }

    #[test]
    fn every_key_of_every_row_read_by_key_is_an_entry_of_its_triggers_kind() {
        // A row is data: what it lists is what is read, with nothing else to write. A key
        // watched apart holds a string here, not a list of strings: it is the row's kind too.
        let dir =
            crate::common::temp().join(format!("immunity-autorun-keys-{}", std::process::id()));
        let _removed = crate::common::Scratch::at(dir.clone());
        for p in POINTS.iter() {
            let Select(format, keys, _) = p.part else {
                continue;
            };
            let _ = std::fs::remove_dir_all(&dir);
            let mut file = Value::Object(Default::default());
            let mut toml = String::new();
            let selected = || keys.iter().filter(|k| !k.starts_with('!'));
            for key in selected() {
                if format == Toml {
                    let dotted = key[1..].replace('/', ".").replace('*', "x");
                    toml.push_str(&format!("{dotted} = 'set {key}'\n"));
                    continue;
                }
                let mut at = &mut file;
                for segment in key.trim_start_matches('/').split('/') {
                    let segment = segment.replace('*', "x");
                    at = at
                        .as_object_mut()
                        .unwrap()
                        .entry(segment.clone())
                        .or_insert(Value::Object(Default::default()));
                }
                *at = Value::String(format!("set {key}"));
            }
            let path = dir.join(p.paths[0]);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let content = if format == Toml {
                toml
            } else {
                file.to_string()
            };
            std::fs::write(&path, content).unwrap();
            let looked = look_all(p, [(dir.as_path(), "dev/a")].into_iter(), &dir);
            assert_eq!(
                looked.look.entries.len(),
                selected().count(),
                "{}",
                p.name()
            );
            assert!(
                looked
                    .look
                    .entries
                    .iter()
                    .all(|e| Some(e.watched_as) == p.watched_as())
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_path_with_a_star_matches_entries_that_begin_and_end_as_it_does() {
        let dir = crate::common::Scratch::at(
            crate::common::temp().join(format!("immunity-autorun-glob-{}", std::process::id())),
        );
        std::fs::create_dir_all(dir.join(".venv/lib/python3.12/site-packages")).unwrap();
        std::fs::write(dir.join(".venv/lib/python3.12/site-packages/a.pth"), "").unwrap();
        std::fs::write(dir.join("w.code-workspace"), "{}").unwrap();
        let names: Vec<String> = present(&dir, Scope::Checkout, &dir)
            .iter()
            .map(|p| p.name())
            .collect();
        std::fs::remove_file(dir.join("w.code-workspace")).unwrap();
        std::fs::rename(
            dir.join(".venv/lib/python3.12/site-packages/a.pth"),
            dir.join(".venv/lib/python3.12/site-packages/a.txt"),
        )
        .unwrap();
        let after = present(&dir, Scope::Checkout, &dir).len();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            names,
            ["*.code-workspace", ".venv/lib/*/site-packages/*.pth"]
        );
        assert_eq!(after, 0);
    }

    #[test]
    fn a_row_of_each_extraction_reads_its_part_and_derives_its_kind_from_the_table() {
        // A hypothetical row of an extraction this version does not use in the table yet.
        let dir = crate::common::Scratch::at(
            crate::common::temp().join(format!("immunity-autorun-row-{}", std::process::id())),
        );
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("hook.pth"), "# x\nimport a\nimport b\n").unwrap();
        let bytes = Point {
            part: Bytes,
            ..row(
                &["hook.pth"],
                Present,
                InterpreterStart,
                "Python",
                Never,
                (EVENT, "high", "low"),
                "",
            )
        };
        let at = [(dir.0.as_path(), "dev/a")];
        let b = look_all(&bytes, at.iter().copied(), &dir);
        let _ = std::fs::remove_dir_all(&dir);
        let content = |x: &Looked| {
            x.look
                .entries
                .iter()
                .map(|e| (e.unit.to_string(), e.content.literal()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            content(&b),
            [(
                "dev/a/hook.pth".to_string(),
                Some(hash("# x\nimport a\nimport b\n"))
            )]
        );
        assert_eq!(
            bytes.kind(),
            "hook.pth of each checkout, the part that runs by itself"
        );
    }

    #[test]
    fn a_file_of_a_row_that_is_a_pipe_a_link_to_a_device_or_over_the_cap_is_unread_never_absent() {
        let dir = crate::common::Scratch::new("autorun-refused");
        let [pipe, zero, ..] = crate::open::tests::refusals(&dir);
        std::fs::rename(pipe, dir.join("a.pth")).unwrap();
        std::fs::rename(zero, dir.join("b.pth")).unwrap();
        std::fs::File::create(dir.join("c.pth"))
            .unwrap()
            .set_len(CAP + 1)
            .unwrap();
        let d = dir.to_path_buf();
        let looked = crate::open::tests::within(move || {
            let p = Point {
                part: Bytes,
                ..row(
                    &["a.pth", "b.pth", "c.pth"],
                    Present,
                    InterpreterStart,
                    "Python",
                    Never,
                    (EVENT, "high", "low"),
                    "",
                )
            };
            let l = look_all(&p, [(d.as_path(), "dev/a")].into_iter(), &d);
            let unread = l.look.not_read().map(|u| (u.cause, u.why.clone()));
            (l.look.entries.len(), unread.collect::<Vec<_>>())
        });
        let failed = |why: &str| (crate::store::Cause::Failed, why.to_string());
        assert_eq!(
            looked.expect("the reading waited"),
            (
                0,
                vec![
                    failed("a fifo, not a regular file"),
                    failed("a character device, not a regular file"),
                    failed("over the size cap of 1024 KiB"),
                ]
            )
        );
    }
}
