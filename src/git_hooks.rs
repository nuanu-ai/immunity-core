//! Tells the hook folder Git's configuration names for an ordinary working tree. Git parses
//! bounded copies of the configuration files and is never given a checkout to open; an include
//! is followed here, one bounded copy at a time. `.git/hooks` is read whatever this tells
//! (`watched::look_checkout`): the folder it names is only read besides.

use crate::guarded::{self, Real};
use crate::look::Absent;
use crate::tools::{Failed, Run};
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

const CAP: u64 = 1024 * 1024;
const KEY: &[u8] = b"core.hookspath";
const SYSTEM_CONFIG: &str = "etc/gitconfig";
/// Apple Git's own file, in the developer folder, read before the system file.
const APPLE_CONFIG: &str = "usr/share/git-core/gitconfig";
/// Git refuses an included file deeper than this (`MAX_INCLUDE_DEPTH` in Git's `config.c`).
const INCLUDE_DEPTH: usize = 10;
/// The configuration files one resolution reads at most, includes counted: an honest
/// configuration reads a handful, and includes that fan out would cost a Git run each.
const BUDGET: usize = 64;
const UNPARSED: &str = "Git could not parse a configuration file";
const ODD_WORD: &str = "core.bare, extensions.worktreeConfig or core.repositoryformatversion has a value this reader does not read";

/// The names Git documents for hooks it runs itself, from githooks(5). A configured
/// folder might be the worktree, the home folder or `/`. Only these names are examined
/// there, so its other contents have no effect on the reading or the subscriptions.
pub const WORKTREE_HOOKS: &[&str] = &[
    "applypatch-msg",
    "commit-msg",
    "fsmonitor-watchman",
    "p4-changelist",
    "p4-post-changelist",
    "p4-pre-submit",
    "p4-prepare-changelist",
    "post-applypatch",
    "post-checkout",
    "post-commit",
    "post-index-change",
    "post-merge",
    "post-rewrite",
    "pre-applypatch",
    "pre-auto-gc",
    "pre-commit",
    "pre-merge-commit",
    "pre-push",
    "pre-rebase",
    "prepare-commit-msg",
    "reference-transaction",
    "sendemail-validate",
];

/// The hooks Git runs in the Git directory during a push, `reference-transaction` and
/// `pre-auto-gc` among them.
pub const RECEIVE_HOOKS: &[&str] = &[
    "post-receive",
    "post-update",
    "pre-receive",
    // `git receive-pack` runs `git gc --auto` after a push.
    "pre-auto-gc",
    "proc-receive",
    "push-to-checkout",
    "reference-transaction",
    "update",
];

#[derive(Clone)]
pub enum Unread {
    Failed(String),
    Guarded(PathBuf),
    GitFile,
}

#[derive(Clone, Default)]
enum Setting {
    #[default]
    Unset,
    Path(PathBuf),
    Unknown(Unread),
    Unavailable(Unread),
}

/// The folder Git's configuration names for a checkout's hooks.
pub enum Folder {
    /// None, or `/dev/null`: only `.git/hooks`, which is read in every case.
    Default,
    Configured {
        worktree: PathBuf,
        receive: PathBuf,
    },
    Unknown(Unread),
}

impl Folder {
    /// Each folder a configured `core.hooksPath` leads to, with the names of the hooks Git
    /// runs from it: from the working tree, and from the Git directory during a push.
    pub fn configured(&self) -> Vec<(&Path, &'static [&'static str])> {
        match self {
            Folder::Configured { worktree, receive } => {
                vec![(worktree, WORKTREE_HOOKS), (receive, RECEIVE_HOOKS)]
            }
            _ => Vec::new(),
        }
    }
}

/// What Git parsed in one pass, by the SHA-256 of the bytes it was given, and the Git that
/// parsed them. The watcher resolves the hook folders every minute and the files seldom
/// change, so it keeps this for its next pass, which starts Git only for bytes it has not
/// parsed. Only a whole parse is kept, and only the files the pass met.
#[derive(Default)]
pub struct Parsed {
    git: Option<(PathBuf, Program)>,
    pub(crate) records: HashMap<String, Vec<u8>>,
}

/// The file a Git program is, as `stat` tells it: its size and its modified and changed times.
/// A Git replaced at its path, or one that lost its execute permission, is another program,
/// and what the earlier one parsed is not taken for its answers. The changed time moves with
/// a new mode and with a file put in place of another, and no process sets it back.
type Program = (u64, [i64; 4]);

fn program(git: &Path) -> Option<Program> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(git).ok()?;
    let times = [m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec()];
    Some((m.size(), times))
}

/// The Git one pass runs, or why it runs none, with what the last pass and this one parsed.
struct Git {
    binary: Result<PathBuf, String>,
    program: Option<Program>,
    last: HashMap<String, Vec<u8>>,
    met: RefCell<HashMap<String, Vec<u8>>>,
    /// Set if Git timed out during this pass, so remaining checkouts do not each wait `GIT_LIMIT`
    /// and push a watcher's pass toward its 180 s stall limit. The next pass starts fresh.
    hung: RefCell<Option<String>>,
    limit: Duration,
}

impl Git {
    fn new(binary: Result<PathBuf, String>, last: Parsed) -> Self {
        Self::with_limit(binary, last, GIT_LIMIT)
    }

    fn with_limit(binary: Result<PathBuf, String>, last: Parsed, limit: Duration) -> Self {
        let program = binary.as_ref().ok().and_then(|git| program(git));
        // What another Git parsed is not taken for this one's.
        let last = match (&binary, program, last.git) {
            (Ok(binary), Some(now), Some((git, then))) if *binary == git && now == then => {
                last.records
            }
            _ => HashMap::new(),
        };
        let met = RefCell::default();
        Self {
            binary,
            program,
            last,
            met,
            hung: RefCell::new(None),
            limit,
        }
    }

    /// Git's records of `bytes`: what this pass or the last parsed of the same bytes, or what
    /// Git parses now. A parse that failed is not kept, so the next pass runs Git again.
    fn records(&self, home: &Path, bytes: &[u8]) -> Result<Vec<u8>, String> {
        let git = self.binary.as_ref().map_err(String::clone)?;
        let key = crate::sha256::hex(bytes);
        let mut met = self.met.borrow_mut();
        let records = match met.get(&key).or(self.last.get(&key)) {
            Some(records) => records.clone(),
            None => {
                if let Some(why) = self.hung.borrow().as_ref() {
                    return Err(why.clone());
                }
                match git_config_within(git, home, bytes, self.limit) {
                    Ok(records) => records,
                    Err(GitError::TimedOut(why)) => {
                        *self.hung.borrow_mut() = Some(why.clone());
                        return Err(why);
                    }
                    Err(GitError::Other(why)) => return Err(why),
                }
            }
        };
        met.insert(key, records.clone());
        Ok(records)
    }

    fn parsed(self) -> Parsed {
        let records = self.met.into_inner();
        Parsed {
            git: self.binary.ok().zip(self.program),
            records,
        }
    }

    /// What the last pass parsed, with what this one added.
    fn kept(self) -> Parsed {
        let mut records = self.last;
        records.extend(self.met.into_inner());
        Parsed {
            git: self.binary.ok().zip(self.program),
            records,
        }
    }
}

/// Shared Git configuration, read once per pass, in Git's order of precedence.
pub struct Config {
    sources: Vec<PathBuf>,
    inherited: Setting,
    git: Git,
}

impl Config {
    /// The files Git reads for every repository, found as Git finds them with only `HOME` set:
    /// Apple Git's own file in the developer folder, the system file and the user's two.
    /// This process's own environment is not taken: the login job's has no `XDG_CONFIG_HOME`.
    /// `last` is what the last pass parsed (`Config::parsed`), or nothing.
    pub fn new(home: &Path, system: &Path, homes: &[&Path], last: Parsed) -> Self {
        Self::new_with(home, system, homes, last, developer_dir())
    }

    fn new_with(
        home: &Path,
        system: &Path,
        homes: &[&Path],
        last: Parsed,
        developer: Result<Option<PathBuf>, String>,
    ) -> Self {
        let apple = developer
            .as_ref()
            .ok()
            .and_then(|d| d.as_deref())
            .map(|dir| {
                let dir = dir.strip_prefix("/").unwrap_or(dir);
                system.join(dir).join(APPLE_CONFIG)
            });
        // When `xcode-select` did not answer, the developer folder (and Apple Git's own config
        // file inside it) is not known, so even a checkout with no other config file must report
        // that the reading is not whole, with that reason.
        let mut inherited = match &developer {
            Ok(_) => Setting::Unset,
            Err(why) => Setting::Unavailable(Unread::Failed(why.clone())),
        };
        let binary = match developer {
            Ok(dir) => git_in(dir.as_deref(), home, homes),
            Err(why) => Err(why),
        };
        let git = Git::new(binary, last);
        let sources: Vec<PathBuf> = apple
            .into_iter()
            .chain([
                system.join(SYSTEM_CONFIG),
                home.join(".config/git/config"),
                home.join(".gitconfig"),
            ])
            .collect();
        let mut budget = Budget {
            left: BUDGET,
            git: &git,
        };
        for source in &sources {
            apply(
                source,
                home,
                homes,
                &[],
                &mut inherited,
                0,
                false,
                &mut budget,
            );
        }
        Self {
            sources,
            inherited,
            git,
        }
    }

    /// What this pass parsed, for the next one: for a pass that met every checkout.
    pub fn parsed(self) -> Parsed {
        self.git.parsed()
    }

    /// What the last pass parsed with what this one added, for a pass that may have met only
    /// some checkouts, as a reading of some places: the next look trims it (`parsed`).
    pub fn kept(self) -> Parsed {
        self.git.kept()
    }

    pub fn sources(&self) -> &[PathBuf] {
        &self.sources
    }

    pub fn folder(&self, checkout: &Path, home: &Path, homes: &[&Path], given: &[&Path]) -> Folder {
        let failed = |why: &str| Folder::Unknown(Unread::Failed(why.to_string()));
        let dotgit = checkout.join(".git");
        let git_dir = match guarded::real_in(&dotgit, homes, given) {
            Real::At(at) => match std::fs::symlink_metadata(&at) {
                Ok(meta) if meta.is_dir() => at,
                Ok(_) => return Folder::Unknown(Unread::GitFile),
                Err(_) => return failed("could not read .git"),
            },
            Real::Guarded(g) => return Folder::Unknown(Unread::Guarded(g)),
            Real::Failed(e) if Absent::of(&e).is_some() => return Folder::Default,
            Real::Failed(_) => return failed("could not reach .git"),
        };
        self.folder_in_git_dir(checkout, git_dir, home, homes, given, false)
    }

    /// Like `folder`, when `.git` has already been verified as a real, unguarded directory
    /// `git_dir` during the same pass. `real_parent` is true only when the caller also verified
    /// that `git_dir` is not `/Volumes`.
    pub(crate) fn folder_in_git_dir(
        &self,
        checkout: &Path,
        git_dir: PathBuf,
        home: &Path,
        homes: &[&Path],
        given: &[&Path],
        real_parent: bool,
    ) -> Folder {
        let failed = |why: &str| Folder::Unknown(Unread::Failed(why.to_string()));
        // A separate common directory holds the configuration and the default hooks Git uses.
        match std::fs::symlink_metadata(git_dir.join("commondir")) {
            Ok(_) => return failed("Git uses a separate common directory"),
            Err(e) if Absent::of(&e).is_none() => return failed("could not read .git"),
            Err(_) => {}
        }
        let mut setting = self.inherited.clone();
        let mut budget = Budget {
            left: BUDGET,
            git: &self.git,
        };
        let mut apply = |path: &Path, setting: &mut Setting| {
            apply(
                path,
                home,
                homes,
                given,
                setting,
                0,
                real_parent,
                &mut budget,
            )
        };
        let local = apply(&git_dir.join("config"), &mut setting);
        // Git takes `extensions.worktreeConfig`, as `git sparse-checkout` sets it, only beside
        // a format version of 0 or 1, and then reads `config.worktree` after `config`.
        let worktree_config = match (
            last(&local, b"core.repositoryformatversion"),
            last(&local, b"extensions.worktreeconfig"),
        ) {
            (None, _) | (_, None) => Some(false),
            (Some(Some(b"0" | b"1")), Some(value)) => boolean(value),
            _ => None,
        };
        let worktree = match worktree_config {
            None => return failed(ODD_WORD),
            Some(true) => apply(&git_dir.join("config.worktree"), &mut setting),
            Some(false) => Vec::new(),
        };
        // `core.worktree`, or a true `core.bare`, moves the working tree; the later file wins.
        let (mut worktree_set, mut bare) = (false, false);
        for keys in [&local, &worktree] {
            worktree_set |= last(keys, b"core.worktree").is_some();
            if let Some(value) = last(keys, b"core.bare") {
                let Some(value) = boolean(value) else {
                    return failed(ODD_WORD);
                };
                bare = value;
            }
        }
        match setting {
            Setting::Unset => Folder::Default,
            Setting::Unknown(why) | Setting::Unavailable(why) => Folder::Unknown(why),
            Setting::Path(path) if path == Path::new("/dev/null") => Folder::Default,
            // Git appends `/hook-name` to an empty value, so it looks in `/`.
            Setting::Path(path) if path.as_os_str().is_empty() => Folder::Configured {
                worktree: "/".into(),
                receive: "/".into(),
            },
            Setting::Path(path) if (worktree_set || bare) && path.is_relative() => failed(
                "core.worktree or core.bare moves the folder a relative core.hooksPath starts from",
            ),
            Setting::Path(path) => Folder::Configured {
                worktree: checkout.join(&path),
                receive: git_dir.join(path),
            },
        }
    }
}

/// How many files one resolution may still read, and the Git that parses them.
struct Budget<'a> {
    left: usize,
    git: &'a Git,
}

/// Applies one configuration file to `setting` in Git's order: an include's values land where
/// the include stands, to the depth Git allows. An `includeIf` is followed without evaluating
/// its condition, so it changes the answer only when what it includes names a hook folder.
/// A file that cannot be read or parsed blocks the whole reading, even when another file
/// names a hook folder, and so does reading more than `BUDGET` files for one resolution.
/// Returns the file's own records.
#[allow(clippy::too_many_arguments)]
fn apply(
    path: &Path,
    home: &Path,
    homes: &[&Path],
    given: &[&Path],
    setting: &mut Setting,
    depth: usize,
    real_parent: bool,
    budget: &mut Budget,
) -> Vec<u8> {
    let refused = |why: String| Setting::Unavailable(Unread::Failed(why));
    let Some(left) = budget.left.checked_sub(1) else {
        *setting = refused(format!(
            "more than {BUDGET} Git configuration files are included"
        ));
        return Vec::new();
    };
    budget.left = left;
    let keys = match config_at(path, home, homes, given, real_parent, budget.git) {
        Ok(Some(keys)) => keys,
        Ok(None) => return Vec::new(),
        Err(why) => {
            *setting = Setting::Unavailable(why);
            return Vec::new();
        }
    };
    // Git skips a missing file at any depth and refuses one that is there.
    if depth > INCLUDE_DEPTH {
        *setting = refused(format!(
            "Git configuration includes go more than {INCLUDE_DEPTH} levels deep"
        ));
        return Vec::new();
    }
    let unknown = |why: String| Setting::Unknown(Unread::Failed(why));
    for (key, value) in records(&keys) {
        if matches!(setting, Setting::Unavailable(_)) {
            break;
        }
        let include = key == b"include.path";
        if key == KEY {
            *setting = match value.map(|value| expand(value, home)) {
                Some(Ok(path)) => Setting::Path(path),
                Some(Err(why)) => unknown(format!("core.hooksPath {why}")),
                None => refused("core.hooksPath has no value".into()),
            };
        } else if include || key.starts_with(b"includeif.") && key.ends_with(b".path") {
            let included = match value.map(|value| expand(value, home)) {
                Some(Ok(to)) => path.parent().unwrap_or(path).join(to),
                Some(Err(why)) => {
                    *setting = unknown(format!("an include path {why}"));
                    continue;
                }
                None => {
                    *setting = refused("an include path has no value".into());
                    continue;
                }
            };
            if include {
                apply(
                    &included,
                    home,
                    homes,
                    given,
                    setting,
                    depth + 1,
                    false,
                    budget,
                );
                continue;
            }
            let mut probe = Setting::Unset;
            apply(
                &included,
                home,
                homes,
                given,
                &mut probe,
                depth + 1,
                false,
                budget,
            );
            match probe {
                Setting::Unset => {}
                Setting::Path(_) => {
                    *setting = unknown(
                        "an includeIf sets core.hooksPath, and its condition is not evaluated here"
                            .into(),
                    )
                }
                Setting::Unknown(why) | Setting::Unavailable(why) => {
                    *setting = Setting::Unknown(why)
                }
            }
        }
    }
    keys
}

/// The last value of `key` among one file's records, `Some(None)` for a key with no value.
fn last<'a>(keys: &'a [u8], key: &[u8]) -> Option<Option<&'a [u8]>> {
    records(keys)
        .filter(|(k, _)| *k == key)
        .last()
        .map(|(_, v)| v)
}

/// A Git boolean by the words Git documents, a key with no value being true. `None` for any
/// other value: Git reads numbers there by rules this reader does not follow.
fn boolean(value: Option<&[u8]>) -> Option<bool> {
    let Some(value) = value else {
        return Some(true);
    };
    let is = |words: &[&[u8]]| words.iter().any(|w| value.eq_ignore_ascii_case(w));
    if is(&[b"true", b"yes", b"on", b"1"]) {
        Some(true)
    } else if is(&[b"false", b"no", b"off", b"0", b""]) {
        Some(false)
    } else {
        None
    }
}

#[cfg(test)]
fn config(
    path: &Path,
    home: &Path,
    homes: &[&Path],
    given: &[&Path],
    git: &Git,
) -> Result<Option<Vec<u8>>, Unread> {
    config_at(path, home, homes, given, false, git)
}

fn config_at(
    path: &Path,
    home: &Path,
    homes: &[&Path],
    given: &[&Path],
    real_parent: bool,
    git: &Git,
) -> Result<Option<Vec<u8>>, Unread> {
    let failed = |why: String| Unread::Failed(why);
    let direct = if real_parent
        && given.is_empty()
        && !homes.is_empty()
        && homes.iter().all(|h| guarded::folder_of(path, h).is_none())
    {
        match std::fs::symlink_metadata(path) {
            Ok(m) if m.is_file() => Some(path.to_path_buf()),
            Err(e) if Absent::on_the_way(&e).is_some() => return Ok(None),
            _ => None,
        }
    } else {
        None
    };
    let at = match direct {
        Some(at) => at,
        None => match guarded::real_in(path, homes, given) {
            Real::At(at) => at,
            Real::Guarded(g) => return Err(Unread::Guarded(g)),
            Real::Failed(e) if Absent::on_the_way(&e).is_some() => return Ok(None),
            Real::Failed(e) => {
                return Err(failed(format!(
                    "a Git configuration file could not be reached: {e}"
                )));
            }
        },
    };
    use crate::open::Refused;
    let bytes = crate::open::read(&at, crate::open::Reach::Place, CAP).map_err(|e| match e {
        Refused::Look(_) | Refused::Kind(_) | Refused::Over(_) => failed(
            "a Git configuration file is not a regular file within the size cap of 1 MiB".into(),
        ),
        e => failed(format!("a Git configuration file could not be read: {e}")),
    })?;
    // A NUL in a value would read as a record of its own in Git's `--null` listing.
    if bytes.contains(&0) {
        return Err(failed(UNPARSED.into()));
    }
    git.records(home, &bytes).map(Some).map_err(failed)
}

/// `git config --null --list` separates records with NUL and a key from its
/// value with the first newline. A key with an implicit boolean value has no newline.
fn records(bytes: &[u8]) -> impl Iterator<Item = (&[u8], Option<&[u8]>)> {
    bytes.split(|&b| b == 0).map(|entry| {
        let mut record = entry.splitn(2, |&b| b == b'\n');
        (record.next().unwrap_or_default(), record.next())
    })
}

/// A path from Git's configuration as Git expands it, or what keeps it from being told here:
/// only `~/` is expanded.
fn expand(value: &[u8], home: &Path) -> Result<PathBuf, &'static str> {
    if value.len() >= libc::PATH_MAX as usize {
        return Err("exceeds the macOS path limit");
    }
    let value = std::str::from_utf8(value).map_err(|_| "is not UTF-8")?;
    if value.starts_with(":(") {
        return Err("uses unsupported path magic");
    }
    if let Some(rest) = value.strip_prefix("~/") {
        return Ok(home.join(rest.trim_start_matches('/')));
    }
    if value.starts_with('~') || value.starts_with("%(prefix)/") {
        return Err("requests an unsupported Git path expansion");
    }
    Ok(value.into())
}

/// The developer folder `xcode-select` names. /usr/bin/git is a developer-tools shim on Macs
/// without those tools; this finds the installation without invoking the shim or prompting
/// to install it. Asked for every pass: a watcher outlives a switch of developer tools.
fn developer_dir() -> Result<Option<PathBuf>, String> {
    // Local lookup of the active developer path takes milliseconds; 5 s keeps a watcher's pass
    // well inside its 180 s limit.
    const LIMIT: Duration = Duration::from_secs(5);
    developer_dir_from(Path::new("/usr/bin/xcode-select"), LIMIT)
}

fn developer_dir_from(xcode_select: &Path, limit: Duration) -> Result<Option<PathBuf>, String> {
    // macOS PATH_MAX is 1024 bytes; 4 KiB holds any valid path with margin while bounding memory.
    const STDOUT_CAP: u64 = 4 * 1024;
    let selected = Run::new(xcode_select, limit)
        .env_clear()
        .current_dir("/")
        .arg("--print-path")
        .stdout(STDOUT_CAP)
        .output()
        .map_err(|e| match e {
            Failed::Start(err) => format!("xcode-select could not be run: {err}"),
            other => format!("xcode-select {other}"),
        })?;
    if !selected.status.success() {
        return Ok(None);
    }
    let Ok(dir) = std::str::from_utf8(&selected.stdout) else {
        return Ok(None);
    };
    let dir = PathBuf::from(dir.trim_end_matches('\n'));
    Ok(dir.is_absolute().then_some(dir))
}

/// Git in the developer folder, or why it is not run: running it from a folder macOS asks
/// permission for would enter that folder.
fn git_in(dir: Option<&Path>, home: &Path, homes: &[&Path]) -> Result<PathBuf, String> {
    let not_installed = "Git is not installed: macOS names no developer tools that hold it";
    let git = dir.ok_or(not_installed)?.join("usr/bin/git");
    match guarded::real_in(&git, homes, &[]) {
        Real::At(git) if git.is_file() => Ok(git),
        Real::Guarded(g) => {
            let shown = guarded::shown(&g, home);
            Err(format!(
                "Git is in {shown}, which macOS asks permission for"
            ))
        }
        _ => Err(not_installed.into()),
    }
}

enum GitError {
    TimedOut(String),
    Other(String),
}

/// Parsing a single local <= 1 MiB config file on stdin with no includes takes tens of
/// milliseconds; 5 s leaves a watcher's pass well inside its 180 s limit, and one timeout stops
/// further Git runs in the same pass (`Git::hung`).
const GIT_LIMIT: Duration = Duration::from_secs(5);

/// The records Git parses from `bytes`, or why there are none.
fn git_config_within(
    git: &Path,
    home: &Path,
    bytes: &[u8],
    limit: Duration,
) -> Result<Vec<u8>, GitError> {
    // Stdout cap matches `CAP` (1 MiB): input is <= 1 MiB and `--list` output is of similar size.
    let out = Run::new(git, limit)
        .current_dir("/")
        .env_clear()
        .env("HOME", home)
        // Git's Trace2 startup looks at protected config, even with `--file -`.
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_DIR", "/dev/null")
        .args([
            "--no-pager",
            "config",
            "--file",
            "-",
            "--no-includes",
            "--null",
        ])
        // Listing streams records. A matching query first accumulates them in Git.
        .arg("--list")
        .stdout(CAP)
        .output_with_stdin(Some(bytes))
        .map_err(|e| match e {
            Failed::Start(_) => GitError::Other("Git could not be run".into()),
            Failed::TimedOut { .. } => GitError::TimedOut(format!("Git {e}")),
            other => GitError::Other(format!("Git {other}")),
        })?;
    // With `--null` every record ends with a NUL: an output that does not was cut short.
    let listing = out.stdout.is_empty() || out.stdout.ends_with(&[0]);
    let parsed_whole = out.stdin_written && listing && out.status.success();
    parsed_whole
        .then_some(out.stdout)
        .ok_or_else(|| GitError::Other(UNPARSED.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::common::Scratch;
    use std::os::unix::fs::PermissionsExt;

    /// A stand-in for Git that adds a line to `<name>.starts` beside it each time it starts,
    /// runs the shell lines `first`, then the real Git.
    fn stand_in(dir: &Path, name: &str, first: &str) -> PathBuf {
        let home = Path::new("/");
        let git =
            git_in(developer_dir().unwrap().as_deref(), home, &[home]).expect("Git is installed");
        let at = dir.join(name);
        let starts = at.with_extension("starts");
        let script = format!(
            "#!/bin/sh\necho >> '{}'\n{first}\nexec '{}' \"$@\"\n",
            starts.display(),
            git.display()
        );
        std::fs::write(&at, script).unwrap();
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o755)).unwrap();
        at
    }

    /// How many times the stand-in at `git` started.
    fn starts(git: &Path) -> usize {
        std::fs::read(git.with_extension("starts")).map_or(0, |lines| lines.len())
    }

    /// One pass of the Git at `git` over `files`, each read as a pass reads it: what each gave,
    /// and what the pass parsed, for the next.
    fn pass(git: &Path, last: Parsed, home: &Path, files: &[&Path]) -> (Vec<String>, Parsed) {
        let git = Git::new(Ok(git.to_path_buf()), last);
        let told = files
            .iter()
            .map(|file| match config(file, home, &[home], &[], &git) {
                Ok(records) => String::from_utf8_lossy(&records.unwrap_or_default()).into_owned(),
                Err(Unread::Failed(why)) => why,
                Err(_) => "not read".into(),
            });
        (told.collect(), git.parsed())
    }

    #[test]
    fn a_config_file_whose_bytes_did_not_change_is_not_given_to_git_again() {
        let dir = Scratch::new("git-cache-same");
        let git = stand_in(&dir, "git", "");
        let (one, two) = (dir.join("one.config"), dir.join("two.config"));
        std::fs::write(&one, "[core]\n hooksPath = hooks\n").unwrap();
        std::fs::copy(&one, &two).unwrap();
        // Another file of the same bytes in the pass, and the next pass, take what Git parsed.
        let (first, parsed) = pass(&git, Parsed::default(), &dir, &[&one, &two]);
        assert_eq!(first, ["core.hookspath\nhooks\0"; 2]);
        assert_eq!(starts(&git), 1);
        let (second, _) = pass(&git, parsed, &dir, &[&one, &two]);
        assert_eq!(second, first);
        assert_eq!(starts(&git), 1);
    }

    #[test]
    fn a_config_file_edited_in_place_is_parsed_again_though_its_size_and_times_are_the_same() {
        let dir = Scratch::new("git-cache-edited");
        let git = stand_in(&dir, "git", "");
        let file = dir.join("config");
        std::fs::write(&file, "[core]\n hooksPath = first\n").unwrap();
        let before = std::fs::metadata(&file).unwrap();
        let (_, parsed) = pass(&git, Parsed::default(), &dir, &[&file]);
        std::fs::write(&file, "[core]\n hooksPath = other\n").unwrap();
        let times = std::fs::FileTimes::new()
            .set_accessed(before.accessed().unwrap())
            .set_modified(before.modified().unwrap());
        std::fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_times(times)
            .unwrap();
        let after = std::fs::metadata(&file).unwrap();
        assert_eq!(after.len(), before.len());
        assert_eq!(after.modified().unwrap(), before.modified().unwrap());
        let (second, _) = pass(&git, parsed, &dir, &[&file]);
        assert_eq!(second, ["core.hookspath\nother\0"]);
        assert_eq!(starts(&git), 2);
    }

    #[test]
    fn a_parse_that_failed_is_tried_again_at_the_next_pass() {
        let dir = Scratch::new("git-cache-failed");
        let failed = dir.join("failed");
        let fail_first = format!("[ -e '{0}' ] || {{ : > '{0}'; exit 1; }}", failed.display());
        let git = stand_in(&dir, "git", &fail_first);
        let file = dir.join("config");
        std::fs::write(&file, "[core]\n hooksPath = hooks\n").unwrap();
        let (first, parsed) = pass(&git, Parsed::default(), &dir, &[&file]);
        assert_eq!(first, [UNPARSED]);
        let (second, _) = pass(&git, parsed, &dir, &[&file]);
        assert_eq!(second, ["core.hookspath\nhooks\0"]);
        assert_eq!(starts(&git), 2);
    }

    #[test]
    fn the_cache_keeps_only_the_files_of_the_last_pass() {
        let dir = Scratch::new("git-cache-last");
        let git = stand_in(&dir, "git", "");
        let (kept, dropped) = (dir.join("kept.config"), dir.join("dropped.config"));
        std::fs::write(&kept, "[core]\n hooksPath = kept\n").unwrap();
        std::fs::write(&dropped, "[core]\n hooksPath = dropped\n").unwrap();
        let (_, parsed) = pass(&git, Parsed::default(), &dir, &[&kept, &dropped]);
        let (_, parsed) = pass(&git, parsed, &dir, &[&kept]);
        assert_eq!(starts(&git), 2);
        // A file the pass before did not meet is given to Git again; one it met is not.
        let (_, _) = pass(&git, parsed, &dir, &[&kept, &dropped]);
        assert_eq!(starts(&git), 3);
    }

    #[test]
    fn what_one_git_parsed_is_not_taken_for_another_git_s() {
        let dir = Scratch::new("git-cache-other-git");
        let (one, other) = (stand_in(&dir, "one", ""), stand_in(&dir, "other", ""));
        let file = dir.join("config");
        std::fs::write(&file, "[core]\n hooksPath = hooks\n").unwrap();
        let (_, parsed) = pass(&one, Parsed::default(), &dir, &[&file]);
        let (_, _) = pass(&other, parsed, &dir, &[&file]);
        assert_eq!((starts(&one), starts(&other)), (1, 1));
    }

    #[test]
    fn a_git_replaced_at_its_path_is_not_taken_for_the_one_that_parsed() {
        let dir = Scratch::new("git-cache-replaced");
        let git = stand_in(&dir, "git", "");
        let file = dir.join("config");
        std::fs::write(&file, "[core]\n hooksPath = hooks\n").unwrap();
        let (_, parsed) = pass(&git, Parsed::default(), &dir, &[&file]);
        // The same file, rewritten in place: a program that fails every parse.
        stand_in(&dir, "git", "exit 1");
        let (second, _) = pass(&git, parsed, &dir, &[&file]);
        assert_eq!(second, [UNPARSED]);
        assert_eq!(starts(&git), 2);
    }

    #[test]
    fn a_git_that_lost_its_execute_permission_is_not_taken_for_the_one_that_parsed() {
        let dir = Scratch::new("git-cache-not-executable");
        let git = stand_in(&dir, "git", "");
        let file = dir.join("config");
        std::fs::write(&file, "[core]\n hooksPath = hooks\n").unwrap();
        let (_, parsed) = pass(&git, Parsed::default(), &dir, &[&file]);
        std::fs::set_permissions(&git, std::fs::Permissions::from_mode(0o644)).unwrap();
        let (second, _) = pass(&git, parsed, &dir, &[&file]);
        assert_eq!(second, ["Git could not be run"]);
        assert_eq!(starts(&git), 1);
    }

    #[test]
    fn an_output_of_git_cut_short_is_a_failed_parse_and_is_never_kept() {
        let dir = Scratch::new("git-cache-cut-short");
        // A listing whose last record has no NUL, from a Git that exits with zero.
        let git = stand_in(&dir, "git", "printf 'core.hookspath\\nhooks'; exit 0");
        let file = dir.join("config");
        std::fs::write(&file, "[core]\n hooksPath = hooks\n").unwrap();
        let (first, parsed) = pass(&git, Parsed::default(), &dir, &[&file]);
        assert_eq!(first, [UNPARSED]);
        let (second, _) = pass(&git, parsed, &dir, &[&file]);
        assert_eq!(second, [UNPARSED]);
        assert_eq!(starts(&git), 2);
    }

    /// The folder a resolution told, with its reason when unknown.
    fn told(folder: &Folder) -> String {
        match folder {
            Folder::Default => "default".into(),
            Folder::Configured { worktree, receive } => {
                format!("{} and {}", worktree.display(), receive.display())
            }
            Folder::Unknown(Unread::Failed(why)) => why.clone(),
            Folder::Unknown(Unread::Guarded(at)) => format!("guarded: {}", at.display()),
            Folder::Unknown(Unread::GitFile) => ".git is a file".into(),
        }
    }

    #[test]
    fn the_hooks_folder_found_with_the_cache_is_the_one_found_without_it() {
        let dir = Scratch::new("git-cache-same-folder");
        // Made real, so that the folders a resolution names are told as given.
        let dir = dir.canonicalize().unwrap();
        let (home, system) = (dir.join("home"), dir.join("system"));
        let put = |path: PathBuf, text: &str| {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        put(home.join(".gitconfig"), "[include]\n path = extra.config\n");
        put(home.join("extra.config"), "[user]\n name = Example\n");
        let checkouts = ["named", "include-if", "broken", "worktree", "none"].map(|c| home.join(c));
        put(
            checkouts[0].join(".git/config"),
            "[core]\n hooksPath = hooks\n",
        );
        put(
            checkouts[1].join(".git/config"),
            "[includeIf \"gitdir:~/\"]\n path = ../hooks.config\n",
        );
        put(
            checkouts[1].join(".git/hooks.config"),
            "[core]\n hooksPath = elsewhere\n",
        );
        put(checkouts[2].join(".git/config"), "[core\n");
        put(
            checkouts[3].join(".git/config"),
            "[core]\n repositoryformatversion = 1\n[extensions]\n worktreeConfig = true\n",
        );
        put(
            checkouts[3].join(".git/config.worktree"),
            "[core]\n hooksPath = /dev/null\n",
        );
        std::fs::create_dir_all(&checkouts[4]).unwrap();
        let homes = [home.as_path()];
        let resolve = |last: Parsed| {
            let config = Config::new(&home, &system, &homes, last);
            let folders = checkouts
                .each_ref()
                .map(|c| told(&config.folder(c, &home, &homes, &[])));
            (folders, config.parsed())
        };
        let (without, parsed) = resolve(Parsed::default());
        assert_eq!(
            without[0],
            format!("{0}/hooks and {0}/.git/hooks", checkouts[0].display())
        );
        assert_eq!(without[2], UNPARSED);
        assert_eq!(without[3], "default");
        assert!(!parsed.records.is_empty());
        let (with, _) = resolve(parsed);
        assert_eq!(with, without);
    }

    #[test]
    fn git_in_a_folder_macos_asks_permission_for_is_not_run() {
        let home = Path::new("/Users/someone");
        let dir = home.join("Documents/Xcode.app/Contents/Developer");
        let why = git_in(Some(&dir), home, &[home]).unwrap_err();
        assert_eq!(
            why,
            "Git is in ~/Documents, which macOS asks permission for"
        );
    }

    #[test]
    fn a_git_configuration_file_that_is_a_pipe_a_device_or_over_the_cap_is_never_read_and_fails() {
        let dir = Scratch::new("git-config-refused");
        let git = stand_in(&dir, "git", "");
        let [pipe, zero, ..] = crate::open::tests::refusals(&dir);
        let over = dir.join("over");
        std::fs::File::create(&over)
            .unwrap()
            .set_len(CAP + 1)
            .unwrap();
        let (home, stand_in) = (dir.to_path_buf(), git.clone());
        let told = crate::open::tests::within(move || {
            pass(&stand_in, Parsed::default(), &home, &[&pipe, &zero, &over]).0
        });
        let refused = "a Git configuration file is not a regular file within the size cap of 1 MiB";
        assert_eq!(told.expect("the reading waited"), [refused; 3]);
        assert_eq!(starts(&git), 0);
    }

    #[test]
    fn a_git_that_never_answers_times_out_cleanly_and_is_not_restarted_in_the_same_pass() {
        use std::ffi::CString;
        use std::io::Read;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::OpenOptionsExt;

        let dir = Scratch::new("git-hung");
        let fifo = dir.join("child.fifo");
        let cpath = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: valid NUL-terminated path for mkfifo.
        assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);
        let mut reader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo)
            .unwrap();
        let keep_open = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&fifo)
            .unwrap();

        let git = stand_in(
            &dir,
            "git",
            &format!(
                "exec 3>'{}'; printf 'R' >&3; exec /bin/sleep 30",
                fifo.display()
            ),
        );

        // Let the real hanging stand-in set `runner.hung` on the first file, then verify the
        // second uncached file fails at once without starting Git again.
        let (one, two) = (dir.join("one.config"), dir.join("two.config"));
        std::fs::write(&one, "[core]\n hooksPath = a\n").unwrap();
        std::fs::write(&two, "[core]\n hooksPath = b\n").unwrap();
        // Use the normal Git deadline so the stand-in can signal readiness on a busy runner.
        let runner = Git::new(Ok(git.clone()), Parsed::default());
        let r1 = config(&one, &dir, &[&dir], &[], &runner);
        assert!(matches!(r1, Err(Unread::Failed(ref s)) if s.contains("did not answer")));
        assert_eq!(starts(&git), 1);

        // Verify the hanging git process exited via FIFO EOF without sending any signal.
        let end = std::time::Instant::now() + Duration::from_secs(3);
        let mut b = [0u8; 1];
        loop {
            match reader.read(&mut b) {
                Ok(1) => {
                    assert_eq!(b[0], b'R');
                    drop(keep_open);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(std::time::Instant::now() < end, "git never signalled ready");
                    std::thread::sleep(Duration::from_millis(10));
                }
                other => panic!("unexpected fifo read: {other:?}"),
            }
        }
        let mut buf = [0u8; 16];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(_) => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(std::time::Instant::now() < end, "hung git was not stopped");
                    std::thread::sleep(Duration::from_millis(10));
                }
                other => panic!("unexpected fifo read: {other:?}"),
            }
        }

        let r2 = config(&two, &dir, &[&dir], &[], &runner);
        assert!(matches!(r2, Err(Unread::Failed(ref s)) if s.contains("did not answer")));
        assert_eq!(starts(&git), 1);
    }

    #[test]
    fn when_xcode_select_does_not_answer_a_checkout_with_no_config_is_not_whole() {
        let dir = Scratch::new("git-xcode-select-no-answer");
        let dir = dir.canonicalize().unwrap();
        let (home, system) = (dir.join("home"), dir.join("system"));
        let checkout = home.join("repo");
        std::fs::create_dir_all(checkout.join(".git")).unwrap();
        std::fs::create_dir_all(&system).unwrap();

        let make_tool = |name: &str, body: &str| {
            let p = dir.join(name);
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p
        };

        // xcode-select times out -> Err(why) -> even with zero config files, folder() is Unknown.
        let hung_xs = make_tool("xs-hung", "exec /bin/sleep 5");
        let dev_err = developer_dir_from(&hung_xs, Duration::from_millis(200));
        assert!(dev_err.is_err());
        let cfg = Config::new_with(
            &home,
            &system,
            &[home.as_path()],
            Parsed::default(),
            dev_err,
        );
        let got = told(&cfg.folder(&checkout, &home, &[home.as_path()], &[]));
        assert!(
            got.contains("xcode-select") && got.contains("did not answer"),
            "{got}"
        );

        // Contrast: xcode-select answers non-zero (no developer folder) -> checkout with no
        // config files cleanly resolves to Default.
        let none_xs = make_tool("xs-none", "exit 2");
        let dev_none = developer_dir_from(&none_xs, Duration::from_secs(2));
        assert_eq!(dev_none, Ok(None));
        let cfg = Config::new_with(
            &home,
            &system,
            &[home.as_path()],
            Parsed::default(),
            dev_none,
        );
        assert_eq!(
            told(&cfg.folder(&checkout, &home, &[home.as_path()], &[])),
            "default"
        );
    }

    #[test]
    fn a_git_that_floods_output_or_leaves_a_child_holding_output_open_fails_cleanly() {
        let dir = Scratch::new("git-bounded-behaviors");
        // Flooding past CAP (1 MiB) stops at the cap.
        let flood = stand_in(
            &dir,
            "git-flood",
            &format!(
                "/usr/bin/head -c {} /dev/zero; exec /bin/sleep 5",
                CAP + 1024
            ),
        );
        let file = dir.join("config");
        std::fs::write(&file, "[core]\n hooksPath = hooks\n").unwrap();
        let (told_out, _) = pass(&flood, Parsed::default(), &dir, &[&file]);
        assert!(told_out[0].contains("exceeded the cap"), "{told_out:?}");

        // Exiting while a child still holds stdout open past the limit fails instead of
        // returning a partial parse.
        let holder = stand_in(&dir, "git-holder", "/bin/sleep 4 &");
        let runner = Git::with_limit(Ok(holder), Parsed::default(), Duration::from_secs(1));
        let res = config(&file, &dir, &[&dir], &[], &runner);
        match res {
            Err(Unread::Failed(why)) => {
                assert!(why.contains("output was still held open"), "{why}");
            }
            _ => panic!("expected held-open failure"),
        }
    }
}
