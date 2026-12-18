//! What the status answers first, for a person: is this Mac watched, and is it quiet. What
//! needs a look is findings only. What the program does not cover is apart from it, quiet and
//! aggregated: one item per cause, never one per machine or per file, in fixed words like
//! the rules' words. Both are derived from the latest readings in the store and nothing else.
//!
//! `cannot_judge`, `coverage` and `no_reader_for` stay as they were, for agents: this is the
//! same data told for a person.

use crate::contract::v1;
use crate::status::{self, Catalogue, Problems};
use crate::{autorun, findings, guarded, integrity, observed, servers, store, watched};
use rusqlite::{Connection, params};
use std::collections::{BTreeMap, BTreeSet};

pub use crate::store::{Latest, latest_coverage, this_machine};
pub(crate) use crate::store::{lacks_of, latest_all};
mod watched_kinds;
pub use watched_kinds::{kinds_read_by, watched_message};

/// What is watched on this Mac, in words a person knows: the kind of thing as the store
/// counts it, the words, and whether the watcher sees it within seconds. What runs by itself
/// in projects is one kind per trigger whose ways are read, from the table in `autorun`.
pub fn watched() -> Vec<(Count, &'static str, bool)> {
    let mut out = vec![
        (Count::Files(watched::AUTOSTART), "startup items", true),
        (Count::Files(watched::LOGIN_HOOK), LOGIN_HOOKS, true),
        (Count::Files(watched::PROFILE), "shell startup files", true),
        (Count::Files(watched::SSH), "SSH files", true),
        (Count::Files(watched::AUTH), LOGIN_MODULES, true),
        (Count::Files(watched::SUDO), SUDO_POLICY, true),
        (Count::Files(watched::HOOK), "git hooks in projects", true),
        (
            Count::Files(crate::targets::TARGET),
            "programs startup items run",
            false,
        ),
    ];
    out.extend(
        autorun::watched()
            .into_iter()
            .map(|(as_, what, _)| (Count::Files(as_), what, autorun::live(as_))),
    );
    out.extend(INSTALLED);
    out.push((Count::Dependencies, DEPENDENCIES, false));
    out
}

/// The kinds of watched files, each once, in the order of `watched`, with the coverage kinds of
/// the readings of each (`kinds_of`).
pub fn watched_files() -> Vec<(&'static str, Vec<String>)> {
    let mut out: Vec<(&'static str, Vec<String>)> = Vec::new();
    for (count, ..) in watched() {
        if let Count::Files(as_) = count
            && !out.iter().any(|k| k.0 == as_)
        {
            out.push((as_, kinds_of(as_)));
        }
    }
    out
}

/// The coverage kinds of the readings of files watched as `watched_as`: every kind of place
/// watched as it, the programs startup items run among them, and every row of the table of
/// autorun points read here whose findings are such. Every answer that says how completely a
/// kind of watched files was read goes over this one list.
pub fn kinds_of(watched_as: &str) -> Vec<String> {
    let mut kinds = autorun::kinds_of(watched_as);
    let places = watched::kinds().into_iter().filter(|k| k.0 == watched_as);
    kinds.extend(places.map(|k| k.1.to_string()));
    kinds
}

/// Scripts the login window runs at every login and logout, in the words for a person.
pub const LOGIN_HOOKS: &str = "login and logout hooks";
/// What decides how the owner logs in and how a password is checked, in the same words.
pub const LOGIN_MODULES: &str = "login and password modules";
/// What decides which programs may act as the administrator, in the same words.
pub const SUDO_POLICY: &str = "sudo policy files";

/// What the projects' lockfiles declare, matched against the known vulnerabilities at every
/// check.
pub const DEPENDENCIES: &str = "packages your projects depend on";

/// Installed software, as the integrity reader counts it.
const INSTALLED: [(Count, &str, bool); 4] = [
    (Count::Installed(integrity::BUNDLES), "applications", false),
    (
        Count::Installed(integrity::KEGS),
        "Homebrew packages",
        false,
    ),
    (Count::Installed(integrity::NPM), "npm packages", false),
    (
        Count::Installed(integrity::APP_SUPPORT),
        "app code kept outside the app",
        false,
    ),
];

/// What a watcher samples, in the same words as the other kinds.
pub const SAMPLED: &str = "running programs and their connections";

/// What the event level records, program starts and file events, in the same words: listed with
/// how `events` while it records them, counted over the last day, and not listed otherwise.
pub const EVENTS: &str = "events";

/// The rules that tell the owner about a change in a kind of watched thing, by its words as
/// `watched` and `SAMPLED` give them. Derived from the rules themselves: a rule speaks about a
/// kind when it fires on what a run reports for a change of that kind. None for words that
/// name no kind.
pub fn rules_about(what: &str) -> Vec<findings::Rule> {
    // What the matching of dependencies finds is a state, not a change: its rules say so by
    // their kind.
    if what == DEPENDENCIES {
        return findings::rules()
            .into_iter()
            .filter(|r| r.kind == findings::DEPENDENCY)
            .collect();
    }
    let places: Vec<&str> = if what == SAMPLED {
        // What a sample of running programs reports for a rule about the programs themselves;
        // a match of an indicator is not about one kind and is told apart.
        vec![crate::processes::DETACHED_INLINE]
    } else {
        match watched().into_iter().find(|(_, w, _)| *w == what) {
            Some((Count::Files(as_), _, _)) => vec![as_],
            Some((Count::Installed(kind), _, _)) => integrity::places(kind),
            Some((Count::Dependencies, _, _)) | None => Vec::new(),
        }
    };
    findings::rules()
        .into_iter()
        .filter(|r| {
            places.iter().any(|p| {
                ["new", "changed", "gone"].into_iter().any(|change| {
                    (r.fires)(&observed::Observed {
                        change,
                        place: p.to_string(),
                        file: String::new(),
                    })
                })
            })
        })
        .collect()
}

/// How a kind of watched thing is counted: live files of a kind of watched place, or live
/// installed things of a kind of the integrity reader.
#[derive(Clone, Copy)]
pub enum Count {
    Files(&'static str),
    Installed(&'static str),
    /// Packages the projects' lockfiles declare, from the lockfiles reader.
    Dependencies,
}

/// The state of this Mac, as `this_mac` gives it.
pub struct ThisMac {
    /// `watched`, `watched_in_part` or `not_checked`.
    pub state: &'static str,
    /// Whether a watcher runs on the store now and nothing in it has failed since it last
    /// succeeded: `failed` is empty.
    pub live: bool,
    /// When the latest full run finished.
    pub checked_at: Option<i64>,
    /// When the latest full run started: what freshness ages from, since no observation of the
    /// run precedes its start.
    pub checked_started_at: Option<i64>,
    /// When a watcher last read every watched place: a reading of the places one change touched does not move it.
    pub live_read_at: Option<i64>,
    /// What is watched, its count, and `live`, `hourly` or `sampled`.
    pub watched: Vec<(&'static str, i64, &'static str)>,
    /// What has failed in the watcher running now and not succeeded since.
    pub failed: Vec<crate::watcher::Failure>,
    /// The machine its readings are scoped to (`this_machine`); `None` before any.
    pub machine: Option<String>,
    /// Its name now, as the latest full check kept it (`store::held_mac`); `None` before one.
    pub name: Option<String>,
    /// When the latest sample of running programs was taken, and how many programs and
    /// connections it saw (`processes::last_sample`); `None` before any.
    pub sample: Option<(i64, i64, i64)>,
}

impl ThisMac {
    /// Its name for a person: the one the latest full check kept, else the name in its id.
    pub fn named(&self) -> Option<&str> {
        let id = self.machine.as_deref()?;
        let in_id = id.strip_prefix("machine:").unwrap_or(id);
        Some(self.name.as_deref().unwrap_or(in_id))
    }
}

impl ThisMac {
    /// Before any reading of this Mac.
    pub fn unchecked(live: bool) -> ThisMac {
        ThisMac {
            state: "not_checked",
            live,
            checked_at: None,
            checked_started_at: None,
            live_read_at: None,
            watched: Vec::new(),
            failed: Vec::new(),
            machine: None,
            name: None,
            sample: None,
        }
    }
}

/// Whether a reading is of this Mac's own places: the machine itself or a file on it.
fn on_this_mac(scope: &str, this: &str) -> bool {
    scope == this
        || scope
            .strip_prefix("file:")
            .and_then(|rest| rest.strip_prefix(this))
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Whether a scope is this Mac, `this`, a file on it or one of its checkouts.
pub(crate) fn on_this_mac_or_in(scope: &str, this: &str) -> bool {
    let checkout = scope
        .strip_prefix("checkout:")
        .and_then(|s| s.strip_prefix(this));
    on_this_mac(scope, this) || checkout.is_some_and(|rest| rest.starts_with('/'))
}

/// Whether a reading failed: one not full whose cause is `failed`, or that kept none, as the
/// schema says of a class it does not know (`status::class`). Every one is a fault.
pub(crate) fn failed(r: &Latest) -> bool {
    status::class(&r.completeness, r.reason.as_deref(), r.cause.as_deref()) == Some("failed")
}

/// A reading of a server file an earlier probe printed, which only the person can make again.
fn earlier_probe(r: &Latest) -> bool {
    r.reader == servers::READER && r.reason.as_deref() == Some(servers::OLDER_PROBE)
}

/// Is this Mac watched, and how: from the latest readings, `live` and when a watcher last
/// read. `not_checked` before any reading of this Mac; `watched_in_part` when a reading of its
/// own places failed or one read here before is not read now (`fault::lost`); else `watched`.
#[cfg(test)]
pub fn this_mac(conn: &Connection, latest: &[Latest], live: bool) -> rusqlite::Result<ThisMac> {
    let lost = crate::fault::lost(conn, latest)?;
    this_mac_with(conn, latest, &lost, None, live)
}

/// As `this_mac`, reusing already-computed `lost` (`fault::lost`) and `watched_files`
/// (`watched_as` counts by kind) when given.
pub(crate) fn this_mac_with(
    conn: &Connection,
    latest: &[Latest],
    lost: &[crate::fault::Lost],
    watched_files: Option<&BTreeMap<String, i64>>,
    live: bool,
) -> rusqlite::Result<ThisMac> {
    let this = this_machine(conn)?;
    let latest_check = store::latest_check(conn)?;
    let checked_at = latest_check.as_ref().and_then(|r| r.finished_at);
    let checked_started_at = latest_check.map(|r| r.started_at);
    let live_read_at = crate::watcher::last_read(conn)?;
    let sample = crate::processes::last_sample(conn)?;
    let Some(this) = this else {
        return Ok(ThisMac {
            checked_at,
            checked_started_at,
            live_read_at,
            sample,
            ..ThisMac::unchecked(live)
        });
    };
    let mine: Vec<&Latest> = latest
        .iter()
        .filter(|r| on_this_mac(&r.scope, &this))
        .collect();
    let state = if mine.iter().any(|r| failed(r)) || lost.iter().any(|l| !l.project) {
        "watched_in_part"
    } else {
        "watched"
    };
    let counts = |sql: &str, reader: &str| -> rusqlite::Result<BTreeMap<String, i64>> {
        conn.prepare(sql)?
            .query_map([reader], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect()
    };
    let owned_files;
    let files = match watched_files {
        Some(f) => f,
        None => {
            owned_files = counts(
                "SELECT object, COUNT(DISTINCT subject) FROM assertion
                 WHERE layer = 'live' AND reader = ?1 AND predicate = 'watched_as' GROUP BY object",
                watched::READER,
            )?;
            &owned_files
        }
    };
    let installed = counts(
        "SELECT kind, COUNT(DISTINCT subject) FROM assertion
         WHERE layer = 'live' AND reader = ?1 AND predicate = 'has_digest' GROUP BY kind",
        integrity::READER,
    )?;
    // Installed software is listed once it has been read here: a watcher alone, before any
    // full run, reads only the watched places, which every reading of this Mac reads.
    let installed_read = mine.iter().any(|r| r.reader == integrity::READER);
    // Packages of the projects on this Mac, once their lockfiles have been read.
    let in_checkout = format!("checkout:{this}/%");
    let dependencies: Option<i64> = if latest
        .iter()
        .any(|r| r.reader == crate::lockfiles::READER && r.scope.starts_with("checkout:"))
    {
        Some(conn.query_row(
            "SELECT COUNT(DISTINCT subject) FROM assertion
             WHERE layer = 'live' AND reader = ?1 AND predicate = 'part_of' AND scope LIKE ?2",
            params![crate::lockfiles::READER, in_checkout],
            |r| r.get(0),
        )?)
    } else {
        None
    };
    // A kind with nothing to watch on this Mac has no count and is left out.
    let mut watched: Vec<(&'static str, i64, &'static str)> = watched()
        .into_iter()
        .filter_map(|(count, what, fast)| {
            let n = match count {
                Count::Files(as_) => files.get(as_),
                Count::Installed(kind) if installed_read => installed.get(kind),
                Count::Installed(_) => return None,
                Count::Dependencies => dependencies.as_ref().filter(|n| **n > 0),
            };
            let how = if live && fast { "live" } else { "hourly" };
            Some((what, *n?, how))
        })
        .collect();
    // Running programs are sampled only while a watcher runs.
    if live && let Some((_, n, _)) = sample {
        watched.push((SAMPLED, n, "sampled"));
    }
    Ok(ThisMac {
        state,
        live,
        checked_at,
        checked_started_at,
        live_read_at,
        watched,
        failed: Vec::new(),
        machine: Some(this),
        // The id `this_machine` gave first is the one kept with this name.
        name: crate::store::held_mac(conn)?.map(|(_, name)| name),
        sample,
    })
}

/// Who can do something about a thing that is not covered: the owner, or nobody, because it
/// is a limit of this version or passes by itself. Its words say which.
pub const YOU: &str = "you";
pub const NOTHING: &str = "nothing";

/// The fixed words of one cause of what is not covered, for a person: plain words, what it
/// means for him, and whether he can do something about it. A title is given for one and
/// for many. In the words `{n}` is the count, `{what}` what it is in the catalogue's own words,
/// `{date}` a time, `{reasons}` why, in the program's words, and `{projects}` the projects it
/// speaks for (`Found::projects`). A name taken from the Mac never
/// enters the words: it is an example, given apart as data.
pub struct Cause {
    pub id: &'static str,
    pub who: &'static str,
    /// What kind of gap it is, as a reading's cause: a failure, a reading or a download that was
    /// tried and did not succeed; something this version has no reader for; or something its
    /// source does not give, such as a tool not installed. Apart from `who`: a failure the person
    /// can fix is still a failure.
    pub class: store::Cause,
    /// Where it is, unless the item says otherwise.
    pub scope: &'static str,
    /// What it is in a few words, for the report line.
    pub kind: &'static str,
    pub title: [&'static str; 2],
    pub meaning: &'static str,
    /// What it means when the count is none, where that is said otherwise.
    pub meaning_none: Option<NoneSaid>,
    pub advice: &'static str,
}

/// How "none" is said of a cause's count.
pub enum NoneSaid {
    /// Of places that are read wherever they are: only the words for none.
    Read(&'static str),
    /// Of what is in the projects a walk finds: none only when every project was looked into
    /// (`ways_gap`), and otherwise none of what was looked at; a count, none or more, is then
    /// followed by `unseen`, that the rest is not known and why.
    Walked {
        whole: &'static str,
        part: &'static str,
        /// Said after the count, none or more, while not every project was looked into.
        unseen: &'static str,
    },
}

pub const SERVERS_NOT_CHECKED: Cause = Cause {
    id: "servers-not-checked",
    who: YOU,
    class: store::Cause::Failed,
    scope: "servers",
    kind: "servers not checked last time",
    title: [
        "{n} of your servers was not checked last time.",
        "{n} of your servers were not checked last time.",
    ],
    meaning: "Servers are checked only when you run the server check yourself. The last one did not finish on these, or left a file an earlier version of the check wrote, so changes on them go unseen for now.",
    meaning_none: None,
    advice: "Run the server check again when it suits you.",
};

pub const SERVERS_NOT_OPENED: Cause = Cause {
    id: "servers-not-opened",
    who: YOU,
    class: store::Cause::Failed,
    scope: "servers",
    kind: "servers that could not be opened",
    title: [
        "{n} server could not be opened at the last server check.",
        "{n} servers could not be opened at the last server check.",
    ],
    meaning: "A server that refuses or does not answer cannot be checked; the reason is listed with each one.",
    meaning_none: None,
    advice: "If you still use them, check that you can log in to them yourself and run the server check again. If one is no longer yours, mark it as retired.",
};

pub const NOT_PERMITTED: Cause = Cause {
    id: "not-permitted",
    who: YOU,
    class: store::Cause::Failed,
    scope: "this_mac",
    kind: "files their permissions keep closed",
    title: [
        "{n} file could not be opened because of its permissions.",
        "{n} files could not be opened because of their permissions.",
    ],
    meaning: "Their permissions do not let this program open them, so a change in them goes unseen. Where they are and the reason are listed with them.",
    meaning_none: None,
    advice: "If they are yours, make them readable for your user account again; your agent can tell you how.",
};

pub const READING_FAILED: Cause = Cause {
    id: "could-not-read",
    who: NOTHING,
    class: store::Cause::Failed,
    scope: "this_mac",
    kind: "things that could not be read",
    title: [
        "{n} thing could not be read at the last check.",
        "{n} things could not be read at the last check.",
    ],
    meaning: "Changes in them go unseen until they can be read again. Where they are and the reason are listed with them.",
    meaning_none: None,
    advice: "Nothing to do for now: they are tried again at every check. If one stays, your agent can find out why.",
};

/// Files of another account whose permissions do not let this account open them, never read on
/// this Mac. One read here before is a reading that failed (`closed::cause`), among
/// `READING_FAILED`.
pub const OTHER_ACCOUNTS: Cause = Cause {
    id: "other-accounts-files",
    who: NOTHING,
    class: store::Cause::NotGiven,
    scope: "this_mac",
    kind: "files of other accounts closed to this account",
    title: [
        "{n} file of another account is closed to this account.",
        "{n} files of other accounts are closed to this account.",
    ],
    meaning: "Their permissions do not let this account open them, so what they hold was not judged. Where they are is listed with them.",
    meaning_none: None,
    advice: "Nothing to do: this account cannot change another account's file.",
};

pub const TAILNET_OFF: Cause = Cause {
    id: "tailnet-switched-off",
    who: NOTHING,
    class: store::Cause::NotGiven,
    scope: "servers",
    kind: "tailnet not looked at while Tailscale is switched off",
    title: [
        "Tailscale is switched off on this Mac, so your tailnet was not looked at since {date}.",
        "Tailscale is switched off on this Mac, so your tailnet was not looked at since {date}.",
    ],
    meaning: "Devices known from your tailnet on that date are kept as they were, but a new one, or one that is gone, is not seen until Tailscale is on again.",
    meaning_none: None,
    advice: "Nothing to do if you switched it off yourself. Your tailnet is looked at again at the first check after Tailscale connects.",
};

pub const TAILNET_NEEDS_YOU: Cause = Cause {
    id: "tailnet-not-connected",
    who: YOU,
    class: store::Cause::NotGiven,
    scope: "servers",
    kind: "tailnet waits for you in Tailscale",
    title: [
        "Tailscale on this Mac is not connected, so your tailnet was not looked at since {date}.",
        "Tailscale on this Mac is not connected, so your tailnet was not looked at since {date}.",
    ],
    meaning: "Why: {reasons}. Devices known from your tailnet on that date are kept as they were, but a new one, or one that is gone, is not seen until Tailscale connects.",
    meaning_none: None,
    advice: "Open Tailscale and do what it asks: log in, ask an admin of your tailnet to approve this Mac, or switch it to your own account.",
};

pub const GUARDED: Cause = Cause {
    id: "protected-folders",
    who: NOTHING,
    class: store::Cause::NotGiven,
    scope: "projects",
    kind: "what is in folders macOS protects",
    title: [
        "{what} inside a folder macOS protects are not checked.",
        "{what} inside {n} folders macOS protects are not checked.",
    ],
    meaning: "This version does not look inside them: macOS asks for your permission before a program may, and this version does not ask. If nothing of these is kept there, nothing is missed.",
    meaning_none: None,
    advice: "Nothing to do for now. What these folders hold was not judged on this Mac. Including them from the app comes in a later version.",
};

pub const NOT_UNDERSTOOD: Cause = Cause {
    id: "not-understood",
    who: NOTHING,
    class: store::Cause::NoReader,
    scope: "projects",
    kind: "files this version does not understand yet",
    title: [
        "Some files and packages are not understood by this version yet.",
        "Some files and packages are not understood by this version yet.",
    ],
    meaning: "They tell what your projects or servers depend on. A change in them is not noticed yet.",
    meaning_none: None,
    advice: "Nothing to do. What these files say was not judged on this Mac. Support for them comes in later versions.",
};

pub const OTHER_MANAGERS: Cause = Cause {
    id: "package-managers-not-read",
    who: NOTHING,
    class: store::Cause::NoReader,
    scope: "this_mac",
    kind: "software installed by package managers this version does not read",
    title: [
        "Software installed with a package manager this version does not read is not checked.",
        "Software installed with {n} package managers this version does not read is not checked.",
    ],
    meaning: "This version checks applications, what Homebrew installed in /opt/homebrew or /usr/local, and the npm packages installed globally in /opt/homebrew/lib/node_modules or /usr/local/lib/node_modules. It does not read what these installed, so a change in it goes unseen.",
    meaning_none: None,
    advice: "Nothing to do. What these installed is left out of the answer on this Mac.",
};

pub const TOOL_LOST: Cause = Cause {
    id: "read-before-not-found",
    who: NOTHING,
    class: store::Cause::NotGiven,
    scope: "this_mac",
    kind: "tools read before and not found now",
    title: [
        "{what} was read before and is not found now, so it was not looked at since {date}.",
        "{what} were read before and are not found now, so they were not looked at since {date}.",
    ],
    meaning: "An earlier check read it, and this version looks for it only where its installer puts it by default. The places it looked are listed with it. What was known from it is kept as it was and nothing of it is said to be gone, but a change in it is not seen.",
    meaning_none: None,
    advice: "Nothing to do if it is installed somewhere else on purpose: this version does not look there. It is read again at the first check that finds it at one of these places.",
};

pub const MANAGERS_ELSEWHERE: Cause = Cause {
    id: "package-managers-elsewhere-not-found",
    who: NOTHING,
    class: store::Cause::NoReader,
    scope: "this_mac",
    kind: "software of other package managers, and tools installed at other places",
    title: [
        "Software installed by a package manager other than Homebrew and npm is not checked.",
        "Software installed by a package manager other than Homebrew and npm is not checked.",
    ],
    meaning: "This version reads what Homebrew installed and the npm packages installed globally in /opt/homebrew/lib/node_modules or /usr/local/lib/node_modules. Software from any other package manager is not checked, and only the few managers this version looks for are named when found, so a manager not named may still be here. Homebrew, Tailscale and those few are looked for only where their installers put them by default, the same on every Mac, and one installed elsewhere is not found.",
    meaning_none: None,
    advice: "Nothing to do. This is a limit of this version.",
};

pub const PROJECT_AUTORUN: Cause = Cause {
    id: "project-autorun",
    who: NOTHING,
    class: store::Cause::NoReader,
    scope: "projects",
    kind: "ways a project runs code by itself that are not read",
    title: [
        "This version reads {read} of the {known} known ways a project can make code run by itself.",
        "This version reads {read} of the {known} known ways a project can make code run by itself.",
    ],
    meaning: "{n} of the others are present in your projects and are not read, so a change in them would go unseen.",
    meaning_none: Some(NoneSaid::Walked {
        whole: "None of the others is present in your projects now.",
        part: "None of the others is present in the projects that were looked at.",
        unseen: "Not every project was looked at, so the projects not looked at may hold some. Why: {reasons}.",
    }),
    advice: "Nothing to do. A change in these is left out of the answer for your projects; the page lists every way and whether it is read.",
};

pub const HOME_AUTORUN: Cause = Cause {
    id: "home-autorun",
    who: NOTHING,
    class: store::Cause::NoReader,
    scope: "this_mac",
    kind: "places in the home folder where a tool's settings run code by itself that are not read",
    title: [
        "This version reads {read} of the {known} known places where a developer tool's own settings can make code run by itself.",
        "This version reads {read} of the {known} known places where a developer tool's own settings can make code run by itself.",
    ],
    meaning: "{n} of the others are present on this Mac and are not read, so a change in them would go unseen.",
    meaning_none: Some(NoneSaid::Read(
        "None of the others is present on this Mac now.",
    )),
    advice: "Nothing to do. A change in these is left out of the answer on this Mac; the page lists every place and whether it is read.",
};

pub const THREATS_UNREAD: Cause = Cause {
    id: "vulnerability-list-not-downloaded",
    who: NOTHING,
    class: store::Cause::Failed,
    scope: "threats",
    kind: "vulnerability list not downloaded",
    title: [
        "The list of vulnerabilities attackers are using could not be downloaded since {date}.",
        "The list of vulnerabilities attackers are using could not be downloaded since {date}.",
    ],
    meaning: "Why: {reasons}. Until it is downloaded, a vulnerability attackers start using after that date is not announced. The download uses a proxy only when the environment names one; it does not read the macOS proxy settings.",
    meaning_none: None,
    advice: "Nothing to do if this Mac was offline: it is tried again at every check. If it stays while the Mac is online, ask your agent to look at why.",
};

pub const THREATS_FIXABLE: Cause = Cause {
    id: "vulnerability-list-not-downloaded-fixable",
    who: YOU,
    class: store::Cause::Failed,
    scope: "threats",
    kind: "vulnerability list blocked here",
    title: [
        "The list of vulnerabilities attackers are using could not be downloaded since {date}, for a cause on this Mac or its network.",
        "The list of vulnerabilities attackers are using could not be downloaded since {date}, for a cause on this Mac or its network.",
    ],
    meaning: "Why: {reasons}. Until it is downloaded, a vulnerability attackers start using after that date is not announced.",
    meaning_none: None,
    advice: "Fix what the reason names: free space on this Mac's disk, set its clock right, or give the proxy the password it asks for. If the clock is right and the network inspects encrypted traffic, ask whoever runs it to let this Mac reach www.cisa.gov over HTTPS.",
};

pub const VULNERABILITIES_UNKNOWN: Cause = Cause {
    id: "vulnerabilities-unknown",
    who: NOTHING,
    class: store::Cause::NoReader,
    scope: "projects",
    kind: "packages whose known vulnerabilities cannot be told",
    title: [
        "For {n} of the packages {projects} use, this version cannot tell whether a known vulnerability affects them.",
        "For {n} of the packages {projects} use, this version cannot tell whether a known vulnerability affects them.",
    ],
    meaning: "Why, with how many packages each: {reasons}.",
    meaning_none: None,
    advice: "Nothing to do. These packages are left out of the answer about known vulnerabilities.",
};

pub const VULNERABILITY_DATA_OLD: Cause = Cause {
    id: "vulnerability-data-old",
    who: NOTHING,
    class: store::Cause::Failed,
    scope: "threats",
    kind: "list of known vulnerabilities not current",
    title: [
        "The list of known vulnerabilities could not be updated since {date}.",
        "The list of known vulnerabilities could not be updated since {date}.",
    ],
    meaning: "Why: {reasons}. It is downloaded again at every check. Until it is, a vulnerability published after that date is not known here. The download uses a proxy only when the environment names one; it does not read the macOS proxy settings.",
    meaning_none: None,
    advice: "Nothing to do if this Mac was offline. If it stays while the Mac is online, ask your agent to look at why.",
};

pub const VULNERABILITY_DATA_FIXABLE: Cause = Cause {
    id: "vulnerability-data-not-updated-fixable",
    who: YOU,
    class: store::Cause::Failed,
    scope: "threats",
    kind: "known vulnerabilities blocked here",
    title: [
        "The list of known vulnerabilities could not be updated since {date}, for a cause on this Mac or its network.",
        "The list of known vulnerabilities could not be updated since {date}, for a cause on this Mac or its network.",
    ],
    meaning: "Why: {reasons}. It is downloaded again at every check. Until it is, a vulnerability published after that date is not known here.",
    meaning_none: None,
    advice: "Fix what the reason names: free space on this Mac's disk, set its clock right, or give the proxy the password it asks for. If the clock is right and the network inspects encrypted traffic, ask whoever runs it to let this Mac reach osv-vulnerabilities.storage.googleapis.com over HTTPS.",
};

pub const NOT_COMPARED: Cause = Cause {
    id: "vulnerabilities-not-compared",
    who: NOTHING,
    class: store::Cause::NoReader,
    scope: "threats",
    kind: "vulnerabilities not yet compared with installed software and servers",
    title: [
        "Known vulnerabilities are not yet compared with your installed software, your servers or projects of other kinds.",
        "Known vulnerabilities are not yet compared with your installed software, your servers or projects of other kinds.",
    ],
    meaning: "The packages your projects list in their crates.io, npm and PyPI lockfiles are compared. Applications, Homebrew packages, what your servers run, and projects in other languages are not yet, so this version does not tell you which vulnerabilities affect them.",
    meaning_none: None,
    advice: "Nothing to do. This comes in a later version.",
};

pub const EVENTS_OFF: Cause = Cause {
    id: "program-starts-not-seen",
    who: YOU,
    class: store::Cause::NotGiven,
    scope: "this_mac",
    kind: "events not seen",
    title: [
        "Events on this Mac are not seen.",
        "Events on this Mac are not seen.",
    ],
    meaning: "Seeing events as they happen, a program starting with its command line or a file created or renamed, needs the event level: Apple's eslogger, run as administrator. Without it, running programs are looked at only in samples while the watcher runs, and a program that starts and ends between two samples goes unseen.",
    meaning_none: None,
    advice: "If you want it, give /usr/bin/eslogger Full Disk Access in System Settings, Privacy & Security, and run the event level's install command once with your administrator password; your agent can prepare it. A recording stopped with immunity off starts again with immunity on.",
};

pub const EVENTS_REFUSED: Cause = Cause {
    id: "eslogger-refused",
    who: YOU,
    class: store::Cause::Failed,
    scope: "this_mac",
    kind: "eslogger refused Full Disk Access",
    title: [
        "Events are not seen: macOS refuses eslogger Full Disk Access.",
        "Events are not seen: macOS refuses eslogger Full Disk Access.",
    ],
    meaning: "The event level is installed, but macOS does not let Apple's eslogger run, so no event is recorded. What eslogger said is listed with it.",
    meaning_none: None,
    advice: "Open System Settings, Privacy & Security, Full Disk Access, and turn on eslogger. If it is not in the list, add /usr/bin/eslogger with the plus button and Command-Shift-G.",
};

pub const EVENTS_FAILING: Cause = Cause {
    id: "event-level-failing",
    who: YOU,
    class: store::Cause::Failed,
    scope: "this_mac",
    kind: "event level stopped with an error",
    title: [
        "Events are not seen: the event level stopped with an error.",
        "Events are not seen: the event level stopped with an error.",
    ],
    meaning: "The event level is installed, but it printed an error after the last event it wrote, so events are not being recorded. What it said is listed with it.",
    meaning_none: None,
    advice: "Ask your agent to look at what it said. Running the event level's install command again may help.",
};

pub const EVENTS_SILENT: Cause = Cause {
    id: "event-level-silent",
    who: YOU,
    class: store::Cause::Failed,
    scope: "this_mac",
    kind: "event level silent",
    title: [
        "Events are not seen: the event level has written nothing since {date}.",
        "Events are not seen: the event level has written nothing since {date}.",
    ],
    meaning: "It is installed, but its log has not been written to for longer than a Mac that is awake allows, so events are not being recorded.",
    meaning_none: None,
    advice: "If it stays, ask your agent to look at why. Running the event level's install command again may help.",
};

pub const FILES_NOT_COLLECTED: Cause = Cause {
    id: "file-events-not-seen",
    who: YOU,
    class: store::Cause::NotGiven,
    scope: "this_mac",
    kind: "files created and renamed not seen",
    title: [
        "Files created and renamed on this Mac are not seen.",
        "Files created and renamed on this Mac are not seen.",
    ],
    meaning: "The event level records program starts, but the collector installed here was set up by an earlier version or replaced since, so it does not record files created or renamed. The published rules that look for files appearing in places attackers use do not watch until it does.",
    meaning_none: None,
    advice: "Run the event level's install command again with your administrator password; it keeps the log and adds file events. Your agent can prepare it.",
};

pub const FILE_KINDS_NOT_COLLECTED: Cause = Cause {
    id: "file-event-kinds-not-seen",
    who: NOTHING,
    class: store::Cause::NotGiven,
    scope: "this_mac",
    kind: "some kinds of file event not seen",
    title: [
        "{n} kind of file event is not recorded on this Mac.",
        "{n} kinds of file event are not recorded on this Mac.",
    ],
    meaning: "Why: {reasons}. Rules that look for those kinds of file event do not watch here while they are not recorded.",
    meaning_none: None,
    advice: "Nothing to do if this macOS does not give them. If an earlier collector is installed here, running the event level's install command again adds them.",
};

pub const PERSISTENCE_NOT_READ: Cause = Cause {
    id: "persistence-not-read",
    who: NOTHING,
    class: store::Cause::NoReader,
    scope: "this_mac",
    kind: "places where something can be set to start by itself that are not read",
    title: [
        "Some places where something can be set to start by itself on this Mac are not checked.",
        "Some places where something can be set to start by itself on this Mac are not checked.",
    ],
    meaning: "Login items and background items, scheduled commands, the list of who may act as the administrator, and login scripts kept in the administrator's own settings open only with permissions this app does not ask for. Login scripts set in ByHost preferences, kept for one Mac, or in Managed Preferences, which a device management profile writes, are not read in this version. Jobs started with no file on disk, and the apps reopened at login, which change at every logout, have nothing to compare against. A change in any of them goes unseen.",
    meaning_none: None,
    advice: "Nothing to do. This is a limit of this version.",
};

pub const CLOSED_FILES_NOT_READ: Cause = Cause {
    id: "closed-files-not-read",
    who: NOTHING,
    class: store::Cause::NotGiven,
    scope: "this_mac",
    kind: "what a closed watched file says",
    title: [
        "What a watched file that only the administrator can open says is not checked.",
        "What a watched file that only the administrator can open says is not checked.",
    ],
    meaning: "On every Mac that is /etc/sudoers, the file that decides which programs may act as the administrator; a startup item closed the same way is another. A change to such a file is seen by its size, permissions, owner and time of change alone, which a program running as the administrator can put back. Files the sudo policy brings in from other folders cannot be known, so a change in them goes unseen.",
    meaning_none: None,
    advice: "Nothing to do. This is a limit of this version.",
};

pub const RUN_IN_TURN_NOT_READ: Cause = Cause {
    id: "run-in-turn-not-read",
    who: NOTHING,
    class: store::Cause::NoReader,
    scope: "this_mac",
    kind: "scripts that a file which starts by itself runs in turn",
    title: [
        "Scripts that a file which starts by itself runs in turn are not checked.",
        "Scripts that a file which starts by itself runs in turn are not checked.",
    ],
    meaning: "A Git hook, a file the terminal runs when it starts and a startup item are read. A script one of them calls or sources is not read in this version, so a change to that script goes unseen. The scripts Husky keeps for Git's hooks are the exception: they are read.",
    meaning_none: None,
    advice: "Nothing to do. This is a limit of this version.",
};

/// The autorun points not checked on the macOS this Mac runs: the item for a person of the
/// sentence `autorun::not_checked_said` adds to `cannot_judge`.
pub const NOT_CHECKED_ON_MACOS: Cause = Cause {
    id: "autorun-not-checked-on-this-macos",
    who: NOTHING,
    class: store::Cause::NoReader,
    scope: "this_mac",
    kind: "places where code can be set to run by itself not checked on this version of macOS",
    title: [
        "{n} place where code can be set to run by itself was not checked on this version of macOS.",
        "{n} places where code can be set to run by itself were not checked on this version of macOS.",
    ],
    meaning: "{reasons}. Apple moves and drops such places between versions, so one moved or dropped in this version may be read where it no longer is, or not read where it now is.",
    meaning_none: None,
    advice: "Nothing to do. This is a limit of this version.",
};

/// Every cause, in the order items are listed: what the owner can fix first.
pub const CAUSES: [&Cause; 31] = [
    &SERVERS_NOT_CHECKED,
    &SERVERS_NOT_OPENED,
    &crate::fault::NO_LONGER_READ,
    &NOT_PERMITTED,
    &READING_FAILED,
    &OTHER_ACCOUNTS,
    &EVENTS_OFF,
    &EVENTS_REFUSED,
    &EVENTS_FAILING,
    &EVENTS_SILENT,
    &FILES_NOT_COLLECTED,
    &FILE_KINDS_NOT_COLLECTED,
    &TAILNET_OFF,
    &TAILNET_NEEDS_YOU,
    &TOOL_LOST,
    &GUARDED,
    &NOT_UNDERSTOOD,
    &OTHER_MANAGERS,
    &MANAGERS_ELSEWHERE,
    &PROJECT_AUTORUN,
    &HOME_AUTORUN,
    &THREATS_UNREAD,
    &THREATS_FIXABLE,
    &VULNERABILITY_DATA_OLD,
    &VULNERABILITY_DATA_FIXABLE,
    &VULNERABILITIES_UNKNOWN,
    &NOT_CHECKED_ON_MACOS,
    // The limits of this version, `LIMITS`, last.
    &PERSISTENCE_NOT_READ,
    &CLOSED_FILES_NOT_READ,
    &RUN_IN_TURN_NOT_READ,
    &NOT_COMPARED,
];

/// Each sentence of `status::CANNOT_JUDGE`, told for a person, one for one: the builder who
/// closes a gap deletes the sentence and its line here, and the item goes with them.
pub const LIMITS: [(&str, &Cause); 5] = [
    (crate::status::PERSISTENCE_UNREAD, &PERSISTENCE_NOT_READ),
    (status::CLOSED_FILES_UNREAD, &CLOSED_FILES_NOT_READ),
    (status::RUN_IN_TURN_UNREAD, &RUN_IN_TURN_NOT_READ),
    (
        "no vulnerability is matched against installed software, servers' packages or ecosystems other than crates.io, npm and PyPI yet",
        &NOT_COMPARED,
    ),
    (status::OTHER_MANAGERS, &MANAGERS_ELSEWHERE),
];

/// The scopes of what is not covered.
pub const SCOPES: [&str; 4] = ["this_mac", "projects", "servers", "threats"];

/// One thing not covered: one per cause, never one per machine or per file.
pub struct Uncovered {
    pub scope: &'static str,
    pub cause: &'static Cause,
    pub count: usize,
    /// When it is counted from: for servers not checked, the earliest of the latest visits of
    /// the servers it counts; the first failed visit for servers that could not be opened; the
    /// last download of the list of vulnerabilities; else the latest reading that found it.
    pub since: Option<i64>,
    /// What sources said of it, such as why a download failed, as every output shows it: put
    /// together from pieces each cut on its own (`secrets::said`), so what one source said never
    /// takes the names beside it with it. Shown as it is, never cut again.
    pub value: Option<String>,
    pub examples: Vec<Example>,
    /// Why, clause by clause in the program's words, where the words say `{reasons}`.
    pub reasons: Vec<String>,
    /// What it is, each in a few words, where the words say `{what}`: a list that begins
    /// the sentence.
    pub what: Vec<&'static str>,
    /// For a cause about what is in projects, the walk that finds them was whole: "none" is
    /// said only then.
    pub read_whole: bool,
    /// The projects it speaks for, where the words say `{projects}`.
    pub projects: &'static str,
    /// True only where no reading of this Mac raised it: a limit of this version, the same on
    /// every Mac. Set at the one place that adds those, `LIMITS`, and where a reading found
    /// nothing of its kind here; everything else is of this Mac.
    pub every_mac: bool,
    /// Something Immunity Core has reason to expect met on this Mac now (`fault.rs`): set where
    /// readings are sorted; a failure of the core's own work, a cause of class `failed` that no
    /// reading holds, otherwise.
    pub fault: bool,
    /// The kinds of watched place it is about, each once (`kinds_of_reading`): what a row of
    /// what is watched is drawn as a fault by.
    pub kinds: Vec<&'static str>,
}

/// One thing a cause is about: its name as the Mac names it, and apart from it what its source
/// said of it, so that the name stays a name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Example {
    pub name: String,
    /// The source's words; `None` when it said nothing, never an empty text.
    pub reason: Option<String>,
}

impl Example {
    pub(crate) fn named(name: impl Into<String>) -> Example {
        Example {
            name: name.into(),
            reason: None,
        }
    }
}

impl Uncovered {
    pub(crate) fn new(cause: &'static Cause, count: usize) -> Uncovered {
        Uncovered {
            scope: cause.scope,
            cause,
            count,
            since: None,
            value: None,
            examples: Vec::new(),
            reasons: Vec::new(),
            what: Vec::new(),
            read_whole: true,
            projects: Found::All.projects(),
            every_mac: false,
            fault: cause.class == store::Cause::Failed,
            kinds: Vec::new(),
        }
    }

    fn fill(&self, words: &str) -> String {
        let date = self
            .since
            .map_or("the first check".to_string(), crate::figures::utc);
        let reasons = self.reasons.join("; ");
        let what = crate::figures::listed(&self.what);
        let mut chars = what.chars();
        let what: String = chars
            .next()
            .map(|c| c.to_uppercase().chain(chars).collect())
            .unwrap_or_default();
        numbers(words, self.cause)
            .replace("{n}", &self.count.to_string())
            .replace("{date}", &date)
            .replace("{reasons}", &reasons)
            .replace("{what}", &what)
            .replace("{projects}", self.projects)
    }

    pub fn title(&self) -> String {
        self.fill(self.cause.title[usize::from(self.count != 1)])
    }

    pub fn meaning(&self) -> String {
        match &self.cause.meaning_none {
            Some(NoneSaid::Read(none)) if self.count == 0 => self.fill(none),
            Some(NoneSaid::Walked {
                whole,
                part,
                unseen,
            }) => {
                let said = match (self.count, self.read_whole) {
                    (0, true) => whole,
                    (0, false) => part,
                    _ => self.cause.meaning,
                };
                match self.read_whole {
                    true => self.fill(said),
                    false => self.fill(&format!("{said} {unseen}")),
                }
            }
            _ => self.fill(self.cause.meaning),
        }
    }

    /// The examples given: the first `EXAMPLES`, or every one for a cause that names each.
    pub fn examples(&self) -> &[Example] {
        let n = if EVERY_EXAMPLE.contains(&self.cause.id) {
            self.examples.len()
        } else {
            EXAMPLES
        };
        &self.examples[..n.min(self.examples.len())]
    }
}

/// Words with the numbers of this build filled in: how many known ways a project runs code by
/// itself are read, and how many are known; for the home folder's item, its places.
fn numbers(words: &str, cause: &Cause) -> String {
    let (read, known) = autorun::counts(cause.id == HOME_AUTORUN.id);
    words
        .replace("{read}", &read.to_string())
        .replace("{known}", &known.to_string())
}

/// Where a reading's scope belongs, for a person.
fn scope_of(scope: &str, this: Option<&str>) -> &'static str {
    if this.is_some_and(|t| on_this_mac(scope, t)) {
        "this_mac"
    } else if scope.starts_with("checkout:") {
        "projects"
    } else {
        "servers"
    }
}

/// Whether a reading that failed did, in part or whole, because of permissions, which the owner
/// can change: a row of what it did not read that the system refused (`store::Unread::refused`).
/// A file of another account closed to this one is not, whether it failed or was not given: its
/// row keeps no number of the system's (`closed::of_another`).
fn not_permitted(r: &Latest) -> bool {
    r.unread.iter().any(store::Unread::refused)
}

/// Whether a reading that failed did, in part or whole, for another reason: a row that failed
/// and that the system did not refuse for want of permission, or no row that failed at all, as
/// of a reading that kept none, which is never taken as calm. A reading with both is told twice.
fn failed_otherwise(r: &Latest) -> bool {
    let failed = |u: &&store::Unread| u.cause == store::Cause::Failed.literal();
    let mut rows = r.unread.iter().filter(failed).peekable();
    rows.peek().is_none() || rows.any(|u| !u.refused())
}

/// The first of `SCOPES` among some readings' scopes.
fn first_scope<'a>(scopes: impl Iterator<Item = &'a str>, this: Option<&str>) -> &'static str {
    let found: BTreeSet<&str> = scopes.map(|s| scope_of(s, this)).collect();
    SCOPES
        .into_iter()
        .find(|s| found.contains(s))
        .unwrap_or("this_mac")
}

/// A place, with what its source said of it apart: nothing when it said nothing.
fn with_reason(place: String, reason: Option<&str>) -> Example {
    Example {
        name: place,
        reason: reason.filter(|r| !r.is_empty()).map(str::to_string),
    }
}

/// What the program does not cover, one item per cause, in the order of `CAUSES`: what the
/// owner can fix first. `level` is the event level as the answer serves it (`events::served`).
/// The threat data is judged at this moment (`not_covered_at`), for the tests: an answer judges
/// it at the time it gives as its own.
#[cfg(test)]
pub fn not_covered(
    conn: &Connection,
    latest: &[Latest],
    p: &Problems,
    catalogue: Option<&Catalogue>,
    level: Option<&crate::events::Level>,
) -> rusqlite::Result<Vec<Uncovered>> {
    not_covered_at(
        conn,
        latest,
        p,
        catalogue,
        level,
        crate::figures::now_secs(),
    )
}

/// Preloaded inputs for `not_covered_at_with` so a status or run closing computes each once.
#[derive(Default)]
pub(crate) struct NotCoveredCache<'a> {
    pub lost: Option<&'a [crate::fault::Lost]>,
    pub lacks: Option<&'a [(String, String, Option<String>)]>,
    pub vulnerabilities: Option<&'a crate::vulnerabilities::Totals>,
    pub has_finished: Option<bool>,
}

/// The same, with the catalogue and the vulnerability data judged current or not at `now`, the
/// time the answer gives as its own, as the answers resting on them are.
#[cfg(test)]
pub fn not_covered_at(
    conn: &Connection,
    latest: &[Latest],
    p: &Problems,
    catalogue: Option<&Catalogue>,
    level: Option<&crate::events::Level>,
    now: i64,
) -> rusqlite::Result<Vec<Uncovered>> {
    not_covered_at_with(
        conn,
        latest,
        p,
        catalogue,
        level,
        now,
        NotCoveredCache::default(),
    )
}

pub(crate) fn not_covered_at_with(
    conn: &Connection,
    latest: &[Latest],
    p: &Problems,
    catalogue: Option<&Catalogue>,
    level: Option<&crate::events::Level>,
    now: i64,
    cache: NotCoveredCache<'_>,
) -> rusqlite::Result<Vec<Uncovered>> {
    let mac = findings::This::of(conn, this_machine(conn)?)?;
    let this = mac.as_ref().map(|m| m.id.as_str());
    let place = |s: &str| findings::place(s, mac.as_ref());
    let mut out = Vec::new();

    // Servers: those whose latest visit did not finish, and apart, those it could not open,
    // each with its reason.
    let (unfinished, unopened): (Vec<_>, Vec<_>) = p
        .unreached
        .iter()
        .partition(|u| u.reason.as_deref() == Some(servers::NOT_COMPLETE));
    // A server whose file an earlier probe printed is not checked either: running the server
    // check again is what reads it.
    let mut not_checked: Vec<&str> = unfinished.iter().map(|u| u.scope.as_str()).collect();
    for r in latest.iter().filter(|r| earlier_probe(r)) {
        if !not_checked.contains(&r.scope.as_str()) {
            not_checked.push(&r.scope);
        }
    }
    if !not_checked.is_empty() {
        // Counted from the visits of the servers it counts: another server's visit since says
        // nothing of these. The visit is asked for by its kind, since a reading of another kind
        // may be left from an earlier file.
        let visited = latest.iter().filter(|r| {
            r.reader == servers::READER
                && r.kind == servers::VISIT
                && not_checked.contains(&r.scope.as_str())
        });
        out.push(Uncovered {
            since: visited.map(|r| r.at).min(),
            examples: not_checked
                .iter()
                .map(|s| Example::named(place(s)))
                .collect(),
            ..Uncovered::new(&SERVERS_NOT_CHECKED, not_checked.len())
        });
    }
    if !unopened.is_empty() {
        out.push(Uncovered {
            since: unopened.iter().map(|u| u.since).min(),
            examples: unopened
                .iter()
                .map(|u| with_reason(place(&u.scope), u.reason.as_deref()))
                .collect(),
            ..Uncovered::new(&SERVERS_NOT_OPENED, unopened.len())
        });
    }

    let owned_lost;
    let lost_items = match cache.lost {
        Some(l) => l,
        None => {
            owned_lost = crate::fault::lost(conn, latest)?;
            &owned_lost
        }
    };
    out.extend(crate::fault::item_of(conn, lost_items, this, place)?);

    let served = crate::events::served_readings(level, latest, this);
    // Readings that failed: those kept closed by permissions, which the owner can open, and
    // the rest. On a server that could not be opened they are implied by it and told there.
    let away: BTreeSet<&str> = p.unreached.iter().map(|u| u.scope.as_str()).collect();
    let failures: Vec<&Latest> = served
        .iter()
        .filter(|r| failed(r) && !earlier_probe(r))
        .filter(|r| !(r.reader == servers::READER && away.contains(r.scope.as_str())))
        .collect();
    let closed: Vec<&Latest> = failures
        .iter()
        .copied()
        .filter(|r| not_permitted(r))
        .collect();
    let other: Vec<&Latest> = failures
        .into_iter()
        .filter(|r| failed_otherwise(r))
        .collect();
    // Files of another account closed to this one and never read here: their source does not
    // give them, so the cause stored is `not_given`. One read here before failed, and is among
    // `other`, said with what could not be read (`closed::cause`).
    let theirs: Vec<&Latest> = latest
        .iter()
        .filter(|r| r.cause.as_deref() == Some(store::Cause::NotGiven.literal()))
        .filter(|r| crate::closed::of_another(r.reason.as_deref()))
        .collect();
    for (cause, list) in [
        (&NOT_PERMITTED, closed),
        (&READING_FAILED, other),
        (&OTHER_ACCOUNTS, theirs),
    ] {
        if list.is_empty() {
            continue;
        }
        let mut examples: Vec<Example> = Vec::new();
        for r in &list {
            let e = with_reason(place(&r.scope), r.reason.as_deref());
            if !examples.contains(&e) {
                examples.push(e);
            }
        }
        let of = list
            .iter()
            .map(|r| (r.reader.as_str(), r.kind.as_str(), r.scope.as_str()));
        let kinds = kinds_read_by(conn, of, this)?;
        out.push(Uncovered {
            scope: first_scope(list.iter().map(|r| r.scope.as_str()), this),
            since: list.iter().map(|r| r.at).max(),
            examples,
            kinds,
            ..Uncovered::new(cause, list.len())
        });
    }

    // The event level as served, each state with its own words; a failed reading of it is above.
    if let Some(l) = level {
        let cause = match l.state.as_str() {
            // Paused offers what not installed does: turning it on is the same install.
            crate::events::NOT_INSTALLED | crate::events::PAUSED => Some(&EVENTS_OFF),
            crate::events::REFUSED => Some(&EVENTS_REFUSED),
            crate::events::FAILING => Some(&EVENTS_FAILING),
            crate::events::SILENT => Some(&EVENTS_SILENT),
            _ => None,
        };
        if let Some(cause) = cause {
            out.push(Uncovered {
                // Silent since the last write; else since the reading that found it so.
                since: if l.state == crate::events::SILENT {
                    l.written
                } else {
                    Some(l.read_at)
                },
                // Read cut (`events::level`), as every reader of it reads it.
                value: l
                    .said
                    .as_ref()
                    .map(crate::secrets::Text::said)
                    .filter(|s| !s.is_empty()),
                ..Uncovered::new(cause, 1)
            });
        }
        // Recording program starts, not files: the rules for files do not watch. The collector
        // installed records less than this build reads, a fault while it stays so.
        if let Some(since) = l.files_not_collected() {
            out.push(Uncovered {
                since: Some(since),
                fault: true,
                ..Uncovered::new(&FILES_NOT_COLLECTED, 1)
            });
        }
        // File event kinds beyond `create` and `rename` not recorded here while the collector runs:
        // a limit, never a fault.
        let missing = l.kinds_not_collected();
        if !missing.is_empty() {
            let mut reasons: Vec<String> = Vec::new();
            for (_, why) in &missing {
                if !reasons.contains(why) {
                    reasons.push(why.clone());
                }
            }
            out.push(Uncovered {
                since: Some(l.read_at),
                examples: missing
                    .iter()
                    .map(|(kind, _)| Example::named(*kind))
                    .collect(),
                reasons,
                ..Uncovered::new(&FILE_KINDS_NOT_COLLECTED, missing.len())
            });
        }
    }

    // Tailscale that is not connected, as its latest reading left it, since the tailnet was
    // last read in full. A state not readable this time is a reading that failed, above.
    if let Some((r, t)) = latest
        .iter()
        .filter(|r| r.reader == crate::tailnet::READER)
        .find_map(|r| Some((r, crate::tailnet::told(r.reason.as_deref()?)?)))
        .filter(|(_, t)| !t.retry)
    {
        out.push(Uncovered {
            since: r.last_full,
            reasons: vec![t.reason.to_string()],
            ..Uncovered::new(
                if t.yours {
                    &TAILNET_NEEDS_YOU
                } else {
                    &TAILNET_OFF
                },
                1,
            )
        });
    }

    // Tools an earlier check read and this one did not find at the places it looks: one item,
    // since the oldest last full reading of them.
    let looked_for = |r: &&Latest| {
        (r.unread.iter())
            .filter(|u| u.how == crate::tools::LOOKED_FOR)
            .filter_map(|u| u.path.clone())
            .collect::<Vec<String>>()
    };
    let lost: Vec<&Latest> = latest
        .iter()
        .filter(|r| r.completeness == "none" && !looked_for(r).is_empty())
        .collect();
    if !lost.is_empty() {
        let mut what: Vec<&'static str> = Vec::new();
        for r in &lost {
            let name = match r.reader.as_str() {
                crate::brew::READER => crate::brew::NAME,
                crate::tailnet::READER => crate::tailnet::NAME,
                _ => continue,
            };
            if !what.contains(&name) {
                what.push(name);
            }
        }
        // The places each was looked for, whole: names from the Mac, given apart.
        let examples: Vec<Example> = (lost.iter())
            .flat_map(looked_for)
            .map(Example::named)
            .collect();
        let n = what.len();
        if n > 0 {
            out.push(Uncovered {
                since: lost.iter().filter_map(|r| r.last_full).min(),
                examples,
                what,
                ..Uncovered::new(&TOOL_LOST, n)
            });
        }
    }

    // Folders macOS protects, whichever reader did not look into them, and what each reader
    // looks at, in the order of `GUARDED_WHAT`.
    let mut folders = BTreeSet::new();
    let mut what = BTreeSet::new();
    let mut at = None;
    for r in latest.iter().filter(|r| r.kind == guarded::KIND) {
        let named = not_looked_into(r);
        if !named.is_empty() {
            what.insert(guarded_what(&r.reader));
        }
        folders.extend(named);
        at = at.max(Some(r.at));
    }
    if !folders.is_empty() {
        let what: Vec<&'static str> = what.into_iter().map(|i| GUARDED_WHAT[i].1).collect();
        out.push(Uncovered {
            since: at,
            examples: folders.iter().map(Example::named).collect(),
            scope: if what == ["projects"] {
                GUARDED.scope
            } else {
                "this_mac"
            },
            what,
            ..Uncovered::new(&GUARDED, folders.len())
        });
    }

    // What runs by itself in projects, against the table of every known way: how many this
    // version reads, and how many of the others the latest look at projects found here. Told
    // once projects were looked at.
    let all_lacks = match cache.lacks {
        Some(l) => l.to_vec(),
        None => lacks_of(conn, latest)?,
    };
    let (ways, lacks): (Vec<_>, Vec<_>) = all_lacks
        .into_iter()
        .partition(|(_, what, _)| what == autorun::OTHER_WAY);
    let (in_home, lacks): (Vec<_>, Vec<_>) = lacks
        .into_iter()
        .partition(|(_, what, _)| what == autorun::OTHER_HOME);
    // Package managers on this Mac are told in their own item, below.
    let (managers, lacks): (Vec<_>, Vec<_>) = lacks
        .into_iter()
        .partition(|(_, what, _)| what == crate::managers::NO_READER);
    let looked = latest.iter().any(|r| {
        r.reader == watched::READER
            && r.kind == autorun::OTHERS_KIND
            && this.is_some_and(|t| r.scope == t)
    });
    let mut project_autorun = None;
    if looked {
        let names: BTreeSet<&str> = ways.iter().filter_map(|(_, _, n)| n.as_deref()).collect();
        let gap = ways_gap(latest, this);
        project_autorun = Some(Uncovered {
            since: latest
                .iter()
                .filter(|r| r.kind == autorun::OTHERS_KIND)
                .map(|r| r.at)
                .max(),
            examples: way_examples(&names),
            // None of the ways not read is in a project here: what is left is the version's.
            every_mac: names.is_empty(),
            read_whole: gap.is_none(),
            reasons: gap.into_iter().collect(),
            ..Uncovered::new(&PROJECT_AUTORUN, names.len())
        });
    }

    // What this version does not understand otherwise, wherever it was found: one item, the
    // kinds counted once each.
    let kinds: BTreeSet<String> = lacks
        .iter()
        .map(|(_, what, name)| plain_lack(what, name.as_deref()))
        .collect();
    if !kinds.is_empty() {
        out.push(Uncovered {
            scope: first_scope(lacks.iter().map(|(s, _, _)| s.as_str()), this),
            examples: names_first(&kinds)
                .into_iter()
                .map(Example::named)
                .collect(),
            ..Uncovered::new(&NOT_UNDERSTOOD, kinds.len())
        });
    }
    // Package managers on this Mac that no reader reads, each named by its row.
    let names: Vec<String> = managers.into_iter().filter_map(|(_, _, n)| n).collect();
    if !names.is_empty() {
        out.push(Uncovered {
            count: names.len(),
            examples: names.into_iter().map(Example::named).collect(),
            ..Uncovered::new(&OTHER_MANAGERS, 0)
        });
    }
    out.extend(project_autorun);
    // The same for the places of the home folder, told once the home folder was looked at.
    let home_read = latest
        .iter()
        .filter(|r| {
            r.reader == watched::READER
                && r.kind == autorun::HOME_OTHERS_KIND
                && this.is_some_and(|t| r.scope == t)
        })
        .map(|r| r.at)
        .max();
    if home_read.is_some() {
        let names: BTreeSet<&str> = in_home
            .iter()
            .filter_map(|(_, _, n)| n.as_deref())
            .collect();
        out.push(Uncovered {
            since: home_read,
            examples: way_examples(&names),
            every_mac: names.is_empty(),
            ..Uncovered::new(&HOME_AUTORUN, names.len())
        });
    }

    // A download of the catalogue that failed, told with why in a person's words: the network's
    // doing, which the owner can take up, or what passes by itself. It is told only once the
    // catalogue read before is not current, or when it was never read, by the rule for a failed
    // download (`vulnerabilities::read_not_current`).
    if let Some(Catalogue::Failed { reason, last, .. }) = catalogue
        && crate::vulnerabilities::read_not_current(
            last.map(|(at, _)| at),
            now,
            crate::threats::CURRENT_FOR,
        )
        .is_some()
    {
        let why = crate::threats::why(reason);
        out.push(Uncovered {
            since: last.map(|(at, _)| at),
            value: Some(crate::secrets::said(reason)),
            reasons: vec![why.said.to_string()],
            ..Uncovered::new(
                if why.yours {
                    &THREATS_FIXABLE
                } else {
                    &THREATS_UNREAD
                },
                1,
            )
        });
    }
    // The vulnerability data answers rest on, after a run has read it, judged at the time of the
    // answer as the answers and the catalogue are: current or not, and why not, matched feed by
    // matched feed (`vulnerabilities::matched_feeds`): why its latest download failed, else why
    // what it holds is not current. A feed of an ecosystem not matched has its failure on the
    // line of downloads alone.
    let has_finished = match cache.has_finished {
        Some(b) => b,
        None => store::latest_finished(conn)?.is_some(),
    };
    if has_finished {
        let fresh = crate::vulnerabilities::matched_freshness(conn, now)?;
        let old: Vec<_> = fresh.iter().filter(|f| f.not_current.is_some()).collect();
        if !old.is_empty() {
            let since = old.iter().filter_map(|f| f.reading.map(|r| r.1)).min();
            let (mut reasons, mut failures, mut yours) = (Vec::new(), Vec::new(), false);
            for f in old {
                let Some(not_current) = f.not_current.as_deref() else {
                    continue;
                };
                let failed = crate::osv::last_failure(conn, f.feed.source)?;
                let ecosystem = f.feed.ecosystem;
                match failed {
                    Some(reason) => {
                        let why = crate::threats::why(&reason);
                        yours |= why.yours;
                        reasons.push(format!("{ecosystem}: {}", why.said));
                        failures.push(format!("{ecosystem}: {}", crate::secrets::said(&reason)));
                    }
                    None => reasons.push(format!("{ecosystem}: {not_current}")),
                }
            }
            out.push(Uncovered {
                since,
                reasons,
                value: (!failures.is_empty()).then(|| failures.join("; ")),
                ..Uncovered::new(
                    if yours {
                        &VULNERABILITY_DATA_FIXABLE
                    } else {
                        &VULNERABILITY_DATA_OLD
                    },
                    1,
                )
            });
        }
    }
    // Packages whose answer is "don't know", one count, with each reason and its count. The
    // data not being current is the item above, and here it is the reason for the packages
    // it leaves untold.
    let owned_totals;
    let t = match cache.vulnerabilities {
        Some(t) => t,
        None => {
            owned_totals = crate::vulnerabilities::totals(conn, now)?;
            &owned_totals
        }
    };
    if t.packages_unknown > 0 {
        out.push(Uncovered {
            reasons: t
                .packages_by_reason
                .iter()
                .map(|(code, n)| crate::vulnerabilities::reason_said(code, *n))
                .collect(),
            projects: Found::of(Some(&projects_found(latest, this))).0.projects(),
            ..Uncovered::new(&VULNERABILITIES_UNKNOWN, t.packages_unknown)
        });
    }
    // The autorun points not checked on the macOS this Mac runs, as `cannot_judge` says it.
    out.extend(not_checked_on_macos(autorun::MacOs::this_mac()));
    // One for each sentence of `CANNOT_JUDGE`: a test pins the pairing.
    out.extend(LIMITS.iter().map(|(_, cause)| Uncovered {
        every_mac: true,
        ..Uncovered::new(cause, 1)
    }));
    Ok(out)
}

/// The item of `NOT_CHECKED_ON_MACOS` on this version, whenever `cannot_judge` names its
/// sentence: the same rows counted.
fn not_checked_on_macos(macos: autorun::MacOs) -> Option<Uncovered> {
    autorun::not_checked_said(macos)?;
    let reason = match macos {
        autorun::MacOs::Major(v) => format!("This Mac runs macOS {v}, and no record says these were checked on it"),
        autorun::MacOs::NotKnown => "The version of macOS this Mac runs could not be read, so every place counts as not checked on it".to_string(),
    };
    Some(Uncovered {
        reasons: vec![reason],
        // While no row is checked on any version this holds on every Mac, as the limits of
        // this version do, and a person is not shown it as something about this Mac. Once a
        // row names a version, it depends on the macOS this Mac runs.
        every_mac: autorun::POINTS.iter().all(|p| p.checked_on.is_empty()),
        ..Uncovered::new(&NOT_CHECKED_ON_MACOS, autorun::not_checked_on(macos).len())
    })
}

/// Names of files first, `yarn.lock`, then what is said in words, so that a sentence that
/// gives them as examples reads as one.
fn names_first(kinds: &BTreeSet<String>) -> Vec<String> {
    let (named, said): (Vec<String>, Vec<String>) =
        kinds.iter().cloned().partition(|k| !k.contains(' '));
    named.into_iter().chain(said).collect()
}

/// What each reader that can meet a folder macOS protects looks at, as a person names it, in
/// the order the words list them. A reader not named here looks at files.
const GUARDED_WHAT: [(&[&str], &str); 7] = [
    (
        &[
            crate::checkouts::READER,
            crate::agent_folders::READER,
            crate::lockfiles::READER,
        ],
        "projects",
    ),
    (
        &[crate::ssh_config::READER, crate::known_hosts::READER],
        "ssh settings",
    ),
    (&[watched::READER], "watched files"),
    (&[crate::integrity::READER], "installed apps and packages"),
    (&[crate::processes::READER], "programs"),
    (&[crate::brew::READER, crate::tailnet::READER], "tools"),
    (&[], "files"),
];

/// The folders macOS protects that a reading of what a reader did not look into names, each by
/// its row (`guarded::gap`), as a person names them.
fn not_looked_into(r: &Latest) -> Vec<String> {
    (r.unread.iter())
        .filter(|u| u.how == guarded::HOW)
        .filter_map(|u| u.path.as_deref().map(plain_folder))
        .collect()
}

/// Why what is said of the ways present in projects is not whole, in the program's words;
/// `None` when it is. It rests on the reading of which ways each checkout holds, which carries a
/// reason exactly when it is not full: its walk failed or known projects were not looked into.
/// The reading of the ways not read is made from the same look and is whole when it is. Then it
/// rests on the walk that finds projects (`projects_gap`). The status and the page ask this
/// before they say none or zero of a way in projects.
pub fn ways_gap(latest: &[Latest], this: Option<&str>) -> Option<String> {
    latest
        .iter()
        .find(|r| r.kind == autorun::PRESENT_KIND)
        .and_then(|r| r.reason.clone())
        .or_else(|| projects_gap(latest, this))
}

/// Why not every place this version looks for projects in was looked into, in the program's
/// words; `None` when every one was (`projects_found`). Every "none" or zero said about what is
/// in projects, in the status, its text and the pages, rests on this. Folder names are not in
/// it: the status and the page name them apart.
pub fn projects_gap(latest: &[Latest], this: Option<&str>) -> Option<String> {
    projects_found(latest, this).why
}

/// The readings that find projects on a Mac, as reader and kind. Their latest reading of this
/// Mac speaks for every project, known or not: a project the walk did not reach is unknown for
/// that reason. Every project was found only when each of them was full (`covered::projects_gap`).
pub const PROJECTS_FOUND_BY: [(&str, &str); 2] = [
    (crate::checkouts::READER, crate::checkouts::KIND),
    (crate::agent_folders::READER, crate::agent_folders::KIND),
];

/// Whether every place this version looks for projects in was looked into at the latest check,
/// as the contract gives it: the latest reading of this Mac by each reader that finds projects
/// (`PROJECTS_FOUND_BY`) was full, and no reading named a folder macOS protects that it left
/// out. What this version does not look in by design (the walk's pruned folders) is a limit of the
/// version, not a gap here. A finder with no reading of this Mac has not looked here: every
/// check makes one of each, full when there is nothing to read. Each gap carries its reading's
/// cause, a folder macOS protects `not_given` as the status's item says it (`GUARDED`); the
/// worst one is the answer's, with its why. The folders are data, whole as in `examples_text`.
pub fn projects_found(latest: &[Latest], this: Option<&str>) -> v1::ProjectsFound {
    let mut gaps: Vec<(store::Cause, String)> = Vec::new();
    for (reader, kind) in PROJECTS_FOUND_BY {
        let r = latest
            .iter()
            .find(|r| r.reader == reader && r.kind == kind && this.is_some_and(|t| r.scope == t));
        if r.is_some_and(|r| r.completeness == "full") {
            continue;
        }
        // Projects are found by walking and by reading sessions: a gap that is not a place
        // left out is a failure. Sessions this version has no reader for are a place it does
        // not enter. The why is the core's words alone: a reading's reason holds names.
        let cause = r.and_then(|r| r.cause.as_deref());
        let only_given = r.is_some_and(|r| {
            !r.unread.is_empty() && r.unread.iter().all(|u| u.how == crate::checkouts::GIVEN)
        });
        let why = match cause {
            _ if only_given => crate::checkouts::ONLY_GIVEN.to_string(),
            Some("no_reader") => SESSIONS_NOT_READ.to_string(),
            _ => format!("the reading of {kind} was not full"),
        };
        let cause = match cause {
            Some("not_given" | "no_reader") => store::Cause::NotGiven,
            _ => store::Cause::Failed,
        };
        gaps.push((cause, why));
    }
    let folders = projects_not_looked_into(latest);
    if !folders.is_empty() {
        gaps.push((GUARDED.class, PROTECTED.to_string()));
    }
    let worst = gaps.into_iter().min_by_key(|(cause, _)| *cause);
    v1::ProjectsFound {
        all: worst.is_none(),
        cause: worst.as_ref().map_or(0, |(c, _)| {
            crate::contract::value_of::<v1::Cause>(c.literal())
        }),
        why: worst.map(|(_, why)| why),
        folders_text: folders.iter().map(|f| crate::escaped::whole(f)).collect(),
    }
}

/// Why, when the gap is a folder macOS protects: said by the folders' sentence in its place.
const PROTECTED: &str = "projects inside folders macOS protects were not looked into";
/// Why, when the reader of sessions met some it has no reader for: which agents' the status's
/// item for what this version does not understand names (`plain_lack`).
const SESSIONS_NOT_READ: &str = "some agent sessions here are not read by this version";

/// How `plain_folder` begins a disk's name. The name comes from the Mac: a sentence says
/// "other disks" in its place, and only the data holds it.
const DISK: &str = "the disk ";

/// What may be said of the projects as a whole, by `ProjectsFound` alone: of every project
/// in the places this version looks in, or only of those found there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Found {
    /// Every place this version looks in was looked into: what is said is whole, with its mark.
    All,
    /// Not all, as places the check was not given or does not enter: whole for the projects
    /// found, which the sentence names, with its mark.
    NotEntered,
    /// Not all, as a reading failed, or not known: no mark.
    LookedAt,
}

impl Found {
    /// Which case `p` is, and the one line of scope said under the answer when not all were
    /// found. A message without it, from an older core, is not known.
    pub fn of(p: Option<&v1::ProjectsFound>) -> (Found, Option<String>) {
        let Some(p) = p else {
            return (
                Found::LookedAt,
                Some("Whether every project was found is not known.".to_string()),
            );
        };
        let why = p.why.as_deref().unwrap_or("not known");
        match v1::Cause::try_from(p.cause) {
            _ if p.all => (Found::All, None),
            Ok(v1::Cause::NotGiven) => {
                // Every gap: the why, unless the folders' sentence says it, then the folders,
                // each disk said once as other disks.
                let mut said = Vec::new();
                if why != PROTECTED {
                    said.push(format!("{}.", crate::figures::capital(why)));
                }
                let mut folders: Vec<&str> = p
                    .folders_text
                    .iter()
                    .filter(|f| !f.starts_with(DISK))
                    .map(String::as_str)
                    .collect();
                if p.folders_text.iter().any(|f| f.starts_with(DISK)) {
                    folders.push("other disks");
                }
                if !folders.is_empty() {
                    said.push(format!(
                        "Projects in {} were not looked for.",
                        crate::figures::listed(&folders)
                    ));
                }
                (Found::NotEntered, Some(said.join(" ")))
            }
            _ => (
                Found::LookedAt,
                Some(format!(
                    "Not every folder could be looked into, so some projects may not have been found: {why}."
                )),
            ),
        }
    }

    /// The projects a statement about them as a whole speaks for.
    pub fn projects(self) -> &'static str {
        match self {
            Found::All => "your projects",
            Found::NotEntered => "the projects found",
            Found::LookedAt => "the projects that were looked at",
        }
    }
}

/// Whether a kind of watched thing is kept in projects: some place of it is in each checkout,
/// so what is said of it rests on the walk that finds them.
pub fn in_projects(count: Count) -> bool {
    match count {
        Count::Files(as_) => autorun::POINTS.iter().any(|p| {
            (p.read_here() || p.watched_place())
                && p.finds(as_)
                && matches!(p.scope, autorun::Scope::Checkout)
        }),
        Count::Dependencies => true,
        Count::Installed(_) => false,
    }
}

/// The folders macOS protects that the latest readings that find projects did not look into,
/// as a person names them, each once: a project kept there is not found.
pub fn projects_not_looked_into(latest: &[Latest]) -> Vec<String> {
    let folders: BTreeSet<String> = latest
        .iter()
        .filter(|r| r.kind == guarded::KIND && guarded_what(&r.reader) == 0)
        .flat_map(not_looked_into)
        .collect();
    folders.into_iter().collect()
}

/// Where a reader is in `GUARDED_WHAT`.
fn guarded_what(reader: &str) -> usize {
    GUARDED_WHAT
        .iter()
        .position(|(readers, _)| readers.contains(&reader))
        .unwrap_or(GUARDED_WHAT.len() - 1)
}

/// A folder macOS protects, by its path as ids name it, as a person names it.
fn plain_folder(rel: &str) -> String {
    match rel {
        "Library/Mobile Documents" => "iCloud Drive".to_string(),
        "Library/CloudStorage" => "cloud storage folders".to_string(),
        "Library/Containers" | "Library/Group Containers" => "other apps' folders".to_string(),
        _ => match rel.strip_prefix("/Volumes/") {
            Some(disk) => format!("{DISK}{disk}"),
            None => rel.to_string(),
        },
    }
}

/// Something this version has no reader for, as a person names it: by its own name where
/// the source gives one, such as `yarn.lock`, else in plain words.
fn plain_lack(what: &str, name: Option<&str>) -> String {
    use crate::{indicators, ssh_config};
    let plain = match what {
        indicators::NO_MATCHER | indicators::NOT_AGAINST => "some kinds of indicator in your list",
        servers::PACKAGE_MANAGER => return format!("{} packages", name.unwrap_or("other")),
        crate::lockfiles::LINKED => {
            return format!("{} that is a link", name.unwrap_or("a lockfile"));
        }
        crate::lockfiles::NOT_TOLD => {
            return format!(
                "entries of {} whose package cannot be told",
                name.unwrap_or("lockfiles")
            );
        }
        crate::agent_folders::OTHER_AGENT => {
            return format!("sessions of {}", name.unwrap_or("other coding agents"));
        }
        _ if name.is_some() => return name.unwrap_or_default().to_string(),
        watched::HOOKS_ELSEWHERE => "git hooks of projects kept as separate working folders",
        watched::OVER_CAP => "files too large to read",
        ssh_config::MATCH => "Match blocks in your SSH settings",
        ssh_config::INCLUDE_TOKENS | ssh_config::INCLUDE_USER => {
            "Include lines in your SSH settings"
        }
        servers::OTHER_MANAGER => "packages of other package managers on servers",
        servers::CONTAINER_CONTENTS => "software inside containers on servers",
        other => other,
    };
    plain.to_string()
}

/// The most examples given with one item.
pub const EXAMPLES: usize = 3;
/// The causes whose examples are each given, however many: the package managers not read, which
/// a person needs by name to know what is left out, the places a lost tool was looked for, and
/// the ways and places not read, which are counted by way and named by each of a way's names,
/// so a first three would leave a way out unsaid.
const EVERY_EXAMPLE: [&str; 5] = [
    crate::fault::NO_LONGER_READ.id,
    OTHER_MANAGERS.id,
    TOOL_LOST.id,
    PROJECT_AUTORUN.id,
    HOME_AUTORUN.id,
];

/// The examples of the ways or places not read: each name of each way, a name of its own, never
/// a way's names joined into one.
fn way_examples(ways: &BTreeSet<&str>) -> Vec<Example> {
    ways.iter()
        .flat_map(|w| autorun::names_of(w))
        .map(Example::named)
        .collect()
}

/// Every cause with its words, as the catalogue of `immunity rules` gives them. `{n}` stands for
/// the count, `{what}` for what it is, as a list, `{date}` for a time, `{reasons}` for why and
/// `{projects}` for the projects it speaks for.
pub fn causes() -> Vec<crate::contract::v1::CauseWords> {
    CAUSES
        .iter()
        .map(|c| crate::contract::v1::CauseWords {
            id: c.id.to_string(),
            who: c.who.to_string(),
            kind: c.kind.to_string(),
            title: numbers(c.title[1], c),
            meaning: c.meaning.to_string(),
            advice: c.advice.to_string(),
        })
        .collect()
}

/// What is not covered, for the report line, each by name: what the owner can fix, then
/// the limits of this version. What the program cannot judge here is part of every report.
pub fn clause(list: &[Uncovered]) -> Option<String> {
    let said: Vec<String> = [(YOU, "You can fix"), (NOTHING, "Limits of this version")]
        .into_iter()
        .filter_map(|(who, head)| {
            let kinds: Vec<&str> = list
                .iter()
                .filter(|u| u.cause.who == who)
                .map(|u| u.cause.kind)
                .collect();
            (!kinds.is_empty()).then(|| format!("{head}: {}.", kinds.join(", ")))
        })
        .collect();
    (!said.is_empty()).then(|| said.join(" "))
}

/// Formats a run id from `prefix` and `d` since the Unix epoch as `{prefix}{secs}-{nanos:09}`.
pub fn run_id_of(prefix: &str, d: std::time::Duration) -> String {
    format!("{prefix}{}-{:09}", d.as_secs(), d.subsec_nanos())
}

/// A run's timestamp in UTC seconds and its run id (`{prefix}{secs}-{nanos:09}`), both taken from
/// one reading of the system clock so they cannot straddle a second boundary.
pub fn stamped_run(prefix: &str) -> (i64, String) {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    (d.as_secs() as i64, run_id_of(prefix, d))
}

#[cfg(test)]
mod tests;
