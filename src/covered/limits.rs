//! The limits of this version: the causes of what is not covered that hold on every Mac, one
//! for each sentence of `status::CANNOT_JUDGE`.

use super::{Cause, NOTHING};
use crate::{status, store};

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

pub const CERTIFICATES_NOT_READ: Cause = Cause {
    id: "certificates-not-read",
    who: NOTHING,
    class: store::Cause::NoReader,
    scope: "this_mac",
    kind: "Apple's list and certificate contents",
    title: ["Some changes to the trusted certificates of this Mac are not told."; 2],
    meaning: "Apple's own list of trusted certificates and the certificates themselves are not read. A certificate replaced by another of the same name and settings is not seen, and neither is a setting made and removed between two checks.",
    meaning_none: None,
    advice: "Nothing to do. This is a limit of this version.",
};

pub const SHARING_NOT_READ: Cause = Cause {
    id: "sharing-not-read",
    who: NOTHING,
    class: store::Cause::NoReader,
    scope: "this_mac",
    kind: "other sharing settings",
    title: ["Some changes to how this Mac is shared over the network are not told."; 2],
    meaning: "Of the switches under Sharing in System Settings, Remote Login, Screen Sharing, Remote Management and Remote Apple Events are read. The others, such as File Sharing, are not. A switch turned on and off again between two checks is not seen, and neither is what a profile that manages this Mac sets.",
    meaning_none: None,
    advice: "Nothing to do. This is a limit of this version.",
};

pub const PROXIES_NOT_READ: Cause = Cause {
    id: "proxies-not-read",
    who: NOTHING,
    class: store::Cause::NoReader,
    scope: "this_mac",
    kind: "proxies set elsewhere than in the network settings",
    title: ["Some proxies this Mac's traffic can go through are not told."; 2],
    meaning: "The proxies in the network settings of this Mac are read. One that a program sets for itself is not, and one set and turned off again between two checks is not seen. A proxy is told as set whether or not this Mac uses the network service it is set on.",
    meaning_none: None,
    advice: "Nothing to do. This is a limit of this version.",
};

pub const ACCOUNTS_NOT_READ: Cause = Cause {
    id: "accounts-not-read",
    who: NOTHING,
    class: store::Cause::NoReader,
    scope: "this_mac",
    kind: "accounts this version does not tell about",
    title: [
        "Some changes to the accounts of this Mac are not told.",
        "Some changes to the accounts of this Mac are not told.",
    ],
    meaning: "An account whose name begins with an underscore, as macOS names the accounts it makes for its own services, is not told as new or gone. Network and mobile accounts are not read. An account hidden by a number under 500 or by the login window's own list of hidden accounts is not told as hidden, an account made and removed between two checks is not seen, and the guest account turned on by a profile that manages this Mac is not seen.",
    meaning_none: None,
    advice: "Nothing to do. This is a limit of this version.",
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
    meaning: "The packages your projects list in their crates.io, npm, PyPI and Go lockfiles are compared. Applications, Homebrew packages, what your servers run, and projects in other languages are not yet, so this version does not tell you which vulnerabilities affect them.",
    meaning_none: None,
    advice: "Nothing to do. This comes in a later version.",
};

pub const GO_BEYOND_GO_MOD: Cause = Cause {
    id: "go-beyond-go-mod",
    who: NOTHING,
    class: store::Cause::NoReader,
    scope: "threats",
    kind: "what a Go project is built with that its go.mod does not say",
    title: [
        "Go's own standard library and command are not compared with known vulnerabilities.",
        "Go's own standard library and command are not compared with known vulnerabilities.",
    ],
    meaning: "A Go project is compared by the modules its go.mod lists. Go's own version is not looked at, so a vulnerability of Go itself, in its standard library or its go command, is not judged. A go.mod with no go line, or one below go 1.17, does not list every module, and a go.work file, in the project or in a folder above it, chooses versions for several modules at once, so such a project is read in part. What a project keeps in its vendor folder is not checked against its go.mod. A vulnerability record that names a package in place of its module is compared only through another record of the same vulnerability that names the module.",
    meaning_none: None,
    advice: "Nothing to do. This is a limit of this version.",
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
    meaning: "This version does not read root's crontab, other accounts' crontabs or jobs scheduled with the at command. Login items and background items, the list of who may act as the administrator, and login scripts kept in the administrator's own settings open only with permissions this app does not ask for. Login scripts set in ByHost preferences, kept for one Mac, or in Managed Preferences, which a device management profile writes, are not read in this version. Jobs started with no file on disk, and the apps reopened at login, which change at every logout, have nothing to compare against. A change in any of them goes unseen.",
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

/// Each sentence of `status::CANNOT_JUDGE`, told for a person, one for one: the builder who
/// closes a gap deletes the sentence and its line here, and the item goes with them.
pub const LIMITS: [(&str, &Cause); 10] = [
    (crate::status::PERSISTENCE_UNREAD, &PERSISTENCE_NOT_READ),
    (status::CLOSED_FILES_UNREAD, &CLOSED_FILES_NOT_READ),
    (status::RUN_IN_TURN_UNREAD, &RUN_IN_TURN_NOT_READ),
    (
        "no vulnerability is matched against installed software, servers' packages or ecosystems other than crates.io, npm, PyPI and Go yet",
        &NOT_COMPARED,
    ),
    (status::GO_MOD_ONLY, &GO_BEYOND_GO_MOD),
    (status::OTHER_MANAGERS, &MANAGERS_ELSEWHERE),
    (status::ACCOUNTS_UNREAD, &ACCOUNTS_NOT_READ),
    (status::CERTIFICATES_UNREAD, &CERTIFICATES_NOT_READ),
    (status::SHARING_UNREAD, &SHARING_NOT_READ),
    (status::PROXIES_UNREAD, &PROXIES_NOT_READ),
];
