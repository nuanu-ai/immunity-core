//! Findings: one thing a rule found, kept until the owner answers it, with the program's own
//! words for it. A change in a watched place is no longer only "since the last reading": the
//! finding stays open through quiet runs until the owner says it is expected or that he has
//! seen it. Everything that needs a look is a finding, served
//! from here with the same three sentences, so the app, the page and an agent say the same.
//!
//! A rule is plain code: an id, the ATT&CK technique where one fits, how bad and how sure as
//! two values named after OCSF's levels, whether it finds an event or a state, its fixed
//! wording, and a function that says whether it fires on what a run saw. Its samples are in
//! the promise tests. The wording never holds text from a source: what the source says is
//! returned beside it, in fields of its own.
//!
//! What a finding rests on is kept by reference, as journal entries, never as content.

use crate::observed::Observed;
use crate::store::Via;
use crate::{accounts, autorun, indicators, integrity, proxies, sha256, watched};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::{Value, json};
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};

// The tables are defined in `store/schema.rs` (`FINDINGS`).

/// The levels of how bad, OCSF's `severity_id` names.
pub const SEVERITIES: [&str; 5] = ["informational", "low", "medium", "high", "critical"];
/// The levels of how sure that it is something bad, OCSF's `confidence_id` names.
pub const CONFIDENCES: [&str; 3] = ["low", "medium", "high"];

/// What every listing of findings says to an agent that reads it.
pub const ANSWERS_NOTE: &str = "Answer a finding only after the owner has agreed in this conversation, having been told what it is and what the options are. Pass --via agent and the reason the owner agreed to. The app shows every answer given this way.";

/// The longest a rule's short title may be, in characters: what a list of findings gives its
/// name (`Words::short`); a published rule's own title is cut to it where a list shows it.
pub const SHORT_MAX: usize = 44;

/// The three sentences for a person: what happened, when it is normal, what to do; and the
/// first of them in a few words, for a list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words {
    pub title: Cow<'static, str>,
    /// The title in a few words, at most `SHORT_MAX` characters, for a list.
    pub short: Cow<'static, str>,
    pub meaning: Cow<'static, str>,
    pub advice: Cow<'static, str>,
}

impl Words {
    pub const fn fixed(
        title: &'static str,
        short: &'static str,
        meaning: &'static str,
        advice: &'static str,
    ) -> Words {
        Words {
            title: Cow::Borrowed(title),
            short: Cow::Borrowed(short),
            meaning: Cow::Borrowed(meaning),
            advice: Cow::Borrowed(advice),
        }
    }
}

pub struct Rule {
    pub id: &'static str,
    /// What the rule is about, as the item's `kind`.
    pub kind: &'static str,
    /// The ATT&CK technique, v20.1, where one fits honestly.
    pub technique: Option<&'static str>,
    pub severity: &'static str,
    pub confidence: &'static str,
    /// `event`: it stays open until the owner answers. `state`: it clears itself when the
    /// condition is gone. Every rule of this pass finds an event.
    pub finds: &'static str,
    pub words: Words,
    pub fires: fn(&Observed) -> bool,
}

/// A file that appeared, changed or disappeared in a kind of place.
fn changed_in(o: &Observed, place: &str) -> bool {
    o.place == place && o.change != FIRST_READ
}

pub const FIRST_READ: &str = "first read";
/// What a run saw of something an earlier run read in full that is there and could not be
/// read: losing sight of it is a change (`baseline.rs`).
pub const NOT_READ: &str = "not read";

fn autostart() -> Rule {
    Rule {
        id: "watched.autostart",
        kind: watched::AUTOSTART,
        // Create or Modify System Process: its Launch Agent and Launch Daemon sub-techniques
        // are the two folders watched here.
        technique: Some("T1543"),
        severity: "medium",
        confidence: "low",
        finds: "event",
        words: Words::fixed(
            "A program set to start by itself on this Mac was added, changed or removed.",
            "Program set to start by itself changed",
            "Usual after you install, update or remove an app; unwanted programs do it too.",
            "If you did not just do that, check which app the file named here belongs to. If you cannot tell, ask your coding agent to look into it.",
        ),
        fires: |o| changed_in(o, watched::AUTOSTART),
    }
}

fn login_hook() -> Rule {
    Rule {
        id: "watched.login-hook",
        kind: watched::LOGIN_HOOK,
        // Boot or Logon Initialization Scripts: Login Hook.
        technique: Some("T1037.002"),
        // More than a launch agent: it runs as root at every login, and since Apple deprecated
        // hooks in favour of launchd, almost nothing sets one for a good reason. Only the hook
        // itself is compared, so the rest of the preferences file changing says nothing.
        severity: "high",
        confidence: "medium",
        finds: "event",
        words: Words::fixed(
            "A script that this Mac runs with full control every time someone logs in or out was added, changed or removed.",
            "Script run at every login changed",
            "Usual only if you or whoever manages this Mac set it up: apps rarely do this now, and unwanted programs use it to stay.",
            "If you do not know who set it up, do not log out or restart until you know where the script came from. Ask your coding agent to look into it.",
        ),
        fires: |o| changed_in(o, watched::LOGIN_HOOK),
    }
}

fn shell_profile() -> Rule {
    Rule {
        id: "watched.shell-profile",
        kind: watched::PROFILE,
        // Event Triggered Execution: Unix Shell Configuration Modification.
        technique: Some("T1546.004"),
        severity: "medium",
        confidence: "low",
        finds: "event",
        words: Words::fixed(
            "A file your terminal runs every time it starts was added, changed or removed.",
            "File your terminal runs at start changed",
            "Usual when you edited it or installed a developer tool, as many add a line here; a harmful line would run here too.",
            "If you just installed or set up a tool, check that the new lines are about it. If you cannot tell, ask your coding agent to read the whole file, as a line can be added anywhere.",
        ),
        fires: |o| changed_in(o, watched::PROFILE),
    }
}

fn ssh_access() -> Rule {
    Rule {
        id: "watched.ssh-access",
        kind: watched::SSH,
        // SSH Authorized Keys fits one of these files, not the client configuration: none is
        // given rather than one stretched over all of them.
        technique: None,
        severity: "high",
        confidence: "low",
        finds: "event",
        words: Words::fixed(
            "An SSH file that decides who can log in to this Mac, or how it connects to other machines, was added, changed or removed.",
            "SSH file that decides who logs in changed",
            "Usual when you just added a key, a server or a setting; otherwise it can let someone in or change where you connect.",
            "If you did not change it, do not connect to other computers until the file named here has been checked. Ask your coding agent to look into it.",
        ),
        fires: |o| changed_in(o, watched::SSH),
    }
}

fn authentication() -> Rule {
    Rule {
        id: "watched.authentication",
        kind: watched::AUTH,
        // Modify Authentication Process: its Pluggable Authentication Modules sub-technique is
        // one of the two places; Elastic's rule on authorization plugins names this technique
        // too.
        technique: Some("T1556"),
        // As the SSH files that decide who can log in. Updates of macOS rewrite some policies,
        // and turning on Touch ID for the terminal edits one, so how sure stays low.
        severity: "high",
        confidence: "low",
        finds: "event",
        words: Words::fixed(
            "A file that decides how you log in to this Mac, or how your password is checked, was added, changed or removed.",
            "File that decides how you log in changed",
            "Usual after a macOS update or turning on Touch ID in the terminal; it can also let someone in or record your password.",
            "If you did not just update macOS, set up Touch ID or install sign-in software, do not type your password yet. Ask your coding agent to look into the file named here first.",
        ),
        fires: |o| changed_in(o, watched::AUTH),
    }
}

fn sudo_policy() -> Rule {
    Rule {
        id: "watched.sudo-policy",
        kind: watched::SUDO,
        // Abuse Elevation Control Mechanism: Sudo and Sudo Caching, which names the sudoers file;
        // Elastic's rule on sudoers file activity is its published counterpart for the write.
        technique: Some("T1548.003"),
        // As the files that decide how you log in. Updates of macOS rewrite the policy, and
        // installers of developer tools add rules, so how sure stays low.
        severity: "high",
        confidence: "low",
        finds: "event",
        words: Words::fixed(
            "A file that decides which programs may act as the administrator of this Mac, and whether your password is asked first, was added, changed or removed.",
            "File that gives administrator rights changed",
            "Usual after a macOS update or installing a tool; otherwise it can let a program control this Mac without your password.",
            "If you did not just update macOS, install a tool or change this yourself, do not type your password in a terminal yet. Ask your coding agent to look into the file named here first.",
        ),
        fires: |o| changed_in(o, watched::SUDO),
    }
}

fn remote_access() -> Rule {
    Rule {
        id: "watched.remote-access",
        kind: watched::REMOTE,
        // Remote Services: its SSH and VNC sub-techniques are two of the four switches.
        technique: Some("T1021"),
        severity: "medium",
        confidence: "low",
        finds: "event",
        words: Words::fixed(
            "A way into this Mac over the network was turned on.",
            "Remote access turned on",
            "Usual if you or whoever manages this Mac turned it on; while on, this Mac accepts connections from other computers.",
            "Turn off the one named here in System Settings, under General, Sharing, unless you or whoever manages this Mac turned it on. If you cannot tell who did, ask your coding agent to look into it.",
        ),
        // An entry is there while its switch is on. One turned off leaves nothing to do, and a
        // place that cannot be read says nothing of its switches: the status tells it.
        fires: |o| o.place == watched::REMOTE && o.change == "new",
    }
}

/// The rule of a proxy turned on, whose finding names the proxy from what it rests on.
pub const PROXY_RULE: &str = "watched.proxy";

fn proxy() -> Rule {
    Rule {
        id: PROXY_RULE,
        kind: watched::PROXY,
        // Adversary-in-the-Middle.
        technique: Some("T1557"),
        severity: "medium",
        confidence: "low",
        finds: "event",
        words: Words::fixed(
            "A proxy for this Mac's web traffic was set in its network settings.",
            "Proxy set in the network settings",
            "Usual on a company network, or with a filter or web debugging tool you installed; otherwise something can read and change this Mac's web traffic.",
            "If you do not know the one named here, turn it off in System Settings, under Network, the service named here, Details, Proxies. If you cannot tell, ask your coding agent to look into it.",
        ),
        // An entry is one proxy that is on (`proxies.rs`): another server is another entry.
        fires: |o| o.place == watched::PROXY && o.change == "new",
    }
}

fn cron() -> Rule {
    Rule {
        id: "watched.cron",
        kind: watched::CRON,
        technique: Some("T1053.003"),
        severity: "medium",
        confidence: "low",
        finds: "event",
        words: Words::fixed(
            "A table of scheduled commands was added, changed or removed.",
            "Scheduled commands changed",
            "Usual when you or a tool you installed set something to run on a schedule; unwanted programs use it to keep running.",
            "Think whether you or a tool you installed just set something to run on a schedule. If not, or if you cannot tell, ask your coding agent to list the scheduled commands and check them.",
        ),
        fires: |o| changed_in(o, watched::CRON),
    }
}

fn trust() -> Rule {
    Rule {
        id: "watched.trust",
        kind: watched::TRUST,
        technique: Some("T1553.004"),
        severity: "medium",
        confidence: "low",
        finds: "event",
        words: Words::fixed(
            "The settings that decide which certificates this Mac trusts changed.",
            "Trusted certificates changed",
            "Usual when you, an administrator or a developer tool adds one; its holder can read and change your secure connections.",
            "If you did not just add a certificate, look for unfamiliar ones in the Keychain Access app. If you cannot tell, ask your coding agent or whoever manages this Mac to look into it.",
        ),
        fires: |o| changed_in(o, watched::TRUST),
    }
}

fn git_hook() -> Rule {
    Rule {
        id: "watched.git-hook",
        kind: watched::HOOK,
        // No technique names a script a project's version control runs by itself.
        technique: None,
        severity: "medium",
        confidence: "low",
        finds: "event",
        words: Words::fixed(
            "A script that git runs by itself in one of your projects was added, changed or removed.",
            "Script git runs by itself changed",
            "Usual when you just set up a tool that checks or formats the code; a harmful script would run by itself here too.",
            "If you did not set up such a tool, do not commit in that project until the script has been read. Ask your coding agent to look into it.",
        ),
        // A file of a project or of the home folder that a hook hands on to is told as a
        // project's other files are, its removal not told.
        fires: |o| {
            changed_in(o, watched::HOOK)
                || autorun::fires(&o.place, o.change, autorun::GIT_COMMAND.0)
                || autorun::fires(&o.place, o.change, autorun::GIT_COMMAND_HOME.0)
        },
    }
}

fn startup_target() -> Rule {
    Rule {
        id: crate::targets::RULE,
        kind: crate::targets::TARGET,
        // The levels of the item that names it: what it starts changed behind it. Persistence
        // through a launch agent or daemon, or a login hook, as the item's own technique.
        technique: Some("T1543"),
        severity: "medium",
        confidence: "low",
        finds: "event",
        words: Words::fixed(
            "A program that starts by itself on this Mac was replaced, while the item that starts it stayed the same.",
            "Program started by itself was replaced",
            "This can be an app that just updated itself; unwanted code is also slipped in this way, where nobody looks again.",
            "Unless you know that the app it belongs to just updated, do not restart this Mac until you know where the new program came from. Ask your coding agent to look into it.",
        ),
        // A change of what it holds or where its path leads, and losing sight of it. An update
        // by its publisher is never observed (`targets::by_publisher`); a program newly named
        // or no longer named is the item's own change, told by the item's rule.
        fires: |o| o.place == crate::targets::TARGET && matches!(o.change, "changed" | NOT_READ),
    }
}

/// The rule of the item that tells the places read for the first time in a check. It is
/// raised once for a check by `first_read`, never by one thing seen.
pub const FIRST_READ_RULE: &str = "watched.first-read";
/// What that item is about, as its `kind`.
const FIRST_READ_KIND: &str = "places read for the first time";
/// The prefix of the id of one check, `check:<machine>/<run id>`, which the item of places
/// read for the first time is about.
pub const CHECK: &str = "check:";

fn first_read_rule() -> Rule {
    Rule {
        id: FIRST_READ_RULE,
        kind: FIRST_READ_KIND,
        technique: None,
        severity: "informational",
        confidence: "low",
        finds: "event",
        words: Words::fixed(
            "Some places on this Mac were read for the first time, and what runs by itself in them was taken as their starting point.",
            "Places read for the first time",
            "Usual after a permission was fixed or a folder or project was first checked; earlier changes there were not seen.",
            "Look once through what runs by itself in the places named here, as only later changes will be shown. If something is unfamiliar, ask your coding agent to look into it.",
        ),
        fires: |_| false,
    }
}

/// Raises the item that tells the places this run read for the first time, by the journal
/// entries that name them, or adds them to the one that stands. Returns whether it opened one.
pub fn first_read(
    tx: &Transaction,
    run_id: &str,
    at: i64,
    machine: &str,
) -> rusqlite::Result<bool> {
    let any: bool = tx.query_row(
        "SELECT EXISTS (SELECT 1 FROM journal WHERE run_id = ?1 AND entry = 'place_first_read')",
        [run_id],
        |r| r.get(0),
    )?;
    if !any {
        return Ok(false);
    }
    // The item is about the check that read them: each check raises its own, whatever was
    // answered about an earlier one.
    let check = format!("{CHECK}{machine}/{run_id}");
    crate::store::put_entity(tx, &check)?;
    let (id, opened) = occur(tx, FIRST_READ_RULE, &check, FIRST_READ, run_id, at)?;
    tx.execute(
        "INSERT INTO finding_basis (finding, journal)
         SELECT ?1, seq FROM journal WHERE run_id = ?2 AND entry = 'place_first_read'",
        params![id, run_id],
    )?;
    Ok(opened)
}

/// The places the item of places read for the first time rests on, each by its id with how
/// many things it held, from its latest occurrence's entries.
fn first_read_basis(conn: &Connection, id: &str) -> rusqlite::Result<Vec<(String, String)>> {
    conn.prepare(
        "SELECT j.subject, j.new_value FROM finding_basis b JOIN journal j ON j.seq = b.journal
             WHERE b.finding = ?1 AND j.entry = 'place_first_read' ORDER BY j.seq",
    )?
    .query_map([id], |r| {
        Ok((
            r.get::<_, Option<String>>(0)?.unwrap_or_default(),
            r.get::<_, Option<String>>(1)?.unwrap_or_default(),
        ))
    })?
    .collect()
}

/// What the item of places read for the first time names: each place with how many things it
/// held.
fn first_read_places(read: &[(String, String)], this: Option<&This>) -> String {
    read.iter()
        .map(|(subject, n)| format!("{} ({n})", place(subject, this)))
        .collect::<Vec<_>>()
        .join("; ")
}

/// What the item of places read for the first time is about, in the program's words: the
/// places counted by kind, projects and the others, such as `2 projects and 1 other place`.
fn first_read_thing(read: &[(String, String)]) -> String {
    let projects = read
        .iter()
        .filter(|(subject, _)| subject.starts_with("checkout:"))
        .count() as i64;
    let others = read.len() as i64 - projects;
    let counted = crate::figures::counted;
    match (projects, others) {
        (0, n) => counted(n, "place", "places"),
        (p, 0) => counted(p, "project", "projects"),
        (p, n) => format!(
            "{} and {}",
            counted(p, "project", "projects"),
            counted(n, "other place", "other places")
        ),
    }
}

// ---- Integrity of what is installed: what the integrity reader saw change while the
// version stayed, see `integrity::observed`. ----

fn app_seal() -> Rule {
    Rule {
        id: "integrity.app-seal",
        kind: integrity::SEAL_BROKEN,
        // Compromise Host Software Binary: code added to software the owner runs.
        technique: Some("T1554"),
        severity: "high",
        confidence: "medium",
        finds: "event",
        words: Words::fixed(
            "An app's files were changed after its developer signed it, while its version stayed the same.",
            "App files changed after signing",
            "Some apps that update themselves cause this; it also happens when something adds code that runs when you open the app.",
            "If the app did not just update itself, do not open it, and reinstall it from its developer. If you cannot tell, ask your coding agent to look into it before you open the app.",
        ),
        fires: |o| o.place == integrity::SEAL_BROKEN,
    }
}

fn app_signer() -> Rule {
    Rule {
        id: "integrity.app-signer",
        kind: integrity::SIGNER_CHANGED,
        // The same act as above, covered by signing the app again.
        technique: Some("T1554"),
        severity: "high",
        confidence: "low",
        finds: "event",
        words: Words::fixed(
            "An app is now signed by someone other than before, while its version stayed the same.",
            "App now signed by someone else",
            "Usual for an app you build yourself; otherwise someone may have changed the app and signed it again to hide that.",
            "If you did not just build or reinstall this app, reinstall it from its developer. Then ask your coding agent to look for what else changed.",
        ),
        fires: |o| o.place == integrity::SIGNER_CHANGED,
    }
}

fn package_files() -> Rule {
    Rule {
        id: "integrity.package-files",
        kind: integrity::FILES_CHANGED,
        technique: Some("T1554"),
        severity: "high",
        confidence: "medium",
        finds: "event",
        words: Words::fixed(
            "Files of an installed command-line tool or package were changed in place, while its version stayed the same.",
            "Program files changed in place",
            "Usual only if you edited it yourself, as updates bring a new version; something may have added code to a tool you run.",
            "If you did not edit it yourself, reinstall that tool or package. Then ask your coding agent to look for what else changed.",
        ),
        fires: |o| o.place == integrity::FILES_CHANGED,
    }
}

fn app_code_outside() -> Rule {
    Rule {
        id: "integrity.app-code-outside",
        kind: integrity::CODE_OUTSIDE_CHANGED,
        technique: Some("T1554"),
        severity: "medium",
        confidence: "low",
        finds: "event",
        words: Words::fixed(
            "Code an app keeps in your Library folder, outside the app itself, changed while the app's version stayed the same.",
            "App code in your Library folder changed",
            "Often normal, as many apps update parts of themselves here; code added by something else can run inside the app too.",
            "If you just used or updated this app, it may have done this itself; if not, ask your coding agent to check. Do not delete the whole folder: it also holds the app's settings and data.",
        ),
        fires: |o| o.place == integrity::CODE_OUTSIDE_CHANGED,
    }
}

// ---- End of integrity of what is installed. ----

// ---- The accounts of this Mac: what the accounts reader saw change, see
// `accounts::observed`. ----

fn new_account() -> Rule {
    Rule {
        id: "accounts.new",
        kind: accounts::NEW,
        // Create Account: Local Account.
        technique: Some("T1136.001"),
        severity: "medium",
        confidence: "low",
        finds: "event",
        words: Words::fixed(
            "An account was added to this Mac.",
            "New account on this Mac",
            "Usual when someone you know added a person or an app added its own account; otherwise a stranger may be able to sign in.",
            "If nobody you know added it, remove the account named here in System Settings, under Users & Groups. If you cannot tell, ask your coding agent to look into it first.",
        ),
        fires: |o| o.place == accounts::NEW,
    }
}

fn hidden_account() -> Rule {
    Rule {
        id: "accounts.hidden",
        kind: accounts::HIDDEN_NOW,
        // Hide Artifacts: Hidden Users.
        technique: Some("T1564.002"),
        // Some management tools hide the accounts they use, and a person's own Mac seldom has
        // one: an account hidden there is rare enough to be told at once.
        severity: "high",
        confidence: "medium",
        finds: "event",
        words: Words::fixed(
            "An account on this Mac is now hidden from the login window, so it is not shown where people sign in.",
            "Account hidden from the login window",
            "Some tools for managing Macs hide the account they use; otherwise it can be a way to keep a sign-in out of your sight.",
            "If nobody you know hid it, find out who uses the account named here, and remove it if nobody does. If you cannot tell, ask your coding agent to look into it.",
        ),
        fires: |o| o.place == accounts::HIDDEN_NOW,
    }
}

fn new_administrator() -> Rule {
    Rule {
        id: "accounts.administrator",
        kind: accounts::ADMINISTRATOR_NEW,
        // Valid Accounts: Local Accounts, here given the administrator's rights.
        technique: Some("T1078.003"),
        // Told at once: on one person's Mac a new administrator almost never comes from
        // ordinary work, and taking the rights away is one step.
        severity: "high",
        confidence: "medium",
        finds: "event",
        words: Words::fixed(
            "An entry was added to the administrators' group of this Mac, which can change anything on it.",
            "New administrator on this Mac",
            "Usual when you or whoever manages this Mac just gave these rights; otherwise someone gave an account full control of it.",
            "If nobody you know did this, take the rights away from the account named here in System Settings, under Users & Groups. If it is not listed there, ask your coding agent to look into it.",
        ),
        fires: |o| o.place == accounts::ADMINISTRATOR_NEW,
    }
}

fn root_sign_in() -> Rule {
    Rule {
        id: "accounts.root",
        kind: accounts::ROOT_CHANGED,
        // Valid Accounts: Local Accounts, the one with full control.
        technique: Some("T1078.003"),
        // Told at once, as a new administrator is: root is off until someone turns it on.
        severity: "high",
        confidence: "medium",
        finds: "event",
        words: Words::fixed(
            "The settings that decide whether someone can sign in as root, the account with full control of this Mac, changed.",
            "Root account's sign-in settings changed",
            "Usual only if you or whoever manages this Mac just did it: few people need root, and it is off until turned on.",
            "If nobody you know did this, turn root off in the Directory Utility app, which comes with macOS. Then ask your coding agent to look into how it was changed.",
        ),
        fires: |o| o.place == accounts::ROOT_CHANGED,
    }
}

fn guest_on() -> Rule {
    Rule {
        id: "accounts.guest",
        kind: accounts::GUEST_ON,
        // Valid Accounts: Default Accounts.
        technique: Some("T1078.001"),
        severity: "medium",
        confidence: "low",
        finds: "event",
        words: Words::fixed(
            "The guest account of this Mac was turned on.",
            "Guest account turned on",
            "Usual if you just turned it on; while it is on, anyone at this Mac can sign in without a password.",
            "If you did not turn it on, turn it off in System Settings, under Users & Groups. If nobody you know turned it on, ask your coding agent to look into it.",
        ),
        fires: |o| o.place == accounts::GUEST_ON,
    }
}

fn account_gone() -> Rule {
    Rule {
        id: "accounts.gone",
        kind: accounts::GONE,
        // Account Access Removal.
        technique: Some("T1531"),
        severity: "low",
        confidence: "low",
        finds: "event",
        words: Words::fixed(
            "An account is no longer among the accounts of this Mac.",
            "Account no longer on this Mac",
            "Usual when you or whoever manages this Mac removed or renamed it; if someone else did, its user can no longer sign in.",
            "Open System Settings, then Users & Groups, and see which accounts are there now. If nobody you know removed or renamed it, ask your coding agent to look into it.",
        ),
        fires: |o| o.place == accounts::GONE,
    }
}

fn root_number() -> Rule {
    Rule {
        id: "accounts.root-number",
        kind: accounts::ROOT_NUMBER,
        // Create Account: Local Account.
        technique: Some("T1136.001"),
        severity: "high",
        confidence: "medium",
        finds: "event",
        words: Words::fixed(
            "An account other than root now has the number 0 on this Mac.",
            "Another account has root's number",
            "This is not usual: macOS gives full control of this Mac to any account with the number 0, and only root should have it.",
            "Do not change anything yet: ask whoever manages this Mac who gave the account named here this number. If nobody knows, ask your coding agent to look into it.",
        ),
        fires: |o| o.place == accounts::ROOT_NUMBER,
    }
}

// ---- End of the accounts of this Mac. ----

// ---- What runs by itself and indicators: see `autorun` and `indicators`. ----

fn folder_open_task() -> Rule {
    // Event Triggered Execution: code set to run on an event, here the folder being opened. No
    // sub-technique names an editor's tasks; its procedure examples include `runOn` conditions
    // written into coding tools' settings. The levels are the table's.
    let (technique, severity, confidence) = autorun::levels(autorun::RUNS_ON_OPEN);
    Rule {
        id: "autorun.folder-open",
        kind: autorun::RUNS_ON_OPEN,
        technique,
        severity,
        confidence,
        finds: "event",
        words: Words::fixed(
            "A project on this Mac now has a task that runs by itself when its folder is opened in the editor.",
            "Project task that runs when it is opened",
            "Some projects use this to start a build or a server; it is also how harmful code is made to run when you open a folder.",
            "Do not open that folder in the editor until you know who added the task. If you did not, ask your coding agent to read the task file named here.",
        ),
        fires: |o| autorun::fires(&o.place, o.change, autorun::RUNS_ON_OPEN),
    }
}

fn editor_open() -> Rule {
    // Event Triggered Execution: the event is the folder opened in the editor, which then
    // runs what the project's settings name: an executable, a tool approved in advance, a dev
    // container's command.
    let (technique, severity, confidence) = autorun::levels(autorun::EDITOR_OPEN.0);
    Rule {
        id: "autorun.editor-open",
        kind: autorun::EDITOR_OPEN.0,
        technique,
        severity,
        confidence,
        finds: "event",
        words: Words::fixed(
            "A project on this Mac now tells your editor to run a program or a command by itself.",
            "Project tells your editor to run a program",
            "Usual for projects that bring their own tools, such as a code checker; it can also run harmful code when you open them.",
            "Do not open that folder in the editor until you know who added this. If you or a tool you use did not, ask your coding agent to look into the file named here.",
        ),
        fires: |o| autorun::fires(&o.place, o.change, autorun::EDITOR_OPEN.0),
    }
}

fn package_install() -> Rule {
    // Installer Packages: its procedure examples are npm's pre- and post-install scripts.
    let (technique, severity, confidence) = autorun::levels(autorun::PACKAGE_INSTALL.0);
    Rule {
        id: "autorun.package-install",
        kind: autorun::PACKAGE_INSTALL.0,
        technique,
        severity,
        confidence,
        finds: "event",
        words: Words::fixed(
            "A project file that can run code during package installation was added or changed.",
            "Project package install script or hook",
            "Usual in projects that build themselves or set up tools; a change here can make the next install run different code.",
            "Do not install this project's packages again until you know why the file named here changed. If you cannot tell, ask your coding agent to read it first.",
        ),
        fires: |o| autorun::fires(&o.place, o.change, autorun::PACKAGE_INSTALL.0),
    }
}

fn agent_start() -> Rule {
    // Event Triggered Execution: the event is an agent started in the folder.
    let (technique, severity, confidence) = autorun::levels(autorun::AGENT_START.0);
    Rule {
        id: "autorun.agent-start",
        kind: autorun::AGENT_START.0,
        technique,
        severity,
        confidence,
        finds: "event",
        words: Words::fixed(
            "A project on this Mac now tells your coding agent to run a program or a tool by itself.",
            "Project tells your agent to run a program",
            "Projects use this to give agents tools and run checks; it can also run harmful code as soon as an agent starts there.",
            "Do not start an agent in that folder until you know who added this. If you or a tool you use did not, ask an agent started in another folder to read the file named here.",
        ),
        fires: |o| autorun::fires(&o.place, o.change, autorun::AGENT_START.0),
    }
}

fn agent_allowed() -> Rule {
    // An entry of the allow list runs nothing: it takes a question away, and no ATT&CK technique
    // describes that. The agent writes one itself each time the person chooses not to be asked
    // again, so the levels are not urgent: told at once, they would be answered unread. Only a
    // change of a list of strings is this kind (`autorun::Apart`).
    Rule {
        id: "autorun.agent-allowed",
        kind: autorun::AGENT_ALLOWED.0,
        technique: None,
        severity: "medium",
        confidence: "low",
        finds: "event",
        words: Words::fixed(
            "The list of what your coding agent may do in a project without asking you has changed.",
            "Agent allow list in a project changed",
            "Usual when you told your agent not to ask again; a tricked agent can also add to it to run something without your yes.",
            "Look at what the file named here allows, and remove anything you did not approve. If you cannot tell, ask your coding agent to explain each entry to you.",
        ),
        fires: |o| autorun::fires(&o.place, o.change, autorun::AGENT_ALLOWED.0),
    }
}

fn agent_settings() -> Rule {
    // Event Triggered Execution: the event is the agent started, anywhere, which then runs
    // what its own settings in the home folder name.
    let (technique, severity, confidence) = autorun::levels(autorun::AGENT_SETTINGS.0);
    Rule {
        id: "autorun.agent-settings",
        kind: autorun::AGENT_SETTINGS.0,
        technique,
        severity,
        confidence,
        finds: "event",
        words: Words::fixed(
            "The settings of a coding agent on this Mac now tell it to run a program or a tool by itself.",
            "Coding agent set to run a program",
            "Usual when you or a tool you installed added it; harmful programs also do this to run their code in every project.",
            "If neither you nor a tool you installed added it, do not start that agent until the new entry is removed. Ask a different coding agent, or someone you trust, to look into it.",
        ),
        fires: |o| autorun::fires(&o.place, o.change, autorun::AGENT_SETTINGS.0),
    }
}

fn editor_extension() -> Rule {
    // IDE Extensions. An entry is an extension by its publisher and name, with no version in
    // it: a new version is the same entry, unchanged; a new one, or one whose publisher
    // changed, is new.
    let (technique, severity, confidence) = autorun::levels(autorun::EDITOR_EXTENSION.0);
    Rule {
        id: "autorun.editor-extension",
        kind: autorun::EDITOR_EXTENSION.0,
        technique,
        severity,
        confidence,
        finds: "event",
        words: Words::fixed(
            "An extension was added to an editor on this Mac.",
            "Editor extension added",
            "Usual when you just installed one; it runs with your access, and harmful ones have been spread through extension stores.",
            "If you did not install it, remove it in the editor. Then ask your coding agent to look into where it came from.",
        ),
        fires: |o| autorun::fires(&o.place, o.change, autorun::EDITOR_EXTENSION.0),
    }
}

fn indicator_match() -> Rule {
    Rule {
        id: "indicator.match",
        kind: indicators::MATCHED,
        // What technique a match is evidence of is the list's to say, not the program's.
        technique: None,
        severity: "high",
        confidence: "high",
        finds: "event",
        words: Words::fixed(
            "Something on this Mac matches a sign of a known attack from the list you gave.",
            "Matches a sign of attack from your list",
            "Rarely a mistake unless the list is wrong: it names files, sites and addresses that a known attack uses.",
            "Do not open or run what is named here, and treat this Mac as affected until you know how it got there. Ask your coding agent to look into it.",
        ),
        fires: |o| o.place == indicators::MATCHED,
    }
}

/// The advice of `indicator.match` for a finding that holds a connection a sample saw: what is
/// named is a program that reached a listed address. It claims no part of the process is shown,
/// since what is shown depends on the program and on the build that raised the finding, and it
/// holds when the finding also holds a match of the file.
const CONNECTION_ADVICE: &str = "The program named here reached an address on the list you gave, so treat this Mac as affected until you know why. Ask your coding agent to look into that program.";

// ---- End of what runs by itself and indicators. ----

// ---- Processes: what samples of this user's processes saw, see `processes::take`. ----

fn detached_inline_code() -> Rule {
    Rule {
        id: "processes.detached-inline-code",
        kind: crate::processes::DETACHED_INLINE,
        // Command and Scripting Interpreter. The sub-technique depends on the interpreter
        // and is named for each in `processes::INTERPRETERS`; a rule carries one technique.
        technique: Some("T1059"),
        // High because it is how hidden code is kept running. Low because on developers' Macs
        // it is what their own tools leave: a coding agent starts a command in the background,
        // its session ends, and the shell stays. Every such finding seen on the Macs of the
        // closed beta was one of those, so by itself it does not call a person.
        severity: "high",
        confidence: "low",
        finds: "event",
        words: Words::fixed(
            "A program that runs scripts has been running code it was handed when it started, on its own in the background, for at least a minute.",
            "Script running hidden in the background",
            "Tools and agents do this briefly as they work; staying on with no terminal or app is how some harmful code keeps running.",
            "Check whether the command and folder shown here come from your own work or a tool or agent of yours. If you do not recognise them, ask your coding agent to look into it.",
        ),
        fires: |o| o.place == crate::processes::DETACHED_INLINE,
    }
}

// ---- End of processes. ----

// ---- Packages the projects depend on: what matching the lockfiles against the vulnerability
// data found, see `vulnerabilities`. These rules find a state: a finding stays while the
// dependency matches and is cleared when it goes, but for a malicious package, whose finding
// the core never clears: only the person's answer ends it (`hold`). They are raised by `hold`,
// never by what a run saw change, so `fires` is false for every observation. ----

/// What these rules are about, as the item's `kind`.
pub const DEPENDENCY: &str = "lockfile dependency";

/// The ids of the rules about packages the projects depend on.
pub const MALICIOUS_PACKAGE: &str = "lockfiles.malicious-package";
pub const MALICIOUS_NAME_REMOVED: &str = "lockfiles.malicious-name-removed";
pub const EXPLOITED_VULNERABILITY: &str = "lockfiles.exploited-vulnerability";

fn malicious_package() -> Rule {
    Rule {
        id: MALICIOUS_PACKAGE,
        kind: DEPENDENCY,
        // Supply Chain Compromise: Compromise Software Dependencies and Development Tools.
        technique: Some("T1195.001"),
        severity: "critical",
        confidence: "high",
        finds: "state",
        words: Words::fixed(
            "A project on this Mac depends on a package that is known to be malicious.",
            "Malicious package in a project",
            "Not usual: this package, or this release of it, was reported as harmful; its code may have run if installed on this Mac.",
            "Do not install or run that project again, and ask your coding agent to look into it. If its packages were installed here, treat the keys and tokens this Mac can use as exposed and replace them.",
        ),
        fires: |_| false,
    }
}

fn malicious_name_removed() -> Rule {
    Rule {
        id: MALICIOUS_NAME_REMOVED,
        kind: DEPENDENCY,
        technique: Some("T1195.001"),
        severity: "high",
        confidence: "low",
        finds: "state",
        words: Words::fixed(
            "A project on this Mac depends on a package name that was removed from the registry as malicious.",
            "Package name removed as malicious",
            "The name now leads to a harmless stand-in but once carried harmful code; it often gets in through a misspelt name.",
            "Find where the project asks for this package and remove it, or correct the name if it was misspelt. If you cannot tell, ask your coding agent to find how it got there.",
        ),
        fires: |_| false,
    }
}

fn exploited_vulnerability() -> Rule {
    Rule {
        id: EXPLOITED_VULNERABILITY,
        kind: DEPENDENCY,
        // Exploitation is the attacker's act elsewhere; no technique describes this Mac.
        technique: None,
        severity: "critical",
        confidence: "medium",
        finds: "state",
        words: Words::fixed(
            "A project on this Mac depends on a package with a vulnerability that attackers are using.",
            "Vulnerability that attackers are using",
            "Attackers use this weakness in real attacks; whether this project can be reached that way is not known.",
            "Update the package to a version that fixes this; one is named here when it is known. If you are not sure how, ask your coding agent to do it.",
        ),
        fires: |_| false,
    }
}

/// A package a run holds a finding about, and what the rule found in it.
pub struct Held {
    pub about: String,
    /// What the rule found, by short names: the catalogue's CVEs its records are linked to, or
    /// the malicious releases. An answer of `seen` is about these.
    pub found: BTreeSet<String>,
    /// The journal's latest entry of the package's releases.
    pub release: Option<i64>,
    /// The latest reading of the vulnerability data, of any feed.
    pub read: Option<i64>,
}

/// What each finding about a package was last found for (`Held::found`), by its id, from the
/// latest `finding_raised` entry that says so; for one that stands `seen`, from the latest before
/// that answer, so it is what was seen. One written after the answer, as a build that guessed
/// what was seen did, says nothing of it. A finding with no such entry is not here: what it was
/// found for is not known.
pub fn found(conn: &Connection) -> rusqlite::Result<HashMap<String, BTreeSet<String>>> {
    let mut stmt = conn.prepare(
        "SELECT subject, text, entry FROM journal
         WHERE entry IN ('finding_seen', 'finding_reopened')
            OR (entry = 'finding_raised' AND text LIKE '%\"found\":[%') ORDER BY seq",
    )?;
    let mut rows = stmt.query([])?;
    let mut out: HashMap<String, BTreeSet<String>> = HashMap::new();
    // What was known at the answer of each finding that stands `seen`.
    let mut seen: HashMap<String, Option<BTreeSet<String>>> = HashMap::new();
    while let Some(r) = rows.next()? {
        let id: String = r.get(0)?;
        match r.get_ref(2)?.as_str()? {
            "finding_seen" => {
                seen.insert(id.clone(), out.get(&id).cloned());
            }
            "finding_reopened" => {
                seen.remove(&id);
            }
            _ => {
                let text: Value = serde_json::from_str(&r.get::<_, String>(1)?).unwrap_or_default();
                if let Some(names) = text["found"].as_array() {
                    let names = names.iter().filter_map(Value::as_str).map(str::to_string);
                    out.insert(id, names.collect());
                }
            }
        }
    }
    for (id, names) in seen {
        match names {
            Some(names) => out.insert(id, names),
            None => out.remove(&id),
        };
    }
    Ok(out)
}

/// Holds a rule that finds a state for what a run found now: each thing in `now` has a finding
/// that stands, raised when none does, with the journal entries it rests on. A finding of the
/// rule about a thing not in `now` ends only when the run knows the thing's state (`known`), so
/// the state is over: it is cleared, or for a malicious package its change becomes `gone` once and
/// it stays (`OPEN_WHEN_GONE`). One the run cannot tell about is left exactly as it was, with its
/// answer and its occurrence. A finding the owner answered stays answered while the thing stays;
/// one seen while it was gone is found again as a new occurrence when the thing is back, and so is
/// one seen when the run finds a name in the thing (`Held::found`) that was not there to be seen.
/// `before` is what each finding was last found for (`found`). Returns how many findings were
/// opened.
pub fn hold(
    tx: &Transaction,
    rule: &str,
    now: &[Held],
    before: &HashMap<String, BTreeSet<String>>,
    known: &dyn Fn(&str) -> rusqlite::Result<bool>,
    run_id: &str,
    at: i64,
) -> rusqlite::Result<usize> {
    let mut opened = 0;
    for Held {
        about,
        found,
        release,
        read,
    } in now
    {
        let latest: Option<(String, i64, String, Option<i64>, bool)> = tx
            .query_row(
                "SELECT id, occurrence, state, until_at, change IS 'gone' FROM finding
                 WHERE rule = ?1 AND about = ?2 ORDER BY occurrence DESC LIMIT 1",
                params![rule, about],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let last = latest.as_ref().and_then(|(id, ..)| before.get(id));
        // Something the person has not seen, or may not have: what a finding answered before this
        // was kept was seen for is not known. A name removed as malicious has the one name.
        let unseen = match last {
            Some(seen) => !found.is_subset(seen),
            None => rule != MALICIOUS_NAME_REMOVED,
        };
        match latest {
            // A package back after it left is found again: one the person saw while it was gone
            // is a new occurrence, as after a cleared one.
            Some((id, _, state, until, gone))
                if state != "cleared" && !(state == "seen" && (gone || unseen)) =>
            {
                // What was seen stays as it was answered, so a name that goes and comes back is
                // not new. A package that is back is found anew, whatever it was found for.
                let anew = state != "seen" && (gone || last != Some(found));
                let ended = state == "expected" && until.is_some_and(|u| u <= at);
                // A package that left and is back is found as it is now.
                tx.execute(
                    "UPDATE finding SET last_seen_at = ?2, last_seen_run = ?3,
                            found_since_answer = 1,
                            state = CASE WHEN ?4 THEN 'open' ELSE state END,
                            change = CASE change WHEN 'gone' THEN 'new' ELSE change END
                     WHERE id = ?1",
                    params![id, at, run_id, ended],
                )?;
                // What it is found for now, in an entry about it, and what it rests on now and
                // did not before: an answer read before either is refused (`unchanged`). A
                // reading of the data that changed nothing found joins nothing.
                if anew {
                    let text = json!({ "found": found });
                    journal(tx, at, run_id, "finding_raised", &id, rule, about, text)?;
                }
                for seq in release.iter().chain(read.iter().filter(|_| anew)) {
                    tx.execute(
                        "INSERT INTO finding_basis (finding, journal) SELECT ?1, ?2
                         WHERE NOT EXISTS (SELECT 1 FROM finding_basis
                                           WHERE finding = ?1 AND journal = ?2)",
                        params![id, seq],
                    )?;
                }
                if ended {
                    journal(
                        tx,
                        at,
                        run_id,
                        "finding_reopened",
                        &id,
                        rule,
                        about,
                        json!({}),
                    )?;
                }
            }
            latest => {
                let n = latest.map_or(1, |(_, n, _, _, _)| n + 1);
                let id = short_id('f', &[&crate::store::id(tx)?, rule, about, &n.to_string()]);
                tx.execute(
                    "INSERT INTO finding (id, rule, about, occurrence, state, change, first_seen_at,
                                          first_seen_run, last_seen_at, last_seen_run)
                     VALUES (?1, ?2, ?3, ?4, 'open', 'new', ?5, ?6, ?5, ?6)",
                    params![id, rule, about, n, at, run_id],
                )?;
                journal(
                    tx,
                    at,
                    run_id,
                    "finding_raised",
                    &id,
                    rule,
                    about,
                    json!({ "found": found }),
                )?;
                for seq in release.iter().chain(read) {
                    tx.execute(
                        "INSERT INTO finding_basis (finding, journal) VALUES (?1, ?2)",
                        params![id, seq],
                    )?;
                }
                opened += 1;
            }
        }
    }
    type Standing = (String, String, String, Option<String>, String);
    let standing: Vec<Standing> = tx
        .prepare(
            "SELECT id, about, state, change, last_seen_run FROM finding
             WHERE rule = ?1 AND state != 'cleared'",
        )?
        .query_map([rule], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    for (id, about, state, change, since) in standing {
        if now.iter().any(|h| h.about == about) || !known(&about)? {
            continue;
        }
        // Why it ended and what it was about, kept in the entry that says so, which it then
        // rests on. The code of a malicious package may have run when it was installed, which
        // stays true whatever the lockfiles or the data say later: the core never clears that
        // finding, and only the person's answer ends it. One the person saw is closed already.
        let (why, was) = crate::vulnerabilities::ended(tx, rule, &about, &since)?;
        let stays = OPEN_WHEN_GONE.contains(&rule) && state != "seen";
        let (entry, text) = if stays {
            if change.as_deref() == Some("gone") {
                continue;
            }
            tx.execute("UPDATE finding SET change = 'gone' WHERE id = ?1", [&id])?;
            (
                "finding_raised",
                json!({"change": "gone", "why": why, "was": was}),
            )
        } else {
            tx.execute("UPDATE finding SET state = 'cleared' WHERE id = ?1", [&id])?;
            ("finding_cleared", json!({"why": why, "was": was}))
        };
        journal(tx, at, run_id, entry, &id, rule, &about, text)?;
        tx.execute(
            "INSERT INTO finding_basis (finding, journal) VALUES (?1, ?2)",
            params![id, tx.last_insert_rowid()],
        )?;
    }
    Ok(opened)
}

/// The rules whose finding the core never clears: it stays when its rule no longer finds what it
/// is about, until the person answers it (`hold`).
const OPEN_WHEN_GONE: [&str; 2] = [MALICIOUS_PACKAGE, MALICIOUS_NAME_REMOVED];

// ---- End of packages the projects depend on. ----

/// Every rule, in the order they are listed.
pub fn rules() -> [Rule; 36] {
    [
        autostart(),
        login_hook(),
        shell_profile(),
        ssh_access(),
        authentication(),
        sudo_policy(),
        remote_access(),
        proxy(),
        cron(),
        trust(),
        git_hook(),
        startup_target(),
        first_read_rule(),
        app_seal(),
        app_signer(),
        package_files(),
        app_code_outside(),
        new_account(),
        hidden_account(),
        new_administrator(),
        root_sign_in(),
        guest_on(),
        account_gone(),
        root_number(),
        folder_open_task(),
        editor_open(),
        package_install(),
        agent_start(),
        agent_allowed(),
        agent_settings(),
        editor_extension(),
        indicator_match(),
        detached_inline_code(),
        malicious_package(),
        malicious_name_removed(),
        exploited_vulnerability(),
    ]
}

pub fn rule(id: &str) -> Option<Rule> {
    rules().into_iter().find(|r| r.id == id)
}

/// A short id of its parts. A new finding's id is made of the store's own id, its rule, the thing
/// it is about and its occurrence: a store deleted or set aside and made again holds another
/// finding at the same rule, thing and occurrence, and an answer naming an id from the old store
/// must find nothing here rather than close that one. An id is kept in its row and never made
/// again to find one; rows made before keep the ids they have.
fn short_id(prefix: char, parts: &[&str]) -> String {
    let hex = sha256::hex(parts.join("\n").as_bytes());
    format!("{prefix}{}", &hex[..10])
}

/// Whether a text is the shape of a finding's id as `short_id` makes one: `f` and ten lowercase
/// hexadecimal digits.
pub fn is_finding_id(s: &str) -> bool {
    s.len() == 11
        && s.starts_with('f')
        && s[1..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The rules whose findings about files of one checkout or folder seen changed in the same check
/// are one group (`group`). The folder of launch agents, the SSH folder and the home folder are
/// shared places, where neighbours need not belong together, so their rules are not here.
const GROUPED: [&str; 1] = ["watched.git-hook"];

/// What the findings of one group share, as the store holds them: the rule, the machine, the
/// kind of change, the place that holds the file (the deepest checkout the store knows, or the
/// folder that holds the file when it is in no checkout), and the check that saw the change
/// (`last_seen_run`). `None` for a finding of a rule not in `GROUPED`, the responder's
/// included; for one whose subject holds `#` anywhere (the store's id joins a path and a part of
/// a file with `#` and does not escape one in a name, so where such a subject splits is not
/// known); and for one first seen in an earlier check (`first_seen_run != last_seen_run`), so an
/// unanswered change from an earlier check never rides inside a later check's row.
pub fn group(i: &Item) -> Option<[&str; 5]> {
    if i.about.contains('#') || i.first_seen_run != i.last_seen_run {
        return None;
    }
    let (machine, unit) = crate::unit::place_of(&i.about)?;
    let rule = GROUPED.into_iter().find(|r| *r == i.rule)?;
    let change = i.change.as_deref()?;
    let checkout = match &i.checkout {
        Some(Checkout::Id(id)) => crate::unit::place_of(id),
        // Never here: `place_of` above gave no place for a component.
        Some(Checkout::OfComponent) | None => None,
    };
    let place = checkout.map_or_else(|| crate::baseline::parent(unit), |(_, rel)| rel);
    Some([rule, machine, change, place, i.last_seen_run.as_str()])
}

/// The key a client groups findings by, equal for the findings of one group (`group`): `g` and
/// 32 hexadecimal digits of the SHA-256 of what they share, 128 bits, so two groups do not share
/// one by chance. The parts are joined by NUL, which none of them can hold. Membership is never
/// decided on it.
pub fn group_key(i: &Item) -> Option<String> {
    let hex = sha256::hex(group(i)?.join("\0").as_bytes());
    Some(format!("g{}", &hex[..32]))
}

/// The folder of a finding's group as a person reads a place: under the home folder as `~/…`.
pub fn group_folder(i: &Item) -> Option<String> {
    Some(match group(i)?[3] {
        "." => "~".to_string(),
        f if f.starts_with('/') => f.to_string(),
        f => format!("~/{f}"),
    })
}

/// Looks at what a run saw and raises what the rules find. Marks of `expected` that ended
/// while the thing happened again during them open their findings again first. Returns how
/// many findings were opened by this run.
pub fn detect(
    tx: &Transaction,
    run_id: &str,
    at: i64,
    seen: &[Observed],
) -> rusqlite::Result<usize> {
    let lapsed: Vec<(String, String, String)> = tx
        .prepare(&format!(
            "SELECT id, rule, about FROM finding
             WHERE state = 'expected' AND until_at <= ?1 AND {}",
            again()
        ))?
        .query_map([at], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?;
    for (id, rule, about) in lapsed {
        tx.execute("UPDATE finding SET state = 'open' WHERE id = ?1", [&id])?;
        journal(
            tx,
            at,
            run_id,
            "finding_reopened",
            &id,
            &rule,
            &about,
            json!({}),
        )?;
    }
    let mut opened = 0;
    for o in seen {
        for rule in rules().iter().filter(|r| (r.fires)(o)) {
            opened += usize::from(raise(tx, rule, o, run_id, at)?);
        }
    }
    Ok(opened)
}

/// Raises one finding, or adds this occurrence to the one that stands. Returns whether it
/// opened a finding.
fn raise(
    tx: &Transaction,
    rule: &Rule,
    o: &Observed,
    run_id: &str,
    at: i64,
) -> rusqlite::Result<bool> {
    let (id, opened) = occur(tx, rule.id, &o.file, o.change, run_id, at)?;
    tx.execute(
        "INSERT INTO finding_basis (finding, journal)
         SELECT ?1, seq FROM journal
         WHERE run_id = ?2 AND reader IN (?3, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
           AND entry IN ('added', 'changed', 'removed', 'sampled', 'not_read') AND subject = ?4",
        params![
            id,
            run_id,
            watched::READER,
            o.file,
            integrity::READER,
            indicators::READER,
            crate::processes::READER,
            accounts::READER,
            watched::TRUST_ADMIN,
            watched::TRUST_USER,
            watched::HOOK_READER
        ],
    )?;
    Ok(opened)
}

/// One occurrence of what `rule` finds about `about`: the finding that stands seen again, or a
/// new one. Returns the finding's id and whether it opened. Every rule that finds an event
/// raises here, the published rules over program starts included, so they share one
/// lifecycle.
pub fn occur(
    tx: &Transaction,
    rule: &str,
    about: &str,
    change: &str,
    run_id: &str,
    at: i64,
) -> rusqlite::Result<(String, bool)> {
    let latest: Option<(String, i64, String, Option<i64>)> = tx
        .query_row(
            "SELECT id, occurrence, state, until_at FROM finding
             WHERE rule = ?1 AND about = ?2 ORDER BY occurrence DESC LIMIT 1",
            params![rule, about],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    Ok(match latest {
        // Still open, or marked expected: the same finding, seen again. A mark that has ended
        // opens it again.
        Some((id, _, state, until)) if state == "open" || state == "expected" => {
            let ended = state == "expected" && until.is_some_and(|u| u <= at);
            tx.execute(
                "UPDATE finding SET last_seen_at = ?2, last_seen_run = ?3, change = ?4,
                        found_since_answer = 1,
                        state = CASE WHEN ?5 THEN 'open' ELSE state END
                 WHERE id = ?1",
                params![id, at, run_id, change, ended],
            )?;
            if ended {
                journal(
                    tx,
                    at,
                    run_id,
                    "finding_reopened",
                    &id,
                    rule,
                    about,
                    json!({}),
                )?;
            }
            (id, ended)
        }
        // Never found, or the owner has seen the one before: a new finding.
        latest => {
            let n = latest.map_or(1, |(_, n, _, _)| n + 1);
            let id = short_id('f', &[&crate::store::id(tx)?, rule, about, &n.to_string()]);
            tx.execute(
                "INSERT INTO finding (id, rule, about, occurrence, state, change, first_seen_at,
                                      first_seen_run, last_seen_at, last_seen_run)
                 VALUES (?1, ?2, ?3, ?4, 'open', ?5, ?6, ?7, ?6, ?7)",
                params![id, rule, about, n, change, at, run_id],
            )?;
            journal(
                tx,
                at,
                run_id,
                "finding_raised",
                &id,
                rule,
                about,
                json!({}),
            )?;
            (id, true)
        }
    })
}

/// One journal entry about a finding: its id is the subject, its rule the kind, the thing it
/// is about the scope, and what else there is to say a JSON object in `text`.
#[allow(clippy::too_many_arguments)]
fn journal(
    tx: &Transaction,
    at: i64,
    run_id: &str,
    entry: &str,
    id: &str,
    rule: &str,
    about: &str,
    text: Value,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO journal (at, run_id, entry, kind, scope, subject, text)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![at, run_id, entry, rule, about, id, text.to_string()],
    )?;
    Ok(())
}

/// A finding as the store holds it, with its state as it stands now.
pub struct Found {
    pub id: String,
    pub rule: String,
    pub about: String,
    /// The state now: an `expected` mark that has ended while the thing happened again
    /// during it is `open`.
    pub state: String,
    pub change: Option<String>,
    pub first_seen: (i64, String),
    pub last_seen: (i64, String),
    pub answered_at: Option<i64>,
    pub reason: Option<crate::secrets::Text>,
    pub until: Option<i64>,
    /// How the answer was given; `None` before this was kept.
    pub via: Option<String>,
    /// A later occurrence of the same rule about the same thing was raised.
    pub superseded: bool,
    /// About a package a record cannot be told of now (`vulnerabilities::untold`), whatever the
    /// finding shows or kept.
    pub untold: bool,
    /// Its answer hides it now, see `in_force`.
    pub in_force: bool,
    /// Where the thing is, as a person recognises it: from its id, or from `installed_at`
    /// for an installed thing whose id does not say.
    pub place: String,
    /// What an application's seal or signer became, in the program's words with the team or
    /// code directory the signature gives: told as text from a source.
    /// For a match of indicators, the indicators the file matches, as the list gives them.
    pub became: Option<String>,
    /// What it is about, in the program's words, where no name from the Mac says it: for the
    /// item of places read for the first time, those places counted by kind.
    pub thing: Option<String>,
    /// For a finding of a sample, a match of indicators by a connection or a detached script,
    /// what the latest entry `sampled` it rests on keeps of the process (`processes::sampled`).
    pub sampled: Option<Value>,
    /// What it carries of the responder's verdicts (`verdict::attach`).
    pub verdicts: Option<crate::verdict::Summary>,
    /// Its latest occurrence is a place that could not be read, and nothing it rests on is a
    /// change that was seen: its words say so (`not_read_words`), by the time of its latest
    /// `not_read` entry in the journal's order, kept here. For a `verdict.suspicious` finding, the same of
    /// the finding its opening verdict named (`judged_as_read`). `None` otherwise.
    pub unread_at: Option<i64>,
    /// The checkout the store knows or ever knew for `about`; `None` when it belongs to none.
    /// `Projects::of` gives it with whether it is gone.
    pub checkout: Option<Checkout>,
    /// The tool that reads the place and runs what it says (`autorun::tool_of`).
    pub tool: Option<&'static str>,
}

/// The checkout of a finding as `all` tells it without a query of its own for each finding.
#[derive(Clone)]
pub enum Checkout {
    /// Its checkout id: for a file, the deepest checkout on the same machine that holds it
    /// (`baseline::deepest_checkout`); for a published rule's group, its project
    /// (`events::group`).
    Id(String),
    /// What it is about is a component: which checkout that is `part_of`, if any, is not looked
    /// up yet.
    OfComponent,
}

/// The project of a finding: its checkout id, and when the core's check found it gone
/// (`store::gone_at`), `None` while it is held.
pub type Project = Option<(String, Option<i64>)>;

/// The projects of findings, each looked up when an answer first gives it, for one read of the
/// store.
#[derive(Default)]
pub struct Projects {
    of_component: RefCell<HashMap<String, Option<String>>>,
    gone: RefCell<HashMap<String, Option<i64>>>,
}

impl Projects {
    pub fn of(&self, conn: &Connection, i: &Item) -> rusqlite::Result<Project> {
        let checkout = match &i.checkout {
            None => None,
            Some(Checkout::Id(id)) => Some(id.clone()),
            Some(Checkout::OfComponent) => once(&self.of_component, &i.about, || {
                component_checkout(conn, &i.about)
            })?,
        };
        let Some(id) = checkout else {
            return Ok(None);
        };
        let gone = once(&self.gone, &id, || crate::store::gone_at(conn, &id))?;
        Ok(Some((id, gone)))
    }
}

/// What `known` holds under `key`, looked up the first time.
fn once<T: Clone>(
    known: &RefCell<HashMap<String, T>>,
    key: &str,
    look_up: impl FnOnce() -> rusqlite::Result<T>,
) -> rusqlite::Result<T> {
    if let Some(had) = known.borrow().get(key) {
        return Ok(had.clone());
    }
    let found = look_up()?;
    known.borrow_mut().insert(key.to_string(), found.clone());
    Ok(found)
}

/// Whether a finding whose `expected` mark has ended is open again, over a row of `finding`: it
/// was found again after the mark was given, or it is a malicious package that left, which no
/// check finds again (`OPEN_WHEN_GONE`). Otherwise it stays closed under the ended mark until it
/// is found again. After is told by the order the store wrote the answer and the occurrence in,
/// never by their times (`found_since_answer`), so one in the same second or after the clock
/// went back is after. `all` and `detect` both go by it.
fn again() -> String {
    format!(
        "(found_since_answer = 1 OR (change IS 'gone' AND rule IN ('{}')))",
        OPEN_WHEN_GONE.join("', '")
    )
}

/// The state of a finding at `now`. An `expected` mark hides the finding until it ends; at
/// its end the finding is open again when `again` holds.
fn state_at(state: String, until: Option<i64>, again: bool, now: i64) -> String {
    let ended = until.is_some_and(|u| u <= now);
    if state == "expected" && ended && again {
        "open".to_string()
    } else {
        state
    }
}

/// The checkout a component is `part_of`, live or retracted, as the lockfiles reader wrote it
/// (`lockfiles::READER`). Uses `assertion_subject` with the unary `+` on `layer`, as
/// `store::gone_at` does.
fn component_checkout(conn: &Connection, about: &str) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT object FROM assertion
         WHERE subject = ?1 AND predicate = 'part_of'
           AND reader = ?2 AND +layer IN ('live', 'retracted')
         ORDER BY layer = 'live' DESC, id DESC LIMIT 1",
        params![about, crate::lockfiles::READER],
        |r| r.get(0),
    )
    .optional()
}

/// The rules whose findings show what a fact became (`Found::became`), each with the predicate of
/// that fact in the journal. A rule that shows one is added here.
const BECAME: [(&str, &str); 4] = [
    ("integrity.app-seal", "has_seal"),
    ("integrity.app-signer", "signed_by"),
    ("indicator.match", "matches_indicator"),
    (PROXY_RULE, "has_content"),
];

/// Every finding, newest first.
pub fn all(conn: &Connection, now: i64) -> rusqlite::Result<Vec<Found>> {
    all_with(conn, now, None)
}

/// Every finding, newest first, reusing preloaded `affecting` (`vulnerabilities::affecting`)
/// when given.
pub(crate) fn all_with(
    conn: &Connection,
    now: i64,
    preloaded_affecting: Option<&[crate::vulnerabilities::Affecting]>,
) -> rusqlite::Result<Vec<Found>> {
    let this = This::of(conn, crate::store::this_machine(conn)?)?;
    let checkouts = crate::baseline::past_checkouts(conn)?;
    let mut affecting: Option<Vec<crate::vulnerabilities::Affecting>> = None;
    let mut kept: Option<std::collections::BTreeMap<String, crate::vulnerabilities::Kept>> = None;
    let mut by_component: Option<crate::vulnerabilities::ByComponent> = None;
    let mut untold: Option<HashSet<String>> = None;
    let whens = BECAME.map(|(rule, predicate)| format!("WHEN '{rule}' THEN '{predicate}'"));
    let became = format!("CASE f.rule {} END", whens.join(" "));
    // What only some findings can have is asked of those alone: where a thing is installed, which
    // `integrity` writes of components of a machine; what a fact became (`BECAME`) or why a place
    // was not read; and whether a place is a Git hook (`tool_of`), of a file or a checkout.
    conn.prepare(&format!(
        "SELECT id, rule, about, state, change, first_seen_at, first_seen_run, last_seen_at,
                last_seen_run, answered_at, reason, until_at,
                CASE WHEN f.about >= 'component:machine:' AND f.about < 'component:machine;' THEN
                (SELECT object FROM assertion a WHERE a.subject = f.about
                   AND a.predicate = 'installed_at' ORDER BY a.id DESC LIMIT 1) END,
                CASE WHEN f.change = 'not read' OR {became} IS NOT NULL THEN
                (SELECT j.new_value FROM finding_basis b JOIN journal j ON j.seq = b.journal
                 WHERE b.finding = f.id
                   AND ((j.entry IN ('added', 'changed') AND j.predicate = {became})
                        OR (f.change = 'not read' AND j.entry = 'not_read'))
                 ORDER BY j.seq DESC LIMIT 1) END,
                via,
                EXISTS (SELECT 1 FROM finding g WHERE g.rule = f.rule AND g.about = f.about
                          AND g.occurrence > f.occurrence),
                CASE WHEN f.change = 'not read'
                       AND NOT EXISTS (SELECT 1 FROM finding_basis b
                                       JOIN journal j ON j.seq = b.journal
                                       WHERE b.finding = f.id AND j.entry != 'not_read')
                     THEN (SELECT j.at FROM finding_basis b
                           JOIN journal j ON j.seq = b.journal
                           WHERE b.finding = f.id AND j.entry = 'not_read'
                           ORDER BY j.seq DESC LIMIT 1)
                END,
                {},
                CASE WHEN f.about >= 'file:' AND f.about < 'file;'
                       OR f.about >= 'checkout:' AND f.about < 'checkout;' THEN
                EXISTS (SELECT 1 FROM assertion a WHERE a.subject = f.about
                          AND a.predicate = 'watched_as' AND a.kind = ?1)
                OR EXISTS (SELECT 1 FROM finding_basis b JOIN journal j ON j.seq = b.journal
                           WHERE b.finding = f.id AND j.kind = ?1)
                ELSE 0 END
         FROM finding f ORDER BY last_seen_at DESC, rule, about, id",
        again()
    ))?
    .query_map([crate::watched::HOOK_KIND], |r| {
        let (state, answered_at, until, last): (String, Option<i64>, Option<i64>, i64) =
            (r.get(3)?, r.get(9)?, r.get(11)?, r.get(7)?);
        let again = r.get::<_, Option<bool>>(17)?.unwrap_or(false);
        let about: String = r.get(2)?;
        let checkout = match crate::events::group(&about) {
            _ if about.starts_with("component:") => Some(Checkout::OfComponent),
            Some((at, _)) => at
                .filter(|at| at.starts_with("checkout:"))
                .map(|at| Checkout::Id(at.to_string())),
            _ => crate::unit::place_of(&about).and_then(|(machine, unit)| {
                crate::baseline::deepest_checkout(&checkouts, machine, unit)
                    .map(|rel| Checkout::Id(format!("checkout:{machine}/{rel}")))
            }),
        };
        let hook: bool = r.get(18)?;
        let tool = crate::unit::place_of(&about).and_then(|(machine, unit)| {
            autorun::tool_of(unit, hook, |rel| {
                checkouts.contains(&format!("{machine}/{rel}"))
            })
        });
        // Where it is installed, as the reader wrote it: under the home folder when it does
        // not start at the root.
        let installed: Option<String> = r.get(12)?;
        Ok(Found {
            id: r.get(0)?,
            rule: r.get(1)?,
            place: match installed {
                Some(path) if path.starts_with('/') => path,
                Some(path) => format!("~/{path}"),
                None => place(&about, this.as_ref()),
            },
            about,
            state: state_at(state, until, again, now),
            change: r.get(4)?,
            first_seen: (r.get(5)?, r.get(6)?),
            last_seen: (last, r.get(8)?),
            answered_at,
            reason: r
                .get::<_, Option<String>>(10)?
                .map(|s| crate::secrets::Kept::AnswerReason.read(&s)),
            until,
            became: r.get(13)?,
            thing: None,
            via: r.get(14)?,
            superseded: r.get(15)?,
            untold: false,
            in_force: false,
            sampled: None,
            verdicts: None,
            unread_at: r.get(16)?,
            checkout,
            tool,
        })
    })?
    .map(|f| {
        f.and_then(|mut f| {
            f.in_force = in_force(&f, now);
            // A proxy is named by its service, its kind and where it leads, never by its digest.
            if f.rule == PROXY_RULE
                && let Some(set) = f.became.take().and_then(|c| proxies::of_content(&c))
            {
                f.place = proxies::line(&set);
            }
            // The item of places read for the first time names them, from what it rests on, and
            // is about them, counted: the machine is where they are.
            if f.rule == FIRST_READ_RULE {
                let read = first_read_basis(conn, &f.id)?;
                f.became = Some(first_read_places(&read, this.as_ref()));
                f.thing = Some(first_read_thing(&read));
            }
            // A finding about a dependency says where its lockfile lines are and what records
            // it rests on, from the answers that stand now, or from what it kept when it was
            // cleared or its package left. They are read once for all such findings, not once
            // for each, and the answers that stand are told apart by component once too.
            if f.rule.starts_with("lockfiles.") {
                let kept = kept
                    .get_or_insert_with(|| crate::vulnerabilities::kept(conn).unwrap_or_default());
                // One that cannot be read fails the answer: it is never read as none.
                let packages = match untold.take() {
                    Some(read) => read,
                    None => crate::vulnerabilities::untold(conn)?,
                };
                f.untold = packages.contains(crate::lockfiles::split_name(&f.about).0);
                untold = Some(packages);
                let detail = match kept.get(&f.id) {
                    Some(k) => crate::vulnerabilities::finding_detail(&k.was, &f.about),
                    None => {
                        let list: &[crate::vulnerabilities::Affecting] = match preloaded_affecting {
                            Some(pre) => pre,
                            None => affecting.get_or_insert_with(|| {
                                crate::vulnerabilities::affecting(conn).unwrap_or_default()
                            }),
                        };
                        by_component
                            .get_or_insert_with(|| crate::vulnerabilities::ByComponent::of(list))
                            .detail(list, &f.about)
                    }
                };
                if let Some((place, value)) = detail {
                    f.place = place;
                    f.became = Some(value);
                }
            }
            // A finding a sample raised carries what the sample read of the process.
            if let Some(r) = rule(&f.rule)
                && [indicators::MATCHED, crate::processes::DETACHED_INLINE].contains(&r.kind)
            {
                f.sampled = crate::processes::sampled_note(conn, &f.id, r.kind)?;
            }
            // A connection's process is shown with the address it was sampled for, beside the
            // indicator a file match of the same program found, if the finding holds one.
            if let Some(r) = rule(&f.rule)
                && r.kind == indicators::MATCHED
                && let Some(address) = f.sampled.as_ref().and_then(|n| n["value"].as_str())
            {
                f.became = Some(match f.became.take() {
                    Some(file) if file != address => format!("{file} OR {address}"),
                    _ => address.to_string(),
                });
            }
            Ok(f)
        })
    })
    .collect::<rusqlite::Result<Vec<Found>>>()
    .and_then(|mut found| {
        crate::verdict::attach(conn, &mut found)?;
        judged_as_read(&mut found);
        Ok(found)
    })
}

/// Gives each `verdict.suspicious` finding `unread_at` when the finding its verdicts judged has it:
/// what it is about is then said in that finding's own words, a place that could not be read,
/// and a verdict about a change that was seen keeps the rule's words, whatever happened to the
/// place since (`verdict_item`). A verdict may name a verdict finding, which itself judged
/// another: the chain is followed to its end, the first finding that is not a verdict finding,
/// each id looked at once. A verdict about a match judged an event, never a place that could not
/// be read.
fn judged_as_read(found: &mut [Found]) {
    // Each finding as it was read: whether it is a verdict finding, the finding its opening
    // verdict named, and when, if it is of a place that could not be read.
    let by_id: std::collections::HashMap<String, (bool, Option<String>, Option<i64>)> = found
        .iter()
        .map(|g| {
            let named = g
                .verdicts
                .as_ref()
                .and_then(|v| v.opening.as_ref())
                .and_then(|o| o.named.clone());
            (
                g.id.clone(),
                (
                    g.rule.starts_with(crate::verdict::PREFIX),
                    named,
                    g.unread_at,
                ),
            )
        })
        .collect();
    for f in found.iter_mut() {
        if !f.rule.starts_with(crate::verdict::PREFIX) {
            continue;
        }
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        let mut at = by_id.get(&f.id).and_then(|(_, named, _)| named.as_deref());
        f.unread_at = loop {
            let Some(id) = at.filter(|id| seen.insert(id)) else {
                break None;
            };
            match by_id.get(id) {
                Some((true, named, _)) => at = named.as_deref(),
                Some((false, _, unread)) => break *unread,
                None => break None,
            }
        };
    }
}

/// One journal entry a finding rests on.
pub struct Basis {
    pub seq: i64,
    pub at: i64,
    pub run_id: String,
    pub entry: String,
    pub reader: Option<String>,
    pub kind: Option<String>,
    pub predicate: Option<String>,
    pub subject: Option<String>,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
}

/// The journal entries each finding of `ids`, a JSON array, rests on, oldest first.
pub fn basis(conn: &Connection, ids: &str) -> rusqlite::Result<HashMap<String, Vec<Basis>>> {
    let mut out: HashMap<String, Vec<Basis>> = HashMap::new();
    let mut stmt = conn.prepare(
        "SELECT j.seq, j.at, j.run_id, j.entry, j.reader, j.kind, j.predicate, j.subject,
                j.old_value, j.new_value, b.finding
         FROM finding_basis b JOIN journal j ON j.seq = b.journal
         WHERE b.finding IN (SELECT value FROM json_each(?1)) ORDER BY j.seq",
    )?;
    let mut rows = stmt.query([ids])?;
    while let Some(r) = rows.next()? {
        out.entry(r.get(10)?).or_default().push(Basis {
            seq: r.get(0)?,
            at: r.get(1)?,
            run_id: r.get(2)?,
            entry: r.get(3)?,
            reader: r.get(4)?,
            kind: r.get(5)?,
            predicate: r.get(6)?,
            subject: r.get(7)?,
            old_value: r.get(8)?,
            new_value: r.get(9)?,
        });
    }
    Ok(out)
}

/// The owner's answer to a finding.
pub enum Answer {
    Expected { reason: String, days: i64 },
    Seen { reason: Option<String> },
}

/// What is done to a finding: an answer, or taking an answer back.
pub enum Act {
    Answer(Answer),
    Reopen,
}

/// Why an answer was not taken.
#[derive(Debug)]
pub enum Refused {
    Unknown,
    /// The finding is not open or expected now.
    Closed(String),
    /// There is no answer to take back: the finding is in this state.
    NotAnswered(String),
    /// The finding with this id, named with `--with`, is neither the other finding of the pair
    /// nor of the first finding's group (`together`).
    NotTogether(String),
    /// The finding with this id is named twice.
    Twice(String),
    /// A refusal about the finding with this id, named with `--with`, not the one the answer is
    /// for.
    With(String, Box<Refused>),
    /// Something joined this finding, by its id, after the read the answer names (`unchanged`).
    ChangedSinceRead(String),
    /// The answer is `expected`, and the program or the folder the finding is about is not known.
    NotKnown,
    /// The answer names a read further on in the journal than the store has come: it was not
    /// read from this store.
    ReadAhead,
}

fn refused(r: Refused) -> Box<dyn std::error::Error> {
    Box::new(RefusedError(r))
}

/// The finding with this id, if it is one every answer shows: every finding the store holds is.
/// One of a rule this build does not have, or that this build raises no finding with, is shown
/// in Immunity Core's own words (`kept_item`) rather than left out, so it is counted, listed, read and
/// answered like any other. The write and the read agree on what "the store has this finding"
/// means, and no case is left that the store holds and the reads do not show.
fn shown(f: &Found, id: &str) -> bool {
    f.id == id
}

/// The findings named, in order, once the whole set is checked to be answered by one command:
/// every id must exist in the store and none may be named twice. For `seen` and `reopen`, which
/// hide nothing that happens later, any named findings are accepted. For `expected`, which hides
/// a finding for its days whatever changes meanwhile, the set must be one finding, the pair (a
/// rule's finding and the responder's `verdict.suspicious` finding of that rule about the
/// same thing, `one_thing`, as the page folds them into one row), or findings that all share one
/// `group`. The pair is checked by rule and thing, not by occurrence: each answer then refuses a
/// finding it cannot answer. Returns whether the set is the pair. Nothing is written here.
pub fn together<'a>(
    all: &'a [Found],
    ids: &[&str],
    act: &Act,
) -> Result<(Vec<&'a Found>, bool), Box<dyn std::error::Error>> {
    let mut named: Vec<&Found> = Vec::new();
    for (n, id) in ids.iter().enumerate() {
        let Some(f) = all.iter().find(|f| shown(f, id)) else {
            return Err(refused(match n {
                0 => Refused::Unknown,
                _ => Refused::With(id.to_string(), Box::new(Refused::Unknown)),
            }));
        };
        if ids[..n].contains(id) {
            return Err(refused(Refused::Twice(id.to_string())));
        }
        named.push(f);
    }
    let items: Vec<Item> = named.iter().map(|f| item(f)).collect();
    let pair = match items.as_slice() {
        [a, b] => one_thing(a, b) || one_thing(b, a),
        _ => false,
    };
    if matches!(act, Act::Answer(Answer::Expected { .. })) {
        let first = group(&items[0]);
        if let Some(odd) = items[1..]
            .iter()
            .find(|i| !pair && (first.is_none() || group(i) != first))
        {
            return Err(refused(Refused::NotTogether(odd.id.clone())));
        }
    }
    Ok((named, pair))
}

/// The journal's latest sequence number: what a read of the store has seen. An answer that names
/// it is refused when anything joined its findings after it (`unchanged`).
pub fn journal_seq(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row("SELECT COALESCE(MAX(seq), 0) FROM journal", [], |r| {
        r.get(0)
    })
}

/// Refuses `act`, read at the journal's entry `seq`, when anything joined one of `ids` after
/// it, or the responder's finding that one of them shows, naming the first finding that
/// changed. What joins a finding, after `seq`:
/// - a journal entry it rests on (`finding_basis`): a newer reading of what it was found on (for
///   a package, a change of its release, or a reading of the data that changed what the finding
///   is found for), a verdict that went to it, a verdict that raised it;
/// - a reading in which its published rule matched (`matched`, one per reading, of which the
///   finding rests on the first alone; it is found by the rule alone, so a match about anything
///   else would refuse more, never less);
/// - a `verdict` row that went to it;
/// - a journal entry about it: a change of what a package's finding is found for (`Held::found`),
///   an answer given or taken back, its clearing, the end of an
///   `expected` mark once a check records it (never by the clock alone, which journals nothing),
///   or a verdict that names it (the verdict's journal entry has the finding it names as its
///   subject).
///
/// A rule's finding shows its pair's other finding inside its own message
/// (`verdicts.verdict_finding`), so the responder's `verdict.suspicious` findings of its
/// rule about the same thing (`one_thing`, as `together` and the page pair them) are covered as if
/// named, one
/// raised after `seq` included. Nothing else is checked: a newer occurrence of the same rule does
/// not refuse taking back an older one's answer, which quiets nothing. Each of these is written
/// in the transaction that makes the change, and the journal's numbers only grow
/// (`AUTOINCREMENT`, and nothing is deleted from it), so what the store learned after the read
/// always has a greater number. This goes by when the store learned of a thing, never by when it
/// happened. A `seq` the journal has not reached was not read from this store, and is refused.
///
/// One exemption, by what the answer says. `seen` says the person looked at what is there, so
/// anything that joined since refuses it. `expected` says more of this is expected, and quiets
/// every later match of the rule about the same thing until the mark ends: a match of the
/// finding's own rule that joined between the read and the answer is no different from one a
/// second after it, and does not refuse it. Everything else still does, a verdict first of all: it is another party's
/// statement about the thing, not more of the same. `reopen` is checked as `seen` is.
pub fn unchanged(
    tx: &Transaction,
    all: &[Found],
    ids: &[&str],
    seq: i64,
    act: &Act,
) -> Result<(), Box<dyn std::error::Error>> {
    if seq > journal_seq(tx)? {
        return Err(refused(Refused::ReadAhead));
    }
    let matches_join = !matches!(act, Act::Answer(Answer::Expected { .. }));
    let items: Vec<Item> = all.iter().map(item).collect();
    // Each named finding, then the responder's findings it shows.
    let mut checked: Vec<&str> = Vec::new();
    for id in ids {
        checked.push(id);
        if let Some(named) = items.iter().find(|i| i.id == *id) {
            checked.extend(
                items
                    .iter()
                    .filter(|own| one_thing(named, own))
                    .map(|own| own.id.as_str()),
            );
        }
    }
    for id in checked {
        let later: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM finding_basis WHERE finding = ?1 AND journal > ?2)
                 OR EXISTS (SELECT 1 FROM journal WHERE seq > ?2 AND subject = ?1)
                 OR EXISTS (SELECT 1 FROM verdict WHERE finding = ?1 AND journal > ?2)
                 OR (?3 AND EXISTS (SELECT 1 FROM journal j JOIN finding f ON f.id = ?1
                                     WHERE j.seq > ?2 AND j.entry = 'matched'
                                       AND j.kind = f.rule AND j.subject = f.about))",
            params![id, seq, matches_join],
            |r| r.get(0),
        )?;
        if later {
            return Err(refused(Refused::ChangedSinceRead(id.to_string())));
        }
    }
    Ok(())
}

/// The same failure, about the finding `id` named with `--with`: a refusal says so, anything
/// else is as it was.
pub fn of_with(e: Box<dyn std::error::Error>, id: &str) -> Box<dyn std::error::Error> {
    match e.downcast::<RefusedError>() {
        Ok(r) => Box::new(RefusedError(Refused::With(id.to_string(), Box::new(r.0)))),
        Err(e) => e,
    }
}

/// Whether a finding about this may be answered `expected`: not one of a group whose program or
/// folder is not known. What is not known is no ground to hide what comes later.
pub fn takes_expected(about: &str) -> bool {
    !matches!(crate::events::group(about), Some((None, _) | (_, None)))
}

/// Whether a finding in this state has an answer to take back.
pub fn takes_reopen(state: &str) -> bool {
    matches!(state, "expected" | "seen")
}

/// Takes the owner's answer, kept and journaled with how it was given.
pub fn answer(
    tx: &Transaction,
    f: &Found,
    a: &Answer,
    via: Via,
    at: i64,
    run_id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let id = &f.id;
    if f.state != "open" && f.state != "expected" {
        return Err(Box::new(RefusedError(Refused::Closed(f.state.clone()))));
    }
    if matches!(a, Answer::Expected { .. }) && !takes_expected(&f.about) {
        return Err(refused(Refused::NotKnown));
    }
    let via = via.literal();
    // The reason is the person's decision and is taken whatever it holds, cut as a source's
    // text is, in its row and its journal entry (`secrets::Kept::AnswerReason`).
    let kept = |r: &str| crate::secrets::Text::source(r).store();
    let (entry, state, reason, until, text) = match a {
        Answer::Expected { reason, days } => {
            let until = at + days * 86_400;
            let reason = kept(reason);
            (
                "finding_expected",
                "expected",
                Some(reason.clone()),
                Some(until),
                json!({ "via": via, "reason": reason, "until": until }),
            )
        }
        Answer::Seen { reason } => {
            let reason = reason.as_deref().map(kept);
            let mut text = json!({ "via": via });
            if let Some(reason) = &reason {
                text["reason"] = json!(reason);
            }
            ("finding_seen", "seen", reason, None, text)
        }
    };
    tx.execute(
        "UPDATE finding SET state = ?2, answered_at = ?3, reason = ?4, until_at = ?5, via = ?6,
                            found_since_answer = 0
         WHERE id = ?1",
        params![id, state, at, reason, until, via],
    )?;
    journal(tx, at, run_id, entry, id, &f.rule, &f.about, text)?;
    Ok(())
}

/// Takes an answer back: the finding is open again as if it had never been answered, with
/// its first and last seen as they were. The journal says who took it back and what the
/// answer was. An `expected` mark that ended is still an answer that can be taken back.
pub fn reopen(
    tx: &Transaction,
    f: &Found,
    via: Via,
    at: i64,
    run_id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let id = &f.id;
    let Some(given) = f.answered_at.map(|_| given(f)) else {
        return Err(Box::new(RefusedError(Refused::NotAnswered(
            f.state.clone(),
        ))));
    };
    if !takes_reopen(&f.state) {
        return Err(Box::new(RefusedError(Refused::NotAnswered(
            f.state.clone(),
        ))));
    }
    tx.execute(
        "UPDATE finding SET state = 'open', answered_at = NULL, reason = NULL, until_at = NULL,
                            via = NULL
         WHERE id = ?1",
        [id],
    )?;
    journal(
        tx,
        at,
        run_id,
        "finding_reopened",
        id,
        &f.rule,
        &f.about,
        json!({ "via": via.literal(), "taken_back": given }),
    )?;
    Ok(())
}

/// What the answer to a finding was: `expected` when it carries an end, `seen` otherwise.
fn given(f: &Found) -> &'static str {
    if f.until.is_some() {
        "expected"
    } else {
        "seen"
    }
}

/// Whether a finding's answer hides it now: seen, or expected until a time still ahead, and
/// not followed by a later occurrence of the same thing, which is open and shown by itself.
fn in_force(f: &Found, now: i64) -> bool {
    f.answered_at.is_some()
        && !f.superseded
        && (f.state == "seen" || (f.state == "expected" && f.until.is_some_and(|u| u > now)))
}

#[derive(Debug)]
pub struct RefusedError(pub Refused);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Refused::Unknown => write!(f, "the store has no finding with this id"),
            Refused::Closed(state) => write!(
                f,
                "the finding is {state}, so there is nothing to answer; a new occurrence opens a new one"
            ),
            Refused::NotAnswered(state) => {
                write!(
                    f,
                    "the finding is {state}, so there is no answer to take back"
                )
            }
            Refused::NotTogether(_) => write!(
                f,
                "the finding named by --with cannot be marked expected with the others: marked expected together are the pair, a rule's finding and the responder's verdict.suspicious finding of that rule about the same thing, or findings of one group, as group names it"
            ),
            Refused::Twice(_) => write!(f, "the same finding is named twice: name each once"),
            Refused::With(_, r) => write!(f, "about the finding named by --with: {r}"),
            Refused::ChangedSinceRead(_) => write!(
                f,
                "something joined the finding after the read the answer names: read it again, show the person what is new, and answer with the new journal_seq"
            ),
            Refused::NotKnown => write!(
                f,
                "the program responsible or the folder it ran in is not known, so expected would also hide what another program does; seen closes this finding and hides nothing later"
            ),
            Refused::ReadAhead => write!(
                f,
                "the answer names a journal_seq this store's journal has not reached, so it was not read from this store"
            ),
        }
    }
}

impl std::fmt::Display for RefusedError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for RefusedError {}

/// One thing that needs a look: a finding.
pub struct Item {
    pub id: String,
    pub kind: &'static str,
    /// The rule that raised it, as every answer names it; for a finding of a rule this build
    /// does not have, as the store keeps it.
    pub rule: String,
    pub technique: Option<&'static str>,
    /// `None` when it is not known: the store keeps no level of a finding without its rule.
    pub severity: Option<&'static str>,
    pub confidence: Option<&'static str>,
    pub state: String,
    pub change: Option<String>,
    pub first_seen: Option<i64>,
    pub last_seen: Option<i64>,
    pub first_seen_run: String,
    pub last_seen_run: String,
    pub checkout: Option<Checkout>,
    pub tool: Option<&'static str>,
    pub words: Words,
    /// What the source says, such as why a machine could not be reached.
    pub value: Option<String>,
    /// Where: a path, a machine.
    pub place: Option<String>,
    /// What it is about, in the program's words, where no name from the Mac says it.
    pub thing: Option<String>,
    /// The entity it is about, by its id: what the map of the summary marks.
    pub about: String,
    pub answer: Option<Answered>,
    /// What it carries of the responder's verdicts.
    pub verdicts: Option<crate::verdict::Summary>,
    /// For a finding of `verdict.suspicious`, the rule its verdicts were about, as the store
    /// keeps it after `verdict::PREFIX`; `None` for every other finding.
    pub subject: Option<String>,
    /// For a finding of a published file rule, the file event kinds the rule reads; 0 otherwise.
    pub file_kinds: crate::events::FileKinds,
}

impl Item {
    /// The title of this finding's kind for a person.
    pub fn kind_title(&self) -> &str {
        if self.kind == PUBLISHED_FILE_KIND && self.file_kinds != 0 {
            file_kind_title(self.file_kinds)
        } else {
            kind_title(self.kind)
        }
    }
}

/// The two findings are one thing to the person: `own` is the responder's
/// `verdict.suspicious` finding about the rule of `core`'s finding and about the same thing.
/// Nothing else pairs two findings: findings of two rules about the same machine are two things,
/// and a verdict finding with no partner is a thing of its own. The page, the answer (`together` for
/// `--with`) and the read guard (`unchanged`, which covers the partner a finding shows) pair by
/// this alone. `core` is never itself a finding of the responder: one whose stored subject
/// is the verdict rule would otherwise pair with itself and be folded out of sight.
pub fn one_thing(core: &Item, own: &Item) -> bool {
    core.subject.is_none()
        && own.subject.as_deref() == Some(core.rule.as_str())
        && own.about == core.about
}

impl Item {
    /// Whether it is urgent (`urgent`); never when its levels are not known.
    pub fn urgent(&self) -> bool {
        self.severity.is_some_and(|s| urgent(s, self.confidence))
    }
}

/// The answer a finding has.
pub struct Answered {
    pub at: i64,
    /// `expected` or `seen`.
    pub given: &'static str,
    pub via: Via,
    pub reason: Option<crate::secrets::Text>,
    pub until: Option<i64>,
    /// It hides the finding now.
    pub in_force: bool,
}

/// This Mac as a place names it: its id in the store, and its name now where the store
/// keeps one, which differs from the name in its id once the Mac was renamed.
pub struct This {
    pub id: String,
    pub name: Option<String>,
}

impl This {
    /// The Mac whose id is `id`, with its name now as the store keeps it.
    pub fn of(conn: &Connection, id: Option<String>) -> rusqlite::Result<Option<This>> {
        let Some(id) = id else {
            return Ok(None);
        };
        let name = crate::store::held_mac(conn)?
            .filter(|(held, _)| *held == id)
            .map(|(_, name)| name);
        Ok(Some(This { id, name }))
    }
}

/// Where a thing is, from its entity id, as a person recognises it: a path under the home
/// folder as `~/…`, a path outside it as it is, a switch of remote access by its name in System
/// Settings (`autorun::remote_switch`), a machine by its name, this Mac by its name
/// now, a container with its machine, an account by its name, an account signed in to over SSH with
/// the address it was from, a program published rules matched with the project or folder it ran in, and the
/// machine first for a file, checkout, program or account on a machine other than `this`. Anything else is shown as its id.
pub fn place(id: &str, this: Option<&This>) -> String {
    // A check is shown by the machine it read.
    if let Some((machine, _run)) = id
        .strip_prefix(CHECK)
        .and_then(|rest| rest.rsplit_once('/'))
    {
        return place(machine, this);
    }
    if let Some(name) = id.strip_prefix("machine:") {
        return match this {
            Some(This {
                id: mine,
                name: Some(now),
            }) if mine == id => now.clone(),
            _ => name.to_string(),
        };
    }
    if let Some(rest) = id.strip_prefix("container:")
        && let Some((machine, name)) = rest.rsplit_once('/')
    {
        return format!("{name} on {}", place(machine, this));
    }
    if let Some((_, domain)) = id.strip_prefix("trust:").and_then(|s| s.rsplit_once('/')) {
        return match domain {
            "admin" => "for every account of this Mac",
            "user" => "for this account",
            _ => id,
        }
        .into();
    }
    // An account, or an entry of the administrators' group, by its name or identifier as the
    // Mac gives it, the machine first when it is not this one.
    if let Some((machine, name)) = (id.strip_prefix("account:"))
        .or_else(|| id.strip_prefix(&format!("{}:", accounts::ENTRY)[..]))
        .and_then(|rest| rest.split_once('/'))
    {
        return match this.is_some_and(|t| t.id != machine) {
            true => format!("{}: {name}", place(machine, this)),
            false => name.to_string(),
        };
    }
    if let Some((machine, who)) = (id.strip_prefix("ssh_sign_in:")).and_then(|r| r.split_once('/'))
        && let Some((account, address)) = who.rsplit_once('@')
    {
        let from = match address == "none" || address.starts_with("sha256:") {
            true => "an address not known",
            false => address,
        };
        return match this.is_some_and(|t| t.id != machine) {
            true => format!("{}: {account} from {from}", place(machine, this)),
            false => format!("{account} from {from}"),
        };
    }
    if let Some((at, program)) = crate::events::group(id) {
        let program = match program {
            Some(p) => crate::events::in_home(p).map_or(p.to_string(), |rel| format!("~/{rel}")),
            None => "a program not known".to_string(),
        };
        let at = at.map_or("a folder not known".to_string(), |at| {
            // The home folder itself is `.` in an id.
            place(at, this).trim_end_matches("/.").to_string()
        });
        return format!("{program} in {at}");
    }
    let Some((machine, path)) = ["file:", "checkout:"]
        .iter()
        .find_map(|p| id.strip_prefix(p))
        .and_then(|rest| rest.split_once('/'))
    else {
        return id.to_string();
    };
    let path = if let Some(name) = autorun::remote_switch(path) {
        name.to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("~/{path}")
    };
    if this.is_some_and(|t| t.id != machine) {
        format!("{}: {path}", place(machine, this))
    } else {
        path
    }
}

/// Whether `rule` names a rule of one of the shipped published sets (`<source>:<id>`), checked
/// before loading every embedded rule file so built-in rules never pay that cost.
pub fn is_published_rule(rule: &str) -> bool {
    rule.split_once(':')
        .is_some_and(|(source, _)| crate::sigma::SOURCES.iter().any(|s| s.name == source))
}

/// The shipped published rule a finding's rule names, `sigma:<id>` or `elastic:<id>`; `None`
/// for any other rule and for a rule this build no longer ships.
pub fn published(rule: &str) -> Option<&'static crate::sigma::Loaded> {
    is_published_rule(rule).then(|| crate::sigma::Rules::shipped().by_name(rule))?
}

/// What a finding from a published rule is about, as the item's `kind`: a program start for a
/// rule about program starts, a file for a rule about file events.
pub const PUBLISHED_KIND: &str = "program start matched by a published rule";
pub const PUBLISHED_FILE_KIND: &str = "file event matched by a published rule";

/// What a person reads for each kind of thing a finding is about: a short title in sentence
/// case, the one name for it in the app, the pages and the text. `kind` stays the stable name,
/// stored and matched; the title is only shown. A test walks every kind the program can raise
/// (`kinds`) and fails for one this table lacks.
const KIND_TITLES: [(&str, &str); 38] = [
    (watched::AUTOSTART, "Startup item"),
    (watched::LOGIN_HOOK, "Login hook"),
    (watched::PROFILE, "Shell startup file"),
    (watched::SSH, "SSH file"),
    (watched::AUTH, "Authentication module"),
    (watched::SUDO, "Sudo policy file"),
    (watched::REMOTE, "Remote access"),
    (watched::PROXY, "Proxy"),
    (watched::CRON, "Cron table"),
    (watched::TRUST, "Trusted certificates"),
    (watched::HOOK, "Git hook"),
    (crate::targets::TARGET, "Program a startup item runs"),
    (FIRST_READ_KIND, "Read for the first time"),
    (integrity::SEAL_BROKEN, "App changed after signing"),
    (integrity::SIGNER_CHANGED, "App signed by someone else"),
    (integrity::FILES_CHANGED, "Package changed in place"),
    (
        integrity::CODE_OUTSIDE_CHANGED,
        "App code changed outside the app",
    ),
    (accounts::NEW, "Account"),
    (accounts::HIDDEN_NOW, "Hidden account"),
    (accounts::ADMINISTRATOR_NEW, "Administrators' group"),
    (accounts::ROOT_CHANGED, "Root account"),
    (accounts::GUEST_ON, "Guest account"),
    (accounts::GONE, "Account no longer on this Mac"),
    (accounts::ROOT_NUMBER, "Account with root's number"),
    (autorun::RUNS_ON_OPEN, "Task run when a project opens"),
    (autorun::EDITOR_OPEN.0, "Editor setting in a project"),
    (autorun::PACKAGE_INSTALL.0, "Package install script or hook"),
    (autorun::AGENT_START.0, "Agent tool in a project"),
    (autorun::AGENT_ALLOWED.0, "Agent allowed without asking"),
    (autorun::AGENT_SETTINGS.0, "Coding agent tool"),
    (autorun::EDITOR_EXTENSION.0, "Editor extension"),
    (indicators::MATCHED, "Indicator match"),
    (
        crate::processes::DETACHED_INLINE,
        "Script running in the background",
    ),
    (DEPENDENCY, "Package in a project"),
    (PUBLISHED_KIND, "Program start"),
    (PUBLISHED_FILE_KIND, "File created or renamed"),
    (crate::verdict::KIND, "Responder"),
    (KEPT_KIND, "Rule not in this version"),
];

/// A kind's title for a person, from `KIND_TITLES`; the kind as stored for one the table lacks.
pub fn kind_title(kind: &str) -> &str {
    KIND_TITLES
        .iter()
        .find(|(k, _)| *k == kind)
        .map_or(kind, |(_, title)| title)
}

/// The title for a person of a published file rule's finding, by the file event kinds the rule
/// reads: `"Extended attribute removed"` for `deleteextattr`, `"Gatekeeper override"` for
/// `gatekeeper_user_override`, `"Set to start by itself"` for `btm_launch_item_add`,
/// `"Sign-in over SSH"` for `openssh_login`, `"Network connection"` for a connection, and `"File created or renamed"` otherwise.
pub fn file_kind_title(file_kinds: crate::events::FileKinds) -> &'static str {
    match file_kinds {
        crate::events::FILE_DELETEEXTATTR => "Extended attribute removed",
        crate::events::FILE_GATEKEEPER_OVERRIDE => "Gatekeeper override",
        crate::events::FILE_LAUNCH_ITEM => "Set to start by itself",
        crate::events::FILE_SSH_SIGN_IN => "Sign-in over SSH",
        crate::events::CONNECTION => "Network connection",
        _ => kind_title(PUBLISHED_FILE_KIND),
    }
}

/// Every kind of thing a finding of this build can be about: its own rules', a published rule's
/// for each kind of event, the responder's, and a finding of a rule this build does not
/// have.
#[cfg(test)]
fn kinds() -> Vec<&'static str> {
    let mut out: Vec<&'static str> = rules().iter().map(|r| r.kind).collect();
    out.extend([
        PUBLISHED_KIND,
        PUBLISHED_FILE_KIND,
        crate::verdict::KIND,
        KEPT_KIND,
    ]);
    out.sort_unstable();
    out.dedup();
    out
}

/// The program's own words for a finding of a published rule, with the name of the set the rule
/// came from: for a rule about program starts, then for one about file events. A file rule's words
/// fit every kind of file event it may read (a file created or renamed, an extended attribute
/// removed, a Gatekeeper check overridden): what was done is in the finding's kind and in its
/// event. The rule's title, its authors and the event it matched
/// are text from a source and stand beside these, in fields of their own.
const START_TITLE: &str =
    "A program started on this Mac in a way that a published detection rule marks as high risk.";
const START_ORDINARY: &str =
    "Agents, build tools and people often run the same commands; attackers do too";
const START_ADVICE: &str = "Check whether you, your agent or a tool you use ran the program shown here. If nobody knows it, ask your coding agent to look into it.";
const FILE_TITLE: &str = "Something was done with a file on this Mac that a published detection rule marks as high risk.";
const FILE_ORDINARY: &str =
    "Installers and people often do the same things with files; attackers do too";
const FILE_ADVICE: &str = "Check whether you, your agent or a tool you use did what is shown here with the file. If nobody knows it, ask your coding agent to look into it.";
/// For a sequence rule, whatever the kind of its events: what happened is the sequence, never
/// one event of it.
const SEQUENCE_TITLE: &str =
    "Events happened on this Mac in an order that a published detection rule marks as high risk.";
const SEQUENCE_ORDINARY: &str =
    "Agents, tools and people often do the same things in this order; attackers do too";
const SEQUENCE_ADVICE: &str = "Check whether you, your agent or a tool you use was doing this work at the time shown here. If nobody knows, ask your coding agent to go through each step.";

/// The words for a finding of a rule of this set: for a rule about program starts, then for
/// one about file events. They differ between sets only in the set's name, `Source::set`, which
/// a person reads in the meaning, so no set can be given another's name.
pub fn published_words(source: &crate::sigma::Source) -> (Words, Words) {
    let [starts, files, _] = meanings(source);
    (
        Words {
            title: Cow::Borrowed(START_TITLE),
            short: Cow::Borrowed("Program start a published rule marks risky"),
            meaning: starts,
            advice: Cow::Borrowed(START_ADVICE),
        },
        Words {
            title: Cow::Borrowed(FILE_TITLE),
            short: Cow::Borrowed("File a published rule marks as risky"),
            meaning: files,
            advice: Cow::Borrowed(FILE_ADVICE),
        },
    )
}

/// The words for a finding of a sequence rule of this set, whatever the kinds of its steps.
pub fn sequence_words(source: &crate::sigma::Source) -> Words {
    let [_, _, sequence] = meanings(source);
    Words {
        title: Cow::Borrowed(SEQUENCE_TITLE),
        short: Cow::Borrowed("Sequence a published rule marks risky"),
        meaning: sequence,
        advice: Cow::Borrowed(SEQUENCE_ADVICE),
    }
}

/// The words for a finding of a rule about items added to what starts by itself, which are no
/// files a person would look at: what was added, by whom, and where macOS lets them take it out.
const LAUNCH_ITEM_WORDS: Words = Words {
    title: Cow::Borrowed("An app or a background helper was set to start by itself on this Mac."),
    short: Cow::Borrowed("App or helper set to start by itself"),
    meaning: Cow::Borrowed(
        "Many apps set this up to update themselves or to run in the background, and malicious software does the same to come back after a restart.",
    ),
    advice: Cow::Borrowed(
        "If you installed or opened this app just before, it is likely the app's own. If not, turn the item off in System Settings, General, Login Items & Extensions, or ask your agent to look into it.",
    ),
};

/// The words for a finding of the rule about accepted sign-ins over SSH, and of the one about
/// refused ones.
const SSH_ACCEPTED_WORDS: Words = Words::fixed(
    "Someone signed in to this Mac over SSH.",
    "Signed in to this Mac over SSH",
    "Usual when you or a tool of yours connects from a computer you know; otherwise someone else can use this account here.",
    "If you do not know who signed in, turn off Remote Login in System Settings, under General, Sharing, and change the password of the account named here. If you cannot tell, ask your coding agent to look into it.",
);
const SSH_REFUSED_WORDS: Words = Words::fixed(
    "An attempt to sign in to this Mac over SSH was refused.",
    "Sign-in to this Mac over SSH refused",
    "Usual when you or a tool of yours made a mistake; strangers also try to get in this way, often if the internet can reach this Mac.",
    "If you do not sign in to this Mac from other computers, turn off Remote Login in System Settings, under General, Sharing. If you do and cannot tell whose attempts these are, ask your coding agent to look into them.",
);

/// The meanings of a set's findings, for a rule about program starts, about file events and
/// a sequence rule, each naming the set.
fn meanings(source: &crate::sigma::Source) -> [Cow<'static, str>; 3] {
    [START_ORDINARY, FILE_ORDINARY, SEQUENCE_ORDINARY]
        .map(|ordinary| Cow::Owned(format!("{ordinary}, according to {}.", source.set)))
}

/// The words for a finding of a rule about connections.
const CONNECTION_WORDS: Words = Words::fixed(
    "A connection was made on this Mac that a published detection rule marks as high risk.",
    "Connection a published rule marks as risky",
    "Tools and apps often make such connections; attackers do too.",
    "Check whether you, your agent or a tool you use made the connection shown here. If nobody knows it, ask your coding agent to look into it.",
);

/// The kind of a published rule's finding, by the kind of event it is about, and its words: a
/// sequence rule's say it rests on a sequence, decided by its steps and never by the kind of
/// its last event.
fn published_kind_and_words(
    l: &crate::sigma::Loaded,
    m: &crate::sigma::Meta,
) -> (&'static str, Words) {
    let (starts, files) = published_words(m.source);
    let (kind, words) = match l.kind {
        Some(crate::sigma::Kind::File) if l.file_kinds == crate::events::FILE_LAUNCH_ITEM => {
            (PUBLISHED_FILE_KIND, LAUNCH_ITEM_WORDS)
        }
        Some(crate::sigma::Kind::File) if l.file_kinds == crate::events::FILE_SSH_SIGN_IN => {
            let accepted = l.file == "ssh_sign_in_accepted.yml";
            let words = [SSH_REFUSED_WORDS, SSH_ACCEPTED_WORDS][usize::from(accepted)].clone();
            (PUBLISHED_FILE_KIND, words)
        }
        Some(crate::sigma::Kind::File) => (PUBLISHED_FILE_KIND, files),
        Some(crate::sigma::Kind::Connection) => (PUBLISHED_FILE_KIND, CONNECTION_WORDS),
        _ => (PUBLISHED_KIND, starts),
    };
    match m.steps {
        0 => (kind, words),
        _ => (kind, sequence_words(m.source)),
    }
}

/// A finding of a published rule as an item: how bad is the rule's level, how sure follows its
/// status (`sigma::Status::confidence`), and its first ATT&CK technique stands as the item's;
/// every technique, the authors and the evidence are read for `v1::PublishedRuleMatched`
/// (`finding_answer`). `None` for a rule whose set
/// states no level: this build raises no finding of one, and such a finding is shown as one of a
/// rule this build does not have (`kept_item`), never with an empty severity.
fn published_item(f: &Found, l: &'static crate::sigma::Loaded) -> Option<Item> {
    let m = l.meta.as_ref()?;
    let severity = m.level_name()?;
    let (kind, words) = published_kind_and_words(l, m);
    Some(Item {
        id: f.id.clone(),
        kind,
        rule: m.name.clone(),
        technique: m.techniques.first().map(String::as_str),
        severity: Some(severity),
        confidence: Some(m.status.confidence()),
        state: f.state.clone(),
        change: f.change.clone(),
        first_seen: Some(f.first_seen.0),
        last_seen: Some(f.last_seen.0),
        first_seen_run: f.first_seen.1.clone(),
        last_seen_run: f.last_seen.1.clone(),
        checkout: f.checkout.clone(),
        tool: f.tool,
        words,
        // The rule's title with its authors: wherever the finding is shown, the page and the
        // app's card included, the authors travel with it, as the Detection Rule License asks.
        value: Some(published_value(m)),
        place: Some(f.place.clone()),
        thing: None,
        about: f.about.clone(),
        answer: answered_of(f),
        verdicts: f.verdicts.clone(),
        subject: None,
        file_kinds: l.file_kinds,
    })
}

/// A published rule's title with its authors, as a finding's `value`.
fn published_value(m: &crate::sigma::Meta) -> String {
    match &m.author {
        Some(a) => format!("{}, by {a}", m.title),
        None => m.title.clone(),
    }
}

/// The answer a finding has, as an item carries it.
fn answered_of(f: &Found) -> Option<Answered> {
    f.answered_at.map(|at| Answered {
        at,
        given: given(f),
        via: Via::stored(f.via.as_deref()),
        reason: f.reason.clone(),
        until: f.until,
        in_force: f.in_force,
    })
}

/// A finding of the responder's `verdict.suspicious` about the rule `subject`: its levels
/// are the highest its verdicts gave, not known when the store holds none of its verdicts, and
/// what it is about, the subject rule's title, stands beside its words.
fn verdict_item(f: &Found, subject: &str) -> Item {
    // The subject rule's title whether or not the rule has a level: a verdict about a match of
    // a rule whose set states none is the responder's judgement of it, and is shown. A
    // rule this build no longer has is named as the verdict named it: the responder's
    // finding is the person's to close, and never goes when a build drops the rule.
    let value = match published(subject) {
        Some(l) => l.meta.as_ref().map(published_value),
        // What the judged finding says, the not-read words when it is of a place that could
        // not be read (`judged_as_read`).
        None => rule(subject).map(|r| match f.unread_at {
            Some(at) => not_read_words(r.kind, at).title.into_owned(),
            None => r.words.title.into_owned(),
        }),
    }
    .unwrap_or_else(|| subject.to_string());
    let levels = f.verdicts.as_ref().and_then(|v| v.levels);
    Item {
        id: f.id.clone(),
        kind: crate::verdict::KIND,
        rule: crate::verdict::RULE.to_string(),
        technique: None,
        severity: levels.map(|(s, _)| SEVERITIES[s]),
        confidence: levels.map(|(_, c)| CONFIDENCES[c]),
        state: f.state.clone(),
        change: f.change.clone(),
        first_seen: Some(f.first_seen.0),
        last_seen: Some(f.last_seen.0),
        first_seen_run: f.first_seen.1.clone(),
        last_seen_run: f.last_seen.1.clone(),
        checkout: f.checkout.clone(),
        tool: f.tool,
        words: crate::verdict::words(f.verdicts.as_ref()),
        value: Some(value),
        place: Some(f.place.clone()),
        thing: None,
        about: f.about.clone(),
        answer: answered_of(f),
        verdicts: f.verdicts.clone(),
        subject: Some(subject.to_string()),
        file_kinds: 0,
    }
}

/// What a finding of a rule this build does not have is about, as the item's `kind`.
pub const KEPT_KIND: &str = "finding of a rule not in this version";

/// Immunity Core's words for such a finding: nothing a rule would say, since the rule is not here.
const KEPT_WORDS: Words = Words::fixed(
    "This finding was raised by a rule that is not in this version of Immunity Core.",
    "Raised by a rule not in this version",
    "This version of Immunity Core does not use the rule that raised this, so it can tell you only what it kept.",
    "Look at where it happened and what is shown here, and check whether you know what it was. If you cannot tell, ask your coding agent to look into it.",
);

/// A finding of a rule this build does not have, or that this build raises no finding with: a
/// published rule that left the shipped set, a rule renamed. The store keeps where it is, its
/// times, its state, its answer and the journal entries it rests on, and no level, so its levels
/// are not known and it is not urgent. Its rule is named as the store keeps it. Without this, it
/// would be left out of every read while it stays open in the store, and the status would be
/// calm over it.
fn kept_item(f: &Found) -> Item {
    Item {
        id: f.id.clone(),
        kind: KEPT_KIND,
        rule: f.rule.clone(),
        technique: None,
        severity: None,
        confidence: None,
        state: f.state.clone(),
        change: f.change.clone(),
        first_seen: Some(f.first_seen.0),
        last_seen: Some(f.last_seen.0),
        first_seen_run: f.first_seen.1.clone(),
        last_seen_run: f.last_seen.1.clone(),
        checkout: f.checkout.clone(),
        tool: f.tool,
        words: KEPT_WORDS,
        value: f.became.clone(),
        place: Some(f.place.clone()),
        thing: f.thing.clone(),
        about: f.about.clone(),
        answer: answered_of(f),
        verdicts: f.verdicts.clone(),
        subject: None,
        file_kinds: 0,
    }
}

/// What a finding says when the place it is about could not be read and no change of it was
/// seen: a rule's own words tell what changed, and here nothing is known to have changed. It
/// stays a finding at the rule's levels, since a place that cannot be read can hide a change.
/// `kind` is the rule's kind of place, and `at` the time of the finding's own `not_read` entry
/// latest in the journal's order, whatever the clock said: a later check that reads it again unchanged
/// is no event, so the title never says "the last check". Owned per call so nothing is leaked as
/// readings accumulate.
pub fn not_read_words(kind: &'static str, at: i64) -> Words {
    Words {
        title: Cow::Owned(format!(
            "At {} Immunity Core could not read a watched {kind}, so it is not known whether it was added, changed or removed.",
            crate::figures::utc(at)
        )),
        // The kind as a person reads it, so that each kind's short title is its own and fits.
        short: Cow::Owned(format!("Not read: {}", kind_title(kind))),
        meaning: Cow::Borrowed(NOT_READ_MEANING),
        advice: Cow::Borrowed(NOT_READ_ADVICE),
    }
}

const NOT_READ_MEANING: &str = "Usual when a macOS update changes who may open a file; something hiding a change can also make a file unreadable.";
const NOT_READ_ADVICE: &str = "If you just updated macOS, that may be why; the reason is named here. If you cannot tell, ask your coding agent to look at the file and at what made it unreadable.";

/// A finding as an item, whatever its rule: one this build does not have is a `kept_item`.
pub fn item(f: &Found) -> Item {
    if let Some(i) = published(&f.rule).and_then(|l| published_item(f, l)) {
        return i;
    }
    if let Some(subject) = f.rule.strip_prefix(crate::verdict::PREFIX) {
        return verdict_item(f, subject);
    }
    let Some(r) = rule(&f.rule) else {
        return kept_item(f);
    };
    Item {
        id: f.id.clone(),
        kind: r.kind,
        rule: r.id.to_string(),
        technique: r.technique,
        severity: Some(r.severity),
        confidence: Some(r.confidence),
        state: f.state.clone(),
        change: f.change.clone(),
        first_seen: Some(f.first_seen.0),
        last_seen: Some(f.last_seen.0),
        first_seen_run: f.first_seen.1.clone(),
        last_seen_run: f.last_seen.1.clone(),
        checkout: f.checkout.clone(),
        tool: f.tool,
        words: if let Some(at) = f.unread_at {
            not_read_words(r.kind, at)
        } else if r.kind == indicators::MATCHED && f.sampled.is_some() {
            Words {
                advice: Cow::Borrowed(CONNECTION_ADVICE),
                ..r.words
            }
        } else {
            r.words
        },
        value: f.became.clone(),
        place: Some(f.place.clone()),
        thing: f.thing.clone(),
        about: f.about.clone(),
        answer: answered_of(f),
        verdicts: f.verdicts.clone(),
        subject: None,
        file_kinds: 0,
    }
}

/// How many findings are open in the store. Only right after a `detect` of the same transaction
/// is that how many need a look: it opens again those whose `expected` mark ended, which are
/// still `expected` in the store before it.
pub fn open_count(conn: &Connection) -> rusqlite::Result<usize> {
    let sql = "SELECT COUNT(*) FROM finding WHERE state = 'open'";
    conn.query_row(sql, [], |r| r.get::<_, i64>(0))
        .map(|n| n as usize)
}

/// The order of everything that needs a look, and of findings: urgent first, then the most
/// severe, then the newest, then as `settled` orders them. Every list that is cut is cut in this order, so a cut
/// never drops an urgent finding while it keeps one that is not, and a severe finding is never
/// under a mild one. A severity that is not known may be any, so it ranks as the most severe, as
/// the contract reads an unspecified one.
pub fn order(items: &mut [Item]) {
    let rank = |i: &Item| {
        i.severity.map_or(Some(SEVERITIES.len()), |s| {
            SEVERITIES.iter().position(|x| *x == s)
        })
    };
    items.sort_by(|a, b| {
        b.urgent()
            .cmp(&a.urgent())
            .then_with(|| rank(b).cmp(&rank(a)))
            .then_with(|| b.last_seen.cmp(&a.last_seen))
            .then_with(|| settled(a, b))
    });
}

/// The order of two findings that every list's own order leaves equal: the surer first, then
/// by the rule and by what it is about. A finding's id is made with its store's id, so an order
/// by id would show the same findings of the same moment in another order on another Mac and
/// after `immunity reset`. The id comes last, for two occurrences of one rule about one thing.
pub fn settled(a: &Item, b: &Item) -> std::cmp::Ordering {
    let sure = |i: &Item| {
        i.confidence
            .and_then(|c| CONFIDENCES.iter().position(|x| *x == c))
    };
    sure(b)
        .cmp(&sure(a))
        .then_with(|| a.rule.cmp(&b.rule))
        .then_with(|| a.about.cmp(&b.about))
        .then_with(|| a.id.cmp(&b.id))
}

/// Whether an item is urgent, what the app tells the owner about at once: a finding both bad
/// and sure, its severity high or critical and its confidence medium or high. The program's
/// health has no confidence and is never urgent. The app shows this and decides nothing itself.
pub fn urgent(severity: &str, confidence: Option<&str>) -> bool {
    matches!(severity, "high" | "critical") && matches!(confidence, Some("medium" | "high"))
}

#[cfg(test)]
mod tests {
    use super::{CONFIDENCES, Connection, SEVERITIES, This, place, urgent};

    #[test]
    fn a_finding_of_a_sequence_says_it_rests_on_a_sequence_and_never_on_one_event() {
        // Decided by the rule's steps, never by the kind of its last event: a sequence that ends
        // in a start and one that ends in a file event both say a sequence; a rule over one event
        // keeps its words exactly.
        use crate::sequences::tests::{invented, rule_file};
        let words =
            |l: &crate::sigma::Loaded| super::published_kind_and_words(l, l.meta.as_ref().unwrap());
        let sequences = invented(&[
            rule_file("sw1", &["f:a.txt", "b"], &["host.id"], "9s"),
            rule_file("sw2", &["a", "f:b.txt"], &["host.id"], "9s"),
        ]);
        let source = sequences.rules[0].source;
        let said = super::sequence_words(source);
        for l in &sequences.rules {
            assert_eq!(words(l), (super::PUBLISHED_FILE_KIND, said.clone()));
        }
        let shipped = crate::sigma::Rules::shipped();
        for (kind, finding_kind) in [
            (crate::sigma::Kind::Process, super::PUBLISHED_KIND),
            (crate::sigma::Kind::File, super::PUBLISHED_FILE_KIND),
        ] {
            let single = shipped
                .rules
                .iter()
                .find(|l| l.kind == Some(kind) && l.meta.as_ref().is_some_and(|m| m.steps == 0))
                .unwrap();
            let (starts, files) = super::published_words(single.source);
            let expected = if kind == crate::sigma::Kind::Process {
                starts
            } else {
                files
            };
            assert_ne!(said.title, expected.title);
            assert_ne!(said.advice, expected.advice);
            assert_eq!(words(single), (finding_kind, expected));
        }
    }

    #[test]
    fn a_finding_of_a_published_rule_names_the_set_its_rule_came_from() {
        // A person reading such a finding is told whose rule it is: the meaning names the
        // set in words, for every set shipped and for each form of finding. A set added
        // without words of its own fails here.
        for source in crate::sigma::SOURCES {
            let (starts, files) = super::published_words(source);
            for words in [starts, files, super::sequence_words(source)] {
                assert!(
                    words.meaning.contains(source.set),
                    "{}: {}",
                    source.name,
                    words.meaning
                );
            }
        }
    }

    #[test]
    fn a_finding_of_a_rule_that_states_no_level_is_shown_with_its_levels_not_known_and_never_empty()
    {
        // This build raises no finding of a rule whose set states no level; one in the store is
        // shown as a finding of a rule not in this version, its levels not known, never with a
        // blank severity a reader could not weigh, and never left out.
        let found = |rule: &str| super::Found {
            id: "f-1".into(),
            rule: rule.into(),
            about: "process:invented".into(),
            state: "open".into(),
            change: None,
            first_seen: (1, "1".into()),
            last_seen: (1, "1".into()),
            answered_at: None,
            reason: None,
            until: None,
            via: None,
            superseded: false,
            untold: false,
            in_force: false,
            place: "invented".into(),
            became: None,
            thing: None,
            sampled: None,
            verdicts: None,
            unread_at: None,
            checkout: None,
            tool: None,
        };
        let silent = super::item(&found(
            "elastic-behaviour:2ed9c6bf-025e-4edf-a9ec-1493d0bb4f81",
        ));
        assert_eq!(
            (
                silent.kind,
                silent.severity,
                silent.confidence,
                silent.urgent()
            ),
            (super::KEPT_KIND, None, None, false)
        );
        assert_eq!(
            silent.rule,
            "elastic-behaviour:2ed9c6bf-025e-4edf-a9ec-1493d0bb4f81"
        );
        let padding = super::item(&found("sigma:95361ce5-c891-4b0a-87ca-e24607884a96"));
        assert_eq!(padding.severity, Some("high"));
    }

    #[test]
    fn a_finding_whose_levels_are_not_known_is_never_urgent_and_is_cut_after_urgent_ones_but_before_any_level()
     {
        // A list cut in this order keeps the urgent findings first; a finding whose severity is
        // not known may be of any, so no finding of a known level is kept over it.
        let found = |id: &str, rule: &str| super::Found {
            id: id.into(),
            rule: rule.into(),
            about: "machine:a".into(),
            state: "open".into(),
            change: None,
            first_seen: (1, "1".into()),
            last_seen: (1, "1".into()),
            answered_at: None,
            reason: None,
            until: None,
            via: None,
            superseded: false,
            untold: false,
            in_force: false,
            place: "invented".into(),
            became: None,
            thing: None,
            sampled: None,
            verdicts: None,
            unread_at: None,
            checkout: None,
            tool: None,
        };
        let mut items = vec![
            super::item(&found("a-high-unsure", "lockfiles.malicious-name-removed")),
            super::item(&found(
                "b-kept",
                "sigma:00000000-0000-4000-8000-000000000000",
            )),
            super::item(&found("c-urgent", "indicator.match")),
        ];
        assert!(!items[1].urgent());
        super::order(&mut items);
        let ids: Vec<&str> = items.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids, ["c-urgent", "b-kept", "a-high-unsure"]);
    }

    #[test]
    fn findings_equal_in_urgency_severity_and_time_keep_one_order_whatever_their_ids() {
        // An id is made with the store's id, so it differs from one store to the next. The same
        // findings of the same moment are listed the surer first, then by rule and by what each
        // is about, on every Mac and after a reset.
        let found = |id: &str, rule: &str, about: &str| super::Found {
            id: id.into(),
            rule: rule.into(),
            about: about.into(),
            state: "open".into(),
            change: None,
            first_seen: (1, "1".into()),
            last_seen: (1, "1".into()),
            answered_at: None,
            reason: None,
            until: None,
            via: None,
            superseded: false,
            untold: false,
            in_force: false,
            place: "invented".into(),
            became: None,
            thing: None,
            sampled: None,
            verdicts: None,
            unread_at: None,
            checkout: None,
            tool: None,
        };
        // Both high: `indicator.match` is sure, `autorun.folder-open` less so.
        let listed = |ids: [&str; 4]| {
            let mut items = vec![
                super::item(&found(ids[0], "autorun.folder-open", "file:b")),
                super::item(&found(ids[1], "autorun.folder-open", "file:a")),
                super::item(&found(ids[2], "indicator.match", "file:b")),
                super::item(&found(ids[3], "indicator.match", "file:a")),
            ];
            super::order(&mut items);
            (items.iter())
                .map(|i| (i.rule.clone(), i.about.clone()))
                .collect::<Vec<_>>()
        };
        let one = listed(["1", "2", "3", "4"]);
        assert_eq!(
            one,
            [
                ("indicator.match".to_string(), "file:a".to_string()),
                ("indicator.match".to_string(), "file:b".to_string()),
                ("autorun.folder-open".to_string(), "file:a".to_string()),
                ("autorun.folder-open".to_string(), "file:b".to_string()),
            ]
        );
        assert_eq!(listed(["4", "3", "2", "1"]), one);
    }

    #[test]
    fn a_verdict_finding_is_one_thing_only_with_the_finding_of_its_own_rule_about_the_same_thing() {
        // The page and the answer fold the responder's finding into a finding of the core
        // only when it is about that rule and that thing: a verdict about one rule folded into
        // another rule's finding would hide it behind words about something else.
        let found = |rule: &str, about: &str| super::Found {
            id: format!("{rule} {about}"),
            rule: rule.into(),
            about: about.into(),
            state: "open".into(),
            change: None,
            first_seen: (1, "1".into()),
            last_seen: (1, "1".into()),
            answered_at: None,
            reason: None,
            until: None,
            via: None,
            superseded: false,
            untold: false,
            in_force: false,
            place: "invented".into(),
            became: None,
            thing: None,
            sampled: None,
            verdicts: Some(crate::verdict::Summary {
                levels: Some((3, 2)),
                ..Default::default()
            }),
            unread_at: None,
            checkout: None,
            tool: None,
        };
        let item = |rule: &str, about: &str| super::item(&found(rule, about));
        let padding = "sigma:95361ce5-c891-4b0a-87ca-e24607884a96";
        let core = item(padding, "machine:a");
        let own = |rule: &str, about: &str| item(&format!("verdict.suspicious:{rule}"), about);
        assert!(super::one_thing(&core, &own(padding, "machine:a")));
        // Another rule about the same machine, the same rule about another thing, and two
        // findings of the core are never one thing.
        assert!(!super::one_thing(
            &core,
            &own("watched.shell-profile", "machine:a")
        ));
        assert!(!super::one_thing(&core, &own(padding, "machine:b")));
        assert!(!super::one_thing(
            &core,
            &item("watched.shell-profile", "machine:a")
        ));
        assert!(!super::one_thing(&own(padding, "machine:a"), &core));
        // A finding of the responder is never the core's side: one whose subject is the
        // verdict rule pairs neither with itself nor with another like it.
        let nested = own("verdict.suspicious", "machine:a");
        assert!(!super::one_thing(&nested, &nested));
        assert!(!super::one_thing(&own(padding, "machine:a"), &nested));
    }

    #[test]
    fn a_verdict_about_a_place_that_could_not_be_read_never_says_it_was_changed() {
        // A suspicious verdict about a finding of a watched place that could not be read names
        // what it judges in that finding's own words; one about a change that was seen keeps
        // the rule's. Each follows the finding the verdict named, not the latest finding of
        // that rule about the same thing.
        let found = |id: &str, rule: &str, unread_only: bool| super::Found {
            id: id.into(),
            rule: rule.into(),
            about: "file:machine:a//etc/pam.d".into(),
            state: "open".into(),
            change: Some(if unread_only { "not read" } else { "changed" }.into()),
            first_seen: (1, "1".into()),
            last_seen: (1, "1".into()),
            answered_at: None,
            reason: None,
            until: None,
            via: None,
            superseded: false,
            untold: false,
            in_force: false,
            place: "invented".into(),
            became: None,
            thing: None,
            sampled: None,
            verdicts: None,
            unread_at: unread_only.then_some(86_400),
            checkout: None,
            tool: None,
        };
        let rule = "watched.authentication";
        let judged = format!("verdict.suspicious:{rule}");
        // A verdict whose opening verdict named `named`.
        let verdict = |named: &str| super::Found {
            verdicts: Some(crate::verdict::Summary {
                opening: Some(crate::verdict::Recorded {
                    at: 1,
                    kind: crate::verdict::Kind::Suspicious,
                    named: Some(named.into()),
                    position: None,
                    rule: None,
                    finding: Some("v".into()),
                    raised: true,
                    severity: Some("low".into()),
                    confidence: Some("low".into()),
                    reason: crate::secrets::Kept::Reason.read("invented"),
                    case: crate::secrets::Kept::Case.read("case-1"),
                    verdict_id: None,
                    event_gone: false,
                    shown_tag: None,
                }),
                ..Default::default()
            }),
            ..found("v", &judged, false)
        };
        let kind = super::rule(rule).unwrap().kind;
        let value = |f: &super::Found| super::item(f).value.unwrap();
        let not_read = super::not_read_words(kind, 86_400).title;
        let changed = super::rule(rule).unwrap().words.title;
        // A seen change judged, then the place unreadable: the change's words stay.
        let mut all = vec![
            super::Found {
                superseded: true,
                untold: false,
                ..found("f1", rule, false)
            },
            found("f2", rule, true),
            verdict("f1"),
        ];
        super::judged_as_read(&mut all);
        assert_eq!(value(&all[2]), changed);
        // A place not read judged, then a change seen: the not-read words stay.
        let mut all = vec![
            super::Found {
                superseded: true,
                untold: false,
                ..found("f1", rule, true)
            },
            found("f2", rule, false),
            verdict("f1"),
        ];
        super::judged_as_read(&mut all);
        assert_eq!(value(&all[2]), not_read);
        // A verdict about a closed verdict finding takes the words of the first finding down
        // the chain that is not a verdict finding, however long the chain.
        for (unread, words) in [(true, &not_read), (false, &changed)] {
            let mut all = vec![
                found("f1", rule, unread),
                super::Found {
                    id: "v1".into(),
                    state: "closed".into(),
                    ..verdict("f1")
                },
                super::Found {
                    id: "v2".into(),
                    ..verdict("v1")
                },
                super::Found {
                    id: "v3".into(),
                    ..verdict("v2")
                },
            ];
            super::judged_as_read(&mut all);
            assert_eq!(value(&all[2]), words.as_ref(), "{unread}");
            assert_eq!(value(&all[3]), words.as_ref(), "{unread}");
        }
        // A late verdict, raised with the words of an event it could not check, names a finding
        // of a place not read: its value and a verdict about it still take the not-read words.
        let late = |named: &str| {
            let mut v = verdict(named);
            if let Some(o) = v.verdicts.as_mut().and_then(|s| s.opening.as_mut()) {
                o.event_gone = true;
            }
            v
        };
        let mut all = vec![
            found("f1", rule, true),
            super::Found {
                id: "v1".into(),
                ..late("f1")
            },
            super::Found {
                id: "v2".into(),
                ..verdict("v1")
            },
        ];
        super::judged_as_read(&mut all);
        assert_eq!(value(&all[1]), not_read);
        assert_eq!(
            super::item(&all[1]).words.short,
            crate::verdict::WORDS_EVENT_GONE.short
        );
        assert_eq!(value(&all[2]), not_read);
        // A chain that runs in a circle ends, with the rule's words.
        let mut all = vec![
            super::Found {
                id: "v1".into(),
                ..verdict("v2")
            },
            super::Found {
                id: "v2".into(),
                ..verdict("v1")
            },
        ];
        super::judged_as_read(&mut all);
        assert_eq!(value(&all[0]), changed);
    }

    #[test]
    fn only_high_or_critical_findings_with_at_least_medium_confidence_are_urgent() {
        for severity in SEVERITIES {
            for confidence in CONFIDENCES {
                let bad = severity == "high" || severity == "critical";
                let sure = confidence == "medium" || confidence == "high";
                assert_eq!(
                    urgent(severity, Some(confidence)),
                    bad && sure,
                    "{severity} {confidence}"
                );
            }
            assert!(!urgent(severity, None), "{severity}");
        }
    }

    #[test]
    fn where_a_thing_is_reads_as_a_person_knows_it() {
        // The owner recognises `~/.zshrc` and a project's folder, not an entity id.
        let this = Some(This {
            id: "machine:mac".to_string(),
            name: None,
        });
        for (id, said) in [
            ("file:machine:mac/.zshrc", "~/.zshrc"),
            ("file:machine:mac//etc/zshrc", "/etc/zshrc"),
            (
                "file:machine:mac/dev/shop/.git/hooks/pre-commit",
                "~/dev/shop/.git/hooks/pre-commit",
            ),
            (
                "file:machine:mac//Volumes/work/shop/.git/hooks/pre-commit",
                "/Volumes/work/shop/.git/hooks/pre-commit",
            ),
            (
                "file:machine:web-1//etc/ssh/sshd_config",
                "web-1: /etc/ssh/sshd_config",
            ),
            ("checkout:machine:mac/dev/shop", "~/dev/shop"),
            ("machine:db-1", "db-1"),
            ("container:machine:web-1/blog", "blog on web-1"),
            (
                "component:machine:mac/brew/jq",
                "component:machine:mac/brew/jq",
            ),
        ] {
            assert_eq!(place(id, this.as_ref()), said, "{id}");
        }
        // Not knowing which machine this is, a file is shown without one.
        assert_eq!(place("file:machine:web-1/.zshrc", None), "~/.zshrc");
    }

    #[test]
    fn this_mac_is_shown_by_its_name_now_after_it_was_renamed() {
        // The store keeps the id of its first run; the owner knows the Mac by its new name.
        let this = Some(This {
            id: "machine:mac".to_string(),
            name: Some("mac-2".to_string()),
        });
        assert_eq!(place("machine:mac", this.as_ref()), "mac-2");
        assert_eq!(
            place("container:machine:mac/blog", this.as_ref()),
            "blog on mac-2"
        );
        assert_eq!(place("machine:db-1", this.as_ref()), "db-1");
        assert_eq!(
            place("file:machine:web-1/.zshrc", this.as_ref()),
            "web-1: ~/.zshrc"
        );
        // The name now is the one the store keeps beside this Mac's id, and no other's.
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             INSERT INTO meta VALUES ('machine', 'machine:mac'), ('machine_name', 'mac-2');",
        )
        .unwrap();
        let named = |id: &str| {
            This::of(&conn, Some(id.to_string()))
                .unwrap()
                .and_then(|t| t.name)
        };
        assert_eq!(named("machine:mac"), Some("mac-2".to_string()));
        assert_eq!(named("machine:other"), None);
        assert!(This::of(&conn, None).unwrap().is_none());
    }

    #[test]
    fn findings_place_things_from_the_one_answer_to_which_machine_this_mac_is() {
        // Findings take this Mac from `store::this_machine`, as every other answer does: from
        // a watcher's readings in a store no full run wrote yet, and from the id and the name
        // the store keeps once one did.
        let dir = crate::common::Scratch::new("findings-this-machine");
        let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
        let (mac, server, blog) = (
            "machine:mac",
            "file:machine:web-1/.zshrc",
            "container:machine:mac/blog",
        );
        let at = 1_791_000_000;
        let read = |conn: &mut Connection, reader: &str, kind: &str| {
            let tx = conn.transaction().unwrap();
            let r = crate::store::Reading {
                reader,
                scope: mac,
                kind,
                run_id: "run",
                at,
                observed_at: at,
            };
            crate::store::put_coverage(&tx, &r, "full", None, &Default::default()).unwrap();
            tx.commit().unwrap();
        };
        {
            let tx = conn.transaction().unwrap();
            for about in [mac, server, blog] {
                crate::store::put_entity(&tx, about).unwrap();
            }
            for about in [server, blog] {
                super::occur(&tx, "watched.authentication", about, "changed", "run", at).unwrap();
            }
            tx.commit().unwrap();
        }
        let place = |conn: &Connection, about: &str| {
            let found = super::all(conn, at).unwrap();
            found.into_iter().find(|f| f.about == about).unwrap().place
        };
        read(
            &mut conn,
            crate::watched::READER,
            crate::watched::PROFILE_KIND,
        );
        assert_eq!(place(&conn, server), "web-1: ~/.zshrc");
        read(&mut conn, crate::resolver::READER, crate::resolver::KIND);
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('machine', ?1), ('machine_name', 'mac-2')",
            [mac],
        )
        .unwrap();
        assert_eq!(place(&conn, blog), "blog on mac-2");
        assert_eq!(place(&conn, server), "web-1: ~/.zshrc");
    }

    #[test]
    fn a_sign_in_over_ssh_is_shown_with_its_address_and_scope_and_never_with_a_digest() {
        let place =
            |from: &str| super::place(&format!("ssh_sign_in:machine:mac/example@{from}"), None);
        for address in ["192.0.2.10", "fe80::1%en0"] {
            assert!(place(address).contains(address));
        }
        let unknown = place("none");
        assert!(unknown.contains("example") && !unknown.contains("none"));
        assert_eq!(place("sha256:0123456789abcdef"), unknown);
    }

    #[test]
    fn every_rule_has_a_short_title_a_list_can_show_whole_and_no_two_share_one() {
        // A list names a finding by its rule's short title: at most 44 characters, a name in
        // sentence case and not a sentence, and one name for one rule, so that two rules never
        // read as one in a list.
        let set = &crate::sigma::SOURCES[0];
        let (starts, files) = super::published_words(set);
        let mut all: Vec<super::Words> = super::rules().into_iter().map(|r| r.words).collect();
        all.extend([
            starts,
            files,
            super::sequence_words(set),
            crate::verdict::WORDS,
            crate::verdict::WORDS_EVENT_GONE,
            super::KEPT_WORDS,
            super::LAUNCH_ITEM_WORDS,
            super::SSH_ACCEPTED_WORDS,
            super::SSH_REFUSED_WORDS,
        ]);
        // A place of any kind that could not be read is listed under a name of its own.
        let mut kinds: Vec<&'static str> = super::rules().iter().map(|r| r.kind).collect();
        kinds.sort_unstable();
        kinds.dedup();
        all.extend(kinds.into_iter().map(|k| super::not_read_words(k, 1)));
        let mut seen = std::collections::BTreeSet::new();
        for w in &all {
            let short = w.short.as_ref();
            assert!(
                !short.is_empty() && short.chars().count() <= super::SHORT_MAX,
                "{short:?} for {:?}",
                w.title
            );
            let first = short.chars().next().unwrap();
            assert!(first.is_uppercase() && !short.ends_with('.'), "{short:?}");
            assert!(seen.insert(short), "{short:?} is given to two rules");
        }
    }

    #[test]
    fn an_unread_finding_is_titled_by_the_time_of_its_own_failed_reading() {
        let mut f = super::Found {
            id: "f-unread".into(),
            rule: "watched.shell-profile".into(),
            about: "file:machine:mac/.zshrc".into(),
            state: "open".into(),
            change: Some(super::NOT_READ.into()),
            first_seen: (1, "run-1".into()),
            last_seen: (1, "run-1".into()),
            checkout: None,
            tool: None,
            answered_at: None,
            reason: None,
            until: None,
            via: None,
            in_force: false,
            became: None,
            place: "~/.zshrc".into(),
            thing: None,
            sampled: None,
            unread_at: Some(42),
            verdicts: None,
            superseded: false,
            untold: false,
        };
        for at in [42, 86_400, 42] {
            f.unread_at = Some(at);
            let words = super::item(&f).words;
            assert!(
                words.title.contains(&crate::figures::utc(at)),
                "{}",
                words.title
            );
            assert!(matches!(words.title, std::borrow::Cow::Owned(_)));
            assert!(matches!(words.short, std::borrow::Cow::Owned(s) if !s.is_empty()));
        }
    }

    #[test]
    fn every_kind_a_finding_can_be_about_has_one_title_for_a_person_and_the_table_holds_no_other() {
        // The app, the pages and the messages show a kind by these words; a kind left out
        // would be shown by its stored name, and a title for a kind no rule raises is stale.
        for kind in super::kinds() {
            let title = super::kind_title(kind);
            assert_ne!(title, kind, "no title for {kind:?}");
            let first = title.chars().next().unwrap();
            assert!(
                first.is_uppercase() && !title.ends_with('.'),
                "{title:?} is not a short title in sentence case"
            );
        }
        let kinds = super::kinds();
        for (kind, _) in super::KIND_TITLES {
            assert!(kinds.contains(&kind), "{kind:?} is raised by no rule");
        }
        // A kind this build does not know is shown as it is stored.
        assert_eq!(
            super::kind_title("a kind from a later build"),
            "a kind from a later build"
        );
    }

    #[test]
    fn the_item_of_places_read_for_the_first_time_is_about_those_places_counted_by_kind() {
        // Its thing is what was read, projects told from the other places, never the machine.
        let read = |ids: &[&str]| -> Vec<(String, String)> {
            ids.iter()
                .map(|id| (id.to_string(), "1".to_string()))
                .collect()
        };
        let thing = |ids: &[&str]| super::first_read_thing(&read(ids));
        assert_eq!(thing(&["checkout:machine:mac/dev/shop"]), "1 project");
        assert_eq!(
            thing(&["checkout:machine:mac/dev/a", "checkout:machine:mac/dev/b"]),
            "2 projects"
        );
        assert_eq!(thing(&["file:machine:mac/.config/tool"]), "1 place");
        assert_eq!(
            thing(&[
                "checkout:machine:mac/dev/a",
                "checkout:machine:mac/dev/b",
                "file:machine:mac/.config/tool"
            ]),
            "2 projects and 1 other place"
        );
        assert_eq!(
            thing(&[
                "checkout:machine:mac/dev/a",
                "file:machine:mac/.config/tool",
                "file:machine:mac/.config/other"
            ]),
            "1 project and 2 other places"
        );
    }

    #[test]
    fn a_finding_found_again_after_an_expected_answer_opens_when_the_mark_ends_whatever_the_clock()
    {
        // No false calm. Found again is told by the order the store wrote the answer and the
        // occurrence in, never by their times: one in the same second as the answer, or after
        // the clock went back past it, opens the finding when its mark ends. One answered in the
        // second it was last seen, with nothing found since, stays closed under the ended mark.
        let dir = crate::common::Scratch::new("findings-again");
        let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
        let at = 1_791_000_000;
        let rule = "watched.authentication";
        // An event found, or a state a check holds, as a lockfile's finding is.
        let held = "component:machine:mac/dev/shop#npm/left-pad";
        let occur = |conn: &mut Connection, about: &str, at: i64| {
            let tx = conn.transaction().unwrap();
            crate::store::put_entity(&tx, about).unwrap();
            if about == held {
                let now = [super::Held {
                    about: about.to_string(),
                    found: ["CVE-2099-0001".to_string()].into(),
                    release: None,
                    read: None,
                }];
                let rule = super::EXPLOITED_VULNERABILITY;
                let before = super::found(&tx).unwrap();
                super::hold(&tx, rule, &now, &before, &|_| Ok(true), "run", at).unwrap();
            } else {
                super::occur(&tx, rule, about, "changed", "run", at).unwrap();
            }
            tx.commit().unwrap();
        };
        let expected = |conn: &mut Connection, about: &str| {
            let f = super::all(conn, at).unwrap();
            let f = f.iter().find(|f| f.about == about).unwrap();
            let tx = conn.transaction().unwrap();
            let a = super::Answer::Expected {
                reason: "invented".into(),
                days: 1,
            };
            super::answer(&tx, f, &a, crate::store::Via::Command, at, "answer").unwrap();
            tx.commit().unwrap();
        };
        let (same, back, none) = (
            "file:machine:mac/.ssh/config",
            "file:machine:mac/.zshrc",
            "file:machine:mac/.gitconfig",
        );
        for about in [same, back, none, held] {
            occur(&mut conn, about, at);
            occur(&mut conn, about, at);
            expected(&mut conn, about);
        }
        occur(&mut conn, same, at);
        occur(&mut conn, back, at - 3_600);
        occur(&mut conn, held, at);
        let after = super::all(&conn, at + 2 * 86_400).unwrap();
        let state = |about: &str| {
            after
                .iter()
                .find(|f| f.about == about)
                .unwrap()
                .state
                .clone()
        };
        assert_eq!(
            [same, back, none, held].map(state),
            ["open", "open", "expected", "open"]
        );
    }

    #[test]
    fn only_names_under_a_shipped_rule_set_prefix_load_published_rules() {
        for name in [
            "sigma:abc",
            "elastic:abc",
            "elastic-behaviour:abc",
            "immunity:abc",
        ] {
            assert!(super::is_published_rule(name), "{name}");
        }
        for name in [
            "",
            "watched.git-hook",
            "lockfiles.malicious-package",
            "verdict.suspicious:sigma:abc",
            "other:abc",
        ] {
            assert!(!super::is_published_rule(name), "{name}");
        }
    }

    #[test]
    fn rare_file_event_kinds_have_their_own_titles_for_a_person() {
        let item_of = |kind: &'static str, file_kinds| super::Item {
            id: "f0000000001".into(),
            rule: "elastic:invented".into(),
            kind,
            technique: None,
            severity: Some("high"),
            confidence: Some("low"),
            state: "open".into(),
            change: None,
            first_seen: Some(1),
            last_seen: Some(1),
            first_seen_run: "run-1".into(),
            last_seen_run: "run-1".into(),
            checkout: None,
            tool: None,
            words: super::Words {
                title: "".into(),
                short: "".into(),
                meaning: "".into(),
                advice: "".into(),
            },
            value: None,
            place: None,
            thing: None,
            about: "machine:mac".into(),
            answer: None,
            verdicts: None,
            subject: None,
            file_kinds,
        };
        assert_eq!(
            item_of(
                super::PUBLISHED_FILE_KIND,
                crate::events::FILE_DELETEEXTATTR
            )
            .kind_title(),
            "Extended attribute removed"
        );
        assert_eq!(
            item_of(
                super::PUBLISHED_FILE_KIND,
                crate::events::FILE_GATEKEEPER_OVERRIDE
            )
            .kind_title(),
            "Gatekeeper override"
        );
        assert_eq!(
            item_of(
                super::PUBLISHED_FILE_KIND,
                crate::events::FILE_CREATE_RENAME
            )
            .kind_title(),
            "File created or renamed"
        );
        assert_eq!(
            item_of(super::PUBLISHED_FILE_KIND, crate::events::FILE_CREATE).kind_title(),
            "File created or renamed"
        );
        assert_eq!(
            item_of(
                super::PUBLISHED_FILE_KIND,
                crate::events::FILE_DELETEEXTATTR | crate::events::FILE_GATEKEEPER_OVERRIDE
            )
            .kind_title(),
            "File created or renamed"
        );
        assert_eq!(
            item_of(super::PUBLISHED_FILE_KIND, 0).kind_title(),
            "File created or renamed"
        );
        assert_eq!(
            item_of(super::PUBLISHED_KIND, crate::events::FILE_DELETEEXTATTR).kind_title(),
            "Program start"
        );
    }
}
