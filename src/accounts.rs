//! The `accounts` reader: the local accounts of this Mac, who is in its administrators' group,
//! whether root can sign in, and whether the guest account is on. One reading scoped to the
//! machine, made at each full check before the store is taken.
//!
//! What is read comes from the directory service through `dscl -plist` on the local node, as
//! osquery's `users` and `user_groups` tables read it, by `/usr/bin/dscl` and never a program
//! found on PATH: for every local account its `RecordName`, `UniqueID` and `IsHidden`; for the
//! group `admin` its `GroupMembership`, `GroupMembers` and `NestedGroups`; for the account
//! `root` its `AuthenticationAuthority` and `Password`. What `dscl` prints is parsed by
//! CoreFoundation (`plist.rs`). The guest account is the key `GuestEnabled` of the login
//! window's preferences in the system's `Library/Preferences`.
//!
//! An account is keyed by its name, the first `RecordName`, never by its number: two accounts
//! may share one, and a second account with the number 0 is a new account. The name is text the
//! Mac gives, which whoever made the account chose: it is a fact's subject and object, and is
//! never put into a sentence.
//!
//! The reading is whole or none. Anything that keeps one part from being read (a call that
//! fails, runs out of time, prints nothing, prints past its cap, prints what is not a property
//! list, or exits 0 with an error) leaves the whole reading `none` with the reason, and what was
//! known before stays as it was: a part read alone would read the rest as gone.
//!
//! The rules read the run's journal entries by direction (`observed`). An entry that was added
//! counts only when an earlier reading of this reader read this machine: the first reading has
//! nothing to compare with, and is the baseline.

use crate::observed::Observed;
use crate::plist::{self, Text};
use crate::store::Statement;
use crate::tools::{Failed, Run};
use crate::traces::Extract;
use rusqlite::{Connection, params};
use std::path::Path;
use std::time::Duration;

pub const READER: &str = "accounts";
pub const KIND: &str = "local accounts";
pub const BASIS: &str = "observed";
/// The raw copy: what was taken from `dscl` and the login window's preferences, one line per
/// fact, never anything else the records hold.
pub const RAW: &str = "accounts.txt";

/// An account's number, its `UniqueID`.
/// An account of the machine, the account its subject and the machine its object. Not
/// `part_of`, which counts the components of the estate.
pub const ON: &str = "account_on";
pub const HAS_UID: &str = "has_uid";
/// Whether the login window hides an account, `yes` or `no`, from its `IsHidden`.
pub const HIDDEN: &str = "hidden_from_login_window";
/// An entry of the administrators' `GroupMembership`, a name, as a fact of that name's account:
/// the object is the list it was read from.
pub const ADMINISTRATOR: &str = "in_administrators_group";
/// An entry of the administrators' `GroupMembers` or `NestedGroups`, an identifier, as a fact of
/// the machine.
pub const ADMIN_MEMBER: &str = "administrators_group_member";
pub const ADMIN_NESTED: &str = "administrators_nested_group";
/// Root's `AuthenticationAuthority`, each value, and its `Password` attribute, as read.
pub const AUTHORITY: &str = "authentication_authority";
pub const PASSWORD: &str = "password_attribute";
/// Whether the guest account is on, `on` or `off`, as a fact of the guest account.
pub const GUEST: &str = "guest_account";

/// Every change the rules are told of, as `observed` gives them.
pub const CHANGES: [&str; 5] = [NEW, HIDDEN_NOW, ADMINISTRATOR_NEW, ROOT_CHANGED, GUEST_ON];

/// What the rules are told changed, each the kind of its findings.
pub const NEW: &str = "account added";
pub const HIDDEN_NOW: &str = "account hidden from the login window";
pub const ADMINISTRATOR_NEW: &str = "entry added to the administrators' group";
pub const ROOT_CHANGED: &str = "root account's sign-in settings";
pub const GUEST_ON: &str = "guest account turned on";

/// The name macOS gives the guest account.
pub const GUEST_NAME: &str = "Guest";
/// The name of the account with full control of every Mac.
pub const ROOT: &str = "root";
/// What the record of the administrators' group is called on every Mac.
const ADMIN_GROUP: &str = "/Groups/admin";
/// The list of `GroupMembership` that an `ADMINISTRATOR` fact names.
const MEMBERSHIP: &str = "GroupMembership";
/// The login window's preferences, under the system root.
const LOGINWINDOW: &str = "Library/Preferences/com.apple.loginwindow.plist";
const GUEST_ENABLED: &str = "GuestEnabled";

/// A local directory answers in well under a second; 30 s holds a Mac short of memory under
/// load, and a call that takes longer is a reading that failed, said as one.
const LIMIT: Duration = Duration::from_secs(30);
/// A few hundred bytes a record: 16 MiB holds tens of thousands of accounts and bounds memory.
const LIST_CAP: u64 = 16 * 1024 * 1024;
/// One record's few attributes.
const RECORD_CAP: u64 = 1024 * 1024;
/// Only the first line of an error is kept, cut short.
const STDERR_CAP: u64 = 64 * 1024;
const SHORT: usize = 80;

/// One local account as read.
#[derive(Debug, PartialEq)]
pub struct Account {
    pub name: String,
    pub uid: Option<String>,
    pub hidden: bool,
}

/// What a reading found.
#[derive(Debug)]
pub enum Found {
    Read(Seen),
    /// Not read, with why and the system's error number when it gave one.
    Failed(String, Option<i32>),
}

#[derive(Debug, Default)]
pub struct Seen {
    pub accounts: Vec<Account>,
    /// The administrators' `GroupMembership`, `GroupMembers` and `NestedGroups`, as read.
    pub membership: Vec<String>,
    pub members: Vec<String>,
    pub nested: Vec<String>,
    /// Root's `AuthenticationAuthority` values and `Password`, as read.
    pub authority: Vec<String>,
    pub password: Option<String>,
    pub guest: bool,
}

/// Reads the accounts with `dscl`, the program at `dscl`, and the guest setting under `system`.
pub fn read(dscl: &Path, system: &Path) -> Found {
    read_within(dscl, system, LIMIT)
}

/// As `read`, each call of `dscl` given at most `limit`.
fn read_within(dscl: &Path, system: &Path, limit: Duration) -> Found {
    match read_all(dscl, system, limit) {
        Ok(seen) => Found::Read(seen),
        Err((why, errno)) => Found::Failed(why, errno),
    }
}

type Why = (String, Option<i32>);

fn read_all(dscl: &Path, system: &Path, limit: Duration) -> Result<Seen, Why> {
    let attribute = |name: &str| format!("dsAttrTypeStandard:{name}");
    let (name, uid, hidden) = (
        attribute("RecordName"),
        attribute("UniqueID"),
        attribute("IsHidden"),
    );
    let list = ask(
        dscl,
        &["-readall", "/Users", "RecordName", "UniqueID", "IsHidden"],
        (LIST_CAP, limit),
    )
    .map_err(|(why, errno)| (format!("the list of accounts: {why}"), errno))?;
    let records = plist::records(&list, &[&name, &uid, &hidden])
        .map_err(|why| (format!("the list of accounts: {why}"), None))?;
    let mut seen = Seen::default();
    for record in records {
        let one = |key: &str| -> Result<Option<String>, Why> {
            match record.iter().find(|(k, _)| *k == key) {
                None => Ok(None),
                Some((_, text)) => first(text).map(Some).ok_or_else(|| {
                    (
                        format!("the list of accounts: {key} {}", plist::NOT_ENCODED),
                        None,
                    )
                }),
            }
        };
        let Some(account) = one(&name)? else {
            return Err((
                "the list of accounts: a record without a name".to_string(),
                None,
            ));
        };
        seen.accounts.push(Account {
            name: account,
            uid: one(&uid)?,
            hidden: one(&hidden)?.is_some_and(|v| hides(&v)),
        });
    }
    if seen.accounts.is_empty() {
        return Err((
            "the list of accounts: dscl listed no account".to_string(),
            None,
        ));
    }
    seen.accounts.sort_by(|a, b| a.name.cmp(&b.name));
    // A name is one account: of two records of one name, the first listed stands.
    seen.accounts.dedup_by(|b, a| a.name == b.name);

    let (membership, members, nested) = (
        attribute(MEMBERSHIP),
        attribute("GroupMembers"),
        attribute("NestedGroups"),
    );
    let group = record(
        (dscl, limit),
        ADMIN_GROUP,
        &[MEMBERSHIP, "GroupMembers", "NestedGroups"],
        &[&membership, &members, &nested],
        "the administrators' group",
    )?;
    seen.membership = list_of(&group, &membership);
    seen.members = list_of(&group, &members);
    seen.nested = list_of(&group, &nested);

    let (authority, password) = (attribute("AuthenticationAuthority"), attribute("Password"));
    let root = record(
        (dscl, limit),
        "/Users/root",
        &["AuthenticationAuthority", "Password"],
        &[&authority, &password],
        "the root account",
    )?;
    seen.authority = list_of(&root, &authority);
    seen.password = list_of(&root, &password).into_iter().next();

    seen.guest = guest(system)?;
    Ok(seen)
}

/// The attributes `keys` of the record at `path`, each as all its values, or why not.
fn record(
    (dscl, limit): (&Path, Duration),
    path: &str,
    attributes: &[&str],
    keys: &[&str],
    what: &str,
) -> Result<Vec<(String, Vec<String>)>, Why> {
    let mut args = vec!["-read", path];
    args.extend(attributes);
    let bytes =
        ask(dscl, &args, (RECORD_CAP, limit)).map_err(|(why, e)| (format!("{what}: {why}"), e))?;
    let texts = plist::texts(&bytes, keys).map_err(|why| (format!("{what}: {why}"), None))?;
    let mut out = Vec::new();
    for (key, text) in texts {
        let values =
            all(&text).ok_or_else(|| (format!("{what}: {key} {}", plist::NOT_ENCODED), None))?;
        out.push((key.to_string(), values));
    }
    Ok(out)
}

fn list_of(record: &[(String, Vec<String>)], key: &str) -> Vec<String> {
    let mut values: Vec<String> = (record.iter())
        .filter(|(k, _)| k == key)
        .flat_map(|(_, v)| v.clone())
        .collect();
    values.sort();
    values.dedup();
    values
}

/// Every value of an attribute, as `dscl -plist` gives one: an array of strings.
fn all(text: &Text) -> Option<Vec<String>> {
    match text {
        Text::One(s) => Some(vec![s.clone()]),
        Text::List(items) => items.iter().cloned().collect(),
        _ => None,
    }
}

/// The first value of an attribute.
fn first(text: &Text) -> Option<String> {
    all(text)?.into_iter().next()
}

/// Whether an `IsHidden` value hides the account, read as `NSString.boolValue` reads a string:
/// after spaces, a sign and zeros, a `Y`, `y`, `T`, `t` or a digit from 1 to 9.
pub fn hides(value: &str) -> bool {
    let s = value.trim_start();
    let s = s.strip_prefix(['+', '-']).unwrap_or(s);
    let s = s.trim_start_matches('0');
    matches!(s.chars().next(), Some('Y' | 'y' | 'T' | 't' | '1'..='9'))
}

/// Whether the guest account is on: `GuestEnabled` true. A preferences file that is not there,
/// or that does not hold the key, is the default, off.
fn guest(system: &Path) -> Result<bool, Why> {
    use crate::open::{CAP, Reach, Refused, read};
    let what = "the login window's settings";
    let bytes = match read(&system.join(LOGINWINDOW), Reach::Own, CAP) {
        Err(Refused::Look(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(refused) => {
            let errno = match &refused {
                Refused::Look(e) | Refused::Failed(e) => e.raw_os_error(),
                _ => None,
            };
            return Err((format!("{what}: {refused}"), errno));
        }
        Ok(bytes) => bytes,
    };
    match plist::boolean(&bytes, GUEST_ENABLED) {
        Err(why) => Err((format!("{what}: {why}"), None)),
        Ok(None) => Ok(false),
        Ok(Some(Some(on))) => Ok(on),
        Ok(Some(None)) => Err((
            format!("{what}: {GUEST_ENABLED} holds a value this version does not read"),
            None,
        )),
    }
}

/// Runs `dscl -plist . <args>` on the local node and returns what it printed, or why it gave
/// nothing to read.
fn ask(dscl: &Path, args: &[&str], (cap, limit): (u64, Duration)) -> Result<Vec<u8>, Why> {
    let out = Run::new(dscl, limit)
        .args(["-plist", "."])
        .args(args)
        .stdout(cap)
        .stderr(STDERR_CAP)
        .output()
        .map_err(|e| match e {
            Failed::Start(err) => (
                format!("cannot run {}: {err}", dscl.display()),
                err.raw_os_error(),
            ),
            other => (format!("dscl {other}"), other.errno()),
        })?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        return Err((
            format!("dscl exited with {} ({})", out.status, short(&stderr)),
            None,
        ));
    }
    if !stderr.trim().is_empty() {
        return Err((format!("dscl reported an error: {}", short(&stderr)), None));
    }
    if out.stdout.iter().all(u8::is_ascii_whitespace) {
        return Err(("dscl printed nothing".to_string(), None));
    }
    Ok(out.stdout)
}

/// The first line of a tool's error, cut short.
fn short(stderr: &str) -> String {
    let Some(first) = stderr.lines().map(str::trim).find(|l| !l.is_empty()) else {
        return "no reason given".to_string();
    };
    match first.char_indices().nth(SHORT) {
        Some((i, _)) => format!("{}…", &first[..i]),
        None => first.to_string(),
    }
}

/// A value kept only by its digest, in the words of a watched value (`watched::Content::Value`).
fn digest(value: &str) -> String {
    let hash = format!("sha256:{}", crate::sha256::hex(value.as_bytes()));
    (crate::watched::Content::Value(hash).literal()).expect("a value has its literal")
}

/// The id of the account `name` on `machine`.
pub fn subject(machine: &str, name: &str) -> String {
    format!("account:{machine}/{name}")
}

impl Seen {
    /// The extract kept as raw input and the facts, each resting on its line of the extract
    /// (`raw_file`, relative to the store's folder).
    pub fn statements(&self, machine: &str) -> (String, Vec<(usize, Statement)>) {
        let mut extract = Extract::default();
        let mut out = Vec::new();
        let mut fact = |subject: String, predicate: &'static str, object: String, line: usize| {
            out.push((
                line,
                Statement {
                    subject,
                    predicate,
                    object,
                    source_ref: String::new(),
                },
            ));
        };
        let yes = |b: bool| if b { "yes" } else { "no" }.to_string();
        for a in &self.accounts {
            let n = extract.add(&format!(
                "account\t{}\t{}\t{}",
                a.name,
                a.uid.as_deref().unwrap_or(""),
                yes(a.hidden)
            ));
            let id = subject(machine, &a.name);
            fact(id.clone(), ON, machine.to_string(), n);
            if let Some(uid) = &a.uid {
                fact(id.clone(), HAS_UID, uid.clone(), n);
            }
            fact(id, HIDDEN, yes(a.hidden), n);
        }
        for name in &self.membership {
            let n = extract.add(&format!("admin\t{MEMBERSHIP}\t{name}"));
            fact(
                subject(machine, name),
                ADMINISTRATOR,
                MEMBERSHIP.to_string(),
                n,
            );
        }
        for (list, predicate, values) in [
            ("GroupMembers", ADMIN_MEMBER, &self.members),
            ("NestedGroups", ADMIN_NESTED, &self.nested),
        ] {
            for v in values {
                let n = extract.add(&format!("admin\t{list}\t{v}"));
                fact(machine.to_string(), predicate, v.clone(), n);
            }
        }
        // Root's sign-in values are kept only as digests, as a watched value is: a legacy hash
        // or a machine's own identifier never reaches the store, the raw input or the journal.
        // Each value has its own fact, so their order makes no change.
        let root = subject(machine, ROOT);
        for (attribute, predicate, values) in [
            ("AuthenticationAuthority", AUTHORITY, &self.authority[..]),
            ("Password", PASSWORD, self.password.as_slice()),
        ] {
            for v in values {
                let digest = digest(v);
                let n = extract.add(&format!("root\t{attribute}\t{digest}"));
                fact(root.clone(), predicate, digest, n);
            }
        }
        let on = if self.guest { "on" } else { "off" };
        let n = extract.add(&format!("guest\t{GUEST_ENABLED}\t{on}"));
        fact(subject(machine, GUEST_NAME), GUEST, on.to_string(), n);
        (extract.into_text(), out)
    }
}

/// A journal entry of this reader: entry, subject, predicate, old value, new value.
type Entry = (String, String, String, Option<String>, Option<String>);

/// What the rules read of a run of this reader on `machine`, from its journal entries by
/// direction: an account added whose name does not begin with `_`, an account hidden, an entry
/// added to the administrators' group, any change of root's sign-in settings, and the guest
/// account turned on. An account that went away, an entry that left the group and the guest
/// turned off are in the journal and raise nothing. Nothing counts unless an earlier reading of
/// this reader read this machine.
pub fn observed(conn: &Connection, run_id: &str, machine: &str) -> rusqlite::Result<Vec<Observed>> {
    if !crate::store::read_before(conn, READER, machine, KIND, run_id)? {
        return Ok(Vec::new());
    }
    let entries: Vec<Entry> = conn
        .prepare(
            "SELECT entry, subject, predicate, old_value, new_value FROM journal
             WHERE run_id = ?1 AND reader = ?2 AND scope = ?3
               AND entry IN ('added', 'changed', 'removed')
             ORDER BY seq",
        )?
        .query_map(params![run_id, READER, machine], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let prefix = format!("account:{machine}/");
    let name = |subject: &str| subject.strip_prefix(&prefix).map(str::to_string);
    let has = |entry: &str, subject: &str, predicate: &str, new: Option<&str>| {
        entries.iter().any(|(e, s, p, _, n)| {
            e == entry && s == subject && p == predicate && (new.is_none() || n.as_deref() == new)
        })
    };
    let guest = subject(machine, GUEST_NAME);
    let guest_on = entries.iter().any(|(e, s, p, _, n)| {
        e != "removed" && *s == guest && p == GUEST && n.as_deref() == Some("on")
    });
    let mut out: Vec<Observed> = Vec::new();
    let mut push = |change: &'static str, place: &str, file: &str| {
        if !out.iter().any(|o| o.place == place && o.file == file) {
            out.push(Observed {
                change,
                place: place.to_string(),
                file: file.to_string(),
            });
        }
    };
    for (entry, subject, predicate, old, new) in &entries {
        let new = new.as_deref();
        let service = name(subject).is_some_and(|n| n.starts_with('_'));
        let added_now = has("added", subject, ON, None);
        match (entry.as_str(), predicate.as_str()) {
            // A new account hidden is told as hidden alone; the guest account macOS adds when
            // the guest is turned on is told as the guest turned on alone.
            ("added", ON)
                if !service
                    && !has("added", subject, HIDDEN, Some("yes"))
                    && !(guest_on && *subject == guest) =>
            {
                push("new", NEW, subject)
            }
            ("added", HIDDEN) if new == Some("yes") && !(service && added_now) => {
                push("new", HIDDEN_NOW, subject)
            }
            ("changed", HIDDEN) if new == Some("yes") && old.as_deref() != Some("yes") => {
                push("changed", HIDDEN_NOW, subject)
            }
            ("added", ADMINISTRATOR) => push("new", ADMINISTRATOR_NEW, subject),
            // One entry of the machine for each list, whose values are joined: an entry was
            // added when one of the list's values was put in force by this run.
            ("added" | "changed", ADMIN_MEMBER | ADMIN_NESTED)
                if put_in_force(conn, run_id, machine, predicate)? =>
            {
                push("new", ADMINISTRATOR_NEW, subject)
            }
            (_, AUTHORITY | PASSWORD) => push("changed", ROOT_CHANGED, subject),
            ("added" | "changed", GUEST) if new == Some("on") => push("changed", GUEST_ON, subject),
            _ => {}
        }
    }
    Ok(out)
}

/// Whether this run put in force a value of `predicate` of `machine` that was not in force
/// before it: the values of one list are compared by the store's rows, never by splitting the
/// journal's joined text, since a value may hold the text that joins them.
fn put_in_force(
    conn: &Connection,
    run_id: &str,
    machine: &str,
    predicate: &str,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM assertion
                        WHERE layer = 'live' AND reader = ?1 AND scope = ?2 AND kind = ?3
                          AND subject = ?2 AND predicate = ?4 AND run_id = ?5)",
        params![READER, machine, KIND, predicate, run_id],
        |r| r.get(0),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::common::Scratch;
    use std::os::unix::fs::PermissionsExt;

    /// A `dscl` -plist answer: a dictionary of attributes, each an array of strings.
    fn dict(attributes: &[(&str, &[&str])]) -> String {
        let mut out = String::from("<dict>");
        for (key, values) in attributes {
            out += &format!("<key>dsAttrTypeStandard:{key}</key><array>");
            for v in *values {
                out += &format!("<string>{v}</string>");
            }
            out += "</array>";
        }
        out + "</dict>"
    }

    fn plist(body: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">{body}</plist>\n"
        )
    }

    /// The usual answers: two accounts, one of them hidden, one administrator, root closed.
    fn answers() -> [String; 3] {
        let users = format!(
            "<array>{}{}</array>",
            dict(&[("RecordName", &["example-person"]), ("UniqueID", &["501"])]),
            dict(&[
                ("RecordName", &["example-hidden"]),
                ("UniqueID", &["502"]),
                ("IsHidden", &["1"]),
            ]),
        );
        [
            plist(&users),
            plist(&dict(&[("GroupMembership", &["root", "example-person"])])),
            plist(&dict(&[("Password", &["*"])])),
        ]
    }

    /// A stand-in for `dscl` in `dir` that prints `answers` for the list of accounts, the
    /// administrators' group and root, and does `also` first.
    fn stand_in(dir: &Path, answers: &[String; 3], also: &str) -> std::path::PathBuf {
        for (name, answer) in ["users", "admin", "root"].iter().zip(answers) {
            std::fs::write(dir.join(name), answer).unwrap();
        }
        let path = dir.join("dscl");
        let body = format!(
            "#!/bin/sh\n{also}\nd=\"$(dirname \"$0\")\"\ncase \"$*\" in\n*-readall*/Users*) exec /bin/cat \"$d/users\" ;;\n*/Groups/admin*) exec /bin/cat \"$d/admin\" ;;\n*/Users/root*) exec /bin/cat \"$d/root\" ;;\nesac\nexit 1\n"
        );
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[test]
    fn the_accounts_their_hiding_the_administrators_root_and_the_guest_are_read_as_dscl_gives_them()
    {
        let dir = Scratch::new("accounts-read");
        let dscl = stand_in(&dir.0, &answers(), "");
        let prefs = dir.0.join("Library/Preferences");
        std::fs::create_dir_all(&prefs).unwrap();
        std::fs::write(
            prefs.join("com.apple.loginwindow.plist"),
            plist("<dict><key>GuestEnabled</key><true/></dict>"),
        )
        .unwrap();
        let Found::Read(seen) = read(&dscl, &dir.0) else {
            panic!("not read")
        };
        let accounts: Vec<(&str, Option<&str>, bool)> = (seen.accounts.iter())
            .map(|a| (a.name.as_str(), a.uid.as_deref(), a.hidden))
            .collect();
        assert_eq!(
            accounts,
            [
                ("example-hidden", Some("502"), true),
                ("example-person", Some("501"), false)
            ]
        );
        assert_eq!(seen.membership, ["example-person", "root"]);
        assert_eq!(seen.password.as_deref(), Some("*"));
        assert!(seen.authority.is_empty());
        assert!(seen.guest);
        // No preferences file is the default: the guest is off.
        let empty = Scratch::new("accounts-no-prefs");
        let Found::Read(seen) = read(&dscl, &empty.0) else {
            panic!("not read")
        };
        assert!(!seen.guest);
    }

    /// No false calm: whatever leaves the accounts not known is a reading that failed, with its
    /// reason, and never a list with fewer accounts.
    #[test]
    fn an_answer_that_is_not_a_whole_list_is_a_reading_that_failed() {
        let [users, admin, root] = answers();
        let not_plist = "dsAttrTypeStandard:RecordName: example-person\n".to_string();
        let cases: [(&str, [String; 3], &str); 10] = [
            ("empty", [String::new(), admin.clone(), root.clone()], ""),
            ("blank", ["\n \n".into(), admin.clone(), root.clone()], ""),
            ("not a plist", [not_plist, admin.clone(), root.clone()], ""),
            (
                "a record, not a list",
                [
                    plist(&dict(&[("RecordName", &["x"])])),
                    admin.clone(),
                    root.clone(),
                ],
                "",
            ),
            (
                "no account",
                [plist("<array/>"), admin.clone(), root.clone()],
                "",
            ),
            (
                "a record without a name",
                [
                    plist(&format!(
                        "<array>{}</array>",
                        dict(&[("UniqueID", &["501"])])
                    )),
                    admin.clone(),
                    root.clone(),
                ],
                "",
            ),
            (
                "an error with exit 0",
                [users.clone(), admin.clone(), root.clone()],
                "echo 'DS Error: -14009 (eDSUnknownNodeName)' >&2",
            ),
            (
                "exit 1",
                [users.clone(), admin.clone(), root.clone()],
                "exit 1",
            ),
            (
                "the group not read",
                [users.clone(), String::new(), root.clone()],
                "",
            ),
            (
                "over the cap",
                [users.clone(), admin.clone(), root.clone()],
                "case \"$*\" in *-readall*) /usr/bin/head -c 17000000 /dev/zero; exit 0 ;; esac",
            ),
        ];
        for (case, answers, also) in cases {
            let dir = Scratch::new("accounts-failed");
            let dscl = stand_in(&dir.0, &answers, also);
            match read(&dscl, &dir.0) {
                Found::Failed(why, _) => assert!(!why.is_empty(), "{case}"),
                Found::Read(seen) => panic!("{case}: {seen:?}"),
            }
        }
        // A tool that does not answer in time, and one that is not there.
        let dir = Scratch::new("accounts-slow");
        let slow = stand_in(&dir.0, &answers(), "/bin/sleep 5");
        let started = std::time::Instant::now();
        assert!(matches!(
            read_within(&slow, &dir.0, Duration::from_millis(300)),
            Found::Failed(..)
        ));
        assert!(started.elapsed() < Duration::from_secs(4));
        let gone = dir.0.join("no-dscl");
        assert!(matches!(read(&gone, &dir.0), Found::Failed(_, Some(_))));
        // A guest setting that is not a yes or no.
        let prefs = dir.0.join("Library/Preferences");
        std::fs::create_dir_all(&prefs).unwrap();
        std::fs::write(
            prefs.join("com.apple.loginwindow.plist"),
            plist("<dict><key>GuestEnabled</key><string>yes</string></dict>"),
        )
        .unwrap();
        let dscl = stand_in(&dir.0, &answers(), "");
        assert!(matches!(read(&dscl, &dir.0), Found::Failed(..)));
    }

    #[test]
    fn an_is_hidden_value_hides_an_account_as_a_string_reads_as_true() {
        for v in ["1", "YES", "yes", "true", "T", " 1", "+1", "007", "9"] {
            assert!(hides(v), "{v}");
        }
        for v in ["0", "NO", "no", "false", "", " ", "000", "-0", "x1"] {
            assert!(!hides(v), "{v}");
        }
    }

    #[test]
    fn an_error_of_dscl_is_its_first_line_cut_short() {
        let long = format!("\n  {}\nsecond", "x".repeat(200));
        assert_eq!(short(&long), format!("{}…", "x".repeat(SHORT)));
        assert_eq!(short(""), "no reason given");
    }
}
