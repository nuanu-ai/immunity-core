//! The `accounts` reader: the local accounts of this Mac, who is in its administrators' group,
//! whether root can sign in, and whether the guest account is on. One reading scoped to the
//! machine, made at each full check before the store is taken.
//!
//! What is read comes from the directory service through `dscl -plist` on the local node, as
//! osquery's `users` and `user_groups` tables read it, by `/usr/bin/dscl` and never a program
//! found on PATH: for every local account its `RecordName`, `UniqueID`, `IsHidden` and
//! `GeneratedUID`; for the group `admin` its `GroupMembership`, `GroupMembers` and
//! `NestedGroups`; for the account `root` its `AuthenticationAuthority` and `Password`. An
//! attribute is taken by its name whichever prefix `dscl` gives it, `dsAttrTypeStandard:` or
//! `dsAttrTypeNative:`. What `dscl` prints is parsed by CoreFoundation (`plist.rs`). The guest
//! account is the key `GuestEnabled` of the login window's preferences in the system's
//! `Library/Preferences`.
//!
//! An account is keyed by its name, the first `RecordName`, never by its number: two accounts
//! may share one, including the number 0. Whoever made the account chose its name. The name
//! is a fact's subject and object and is never put into a sentence.
//! An entry of the administrators' group by an identifier is the
//! membership of every local account whose `GeneratedUID` it is; one no local account has, and a
//! nested group, is an entry of its own (`entry`).
//!
//! The reading is whole or none. It is whole only when each answer is shown to be whole: all of
//! what `dscl` printed is one property list, every account has a name, two records of one name
//! are the same record, root is among the accounts, the group has a member and root's record
//! holds one of the attributes asked for. Anything else, and a call that fails, runs out of time,
//! prints nothing or prints past its cap, leaves the whole reading `none` with the reason, and
//! what was known before stays as it was: a part read alone would read the rest as gone.
//!
//! The rules read the run's journal entries by direction (`observed`). An entry that was added
//! counts only when an earlier reading of this reader read this machine: the first reading has
//! nothing to compare with, and is the baseline. The facts name an administrator by its account;
//! that an identifier was a member before is read from the last raw extract (`still_members`).

use crate::observed::Observed;
use crate::plist::{self, Text};
use crate::store::Statement;
use crate::tools::{Failed, Run, short};
use crate::traces::Extract;
use rusqlite::{Connection, params};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::time::Duration;

pub const READER: &str = "accounts";
pub const KIND: &str = "local accounts";
pub const BASIS: &str = "observed";
/// The raw copy: what was taken from `dscl` and the login window's preferences, one line per
/// fact, never anything else the records hold.
pub const RAW: &str = "accounts.txt";

/// An account of the machine, the account its subject and the machine its object. Not
/// `part_of`, which counts the components of the estate.
pub const ON: &str = "account_on";
/// An account's number, its `UniqueID`.
pub const HAS_UID: &str = "has_uid";
/// Whether the login window hides an account, `yes` or `no`, from its `IsHidden`.
pub const HIDDEN: &str = "hidden_from_login_window";
/// An entry of the administrators' group, as a fact of the account it names or of the entry
/// itself (`entry`): the object is the list it was read from, `GroupMembership` for a name,
/// `GroupMembers` for an identifier, `NestedGroups` for a group's identifier.
pub const ADMINISTRATOR: &str = "in_administrators_group";
/// Root's `AuthenticationAuthority` and `Password`, each one digest of all its values in order.
pub const AUTHORITY: &str = "authentication_authority";
pub const PASSWORD: &str = "password_attribute";
/// Whether the guest account is on, `on` or `off`, as a fact of the guest account.
pub const GUEST: &str = "guest_account";

/// Every change the rules are told of, as `observed` gives them.
pub const CHANGES: [&str; 7] = [
    NEW,
    HIDDEN_NOW,
    ADMINISTRATOR_NEW,
    ROOT_CHANGED,
    GUEST_ON,
    GONE,
    ROOT_NUMBER,
];

/// What the rules are told changed, each the kind of its findings.
pub const NEW: &str = "account added";
pub const HIDDEN_NOW: &str = "account hidden from the login window";
pub const ADMINISTRATOR_NEW: &str = "entry added to the administrators' group";
pub const ROOT_CHANGED: &str = "root account's sign-in settings";
pub const GUEST_ON: &str = "guest account turned on";
pub const GONE: &str = "account gone";
pub const ROOT_NUMBER: &str = "account with root's number";

/// The name macOS gives the guest account.
pub const GUEST_NAME: &str = "Guest";
/// The name of the account with full control of every Mac.
pub const ROOT: &str = "root";
/// What the record of the administrators' group is called on every Mac.
const ADMIN_GROUP: &str = "/Groups/admin";
/// The three lists of the administrators' group.
const MEMBERSHIP: &str = "GroupMembership";
const MEMBERS: &str = "GroupMembers";
const NESTED: &str = "NestedGroups";
/// The two prefixes `dscl` gives an attribute's name: Apple's standard name, or the name the
/// local directory keeps it under where it has no standard one, as `IsHidden`.
const PREFIXES: [&str; 2] = ["dsAttrTypeStandard:", "dsAttrTypeNative:"];
/// The login window's preferences, under the system root.
const LOGINWINDOW: &str = "Library/Preferences/com.apple.loginwindow.plist";
const GUEST_ENABLED: &str = "GuestEnabled";
/// The closing tag of an XML property list, which `dscl -plist` prints.
const END: &[u8] = b"</plist>";

/// A local directory answers in well under a second; 30 s holds a Mac short of memory under
/// load, and a call that takes longer is a reading that failed, said as one.
const LIMIT: Duration = Duration::from_secs(30);
/// A few hundred bytes a record: 16 MiB holds tens of thousands of accounts and bounds memory.
const LIST_CAP: u64 = 16 * 1024 * 1024;
/// What the list of accounts may come to once parsed, records and their text together
/// (`plist::records`): twice the cap, about 50,000 records of the attributes asked, more than
/// the tens of thousands of accounts the cap is for, and a bound on memory that tiny records
/// printed within the cap would not keep.
const LIST_BUDGET: usize = 2 * LIST_CAP as usize;
/// One record's few attributes.
const RECORD_CAP: u64 = 1024 * 1024;
/// Only the first line of an error is kept, cut short, as the readers of `brew` and `tailscale`
/// keep it.
const STDERR_CAP: u64 = 64 * 1024;

/// One local account as read.
#[derive(Debug, PartialEq)]
pub struct Account {
    pub name: String,
    pub uid: Option<String>,
    pub hidden: bool,
    /// Its `GeneratedUID`, the identifier `GroupMembers` names it by.
    pub guid: Option<String>,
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
    /// Root's `AuthenticationAuthority` and `Password` values in the order read, `None` where
    /// the record holds no such attribute.
    pub authority: Option<Vec<String>>,
    pub password: Option<Vec<String>>,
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

/// The keys an attribute may be given under, each prefix once.
fn keys(names: &[&str]) -> Vec<String> {
    (names.iter())
        .flat_map(|n| PREFIXES.iter().map(move |p| format!("{p}{n}")))
        .collect()
}

/// Every value of the attribute `name` in `texts`, whichever prefix it has, `None` when it holds
/// none. An attribute is there only when it holds a value: one given as an empty array is the
/// same as one left out, here and so at every use. One given under both prefixes with different
/// values, or that is not a list of strings, is why not.
fn attribute(texts: &[(&str, Text)], name: &str) -> Result<Option<Vec<String>>, String> {
    let mut found: Option<Vec<String>> = None;
    for (key, text) in texts {
        if !PREFIXES.iter().any(|p| key.strip_prefix(p) == Some(name)) {
            continue;
        }
        let values = all(text).ok_or_else(|| format!("{name} {}", plist::NOT_ENCODED))?;
        if values.is_empty() {
            continue;
        }
        match &found {
            Some(other) if *other != values => {
                return Err(format!("{name} given twice with different values"));
            }
            _ => found = Some(values),
        }
    }
    Ok(found)
}

fn read_all(dscl: &Path, system: &Path, limit: Duration) -> Result<Seen, Why> {
    let what = |why: String| (format!("the list of accounts: {why}"), None);
    let asked = ["RecordName", "UniqueID", "IsHidden", "GeneratedUID"];
    let mut args = vec!["-readall", "/Users"];
    args.extend(asked);
    let list = ask(dscl, &args, (LIST_CAP, limit))
        .map_err(|(why, errno)| (format!("the list of accounts: {why}"), errno))?;
    let names = keys(&asked);
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let records =
        plist::records(&list, &names, LIST_BUDGET).map_err(|why| what(why.to_string()))?;
    let mut seen = Seen::default();
    let mut by_name: BTreeMap<String, Account> = BTreeMap::new();
    for record in records {
        let one = |name: &str| -> Result<Option<String>, Why> {
            Ok(attribute(&record, name)
                .map_err(what)?
                .and_then(|v| v.into_iter().next()))
        };
        let Some(name) = one("RecordName")?.filter(|n| !n.is_empty()) else {
            return Err(what("a record without a name".to_string()));
        };
        let account = Account {
            name: name.clone(),
            uid: one("UniqueID")?,
            hidden: one("IsHidden")?.is_some_and(|v| hides(&v)),
            guid: one("GeneratedUID")?,
        };
        match by_name.get(&name) {
            // A name is one account: two records of one name that differ are not a list.
            Some(before) if *before != account => {
                return Err(what("two different records of one name".to_string()));
            }
            _ => {
                by_name.insert(name, account);
            }
        }
    }
    if !by_name.contains_key(ROOT) {
        return Err(what("root is not among them".to_string()));
    }
    seen.accounts = by_name.into_values().collect();

    let what = "the administrators' group";
    let group = record(
        (dscl, limit),
        ADMIN_GROUP,
        &[MEMBERSHIP, MEMBERS, NESTED],
        what,
    )?;
    // The group always holds root: one with no member at all is not believed.
    if group.values().all(Option::is_none) {
        return Err((format!("{what}: no member at all"), None));
    }
    let sorted = |list: &str| {
        let mut values = group[list].clone().unwrap_or_default();
        values.sort();
        values.dedup();
        values
    };
    (seen.membership, seen.members, seen.nested) =
        (sorted(MEMBERSHIP), sorted(MEMBERS), sorted(NESTED));

    let what = "the root account";
    let authority = "AuthenticationAuthority";
    let mut root = record((dscl, limit), "/Users/root", &[authority, "Password"], what)?;
    if root.values().all(Option::is_none) {
        return Err((format!("{what}: none of the attributes asked for"), None));
    }
    // In the order read: an earlier authority takes precedence over a later one.
    seen.authority = root.remove(authority).flatten();
    seen.password = root.remove("Password").flatten();

    seen.guest = guest(system)?;
    Ok(seen)
}

/// The attributes `names` of the record at `path`, each as all its values in the order read
/// or `None` where the record does not hold it, or why not.
fn record(
    (dscl, limit): (&Path, Duration),
    path: &str,
    names: &[&str],
    what: &str,
) -> Result<BTreeMap<String, Option<Vec<String>>>, Why> {
    let mut args = vec!["-read", path];
    args.extend(names);
    let bytes =
        ask(dscl, &args, (RECORD_CAP, limit)).map_err(|(why, e)| (format!("{what}: {why}"), e))?;
    let keys = keys(names);
    let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
    let texts = plist::texts(&bytes, &keys).map_err(|why| (format!("{what}: {why}"), None))?;
    let mut out = BTreeMap::new();
    for name in names {
        let values = attribute(&texts, name).map_err(|why| (format!("{what}: {why}"), None))?;
        out.insert(name.to_string(), values);
    }
    Ok(out)
}

/// Every value of an attribute, as `dscl -plist` gives one: an array of strings.
fn all(text: &Text) -> Option<Vec<String>> {
    match text {
        Text::List(items) => items.iter().cloned().collect(),
        _ => None,
    }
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
    // CoreFoundation parses the first property list in what it is given and lets anything after
    // it be: an error printed after a list cut short would pass as the list. All of what was
    // printed is taken only when it ends with the list's closing tag and holds that tag once.
    let printed = out.stdout.trim_ascii_end();
    let ends = printed.windows(END.len()).filter(|w| *w == END).count();
    if !printed.ends_with(END) || ends != 1 {
        return Err((
            "dscl printed something other than one property list".to_string(),
            None,
        ));
    }
    Ok(out.stdout)
}

/// Values kept only by one digest of them all in their order, in the words of a watched value
/// (`watched::Content::Value`). Each value is preceded by its length in bytes, so that no two
/// lists of values make one text: `a`,`bc` and `ab`,`c` differ.
fn digest(values: &[String]) -> String {
    let joined: String = values.iter().map(|v| format!("{}:{v}", v.len())).collect();
    let hash = format!("sha256:{}", crate::sha256::hex(joined.as_bytes()));
    (crate::watched::Content::Value(hash).literal()).expect("a value has its literal")
}

/// The id of the account `name` on `machine`.
pub fn subject(machine: &str, name: &str) -> String {
    format!("account:{machine}/{name}")
}

/// The entity type of an entry of the administrators' group that names no local account.
pub const ENTRY: &str = "admin_entry";

/// The id of an entry of the administrators' group on `machine` that names no local account:
/// an identifier in `GroupMembers` no local account has, or a nested group. Each has an id of its
/// own, so that an answer about one is about no other.
pub fn entry(machine: &str, identifier: &str) -> String {
    format!("{ENTRY}:{machine}/{identifier}")
}

/// The name or identifier an account's or an entry's id holds, as the directory gave it, and the
/// list of the administrators' group it is in where `lists` says so. `None` for any other id.
pub fn named(id: &str) -> Option<&str> {
    let rest =
        (id.strip_prefix("account:")).or_else(|| id.strip_prefix(&format!("{ENTRY}:")[..]))?;
    rest.split_once('/').map(|(_, name)| name)
}

/// The lists of the administrators' group an account or an entry was in as last read, as the
/// store holds them: a reading that failed since keeps them.
pub fn lists(conn: &Connection, id: &str) -> rusqlite::Result<Vec<String>> {
    conn.prepare(
        "SELECT object FROM assertion WHERE layer = 'live' AND reader = ?1 AND subject = ?2
           AND predicate = ?3 ORDER BY object",
    )?
    .query_map(params![READER, id, ADMINISTRATOR], |r| r.get(0))?
    .collect()
}

/// Text as the raw extract holds it: a tab, a line feed, a carriage return and every other
/// character that is not shown written out, and the backslash doubled, as the contract writes
/// text from the Mac (`escaped::whole`), so that no field moves and no two names look alike.
fn field(text: &str) -> String {
    crate::escaped::whole(text)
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
                "account\t{}\t{}\t{}\t{}",
                field(&a.name),
                field(a.uid.as_deref().unwrap_or("")),
                yes(a.hidden),
                field(a.guid.as_deref().unwrap_or(""))
            ));
            let id = subject(machine, &a.name);
            fact(id.clone(), ON, machine.to_string(), n);
            if let Some(uid) = &a.uid {
                fact(id.clone(), HAS_UID, uid.clone(), n);
            }
            fact(id, HIDDEN, yes(a.hidden), n);
        }
        // An identifier is the membership of every local account that has it; one of no local
        // account, and a nested group, is an entry of its own.
        let mut held = HashSet::new();
        let mut member = |of: String, list: &'static str, n: usize| {
            if held.insert((of.clone(), list)) {
                fact(of, ADMINISTRATOR, list.to_string(), n);
            }
        };
        let mut line =
            |list, value: &String| extract.add(&format!("admin\t{list}\t{}", field(value)));
        for name in &self.membership {
            member(subject(machine, name), MEMBERSHIP, line(MEMBERSHIP, name));
        }
        for id in &self.members {
            let n = line(MEMBERS, id);
            let mut of = (self.accounts.iter())
                .filter(|a| a.guid.as_ref() == Some(id))
                .peekable();
            if of.peek().is_none() {
                member(entry(machine, id), MEMBERS, n);
            }
            of.for_each(|a| member(subject(machine, &a.name), MEMBERS, n));
        }
        for id in &self.nested {
            member(entry(machine, id), NESTED, line(NESTED, id));
        }
        // Root's sign-in values are kept only as digests, as a watched value is: a legacy hash
        // or a machine's own identifier never reaches the store, the raw input or the journal.
        // One digest of all the values of an attribute in their order, so that a value added,
        // taken away or moved is a change.
        let root = subject(machine, ROOT);
        for (attribute, predicate, values) in [
            ("AuthenticationAuthority", AUTHORITY, &self.authority),
            ("Password", PASSWORD, &self.password),
        ] {
            if let Some(values) = values {
                let digest = digest(values);
                let n = extract.add(&format!("root\t{attribute}\t{digest}"));
                fact(root.clone(), predicate, digest, n);
            }
        }
        let on = if self.guest { "on" } else { "off" };
        let n = extract.add(&format!("guest\t{GUEST_ENABLED}\t{on}"));
        fact(subject(machine, GUEST_NAME), GUEST, on.to_string(), n);
        (extract.into_text(), out)
    }

    /// The accounts and entries whose identifier was in the administrators' group in the reading
    /// `before`, its raw extract, by a name or bare: a record that went and left its identifier,
    /// or an account renamed. An account held before under its name, one that shares the
    /// identifier with another, and one that takes an identifier no account had are not among
    /// them: each gains the rights.
    pub fn still_members(&self, machine: &str, before: &str) -> HashSet<String> {
        let lines: Vec<Vec<&str>> = before.lines().map(|l| l.split('\t').collect()).collect();
        let (mut held, mut names, mut was) = (HashSet::new(), HashSet::new(), HashSet::new());
        let mut owned = HashSet::new();
        for line in &lines {
            match line[..] {
                ["account", name, _, _, id] => _ = (held.insert(name), owned.insert(id)),
                ["admin", MEMBERSHIP, name] => _ = names.insert(name),
                ["admin", MEMBERS, id] => _ = was.insert(id),
                _ => {}
            }
        }
        was.extend(lines.iter().filter_map(|line| match line[..] {
            ["account", name, _, _, id] if !id.is_empty() && names.contains(name) => Some(id),
            _ => None,
        }));
        let member = |id: &str| was.contains(field(id).as_str());
        let alone = |a: &Account| self.accounts.iter().filter(|o| o.guid == a.guid).count() == 1;
        let renamed = (self.accounts.iter())
            .filter(|a| {
                (a.guid.as_deref()).is_some_and(|id| member(id) && owned.contains(&*field(id)))
            })
            .filter(|a| !held.contains(field(&a.name).as_str()) && alone(a))
            .map(|a| subject(machine, &a.name));
        let bare = (self.members.iter().filter(|id| member(id))).map(|id| entry(machine, id));
        renamed.chain(bare).collect()
    }
}

/// A journal entry of this reader: entry, subject, predicate, old value, new value.
type Entry = (String, String, String, Option<String>, Option<String>);

/// Whether a `UniqueID` is the number 0, however it is written.
fn zero(uid: Option<&str>) -> bool {
    uid.is_some_and(|v| v.trim().parse() == Ok(0))
}

/// What changed since the previous whole reading of this machine. A first reading is silent.
/// Leaving the administrators' group and turning the guest off are only journaled, and so is an
/// administrator among `still` (`Seen::still_members`).
pub fn observed(
    conn: &Connection,
    run_id: &str,
    machine: &str,
    still: &HashSet<String>,
) -> rusqlite::Result<Vec<Observed>> {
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
    let added_hidden: HashSet<&str> = (entries.iter())
        .filter(|(e, _, p, _, n)| e == "added" && p == HIDDEN && n.as_deref() == Some("yes"))
        .map(|(_, s, ..)| s.as_str())
        .collect();
    let added_zero: HashSet<&str> = (entries.iter())
        .filter(|(e, _, p, _, n)| e == "added" && p == HAS_UID && zero(n.as_deref()))
        .map(|(_, s, ..)| s.as_str())
        .collect();
    let root = subject(machine, ROOT);
    let guest = subject(machine, GUEST_NAME);
    let guest_on = (entries.iter()).any(|(_, _, p, _, n)| p == GUEST && n.as_deref() == Some("on"));
    let mut out: Vec<Observed> = Vec::new();
    let mut told = HashSet::new();
    for (entry, subject, predicate, old, new) in &entries {
        let new = new.as_deref();
        let service = subject
            .strip_prefix(&prefix)
            .is_some_and(|n| n.starts_with('_'));
        let ordinary = !service && !added_zero.contains(subject.as_str());
        let (change, place) = match (entry.as_str(), predicate.as_str()) {
            // A new account with root's number takes precedence over hidden and new.
            // The guest account macOS adds with the switch is told as the guest turned on alone.
            ("added", ON)
                if ordinary
                    && !added_hidden.contains(subject.as_str())
                    && !(guest_on && *subject == guest) =>
            {
                ("new", NEW)
            }
            ("removed", ON) if !service => ("gone", GONE),
            ("added" | "changed", HAS_UID)
                if zero(new) && !zero(old.as_deref()) && *subject != root =>
            {
                let change = if entry == "added" { "new" } else { "changed" };
                (change, ROOT_NUMBER)
            }
            // Whether it is hidden is written with the account, so one added is a new account.
            ("added", HIDDEN) if new == Some("yes") && ordinary => ("new", HIDDEN_NOW),
            ("changed", HIDDEN) if new == Some("yes") => ("changed", HIDDEN_NOW),
            // One account or entry added by any of the lists is one entry: being added to a
            // second list later is a change of how it is listed, not a new administrator.
            ("added", ADMINISTRATOR) if !still.contains(subject) => ("new", ADMINISTRATOR_NEW),
            (_, AUTHORITY | PASSWORD) => ("changed", ROOT_CHANGED),
            ("added" | "changed", GUEST) if new == Some("on") => ("changed", GUEST_ON),
            _ => continue,
        };
        if told.insert((place, subject.as_str())) {
            out.push(Observed {
                change,
                place: place.to_string(),
                file: subject.clone(),
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::common::Scratch;
    use std::os::unix::fs::PermissionsExt;

    /// A `dscl` -plist answer: a dictionary of attributes, each an array of strings, `IsHidden`
    /// under the native prefix and the rest under the standard one.
    fn dict(attributes: &[(&str, &[&str])]) -> String {
        let mut out = String::from("<dict>");
        for (key, values) in attributes {
            let prefix = match *key {
                "IsHidden" => "dsAttrTypeNative",
                _ => "dsAttrTypeStandard",
            };
            out += &format!("<key>{prefix}:{key}</key><array>");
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

    const ROOT_RECORD: &str = "<dict><key>dsAttrTypeStandard:RecordName</key><array><string>root</string></array><key>dsAttrTypeStandard:UniqueID</key><array><string>0</string></array></dict>";

    /// The list of accounts: root, and these.
    fn users(records: &[String]) -> String {
        plist(&format!("<array>{ROOT_RECORD}{}</array>", records.concat()))
    }

    fn answers() -> [String; 3] {
        ["dscl/users.out", "dscl/admin.out", "dscl/root.out"]
            .map(|name| std::fs::read_to_string(crate::common::answer(name)).unwrap())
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

    fn read_answers(answers: &[String; 3]) -> Found {
        let dir = Scratch::new("accounts-answers");
        let dscl = stand_in(&dir.0, answers, "");
        read(&dscl, &dir.0)
    }

    #[test]
    fn all_local_accounts_and_both_lists_of_administrators_are_read_from_the_guest() {
        let dir = Scratch::new("accounts-guest");
        let read = read(Path::new(crate::common::DSCL), &dir.0);
        let Found::Read(seen) = read else {
            panic!("{read:?}")
        };
        assert_eq!(seen.accounts.len(), 133);
        let account = |name: &str| seen.accounts.iter().find(|a| a.name == name).unwrap();
        let guid = "11111111-2222-3333-4444-555555555555";
        assert_eq!(account("example").uid.as_deref(), Some("501"));
        assert_eq!(account("example").guid.as_deref(), Some(guid));
        assert!(!account("example").hidden);
        assert!(account("_mbsetupuser").hidden);
        assert_eq!(account("root").uid.as_deref(), Some("0"));
        assert_eq!(seen.membership, ["_mbsetupuser", "example", "root"]);
        assert_eq!(
            seen.members,
            [
                guid,
                "FFFFEEEE-DDDD-CCCC-BBBB-AAAA00000000",
                "FFFFEEEE-DDDD-CCCC-BBBB-AAAA000000F8",
            ]
        );
        assert!(seen.nested.is_empty());
        assert_eq!(seen.password, Some(vec!["*".to_string()]));
        assert_eq!(seen.authority, None);
    }

    #[test]
    fn the_accounts_their_hiding_the_administrators_root_and_the_guest_are_read_as_dscl_gives_them()
    {
        let dir = Scratch::new("accounts-read");
        let [_, _, root] = answers();
        let invented = [
            users(&[
                dict(&[("RecordName", &["example-person"]), ("UniqueID", &["501"])]),
                dict(&[
                    ("RecordName", &["example-hidden"]),
                    ("UniqueID", &["502"]),
                    ("IsHidden", &["1"]),
                ]),
            ]),
            plist(&dict(&[("GroupMembership", &["root", "example-person"])])),
            root,
        ];
        let dscl = stand_in(&dir.0, &invented, "");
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
                ("example-person", Some("501"), false),
                ("root", Some("0"), false),
            ]
        );
        assert_eq!(seen.membership, ["example-person", "root"]);
        assert_eq!(seen.password, Some(vec!["*".to_string()]));
        assert_eq!(seen.authority, None);
        assert!(seen.guest);
        // No preferences file is the default: the guest is off.
        let empty = Scratch::new("accounts-no-prefs");
        let Found::Read(seen) = read(&dscl, &empty.0) else {
            panic!("not read")
        };
        assert!(!seen.guest);
        // Settings that cannot be looked at are a reading that failed with the system's reason,
        // never the guest off.
        let closed = std::fs::Permissions::from_mode(0o000);
        std::fs::set_permissions(&prefs, closed).unwrap();
        let found = read(&dscl, &dir.0);
        std::fs::set_permissions(&prefs, std::fs::Permissions::from_mode(0o755)).unwrap();
        let Found::Failed(_, errno) = found else {
            panic!("read")
        };
        assert_eq!(errno, Some(libc::EACCES));
    }

    #[test]
    fn one_record_listed_twice_is_one_account() {
        let [_, admin, root] = answers();
        let person = dict(&[("RecordName", &["example-person"]), ("UniqueID", &["501"])]);
        let twice = users(&[person.clone(), person]);
        let Found::Read(seen) = read_answers(&[twice, admin, root]) else {
            panic!("not read")
        };
        let names: Vec<&str> = seen.accounts.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["example-person", "root"]);
    }

    /// `dscl` names `IsHidden` with the native prefix on a local account; an attribute is read
    /// by its name under either prefix, the same under both is one value, and one given as an
    /// empty array is not there.
    #[test]
    fn an_attribute_is_read_under_either_prefix_and_an_empty_one_is_not_there() {
        for prefix in PREFIXES {
            let record = format!(
                "<dict><key>dsAttrTypeStandard:RecordName</key><array><string>example-person</string></array><key>{prefix}IsHidden</key><array><string>1</string></array></dict>"
            );
            let [_, admin, root] = answers();
            let Found::Read(seen) = read_answers(&[users(&[record]), admin, root]) else {
                panic!("{prefix}: not read")
            };
            let person = seen.accounts.iter().find(|a| a.name == "example-person");
            assert!(person.unwrap().hidden, "{prefix}");
        }
        let both = "<dict><key>dsAttrTypeStandard:RecordName</key><array><string>example-person</string></array><key>dsAttrTypeNative:RecordName</key><array><string>example-person</string></array></dict>".to_string();
        let [_, admin, root] = answers();
        assert!(matches!(
            read_answers(&[users(&[both]), admin, root]),
            Found::Read(_)
        ));
        let empty = dict(&[
            ("RecordName", &["example-person"]),
            ("UniqueID", &[]),
            ("IsHidden", &[]),
        ]);
        let [_, admin, root] = answers();
        let Found::Read(seen) = read_answers(&[users(&[empty]), admin, root]) else {
            panic!("not read")
        };
        let person = seen.accounts.iter().find(|a| a.name == "example-person");
        assert_eq!(
            person.map(|a| (a.uid.is_none(), a.hidden)),
            Some((true, false))
        );
    }

    /// No false calm: whatever leaves the accounts not known is a reading that failed, with its
    /// reason, and never a list with fewer accounts.
    #[test]
    fn an_answer_that_is_not_a_whole_list_is_a_reading_that_failed() {
        let [list, admin, root] = answers();
        let with = |users: String| [users, admin.clone(), root.clone()];
        let person = |uid: &str| dict(&[("RecordName", &["example-person"]), ("UniqueID", &[uid])]);
        let not_plist = "dsAttrTypeStandard:RecordName: example-person\n".to_string();
        let cases: Vec<(&str, [String; 3], &str)> = vec![
            ("empty", with(String::new()), ""),
            ("blank", with("\n \n".into()), ""),
            ("not a plist", with(not_plist), ""),
            (
                "a record, not a list",
                with(plist(&dict(&[("RecordName", &["x"])]))),
                "",
            ),
            ("no account", with(plist("<array/>")), ""),
            (
                "a record without a name",
                with(users(&[dict(&[("UniqueID", &["501"])])])),
                "",
            ),
            (
                "a record with an empty name",
                with(users(&[dict(&[("RecordName", &[""])])])),
                "",
            ),
            (
                "a record with an empty array of names",
                with(users(&[dict(&[
                    ("RecordName", &[]),
                    ("UniqueID", &["501"]),
                ])])),
                "",
            ),
            (
                "a name under two prefixes with different values",
                with(users(&["<dict><key>dsAttrTypeStandard:RecordName</key><array><string>example-person</string></array><key>dsAttrTypeNative:RecordName</key><array><string>example-other</string></array></dict>".to_string()])),
                "",
            ),
            (
                "two different records of one name",
                with(users(&[person("501"), person("502")])),
                "",
            ),
            (
                "root not among them",
                with(plist(&format!("<array>{}</array>", person("501")))),
                "",
            ),
            (
                "a list followed by an error",
                with(format!(
                    "{}DS Error: -14009 (eDSUnknownNodeName)\n",
                    list.clone()
                )),
                "",
            ),
            (
                "a list followed by another list",
                with(format!("{}{}", list.clone(), list.clone())),
                "",
            ),
            (
                "past the budget of the whole answer",
                with(plist(&format!(
                    "<array>{}</array>",
                    ROOT_RECORD.repeat(70_000)
                ))),
                "",
            ),
            (
                "the group with each list there and empty",
                [
                    list.clone(),
                    plist(&dict(&[
                        ("GroupMembership", &[]),
                        ("GroupMembers", &[]),
                        ("NestedGroups", &[]),
                    ])),
                    root.clone(),
                ],
                "",
            ),
            (
                "root's record with each attribute there and empty",
                [
                    list.clone(),
                    admin.clone(),
                    plist(&dict(&[
                        ("AuthenticationAuthority", &[]),
                        ("Password", &[]),
                    ])),
                ],
                "",
            ),
            (
                "the group with no member",
                [list.clone(), plist("<dict/>"), root.clone()],
                "",
            ),
            (
                "the group with other attributes only",
                [
                    list.clone(),
                    plist(&dict(&[("RealName", &["Administrators"])])),
                    root.clone(),
                ],
                "",
            ),
            (
                "root's record with none of the attributes",
                [list.clone(), admin.clone(), plist("<dict/>")],
                "",
            ),
            (
                "an error with exit 0",
                [list.clone(), admin.clone(), root.clone()],
                "echo 'DS Error: -14009 (eDSUnknownNodeName)' >&2",
            ),
            (
                "exit 1",
                [list.clone(), admin.clone(), root.clone()],
                "exit 1",
            ),
            (
                "the group not read",
                [list.clone(), String::new(), root.clone()],
                "",
            ),
            (
                "over the cap",
                [list.clone(), admin.clone(), root.clone()],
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

    /// A tool's error is kept as its first line, cut short: a long one fails the reading
    /// without the rest of what it printed.
    #[test]
    fn a_long_error_of_dscl_fails_the_reading_with_its_first_line_cut_short() {
        let dir = Scratch::new("accounts-long-error");
        let long = format!("printf '\\n  {}\\nsecond-line\\n' >&2", "x".repeat(200));
        let dscl = stand_in(&dir.0, &answers(), &long);
        let Found::Failed(why, _) = read(&dscl, &dir.0) else {
            panic!("read")
        };
        assert_eq!(why.matches('x').count(), crate::tools::SHORT, "{why}");
        assert!(!why.contains("second-line"), "{why}");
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

    /// A name in the raw extract: a tab, a line feed or a carriage return moves no field, and no
    /// two names come out alike.
    #[test]
    fn a_name_in_the_raw_extract_moves_no_field_and_is_told_apart() {
        let names = ["a\tb", "a b", "a\nb", "a\rb", "a\\tb", "a\\\tb"];
        let lines: Vec<String> = names
            .iter()
            .map(|name| {
                let seen = Seen {
                    accounts: vec![Account {
                        name: name.to_string(),
                        uid: Some("501".into()),
                        hidden: false,
                        guid: None,
                    }],
                    ..Seen::default()
                };
                let (text, _) = seen.statements("machine:mac");
                text.lines().next().unwrap().to_string()
            })
            .collect();
        for line in &lines {
            assert_eq!(line.split('\t').count(), 5, "{line}");
        }
        let unique: HashSet<&String> = lines.iter().collect();
        assert_eq!(unique.len(), names.len(), "{lines:?}");
    }
}
