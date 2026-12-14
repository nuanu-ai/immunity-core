//! What is beyond this Mac, told apart for a person: servers, the owner's other devices and
//! other people's devices, never one count of machines.
//!
//! How they are told apart. Every machine the store knows was named by a trace on this Mac:
//! the ssh configuration, the known hosts, a file of the server check, or the tailnet. A
//! machine the tailnet names and no other trace does, that nothing was ever read on, is a
//! device and not a server when the tailnet says so: another user's device, a colleague's
//! laptop or phone; or one of the owner's own untagged peers whose system the server check
//! cannot read at all, a phone, a tablet, a TV or a desktop system (`tailnet::DEVICE_SYSTEMS`).
//! Every other machine is a server: one the owner logs in to over SSH, or one their private
//! network shows as theirs or as the network's own. An own peer running Linux or a BSD that
//! nothing else names stays a server never checked: the owner can say it is retired or not
//! theirs. A peer whose system the tailnet does not give stays a server too, and that is
//! counted, never guessed.
//!
//! What holds on any stack: macOS ships OpenSSH, which keeps its traces in the same files on
//! every Mac. Devices are known only from Tailscale, the one private network read, and only
//! where its status gives each peer's user; on a network of another kind none is known, and
//! none is counted. A machine under the owner's word that stands, retired or not theirs, is
//! apart from all three.

use crate::{owner, resolver, servers, ssh_config, store, sweep, tailnet};
use rusqlite::{Connection, params};
use std::collections::{BTreeMap, BTreeSet};

/// The machines beyond this Mac, each as the group of entities the resolver found to be one.
pub struct Beyond {
    pub servers: Vec<Vec<String>>,
    /// The owner's own devices the server check cannot read.
    pub own_devices: Vec<Vec<String>>,
    /// Other people's devices.
    pub other_devices: Vec<Vec<String>>,
    /// The servers known only from the tailnet, which gives no system for them, by their place in
    /// `servers`.
    pub system_not_given: Vec<usize>,
    /// The system the tailnet gives, by entity, for machines it alone names.
    pub platform: BTreeMap<String, String>,
}

/// Whose a machine is and its system, as the tailnet says, where it does.
type Said = (Option<String>, Option<String>);

/// What the tailnet alone says of each machine no other trace names and nothing was read
/// on: whose it is and its system, where it says. That nothing was read on a machine is that no
/// reader, scope and kind of `store::LATEST`'s `reading` has it as its scope: those are found
/// once, a step for each, where a look for each machine went through every reading.
fn tailnet_only(conn: &Connection) -> rusqlite::Result<BTreeMap<String, Said>> {
    conn.prepare(&format!(
        "{}
         SELECT a.subject,
                (SELECT r.object FROM assertion r WHERE r.layer = 'live' AND r.reader = ?1
                   AND r.subject = a.subject AND r.predicate = 'relation_to_owner' LIMIT 1),
                (SELECT p.object FROM assertion p WHERE p.layer = 'live' AND p.reader = ?1
                   AND p.subject = a.subject AND p.predicate = 'runs_platform' LIMIT 1)
         FROM (SELECT DISTINCT subject FROM assertion
               WHERE layer = 'live' AND reader = ?1) a
         WHERE NOT EXISTS (SELECT 1 FROM assertion o
                           WHERE o.layer = 'live' AND o.subject = a.subject
                             AND o.reader NOT IN (?1, ?2))
           AND a.subject NOT IN (SELECT scope FROM reading)",
        store::LATEST
    ))?
    .query_map([tailnet::READER, resolver::READER], |r| {
        Ok((r.get(0)?, (r.get(1)?, r.get(2)?)))
    })?
    .collect()
}

/// Machine entities known only as another user's device: the reader that says so is the
/// only one that names them, besides the resolver, and nothing was ever read on them
/// (`tailnet_only`).
fn other_users_devices(conn: &Connection) -> rusqlite::Result<BTreeSet<String>> {
    conn.prepare(&format!(
        "{}
         SELECT DISTINCT a.subject FROM assertion a
         WHERE a.layer = 'live' AND a.predicate = 'relation_to_owner' AND a.object = ?1
           AND NOT EXISTS (SELECT 1 FROM assertion o
                           WHERE o.layer = 'live' AND o.subject = a.subject
                             AND o.reader NOT IN (a.reader, ?2))
           AND a.subject NOT IN (SELECT scope FROM reading)",
        store::LATEST
    ))?
    .query_map(params![tailnet::OTHER_USER, resolver::READER], |r| r.get(0))?
    .collect()
}

/// The machines beyond `this`, the entity of this Mac, told apart, using already-computed
/// `groups` (`store::machine_groups`) and `standing` (`owner::standing`).
pub fn split(
    conn: &Connection,
    this: &str,
    groups: &[Vec<String>],
    standing: &[owner::Standing],
) -> rusqlite::Result<Beyond> {
    let theirs = other_users_devices(conn)?;
    let only = tailnet_only(conn)?;
    let own = |m: &String| {
        only.get(m).is_some_and(|(relation, platform)| {
            relation.as_deref() == Some(tailnet::OWN)
                && tailnet::system(platform.as_deref()) == tailnet::System::Device
        })
    };
    let not_given = |m: &String| {
        only.get(m).is_some_and(|(_, platform)| {
            tailnet::system(platform.as_deref()) == tailnet::System::NotGiven
        })
    };
    let mut out = Beyond {
        servers: Vec::new(),
        own_devices: Vec::new(),
        other_devices: Vec::new(),
        system_not_given: Vec::new(),
        platform: only
            .iter()
            .filter_map(|(m, (_, p))| p.clone().map(|p| (m.clone(), p)))
            .collect(),
    };
    for group in groups {
        if group.iter().any(|m| m == this) {
            continue;
        }
        let word = standing.iter().find(|s| group.iter().any(|m| s.covers(m)));
        if word.is_some_and(|w| w.seen.is_none()) {
            continue;
        }
        if store::only_someone_elses(group, &theirs) {
            out.other_devices.push(group.clone());
        } else if group.iter().all(own) {
            out.own_devices.push(group.clone());
        } else {
            if group.iter().all(not_given) {
                out.system_not_given.push(out.servers.len());
            }
            out.servers.push(group.clone());
        }
    }
    Ok(out)
}

/// Servers in the store, each counted once however many names it has, and the other devices
/// beside them: `beyond.rs` tells them apart. A machine the owner retired or disowned is
/// neither, unless it was seen alive after the statement.
pub struct ServerCounts {
    pub known: usize,
    pub offered: usize,
    pub read: usize,
    /// Servers with a visit of any age, and of them those whose latest visit left a complete
    /// file, of any age too: every run reads each server's file again, so a count says nothing
    /// of when.
    pub in_last_check: usize,
    pub checked_in_last_check: usize,
    /// When the server check last visited a server: the latest of each server's latest visit.
    pub last_check_at: Option<i64>,
    /// When the server read longest ago was read: the earliest, over the servers in
    /// `checked_in_last_check`, of each one's complete latest visit.
    pub oldest_check_at: Option<i64>,
    /// The owner's own phones, tablets and computers in the private network.
    pub own_devices: usize,
    /// Other people's computers and phones seen in the private network.
    pub other_devices: usize,
    /// Servers known only from the private network, which gives no system for them.
    pub system_not_given: usize,
    /// Machines under a statement of the owner's that stands.
    pub set_aside: usize,
    /// Those of them seen alive after the statement.
    pub seen: Vec<String>,
}

pub fn server_counts(
    conn: &Connection,
    machine: &str,
    skip: &BTreeSet<String>,
    groups: &[Vec<String>],
    standing: &[owner::Standing],
) -> rusqlite::Result<ServerCounts> {
    let aliases = store::live_subjects(conn, ssh_config::READER)?;
    let read = store::scopes_read(conn, servers::READER)?;
    let offered = |id: &String| {
        aliases.contains(id)
            && sweep::not_offered(id.strip_prefix("machine:").unwrap_or(id), skip).is_none()
    };
    // The latest visit of each server, whether it read the server, and when it was.
    let visits: BTreeMap<String, (bool, i64)> = conn
        .prepare(
            "SELECT scope, completeness = 'full', observed_at FROM coverage
             WHERE reader = ?1 AND kind = ?2
               AND id IN (SELECT MAX(id) FROM coverage WHERE reader = ?1 AND kind = ?2
                          GROUP BY scope)",
        )?
        .query_map([servers::READER, servers::VISIT], |r| {
            Ok((r.get(0)?, (r.get(1)?, r.get(2)?)))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let beyond = split(conn, machine, groups, standing)?;
    let mut counts = ServerCounts {
        known: beyond.servers.len(),
        offered: 0,
        read: 0,
        in_last_check: 0,
        checked_in_last_check: 0,
        last_check_at: visits.values().map(|(_, at)| *at).max(),
        oldest_check_at: None,
        own_devices: beyond.own_devices.len(),
        other_devices: beyond.other_devices.len(),
        system_not_given: beyond.system_not_given.len(),
        set_aside: standing.len(),
        seen: standing
            .iter()
            .filter(|s| s.seen.is_some())
            .map(|s| s.name().to_string())
            .collect(),
    };
    for group in &beyond.servers {
        let word = standing.iter().find(|s| group.iter().any(|m| s.covers(m)));
        counts.offered += usize::from(word.is_none() && group.iter().any(offered));
        counts.read += usize::from(group.iter().any(|m| read.contains(m)));
        // A server under several names was read when the newest of its names' complete latest
        // visits was.
        let visited = || group.iter().filter_map(|m| visits.get(m));
        let full_at = (visited().filter(|(full, _)| *full).map(|(_, at)| *at)).max();
        counts.in_last_check += usize::from(visited().next().is_some());
        counts.checked_in_last_check += usize::from(full_at.is_some());
        counts.oldest_check_at = counts.oldest_check_at.into_iter().chain(full_at).min();
    }
    Ok(counts)
}
