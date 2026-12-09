//! `immunity machine [<what>]`: what the store knows of one machine, this Mac or another the store
//! knows (a server, a tailnet peer), printed as the contract's `Known` message. The answer is
//! built by `known::known_of`; what is particular to a machine is how the question names it and
//! which readings find machines.
//!
//! Without `<what>` it is this Mac. Otherwise `<what>` is a machine's name as the store shows it,
//! a name or address the store knows it by, or its id: found the way `immunity owner` finds one,
//! so the two commands name machines alike. A name that fits several machines not known to be
//! one is refused with their ids, and an id the store holds of another type is refused as not a
//! machine.
//!
//! A machine other than this Mac that the server check never visited, under any of its ids,
//! carries a reading of that visit made here by rule, `none` with no `observed_at`: otherwise a
//! server known only by its name would be answered with every reading full and nothing on it
//! read. A machine the owner set aside carries one too, since the server check no longer visits
//! it and what was read of it last stays in force.
//!
//! A machine the resolver found under several ids (`same_as`) is one machine: asked by any of
//! its names, the answer holds what was read under every one of them, names the id asked, and
//! lists the others.
//!
//! Its parts are one level: what is `part_of` or `located_on` the machine, such as its
//! containers, packages, checkouts and watched files. Their own parts are not given; a project
//! is asked about with `immunity project`. With `--files-anywhere`, every file watched on the
//! machine is among them, those kept in its checkouts too. Its findings are of every depth
//! (`known.rs`).

use crate::contract::{self, v1};
use crate::known::{self, Question, Refused};
use crate::{covered, known_hosts, owner, servers, ssh_config, tailnet};
use rusqlite::Connection;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// The readings that find machines, as reader and kind. Their latest reading of this Mac speaks
/// for every machine, known or not.
pub const FOUND_BY: [(&str, &str); 3] = [
    (ssh_config::READER, ssh_config::KIND),
    (known_hosts::READER, known_hosts::KIND),
    (tailnet::READER, tailnet::KIND),
];

/// What `immunity machine` takes as a machine.
const WHAT: &str = "immunity machine takes nothing for this Mac, or one machine: its name as the store shows it, a name or address it is known by, or its id, beginning with machine:, and --files-anywhere to give every file watched on it among its parts";

/// The option that puts every file watched on the machine among its parts.
const FILES_ANYWHERE: &str = "--files-anywhere";

/// `immunity machine [<what>]`.
pub struct MachineArgs {
    pub store: PathBuf,
    pub form: crate::answer::Form,
    /// What was asked for, as given; `None` for this Mac.
    pub asked: Option<String>,
    /// The home folder: ids name a path inside it relative to it.
    pub home: PathBuf,
    /// `--files-anywhere`: every file watched on the machine among its parts, those kept in its
    /// checkouts, such as their hooks, too (`Question.files_anywhere`).
    pub files_anywhere: bool,
}

/// Reads the arguments after `machine`.
pub fn parse(
    it: impl Iterator<Item = String>,
    options: &mut crate::answer::Options,
) -> Result<MachineArgs, String> {
    let mut files_anywhere = false;
    let words = known::words(
        it.filter(|arg| {
            let given = arg == FILES_ANYWHERE;
            files_anywhere |= given;
            !given
        }),
        options,
    )?;
    let asked = match <[String; 1]>::try_from(words) {
        Ok([asked]) => Some(asked),
        Err(words) if words.is_empty() => None,
        Err(_) => return Err(WHAT.to_string()),
    };
    Ok(MachineArgs {
        store: options.store()?,
        form: options.form(),
        asked,
        home: crate::store::user_home()?,
        files_anywhere,
    })
}

/// Answers `immunity machine`.
pub fn machine_cmd(args: &MachineArgs) -> ExitCode {
    known::command(
        "machine",
        &args.store,
        args.form,
        |conn, now| {
            answer(
                conn,
                args.asked.as_deref(),
                &args.home,
                args.files_anywhere,
                now,
            )
        },
        |k| crate::answers_text::known(k, &crate::screen::Screen::of_stdout()),
    )
}

/// Preloaded data shared across several `immunity machine` answers in one `view` pass.
pub(crate) struct Cache<'a> {
    pub finding_refs: &'a [(String, v1::FindingRef)],
    pub groups: &'a [Vec<String>],
    pub standing: &'a [owner::Standing],
    pub standing_entities: &'a [String],
    pub known_as: &'a [crate::resolver::Known],
}

/// The answer of `immunity machine` for `asked`, as given on the command line, or for this Mac
/// without it; a refusal when it names no one machine. With `files_anywhere`, every file watched
/// on the machine is among its parts, those kept in its checkouts too. The pages ask it too.
pub fn answer(
    conn: &Connection,
    asked_text: Option<&str>,
    home: &Path,
    files_anywhere: bool,
    now: i64,
) -> rusqlite::Result<Result<v1::Known, Refused>> {
    answer_with_cache(conn, asked_text, home, files_anywhere, None, now)
}

/// As `answer`, reusing preloaded finding references, machine groups, standing statements and
/// `live_known_as` when given.
pub(crate) fn answer_with_cache(
    conn: &Connection,
    asked_text: Option<&str>,
    home: &Path,
    files_anywhere: bool,
    cache: Option<&Cache<'_>>,
    now: i64,
) -> rusqlite::Result<Result<v1::Known, Refused>> {
    let this = covered::this_machine(conn)?;
    let asked = asked_text.map(contract::unescape);
    let mut loaded_groups: Option<Vec<Vec<String>>> = None;
    // The machine asked for, and every id the resolver found to be the same machine.
    let (id, group) = match &asked {
        None => (this.clone(), this.iter().cloned().collect()),
        Some(asked) => {
            let groups = match cache {
                Some(c) => c.groups,
                None => loaded_groups.insert(crate::store::machine_groups(conn)?),
            };
            match owner::find_with(
                conn,
                asked,
                Some(groups),
                cache.map(|c| c.known_as),
                cache.map(|c| c.standing_entities),
            )? {
                owner::Found::One(id, group) => (Some(id), group),
                owner::Found::Several(groups) => {
                    return Ok(Err(Refused {
                        code: "several_machines",
                        message: "the name fits several machines the store does not know to be one; nothing was answered",
                        example: "ask for one of them by its id, as in: immunity machine <id> --json",
                        ids: groups.into_iter().flatten().collect(),
                    }));
                }
                // A machine whose every trace was retracted is not among those the store knows
                // now, and its id still names it: it is gone, not unknown. The server check never
                // visited it, since a machine a reading was ever scoped to stays known.
                owner::Found::Unknown => {
                    // An id of something else the store holds is not a machine it never heard of.
                    if let Some(ty) = known::type_of(conn, asked)?
                        && ty != TYPE
                    {
                        return Ok(Err(not_a_machine(asked)));
                    }
                    let id = if asked.starts_with("machine:") {
                        asked.clone()
                    } else {
                        format!("machine:{asked}")
                    };
                    (known::exists(conn, &id)?.then_some(id), Vec::new())
                }
            }
        }
    };
    let found_by = known::found_by(conn, id.as_deref(), &FOUND_BY)?;
    let q = Question {
        places: &[],
        question: v1::Question::Machine,
        asked: asked_text.unwrap_or_default(),
        id: id.as_deref(),
        // The machine under its other ids is the same machine.
        also: &group,
        folder: None,
        place: None,
        unread: None,
        machine: this.as_deref(),
        found_by: &found_by,
        inside: &[],
        files_anywhere,
    };
    let mut known = known::known_of_with_refs(conn, &q, home, cache.map(|c| c.finding_refs), now)?;
    if let Some(id) = &id {
        // Without it a server known only by its name would be answered with every reading
        // full, and nothing on it read: false calm.
        if !group.iter().any(|m| Some(m) == this.as_ref()) && !visited(conn, &group)? {
            known::by_rule(
                &mut known,
                servers::READER,
                servers::VISIT,
                id,
                NEVER_VISITED,
            );
        }
        // A machine with a statement is always found with its group, gone or not.
        let word = match cache {
            Some(c) => c
                .standing
                .iter()
                .find(|s| group.iter().any(|m| s.covers(m)))
                .map(|s| &s.word),
            None => None,
        };
        let owned_word = match cache {
            Some(_) => None,
            None => owner::standing_word_for(conn, &group, loaded_groups.as_deref())?,
        };
        if let Some(w) = word.or(owned_word.as_ref()) {
            known::by_rule(&mut known, servers::READER, SET_ASIDE, id, &set_aside(w));
        }
    }
    Ok(Ok(known))
}

/// The entity type of a machine.
const TYPE: &str = "machine";

/// The kind of the reading made by rule for a machine the owner set aside: the server check
/// no longer visits it.
const SET_ASIDE: &str = "sweep of a machine set aside by the owner";

/// Why a machine the owner set aside carries that reading, in the core's own words: what the
/// owner said, of the closed words a statement takes, and the day. Nothing else of the
/// statement, whose reason is the owner's own text.
fn set_aside(w: &owner::Word) -> String {
    let day = crate::figures::iso(w.made_at);
    format!(
        "the owner set this machine aside as {} on {}, so the server check no longer visits it",
        w.said,
        &day[..10]
    )
}

fn not_a_machine(id: &str) -> Refused {
    Refused {
        code: "not_a_machine",
        message: "the store holds this id, and it is not a machine",
        example: "immunity project asks about a project, immunity program about a program",
        ids: vec![id.to_string()],
    }
}

/// Why a machine the server check never visited carries a reading of its visit: the core's own
/// words, since the reading is made by rule and not read from the store.
const NEVER_VISITED: &str =
    "the server check has never visited this machine, so nothing on it was read";

/// Whether the server check ever visited the machine under any of its ids.
fn visited(conn: &Connection, group: &[String]) -> rusqlite::Result<bool> {
    let mut q = conn.prepare(
        "SELECT EXISTS (SELECT 1 FROM coverage WHERE reader = ?1 AND kind = ?2 AND scope = ?3)",
    )?;
    for m in group {
        if q.query_row([servers::READER, servers::VISIT, m], |r| r.get(0))? {
            return Ok(true);
        }
    }
    Ok(false)
}
