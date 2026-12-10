//! Who wrote the files of a change, as evidence for a finding of code changed in place: one pass
//! over the event log, at the comparison that found what changed (`keep_lists` in `main.rs`), of
//! the files created and renamed at or under the folder of each thing whose list changed, since
//! the reading before. File integrity tools join a change with the process that made it from the
//! kernel's events, as Wazuh's who-data and osquery's `process_file_events` do; that is adopted.
//! Immunity Core's own is that it is asked once, at the comparison, of the log the event level
//! already keeps, and that it is evidence and never a gate: whether a finding is raised, its
//! levels and its state are the same with and without it.
//!
//! What it cannot tell: a file changed in place, closed or removed has no record, since only
//! creates and renames are collected; a rename of a folder says who moved it and not who filled
//! it; a record is a path, so a hard link or another spelling of the path is not followed.

use super::{APP_SUPPORT, BUNDLES, Changes, Kind, Roots, Thing, changes::cut};
use crate::contract::v1;
use crate::event_log::files::{self, LogFile};
use crate::event_log::{self, decode, types};
use rusqlite::{Connection, params};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// What the pass may count of what it holds: the text of each record's path and source and of
/// each program, with `RECORD` more for each. 64 MiB counts about 31,000 records of a path and a
/// source of `PATH_MAX` (1,024 bytes) each, or about 600,000 of a path of 40 bytes: more than one
/// install writes into the things that change between two checks. A log past it was flooded with
/// names inside those folders, and holding all of it would let that flood make a check hold the
/// log in memory: past it the evidence is absent. What sits behind the count in memory is more:
/// the entry of each path in its map, a list of records per path with room for more than it
/// holds (four at first), and each program kept twice, by its id and in the map that gives it
/// one. That is at most about five times the count, so a pass holds at most about 330 MiB.
const HELD: usize = 64 << 20;
/// What the pass counts for a record or a program besides its text.
const RECORD: usize = 64;

/// One thing whose list changed, as the pass is asked of it: its kind, the thing, what changed,
/// and when the reading before began (`since`), `None` when that is not known.
pub struct Ask<'a> {
    pub kind: &'static str,
    pub thing: &'a Thing,
    pub since: Option<i64>,
    pub changes: Changes,
}

/// A program that acted, as a file event names it: its executable and its signer, nothing of one
/// process. Each text is cut to the length a finding passes on.
#[derive(
    serde::Serialize, serde::Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
pub struct Program {
    executable: String,
    signing_id: Option<String>,
    team_id: Option<String>,
    platform_binary: Option<bool>,
    codesigning_flags: Option<i64>,
    /// Whether the line kept the signer (`event_log::SIGNATURE`): a collector that keeps none gives
    /// no team, which says nothing of the program's.
    signature: bool,
}

impl Program {
    fn of(e: &types::FileEvent) -> Program {
        let text = |s: &Option<String>| s.as_deref().map(|s| cut(s).to_string());
        Program {
            executable: cut(&e.executable).to_string(),
            signing_id: text(&e.signing_id),
            team_id: text(&e.team_id),
            platform_binary: e.platform_binary,
            codesigning_flags: e.codesigning_flags,
            signature: e.kept & event_log::SIGNATURE != 0,
        }
    }

    fn bytes(&self) -> usize {
        let text = |s: &Option<String>| s.as_ref().map_or(0, String::len);
        self.executable.len() + text(&self.signing_id) + text(&self.team_id) + RECORD
    }
}

/// One program, with how many of the files it created or renamed, and how many came with a
/// folder above them it renamed into place; for a folder of an application's code, whether its
/// team is the application's.
#[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
pub struct Writer {
    program: Program,
    created: u64,
    moved: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    application_team: Option<bool>,
}

/// What the log says of who wrote the files added and changed at one change, as the record of
/// the change keeps it (`Changes`). Each file counts once: in `created` of one writer, in
/// `from_outside` or in `no_record`.
#[derive(serde::Serialize, serde::Deserialize, Debug, Default, PartialEq)]
pub struct Written {
    pub(super) writers: Vec<Writer>,
    pub(super) left_out: u64,
    from_outside: u64,
    no_record: u64,
    since: i64,
    log_from: Option<i64>,
}

impl Written {
    /// What a finding says of it, for a change of `added` and `changed` files; `None` when the
    /// record does not add up, as another program may have written it: each file must count
    /// once, all of them when no writer was left out, and no writer moved more than there are.
    pub fn message(&self, added: u64, changed: u64) -> Option<v1::FilesWritten> {
        let files = added.checked_add(changed)?;
        let others = self.from_outside.checked_add(self.no_record)?;
        let told = (self.writers.iter()).try_fold(others, |sum, w| sum.checked_add(w.created))?;
        let adds_up = match self.left_out {
            0 => told == files,
            _ => told <= files,
        };
        if !adds_up || self.writers.iter().any(|w| w.moved > files) {
            return None;
        }
        let writers = self.writers.iter().map(|w| v1::Writer {
            program: Some(crate::codesign::with_signature(
                v1::Process {
                    executable_text: crate::escaped::whole(cut(&w.program.executable)),
                    ..Default::default()
                },
                crate::codesign::Signed {
                    signing_id: w.program.signing_id.as_deref().map(cut),
                    team_id: w.program.team_id.as_deref().map(cut),
                    platform_binary: w.program.platform_binary,
                    codesigning_flags: w.program.codesigning_flags,
                },
            )),
            created: w.created,
            moved_into_place: w.moved,
            application_team: w.application_team,
        });
        Some(v1::FilesWritten {
            writers: writers.collect(),
            writers_left_out: self.left_out,
            from_outside: self.from_outside,
            no_record: self.no_record,
            since_at: self.since,
            log_from_at: self.log_from,
        })
    }
}

/// When the reading before a thing's change began: of the reading that kept the list it is
/// compared with (`input`, by its check's start in the journal) and the latest earlier reading of
/// its kind that was full, which read the thing with that same list, the later. `None` when the
/// store holds neither. Asked before the list is replaced.
pub fn since(
    conn: &Connection,
    kind: &str,
    input: &str,
    run_id: &str,
) -> rusqlite::Result<Option<i64>> {
    conn.query_row(
        "SELECT MAX(at) FROM (
           SELECT j.at AS at FROM raw_input r
             JOIN journal j ON j.run_id = r.run_id AND j.entry = 'run_started'
            WHERE r.reader = ?1 AND r.input = ?2
           UNION ALL
           SELECT observed_at FROM coverage
            WHERE reader = ?1 AND kind = ?3 AND completeness = 'full' AND run_id != ?4)",
        params![super::READER, input, kind, run_id],
        |r| r.get(0),
    )
}

/// Asks the event log under the system root once who wrote the files of every change in `asked`,
/// and keeps the answer in each change's record. No pass is made when nothing is asked, and a
/// thing it cannot say of keeps none: when no collector records file events here, when the log
/// cannot be listed or read, when the time asked is not known, and past `HELD`. Nothing here
/// fails or holds up the reading.
pub fn ask(roots: &Roots, kinds: &[Kind], asked: &mut [Ask]) {
    if asked.is_empty() {
        return;
    }
    let Some(files) = files::file_log(roots.system) else {
        return;
    };
    let [home, real_home] = crate::watched::homes(roots.home);
    let looks: Vec<Option<Look>> = asked
        .iter()
        .map(|a| {
            Some(Look {
                folders: spellings(&a.thing.folder, &home, &real_home),
                since: a.since?,
                team: team(kinds, a.kind, a.thing),
            })
        })
        .collect();
    let Some(held) = pass(&looks, &files, HELD) else {
        return;
    };
    for ((a, look), records) in asked.iter_mut().zip(&looks).zip(&held.records) {
        let Some(look) = look else { continue };
        let mut w = resolve(look, records, &held.programs, a.changes.touched());
        w.log_from = held.log_from;
        a.changes.keep_written(w);
    }
}

/// What the pass looks for of one thing: its folder by each name the log may give it, the time
/// asked, and the team of the application its folder is matched to.
struct Look {
    folders: Vec<Vec<u8>>,
    since: i64,
    team: Option<String>,
}

impl Look {
    /// The path from the thing's folder of a path the log gives, beginning with `/` as a list's
    /// do, or empty for the folder itself; `None` for a path outside it. Bytes are compared as
    /// they are: a sibling whose name begins the same is outside.
    fn inside<'p>(&self, path: &'p [u8]) -> Option<&'p [u8]> {
        self.folders.iter().find_map(|f| below(path, f))
    }

    /// Whether a path the log gives is a folder above the thing's folder.
    fn above(&self, path: &[u8]) -> bool {
        (self.folders.iter()).any(|f| below(f, path).is_some_and(|rest| !rest.is_empty()))
    }
}

/// The rest of `path` under `folder`, beginning with `/`, or empty for the folder itself; `None`
/// when it is not under it.
fn below<'p>(path: &'p [u8], folder: &[u8]) -> Option<&'p [u8]> {
    let rest = path.strip_prefix(folder)?;
    (rest.is_empty() || rest[0] == b'/').then_some(rest)
}

/// A thing's folder as the reader walked it and, under the home folder, through the home folder
/// made real, since the log gives paths resolved.
fn spellings(folder: &Path, home: &Path, real_home: &Path) -> Vec<Vec<u8>> {
    let mut out = vec![folder.as_os_str().as_bytes().to_vec()];
    if let Ok(rest) = folder.strip_prefix(home) {
        let real = real_home.join(rest).as_os_str().as_bytes().to_vec();
        if real != out[0] {
            out.push(real);
        }
    }
    out
}

/// The team that signed the application a folder of code is matched to (`app_support`): `None`
/// when the thing is not such a folder, when no application read now matches it, when one that
/// matches names no team, and when two that match name different teams.
fn team(kinds: &[Kind], kind: &str, thing: &Thing) -> Option<String> {
    if kind != APP_SUPPORT {
        return None;
    }
    let key = super::app_support_name(&thing.shown)?;
    let bundles = kinds.iter().find(|k| k.kind == BUNDLES)?;
    let mut teams = BTreeSet::new();
    for b in &bundles.things {
        let signed = b.facts.iter().find(|(p, _)| *p == "signed_by");
        let signed = signed.map(|(_, o)| o.as_str());
        if signed == Some("apple") || !super::app_names(&b.subject, &b.shown).contains(&key) {
            continue;
        }
        teams.insert(signed.and_then(|s| s.split_once(", team ")).map(|(_, t)| t));
    }
    match teams.into_iter().collect::<Vec<_>>()[..] {
        [Some(team)] => Some(team.to_string()),
        _ => None,
    }
}

/// A record of a file created or renamed at one path: its place in the log, which program, and
/// for a rename the path it came from inside the thing's folder, `None` when it came from outside.
struct Record {
    order: u64,
    program: u32,
    rename: Option<Option<Vec<u8>>>,
}

/// What the pass collected: for each thing, every record at each path at or under its folder in
/// the time asked, in the order read, a folder above it renamed into place at its folder; the
/// programs those name; and when the earliest file event read happened.
struct Held {
    records: Vec<HashMap<Vec<u8>, Vec<Record>>>,
    programs: Vec<Program>,
    log_from: Option<i64>,
}

/// One pass over the log files last written at or after the earliest time asked, in the order
/// they were written, each line as a reading reads it (`decode::line`). `None` when a file cannot
/// be read, when a line is of a format this build does not read, and past `most` bytes held
/// (`HELD`).
fn pass(looks: &[Option<Look>], files: &[LogFile], most: usize) -> Option<Held> {
    let from = looks.iter().flatten().map(|l| l.since).min()?;
    let mut held = Held {
        records: looks.iter().map(|_| HashMap::new()).collect(),
        programs: Vec::new(),
        log_from: None,
    };
    let mut ids: HashMap<Program, u32> = HashMap::new();
    let (mut bytes, mut order, mut failed) = (0usize, 0u64, false);
    for f in files.iter().filter(|f| f.written_at() >= from) {
        let read = f.each_line(|line| {
            let e = match decode::line(line) {
                Ok(decode::Line::File { event: Some(e), .. })
                    if matches!(e.action, "create" | "rename") =>
                {
                    e
                }
                Ok(_) => return true,
                Err(_) => {
                    failed = true;
                    return false;
                }
            };
            order += 1;
            let Some((at, _)) = decode::instant(&e.timestamp) else {
                return true;
            };
            held.log_from = Some(held.log_from.map_or(at, |l| l.min(at)));
            for (look, records) in looks.iter().zip(&mut held.records) {
                let Some(look) = look.as_ref().filter(|l| at >= l.since) else {
                    continue;
                };
                let path = e.path.as_bytes();
                let (rel, rename) = match look.inside(path) {
                    Some(rel) => {
                        let from = e.source.as_deref();
                        (
                            rel,
                            from.map(|s| look.inside(s.as_bytes()).map(<[u8]>::to_vec)),
                        )
                    }
                    // A folder above the thing's folder renamed into place brings the thing's
                    // folder with it, from outside.
                    None if e.source.is_some() && look.above(path) => (&b""[..], Some(None)),
                    None => continue,
                };
                let program = Program::of(&e);
                let program = match ids.get(&program) {
                    Some(id) => *id,
                    None => {
                        bytes += program.bytes();
                        held.programs.push(program.clone());
                        let id = held.programs.len() as u32 - 1;
                        ids.insert(program, id);
                        id
                    }
                };
                let source = rename.as_ref().and_then(Option::as_ref).map_or(0, Vec::len);
                bytes += rel.len() + source + RECORD;
                let record = Record {
                    order,
                    program,
                    rename,
                };
                records.entry(rel.to_vec()).or_default().push(record);
                if bytes > most {
                    failed = true;
                    return false;
                }
            }
            true
        });
        if read.is_err() || failed {
            return None;
        }
    }
    Some(held)
}

/// What a file added or changed came from, by the latest record at its path or at a folder above
/// it, the thing's folder included, made before the rename followed last.
enum From {
    /// A program created or renamed it, at its path or at the path it had before a folder above
    /// it was renamed inside the thing's folder.
    Created(u32),
    /// A folder above it, or the thing's folder, was renamed in from outside.
    Outside,
    /// No record names who made it: none at all, a folder above made after anything else, or
    /// more renames to follow back than `MAX_DEPTH`.
    NoRecord,
}

/// The paths at and above `path` in the thing's folder, its own first, the thing's folder last.
fn and_above(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    let above = (0..path.len()).rev().filter(|&i| path[i] == b'/');
    std::iter::once(path).chain(above.map(|i| &path[..i]))
}

/// Who wrote each file of `touched`, by the records of one thing. A rename of a folder inside
/// the thing's folder is followed back to the file's earlier path, where only records made
/// before that rename count, and each program that renamed a folder above it on the way counts
/// it as moved into place. The bound starts at the end of the log and only falls.
///
/// At most `MAX_DEPTH` renames are followed back for one file, the most folders a compared file
/// can be under (`integrity::MAX_DEPTH`): an install that renames each folder above a file into
/// place once follows no more than that. A file past it was moved back and forth, and following
/// every move for every file of a large folder would hold the check for hours; it counts as no
/// record, and nobody is named for it. So does a file whose path, followed back, grows to
/// `PATH_MAX` (1,024 bytes with its end) or more, since no path the log gives is that long.
fn resolve(
    look: &Look,
    records: &HashMap<Vec<u8>, Vec<Record>>,
    programs: &[Program],
    touched: &[Vec<u8>],
) -> Written {
    let mut created: BTreeMap<u32, u64> = BTreeMap::new();
    let mut moved: BTreeMap<u32, u64> = BTreeMap::new();
    let mut w = Written {
        since: look.since,
        ..Written::default()
    };
    for file in touched {
        let (mut path, mut before, mut movers) = (file.clone(), u64::MAX, BTreeSet::new());
        let mut followed = 0;
        let from = loop {
            let latest = and_above(&path)
                .filter_map(|p| {
                    let at = records.get(p)?;
                    let r = at[..at.partition_point(|r| r.order < before)].last()?;
                    Some((p.len(), r))
                })
                .max_by_key(|(_, r)| r.order);
            let Some((at, r)) = latest else {
                break From::NoRecord;
            };
            if at == path.len() {
                break From::Created(r.program);
            }
            let Some(source) = &r.rename else {
                break From::NoRecord;
            };
            movers.insert(r.program);
            let Some(source) = source else {
                break From::Outside;
            };
            followed += 1;
            path = [source.as_slice(), &path[at..]].concat();
            if followed > super::MAX_DEPTH || path.len() >= libc::PATH_MAX as usize {
                movers.clear();
                break From::NoRecord;
            }
            before = r.order;
        };
        for m in movers {
            *moved.entry(m).or_default() += 1;
        }
        match from {
            From::Created(p) => *created.entry(p).or_default() += 1,
            From::Outside => w.from_outside += 1,
            From::NoRecord => w.no_record += 1,
        }
    }
    let ids: BTreeSet<u32> = created.keys().chain(moved.keys()).copied().collect();
    let mut writers: Vec<Writer> = ids
        .into_iter()
        .map(|id| {
            let program = programs[id as usize].clone();
            let application_team = (look.team.as_ref().filter(|_| program.signature))
                .map(|team| program.team_id.as_deref() == Some(team.as_str()));
            Writer {
                program,
                created: created.get(&id).copied().unwrap_or(0),
                moved: moved.get(&id).copied().unwrap_or(0),
                application_team,
            }
        })
        .collect();
    writers.sort_by(|a, b| {
        (b.created + b.moved)
            .cmp(&(a.created + a.moved))
            .then_with(|| a.program.cmp(&b.program))
    });
    w.writers = writers;
    w
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod message_tests {
    use super::*;

    #[test]
    fn message_preserves_writer_executable_and_codesign_fields() {
        let w = Written {
            writers: vec![Writer {
                program: Program {
                    executable: "/usr/bin/installer".to_string(),
                    signing_id: Some("com.example.installer".to_string()),
                    team_id: Some("TEAM123456".to_string()),
                    platform_binary: Some(false),
                    codesigning_flags: Some(0x2200_0001),
                    signature: true,
                },
                created: 1,
                moved: 0,
                application_team: Some(true),
            }],
            since: 100,
            ..Written::default()
        };
        let msg = w.message(1, 0).unwrap();
        let prog = msg.writers[0].program.as_ref().unwrap();
        assert_eq!(prog.executable_text, "/usr/bin/installer");
        assert_eq!(
            prog.signing_id_text.as_deref(),
            Some("com.example.installer")
        );
        assert_eq!(prog.team_id_text.as_deref(), Some("TEAM123456"));
        assert_eq!(prog.platform_binary, Some(false));
        assert_eq!(prog.codesigning_flags, Some(0x2200_0001));
    }
}
