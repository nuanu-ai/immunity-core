//! The record of rule matches: what matched, the evidence kept for a finding, and a recorded
//! line found again in the log.

use super::counts::give_gone;
use super::{EVIDENCE, HOUR, READER};
use crate::event_log::decode::{Line, instant};
use crate::event_log::files::{Held, PREFIX, SUFFIX, key_of, line_at};
use crate::event_log::types::{FileEvent, ProcessStart};
use crate::sigma::{Judgement, Meta, Rules, Subject};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map};
use std::path::Path;
use std::sync::Arc;

/// A rule, by its id, and what its finding is about: `None` for this Mac.
pub type Of = (&'static str, Option<Thing>);

/// What an event is about when it is not the Mac, so that an answer to one such thing says
/// nothing of another.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Thing {
    /// An item added to what starts by itself, by its path.
    Item(Arc<str>),
    /// An accepted sign-in over SSH, by its account and the address it came from
    /// (`SshSignIn::who`). A refused one is about the Mac: its name is whatever was typed.
    SignIn(Arc<str>),
    /// A program start a published rule matched, as it was read: the program macOS holds
    /// responsible for it, and its working folder as ids name a path. Either is `None` when it is
    /// not known.
    Run(Option<Arc<str>>, Option<Arc<str>>),
    /// The same once the store was asked for the checkout that holds the folder
    /// (`Matched::grouped`), by its id (`group`).
    Group(Arc<str>),
}

impl Thing {
    /// What a match of the rule `meta` on `event` is about.
    fn of(meta: &Meta, event: Subject) -> Option<Thing> {
        // A sequence is about the Mac, whatever its last event.
        if meta.steps > 0 {
            return None;
        }
        let s = match event {
            Subject::Start(s) => s,
            Subject::File(f) if f.launch_item.is_some() => {
                return Some(Thing::Item(f.path.as_str().into()));
            }
            Subject::File(f) => return Some(Thing::SignIn(f.ssh_sign_in.as_ref()?.who()?.into())),
        };
        let (program, folder) = (
            s.responsible_program.clone(),
            s.working_directory.as_deref(),
        );
        let known = |path: &&str| path.starts_with('/');
        let folder = (folder.filter(known)).map(|p| in_home(p).as_deref().unwrap_or(p).into());
        Some(Thing::Run(program.filter(|p| known(&&**p)), folder))
    }

    /// The thing as the store names it, with the checkouts it knows now.
    pub fn id(&self, conn: &Connection, machine: &str) -> rusqlite::Result<String> {
        Ok(match self {
            Thing::Item(path) => item_id(machine, path),
            Thing::SignIn(who) => format!("ssh_sign_in:{machine}/{who}"),
            Thing::Group(id) => id.to_string(),
            Thing::Run(program, folder) => {
                let place = match folder {
                    None => format!("{machine}/?"),
                    Some(f) => match crate::baseline::checkout_holding(conn, machine, f)? {
                        Some(rel) => format!("checkout:{machine}/{rel}"),
                        None => format!("file:{machine}/{f}"),
                    },
                };
                format!("program:{place}/{}", program.as_deref().unwrap_or("/"))
            }
        })
    }

    fn len(&self) -> usize {
        match self {
            Thing::Item(text) | Thing::SignIn(text) | Thing::Group(text) => text.len(),
            Thing::Run(program, folder) => [program, folder]
                .into_iter()
                .flatten()
                .map(|t| t.len())
                .sum(),
        }
    }
}

/// What the id of a group says (`Thing::Group`): the id of the checkout its starts ran in, or of
/// their working folder when no checkout held it, and the path of the program responsible, each
/// `None` when it is not known. `None` for any other id. The id is `program:`, then that id, or the
/// machine's and `/?`, then `/` and the program's path, `/` alone for one not known. No path macOS
/// gives holds `//` past its start, so the last one is where the program begins, and two groups
/// never share an id.
pub fn group(id: &str) -> Option<(Option<&str>, Option<&str>)> {
    let place = &id[..id.rfind("//")?];
    let program = Some(&id[place.len() + 1..]).filter(|p| *p != "/");
    let place = place.strip_prefix("program:")?;
    Some((Some(place).filter(|p| !p.starts_with("machine:")), program))
}

/// What the published rules matched in a reading: per rule, how many events, and for a rule
/// that raises a finding the first of them and the latest `EVIDENCE`; and every match, in the
/// order it was judged, by the place of its line, the hash of the line (`line_hash`) and for a
/// program start the parent its reader found, for the record (`rule_line`). Nothing else of an
/// event is kept.
#[derive(Clone, Debug, Default)]
pub struct Matched {
    pub rules: BTreeMap<Of, Hits>,
    /// Every match and every start a rule could not judge, line by line, and on one line in the
    /// order the rules are shipped.
    pub order: Vec<Judged>,
    /// Entries in `order` that matched a rule (`not_judged` is `None`), leaving out rows not judged.
    pub(super) matches: usize,
    /// Bytes kept by the rows in `order`, charged against `BATCH_BUDGET` beside the lines read.
    pub(super) bytes: u64,
}

/// What a row of the record (`rule_line`) keeps of a program start's parent: how it was found,
/// its program, why its arguments are not known, and where the line is they are read from, with the
/// pid and pid version that line must carry when it is not the parent's own (`Parent::origin`).
/// Arguments stay only in a finding's evidence (`Occurrence`), never on a row.
#[derive(Clone, Debug, PartialEq)]
pub struct RecordedParent {
    pub found: crate::parents::Found,
    pub program: Option<Arc<str>>,
    pub cause: Option<crate::parents::Cause>,
    pub at: Option<crate::parents::LinePlace>,
    pub origin: Option<(i64, i64)>,
}

impl From<&crate::parents::Parent> for RecordedParent {
    fn from(p: &crate::parents::Parent) -> Self {
        RecordedParent {
            found: p.found,
            program: p.program.clone(),
            cause: p.cause,
            at: p.at.clone(),
            origin: p.origin,
        }
    }
}

/// One match, as the record keeps it: where its line is, the line's hash, the rule, and for a
/// program start the parent and responsible process the reader found.
#[derive(Clone, Debug)]
pub struct Judged {
    pub at: LineAt,
    pub line: String,
    pub meta: &'static Meta,
    pub parent: Option<RecordedParent>,
    pub responsible: Option<Arc<str>>,
    /// Whether the line is a program start, and not a file event.
    pub start: bool,
    /// Why the rule could not judge the line (`unknown::Why`): kept beside the matches, and
    /// never counted or raised as one; `None` for a match.
    pub not_judged: Option<crate::sigma::unknown::Why>,
    /// For a sequence the line completed, where its earlier events are, oldest first (`rule_step`).
    pub steps: Vec<crate::sequences::Place>,
    /// The thing its finding is about, as in `Of`.
    pub item: Option<Thing>,
}

impl Judged {
    /// Bytes this row keeps, charged against the batch allowance beside the lines read: the row
    /// itself, its strings and its sequence steps, never a parent's arguments.
    pub(crate) fn charge(&self) -> u64 {
        let parent_file = self
            .parent
            .as_ref()
            .and_then(|p| p.at.as_ref())
            .map_or(0, |a| a.file.len());
        let steps = self.steps.len() * std::mem::size_of::<crate::sequences::Place>()
            + self.steps.iter().map(|p| p.line.len()).sum::<usize>();
        let item = self.item.as_ref().map_or(0, Thing::len);
        (std::mem::size_of::<Judged>()
            + self.at.file.len()
            + self.line.len()
            + parent_file
            + steps
            + item) as u64
    }
}

/// One rule's matches in a reading: for a sequence rule, its completions.
#[derive(Clone, Debug)]
pub struct Hits {
    pub meta: &'static Meta,
    pub count: i64,
    /// The first occurrence in the reading, which raises its finding when none stands.
    pub first: Option<Occurrence>,
    pub latest: VecDeque<Occurrence>,
}

impl Hits {
    /// Keeps one more occurrence of a rule that raises: the first, and the latest `EVIDENCE`.
    fn kept(&mut self, o: Occurrence) {
        if self.latest.len() == EVIDENCE {
            self.latest.pop_front();
        }
        self.first.get_or_insert_with(|| o.clone());
        self.latest.push_back(o);
    }
}

/// One occurrence of a rule a finding may keep: the event it matched, for a sequence its last,
/// where that event's line is, and for a sequence where its earlier events are, oldest first,
/// which are read again only if it is kept (`record`).
#[derive(Clone, Debug)]
pub struct Occurrence {
    pub event: Evidence,
    pub at: LineAt,
    pub steps: Vec<crate::sequences::Place>,
}

/// An event a finding rests on: a rule is about one kind, so its finding keeps one kind.
#[derive(Clone, Debug, PartialEq)]
pub enum Evidence {
    Start(ProcessStart),
    File(FileEvent),
}

impl Evidence {
    /// What a finding of the rule `meta` raised by this event is about: `None` for this Mac.
    pub fn about(&self, meta: &Meta) -> Option<Thing> {
        Thing::of(
            meta,
            match self {
                Evidence::File(f) => Subject::File(f),
                Evidence::Start(s) => Subject::Start(s),
            },
        )
    }
}

/// The path as ids name one under the home folder (`checkouts::rel`), by either of the home
/// folder's names, as macOS gives a path in an event; `None` for a path outside it.
pub fn in_home(path: &str) -> Option<String> {
    crate::watched::homes(&crate::store::user_home().unwrap_or_default())
        .iter()
        .filter(|h| !h.as_os_str().is_empty())
        .find(|h| Path::new(path).starts_with(h))
        .map(|h| crate::checkouts::rel(h, Path::new(path)))
}

/// The file at `path` as ids name one: under the home folder relative to it.
fn item_id(machine: &str, path: &str) -> String {
    format!(
        "file:{machine}/{}",
        in_home(path).as_deref().unwrap_or(path)
    )
}

impl Matched {
    /// Counts what one event, the line at `at` whose hash is `line`, matched, as `Into::judge`
    /// evaluated it, and what the steps of the sequence rules made of it
    /// (`sequences::State::steps`): a row for each rule it matched and each sequence it completed,
    /// with its earlier events, counted as a match of its rule and kept as an occurrence of one
    /// that raises; and a row for each rule, or rule a step of which, could not judge it, kept
    /// beside the matches, uncounted.
    pub(super) fn add(
        &mut self,
        judged: &Judgement<'static>,
        taken: crate::sequences::Taken,
        rules: &'static Rules,
        (subject, at, line): (Subject, &LineAt, &str),
    ) {
        let (parent, responsible, sure) = match subject {
            Subject::Start(s) => (
                s.parent_seen.as_deref().map(RecordedParent::from),
                s.responsible_program.clone(),
                crate::sigma::unknown::of(s).sure,
            ),
            // A connection's row says where the start it joined is, and that start's parent.
            Subject::File(f) => {
                let start = f
                    .connection
                    .as_ref()
                    .and_then(|c| Some((c, c.start.clone()?)));
                let start = start.map(|(c, at)| RecordedParent {
                    found: crate::parents::Found::OwnStart,
                    program: c.parent.as_deref().map(Arc::from),
                    cause: None,
                    at: Some(at),
                    origin: None,
                });
                (start, None, crate::sigma::unknown::of_file(f).sure)
            }
        };
        let why = |reads| crate::sigma::unknown::why(reads, sure);
        let single = (judged.matched.iter().map(|m| (m.meta, None, Vec::new()))).chain(
            judged.not_judged.iter().map(|m| {
                let reads = rules
                    .by_name(&m.meta.name)
                    .expect("judged rule is in rules")
                    .reads();
                (m.meta, Some(why(reads)), Vec::new())
            }),
        );
        let sequences = (taken.completed.into_iter())
            .map(|(r, steps)| (r, None, steps))
            .chain(
                taken
                    .not_judged
                    .into_iter()
                    .map(|r| (r, Some(why(rules.rules[r].reads())), Vec::new())),
            )
            .filter_map(|(r, nj, steps)| Some((rules.rules[r].meta.as_ref()?, nj, steps)));
        for (meta, not_judged, steps) in single.chain(sequences) {
            let item = (meta.raises() && not_judged.is_none())
                .then(|| Thing::of(meta, subject))
                .flatten();
            let hits = not_judged.is_none().then(|| self.hits(meta, item.clone()));
            if let Some(hits) = hits.filter(|_| meta.raises()) {
                hits.kept(Occurrence {
                    event: match subject {
                        Subject::Start(s) => Evidence::Start(s.clone()),
                        Subject::File(f) => Evidence::File(f.clone()),
                    },
                    at: at.clone(),
                    steps: steps.clone(),
                });
            }
            if not_judged.is_none() {
                self.matches += 1;
            }
            let row = Judged {
                at: at.clone(),
                line: line.to_string(),
                meta,
                parent: parent.clone(),
                responsible: responsible.clone(),
                start: matches!(subject, Subject::Start(_)),
                not_judged,
                steps,
                item,
            };
            self.bytes = self.bytes.saturating_add(row.charge());
            self.order.push(row);
        }
    }

    /// One more match of the rule `meta`, about `item` when its finding is, counted.
    fn hits(&mut self, meta: &'static Meta, item: Option<Thing>) -> &mut Hits {
        let hits = self.rules.entry((meta.id.as_str(), item)).or_insert(Hits {
            meta,
            count: 0,
            first: None,
            latest: VecDeque::new(),
        });
        hits.count += 1;
        hits
    }

    /// Joins the matches read as `Thing::Run` by the group each belongs to, by the checkouts the
    /// store knows as they are written: folders of one project are one group.
    pub(super) fn grouped(&mut self, conn: &Connection, machine: &str) -> rusqlite::Result<()> {
        let mut groups: BTreeMap<Thing, Thing> = BTreeMap::new();
        for ((rule, item), hits) in std::mem::take(&mut self.rules) {
            let item = match item {
                Some(run @ Thing::Run(..)) => {
                    if !groups.contains_key(&run) {
                        let id = run.id(conn, machine)?;
                        groups.insert(run.clone(), Thing::Group(id.into()));
                    }
                    groups.get(&run).cloned()
                }
                item => item,
            };
            join(&mut self.rules, (rule, item), hits);
        }
        for j in &mut self.order {
            if let Some(group) = j.item.as_ref().and_then(|t| groups.get(t)) {
                j.item = Some(group.clone());
            }
        }
        Ok(())
    }

    /// The file `name` left, or is another file now: the matches read in it and not yet written
    /// are not written against any file. What they raise stays. Whether any was taken out.
    pub(super) fn drop_file(&mut self, name: &str) -> bool {
        let before = self.order.len();
        self.order.retain(|j| {
            let keep = j.at.file != name;
            if !keep {
                self.bytes = self.bytes.saturating_sub(j.charge());
                if j.not_judged.is_none() {
                    self.matches = self.matches.saturating_sub(1);
                }
            }
            keep
        });
        self.order.len() < before
    }
}

/// Adds `hits` to what `rules` holds of the same rule and thing: the first of both, and the latest
/// `EVIDENCE`, in the order of the log.
fn join(rules: &mut BTreeMap<Of, Hits>, of: Of, hits: Hits) {
    let held = match rules.entry(of) {
        btree_map::Entry::Vacant(e) => {
            e.insert(hits);
            return;
        }
        btree_map::Entry::Occupied(e) => e.into_mut(),
    };
    let place = |o: &Occurrence| (key_of(&o.at.file), o.at.offset);
    held.count += hits.count;
    held.first = (held.first.take().into_iter().chain(hits.first)).min_by_key(place);
    held.latest.extend(hits.latest);
    held.latest.make_contiguous().sort_by_key(place);
    let over = held.latest.len().saturating_sub(EVIDENCE);
    held.latest.drain(..over);
}

/// How many hexadecimal characters of a line's SHA-256 a row of the record keeps: 128 bits. The
/// hash tells the line judged from another line found later at the same place, as after a file
/// was written again in place; 128 bits put a second line with the same prefix beyond any search
/// and beyond chance, at half the bytes of the whole hash. Nothing else of the line is kept.
const LINE_HASH: usize = 32;

/// The hash a row of the record keeps of a line, its newline left out.
pub(crate) fn line_hash(line: &[u8]) -> String {
    let mut h = crate::sha256::hex(line);
    h.truncate(LINE_HASH);
    h
}

/// Who writes a reading and when, and the system root the log is under, where the earlier events
/// of a kept occurrence of a sequence are read again.
pub(super) struct Write<'a> {
    pub(super) run_id: &'a str,
    pub(super) machine: &'a str,
    pub(super) now: i64,
    pub(super) root: &'a Path,
}

/// What a reading matched of one rule about one thing: how many events, and for a rule that raises,
/// the finding they went to and whether this reading opened it.
pub(super) struct Told {
    meta: &'static Meta,
    count: i64,
    finding: Option<(String, bool)>,
}

/// What a reading matched, over all its batches.
pub(super) type AllTold = BTreeMap<Of, Told>;

/// Records what the rules matched in a batch: for a rule that raises a finding, the finding, its
/// count and its latest occurrences; and a row of the record for every match, of every rule, in the
/// order it was judged, with the finding it went to. `files` gives each log file's row by its name,
/// and `told` holds what earlier batches of the reading matched, to which this one is added.
/// `finish` writes what is written once for the reading.
pub(super) fn record(
    tx: &Transaction,
    w: &Write,
    matched: &Matched,
    files: &BTreeMap<String, i64>,
    told: &mut AllTold,
) -> rusqlite::Result<()> {
    for (of, hits) in &matched.rules {
        let new = || Told {
            meta: hits.meta,
            count: 0,
            finding: None,
        };
        told.entry(of.clone()).or_insert_with(new).count += hits.count;
    }
    // In the order of the log, so a reading in many batches raises as one in a single batch does;
    // then what was raised by a file that left before the write.
    let judged = (matched.order.iter())
        .filter(|j| j.not_judged.is_none())
        .map(|j| (j.meta, &j.item));
    let left = matched.rules.iter().map(|((_, item), h)| (h.meta, item));
    for (meta, item) in judged.chain(left).filter(|(m, _)| m.raises()) {
        // One finding per rule and `Thing`, or per rule on this Mac: a repeated match of a rule about
        // the same thing adds to its finding's count and its examples and raises nothing new.
        let of = (meta.id.as_str(), item.clone());
        let told = told.get_mut(&of).expect("every match is counted");
        if told.finding.is_none() {
            let about = about(tx, w, item.as_ref())?;
            crate::store::put_entity(tx, &about)?;
            let found = crate::findings::occur(tx, &meta.name, &about, "new", w.run_id, w.now)?;
            told.finding = Some(found);
        }
    }
    let numbers = insert_order(tx, matched, files, told)?;
    record_evidence(tx, w, &matched.rules, told, &numbers)
}

/// What a finding about `item` is about, as the store names it.
fn about(tx: &Transaction, w: &Write, item: Option<&Thing>) -> rusqlite::Result<String> {
    item.map_or(Ok(w.machine.to_string()), |t| t.id(tx, w.machine))
}

/// Writes what is written once for a reading, however many batches it took (`record`): its hourly
/// counts per rule, and for each finding its matches went to one journal entry; and lets go of the
/// occurrences those findings no longer keep. Returns the number of findings opened.
pub(super) fn finish(tx: &Transaction, w: &Write, told: &AllTold) -> rusqlite::Result<usize> {
    let mut opened = 0;
    let mut findings = Vec::new();
    for (
        (id, item),
        Told {
            meta,
            count,
            finding,
        },
    ) in told
    {
        tx.execute(
            "INSERT INTO rule_match (hour, rule, matches) VALUES (?1, ?2, ?3)
             ON CONFLICT (hour, rule) DO UPDATE SET matches = matches + excluded.matches",
            params![w.now / HOUR, id, count],
        )?;
        let rule = meta.name.as_str();
        let Some((finding, raised)) = finding else {
            continue;
        };
        findings.push(finding.as_str());
        // A journal entry naming the rule and how many starts matched it, never what they were,
        // for every reading that matched it, its subject what the finding is about: an answer read
        // before a match joined the finding is refused by it (`findings::unchanged`). The finding
        // rests on the one that raised it.
        tx.execute(
            "INSERT INTO journal (at, run_id, entry, reader, scope, kind, subject, text)
             VALUES (?1, ?2, 'matched', ?3, ?4, ?5, ?7, ?6)",
            params![
                w.now,
                w.run_id,
                READER,
                w.machine,
                rule,
                json!({ "rule_id": id, "matches": count }).to_string(),
                about(tx, w, item.as_ref())?
            ],
        )?;
        if *raised {
            tx.execute(
                "INSERT INTO finding_basis (finding, journal) VALUES (?1, ?2)",
                params![finding, tx.last_insert_rowid()],
            )?;
            opened += 1;
        }
    }
    let_go(tx, &findings)?;
    Ok(opened)
}

/// Inserts every row in `matched.order` into `rule_line` and `rule_step`. Returns the
/// `rule_line.seq` (or a `give_gone` number for an occurrence whose file left before the write)
/// only for the kept sequence occurrences of raising rules that need one.
fn insert_order(
    tx: &Transaction,
    matched: &Matched,
    files: &BTreeMap<String, i64>,
    told: &AllTold,
) -> rusqlite::Result<BTreeMap<(String, u64, &'static str), i64>> {
    let mut numbers = BTreeMap::new();
    // Only kept sequence occurrences of raising rules need a number: at most `EVIDENCE + 1` per
    // raising sequence rule, rather than every row of `matched.order`.
    let mut needed: BTreeSet<(&str, u64, &'static str)> = BTreeSet::new();
    for hits in matched.rules.values().filter(|h| h.meta.raises()) {
        for o in hits.first.iter().chain(&hits.latest) {
            if !o.steps.is_empty() {
                needed.insert((o.at.file.as_str(), o.at.offset, hits.meta.name.as_str()));
            }
        }
    }
    if !needed.is_empty() {
        let mut missing = needed.clone();
        for j in &matched.order {
            if !j.steps.is_empty() {
                missing.remove(&(j.at.file.as_str(), j.at.offset, j.meta.name.as_str()));
                if missing.is_empty() {
                    break;
                }
            }
        }
        if !missing.is_empty() {
            for hits in matched.rules.values().filter(|h| h.meta.raises()) {
                for o in hits.first.iter().chain(&hits.latest) {
                    let key = (o.at.file.as_str(), o.at.offset, hits.meta.name.as_str());
                    if missing.remove(&key) {
                        numbers.insert(
                            (o.at.file.clone(), o.at.offset, hits.meta.name.as_str()),
                            give_gone(tx)?,
                        );
                    }
                }
            }
        }
    }
    // A match judged twice would be a second row of the same line and rule, which the table
    // refuses: the write fails rather than count it again.
    let mut row = tx.prepare(
        "INSERT INTO rule_line (file, offset, line, rule, finding, parent_found, parent_program,
             parent_cause, parent_file, parent_inode, parent_offset, not_judged,
             responsible_program, parent_pid, parent_pid_version)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
    )?;
    for j in &matched.order {
        let Some(file) = files.get(&j.at.file) else {
            let why = format!("{} was read and has no row of its own", j.at.file);
            return Err(rusqlite::Error::ToSqlConversionFailure(why.into()));
        };
        // A rule that could not judge the line raised nothing by it.
        let finding = told
            .get(&(j.meta.id.as_str(), j.item.clone()))
            .filter(|_| j.not_judged.is_none())
            .and_then(|t| Some(&t.finding.as_ref()?.0));
        let p = j.parent.as_ref();
        let own = p.and_then(|p| p.at.as_ref());
        let origin = p.and_then(|p| p.origin);
        row.execute(params![
            file,
            j.at.offset as i64,
            j.line,
            j.meta.name,
            finding,
            p.map(|p| p.found.word()),
            p.and_then(|p| p.program.as_deref()),
            p.and_then(|p| p.cause).map(|c| c.word()),
            own.map(|o| o.file.as_str()),
            own.map(|o| o.inode as i64),
            own.map(|o| o.offset as i64),
            j.not_judged.map(crate::sigma::unknown::Why::word),
            j.responsible.as_deref(),
            origin.map(|o| o.0),
            origin.map(|o| o.1),
        ])?;
        let seq = tx.last_insert_rowid();
        let key = (j.at.file.as_str(), j.at.offset, j.meta.name.as_str());
        if needed.contains(&key) {
            numbers.insert((j.at.file.clone(), j.at.offset, j.meta.name.as_str()), seq);
        }
        for (n, p) in j.steps.iter().enumerate() {
            tx.execute(
                "INSERT INTO rule_step (seq, step, file, inode, offset, line)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    seq,
                    n as i64,
                    &*p.file,
                    p.inode as i64,
                    p.offset as i64,
                    &*p.line
                ],
            )?;
        }
    }
    Ok(numbers)
}

/// Writes `rule_finding` counts and kept `rule_evidence` / `rule_file_evidence` occurrences.
fn record_evidence(
    tx: &Transaction,
    w: &Write,
    rules: &BTreeMap<Of, Hits>,
    told: &AllTold,
    numbers: &BTreeMap<(String, u64, &'static str), i64>,
) -> rusqlite::Result<()> {
    for (of, hits) in rules {
        let Some((finding, _)) = told.get(of).and_then(|t| t.finding.as_ref()) else {
            continue;
        };
        // The first is kept apart only when the latest no longer hold it.
        let first = hits
            .first
            .iter()
            .filter(|_| hits.count > hits.latest.len() as i64);
        let mut kept = Vec::new();
        for o in first.chain(&hits.latest) {
            let key = (o.at.file.clone(), o.at.offset, hits.meta.name.as_str());
            kept.push(match numbers.get(&key) {
                Some(n) => Kept {
                    occurrence: Some(*n),
                    events: in_step_order(w.root, o)?,
                },
                None => Kept::one(o.event.clone()),
            });
        }
        add(tx, finding, w.now, hits.count, kept)?;
    }
    Ok(())
}

/// The events of a kept occurrence of a sequence by step, in step order: each earlier one read
/// again at its place and taken only when its line is the one judged (`at_line`), so a step whose
/// line left, or holds another line now, is left out; the last one is the event in hand. An event
/// read again was not judged again, and holds what its line gives and nothing the reader knew
/// then, as its parent.
fn in_step_order(root: &Path, o: &Occurrence) -> rusqlite::Result<Vec<(Option<i64>, Evidence)>> {
    let mut events = Vec::new();
    for (k, p) in o.steps.iter().enumerate() {
        let at = LineAt {
            file: p.file.to_string(),
            row: 0,
            offset: p.offset,
        };
        match at_line(root, &at, p.inode, &p.line) {
            Ok(AtLine::Event(e, _)) => events.push((Some(k as i64), *e)),
            Ok(AtLine::Gone | AtLine::NoLine) => {}
            // A log file there and unreadable fails the write with why, as it fails a reading.
            Err(why) => return Err(rusqlite::Error::ToSqlConversionFailure(why.into())),
        }
    }
    events.push((Some(o.steps.len() as i64), o.event.clone()));
    Ok(events)
}

/// What `add` stores of one occurrence: its events, for a sequence each with its step and the
/// occurrence told by its completion's row of the record, a step whose line left absent.
struct Kept {
    occurrence: Option<i64>,
    events: Vec<(Option<i64>, Evidence)>,
}

impl Kept {
    /// An occurrence of one event.
    fn one(event: Evidence) -> Kept {
        Kept {
            occurrence: None,
            events: vec![(None, event)],
        }
    }
}

/// Keeps with a finding the event a verdict is about (`verdict_command.rs`), as a reading keeps a
/// published rule's (`add`, `let_go`).
pub fn keep(tx: &Transaction, finding: &str, now: i64, event: Evidence) -> rusqlite::Result<()> {
    add(tx, finding, now, 1, [Kept::one(event)])?;
    let_go(tx, &[finding])
}

/// Adds to a finding what occurrences of its rule found: how many matches, and `kept`, oldest
/// first.
fn add(
    tx: &Transaction,
    finding: &str,
    now: i64,
    count: i64,
    kept: impl IntoIterator<Item = Kept>,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO rule_finding (finding, matches) VALUES (?1, ?2)
         ON CONFLICT (finding) DO UPDATE SET matches = matches + excluded.matches",
        params![finding, count],
    )?;
    for o in kept {
        for (step, e) in &o.events {
            keep_event(tx, finding, now, (o.occurrence, *step), e)?;
        }
    }
    Ok(())
}

/// Lets go of what `findings` no longer keep. Of all the occurrences a finding was given, the
/// first stays, the one that raised it, and the latest `EVIDENCE`, each whole. An occurrence is
/// told by its row of the record for a sequence, by its own row here for one event. One pass over
/// each table for all of them, since neither has an index by finding.
fn let_go(tx: &Transaction, findings: &[&str]) -> rusqlite::Result<()> {
    if findings.is_empty() {
        return Ok(());
    }
    // An occurrence's key, for a sequence's the same in both tables.
    let over = "WITH kept AS (
             SELECT finding, IFNULL(occurrence, rowid) AS k FROM rule_evidence
             UNION SELECT finding, IFNULL(occurrence, rowid) FROM rule_file_evidence),
         ranked AS (
             SELECT finding, k, MIN(k) OVER (PARTITION BY finding) AS first,
                    ROW_NUMBER() OVER (PARTITION BY finding ORDER BY k DESC) AS nth
             FROM kept WHERE finding IN (SELECT value FROM json_each(?1)))";
    for table in ["rule_evidence", "rule_file_evidence"] {
        tx.execute(
            &format!(
                "{over} DELETE FROM {table} WHERE (finding, IFNULL(occurrence, rowid)) IN
                     (SELECT finding, k FROM ranked WHERE nth > ?2 AND k > first)"
            ),
            params![json!(findings).to_string(), EVIDENCE as i64],
        )?;
    }
    Ok(())
}

/// Keeps one event of an occurrence, at `(occurrence, step)`.
fn keep_event(
    tx: &Transaction,
    finding: &str,
    now: i64,
    (occurrence, step): (Option<i64>, Option<i64>),
    e: &Evidence,
) -> rusqlite::Result<usize> {
    match e {
        Evidence::Start(s) => {
            // The parent the rule judged the start by.
            let p = s.parent_seen.as_deref();
            tx.execute(
                "INSERT INTO rule_evidence (finding, read_at, timestamp, executable, args,
                         parent_executable, working_directory, pid, parent_pid, user_id,
                         signing_id, team_id, platform_binary, who, parent_found,
                         parent_program, parent_cause, parent_args, occurrence, step,
                         responsible_program)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15,
                         ?16, ?17, ?18, ?19, ?20, ?21)",
                params![
                    finding,
                    now,
                    s.timestamp,
                    s.executable,
                    // Kept cut: a secret on the command line never enters the store.
                    json!(crate::secrets::Args::raw(&s.args).store()).to_string(),
                    s.parent_executable,
                    s.working_directory,
                    s.pid,
                    s.parent_pid,
                    s.user_id,
                    s.signing_id,
                    s.team_id,
                    s.platform_binary,
                    json!(s.who).to_string(),
                    p.map(|p| p.found.word()),
                    p.and_then(|p| p.program.as_deref()),
                    p.and_then(|p| p.cause).map(|c| c.word()),
                    // Kept cut, as the start's own are.
                    (p.and_then(|p| p.args.as_deref()))
                        .map(|a| json!(crate::secrets::Args::raw(a).store()).to_string()),
                    occurrence,
                    step,
                    s.responsible_program.as_deref(),
                ],
            )
        }
        Evidence::File(f) => tx.execute(
            "INSERT INTO rule_file_evidence (finding, read_at, timestamp, action, path,
                         source, executable, signing_id, team_id, platform_binary,
                         codesigning_flags, instigator, occurrence, step, attribute)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                finding,
                now,
                f.timestamp,
                f.action,
                f.path,
                f.source,
                f.executable,
                f.signing_id,
                f.team_id,
                f.platform_binary,
                f.codesigning_flags,
                json!(f.instigator).to_string(),
                occurrence,
                step,
                f.launch_item
                    .as_ref()
                    .map(|i| json!(i).to_string())
                    .or_else(|| f.ssh_sign_in.as_ref().map(|s| json!(s).to_string()))
                    .or_else(|| {
                        let mut c = f.connection.as_deref()?.clone();
                        // Kept cut, as a start's own are.
                        c.args = crate::secrets::Args::raw(&c.args).store();
                        Some(json!(c).to_string())
                    })
                    .or_else(|| f.attribute.clone()),
            ],
        ),
    }
}

/// A finding's kept events, read newest first, in the order a reader is given them: when more
/// than the latest `EVIDENCE` are kept, the oldest, the one that raised the finding, comes first.
pub fn raised_first<T>(mut newest_first: Vec<T>) -> Vec<T> {
    let raised = usize::from(newest_first.len() > EVIDENCE);
    newest_first.rotate_right(raised);
    newest_first
}

/// Where a line of the log is: its file's name, the generation of the name it was read in (the
/// file's row, `event_file.id`, never given twice; 0 before it is written), and the byte offset
/// where the line begins. A log file is only appended to, so a line keeps its place until its
/// file is deleted, and the generation tells the file from another of the same name made after it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineAt {
    pub file: String,
    pub row: i64,
    pub offset: u64,
}

/// A line's place as `immunity matches` gives it in `position`: its file's name without `exec-`
/// and `.jsonl`, the file's generation and the offset, such as
/// `20261004T000013-20261004T000000-17-4096`, or `20261004T00-17-4096` in a file an earlier
/// collector named by its hour. The core's own words, for a reader to keep and compare whole; a
/// verdict reads it back.
impl std::fmt::Display for LineAt {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        let hour = self
            .file
            .strip_prefix(PREFIX)
            .and_then(|n| n.strip_suffix(SUFFIX))
            .unwrap_or(&self.file);
        write!(f, "{hour}-{}-{}", self.row, self.offset)
    }
}

impl LineAt {
    /// A position exactly as `immunity matches` printed it; `None` for any other text. The name
    /// must be one a collector gives a log file, and the text must be what this build prints for the
    /// place it reads, so a sign, a leading zero or anything left over is refused. A position
    /// names no path: the file is the log file of that hour, looked up in the log folder.
    pub fn parse(text: &str) -> Option<LineAt> {
        // The generation and the offset are the last two parts: a file's name may hold a dash.
        let (rest, offset) = text.rsplit_once('-')?;
        let (name, row) = rest.rsplit_once('-')?;
        let file = format!("{PREFIX}{name}{SUFFIX}");
        key_of(&file)?;
        // Each number is one the store can hold: SQLite's are signed 64 bits.
        let fits = |n: &str| n.parse::<u64>().ok().filter(|n| i64::try_from(*n).is_ok());
        let at = LineAt {
            file,
            row: fits(row)? as i64,
            offset: fits(offset)?,
        };
        (at.to_string() == text).then_some(at)
    }

    /// When its file was started, by its name, in UTC seconds: the later of the run and the start
    /// for a name of a later collector, the start of the hour for an earlier one's. `None` for a
    /// name that is no real time since 1970, such as 31 February or the year 1. A position that
    /// starts later than now, or at no real time, was never printed by `immunity matches`.
    pub fn start(&self) -> Option<i64> {
        let key = key_of(&self.file)?;
        utc_second(match key.run {
            0 => key.at * 10_000,
            run => run.max(key.at),
        })
    }

    /// The run of the collector's filter that wrote this line's log file (`YYYYMMDDHHMMSS` in
    /// UTC, from `exec-<run>-<start>.jsonl`), or `None` when the file's name carries none, as for
    /// an earlier collector's `exec-YYYYMMDDTHH.jsonl`.
    pub(crate) fn run(&self) -> Option<u64> {
        key_of(&self.file).map(|k| k.run).filter(|&r| r != 0)
    }
}

/// `YYYYMMDDHHMMSS` as UTC seconds, when it is a real time since 1970. The C library reads it
/// (`timegm(3)`, through `instant`), and it is taken only when `gmtime_r(3)` gives the same date
/// and time back, since `timegm` carries a 31 February into March.
fn utc_second(n: u64) -> Option<i64> {
    let fields = [
        n / 10_000_000_000,
        n / 100_000_000 % 100,
        n / 1_000_000 % 100,
        n / 10_000 % 100,
        n / 100 % 100,
        n % 100,
    ];
    let [year, month, day, hour, minute, second] = fields;
    let (secs, _) = instant(&format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))?;
    // SAFETY: `tm` is a plain C structure that gmtime_r fills; both pointers outlive the call.
    let back = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::gmtime_r(&secs, &mut tm).is_null() {
            return None;
        }
        tm
    };
    let given = [
        back.tm_year as i64 + 1900,
        back.tm_mon as i64 + 1,
        back.tm_mday as i64,
        back.tm_hour as i64,
        back.tm_min as i64,
        back.tm_sec as i64,
    ];
    (secs >= 0 && given.iter().zip(fields).all(|(g, f)| *g == f as i64)).then_some(secs)
}

/// What the log holds at a position, for an answer of `immunity matches` and a verdict about a
/// match.
pub enum AtLine {
    /// The log no longer holds the line judged: its file is gone, a file of that name now is
    /// another one, or the line there is not the one judged.
    Gone,
    /// Its file is there and no whole line of an event begins at it.
    NoLine,
    /// The event whose line begins at it, and the line's length.
    Event(Box<Evidence>, usize),
}

/// Reads the one line at `at` in the log under `root`, in the file of `inode`, and parses its
/// event, when the line is the one judged: its hash is `line` (`line_hash`). Nothing is
/// evaluated: what matched it is what the record says (`recorded`). Nothing is read from the
/// store or written to it. A failure is the reason, in the program's words.
pub fn at_line(root: &Path, at: &LineAt, inode: u64, line: &str) -> Result<AtLine, String> {
    let bytes = match line_at(root, &at.file, inode, at.offset)? {
        Held::Gone => return Ok(AtLine::Gone),
        Held::NoLine => return Ok(AtLine::NoLine),
        Held::Line(bytes) => bytes,
    };
    if line_hash(&bytes) != line {
        return Ok(AtLine::Gone);
    }
    let n = bytes.len() + 1;
    Ok(match crate::event_log::decode::line(&bytes)? {
        Line::Exec { start, .. } => AtLine::Event(Box::new(Evidence::Start(*start)), n),
        Line::File {
            event: Some(event), ..
        } => AtLine::Event(Box::new(Evidence::File(*event)), n),
        _ => AtLine::NoLine,
    })
}

/// One row of the record, as `immunity matches` lists it and a verdict checks it: its number,
/// its line's place, the inode of its file, the hash of the line judged, and for a program start
/// the parent its reader found.
#[derive(Debug, PartialEq)]
pub struct Recorded {
    pub seq: i64,
    pub at: LineAt,
    pub inode: u64,
    pub line: String,
    /// The rule's name, its set and its id.
    pub rule: String,
    pub finding: Option<String>,
    pub parent: Option<crate::parents::Parent>,
    pub responsible: Option<Arc<str>>,
    /// Why the rule could not judge the line (`PARENT_NOT_KNOWN`, `EFFECTIVE_PARENT_NOT_KNOWN`,
    /// `SIGNER_NOT_KNOWN` or `CONNECTION_NOT_KNOWN`); `None` for a match.
    pub not_judged: Option<String>,
}

/// The earlier events of the sequence the row `seq` of the record completed, oldest first
/// (`rule_step`): each at its place, named by its file's generation while the store holds a file
/// of that name and inode and by 0 once it left, with the inode and the hash of the line judged.
pub fn steps_of(conn: &Connection, seq: i64) -> rusqlite::Result<Vec<(LineAt, u64, String)>> {
    let mut q = conn.prepare(
        "SELECT s.file, COALESCE(f.id, 0), s.offset, s.inode, s.line FROM rule_step s
         LEFT JOIN event_file f ON f.name = s.file AND f.inode = s.inode
         WHERE s.seq = ?1 ORDER BY s.step",
    )?;
    q.query_map([seq], |r| {
        let at = LineAt {
            file: r.get(0)?,
            row: r.get(1)?,
            offset: r.get::<_, i64>(2)? as u64,
        };
        Ok((at, r.get::<_, i64>(3)? as u64, r.get(4)?))
    })?
    .collect()
}

/// Why a rule could not judge a program start: a field of its parent it reads is not known, and
/// what it reads of the rest does not settle it (`crate::sigma::unknown`).
pub const PARENT_NOT_KNOWN: &str = "parent_not_known";
/// Why a rule could not judge a program start: it reads Elastic's effective parent, and macOS's
/// responsible process standing in for it did not settle the rule (`crate::sigma::unknown`).
pub const EFFECTIVE_PARENT_NOT_KNOWN: &str = "effective_parent_not_known";
/// Why a rule could not judge a program start or a file event: it reads whether the process is
/// signed or trusted, which its signer does not settle, and what it reads of the rest does not
/// settle it either (`crate::sigma::unknown`).
pub const SIGNER_NOT_KNOWN: &str = "signer_not_known";

/// Why a rule could not judge a connection: what it reads of it, as its process or its name, is not
/// known, and what it reads of the rest does not settle it (`crate::sigma::unknown`).
pub const CONNECTION_NOT_KNOWN: &str = "connection_not_known";

const RECORDED: &str = "SELECT r.seq, f.name, f.id, r.offset, f.inode, r.line, r.rule, r.finding,
         r.parent_found, r.parent_program, r.parent_cause, r.parent_file, r.parent_inode,
         r.parent_offset, r.not_judged, r.responsible_program, r.parent_pid, r.parent_pid_version
     FROM rule_line r JOIN event_file f ON f.id = r.file";

fn recorded_row(r: &rusqlite::Row) -> rusqlite::Result<Recorded> {
    // A word this build does not know was written by no build of this format; read as nothing
    // found, so that nothing is claimed of the parent.
    let found: Option<String> = r.get(8)?;
    let program: Option<String> = r.get(9)?;
    let cause: Option<String> = r.get(10)?;
    let own: (Option<String>, Option<i64>, Option<i64>) = (r.get(11)?, r.get(12)?, r.get(13)?);
    let origin: (Option<i64>, Option<i64>) = (r.get(16)?, r.get(17)?);
    let parent = found.map(|found| crate::parents::Parent {
        found: crate::parents::Found::of(&found).unwrap_or(crate::parents::Found::Nothing),
        program: program.map(std::sync::Arc::from),
        cause: cause.as_deref().and_then(crate::parents::Cause::of),
        at: match own {
            (Some(file), Some(inode), Some(offset)) => Some(crate::parents::LinePlace {
                file,
                inode: inode as u64,
                offset: offset as u64,
            }),
            _ => None,
        },
        origin: origin.0.zip(origin.1),
        args: None,
        signer: None,
    });
    Ok(Recorded {
        seq: r.get(0)?,
        at: LineAt {
            file: r.get(1)?,
            row: r.get(2)?,
            offset: r.get::<_, i64>(3)? as u64,
        },
        inode: r.get::<_, i64>(4)? as u64,
        line: r.get(5)?,
        rule: r.get(6)?,
        finding: r.get(7)?,
        parent,
        responsible: r.get::<_, Option<String>>(15)?.map(Arc::from),
        not_judged: r.get(14)?,
    })
}

/// The rows of the record after the number `after`, in the order they were written, at most
/// `limit`.
pub fn recorded_after(
    conn: &Connection,
    after: i64,
    limit: usize,
) -> rusqlite::Result<Vec<Recorded>> {
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    conn.prepare(&format!(
        "{RECORDED} WHERE r.seq > ?1 ORDER BY r.seq LIMIT ?2"
    ))?
    .query_map(params![after, limit], recorded_row)?
    .collect()
}

/// How many rows of the record after the number `after` each rule could not judge, by the rule's
/// name and reason (`rule_line.not_judged`): a count of rows, so over any stretch, and a row that
/// went with its file is not counted.
pub fn not_judged_after(
    conn: &Connection,
    after: i64,
) -> rusqlite::Result<BTreeMap<(String, String), i64>> {
    conn.prepare(
        "SELECT rule, not_judged, COUNT(*) FROM rule_line WHERE seq > ?1 AND not_judged IS NOT NULL
         GROUP BY rule, not_judged",
    )?
    .query_map([after], |r| Ok(((r.get(0)?, r.get(1)?), r.get(2)?)))?
    .collect()
}

/// The row of the record of the rule named `rule` on the line at `at`, in the generation of its
/// file `at` names, when the record holds one.
pub fn recorded(conn: &Connection, at: &LineAt, rule: &str) -> rusqlite::Result<Option<Recorded>> {
    conn.query_row(
        &format!("{RECORDED} WHERE f.id = ?1 AND f.name = ?2 AND r.offset = ?3 AND r.rule = ?4"),
        params![at.row, at.file, at.offset as i64, rule],
        recorded_row,
    )
    .optional()
}

/// What became of the generation of a log file a position names (`LineAt::row`).
#[derive(Debug, PartialEq)]
pub enum Generation {
    /// The store holds it: every match in it is a row of the record.
    Held,
    /// It was given and left the store, with the rows on its lines.
    Went,
    /// No file was ever given that number.
    Never,
}

pub fn generation(conn: &Connection, at: &LineAt) -> rusqlite::Result<Generation> {
    let held: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM event_file WHERE id = ?1)",
        [at.row],
        |r| r.get(0),
    )?;
    Ok(match held {
        true => Generation::Held,
        false if at.row > 0 && at.row <= given(conn, "event_file")? => Generation::Went,
        false => Generation::Never,
    })
}

/// The largest number SQLite has given a row of `table`, an AUTOINCREMENT table: 0 before any.
fn given(conn: &Connection, table: &str) -> rusqlite::Result<i64> {
    let n: Option<i64> = conn
        .query_row(
            "SELECT seq FROM sqlite_sequence WHERE name = ?1",
            [table],
            |r| r.get(0),
        )
        .optional()?;
    Ok(n.unwrap_or(0))
}

/// Where the record stands, for a caller's place: the largest number a row of the record was
/// ever given, and the largest number of a row that went (`remove_file`, `give_gone`).
pub fn marks(conn: &Connection) -> rusqlite::Result<(i64, i64)> {
    let removed: Option<i64> = conn
        .query_row(
            "SELECT removed_seq FROM event_level WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    Ok((given(conn, "rule_line")?, removed.unwrap_or(0)))
}

/// When any reader of the log last wrote how far it read; `None` before any reading.
pub fn evaluated_at(conn: &Connection) -> rusqlite::Result<Option<i64>> {
    Ok(conn
        .query_row(
            "SELECT evaluated_at FROM event_level WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .optional()?
        .flatten())
}

/// The evaluator that wrote last, as its own write recorded it (`Reader::by_evaluator`): which
/// one, whether that write's pass reached the end of the log with nothing left to read, and when
/// it wrote; `None` before any evaluator wrote.
pub fn evaluator(conn: &Connection) -> rusqlite::Result<Option<(i64, bool, i64)>> {
    let row: Option<(Option<i64>, Option<bool>, Option<i64>)> = conn
        .query_row(
            "SELECT evaluator, evaluator_at_end, evaluator_at FROM event_level WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    Ok(row.and_then(|(id, at_end, at)| Some((id?, at_end?, at?))))
}
