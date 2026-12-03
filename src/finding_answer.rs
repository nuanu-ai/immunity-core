//! `immunity findings` and `immunity finding <id>` as commands of the contract: the core's own
//! findings as the messages `Findings` and `Finding` (`contract/immunity/v1/findings.proto`). The
//! response layer reads a finding whole to give a verdict about it.
//!
//! It reads the store and nothing else, through the same `findings::all` and `findings::item`
//! that the status, the pages and the person's form of these commands read, so the words, the
//! state and the order are theirs. What a finding rests on is given as the store holds it: the
//! journal entries it rests on, and by its kind the evidence the core keeps beside them. Text
//! from the Mac or a source goes through `known::whole`, whole and escaped one to one.

use crate::contract::{v1, value_of};
use crate::events::{self, Evidence, FileEvent, ProcessStart};
use crate::findings::{self, Found, Item};
use crate::known::{self, Refused, whole};
use crate::secrets::Args;
use crate::{matches, sigma, status, store, targets, verdict, vulnerabilities, watched};
use rusqlite::{Connection, OptionalExtension};
use std::collections::{BTreeMap, BTreeSet};

/// The version of the contract this build prints.
const FORMAT: u32 = 1;

/// Every finding the store holds, in every state, the most severe first.
pub fn list(conn: &Connection, now: i64) -> rusqlite::Result<v1::Findings> {
    list_of(conn, &findings::all(conn, now)?, now)
}

/// `list`, of every finding already read: the pages take it with each finding they open whole
/// (`of`) from one reading.
pub fn list_of(conn: &Connection, found: &[Found], now: i64) -> rusqlite::Result<v1::Findings> {
    let mut items: Vec<Item> = found.iter().map(findings::item).collect();
    findings::order(&mut items);
    let store_id = Some(store::id(conn)?);
    let refs = refs(&items);
    let packages = packages(conn)?;
    Ok(v1::Findings {
        format: FORMAT,
        answered_at: now,
        latest_run_at: status::latest_finished(conn)?.and_then(|r| r.finished_at),
        findings: items
            .iter()
            .map(|i| listed(i, store_id.as_deref(), &refs, &packages))
            .collect(),
        store_id,
        answers_note: findings::ANSWERS_NOTE.to_string(),
        // Read in the same transaction as the findings, so it is of the state they show.
        journal_seq: findings::journal_seq(conn)?,
    })
}

/// One finding whole; a refusal when the store has no finding with this id. After an answer
/// given with `--with`, `with` are the other findings named, each as it stands now, in the order
/// given, and the other of the pair is `answered_with` too. Each of them was found by the
/// answer's own check (`findings::together`) in the same transaction, so each is read back.
pub fn one(
    conn: &Connection,
    id: &str,
    with: &[&str],
    pair: bool,
    now: i64,
) -> rusqlite::Result<Result<v1::Finding, Refused>> {
    let found = findings::all(conn, now)?;
    let mut one = of(conn, &found, id, now)?;
    if let Some(f) = one.as_mut() {
        let items: Vec<Item> = found.iter().map(findings::item).collect();
        let refs = refs(&items);
        f.answered_together = with.iter().filter_map(|w| refs.get(*w).cloned()).collect();
        f.answered_with = f.answered_together.first().cloned().filter(|_| pair);
    }
    Ok(one.ok_or(Refused {
        code: "unknown_finding",
        message: "the store has no finding with this id",
        example: "immunity findings --all lists every finding with its id; with --json, every one in every state",
        ids: Vec::new(),
    }))
}

/// One finding whole, as `one` gives it, out of every finding already read: the page of what
/// needs a look shows each finding's evidence by this same path. `None` when `found` has no
/// finding with this id.
pub fn of(
    conn: &Connection,
    found: &[Found],
    id: &str,
    now: i64,
) -> rusqlite::Result<Option<v1::Finding>> {
    let Some(f) = found.iter().find(|f| f.id == id) else {
        return Ok(None);
    };
    let i = findings::item(f);
    let rests_on = findings::basis(conn, id)?
        .into_iter()
        .map(|b| v1::JournalEntry {
            seq: b.seq,
            recorded_at: b.at,
            run_id: b.run_id,
            entry: b.entry,
            reader: b.reader,
            kind: b.kind,
            predicate: b.predicate,
            subject_text: b.subject.as_deref().map(whole),
            old_value_text: b.old_value.as_deref().map(whole),
            new_value_text: b.new_value.as_deref().map(whole),
        })
        .collect();
    let store_id = Some(store::id(conn)?);
    let items: Vec<Item> = found.iter().map(findings::item).collect();
    let refs = refs(&items);
    let verdicts = verdict::verdicts(
        verdict::of_finding(conn, id, &f.rule)?,
        store_id.as_deref(),
        &refs,
        i.verdicts.as_ref().and_then(|s| s.standing.as_ref()),
    );
    Ok(Some(v1::Finding {
        format: FORMAT,
        answered_at: now,
        store_id,
        verdicts,
        // Named by `one` after an answer given with `--with`; a read names none.
        answered_with: None,
        answered_together: Vec::new(),
        group: findings::group_key(&i),
        folder_text: findings::group_folder(&i).as_deref().map(whole),
        journal_seq: findings::journal_seq(conn)?,
        finding: Some(known::finding_ref(&i)),
        kind: i.kind.to_string(),
        title: i.words.title.to_string(),
        meaning: i.words.meaning.to_string(),
        advice: i.words.advice.to_string(),
        technique_text: i.technique.map(whole),
        value_text: i.value.as_deref().map(whole),
        where_text: whole(&f.place),
        first_seen_at: f.first_seen.0,
        last_seen_at: f.last_seen.0,
        answer: i.answer.as_ref().map(answer),
        evidence: evidence(conn, f, now)?.map(|body| v1::Evidence { body: Some(body) }),
        rests_on,
        answers_note: findings::ANSWERS_NOTE.to_string(),
        thing: i.thing.clone(),
        kind_title: findings::kind_title(i.kind).to_string(),
        short_title: i.words.short.to_string(),
        earlier: earlier(conn, found, f)?,
        project_text: i.checkout.as_deref().map(whole),
        no_longer_found: i
            .project_gone_at
            .map(|_| v1::NoLongerFound::ProjectGone as i32),
        no_longer_found_at: i.project_gone_at,
    }))
}

/// The latest earlier occurrence of a finding, of its rule about its thing, as it stands now with
/// its answer; `None` for a finding found for the first time.
fn earlier(
    conn: &Connection,
    found: &[Found],
    f: &Found,
) -> rusqlite::Result<Option<v1::EarlierOccurrence>> {
    let id: Option<String> = conn
        .query_row(
            "SELECT g.id FROM finding f JOIN finding g
                 ON g.rule = f.rule AND g.about = f.about AND g.occurrence < f.occurrence
             WHERE f.id = ?1 ORDER BY g.occurrence DESC LIMIT 1",
            [&f.id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(found.iter().find(|g| Some(&g.id) == id.as_ref()).map(|g| {
        let i = findings::item(g);
        v1::EarlierOccurrence {
            finding: Some(known::finding_ref(&i)),
            answer: i.answer.as_ref().map(answer),
        }
    }))
}

/// Every finding by id, as an answer names one.
pub fn refs(items: &[Item]) -> BTreeMap<String, v1::FindingRef> {
    items
        .iter()
        .map(|i| (i.id.clone(), known::finding_ref(i)))
        .collect()
}

/// Every "affects me" answer, and what each finding about a package kept when it was cleared or
/// its package left, read once for a whole list.
pub struct Packages(
    Vec<vulnerabilities::Affecting>,
    BTreeMap<String, vulnerabilities::Kept>,
);

pub fn packages(conn: &Connection) -> rusqlite::Result<Packages> {
    Ok(Packages(
        vulnerabilities::affecting(conn)?,
        vulnerabilities::kept(conn)?,
    ))
}

impl Packages {
    /// The package a finding about the component `about` is about: its name and the releases
    /// of that component a record affects, as `package` gives them for one finding, each once.
    pub fn of(&self, about: &str) -> Option<(String, BTreeSet<String>)> {
        Self::in_list(&self.0, about)
    }

    /// The same for the finding `i`, from what it kept when it has kept something.
    fn of_finding(&self, i: &Item) -> Option<(String, BTreeSet<String>)> {
        match self.1.get(&i.id) {
            Some(k) => Self::in_list(&k.was, &i.about),
            None => self.of(&i.about),
        }
    }

    fn in_list(
        list: &[vulnerabilities::Affecting],
        about: &str,
    ) -> Option<(String, BTreeSet<String>)> {
        let mine: Vec<&vulnerabilities::Affecting> =
            list.iter().filter(|a| a.is_about(about)).collect();
        let releases = mine.iter().flat_map(|a| a.affected_of(about));
        let releases = releases.map(|(version, _)| version).collect();
        mine.first().map(|a| (a.package.clone(), releases))
    }
}

/// A published rule's own title, whole, for a finding of one; `None` for any other.
pub fn rule_title(rule: &str) -> Option<String> {
    findings::published(rule)
        .and_then(|l| l.meta.as_ref())
        .map(|m| whole(&m.title))
}

pub fn listed(
    i: &Item,
    store_id: Option<&str>,
    refs: &BTreeMap<String, v1::FindingRef>,
    packages: &Packages,
) -> v1::ListedFinding {
    let package = packages.of_finding(i);
    v1::ListedFinding {
        short_title: i.words.short.to_string(),
        rule_title_text: rule_title(&i.rule),
        package_text: package.as_ref().map(|(name, _)| whole(name)),
        releases_text: package
            .map(|(_, releases)| releases.iter().map(|r| whole(r)).collect())
            .unwrap_or_default(),
        // Counted, with only the verdict that raised a `verdict.suspicious` finding listed.
        verdicts: i.verdicts.as_ref().and_then(|s| {
            let opening = s.opening.iter().cloned().collect();
            verdict::verdicts(
                (s.total, s.suspicious, opening),
                store_id,
                refs,
                s.standing.as_ref(),
            )
        }),
        finding: Some(known::finding_ref(i)),
        group: findings::group_key(i),
        folder_text: findings::group_folder(i).as_deref().map(whole),
        change: place_change(&i.rule, i.change.as_deref()),
        kind: i.kind.to_string(),
        title: i.words.title.to_string(),
        where_text: whole(i.place.as_deref().unwrap_or_default()),
        // A finding's item always has both.
        first_seen_at: i.first_seen.unwrap_or_default(),
        last_seen_at: i.last_seen.unwrap_or_default(),
        answer: i.answer.as_ref().map(answer),
        thing: i.thing.clone(),
        kind_title: findings::kind_title(i.kind).to_string(),
        project_text: i.checkout.as_deref().map(whole),
        no_longer_found: i
            .project_gone_at
            .map(|_| v1::NoLongerFound::ProjectGone as i32),
        no_longer_found_at: i.project_gone_at,
    }
}

fn answer(a: &findings::Answered) -> v1::Answer {
    v1::Answer {
        given: value_of::<v1::AnswerKind>(a.given),
        via: value_of::<v1::Via>(a.via.literal()),
        given_at: a.at,
        reason_text: a.reason.as_ref().map(crate::secrets::Text::said),
        reason_cuts: a
            .reason
            .as_ref()
            .map(crate::answer::reason_cuts)
            .unwrap_or_default(),
        until_at: a.until,
        in_force: a.in_force,
    }
}

/// What a finding rests on, by the kind of its rule; `None` for a kind this build does not
/// shape.
pub fn evidence(
    conn: &Connection,
    f: &Found,
    now: i64,
) -> rusqlite::Result<Option<v1::evidence::Body>> {
    use v1::evidence::Body;
    if let Some(l) = findings::published(&f.rule) {
        return Ok(published(conn, &f.id, l)?.map(Body::PublishedRuleMatched));
    }
    if let Some(subject) = f.rule.strip_prefix(verdict::PREFIX) {
        let events = match findings::published(subject).and_then(|l| l.kind) {
            Some(_) => rule_events(conn, &f.id)?.into_iter().map(|k| k.2).collect(),
            None => Vec::new(),
        };
        return Ok(Some(Body::VerdictGiven(v1::VerdictGiven {
            rule: subject.to_string(),
            events,
        })));
    }
    if let Some(change) = place_change(&f.rule, f.change.as_deref()) {
        // A startup item, of a kind whose files name a program, is the object of its ties; the
        // program of the rule of startup programs is their subject.
        let item = (findings::rules().iter())
            .any(|r| r.id == f.rule && targets::runs_of(r.kind).is_some());
        let of = |side| match side {
            true => ties(conn, &f.about, item),
            false => Ok(Vec::new()),
        };
        return Ok(Some(Body::PlaceChanged(v1::PlaceChanged {
            change,
            presence_only: crate::watched::last_presence_only(conn, &f.about)?,
            read_as_before_at: read_as_before(&findings::basis(conn, &f.id)?),
            runs: of(item)?,
            started_by: of(f.rule == targets::RULE)?,
        })));
    }
    let became = || f.became.as_deref().map(whole);
    Ok(Some(
        match f.rule.split_once('.').map(|(family, _)| family) {
            Some("integrity") => {
                let (files, written) = crate::integrity::files_changed(conn, &f.id)?.unzip();
                Body::ChangedInPlace(v1::ChangedInPlace {
                    became_text: became(),
                    files,
                    written: written.flatten(),
                })
            }
            Some("indicator") => {
                let note = f.sampled.as_ref();
                Body::IndicatorMatched(v1::IndicatorMatched {
                    indicators_text: became(),
                    process: note.map(process),
                    port: note.and_then(|n| u32::try_from(n["port"].as_u64()?).ok()),
                    // The core's own word, as `processes::sampled` wrote it.
                    transport: note.and_then(|n| n["transport"].as_str().map(str::to_string)),
                })
            }
            Some("processes") => Body::DetachedProcess(process(
                f.sampled.as_ref().unwrap_or(&serde_json::Value::Null),
            )),
            Some("lockfiles") => {
                Body::VulnerablePackage(match vulnerabilities::kept(conn)?.remove(&f.id) {
                    // What it was about when it was cleared or its package left, and why.
                    Some(k) => v1::VulnerablePackage {
                        no_longer_found: Some(value_of::<v1::NoLongerFound>(&k.why)),
                        no_longer_found_at: Some(k.at),
                        ..package_in(conn, k.was, &f.about, now)?
                    },
                    None => package(conn, &f.about, now)?,
                })
            }
            _ => return Ok(None),
        },
    ))
}

/// The journal's time of a reading that read a file's whole content with the checksum it had
/// before the first change of content the finding rests on, from the finding's own `has_content`
/// entries alone. Only when they are of one file and form one chain of whole-content checksums
/// (`sha256:`), each entry's value before being the one after the entry before it; and when the
/// value before the first is the value after the latest: then the time of the latest. It is said
/// of that reading alone: a change the journal holds and the finding does not (one the rule
/// stays quiet on, a removal and a return) may lie between two entries whose values still meet. A reading that could not read the file
/// writes no `has_content` entry, so the time is never later than the last reading that read it.
/// `None` when anything else holds, a `value sha256:` of one selected value among it.
fn read_as_before(basis: &[findings::Basis]) -> Option<i64> {
    let content: Vec<&findings::Basis> = basis
        .iter()
        .filter(|b| b.predicate.as_deref() == Some("has_content"))
        .collect();
    let (first, latest) = (content.first()?, content.last()?);
    let whole = |v: &Option<String>| v.clone().filter(|d| d.starts_with("sha256:"));
    let subject = first.subject.as_deref()?;
    let one_file = content
        .iter()
        .all(|b| b.subject.as_deref() == Some(subject));
    let chained = content
        .windows(2)
        .all(|w| whole(&w[0].new_value).is_some() && w[0].new_value == w[1].old_value);
    let back = whole(&first.old_value)? == whole(&latest.new_value)?;
    (one_file && chained && back).then_some(latest.at)
}

/// One tie `started_by` as the store holds it: the other side's id, whether it is in force, and
/// the journal entry that says so, by its time and order and whether it set the tie aside.
struct Tie {
    other: String,
    live: bool,
    at: i64,
    seq: i64,
    aside: bool,
}

/// The ties `started_by` of the item `id` (`item`), whose object it is, or of the program `id`,
/// whose subject it is, each with the time of the journal entry that says how the store holds
/// it: for one in force the entry of the reading that added it, for one retracted the entry of
/// the reading that retracted it, `retired` when it was set aside without being read. An item's
/// ties are looked for in the reading of the scope its own `watched_as` is of, its machine, so
/// the read takes the whole index of readings and not every fact of the reader the store ever
/// held. For the item, the signer of each program is the store's `signed_by` in force of its
/// content.
fn ties(conn: &Connection, id: &str, item: bool) -> rusqlite::Result<Vec<v1::StartupTie>> {
    let (other, side) = match item {
        true => (
            "a.subject",
            "a.object = ?4 AND a.scope IN (SELECT w.scope FROM assertion w
                                          WHERE w.subject = ?4 AND w.predicate = 'watched_as')",
        ),
        false => ("a.object", "a.subject = ?4"),
    };
    let rows = conn
        .prepare(&format!(
            "SELECT {other}, a.layer = 'live', j.at, j.seq, j.entry = 'retired'
             FROM assertion a JOIN journal j
               ON j.run_id = CASE a.layer WHEN 'live' THEN a.run_id ELSE a.retracted_by END
              AND j.reader = a.reader AND j.scope = a.scope AND j.kind = a.kind
              AND j.subject = a.subject AND j.predicate = a.predicate
              AND j.entry IN ('changed', CASE a.layer WHEN 'live' THEN 'added' ELSE 'removed' END,
                              CASE a.layer WHEN 'retracted' THEN 'retired' END)
             WHERE a.layer IN ('live', 'retracted') AND a.reader = ?1 AND a.kind = ?2
               AND a.predicate = ?3 AND {side}"
        ))?
        .query_map(
            rusqlite::params![watched::READER, targets::KIND, targets::BY, id],
            |r| {
                Ok(Tie {
                    other: r.get(0)?,
                    live: r.get(1)?,
                    at: r.get(2)?,
                    seq: r.get(3)?,
                    aside: r.get(4)?,
                })
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut signer = conn.prepare(
        "SELECT object FROM assertion WHERE layer = 'live' AND reader = ?1 AND scope = ?2
           AND kind = ?3 AND predicate = 'signed_by'",
    )?;
    let mut out = Vec::new();
    for t in shown(rows) {
        let state = match (t.live, t.aside) {
            (true, _) => v1::TieState::InForce,
            (false, true) => v1::TieState::SetAside,
            (false, false) => v1::TieState::Retracted,
        };
        let signed_by: Option<String> = match item {
            true => signer
                .query_row(
                    rusqlite::params![watched::READER, t.other, watched::CONTENT],
                    |r| r.get(0),
                )
                .optional()?,
            false => None,
        };
        out.push(v1::StartupTie {
            path_text: whole(&findings::place(&t.other, None)),
            state: state as i32,
            recorded_at: t.at,
            signed_by_text: signed_by.as_deref().map(whole),
        });
    }
    Ok(out)
}

/// Which ties are shown, one for each other side, by its id: every one in force; when none is,
/// those the journal's latest entry retracted or set aside, and no history before it.
fn shown(rows: Vec<Tie>) -> Vec<Tie> {
    let live = rows.iter().any(|t| t.live);
    let last = rows.iter().map(|t| t.seq).max();
    let mut by: BTreeMap<String, Tie> = BTreeMap::new();
    for t in rows
        .into_iter()
        .filter(|t| t.live || (!live && Some(t.seq) == last))
    {
        by.insert(t.other.clone(), t);
    }
    by.into_values().collect()
}

/// What happened to the place a finding is about, for a rule whose evidence is a place that
/// changed (`watched.*` and `autorun.*`); `None` for every other rule. The one source of
/// `PlaceChanged.change` and `ListedFinding.change`, so a list and a finding never disagree.
pub fn place_change(rule: &str, word: Option<&str>) -> Option<i32> {
    matches!(
        rule.split_once('.').map(|(family, _)| family),
        Some("watched" | "autorun")
    )
    .then(|| change(word))
}

/// A change as the store words it, with spaces written as underscores in the contract.
fn change(word: Option<&str>) -> i32 {
    change_of(word.unwrap_or_default())
}

/// The same for a word that is there.
pub fn change_of(word: &str) -> i32 {
    value_of::<v1::Change>(&word.replace(' ', "_"))
}

/// How many events a published rule's finding counts since it was raised; `None` when the
/// store holds no count for it.
fn rule_count(conn: &Connection, finding: &str) -> rusqlite::Result<Option<u64>> {
    let n: Option<i64> = conn
        .query_row(
            "SELECT matches FROM rule_finding WHERE finding = ?1",
            [finding],
            |r| r.get(0),
        )
        .optional()?;
    Ok(n.map(|n| n as u64))
}

/// What a published rule's finding rests on: the rule, how many matches it counts, where its set
/// comes from, and the occurrences the store keeps (`events::keep`), newest first after the one
/// that raised the finding when the latest no longer hold it (`events::raised_first`). `events`
/// holds the last event of each, which for a rule over one event is the event itself; a sequence
/// rule's are also given whole in `occurrences`, a step with no row marked gone. `None` for a rule
/// that could not be read or is about no kind of event this level reads.
pub fn published(
    conn: &Connection,
    finding: &str,
    l: &sigma::Loaded,
) -> rusqlite::Result<Option<v1::PublishedRuleMatched>> {
    let (Some(meta), Some(_)) = (&l.meta, l.kind) else {
        return Ok(None);
    };
    let (mut events, mut occurrences) = (Vec::new(), Vec::new());
    for kept in rule_events(conn, finding)?.chunk_by(|a, b| a.0 == b.0) {
        let (_, last, event) = kept.last().expect("a chunk is never empty");
        events.push(event.clone());
        let Some(last) = last else {
            continue;
        };
        let gone = v1::OccurrenceStep {
            event: None,
            gone: true,
        };
        let mut steps = vec![gone; meta.steps.max(*last as usize + 1)];
        for (_, step, event) in kept {
            if let Some(step) = step.and_then(|k| steps.get_mut(k as usize)) {
                *step = v1::OccurrenceStep {
                    event: Some(event.clone()),
                    gone: false,
                };
            }
        }
        occurrences.push(v1::Occurrence { steps });
    }
    Ok(Some(v1::PublishedRuleMatched {
        rule: Some(matches::rule(l.file, meta)),
        matches: rule_count(conn, finding)?,
        events: events::raised_first(events),
        source: meta.source.url.to_string(),
        licence: meta.source.licence.to_string(),
        occurrences: events::raised_first(occurrences),
    }))
}

/// The events a finding keeps, each with its occurrence (its row of the record for a sequence,
/// its own row for one event) and its step, newest occurrence first and in step order, as
/// `immunity matches` gives an event: the rows are made back into what the collector's reading
/// made them from, whole but for a start's arguments, and printed by the same code. Both kinds
/// are read, since a sequence's steps may be of either.
fn rule_events(
    conn: &Connection,
    finding: &str,
) -> rusqlite::Result<Vec<(i64, Option<i64>, v1::Event)>> {
    // A row's arguments are read back cut, and cut again, so a set newer than the one that kept
    // them applies; the start made from the row holds none. Who the processes are is kept as
    // JSON, read back with the same derive that wrote it.
    fn json<T: serde::de::DeserializeOwned + Default>(
        r: &rusqlite::Row,
        i: usize,
    ) -> rusqlite::Result<T> {
        Ok(serde_json::from_str(&r.get::<_, String>(i)?).unwrap_or_default())
    }
    let mut read: Vec<(i64, Option<i64>, Evidence, Args)> = conn
        .prepare(
            "SELECT timestamp, executable, args, parent_executable, working_directory, pid,
                    parent_pid, user_id, signing_id, team_id, platform_binary, who,
                    parent_found, parent_program, parent_cause, parent_args,
                    responsible_program, IFNULL(occurrence, rowid), step
             FROM rule_evidence WHERE finding = ?1",
        )?
        .query_map([finding], |r| {
            let args: String = r.get(2)?;
            let args: Vec<String> = serde_json::from_str(&args).unwrap_or_default();
            // The parent the rule judged the start by, its arguments kept cut; none for a
            // start kept without one. A word no build of this format writes is read as not
            // found, so nothing is claimed of the parent.
            let found: Option<String> = r.get(12)?;
            let (program, cause): (Option<String>, Option<String>) = (r.get(13)?, r.get(14)?);
            let parent_args: Option<String> = r.get(15)?;
            let parent = found.map(|found| crate::parents::Parent {
                found: crate::parents::Found::of(&found).unwrap_or(crate::parents::Found::Nothing),
                program: program.map(Into::into),
                cause: cause.and_then(|c| crate::parents::Cause::of(&c)),
                at: None,
                args: parent_args.and_then(|a| serde_json::from_str(&a).ok()),
            });
            let responsible: Option<String> = r.get(16)?;
            let start = Evidence::Start(ProcessStart {
                timestamp: r.get(0)?,
                executable: r.get(1)?,
                parent_executable: r.get(3)?,
                working_directory: r.get(4)?,
                pid: r.get(5)?,
                parent_pid: r.get(6)?,
                user_id: r.get(7)?,
                signing_id: r.get(8)?,
                team_id: r.get(9)?,
                platform_binary: r.get(10)?,
                who: Box::new(json(r, 11)?),
                parent_seen: parent.map(Box::new),
                responsible_program: responsible.map(Into::into),
                ..ProcessStart::default()
            });
            Ok((r.get(17)?, r.get(18)?, start, Args::stored(&args)))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let files = conn
        .prepare(
            "SELECT timestamp, action, path, source, executable, signing_id, team_id,
                    platform_binary, codesigning_flags, instigator, IFNULL(occurrence, rowid), step
             FROM rule_file_evidence WHERE finding = ?1",
        )?
        .query_map([finding], |r| {
            let action: String = r.get(1)?;
            let event = Evidence::File(FileEvent {
                timestamp: r.get(0)?,
                // A word the collector's reading does not write is no action: it prints
                // as unspecified, which a reader cannot judge.
                action: events::FILE_KINDS
                    .iter()
                    .find(|k| **k == action)
                    .copied()
                    .unwrap_or_default(),
                path: r.get(2)?,
                source: r.get(3)?,
                executable: r.get(4)?,
                signing_id: r.get(5)?,
                team_id: r.get(6)?,
                platform_binary: r.get(7)?,
                codesigning_flags: r.get(8)?,
                instigator: json(r, 9)?,
                ..FileEvent::default()
            });
            Ok((r.get(10)?, r.get(11)?, event, Args(Vec::new())))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    read.extend(files);
    read.sort_by_key(|(occurrence, step, ..)| (std::cmp::Reverse(*occurrence), *step));
    Ok(read
        .iter()
        .map(|(o, step, e, args)| (*o, *step, matches::event_cut(e, args)))
        .collect())
}

/// The process the latest sample that raised or found again a finding saw, as the journal entry
/// `sampled` keeps it (`Found::sampled`): its pid and start, its command line, cut again as a
/// published rule's evidence is (`rule_events`), its folder, its parent and its leaders.
fn process(note: &serde_json::Value) -> v1::DetachedProcess {
    let args: Vec<String> = serde_json::from_value(note["args"].clone()).unwrap_or_default();
    let args = Args::stored(&args);
    let leader = |l: &serde_json::Value| {
        Some(v1::ProcessLeader {
            pid: l["pid"].as_i64()?,
            executable_text: whole(l["executable"].as_str()?),
            signed_by_text: l["signed_by"].as_str().map(whole),
        })
    };
    v1::DetachedProcess {
        pid: note["pid"].as_i64(),
        start_micros: note["start"].as_i64(),
        args_text: args.shown(whole),
        cuts: matches::cuts(&args),
        working_directory_text: note["working_directory"].as_str().map(whole),
        session_leader: leader(&note["session_leader"]),
        process_group_leader: leader(&note["process_group_leader"]),
        parent: leader(&note["parent"]),
    }
}

/// A package a project depends on, from the answers that stand now, as the report reads them
/// (`vulnerabilities::finding_detail`): every record that affects it, and every release it
/// affects with where it is declared.
pub fn package(
    conn: &Connection,
    about: &str,
    now: i64,
) -> rusqlite::Result<v1::VulnerablePackage> {
    package_in(conn, vulnerabilities::affecting(conn)?, about, now)
}

/// The same from the answers in `list`.
fn package_in(
    conn: &Connection,
    list: Vec<vulnerabilities::Affecting>,
    about: &str,
    now: i64,
) -> rusqlite::Result<v1::VulnerablePackage> {
    let mine: Vec<vulnerabilities::Affecting> =
        list.into_iter().filter(|a| a.is_about(about)).collect();
    let mut out = v1::VulnerablePackage::default();
    let Some(first) = mine.first() else {
        return Ok(out);
    };
    out.project_text = Some(whole(&first.checkout));
    out.ecosystem = Some(first.ecosystem.clone());
    out.package_text = Some(whole(&first.package));
    // A release two records affect is given once.
    let releases: BTreeSet<(String, String)> =
        mine.iter().flat_map(|a| a.affected_of(about)).collect();
    out.releases = releases
        .iter()
        .map(|(version, line)| v1::PackageRelease {
            version_text: whole(version),
            at_text: whole(&vulnerabilities::at_shown(line)),
        })
        .collect();
    let current = vulnerabilities::catalogue_current(conn, now)?;
    for a in &mine {
        out.records.push(v1::PackageRecord {
            id_text: whole(&a.advisory),
            aliases_text: a.aliases.iter().map(|s| whole(s)).collect(),
            source: vulnerabilities::source_name(&a.advisory).to_string(),
            label: a.label.to_string(),
            exploited: vulnerabilities::exploited(a.exploited, current),
            summary_text: a.summary.as_deref().map(whole),
            fixed_text: a.fixed.iter().map(|s| whole(s)).collect(),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{Tie, change, read_as_before, shown, v1};

    #[test]
    fn a_tie_in_force_is_shown_alone_and_without_one_only_what_the_latest_entry_closed() {
        let tie = |other: &str, live: bool, seq: i64| Tie {
            other: other.to_string(),
            live,
            at: seq * 10,
            seq,
            aside: false,
        };
        let others =
            |rows: Vec<Tie>| -> Vec<String> { shown(rows).into_iter().map(|t| t.other).collect() };
        // An item that ran one program and runs another: the one in force, however late.
        assert_eq!(others(vec![tie("a", true, 2), tie("b", false, 9)]), ["a"]);
        // An item that ran two programs one after the other, then went: the last one only.
        assert_eq!(others(vec![tie("a", false, 3), tie("b", false, 7)]), ["b"]);
        // A program whose two items one entry closed, after an older one: those two.
        let closed = vec![tie("c", false, 2), tie("a", false, 7), tie("b", false, 7)];
        assert_eq!(others(closed), ["a", "b"]);
        assert!(shown(Vec::new()).is_empty());
    }

    #[test]
    fn a_read_back_is_said_only_of_one_file_s_unbroken_chain_of_whole_content_checksums() {
        type Value<'a> = Option<&'a str>;
        let entry = |at: i64, predicate: &str, subject: Value, old: Value, new: Value| {
            crate::findings::Basis {
                seq: at,
                at,
                run_id: at.to_string(),
                entry: "changed".into(),
                reader: None,
                kind: None,
                predicate: Some(predicate.into()),
                subject: subject.map(str::to_string),
                old_value: old.map(str::to_string),
                new_value: new.map(str::to_string),
            }
        };
        let file = Some("file:machine:mac/.zshrc");
        let content = |at, old, new| entry(at, "has_content", file, old, new);
        let (a, b, c) = (Some("sha256:aa"), Some("sha256:bb"), Some("sha256:cc"));
        // A whole chain back to where it began: the latest reading's time, however long, and
        // whatever else of the place changed beside it.
        assert_eq!(
            read_as_before(&[content(1, a, b), content(2, b, a)]),
            Some(2)
        );
        let long = [content(1, a, b), content(2, b, c), content(3, c, a)];
        assert_eq!(read_as_before(&long), Some(3));
        let signer = entry(3, "signed_by", file, Some("x"), Some("y"));
        let beside = [content(1, a, b), content(2, b, a), signer];
        assert_eq!(read_as_before(&beside), Some(2));
        // A checksum of one selected value is not of the file's whole content.
        let (v, w) = (Some("value sha256:aa"), Some("value sha256:bb"));
        assert_eq!(read_as_before(&[content(1, v, w), content(2, w, v)]), None);
        // Two things, or a thing not named: nothing.
        let other = entry(2, "has_content", Some("file:machine:mac/.bashrc"), b, a);
        assert_eq!(read_as_before(&[content(1, a, b), other]), None);
        let unnamed = entry(2, "has_content", None, b, a);
        assert_eq!(read_as_before(&[content(1, a, b), unnamed]), None);
        let unnamed = |at, old, new| entry(at, "has_content", None, old, new);
        assert_eq!(read_as_before(&[unnamed(1, a, b), unnamed(2, b, a)]), None);
        // A change the finding does not hold lay between two of its entries, first or later.
        assert_eq!(read_as_before(&[content(1, a, b), content(2, c, a)]), None);
        let later = [content(1, a, b), content(2, b, c), content(3, b, a)];
        assert_eq!(read_as_before(&later), None);
        // Removed and added again: no checksum links the two.
        assert_eq!(
            read_as_before(&[content(1, a, None), content(2, None, a)]),
            None
        );
        // What is not a checksum, however equal; a first reading, with nothing before it.
        let link = Some("dangling link");
        assert_eq!(
            read_as_before(&[content(1, link, b), content(2, b, link)]),
            None
        );
        assert_eq!(read_as_before(&[content(1, None, a)]), None);
    }

    #[test]
    fn every_change_the_store_words_is_a_value_of_the_contract_and_never_unspecified() {
        // A reader takes an unspecified change for one it cannot judge.
        for (word, value) in [
            ("new", v1::Change::New),
            ("changed", v1::Change::Changed),
            ("gone", v1::Change::Gone),
            ("first read", v1::Change::FirstRead),
            (crate::findings::NOT_READ, v1::Change::NotRead),
        ] {
            assert_eq!(change(Some(word)), value as i32, "{word}");
        }
        assert_eq!(change(None), v1::Change::Unspecified as i32);
        assert_eq!(
            change(Some("unknown change")),
            v1::Change::Unspecified as i32
        );
    }
}
