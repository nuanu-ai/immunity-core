//! `immunity findings` and `immunity finding <id>` as commands of the contract: the core's own
//! findings as the messages `Findings` and `Finding` (`contract/immunity/v1/findings.proto`). The
//! responder reads a finding whole to give a verdict about it.
//!
//! It reads the store and nothing else, through the same `findings::all` and `findings::item`
//! that the status, the pages and the person's form of these commands read, so the words, the
//! state and the order are theirs. What a finding rests on is given as the store holds it: the
//! journal entries it rests on, and by its kind the evidence the core keeps beside them. Text
//! from the Mac or a source goes through `escaped::whole`, whole and escaped one to one.

use crate::contract::{v1, value_of};
use crate::escaped::whole;
use crate::events::{self, Evidence, FileEvent, ProcessStart};
use crate::findings::{self, Found, Item, Project};
use crate::known::{self, Refused};
use crate::secrets::Args;
use crate::sha256::Hasher;
use crate::{matches, sigma, store, targets, verdict, vulnerabilities, watched};
use prost::Message;
use rusqlite::{Connection, OptionalExtension};
use std::cell::{Cell, OnceCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::{Duration, Instant};

/// The version of the contract this build prints.
const FORMAT: u32 = 1;

/// Why an id the store has no finding for is refused when it does not have the shape of a
/// finding's id (`findings::is_finding_id`): checked after the store so any finding the store
/// holds is still read and answered whatever its id.
pub const NOT_AN_ID: &str = "this is not a finding's id: an id is f and ten hexadecimal digits, as immunity findings lists them";

/// The refusal for a finding id the store does not hold, shared by `immunity finding <id>` and
/// `immunity findings --id <id>`.
fn unknown_finding(id: &str) -> Refused {
    Refused {
        code: "unknown_finding",
        message: match findings::is_finding_id(id) {
            true => "the store has no finding with this id",
            false => NOT_AN_ID,
        },
        example: "immunity findings --all lists every finding with its id; with --json, every one in every state",
        ids: Vec::new(),
    }
}

/// Every finding the store holds, in every state, the most severe first.
#[cfg(test)]
pub fn list(conn: &Connection, now: i64) -> rusqlite::Result<v1::Findings> {
    list_of(conn, &findings::all(conn, now)?, now)
}

/// `list`, of every finding already read: the pages take it with each finding they open whole
/// (`Prepared::of`) from one reading.
#[cfg(test)]
pub fn list_of(conn: &Connection, found: &[Found], now: i64) -> rusqlite::Result<v1::Findings> {
    list_of_prepared(conn, &Prepared::new(conn, found, now)?)
}

/// As `list_of`, from what `prepared` holds, which it shares with the findings opened whole.
pub(crate) fn list_of_prepared(
    conn: &Connection,
    prepared: &Prepared,
) -> rusqlite::Result<v1::Findings> {
    Ok(list_of_with(conn, prepared, &[], false)?.expect("no ids are given, so none is unknown"))
}

/// `immunity findings`: every finding in `findings`, with `whole` holding every listed finding
/// when `include_whole` is set and `ids` is empty, only those named when `ids` is non-empty
/// (whether or not `include_whole` is set, each once), and empty otherwise. Read from one state
/// of the store. Any id the store has no finding for refuses the whole answer with the same code
/// and words as `immunity finding <id>`.
pub fn list_with(
    conn: &Connection,
    ids: &[String],
    include_whole: bool,
    now: i64,
) -> rusqlite::Result<Result<v1::Findings, Refused>> {
    let found = findings::all(conn, now)?;
    let prepared = Prepared::with_affecting(conn, &found, None, now)?;
    list_of_with(conn, &prepared, ids, include_whole)
}

fn list_of_with(
    conn: &Connection,
    prepared: &Prepared,
    ids: &[String],
    include_whole: bool,
) -> rusqlite::Result<Result<v1::Findings, Refused>> {
    if let Some(id) = ids.iter().find(|id| prepared.found(id).is_none()) {
        return Ok(Err(unknown_finding(id)));
    }
    let mut items: Vec<Item> = prepared.found.iter().map(findings::item).collect();
    findings::order(&mut items);
    let refs = refs(&items);
    let packages = prepared.packages(conn)?;
    let judged = prepared.judged_harmless(conn, &items)?;
    let listed_findings = items
        .iter()
        .map(|i| {
            let project = prepared.project(conn, i)?;
            Ok(listed(
                i,
                project,
                Some(&prepared.store_id),
                &refs,
                packages,
                &judged,
            ))
        })
        .collect::<rusqlite::Result<_>>()?;
    let wanted: HashSet<&str> = ids.iter().map(String::as_str).collect();
    let whole: Vec<&Found> = items
        .iter()
        .filter(|i| match ids {
            [] => include_whole,
            _ => wanted.contains(i.id.as_str()),
        })
        .filter_map(|i| prepared.found(&i.id))
        .collect();
    let rests = Rests::of(conn, whole.iter().copied(), &prepared.checkouts)?;
    let whole = whole
        .into_iter()
        .map(|f| prepared.whole(conn, f, &rests))
        .collect::<rusqlite::Result<_>>()?;
    Ok(Ok(v1::Findings {
        format: FORMAT,
        answered_at: prepared.now,
        latest_run_at: store::latest_finished(conn)?.and_then(|r| r.finished_at),
        findings: listed_findings,
        store_id: Some(prepared.store_id.clone()),
        answers_note: findings::ANSWERS_NOTE.to_string(),
        // Read in the transaction of the findings, so it is of the state they show.
        journal_seq: prepared.journal_seq,
        whole,
    }))
}

/// What findings rest on in the tables that hold the rows of every finding, read at once for all
/// the findings asked about: the tables of a rule's events have no index by finding, so a query
/// for each would go through them whole each time.
#[derive(Default)]
pub(crate) struct Rests {
    basis: HashMap<String, Vec<findings::Basis>>,
    events: HashMap<String, Vec<KeptEvent>>,
    /// The journal's number of the person's latest answer or of taking it back.
    answered: HashMap<String, i64>,
}

impl Rests {
    pub(crate) fn of<'f>(
        conn: &Connection,
        of: impl IntoIterator<Item = &'f Found>,
        checkouts: &matches::Checkouts,
    ) -> rusqlite::Result<Rests> {
        // Only a finding of a rule over events, or of a verdict about one, keeps any.
        let (mut ids, mut with_events) = (Vec::new(), Vec::new());
        for f in of {
            let rule = f.rule.strip_prefix(verdict::PREFIX).unwrap_or(&f.rule);
            if findings::is_published_rule(rule) {
                with_events.push(&f.id);
            }
            ids.push(&f.id);
        }
        if ids.is_empty() {
            return Ok(Rests::default());
        }
        let ids = serde_json::json!(ids).to_string();
        Ok(Rests {
            basis: findings::basis(conn, &ids)?,
            events: match with_events.is_empty() {
                true => HashMap::new(),
                false => rule_events(conn, &serde_json::json!(with_events).to_string(), checkouts)?,
            },
            // A mark that ended is noted `finding_reopened` too, by a check and with nothing taken
            // back: it is no word of the person's.
            answered: conn
                .prepare(
                    "SELECT subject, MAX(seq) FROM journal
                     WHERE (entry IN ('finding_seen', 'finding_expected')
                            OR entry = 'finding_reopened'
                               AND json_extract(text, '$.taken_back') IS NOT NULL)
                       AND subject IN (SELECT value FROM json_each(?1))
                     GROUP BY subject",
                )?
                .query_map([ids], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?,
        })
    }

    fn basis(&self, id: &str) -> &[findings::Basis] {
        self.basis.get(id).map_or(&[], Vec::as_slice)
    }

    pub(crate) fn events(&self, id: &str) -> &[KeptEvent] {
        self.events.get(id).map_or(&[], Vec::as_slice)
    }
}

/// Pre-indexed state for building whole findings from one snapshot of `found`: every answer that
/// shows a finding whole, or judges one harmless, goes through it, so they share indexed lookups
/// and preloaded package answers without retaining whole finding payloads in memory.
pub(crate) struct Prepared<'a> {
    found: &'a [Found],
    by_id: HashMap<&'a str, usize>,
    store_id: String,
    journal_seq: i64,
    pub(crate) checkouts: matches::Checkouts,
    now: i64,
    affecting: Option<&'a [vulnerabilities::Affecting]>,
    packages: OnceCell<Packages>,
    catalogue_current: Cell<Option<bool>>,
    projects: findings::Projects,
}

impl<'a> Prepared<'a> {
    #[cfg(test)]
    pub(crate) fn new(conn: &Connection, found: &'a [Found], now: i64) -> rusqlite::Result<Self> {
        Self::with_affecting(conn, found, None, now)
    }

    pub(crate) fn with_affecting(
        conn: &Connection,
        found: &'a [Found],
        affecting: Option<&'a [vulnerabilities::Affecting]>,
        now: i64,
    ) -> rusqlite::Result<Self> {
        let by_id = found
            .iter()
            .enumerate()
            .map(|(n, f)| (f.id.as_str(), n))
            .collect();
        Ok(Self {
            found,
            by_id,
            store_id: store::id(conn)?,
            journal_seq: findings::journal_seq(conn)?,
            checkouts: matches::checkouts(conn)?,
            now,
            affecting,
            packages: OnceCell::new(),
            catalogue_current: Cell::new(None),
            projects: findings::Projects::default(),
        })
    }

    /// The project of the finding `i`, looked up when first asked for.
    pub(crate) fn project(&self, conn: &Connection, i: &Item) -> rusqlite::Result<Project> {
        self.projects.of(conn, i)
    }

    pub(crate) fn found(&self, id: &str) -> Option<&'a Found> {
        self.by_id.get(id).map(|&n| &self.found[n])
    }

    /// The package answers, read when first asked for.
    pub(crate) fn packages(&self, conn: &Connection) -> rusqlite::Result<&Packages> {
        if let Some(read) = self.packages.get() {
            return Ok(read);
        }
        let read = match self.affecting {
            Some(a) => packages_with(conn, a)?,
            None => packages(conn)?,
        };
        Ok(self.packages.get_or_init(|| read))
    }

    /// Whether the catalogue of exploited vulnerabilities is current, read when first asked for.
    fn catalogue_current(&self, conn: &Connection) -> rusqlite::Result<bool> {
        if let Some(read) = self.catalogue_current.get() {
            return Ok(read);
        }
        let read = vulnerabilities::catalogue_current(conn, self.now)?;
        self.catalogue_current.set(Some(read));
        Ok(read)
    }

    /// One finding whole, as `one` gives it, out of `found`: the page of what needs a look shows
    /// each finding's evidence by this same path. `None` when `found` has no finding with this id.
    pub(crate) fn of(&self, conn: &Connection, id: &str) -> rusqlite::Result<Option<v1::Finding>> {
        let Some(f) = self.found(id) else {
            return Ok(None);
        };
        let rests = Rests::of(conn, [f], &self.checkouts)?;
        self.whole(conn, f, &rests).map(Some)
    }

    /// The tag now of the finding `id` (`Finding.shown_tag`).
    pub(crate) fn tag(&self, conn: &Connection, id: &str) -> rusqlite::Result<Option<String>> {
        let Some(f) = self.found(id) else {
            return Ok(None);
        };
        let rests = Rests::of(conn, [f], &self.checkouts)?;
        Ok(as_shown(self, conn, f, &rests)?.shown_tag)
    }

    /// The technique `of` gives of the finding `id`, which needs nothing read.
    pub(crate) fn technique(&self, id: &str) -> Option<String> {
        findings::item(self.found(id)?).technique.map(whole)
    }

    /// Which of `items` the responder judged harmless as they are now
    /// (`ListedFinding.judged_harmless`), by id. Only those a kept tag can still make so are
    /// built, together and without their verdicts.
    pub(crate) fn judged_harmless(
        &self,
        conn: &Connection,
        items: &[Item],
    ) -> rusqlite::Result<HashSet<String>> {
        let candidates: Vec<&Found> = items
            .iter()
            .filter_map(|i| {
                self.found(&i.id)
                    .filter(|f| verdict::tag_to_meet(f, i).is_ok())
            })
            .collect();
        let rests = Rests::of(conn, candidates.iter().copied(), &self.checkouts)?;
        let mut judged = HashSet::new();
        for f in candidates {
            if as_shown(self, conn, f, &rests)?.judged_harmless {
                judged.insert(f.id.clone());
            }
        }
        Ok(judged)
    }

    /// One finding whole, with its verdicts.
    fn whole(&self, conn: &Connection, f: &Found, rests: &Rests) -> rusqlite::Result<v1::Finding> {
        let raw_verdicts = verdict::of_finding(conn, &f.id, &f.rule)?;
        let standing = f.verdicts.as_ref().and_then(|s| s.standing.as_ref());
        let named = (raw_verdicts.2.iter()).filter_map(|v| v.finding.as_ref());
        let refs = named
            .chain(standing)
            .filter_map(|id| Some((id.clone(), ref_of(self.found(id)?))))
            .collect();
        Ok(v1::Finding {
            verdicts: verdict::verdicts(raw_verdicts, Some(&self.store_id), &refs, standing),
            ..as_shown(self, conn, f, rests)?
        })
    }
}

fn ref_of(f: &Found) -> v1::FindingRef {
    known::finding_ref(&findings::item(f))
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
    let prepared = Prepared::with_affecting(conn, &found, None, now)?;
    let Some(mut one) = prepared.of(conn, id)? else {
        return Ok(Err(unknown_finding(id)));
    };
    one.answered_together = (with.iter())
        .filter_map(|w| prepared.found(w).map(ref_of))
        .collect();
    one.answered_with = one.answered_together.first().cloned().filter(|_| pair);
    Ok(Ok(one))
}

/// One finding whole but for its verdicts, with its tag and whether that tag makes it judged
/// harmless: the one body of every answer that shows a finding.
fn as_shown(
    p: &Prepared,
    conn: &Connection,
    f: &Found,
    rests: &Rests,
) -> rusqlite::Result<v1::Finding> {
    let i = findings::item(f);
    let (project_text, no_longer_found, no_longer_found_at) = project_of(p.project(conn, &i)?);
    let evidence =
        (evidence_with(p, conn, f, rests)?).map(|body| v1::Evidence { body: Some(body) });
    let rests_on = (rests.basis(&f.id).iter())
        .map(|b| v1::JournalEntry {
            seq: b.seq,
            recorded_at: b.at,
            run_id: b.run_id.clone(),
            entry: b.entry.clone(),
            reader: b.reader.clone(),
            kind: b.kind.clone(),
            predicate: b.predicate.clone(),
            subject_text: b.subject.as_deref().map(whole),
            old_value_text: b.old_value.as_deref().map(whole),
            new_value_text: b.new_value.as_deref().map(whole),
        })
        .collect();
    let mut m = v1::Finding {
        format: FORMAT,
        answered_at: p.now,
        store_id: Some(p.store_id.clone()),
        // Given by `whole`, and no part of the tag.
        verdicts: None,
        // Named by `one` after an answer given with `--with`; a read names none.
        answered_with: None,
        answered_together: Vec::new(),
        group: findings::group_key(&i),
        folder_text: findings::group_folder(&i).as_deref().map(whole),
        journal_seq: p.journal_seq,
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
        evidence,
        rests_on,
        answers_note: findings::ANSWERS_NOTE.to_string(),
        thing: i.thing.clone(),
        kind_title: i.kind_title().to_string(),
        short_title: i.words.short.to_string(),
        earlier: earlier(p, conn, f)?,
        project_text,
        no_longer_found,
        no_longer_found_at,
        tool: i.tool.map(str::to_string),
        judged_harmless: false,
        shown_tag: None,
    };
    let tag = tag(&m, rests.answered.get(&f.id).copied().unwrap_or_default());
    m.judged_harmless = verdict::tag_to_meet(f, &i).is_ok_and(|kept| kept == tag);
    m.shown_tag = Some(tag);
    Ok(m)
}

/// The latest earlier occurrence of a finding, of its rule about its thing, as it stands now with
/// its answer; `None` for a finding found for the first time.
fn earlier(
    p: &Prepared,
    conn: &Connection,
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
    let Some(id) = id else {
        return Ok(None);
    };
    Ok(p.found(&id).map(|g| {
        let i = findings::item(g);
        v1::EarlierOccurrence {
            finding: Some(known::finding_ref(&i)),
            answer: i.answer.as_ref().map(answer),
        }
    }))
}

/// The tag of a finding shown as `m` (`Finding.shown_tag`): a hash of the whole message, as HTTP
/// has a page's `ETag`, but for what belongs to one reading (when it was made, and what
/// `immunity finding` adds after), to the store and not to this finding, or to its verdicts; for
/// when it was last seen and what the person said of an earlier occurrence; for what the clock
/// alone changes; for a new reading of the vulnerability data; and for the core's own words,
/// `thing` among them, which a new build may reword with nothing new on the Mac: a fact they are
/// chosen by or name is also in the finding's rule, its evidence or what it rests on. `answered` is the journal's
/// number of the person's latest answer or of taking it back, so that a finding answered and
/// opened again is not the one shown before.
fn tag(m: &v1::Finding, answered: i64) -> String {
    let mut m = v1::Finding {
        answered_at: 0,
        last_seen_at: 0,
        journal_seq: answered,
        title: String::new(),
        meaning: String::new(),
        advice: String::new(),
        kind_title: String::new(),
        short_title: String::new(),
        thing: None,
        answers_note: String::new(),
        ..m.clone()
    };
    if let Some(e) = &mut m.earlier {
        e.answer = None;
        if let Some(f) = &mut e.finding {
            f.state = v1::FindingState::Unspecified as i32;
        }
    }
    // That the data was read anew says nothing of the package; what it says now is the evidence.
    m.rests_on.retain(|b| b.entry != "advisories_read");
    // Off the list of exploited vulnerabilities is said only while that list is current. What is
    // new depends on whether the earlier occurrence is answered; the records say what there is.
    if let Some(v1::evidence::Body::VulnerablePackage(p)) =
        m.evidence.as_mut().and_then(|e| e.body.as_mut())
    {
        p.new_since_answer_text.clear();
        for r in &mut p.records {
            r.exploited = r.exploited.filter(|on_list| *on_list);
        }
    }
    let mut hash = Hasher::new();
    hash.update(&m.encode_to_vec());
    hash.hex()
}

/// Every finding by id, as an answer names one.
pub fn refs(items: &[Item]) -> BTreeMap<String, v1::FindingRef> {
    items
        .iter()
        .map(|i| (i.id.clone(), known::finding_ref(i)))
        .collect()
}

/// Every "affects me" answer, indexed by plain component id, and what each finding about a
/// package kept when it was cleared or its package left, and was last found for, read once for a
/// whole list.
pub struct Packages {
    by_component: HashMap<String, Vec<vulnerabilities::Affecting>>,
    kept: BTreeMap<String, vulnerabilities::Kept>,
    found: HashMap<String, BTreeSet<String>>,
}

pub fn packages(conn: &Connection) -> rusqlite::Result<Packages> {
    packages_with(conn, &vulnerabilities::affecting(conn)?)
}

/// Builds `Packages` from already-loaded `affecting` answers (`vulnerabilities::affecting`).
pub(crate) fn packages_with(
    conn: &Connection,
    affecting: &[vulnerabilities::Affecting],
) -> rusqlite::Result<Packages> {
    let mut by_component: HashMap<String, Vec<vulnerabilities::Affecting>> = HashMap::new();
    for a in affecting {
        let key = format!("component:{}/{}/{}", a.checkout, a.ecosystem, a.package);
        by_component.entry(key).or_default().push(a.clone());
    }
    Ok(Packages {
        by_component,
        kept: vulnerabilities::kept(conn)?,
        found: findings::found(conn)?,
    })
}

impl Packages {
    /// The package a finding about the component `about` is about: its name and the releases
    /// of that component a record affects, as `package` gives them for one finding, each once.
    pub fn of(&self, about: &str) -> Option<(String, BTreeSet<String>)> {
        let (plain, _) = crate::lockfiles::split_name(about);
        Self::in_list(self.by_component.get(plain)?, about)
    }

    /// The same for the finding `i`, from what it kept when it has kept something.
    fn of_finding(&self, i: &Item) -> Option<(String, BTreeSet<String>)> {
        match self.kept.get(&i.id) {
            Some(k) => Self::in_list(&k.was, &i.about),
            None => self.of(&i.about),
        }
    }

    /// What the finding `id` was found for that the finding `before` was not; nothing when that
    /// is not known of either.
    fn new_since(&self, id: &str, before: &str) -> Vec<String> {
        match (self.found.get(id), self.found.get(before)) {
            (Some(now), Some(then)) => now.difference(then).map(|n| whole(n)).collect(),
            _ => Vec::new(),
        }
    }

    /// Vulnerable-package evidence for a `lockfiles.*` finding from this preloaded index.
    fn evidence_of(
        &self,
        id: &str,
        about: &str,
        current: impl FnOnce() -> rusqlite::Result<bool>,
    ) -> rusqlite::Result<v1::VulnerablePackage> {
        Ok(match self.kept.get(id) {
            Some(k) => v1::VulnerablePackage {
                no_longer_found: Some(value_of::<v1::NoLongerFound>(&k.why)),
                no_longer_found_at: Some(k.at),
                ..package_of(&k.was, about, current)?
            },
            None => {
                let (plain, _) = crate::lockfiles::split_name(about);
                match self.by_component.get(plain) {
                    Some(list) => package_of(list, about, current)?,
                    None => v1::VulnerablePackage::default(),
                }
            }
        })
    }

    fn in_list(
        list: &[vulnerabilities::Affecting],
        about: &str,
    ) -> Option<(String, BTreeSet<String>)> {
        let mut package: Option<String> = None;
        let mut releases = BTreeSet::new();
        for a in list {
            let affected = a.affected_of(about);
            if !affected.is_empty() {
                if package.is_none() {
                    package = Some(a.package.clone());
                }
                releases.extend(affected.into_iter().map(|(version, _)| version));
            }
        }
        package.map(|name| (name, releases))
    }
}

/// A published rule's own title, whole, for a finding of one; `None` for any other.
pub fn rule_title(rule: &str) -> Option<String> {
    findings::published(rule)
        .and_then(|l| l.meta.as_ref())
        .map(|m| whole(&m.title))
}

/// A finding's project as an answer gives it: its name, and that it is gone and since when.
fn project_of(project: Project) -> (Option<String>, Option<i32>, Option<i64>) {
    let gone_at = project.as_ref().and_then(|(_, at)| *at);
    let gone = gone_at.map(|_| v1::NoLongerFound::ProjectGone as i32);
    (project.map(|(id, _)| whole(&id)), gone, gone_at)
}

/// The finding `i` as a list gives it. `project` is its project (`Prepared::project`).
pub fn listed(
    i: &Item,
    project: Project,
    store_id: Option<&str>,
    refs: &BTreeMap<String, v1::FindingRef>,
    packages: &Packages,
    judged_harmless: &HashSet<String>,
) -> v1::ListedFinding {
    let package = packages.of_finding(i);
    let (project_text, no_longer_found, no_longer_found_at) = project_of(project);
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
        kind_title: i.kind_title().to_string(),
        project_text,
        no_longer_found,
        no_longer_found_at,
        tool: i.tool.map(str::to_string),
        judged_harmless: judged_harmless.contains(&i.id),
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
            .map(crate::secrets::reason_cuts)
            .unwrap_or_default(),
        until_at: a.until,
        in_force: a.in_force,
    }
}

/// What a finding rests on, by the kind of its rule; `None` for a kind this build does not
/// shape. `rests` holds what was read of `f`.
pub(crate) fn evidence_with(
    p: &Prepared,
    conn: &Connection,
    f: &Found,
    rests: &Rests,
) -> rusqlite::Result<Option<v1::evidence::Body>> {
    use v1::evidence::Body;
    if let Some(l) = findings::published(&f.rule) {
        return Ok(published(conn, &f.id, l, rests.events(&f.id))?.map(Body::PublishedRuleMatched));
    }
    if let Some(subject) = f.rule.strip_prefix(verdict::PREFIX) {
        let events = match findings::published(subject).and_then(|l| l.kind) {
            Some(_) => (rests.events(&f.id).iter()).map(|k| k.2.clone()).collect(),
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
        let basis = rests.basis(&f.id);
        let read_as_before_at = read_as_before(basis);
        // A reading by attributes is neither of what `presence_only` tells apart.
        use crate::watched::Seen;
        let seen = crate::watched::last_seen(conn, &f.about)?;
        return Ok(Some(Body::PlaceChanged(v1::PlaceChanged {
            change,
            presence_only: seen
                .filter(|s| *s != Seen::Attributes)
                .map(|s| s == Seen::Presence),
            read_as_before_at,
            runs: of(item)?,
            started_by: of(f.rule == targets::RULE)?,
            attributes_only: seen.map(|s| s == Seen::Attributes),
            proxy: match f.rule == findings::PROXY_RULE {
                true => proxy(basis),
                false => None,
            },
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
                    process: note.map(|n| process(n, &p.checkouts)),
                    port: note.and_then(|n| u32::try_from(n["port"].as_u64()?).ok()),
                    // The core's own word, as `processes::sampled` wrote it.
                    transport: note.and_then(|n| n["transport"].as_str().map(str::to_string)),
                })
            }
            Some("processes") => Body::DetachedProcess(process(
                f.sampled.as_ref().unwrap_or(&serde_json::Value::Null),
                &p.checkouts,
            )),
            Some("lockfiles") => {
                let packages = p.packages(conn)?;
                let current = || p.catalogue_current(conn);
                let mut package = packages.evidence_of(&f.id, &f.about, current)?;
                if let Some(e) = earlier(p, conn, f)?
                    && let (Some(_), Some(before)) = (e.answer, e.finding)
                {
                    package.new_since_answer_text = packages.new_since(&f.id, &before.id);
                }
                Body::VulnerablePackage(package)
            }
            Some("accounts") => Body::AccountChanged(v1::AccountChanged {
                entry_text: whole(crate::accounts::named(&f.about).unwrap_or(&f.about)),
                lists: crate::accounts::lists(conn, &f.about)?,
            }),
            _ => return Ok(None),
        },
    ))
}

/// The proxy a finding is about, from the latest entry it rests on that says which.
fn proxy(basis: &[findings::Basis]) -> Option<v1::ProxySet> {
    let set = (basis.iter().rev())
        .filter(|b| b.predicate.as_deref() == Some("has_content"))
        .find_map(|b| crate::proxies::of_content(b.new_value.as_deref()?))?;
    Some(v1::ProxySet {
        service_text: set.service_text.as_deref().map(whole),
        server_text: set.server_text.as_deref().map(whole),
        url_text: set.url_text.as_deref().map(whole),
        ..set
    })
}

/// The journal's time of a reading that read a file's whole content with the checksum it had
/// before the first change of content the finding rests on, from the finding's own `has_content`
/// entries alone, or `has_digest` ones of a tool's answer. Only when they are of one file and form one chain of whole-content checksums
/// (`sha256:`), each entry's value before being the one after the entry before it; and when the
/// value before the first is the value after the latest: then the time of the latest. It is said
/// of that reading alone: a change the journal holds and the finding does not (one the rule
/// stays quiet on, a removal and a return) may lie between two entries whose values still meet. A reading that could not read the file
/// writes no `has_content` entry, so the time is never later than the last reading that read it.
/// `None` when anything else holds, a `value sha256:` of one selected value among it.
fn read_as_before(basis: &[findings::Basis]) -> Option<i64> {
    let content: Vec<&findings::Basis> = basis
        .iter()
        .filter(|b| matches!(b.predicate.as_deref(), Some("has_content" | "has_digest")))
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
    kept: &[KeptEvent],
) -> rusqlite::Result<Option<v1::PublishedRuleMatched>> {
    let (Some(meta), Some(_)) = (&l.meta, l.kind) else {
        return Ok(None);
    };
    let (mut events, mut occurrences) = (Vec::new(), Vec::new());
    for kept in kept.chunk_by(|a, b| a.0 == b.0) {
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
        rule: Some(sigma::rule(l.file, meta)),
        matches: rule_count(conn, finding)?,
        events: events::raised_first(events),
        source: meta.source.url.to_string(),
        licence: meta.source.licence.to_string(),
        occurrences: events::raised_first(occurrences),
    }))
}

/// An event a finding keeps, with its occurrence (its row of the record for a sequence, its own
/// row for one event) and its step.
type KeptEvent = (i64, Option<i64>, v1::Event);

/// The events each finding of `ids`, a JSON array, keeps, newest occurrence first and in step
/// order, as `immunity matches` gives an event: the rows are made back into what the collector's
/// reading made them from, whole but for a start's arguments, and printed by the same code. Both kinds
/// are read, since a sequence's steps may be of either.
fn rule_events(
    conn: &Connection,
    ids: &str,
    checkouts: &matches::Checkouts,
) -> rusqlite::Result<HashMap<String, Vec<KeptEvent>>> {
    // A row's arguments are read back cut, and cut again, so a set newer than the one that kept
    // them applies; the start made from the row holds none. Who the processes are is kept as
    // JSON, read back with the same derive that wrote it.
    fn json<T: serde::de::DeserializeOwned + Default>(
        r: &rusqlite::Row,
        i: usize,
    ) -> rusqlite::Result<T> {
        Ok(serde_json::from_str(&r.get::<_, String>(i)?).unwrap_or_default())
    }
    type Read = (String, (i64, Option<i64>, Evidence, Args));
    let mut read: Vec<Read> = conn
        .prepare(
            "SELECT timestamp, executable, args, parent_executable, working_directory, pid,
                    parent_pid, user_id, signing_id, team_id, platform_binary, who,
                    parent_found, parent_program, parent_cause, parent_args,
                    responsible_program, IFNULL(occurrence, rowid), step, finding
             FROM rule_evidence WHERE finding IN (SELECT value FROM json_each(?1))",
        )?
        .query_map([ids], |r| {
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
                signer: None,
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
            let kept = (r.get(17)?, r.get(18)?, start, Args::stored(&args));
            Ok((r.get(19)?, kept))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let files = conn
        .prepare(
            "SELECT timestamp, action, path, source, executable, signing_id, team_id,
                    platform_binary, codesigning_flags, instigator, IFNULL(occurrence, rowid), step,
                    attribute, finding
             FROM rule_file_evidence WHERE finding IN (SELECT value FROM json_each(?1))",
        )?
        .query_map([ids], |r| {
            let action: String = r.get(1)?;
            let attribute: Option<String> = r.get(12)?;
            // The column holds what the kind of event adds (`rule_file_evidence`).
            let kept = attribute.as_deref();
            let mut connection = None;
            let (attribute, launch_item, ssh_sign_in) = match action.as_str() {
                "btm_launch_item_add" => {
                    (None, kept.and_then(|i| serde_json::from_str(i).ok()), None)
                }
                "openssh_login" => (None, None, kept.and_then(|s| serde_json::from_str(s).ok())),
                "connection" => {
                    connection = kept.and_then(|c| serde_json::from_str(c).ok());
                    (None, None, None)
                }
                _ => (attribute, None, None),
            };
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
                attribute,
                launch_item,
                ssh_sign_in,
                connection,
                executable: r.get(4)?,
                signing_id: r.get(5)?,
                team_id: r.get(6)?,
                platform_binary: r.get(7)?,
                codesigning_flags: r.get(8)?,
                instigator: json(r, 9)?,
                ..FileEvent::default()
            });
            let kept = (r.get(10)?, r.get(11)?, event, Args(Vec::new()));
            Ok((r.get(13)?, kept))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    read.extend(files);
    read.sort_by_key(|(_, (occurrence, step, ..))| (std::cmp::Reverse(*occurrence), *step));
    let mut out: HashMap<String, Vec<KeptEvent>> = HashMap::new();
    for (finding, (o, step, e, args)) in &read {
        let event = matches::event_cut(e, args, checkouts);
        (out.entry(finding.clone()).or_default()).push((*o, *step, event));
    }
    Ok(out)
}

/// The process the latest sample that raised or found again a finding saw, as the journal entry
/// `sampled` keeps it (`Found::sampled`): its pid and start, its command line, cut again as a
/// published rule's evidence is (`rule_events`), its folder, its parent and its leaders.
fn process(note: &serde_json::Value, checkouts: &matches::Checkouts) -> v1::DetachedProcess {
    let args: Vec<String> = serde_json::from_value(note["args"].clone()).unwrap_or_default();
    let args = Args::stored(&args);
    let leader = |l: &serde_json::Value| {
        Some(v1::ProcessLeader {
            pid: l["pid"].as_i64()?,
            executable_text: whole(l["executable"].as_str()?),
            signed_by_text: l["signed_by"].as_str().map(whole),
        })
    };
    let folder = note["working_directory"].as_str();
    v1::DetachedProcess {
        pid: note["pid"].as_i64(),
        start_micros: note["start"].as_i64(),
        args_text: args.shown(whole),
        cuts: matches::cuts(&args),
        working_directory_text: folder.map(whole),
        working_directory_checkout_id_text: folder.and_then(|f| matches::checkout(checkouts, f)),
        session_leader: leader(&note["session_leader"]),
        process_group_leader: leader(&note["process_group_leader"]),
        parent: leader(&note["parent"]),
        // Read from the event log apart from the store, only for one finding given whole
        // (`with_ancestors`).
        ancestors: Vec::new(),
        ancestors_cause: None,
    }
}

/// How long the answer about one finding waits for its ancestor chain. A program that asks about
/// a finding waits a bounded time, and the chain is an addition to the answer that gives way to
/// it. A log at the default cap of 2 GiB was read in about 3 seconds on the Mac it was measured
/// on, from the file cache; this leaves a slower or busier Mac about three times that.
pub const ANCESTORS_WITHIN: Duration = Duration::from_secs(10);

/// Completes `m`, the answer about one finding read from the store, with the ancestor chain of
/// its detached process, read from the event log under `system_root` within `ANCESTORS_WITHIN`
/// (`ancestors::read`). The caller has let the store go. Any other finding is left as it is.
pub fn with_ancestors(
    m: &mut v1::Finding,
    system_root: &std::path::Path,
    checkouts: &matches::Checkouts,
) {
    let deadline = Instant::now().checked_add(ANCESTORS_WITHIN);
    let Some(v1::evidence::Body::DetachedProcess(p)) =
        m.evidence.as_mut().and_then(|e| e.body.as_mut())
    else {
        return;
    };
    let (Some(pid), Some(start)) = (p.pid.and_then(|p| i32::try_from(p).ok()), p.start_micros)
    else {
        return;
    };
    let mut read = crate::ancestors::read(system_root, &[(pid, start)], deadline);
    let Some(a) = read.remove(&(pid, start)) else {
        return;
    };
    // Each entry as a published rule's evidence gives a program start, its arguments cut.
    p.ancestors = (a.chain.into_iter())
        .filter_map(
            |s| match matches::event(&Evidence::Start(s), None, checkouts).body {
                Some(v1::event::Body::ProgramStart(start)) => Some(start),
                _ => None,
            },
        )
        .collect();
    p.ancestors_cause = Some(value_of::<v1::AncestorsCause>(a.cause.word()));
}

/// A package a project depends on, from the answers that stand now, as the report reads them
/// (`vulnerabilities::finding_detail`): every record that affects it, and every release it
/// affects with where it is declared.
#[cfg(test)]
pub fn package(
    conn: &Connection,
    about: &str,
    now: i64,
) -> rusqlite::Result<v1::VulnerablePackage> {
    let list = vulnerabilities::affecting(conn)?;
    package_of(&list, about, || {
        vulnerabilities::catalogue_current(conn, now)
    })
}

/// The same from the answers in `list`, asking `current` whether the catalogue of exploited
/// vulnerabilities is current at `now` only when at least one record affects `about`.
fn package_of(
    list: &[vulnerabilities::Affecting],
    about: &str,
    current: impl FnOnce() -> rusqlite::Result<bool>,
) -> rusqlite::Result<v1::VulnerablePackage> {
    let mut out = v1::VulnerablePackage::default();
    let mut releases: BTreeSet<(String, String)> = BTreeSet::new();
    let mut mine: Vec<&vulnerabilities::Affecting> = Vec::new();
    for a in list {
        let affected = a.affected_of(about);
        if !affected.is_empty() {
            releases.extend(affected);
            mine.push(a);
        }
    }
    let Some(first) = mine.first() else {
        return Ok(out);
    };
    out.project_text = Some(whole(&first.checkout));
    out.ecosystem = Some(first.ecosystem.clone());
    out.package_text = Some(whole(&first.package));
    // A release two records affect is given once.
    out.releases = releases
        .iter()
        .map(|(version, line)| v1::PackageRelease {
            version_text: whole(version),
            at_text: whole(&vulnerabilities::at_shown(line)),
        })
        .collect();
    let current = current()?;
    for a in &mine {
        let affected = a.affected_of(about);
        out.records.push(v1::PackageRecord {
            id_text: whole(&a.advisory),
            aliases_text: a.aliases.iter().map(|s| whole(s)).collect(),
            source: vulnerabilities::source_name(&a.advisory).to_string(),
            label: a.label.to_string(),
            exploited: vulnerabilities::exploited(a.exploited, current),
            summary_text: a.summary.as_deref().map(whole),
            fixed_text: a.fixed.iter().map(|s| whole(s)).collect(),
            release_fixes: a.release_fixes(affected.iter().map(|(v, _)| v.as_str())),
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

    #[test]
    fn prepared_caches_findings_and_packages_and_matches_one_answers() {
        use crate::findings::Found;
        use crate::store::{Via, journal_note, open_or_make, put_entity};

        let scratch = crate::common::Scratch::new("finding-answer-cache");
        let mut conn = open_or_make(&scratch.join("store.db")).unwrap();
        let now = 1_900_000_000;
        let run = "run-1";
        let tx = conn.transaction().unwrap();
        let file = "file:machine:mac/.zshrc";
        let comp = "component:checkout:machine:mac/dev/app/npm/left-pad";
        let kept_comp = "component:checkout:machine:mac/dev/app/npm/old-pad";
        let empty_comp = "component:checkout:machine:mac/dev/app/npm/none-pad";
        let proc_id = "file:machine:mac/tmp/script.sh";
        for id in ["machine:mac", file, comp, kept_comp, empty_comp, proc_id] {
            put_entity(&tx, id).unwrap();
        }
        // Two occurrences of a watched-file finding so `earlier` resolves the first.
        tx.execute(
            "INSERT INTO finding (id, rule, about, occurrence, state, change, first_seen_at,
                 first_seen_run, last_seen_at, last_seen_run, answered_at, via)
             VALUES ('f-old', 'watched.shell-profile', ?1, 1, 'seen', 'changed', ?2, ?3, ?2, ?3, ?2, 'command'),
                    ('f-cur', 'watched.shell-profile', ?1, 2, 'open', 'changed', ?4, ?3, ?4, ?3, NULL, NULL),
                    ('f-vrd', 'verdict.suspicious:watched.shell-profile', ?1, 1, 'open', NULL, ?4, ?3, ?4, ?3, NULL, NULL),
                    ('f-pkg', 'lockfiles.vulnerable', ?5, 1, 'open', NULL, ?4, ?3, ?4, ?3, NULL, NULL),
                    ('f-kept', 'lockfiles.vulnerable', ?6, 1, 'cleared', 'gone', ?4, ?3, ?4, ?3, NULL, NULL),
                    ('f-empty-pkg', 'lockfiles.vulnerable', ?7, 1, 'open', NULL, ?4, ?3, ?4, ?3, NULL, NULL),
                    ('f-proc', 'processes.detached', ?8, 1, 'open', NULL, ?4, ?3, ?4, ?3, NULL, NULL)",
            rusqlite::params![file, now - 60, run, now, comp, kept_comp, empty_comp, proc_id],
        )
        .unwrap();
        // A verdict on `f-cur` that raised `f-vrd`, so `refs_for` resolves `f-vrd`.
        tx.execute(
            "INSERT INTO journal (at, run_id, entry, kind, scope, subject)
             VALUES (?1, ?2, 'verdict', 'watched.shell-profile', ?3, 'f-cur')",
            rusqlite::params![now, run, file],
        )
        .unwrap();
        let v_seq = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO verdict (at, journal, kind, named, position, rule, finding, raised,
                 severity, confidence, reason, case_ref, verdict_id, event_gone)
             VALUES (?1, ?2, 'suspicious', 'f-cur', NULL, 'watched.shell-profile', 'f-vrd', 1,
                     'high', 'high', 'invented reason', 'case-1', 'v-1', 0)",
            rusqlite::params![now, v_seq],
        )
        .unwrap();
        // An active vulnerability answer for `comp`, and a kept one for `f-kept`.
        let entries = serde_json::json!([{
            "affected": true,
            "version": "1.2.3",
            "at": "package-lock.json:10",
            "from": "registry"
        }])
        .to_string();
        tx.execute(
            "INSERT INTO advisory (source, id, modified, kind, summary, severity, cvss, aliases,
                 cwe_ids, first_run, first_seen_at, written_run, written_at)
             VALUES ('osv-npm', 'GHSA-1', '2026-01-01', 'vulnerability', 'invented', 'HIGH',
                     '[]', '[]', '[]', ?1, ?2, ?1, ?2)",
            rusqlite::params![run, now],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO vulnerability_answer (checkout, ecosystem, package, source, advisory,
                 modified, answer, reason, detail, entries, fixed, read_at, since_run, since_at,
                 run_id, at)
             VALUES ('checkout:machine:mac/dev/app', 'npm', 'left-pad', 'osv-npm', 'GHSA-1',
                     '2026-01-01', 'affected', '', '', ?1, '[\"1.2.4\"]', ?2, ?3, ?2, ?3, ?2)",
            rusqlite::params![entries, now, run],
        )
        .unwrap();
        let kept_json = serde_json::json!({
            "why": "not_declared",
            "was": [{
                "checkout": "checkout:machine:mac/dev/app",
                "ecosystem": "npm",
                "package": "old-pad",
                "source": "osv-npm",
                "advisory": "GHSA-2",
                "kind": "vulnerability",
                "label": "high",
                "summary": "old",
                "aliases": [],
                "exploited": true,
                "entries": [{
                    "affected": true,
                    "version": "0.1.0",
                    "at": "package-lock.json:2",
                    "from": "registry"
                }],
                "fixed": ["0.2.0"]
            }]
        })
        .to_string();
        tx.execute(
            "INSERT INTO journal (at, run_id, entry, kind, scope, subject, text)
             VALUES (?1, ?2, 'finding_cleared', 'lockfiles.vulnerable', ?3, 'f-kept', ?4)",
            rusqlite::params![now, run, kept_comp, kept_json],
        )
        .unwrap();
        let seq = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO finding_basis (finding, journal) VALUES ('f-kept', ?1)",
            [seq],
        )
        .unwrap();
        journal_note(&tx, now, run, "run_finished", "").unwrap();
        tx.commit().unwrap();

        let found: Vec<Found> = crate::findings::all(&conn, now).unwrap();
        let empty = super::Prepared::new(&conn, &[], now).unwrap();
        assert_eq!(empty.of(&conn, "f-cur").unwrap(), None);

        // Baseline answers via `one` for each kind of finding.
        let uncached: Vec<_> = ["f-cur", "f-pkg", "f-kept", "f-proc"]
            .into_iter()
            .map(|id| (id, super::one(&conn, id, &[], false, now).unwrap().unwrap()))
            .collect();
        // `f-cur` carries its verdict referencing `f-vrd` and its earlier occurrence `f-old`.
        let cur = &uncached[0].1;
        assert_eq!(
            cur.earlier
                .as_ref()
                .and_then(|e| e.finding.as_ref())
                .map(|r| r.id.as_str()),
            Some("f-old")
        );
        assert_eq!(
            cur.verdicts
                .as_ref()
                .and_then(|v| v.verdict_finding.as_ref())
                .map(|r| r.id.as_str()),
            Some("f-vrd")
        );
        // `f-kept` carries `no_longer_found` and `no_longer_found_at`.
        let kept_ev = match uncached[2]
            .1
            .evidence
            .as_ref()
            .and_then(|e| e.body.as_ref())
        {
            Some(v1::evidence::Body::VulnerablePackage(p)) => p,
            other => panic!("expected VulnerablePackage: {other:?}"),
        };
        assert_eq!(
            kept_ev.no_longer_found,
            Some(v1::NoLongerFound::NotDeclared as i32)
        );
        assert_eq!(kept_ev.no_longer_found_at, Some(now));
        assert!(matches!(
            uncached[3]
                .1
                .evidence
                .as_ref()
                .and_then(|e| e.body.as_ref()),
            Some(v1::evidence::Body::DetachedProcess(_))
        ));

        // `one` resolves `with` and `pair` without rebuilding all findings twice.
        let one_cur = super::one(&conn, "f-cur", &["f-vrd"], true, now)
            .unwrap()
            .unwrap();
        assert_eq!(one_cur.answered_together.len(), 1);
        assert_eq!(
            one_cur.answered_with.as_ref().map(|r| r.id.as_str()),
            Some("f-vrd")
        );
        assert!(
            super::one(&conn, "missing", &[], false, now)
                .unwrap()
                .is_err()
        );

        // `Packages` pre-index matches both active and kept packages and returns None for unknown.
        let pkgs = super::packages(&conn).unwrap();
        let (name, rels) = pkgs.of(comp).unwrap();
        assert_eq!(name, "left-pad");
        assert!(rels.contains("1.2.3"));
        assert_eq!(
            pkgs.of("component:checkout:machine:mac/dev/app/npm/none"),
            None
        );
        let kept_item = crate::findings::item(found.iter().find(|f| f.id == "f-kept").unwrap());
        let (kept_name, kept_rels) = pkgs.of_finding(&kept_item).unwrap();
        assert_eq!(kept_name, "old-pad");
        assert!(kept_rels.contains("0.1.0"));
        assert_eq!(
            super::package(&conn, comp, now)
                .unwrap()
                .package_text
                .as_deref(),
            Some("left-pad")
        );

        // `Prepared` indexes lookups and lazily loads packages and catalogue freshness on
        // `lockfiles.*` findings without retaining whole finding payloads.
        let prepared = super::Prepared::new(&conn, &found, now).unwrap();
        assert_eq!(prepared.of(&conn, "missing").unwrap(), None);
        assert!(prepared.packages.get().is_none());
        assert_eq!(prepared.catalogue_current.get(), None);
        let first_cur = prepared.of(&conn, "f-cur").unwrap().unwrap();
        assert_eq!(first_cur, uncached[0].1);
        assert!(prepared.packages.get().is_none());
        assert_eq!(prepared.catalogue_current.get(), None);
        // Empty package evidence loads `packages` without querying `catalogue_current`.
        let empty_pkg = prepared.of(&conn, "f-empty-pkg").unwrap().unwrap();
        assert_eq!(
            empty_pkg,
            super::one(&conn, "f-empty-pkg", &[], false, now)
                .unwrap()
                .unwrap()
        );
        assert!(prepared.packages.get().is_some());
        assert_eq!(prepared.catalogue_current.get(), None);
        for (id, expected) in &uncached {
            let first = prepared.of(&conn, id).unwrap().unwrap();
            let second = prepared.of(&conn, id).unwrap().unwrap();
            assert_eq!(&first, expected, "{id}");
            assert_eq!(&second, expected, "{id}");
        }
        assert!(prepared.packages.get().is_some());
        assert!(prepared.catalogue_current.get().is_some());
        let _ = Via::Command;
    }

    fn sample_store_with_kinds(name: &str) -> (crate::common::Scratch, rusqlite::Connection, i64) {
        use crate::store::{journal_note, open_or_make, put_entity};
        let scratch = crate::common::Scratch::new(name);
        let mut conn = open_or_make(&scratch.join("store.db")).unwrap();
        let now = 1_900_000_000;
        let run = "run-1";
        let tx = conn.transaction().unwrap();
        let file = "file:machine:mac/.zshrc";
        let comp = "component:checkout:machine:mac/dev/app/npm/left-pad";
        let kept_comp = "component:checkout:machine:mac/dev/app/npm/old-pad";
        let proc_id = "file:machine:mac/tmp/script.sh";
        for id in ["machine:mac", file, comp, kept_comp, proc_id] {
            put_entity(&tx, id).unwrap();
        }
        tx.execute(
            "INSERT INTO finding (id, rule, about, occurrence, state, change, first_seen_at,
                 first_seen_run, last_seen_at, last_seen_run, answered_at, via)
             VALUES ('f0000000001', 'watched.shell-profile', ?1, 1, 'seen', 'changed', ?2, ?3, ?2, ?3, ?2, 'command'),
                    ('f0000000002', 'watched.shell-profile', ?1, 2, 'open', 'changed', ?4, ?3, ?4, ?3, NULL, NULL),
                    ('f0000000003', 'verdict.suspicious:watched.shell-profile', ?1, 1, 'open', NULL, ?4, ?3, ?4, ?3, NULL, NULL),
                    ('f0000000004', 'lockfiles.malicious-package', ?5, 1, 'open', NULL, ?4, ?3, ?4, ?3, NULL, NULL),
                    ('f0000000005', 'lockfiles.exploited-vulnerability', ?6, 1, 'cleared', 'gone', ?4, ?3, ?4, ?3, NULL, NULL),
                    ('f0000000006', 'processes.detached-inline-code', ?7, 1, 'open', NULL, ?4, ?3, ?4, ?3, NULL, NULL)",
            rusqlite::params![file, now - 60, run, now, comp, kept_comp, proc_id],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO journal (at, run_id, entry, kind, scope, subject)
             VALUES (?1, ?2, 'verdict', 'watched.shell-profile', ?3, 'f0000000002')",
            rusqlite::params![now, run, file],
        )
        .unwrap();
        let v_seq = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO verdict (at, journal, kind, named, position, rule, finding, raised,
                 severity, confidence, reason, case_ref, verdict_id, event_gone)
             VALUES (?1, ?2, 'suspicious', 'f0000000002', NULL, 'watched.shell-profile', 'f0000000003', 1,
                     'high', 'high', 'invented reason', 'case-1', 'v-1', 0)",
            rusqlite::params![now, v_seq],
        )
        .unwrap();
        let entries = serde_json::json!([{
            "affected": true,
            "version": "1.2.3",
            "at": "package-lock.json:10",
            "from": "registry"
        }])
        .to_string();
        tx.execute(
            "INSERT INTO advisory (source, id, modified, kind, summary, severity, cvss, aliases,
                 cwe_ids, first_run, first_seen_at, written_run, written_at)
             VALUES ('osv-npm', 'MAL-1', '2026-01-01', 'malicious', 'invented', 'CRITICAL',
                     '[]', '[]', '[]', ?1, ?2, ?1, ?2)",
            rusqlite::params![run, now],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO vulnerability_answer (checkout, ecosystem, package, source, advisory,
                 modified, answer, reason, detail, entries, fixed, read_at, since_run, since_at,
                 run_id, at)
             VALUES ('checkout:machine:mac/dev/app', 'npm', 'left-pad', 'osv-npm', 'MAL-1',
                     '2026-01-01', 'affected', '', '', ?1, '[]', ?2, ?3, ?2, ?3, ?2)",
            rusqlite::params![entries, now, run],
        )
        .unwrap();
        journal_note(&tx, now, run, "run_finished", "").unwrap();
        tx.commit().unwrap();
        (scratch, conn, now)
    }

    #[test]
    fn every_whole_finding_in_a_list_equals_immunity_finding_field_for_field() {
        let (_scratch, conn, now) = sample_store_with_kinds("whole-equals-one");
        let answer = super::list_with(&conn, &[], true, now).unwrap().unwrap();
        assert_eq!(answer.whole.len(), 6);
        for whole in &answer.whole {
            let id = &whole.finding.as_ref().unwrap().id;
            let single = super::one(&conn, id, &[], false, now).unwrap().unwrap();
            assert_eq!(whole, &single, "{id}");
        }
    }

    #[test]
    fn time_alone_never_changes_the_tag_of_a_finding_with_no_answer_that_ends() {
        let (_scratch, conn, now) = sample_store_with_kinds("tag-over-time");
        // The list of exploited vulnerabilities, read now and long out of date later.
        conn.execute(
            "INSERT INTO feed_reading (source, run_id, at, outcome) VALUES (?1, 'run-1', ?2, 'read')",
            rusqlite::params![crate::threats::SOURCE, now],
        )
        .unwrap();
        let tags = |at: i64| -> Vec<_> {
            let whole = super::list_with(&conn, &[], true, at)
                .unwrap()
                .unwrap()
                .whole;
            whole.into_iter().map(|f| f.shown_tag.unwrap()).collect()
        };
        assert_eq!(tags(now), tags(now + 400 * 86_400));
    }

    #[test]
    fn a_reworded_sentence_keeps_the_tag_of_a_finding_and_a_new_fact_changes_it() {
        let (_scratch, conn, now) = sample_store_with_kinds("tag-reworded");
        let shown = super::one(&conn, "f0000000002", &[], false, now)
            .unwrap()
            .unwrap();
        let tag = |change: fn(&mut v1::Finding)| {
            let mut m = shown.clone();
            change(&mut m);
            super::tag(&m, 0)
        };
        let before = tag(|_| ());
        let reworded: [fn(&mut v1::Finding); 7] = [
            |m| m.title.push('x'),
            |m| m.meaning.push('x'),
            |m| m.advice.push('x'),
            |m| m.kind_title.push('x'),
            |m| m.short_title.push('x'),
            |m| m.answers_note.push('x'),
            |m| m.thing = Some("x".into()),
        ];
        for (i, change) in reworded.into_iter().enumerate() {
            assert_eq!(tag(change), before, "sentence {i}");
        }
        let facts: [fn(&mut v1::Finding); 3] = [
            |m| m.where_text.push('x'),
            |m| m.value_text = Some("x".into()),
            |m| m.evidence = None,
        ];
        for (i, change) in facts.into_iter().enumerate() {
            assert_ne!(tag(change), before, "fact {i}");
        }
    }

    #[test]
    fn the_technique_the_page_draws_a_finding_under_is_the_one_the_finding_gives() {
        let (_scratch, conn, now) = sample_store_with_kinds("technique");
        let found = crate::findings::all(&conn, now).unwrap();
        let prepared = super::Prepared::new(&conn, &found, now).unwrap();
        let mut named = 0;
        for f in found.iter().filter(|f| f.state == "open") {
            let one = super::one(&conn, &f.id, &[], false, now).unwrap().unwrap();
            assert_eq!(prepared.technique(&f.id), one.technique_text, "{}", f.rule);
            named += usize::from(one.technique_text.is_some());
        }
        assert!(named > 0);
        assert_eq!(prepared.technique("missing"), None);
    }

    #[test]
    fn naming_ids_never_changes_findings_and_fills_whole_in_list_order_with_references_intact() {
        let (_scratch, conn, now) = sample_store_with_kinds("whole-ids");
        let full = super::list_with(&conn, &[], false, now).unwrap().unwrap();
        // Ask in reverse of list order (`f0000000004` is urgent critical, ahead of `f0000000002`),
        // with a repeat, leaving out both `f0000000001` (`earlier`) and `f0000000003`
        // (`verdicts.verdict_finding`) that `f0000000002` refers to.
        let ask = vec![
            "f0000000002".to_string(),
            "f0000000004".to_string(),
            "f0000000002".to_string(),
        ];
        let by_id = super::list_with(&conn, &ask, false, now).unwrap().unwrap();
        let with_flag = super::list_with(&conn, &ask, true, now).unwrap().unwrap();
        assert_eq!(by_id, with_flag);
        assert_eq!(by_id.findings, full.findings);
        let got_whole: Vec<&str> = by_id
            .whole
            .iter()
            .map(|f| f.finding.as_ref().unwrap().id.as_str())
            .collect();
        assert_eq!(got_whole, ["f0000000004", "f0000000002"]);
        for w in &by_id.whole {
            let id = &w.finding.as_ref().unwrap().id;
            let single = super::one(&conn, id, &[], false, now).unwrap().unwrap();
            assert_eq!(w, &single, "{id}");
        }
        let referred = &by_id.whole[1];
        assert_eq!(
            referred
                .verdicts
                .as_ref()
                .and_then(|v| v.verdict_finding.as_ref())
                .map(|r| r.id.as_str()),
            Some("f0000000003")
        );
        assert_eq!(
            referred
                .earlier
                .as_ref()
                .and_then(|e| e.finding.as_ref())
                .map(|r| r.id.as_str()),
            Some("f0000000001")
        );
        // Unknown id in valid shape or bad shape refuses the whole answer with the same refusal as
        // `one`, with or without `--full`.
        for bad in ["f0000000999", "not-an-id"] {
            let err_one = super::one(&conn, bad, &[], false, now)
                .unwrap()
                .unwrap_err();
            for include_whole in [false, true] {
                let err_list = super::list_with(
                    &conn,
                    &["f0000000002".into(), bad.into()],
                    include_whole,
                    now,
                )
                .unwrap()
                .unwrap_err();
                assert_eq!(err_list.code, err_one.code, "{bad} {include_whole}");
                assert_eq!(err_list.message, err_one.message, "{bad} {include_whole}");
                assert_eq!(err_list.example, err_one.example, "{bad} {include_whole}");
                assert_eq!(err_list.ids, err_one.ids, "{bad} {include_whole}");
            }
        }
    }

    #[test]
    fn rule_file_evidence_reads_rare_actions_and_attribute() {
        let dir = crate::common::Scratch::new("finding-answer-rare-attr");
        let conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
        conn.execute_batch(
            "INSERT INTO entity (id, type) VALUES ('machine:mac', 'machine');
             INSERT INTO finding (id, rule, about, occurrence, state, first_seen_at,
                  first_seen_run, last_seen_at, last_seen_run)
             VALUES ('f0000000010', 'elastic:invented', 'machine:mac', 1, 'open',
                  1791000000, 'run-1', 1791000001, 'run-1');
             INSERT INTO rule_file_evidence
                 (finding, read_at, timestamp, action, path, source, executable,
                  signing_id, team_id, platform_binary, codesigning_flags, instigator,
                  occurrence, step, attribute)
             VALUES
                 ('f0000000010', 1791000000, '2026-10-04T00:00:01Z', 'deleteextattr',
                  '/Users/example/tool.dmg', NULL, '/usr/bin/xattr', NULL, NULL, 1, 0,
                  '{}', NULL, NULL, 'com.apple.quarantine'),
                 ('f0000000010', 1791000001, '2026-10-04T00:00:02Z', 'gatekeeper_user_override',
                  '/Applications/Invented.app', NULL, '/usr/sbin/spctl', NULL, NULL, 1, 0,
                  '{}', NULL, NULL, NULL);",
        )
        .unwrap();
        let events = super::rule_events(&conn, r#"["f0000000010"]"#, &Default::default())
            .unwrap()
            .remove("f0000000010")
            .unwrap();
        assert_eq!(events.len(), 2);
        let actions: Vec<(i32, Option<String>)> = events
            .into_iter()
            .map(|(_, _, e)| match e.body.unwrap() {
                v1::event::Body::FileEvent(fe) => (fe.action, fe.attribute_text),
                _ => panic!("expected FileEvent"),
            })
            .collect();
        assert_eq!(
            actions,
            vec![
                (v1::FileAction::GatekeeperUserOverride as i32, None),
                (
                    v1::FileAction::Deleteextattr as i32,
                    Some("com.apple.quarantine".to_string()),
                ),
            ]
        );
    }
}
