//! Outside threat and vulnerability data, and dependency matching.

use super::{Args, Run};
use crate::figures::now_secs;
use crate::{findings, osv, sha256, threats, vulnerabilities};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::error::Error;
use std::path::{Path, PathBuf};

/// Asks for the threat catalogue, or takes the file given for it. Run before the run lock is
/// taken, with the store open only to read, or with no store yet: the ETag to ask with is
/// read first, and the download touches nothing in the store.
pub(super) fn get_catalogue(
    conn: Option<&rusqlite::Connection>,
    args: &Args,
) -> Result<threats::Fetched, Box<dyn Error>> {
    Ok(match &args.threats_input {
        Some(path) => threats::read_file(path),
        None => {
            let curl = args.curl.as_deref().unwrap_or(Path::new(threats::CURL));
            threats::fetch(curl, threats::last_etag(conn)?.as_deref())
        }
    })
}

/// Brings the threat list in line with the catalogue got. A catalogue that could not be
/// fetched or parsed changes nothing: no threat is added or marked gone.
pub(super) fn read_threats(run: &Run, fetched: threats::Fetched) -> Result<(), Box<dyn Error>> {
    let (tx, run_id, at) = (run.tx, run.run_id, run.at);
    let last = threats::last_good(tx)?;
    let failed = |reason: String, sha256, raw_path| -> Result<(), Box<dyn Error>> {
        let reading = threats::Reading {
            outcome: "failed",
            reason: Some(reason),
            sha256,
            raw_path,
            ..threats::Reading::default()
        };
        threats::put_reading(tx, run_id, at, &reading)?;
        Ok(())
    };
    match fetched {
        threats::Fetched::Failed(reason) => failed(reason, None, None),
        threats::Fetched::Unchanged => {
            let total = threats::held(tx)?;
            let (_, before) = last.unwrap_or_default();
            let reading = threats::Reading {
                outcome: "unchanged",
                entries: Some(total),
                ..before
            };
            threats::put_reading(tx, run_id, at, &reading)?;
            Ok(())
        }
        threats::Fetched::Body { bytes, etag } => {
            let raw_path = run.keep_raw(threats::SOURCE, threats::RAW, &bytes)?;
            let sha256 = sha256::hex(&bytes);
            let entries = match threats::parse(&bytes) {
                Ok(entries) => entries,
                Err(reason) => return failed(reason, Some(sha256), Some(raw_path)),
            };
            threats::record(tx, run_id, at, &entries)?;
            let reading = threats::Reading {
                outcome: "read",
                reason: None,
                etag,
                sha256: Some(sha256),
                raw_path: Some(raw_path),
                entries: Some(entries.len()),
            };
            threats::put_reading(tx, run_id, at, &reading)?;
            Ok(())
        }
    }
}

/// Asks for each feed of vulnerability data, or takes the archive given for it.
pub(super) fn get_feeds(
    conn: Option<&rusqlite::Connection>,
    args: &Args,
    home: &Path,
    now: i64,
) -> Result<Vec<osv::Got>, Box<dyn Error>> {
    let curl = args.curl.as_deref().unwrap_or(Path::new(threats::CURL));
    // One input for each feed, in the order of `FEEDS`: a feed added without its input does
    // not compile, where `zip` would leave it unasked and say nothing.
    let inputs: [&Option<PathBuf>; osv::FEEDS.len()] = [
        &args.osv_crates_input,
        &args.osv_npm_input,
        &args.osv_pypi_input,
        &args.osv_go_input,
    ];
    let mut got = Vec::new();
    for (feed, input) in osv::FEEDS.iter().zip(inputs) {
        got.push(osv::get(conn, feed, input.as_deref(), curl, home, now)?);
        // A download marks nothing while curl runs, and one that ended is progress: without the
        // mark the limits of all the feeds would add up to one stretch with no sign of it.
        crate::progress::mark(crate::progress::Place::Step);
    }
    Ok(got)
}

/// Brings the advisories in line with what was got for each feed. A feed that could not be
/// read changes nothing, and the data read before stays in force.
pub(super) fn read_feeds(run: &Run, args: &Args, got: Vec<osv::Got>) -> Result<(), Box<dyn Error>> {
    #[cfg(not(debug_assertions))]
    let _ = args;
    for (feed, got) in osv::FEEDS.iter().zip(got) {
        osv::record(
            run.tx,
            run.run_id,
            run.at,
            run.home,
            feed,
            got,
            #[cfg(debug_assertions)]
            args.test_gate.as_ref(),
        )?;
        osv::remove_kept(run.home, feed);
    }
    Ok(())
}

/// Matches the packages the projects' lockfiles hold against the vulnerability data, and holds
/// the findings of what is urgent: a malicious package, or a vulnerability attackers are using.
/// Every other match is an answer in a list and raises nothing.
pub(super) fn match_dependencies(run: &Run) -> Result<(), Box<dyn Error>> {
    let mut matched = vulnerabilities::match_all_at(run.tx, run.run_id, run.at, now_secs())?;
    // The catalogue's CVEs each record is linked to.
    let mut linked: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut stmt = (run.tx).prepare("SELECT advisory, cve FROM vulnerability_linked")?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        linked.entry(r.get(0)?).or_default().insert(r.get(1)?);
    }
    let mut held: BTreeMap<&str, Vec<findings::Held>> = BTreeMap::new();
    let mut rules: Vec<(String, &str, BTreeSet<String>)> = Vec::new();
    for (component, by) in std::mem::take(&mut matched.affected) {
        // The releases that make a malicious rule fire, or the exploited CVEs.
        let (rule, found) = match by.malicious {
            Some(releases) if releases.is_empty() => {
                let placeholder = [vulnerabilities::PLACEHOLDER.to_string()];
                (findings::MALICIOUS_NAME_REMOVED, placeholder.into())
            }
            Some(releases) => (findings::MALICIOUS_PACKAGE, releases),
            None => {
                let cves = by.others.iter().filter_map(|id| linked.get(id));
                let cves: BTreeSet<String> = cves.flatten().cloned().collect();
                if cves.is_empty() {
                    continue;
                }
                (findings::EXPLOITED_VULNERABILITY, cves)
            }
        };
        rules.push((component, rule, found));
    }
    // What each rests on: the latest journal entry of the component's releases, and the latest
    // reading of the data. One pass over the journal for every component held, not one per
    // component; the components are looked up here and not given to the statement, which takes
    // no value larger than SQLite's limit.
    let mut latest: BTreeMap<String, i64> = BTreeMap::new();
    let mut before = HashMap::new();
    if !rules.is_empty() {
        before = findings::found(run.tx)?;
        let held: BTreeSet<&str> = rules.iter().map(|(c, ..)| c.as_str()).collect();
        let mut stmt = run.tx.prepare(
            "SELECT subject, seq FROM journal
             WHERE +entry IN ('added', 'changed') AND predicate = 'has_version'",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let subject = row.get_ref(0)?.as_str_or_null()?;
            if let Some(component) = subject.and_then(|s| held.get(s)) {
                let seq: i64 = row.get(1)?;
                latest
                    .entry(component.to_string())
                    .and_modify(|at| *at = seq.max(*at))
                    .or_insert(seq);
            }
        }
    }
    let read: Option<i64> = run.tx.query_row(
        "SELECT MAX(seq) FROM journal WHERE entry = 'advisories_read'",
        [],
        |r| r.get(0),
    )?;
    for (component, rule, found) in rules {
        held.entry(rule).or_default().push(findings::Held {
            release: latest.get(component.as_str()).copied(),
            about: component,
            found,
            read,
        });
    }
    let known = |about: &str| matched.known(run.tx, about);
    for rule in [
        findings::MALICIOUS_PACKAGE,
        findings::MALICIOUS_NAME_REMOVED,
        findings::EXPLOITED_VULNERABILITY,
    ] {
        let now = held.remove(rule).unwrap_or_default();
        findings::hold(run.tx, rule, &now, &before, &known, run.run_id, run.at)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::places::tests::args_at;
    use super::*;
    use crate::{common, progress};

    #[test]
    fn each_download_that_ended_is_progress_of_the_check() {
        let dir = common::Scratch::new("downloads-mark");
        let mut args = args_at(dir.join("store.db"), dir.to_path_buf(), dir.join("sys"));
        // Ends at once with nothing downloaded: a download that failed has ended too.
        args.curl = Some(PathBuf::from("/usr/bin/false"));
        let marks = progress::Handle::new();
        progress::set(&marks);
        let before = marks.count();
        let got = get_feeds(None, &args, &dir, 1_791_000_000).unwrap();
        assert!(got.iter().all(|g| matches!(g, osv::Got::Failed(_))));
        assert_eq!(marks.count() - before, osv::FEEDS.len() as u64);
    }
}
