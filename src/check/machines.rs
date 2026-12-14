//! Server sweep files, local server traces and machine identity resolution.

use super::{Args, Run, not_looked_into, not_looked_into_when_met, not_read_note, tool_not_found};
use crate::store::{Cause, Gap, Reading, Statement};
use crate::{
    escaped, figures, guarded, known_hosts, lifecycle, resolver, servers, ssh_config, store, sweep,
    tailnet, traces,
};
use std::error::Error;
use std::path::Path;

/// Retires the kinds of a reader this version no longer reads (`lifecycle::retire`), and says
/// so once in the run's line, in its own words: never as something removed.
fn retire(run: &mut Run, reader: &'static str, kinds: &[(&str, &str)]) -> rusqlite::Result<()> {
    let run_id = run.run_id.to_string();
    for (kind, why) in kinds {
        let reading = Reading {
            reader,
            scope: "",
            kind,
            run_id: &run_id,
            at: run.at,
            observed_at: run.at,
        };
        let (facts, scopes) = lifecycle::retire(run.tx, &reading, why)?;
        if scopes > 0 {
            run.notes.push(format!(
                "No longer read by this version: {kind}, {} set aside and not counted as removed.",
                figures::counted(facts as i64, "fact", "facts")
            ));
        }
    }
    Ok(())
}

/// `dir` is the folder given on the command line; without one, the sweep folder next to
/// the store, which is there only once a sweep has been run.
pub(super) fn read_servers(run: &mut Run, dir: Option<&Path>) -> Result<(), Box<dyn Error>> {
    retire(run, servers::READER, &servers::RETIRED)?;
    let default = run.home.join("sweep");
    let Some(dir) = dir.or(Some(&default)).filter(|d| d.is_dir()) else {
        run.notes.push(match dir {
            Some(dir) => format!(
                "No server files: {} is not a folder.",
                escaped::whole(&dir.display().to_string())
            ),
            None => "No server sweep has been run.".to_string(),
        });
        return Ok(());
    };
    run.readers += 1;
    let run_id = run.run_id.to_string();
    for input in servers::inputs(dir)? {
        let machine = format!("machine:{}", input.name);
        store::put_entity(run.tx, &machine)?;
        let raw = input.file.as_ref().and_then(|f| f.raw.as_deref());
        let text = raw.map(String::from_utf8_lossy);
        let complete = text.as_deref().is_some_and(servers::complete);
        let file_at = text
            .as_deref()
            .and_then(servers::taken_at)
            .or(input.file.as_ref().map(|f| f.modified))
            .unwrap_or_default();
        let raw_file = match raw {
            Some(bytes) => Some(run.keep_raw(
                servers::READER,
                &format!("servers/{}.txt", input.name),
                bytes,
            )?),
            None => None,
        };
        // The visit goes first: the latest reading of the server is then what the probe
        // read, which the owner's word takes as a sign of life. A complete reading stands
        // whatever happened later; a failed visit is told beside it.
        let failed = input.failed.as_ref();
        let visit = match (failed, complete) {
            (Some(f), _) => servers::visit(&machine, Some(&f.reason)),
            (None, true) => servers::visit(&machine, None),
            (None, false) => servers::visit(&machine, Some(servers::NOT_COMPLETE)),
        };
        let (found, found_at) = match (&text, failed) {
            (Some(text), f) if complete || f.is_none() => (
                servers::readings(&machine, text, raw_file.as_deref().unwrap_or("")),
                file_at,
            ),
            (_, Some(f)) => (servers::visit_failed(&machine, &f.reason), f.at),
            (_, None) => (servers::unreadable(&machine), file_at),
        };
        let visit_at = failed.map_or(file_at, |f| f.at);
        let readings =
            std::iter::once((visit, visit_at)).chain(found.into_iter().map(|o| (o, found_at)));
        for (o, observed_at) in readings {
            store::put_entity(run.tx, &o.scope)?;
            let reading = Reading {
                reader: servers::READER,
                scope: &o.scope,
                kind: o.kind,
                run_id: &run_id,
                at: run.at,
                observed_at,
            };
            run.apply(
                &reading,
                servers::BASIS,
                o.completeness,
                o.reason.as_deref(),
                &o.gap,
                &o.statements,
            )?;
        }
        if let Some(f) = failed {
            let last = store::last_read(run.tx, servers::READER, &machine)?;
            run.notes.push(visit_note(&input.name, last, f));
        }
    }
    Ok(())
}

/// What the run's line says of a server whose latest visit failed. The reason is cut on its own
/// (`sweep::failed_visit`): the line is put together from cut pieces and never cut whole, which
/// could take the core's words with it. The name is a name, never cut, and written as the
/// contract writes one, so no backslash in it reads as a mark (`escaped::whole`).
pub(super) fn visit_note(name: &str, last: Option<i64>, f: &servers::Failure) -> String {
    format!(
        "{} {}; {}",
        escaped::whole(name),
        last.map_or("was never read".to_string(), |t| format!(
            "was last read {}",
            figures::utc(t)
        )),
        sweep::failed_visit(f.at, &f.reason)
    )
}

/// The three local traces of servers, each its own reading of this machine.
pub(super) fn read_traces(run: &mut Run, args: &Args) -> Result<(), Box<dyn Error>> {
    let traces = [
        (
            ssh_config::READER,
            ssh_config::KIND,
            ssh_config::BASIS,
            ssh_config::read(&args.home),
        ),
        (
            known_hosts::READER,
            known_hosts::KIND,
            known_hosts::BASIS,
            known_hosts::read(&args.home),
        ),
        (
            tailnet::READER,
            tailnet::KIND,
            tailnet::BASIS,
            tailnet::read(args.tailscale.as_deref(), &args.home),
        ),
    ];
    let (run_id, machine) = (run.run_id.to_string(), run.machine.to_string());
    for (reader, kind, basis, found) in traces {
        let reading = Reading {
            reader,
            scope: &machine,
            kind,
            run_id: &run_id,
            at: run.at,
            observed_at: run.at,
        };
        let found_guarded = match &found {
            traces::Found::Read(seen) => seen.guarded.clone(),
            _ => Vec::new(),
        };
        match found {
            // The command is not at the places this version looks: lost sight of when an
            // earlier check read it, else not installed.
            traces::Found::Absent(note) if reader == tailnet::READER => {
                let places = match args.tailscale.as_deref() {
                    Some(at) => vec![at.display().to_string()],
                    None => tailnet::places(&args.home),
                };
                tool_not_found(run, &reading, basis, note, tailnet::NAME, &places)?;
            }
            // Read in full: there is nothing, so what was there before is gone.
            traces::Found::Absent(note) => {
                run.apply(&reading, basis, "full", Some(note), &Gap::default(), &[])?
            }
            traces::Found::Read(seen) => {
                run.readers += 1;
                let input = format!("{reader}.txt");
                let raw_file = run.keep_raw(reader, &input, seen.extract.as_bytes())?;
                let statements = seen.statements(&raw_file);
                let completeness = if seen.partial.is_some() {
                    "partial"
                } else {
                    "full"
                };
                run.apply(
                    &reading,
                    basis,
                    completeness,
                    seen.partial.as_deref(),
                    &seen.gap,
                    &statements,
                )?;
            }
            traces::Found::Failed(reason, errno) => {
                run.readers += 1;
                let gap = Gap::failed(errno);
                run.apply(&reading, basis, "none", Some(&reason), &gap, &[])?;
                run.notes
                    .push(not_read_note(&format!("The {kind}"), &reason));
            }
            // Switched off by the owner: nothing was asked of it, what was known from it stays
            // as it was, and the source does not give it now. Said once, in what is not
            // covered, never as a reading that failed.
            traces::Found::Off(why) => {
                let gap = Gap::of(Cause::NotGiven);
                run.apply(&reading, basis, "none", Some(&why), &gap, &[])?;
            }
            // Its file leads into a folder macOS asks permission for: not read, and what was
            // known from it stays as it was.
            traces::Found::Guarded(folder) => {
                let reason = format!(
                    "{}{}",
                    guarded::NOT_LOOKED_INTO,
                    guarded::shown(&folder, &args.home)
                );
                let gap = guarded::gap(std::slice::from_ref(&folder), &args.home);
                run.apply(&reading, basis, "none", Some(&reason), &gap, &[])?;
                not_looked_into(run, reader, &[folder], &args.home)?;
                continue;
            }
        }
        not_looked_into_when_met(run, reader, &found_guarded, &args.home)?;
    }
    Ok(())
}

/// Links machines that are one machine under several names. The links are a full reading
/// of the live store on every run, so a link whose evidence is gone is retracted.
pub(super) fn resolve(run: &mut Run) -> Result<(), Box<dyn Error>> {
    let links = resolver::links(&store::live_known_as(run.tx)?);
    let statements: Vec<(&str, Statement)> = links
        .iter()
        .map(|l| {
            (
                l.basis.as_str(),
                Statement {
                    subject: l.a.clone(),
                    predicate: "same_as",
                    object: l.b.clone(),
                    source_ref: format!("known_as {}", l.shared.join(", ")),
                },
            )
        })
        .collect();
    let refs: Vec<(&str, &Statement)> = statements.iter().map(|(b, s)| (*b, s)).collect();
    let (run_id, machine) = (run.run_id.to_string(), run.machine.to_string());
    let reading = Reading {
        reader: resolver::READER,
        scope: &machine,
        kind: resolver::KIND,
        run_id: &run_id,
        at: run.at,
        observed_at: run.at,
    };
    run.apply_each(&reading, "full", None, &Gap::default(), &refs)?;
    Ok(())
}
