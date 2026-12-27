//! Server sweep files, local server traces and machine identity resolution.

use super::{Applied, Args, Run, not_looked_into, not_looked_into_when_met, tool_not_found};
use crate::baseline::Verdict;
use crate::store::{Cause, Gap, Reading, Statement};
use crate::{
    guarded, known_hosts, lifecycle, resolver, servers, ssh_config, store, tailnet, traces,
};
use std::error::Error;
use std::path::Path;

/// Retires the kinds of a reader this version no longer reads (`lifecycle::retire`).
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
        lifecycle::retire(run.tx, &reading, why)?;
    }
    Ok(())
}

/// `dir` is the folder given on the command line; without one, the sweep folder next to
/// the store, which is there only once a sweep has been run.
pub(super) fn read_servers(run: &mut Run, dir: Option<&Path>) -> Result<(), Box<dyn Error>> {
    retire(run, servers::READER, &servers::RETIRED)?;
    let default = run.home.join("sweep");
    let Some(dir) = dir.or(Some(&default)).filter(|d| d.is_dir()) else {
        return Ok(());
    };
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
            let applied = Applied {
                completeness: o.completeness,
                reason: o.reason.as_deref(),
                gap: &o.gap,
                compared: if o.compared() { "full" } else { "none" },
                places: false,
            };
            let statements: Vec<_> = (o.statements.iter().map(|s| (servers::BASIS, s))).collect();
            let may_go = |f: &lifecycle::Fact| o.may_go(f);
            run.apply_judged(&reading, &applied, &statements, &may_go, &mut |_| {
                Ok(Verdict::Change)
            })?;
        }
    }
    Ok(())
}

/// The three local traces of servers as they are now, for the check and for `immunity servers`:
/// each with its reader, kind and basis.
pub(crate) fn local_traces(
    home: &Path,
    tailscale: Option<&Path>,
) -> [(&'static str, &'static str, &'static str, traces::Found); 3] {
    [
        (
            ssh_config::READER,
            ssh_config::KIND,
            ssh_config::BASIS,
            ssh_config::read(home),
        ),
        (
            known_hosts::READER,
            known_hosts::KIND,
            known_hosts::BASIS,
            known_hosts::read(home),
        ),
        (
            tailnet::READER,
            tailnet::KIND,
            tailnet::BASIS,
            tailnet::read(tailscale, home),
        ),
    ]
}

/// The three local traces of servers, each its own reading of this machine.
pub(super) fn read_traces(run: &mut Run, args: &Args) -> Result<(), Box<dyn Error>> {
    let (run_id, machine) = (run.run_id.to_string(), run.machine.to_string());
    for (reader, kind, basis, found) in local_traces(&args.home, args.tailscale.as_deref()) {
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
                let input = format!("{reader}.txt");
                let raw_file = run.keep_raw(reader, &input, seen.extract.as_bytes())?;
                let statements = seen.statements(&raw_file);
                let completeness = if seen.partial.is_some() {
                    "partial"
                } else {
                    "full"
                };
                // A partial reading is compared whole too: what its gap leaves unknown is held
                // back (`traces::Seen::may_go`).
                let applied = Applied {
                    completeness,
                    reason: seen.partial.as_deref(),
                    gap: &seen.gap,
                    compared: "full",
                    places: false,
                };
                let with_basis: Vec<(&str, &Statement)> =
                    statements.iter().map(|s| (basis, s)).collect();
                let may_go = |f: &lifecycle::Fact| seen.may_go(f.subject);
                run.apply_judged(&reading, &applied, &with_basis, &may_go, &mut |_| {
                    Ok(Verdict::Change)
                })?;
            }
            traces::Found::Failed(reason, errno) => {
                let gap = Gap::failed(errno);
                run.apply(&reading, basis, "none", Some(&reason), &gap, &[])?;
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
