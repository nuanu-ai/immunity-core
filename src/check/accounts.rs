//! The accounts of this Mac, gathered before the store was taken, applied as one reading.

use super::gather::GatheredValue;
use super::{Applied, Run, not_read_note};
use crate::baseline::Verdict;
use crate::store::{Gap, Reading, Statement};
use crate::{accounts, findings, open, store};
use std::error::Error;

/// Applies the reading of the accounts and raises what the rules find in it. The first reading
/// that read them is the silent baseline on any store, one checked before included, as the
/// store's first check takes what it finds: its facts are written and journaled as a first
/// reading, and it raises nothing. A reading that failed is `none` with its reason, never a
/// baseline, and what was known before stays. Returns how many findings it opened.
pub(super) fn read_accounts(
    run: &mut Run,
    gathered: GatheredValue<accounts::Found>,
) -> Result<usize, Box<dyn Error>> {
    let (run_id, machine) = (run.run_id.to_string(), run.machine.to_string());
    let reading = Reading {
        reader: accounts::READER,
        scope: &machine,
        kind: accounts::KIND,
        run_id: &run_id,
        at: run.at,
        observed_at: gathered.observed_at,
    };
    run.readers += 1;
    let seen = match gathered.value {
        accounts::Found::Read(seen) => seen,
        accounts::Found::Failed(reason, errno) => {
            let gap = Gap::failed(errno);
            run.apply(&reading, accounts::BASIS, "none", Some(&reason), &gap, &[])?;
            run.notes
                .push(not_read_note("The accounts of this Mac", &reason));
            return Ok(0);
        }
    };
    let before = store::last_raw(run.tx, accounts::READER, accounts::RAW)?
        .and_then(|p| open::read(&run.home.join(p), open::Reach::Own, open::UNCAPPED).ok())
        .unwrap_or_default();
    let still = seen.still_members(&machine, &String::from_utf8_lossy(&before));
    let (extract, lines) = seen.statements(&machine);
    let raw_file = run.keep_raw(accounts::READER, accounts::RAW, extract.as_bytes())?;
    let statements: Vec<Statement> = lines
        .into_iter()
        .map(|(n, s)| Statement {
            source_ref: format!("{raw_file}:{n}"),
            ..s
        })
        .collect();
    let with_basis: Vec<(&str, &Statement)> =
        statements.iter().map(|s| (accounts::BASIS, s)).collect();
    let verdict =
        match store::read_before(run.tx, accounts::READER, &machine, accounts::KIND, &run_id)? {
            true => Verdict::Change,
            false => Verdict::Baseline,
        };
    let applied = Applied {
        completeness: "full",
        reason: None,
        gap: &Gap::default(),
        compared: "full",
    };
    run.apply_judged(&reading, &applied, &with_basis, &|_| true, &mut |_| {
        Ok(verdict)
    })?;
    let observed = accounts::observed(run.tx, run.run_id, run.machine, &still)?;
    Ok(findings::detect(run.tx, run.run_id, run.at, &observed)?)
}
