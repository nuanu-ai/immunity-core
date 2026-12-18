//! Offline only. See docs/atomic.md for the evidence layout and review procedure.
mod report;

use std::{env, path::Path, process::ExitCode};

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [archive, plan, rest @ ..] = args.as_slice() else {
        eprintln!("usage: art_report EVIDENCE PLAN.json [REVIEW.json]");
        return ExitCode::FAILURE;
    };
    if rest.len() > 1 {
        eprintln!("expected at most one review");
        return ExitCode::FAILURE;
    }
    match report::run(
        Path::new(archive),
        Path::new(plan),
        rest.first().map(Path::new),
    ) {
        Ok(answer) => {
            println!("{answer:#}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("art_report: {error}");
            ExitCode::FAILURE
        }
    }
}
