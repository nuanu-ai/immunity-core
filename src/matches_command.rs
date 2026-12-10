//! `immunity matches` as a command of the contract: reads the matches through `matches::read` and
//! prints the `Matches` message or a `Failure` in the form asked.

use crate::command_output;
use crate::matches::{self, Failure, MatchesArgs};
use crate::outcome;
use std::process::ExitCode;

const OTHER_STORE: &str = "the place given with --after was printed for another store, or for this one before it was made again: run immunity matches without --after to start from the oldest match kept";

/// Answers `immunity matches` in the form asked, or fails as every command of the contract does,
/// with the exit codes the report commands use.
pub fn matches_cmd(args: &MatchesArgs) -> ExitCode {
    let (error, exit) = match matches::read(args, crate::figures::now_secs()) {
        Ok(m) => {
            return command_output::print("matches", args.form, &m, |m| {
                crate::lists::matches(m, args.single, &crate::screen::Screen::of_stdout())
            });
        }
        Err(Failure::Store(o)) => (o.error("matches", "immunity matches --json"), o.exit()),
        Err(Failure::Log(why)) => (
            outcome::error(
                "log_unreadable",
                "the event log could not be read, so the events of the matches cannot be read again",
                "immunity matches --json",
                &why,
            ),
            1,
        ),
        Err(Failure::Place) => (
            outcome::error("usage", OTHER_STORE, "immunity matches --json", ""),
            crate::outcome::EXIT_USAGE,
        ),
    };
    command_output::fail("matches", args.form, error, exit)
}
