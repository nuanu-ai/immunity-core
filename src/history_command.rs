//! `immunity history` as a command of the contract: reads a process's ancestors, descendant
//! starts, and file events through `history::read` and prints `History` or `Failure` in the form
//! asked.

use crate::command_output;
use crate::history::{self, Failure, HistoryArgs};
use crate::outcome;
use std::process::ExitCode;

const BAD_PLACE: &str = "the place given with --after does not match this process's run or was not found in its event-log segment: run immunity history without --after to start from the process's first recorded image";

/// Answers `immunity history` in the form asked, or fails as every command of the contract does.
pub fn history_cmd(args: &HistoryArgs) -> ExitCode {
    let (error, exit) = match history::read(args, crate::figures::now_secs()) {
        Ok(h) => {
            return command_output::print("history", args.form, &h, |h| {
                crate::history_text::history(h, &crate::screen::Screen::of_stdout())
            });
        }
        Err(Failure::Log(why)) => (
            outcome::error(
                "log_unreadable",
                "the event log could not be read, so no process history was read",
                "immunity history --instance <word> --json",
                &why,
            ),
            1,
        ),
        Err(Failure::Place) => (
            outcome::error(
                "usage",
                BAD_PLACE,
                "immunity history --instance <word> --json",
                "",
            ),
            outcome::EXIT_USAGE,
        ),
    };
    command_output::fail("history", args.form, error, exit)
}
