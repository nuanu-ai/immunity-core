//! `immunity history` as a command of the contract: reads a process's ancestors, descendant
//! starts, and file events, or the file events about a path, through `history::read` and prints
//! `History` or `Failure` in the form asked.

use crate::command_output;
use crate::history::{self, HistoryArgs};
use crate::outcome;
use std::process::ExitCode;

/// Answers `immunity history` in the form asked, or fails as every command of the contract does.
pub fn history_cmd(args: &HistoryArgs) -> ExitCode {
    match history::read(args, crate::figures::now_secs()) {
        Ok(h) => command_output::print("history", args.form, &h, |h| {
            crate::history_text::history(h, &crate::screen::Screen::of_stdout())
        }),
        Err(why) => command_output::fail(
            "history",
            args.form,
            outcome::error(
                "log_unreadable",
                "the event log could not be read, so no history was read",
                match args.target {
                    history::Target::Path(_) => "immunity history --path <path> --json",
                    _ => "immunity history --instance <word> --json",
                },
                &why,
            ),
            1,
        ),
    }
}
