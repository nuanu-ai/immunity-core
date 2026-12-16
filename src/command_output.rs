//! Printing an answer or a failure of a command of the contract, and running a read command whole.
//!
//! `print`, `fail` and `fail_as` write the contract's messages in the form asked (`answer::Form`),
//! and `command` and `command_told` run a read of the store and print its answer, refusal or
//! failure through them.

use crate::answer::Form;
use crate::contract::v1;
use crate::known::Refused;
use crate::outcome::{self, EXIT_STORE};
use crate::screen::Screen;
use crate::{store, text};
use prost::Message;
use rusqlite::Connection;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

/// Prints the answer in the form asked: the text for a person is `text` of the same message.
pub fn print<M: Message + serde::Serialize>(
    op: &str,
    form: Form,
    answer: &M,
    text: impl FnOnce(&M) -> String,
) -> ExitCode {
    let written = match form {
        Form::Proto => std::io::stdout().write_all(&answer.encode_to_vec()),
        Form::Json => match serde_json::to_string(answer) {
            Ok(line) => writeln!(std::io::stdout(), "{line}"),
            Err(e) => {
                return fail(
                    op,
                    form,
                    outcome::error(
                        "store_unreadable",
                        "the answer holds a value this build cannot print; nothing was changed",
                        "",
                        &e.to_string(),
                    ),
                    EXIT_STORE,
                );
            }
        },
        Form::Text => std::io::stdout().write_all(text(answer).as_bytes()),
    };
    match written {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

/// Every failure of a command of the contract: the message `Failure`, binary or JSON on stdout,
/// or for a person on stderr with nothing on stdout; and the exit code given, which says which
/// kind of failure it is. What its detail repeats of what it was given, an argument, a key or a
/// value a caller sent, is cut here, as it is printed, in every form (`secrets::Text`).
pub fn fail(op: &str, form: Form, error: v1::Error, exit: u8) -> ExitCode {
    fail_as(op, form, error, exit, |failure| {
        text::failure(failure, &Screen::of_stderr())
    })
}

/// The same, with the text for a person made by `text`: for a misuse, whose right form is made
/// from the command line as typed (`usage::misuse`), which the message does not hold.
pub fn fail_as(
    op: &str,
    form: Form,
    mut error: v1::Error,
    exit: u8,
    text: impl FnOnce(&v1::Failure) -> String,
) -> ExitCode {
    error.detail_text = error
        .detail_text
        .as_deref()
        .map(|s| crate::secrets::said(&crate::contract::unescape(s)));
    let failure = v1::Failure {
        operation: op.to_string(),
        ok: false,
        errors: vec![error],
    };
    match form {
        Form::Proto => {
            let _ = std::io::stdout().write_all(&failure.encode_to_vec());
        }
        // A failure holds no enum, so it always prints.
        Form::Json => {
            if let Ok(line) = serde_json::to_string(&failure) {
                println!("{line}");
            }
        }
        Form::Text => eprint!("{}", text(&failure)),
    }
    ExitCode::from(exit)
}

/// Answers a command of the contract in the form asked (`print`), with `text` the text
/// for a person of the message; a refusal as a misuse, and a store that cannot be read, as every
/// failure of the contract is told (`fail`). `ask` turns the question into the answer, in
/// one read transaction so that it is of one state of the store.
pub fn command<M: Message + serde::Serialize>(
    op: &str,
    store: &Path,
    form: Form,
    ask: impl FnOnce(&Connection, i64) -> rusqlite::Result<Result<M, Refused>>,
    text: impl FnOnce(&M) -> String,
) -> ExitCode {
    command_told(op, store, form, ask, text, |f| {
        text::failure(f, &Screen::of_stderr())
    })
}

/// The same, with `refused` the text for a person of a refusal: for a command whose refusal
/// gives the command to run next made from what was typed (`text::refusal`).
pub fn command_told<M: Message + serde::Serialize>(
    op: &str,
    store: &Path,
    form: Form,
    ask: impl FnOnce(&Connection, i64) -> rusqlite::Result<Result<M, Refused>>,
    text: impl FnOnce(&M) -> String,
    refused: impl FnOnce(&v1::Failure) -> String,
) -> ExitCode {
    command_told_then(op, store, form, ask, |_| {}, text, refused)
}

/// The same, with `then` completing the answer once the store is let go: for what is read apart
/// from the store, with nothing of it held.
pub fn command_told_then<M: Message + serde::Serialize>(
    op: &str,
    store: &Path,
    form: Form,
    ask: impl FnOnce(&Connection, i64) -> rusqlite::Result<Result<M, Refused>>,
    then: impl FnOnce(&mut M),
    text: impl FnOnce(&M) -> String,
    refused: impl FnOnce(&v1::Failure) -> String,
) -> ExitCode {
    // `store::read` opens the store, asks, and closes it before it returns.
    let read = store::read(store, |conn| Ok(ask(conn, crate::figures::now_secs())?));
    match read {
        Ok(Ok(mut m)) => {
            then(&mut m);
            print(op, form, &m, text)
        }
        Ok(Err(r)) => fail_as(op, form, r.error(), crate::outcome::EXIT_USAGE, refused),
        Err(o) => {
            let error = o.error(op, "immunity status --json --store <file>");
            fail(op, form, error, o.exit())
        }
    }
}
