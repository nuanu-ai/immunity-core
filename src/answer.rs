//! The one rule of forms for the seven commands of the contract, and their one form of failure.
//!
//! A command of the contract answers with one message of the schema, in three projections:
//! `--proto` prints it as binary protobuf, `--json` as one line of JSON, and with neither it is
//! text for a person, rendered from that message alone (`text.rs`). A person, an agent and a
//! program are given the same thing.
//!
//! A failure is the message `Failure` in the same three projections, except that for a person it
//! is on stderr and nothing is on stdout. Its exit code says which kind of failure it is, and a
//! reader checks it first. Every failure of the seven commands goes through `command_output::fail`.

/// The most characters of text from a source in one field. A longer text ends in `…`.
pub const TEXT_CAP: usize = 256;

/// The form a command of the contract answers in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// Text for a person, rendered from the message: what is printed when no form is named.
    Text,
    /// The message as one line of JSON, `--json`.
    Json,
    /// The message as binary protobuf, `--proto`.
    Proto,
}

/// The options every command of the contract accepts, including those read on a bad command line.
#[derive(Default)]
pub struct Options {
    store: Option<std::path::PathBuf>,
    named: Option<Form>,
}

impl Options {
    /// The command-specific parser consumes its own operands. Keep reading after the first
    /// error so a later form still applies, but never take an operand for a flag.
    pub fn read<I: Iterator<Item = String>>(
        &mut self,
        mut it: I,
        mut other: impl FnMut(String, &mut I) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut error = None;
        while let Some(arg) = it.next() {
            let result = match arg.as_str() {
                "--store" => value(&mut it, &arg).map(|value| self.store = Some(value.into())),
                "--json" => self.name(Form::Json),
                "--proto" => self.name(Form::Proto),
                _ => other(arg, &mut it),
            };
            if let Err(e) = result {
                error.get_or_insert(e);
            }
        }
        error.map_or(Ok(()), Err)
    }

    fn name(&mut self, form: Form) -> Result<(), String> {
        if self.named.is_some_and(|named| named != form) {
            // A failure naming both forms is given as JSON in either order.
            self.named = Some(Form::Json);
            Err("--json and --proto each name the form of the answer; give one".to_string())
        } else {
            self.named = Some(form);
            Ok(())
        }
    }

    pub fn form(&self) -> Form {
        self.named.unwrap_or(Form::Text)
    }

    pub fn store(&self) -> Result<std::path::PathBuf, String> {
        self.store
            .clone()
            .map_or_else(crate::store::default_store, Ok)
    }

    /// Whether `--store` was given, for a command that reads no store and refuses it.
    pub fn store_named(&self) -> bool {
        self.store.is_some()
    }
}

/// Takes the next argument as the value of `arg`, or fails naming the flag.
pub fn value(it: &mut impl Iterator<Item = String>, arg: &str) -> Result<String, String> {
    it.next().ok_or(format!("{arg} needs a value"))
}
