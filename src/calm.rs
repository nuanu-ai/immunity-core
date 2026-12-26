//! When an answer may be calm: one place decides it, for the text and for the pages. A calm
//! statement (the green mark of `screen::calm`, a row of what is read that says "read in full")
//! is printed only with a `Calm`, and only `calm` makes one, from grounds that each caller
//! states by name. So a new calm statement does not compile until it says what it rests on.

/// What a calm statement rests on. No `Default`: whoever makes one answers each by name.
pub struct Grounds {
    /// What it speaks of was looked at recently enough to speak for now.
    pub fresh: bool,
    /// All of what it speaks of was looked at.
    pub whole: bool,
}

/// Leave to say it, once.
#[derive(Debug)]
pub struct Calm(());

/// Leave to be calm: on both grounds, or none.
pub fn calm(g: &Grounds) -> Option<Calm> {
    (g.fresh && g.whole).then_some(Calm(()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_calm_statement_needs_both_its_grounds() {
        for (fresh, whole, given) in [
            (true, true, true),
            (true, false, false),
            (false, true, false),
            (false, false, false),
        ] {
            assert_eq!(calm(&Grounds { fresh, whole }).is_some(), given);
        }
    }
}
