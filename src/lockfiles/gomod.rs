//! The reader of `go.mod`. The grammar is written at go.dev/ref/mod ("go.mod files") and is what
//! `modfile.Parse` of golang.org/x/mod takes for a main module. The parser is our own code: macOS
//! ships none, the allowlist holds none, and no Rust crate for it is widely used. It is tested on
//! the reference's own samples, `tests/gomod/`.
//!
//! It refuses what `modfile.Parse` refuses, a string in backquotes among it: that page allows one,
//! and `modfile` takes no quote but the double one. It is stricter in three places. Of the escapes
//! in a string only `\"` and `\\` are read, since of any other the page and `modfile` make different
//! text. A file with no `module` is for editing and builds nothing. And a file that says two things
//! of one module, two versions required, a version both required and excluded or two replacements,
//! is one Go's command changes or stops at. A file refused is a failed reading, so nothing is said
//! to be not affected by it.

use super::requirements::UNLISTED;
use super::{At, Dep, Parsed, Source};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

/// The directives that may head a block in parentheses.
const BLOCKS: [&str; 8] = [
    "module", "godebug", "require", "exclude", "replace", "retract", "tool", "ignore",
];
/// From this version of Go on, `go.mod` requires every module that provides a package the main
/// module's packages or tests import, so the file alone lists what is built. A release candidate
/// or a beta of it is before it.
const LISTS_ALL: (u64, u64, bool) = (1, 17, true);
/// `GoVersionRE` of `modfile`.
static GO_VERSION: LazyLock<regex::Regex> = LazyLock::new(|| {
    regex::Regex::new(r"^([1-9][0-9]*)\.(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))?([a-z]+[0-9]+)?$")
        .expect("a fixed pattern")
});

/// `go.mod`: each `require` is the module at its version, at its line, after this file's
/// `replace`. One that names the required version wins over one that names none, and it is applied
/// once. A module on its right side takes the place of the required one, and a folder makes it an
/// entry from a path. With no `go` line, or one below 1.17, the file does not list every module
/// that is built, and it is read in part: the dependencies it does not list are not told, as for a
/// `requirements.txt` that is no lock.
pub(super) fn gomod(text: &str) -> Parsed {
    let Some(file) = parse(text).filter(|f| f.module) else {
        return Parsed::Failed;
    };
    let deps = (file.requires.into_iter()).map(|(path, (line, version))| {
        let by = (file.replaces.get(&(path.clone(), Some(version.clone()))))
            .or_else(|| file.replaces.get(&(path.clone(), None)));
        let (name, version, source) = match by.cloned() {
            None => (path, version, Source::Registry),
            Some((_, None)) => (path, version, Source::Path),
            Some((by, Some(at))) => (by, at, Source::Registry),
        };
        Dep {
            at: At::Line(line),
            name,
            version: Some(version),
            source,
        }
    });
    let whole = file.go.is_some_and(|go| go >= LISTS_ALL);
    let unknown = (!whole).then(|| UNLISTED.to_string());
    Parsed::Deps("Go", deps.collect(), unknown.into_iter().collect())
}

/// A module's path and a version. `None` is every version on the left side of a `replace`, and a
/// folder on its right.
type Module = (String, Option<String>);

#[derive(Default)]
struct File {
    /// Whether it has a `module`.
    module: bool,
    /// The first two numbers of the `go` line, and whether it names a release and not what comes
    /// before one.
    go: Option<(u64, u64, bool)>,
    /// Each required module with its line and its version.
    requires: BTreeMap<String, (usize, String)>,
    excludes: BTreeSet<(String, String)>,
    replaces: BTreeMap<Module, Module>,
}

/// The directives of a file; `None` for a file `modfile.Parse` would refuse, or that says two
/// things of one module.
fn parse(text: &str) -> Option<File> {
    let (mut file, mut toolchain) = (File::default(), false);
    statements(text, |line, verb, args| {
        match (verb, args) {
            ("module", [path]) if !file.module => {
                file.module = !path.text()?.is_empty();
            }
            ("go", [Token::Word(v)]) if file.go.is_none() => {
                let v = GO_VERSION.captures(v)?;
                file.go = Some((v[1].parse().ok()?, v[2].parse().ok()?, v.get(5).is_none()));
            }
            ("toolchain", [Token::Word(t)]) if !toolchain => {
                (["default", "go1"].contains(t) || t.starts_with("go1.")).then_some(())?;
                toolchain = true;
            }
            ("godebug", [setting @ Token::Word(_)]) if setting.text()?.contains('=') => {}
            ("tool" | "ignore", [path]) => {
                path.text()?;
            }
            ("require", [path, v]) => {
                let (path, v) = module_at(path, v)?;
                let held = file.requires.entry(path).or_insert((line, v.clone()));
                (held.1 == v).then_some(())?;
            }
            ("exclude", [path, v]) => {
                file.excludes.insert(module_at(path, v)?);
            }
            // `modfile` does not hold a retracted version to its form.
            ("retract", [v]) => {
                v.text()?;
            }
            ("retract", [open, low, comma, high, close])
                if open.is("[") && comma.is(",") && close.is("]") =>
            {
                low.text().and(high.text())?;
            }
            ("replace", args) => {
                let (of, by) = replace(args)?;
                let held = file.replaces.entry(of).or_insert(by.clone());
                (*held == by).then_some(())?;
            }
            _ => return None,
        }
        Some(())
    })?;
    let excluded = |(path, (_, v)): (&String, &(usize, String))| {
        file.excludes.contains(&(path.clone(), v.clone()))
    };
    (!file.requires.iter().any(excluded)).then_some(file)
}

fn replace(args: &[Token]) -> Option<(Module, Module)> {
    let arrow = args.iter().position(|t| t.is("=>"))?;
    let of = match &args[..arrow] {
        [path] => (module_path(path)?.0.to_string(), None),
        [path, v] => module_at(path, v).map(|(path, v)| (path, Some(v)))?,
        _ => return None,
    };
    let folder = |t: &str| {
        [".", ".."].contains(&t) || ["/", "./", "../"].iter().any(|start| t.starts_with(start))
    };
    let by = match &args[arrow + 1..] {
        // A path with a backslash is one of Windows, which `modfile` refuses elsewhere.
        [to] if folder(to.text()?) && !to.text()?.contains('\\') => (to.text()?.to_string(), None),
        // The path of a replacement is not held to its version's major number.
        [to, v] if !folder(to.text()?) => (
            module_path(to)?.0.to_string(),
            Some(version_of(v)?.to_string()),
        ),
        _ => return None,
    };
    Some((of, by))
}

/// A module's path, of the characters Go allows in one, with the major number it ends in (`major`).
fn module_path<'a>(token: &'a Token) -> Option<(&'a str, Option<&'a str>)> {
    let path = token.text()?;
    let known = |c: u8| c.is_ascii_alphanumeric() || b"-._~/".contains(&c);
    (!path.is_empty() && path.bytes().all(known)).then_some(())?;
    Some((path, major(path)?))
}

/// A version in its canonical form, `v1.2.3`, with no build metadata but `+incompatible`.
fn version_of<'a>(token: &'a Token) -> Option<&'a str> {
    let v = token.text()?;
    let parsed = semver::Version::parse(v.strip_prefix('v')?).ok()?;
    (["", "incompatible"].contains(&parsed.build.as_str())).then_some(v)
}

/// A module at a version whose major number is the one its path names (`module.CheckPathMajor`):
/// for a path that names none, 0, 1 or any with `+incompatible`.
fn module_at(path: &Token, version: &Token) -> Option<(String, String)> {
    let ((path, major), version) = (module_path(path)?, version_of(version)?);
    let number = version[1..].split('.').next()?;
    let fits = match major {
        None => ["0", "1"].contains(&number) || version.ends_with("+incompatible"),
        // Old releases of Go wrote a commit of a `.v1` path so.
        Some("1") if version.starts_with("v0.0.0-") => true,
        Some(major) => major == number,
    };
    fits.then(|| (path.to_string(), version.to_string()))
}

/// The major number a path ends with, `/v2` and up or gopkg.in's `.v0` and up
/// (`module.SplitPathVersion`): `Some(None)` for a path with none, `None` for a wrong one.
fn major(path: &str) -> Option<Option<&str>> {
    let digits = |n: &str| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
    if path.starts_with("gopkg.in/") {
        let path = path.strip_suffix("-unstable").unwrap_or(path);
        let (_, n) = path.rsplit_once(".v")?;
        return (digits(n) && (n == "0" || !n.starts_with('0'))).then_some(Some(n));
    }
    let last = path.rsplit_once("/v").map_or("", |(_, last)| last);
    if last.is_empty() || !last.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Some(None);
    }
    (digits(last) && !last.starts_with('0') && last != "1").then_some(Some(last))
}

/// Gives each line that holds a directive to `each`: its number, the directive, for a line of a
/// block its block's, and what follows. `None` when `each` gives it, for a line that cannot be
/// read, a block of an unknown directive, and one not closed.
fn statements(text: &str, mut each: impl FnMut(usize, &str, &[Token]) -> Option<()>) -> Option<()> {
    let mut block = None::<&str>;
    for (i, line) in text.split('\n').enumerate() {
        let tokens = tokens(line)?;
        match (block, tokens.as_slice()) {
            (_, []) => {}
            (Some(_), [close, rest @ ..]) if close.is(")") => {
                rest.is_empty().then_some(())?;
                block = None;
            }
            (Some(verb), args) => each(i + 1, verb, args)?,
            (None, [Token::Word(verb), rest @ ..]) => match rest {
                [open] if open.is("(") && BLOCKS.contains(verb) => block = Some(verb),
                [open, close] if open.is("(") && close.is(")") && BLOCKS.contains(verb) => {}
                args => each(i + 1, verb, args)?,
            },
            (None, _) => return None,
        }
    }
    block.is_none().then_some(())
}

#[derive(Debug, PartialEq)]
enum Token<'a> {
    /// As written: a word, or one character of punctuation.
    Word(&'a str),
    /// What stands between double quotes.
    Quoted(String),
}

const PUNCTUATION: &str = "()[]{},";

impl Token<'_> {
    fn is(&self, word: &str) -> bool {
        matches!(self, Token::Word(w) if *w == word)
    }

    /// The token as a value. A word that holds a quote, or is punctuation, is none.
    fn text(&self) -> Option<&str> {
        match self {
            Token::Word(w) => {
                (!w.contains(|c| "\"'`".contains(c) || PUNCTUATION.contains(c))).then_some(w)
            }
            Token::Quoted(text) => Some(text),
        }
    }
}

/// The tokens of one line, up to its comment. No string goes over a line's end.
fn tokens(line: &str) -> Option<Vec<Token<'_>>> {
    let (mut out, mut rest) = (Vec::new(), line);
    loop {
        rest = rest.trim_start_matches([' ', '\t', '\r']);
        let first = match rest.chars().next() {
            Some(c) if !rest.starts_with("//") => c,
            _ => return Some(out),
        };
        if first == '"' {
            let (mut text, mut chars) = (String::new(), rest[1..].chars());
            loop {
                match chars.next()? {
                    '"' => break,
                    '\\' => {
                        text.push(chars.next().filter(|c| ['"', '\\'].contains(c))?);
                    }
                    c => text.push(c),
                }
            }
            out.push(Token::Quoted(text));
            rest = chars.as_str();
            continue;
        }
        let ends = |&(i, c): &(usize, char)| {
            " \t\r".contains(c) || PUNCTUATION.contains(c) || rest[i..].starts_with("//")
        };
        let end = match PUNCTUATION.contains(first) {
            true => 1,
            false => rest.char_indices().find(ends).map_or(rest.len(), |e| e.0),
        };
        let (word, after) = rest.split_at(end);
        if word.contains("/*") || word.contains(|c: char| c.is_whitespace() || c.is_control()) {
            return None;
        }
        out.push(Token::Word(word));
        rest = after;
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{Dir, read_one};
    use super::super::{LOCKFILE_KIND, NOT_TOLD};
    use super::{File, parse};
    use crate::store::{Cause, Lack};

    /// A file of the reference's own samples (`tests/gomod/NOTICE`).
    fn sample(file: &str) -> Option<File> {
        let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/gomod/testdata");
        parse(&std::fs::read_to_string(format!("{folder}/{file}")).unwrap())
    }

    /// What a file says of its modules: `require`, then `replace`.
    fn said(file: &File) -> Vec<String> {
        let at = |v: &Option<String>| v.as_ref().map_or(String::new(), |v| format!(" {v}"));
        let requires = (file.requires.iter()).map(|(path, (_, v))| format!("{path} {v}"));
        let replaces = (file.replaces.iter())
            .map(|((of, v), (by, w))| format!("{of}{} => {by}{}", at(v), at(w)));
        requires.chain(replaces).collect()
    }

    /// The entries of a `go.mod` with this text, `name version` or `name (path) version`, and whether it was read in full, in part or not at all.
    fn entries(tag: &str, text: &str) -> (Vec<String>, &'static str) {
        let dir = Dir::new(tag, &[("go.mod", text)]);
        let (o, said) = dir.read();
        let of = |s: &String| {
            let mut parts = s.strip_prefix("Go/")?.split('|');
            let (name, predicate, object) = (parts.next()?, parts.next()?, parts.next()?);
            (predicate == "has_version").then(|| format!("{name} {object}"))
        };
        let how = match (o.completeness, o.gap.cause) {
            ("full", None) => "full",
            (_, Some(Cause::Failed)) => "failed",
            _ => {
                assert_eq!(o.gap.lacks, [Lack::new(NOT_TOLD, Some("go.mod"))]);
                "part"
            }
        };
        assert_eq!(said.is_empty(), how == "failed", "{said:?}");
        (said.iter().filter_map(of).collect(), how)
    }

    #[test]
    fn each_of_the_references_samples_is_read_or_refused_as_go_does_with_what_it_says() {
        // Refused: an unknown directive, a second `module`, a `require` with no version.
        for file in [
            "block.in",
            "block.golden",
            "comment.in",
            "comment.golden",
            "rule1.golden",
        ] {
            assert!(sample(file).is_none(), "{file}");
        }
        let replaced = [
            "xyz => my/other/xyz v1.5.4",
            "xyz v1.2.3 => /tmp/z",
            "xyz v1.3.4 => my/xyz v1.3.4-me",
            "xyz v1.4.5 => /tmp/my dir",
            "xyz v1.5.6 => my/xyz v1.5.6",
        ];
        let odd = [
            "w v1.0.0 => ./a,",
            "w v1.0.1 => ./a()",
            "w v1.0.2 => ./a[]",
            "w v1.0.3 => ./a{}",
            "xyz v1.2.3 => /tmp/z",
            "xyz v1.3.4 => my/xyz v1.3.4-me",
        ];
        let gopkg = [
            "gopkg.in/mgo.v2 v2.0.0-20160818020120-3f83fa500528",
            "gopkg.in/yaml.v2 v2.2.1",
        ];
        for (file, module, expected) in [
            ("empty.in", false, &[][..]),
            ("empty.golden", false, &[]),
            ("goline.in", false, &[]),
            ("goline.golden", false, &[]),
            ("module.in", true, &[]),
            ("module.golden", true, &[]),
            ("retract.in", true, &[]),
            ("retract.golden", true, &[]),
            ("replace.in", true, &odd),
            ("replace.golden", true, &odd),
            ("replace2.in", true, &replaced),
            ("replace2.golden", true, &replaced),
            ("gopkg.in.golden", true, &gopkg),
            ("issue70632.in", true, &["golang.org/x/time v0.8.0"]),
            ("issue70632.golden", true, &["golang.org/x/time v0.8.0"]),
        ] {
            let read = sample(file).expect(file);
            assert_eq!(said(&read), expected, "{file}");
            assert_eq!(read.module, module, "{file}");
        }
    }

    #[test]
    fn a_go_or_toolchain_line_is_taken_or_refused_as_go_does() {
        for (line, taken) in [
            ("go", false),
            ("go 1", false),
            ("go 1.22", true),
            ("go 1.22.333", true),
            ("go 1.2.3", true),
            ("go 1.2rc1", true),
            ("go 1.2beta1", true),
            ("go 1.2 3.4", false),
            ("go 1.2.beta1", false),
            ("go v1.2", false),
            ("go v1.2.3", false),
            ("go v1.2rc1", false),
            ("go v1.2beta1", false),
            ("go v1.2.beta1", false),
            ("toolchain go1.2", true),
            ("toolchain go1.2.3", true),
            ("toolchain go1.2rc1", true),
            ("toolchain go1.2rc1-gccgo", true),
            ("toolchain default", true),
            ("toolchain inconceivable!", false),
        ] {
            assert_eq!(
                parse(&format!("module m\n{line}")).is_some(),
                taken,
                "{line}"
            );
        }
    }

    #[test]
    fn punctuation_is_its_own_token_inside_a_word_and_in_a_block() {
        // `require ()` is an empty block. Of a bracket inside a path nothing is required.
        assert!(parse("module m\nrequire ()").is_some());
        assert!(parse("module m\nretract[v1.0.0,v1.1.0]").is_some());
        for bad in [
            "require []{},",
            "require a[b]c{d}e,",
            "require (\n\ta[b]\n)",
            "require [v1.0.0, v1.1.0)",
            "require a[b] v1.0.0",
        ] {
            assert!(parse(&format!("module m\n{bad}")).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_required_module_is_said_as_written_at_its_line_and_a_replaced_one_as_what_replaces_it() {
        let text = r#"// invented
module "example.com/app" // the project
go 1.22.3
toolchain go1.22.4
godebug default=go1.21
require example.com/plain v1.2.3
require (
	"example.com/quoted" "v0.0.0-20210101000000-abcdefabcdef" // indirect

	example.com/Old v2.0.0+incompatible// indirect
	example.com/two/v2 v2.1.0
	example.com/all v1.0.0
	example.com/dir v1.0.0
	example.com/abs v1.0.0
)
exclude example.com/plain v1.2.4
replace (
	example.com/two/v2 => example.com/never v1.0.0
	example.com/two/v2 v2.1.0 => example.com/one/v3 v3.0.0
	example.com/plain v0.9.9 => example.com/unused v1.0.0
	example.com/all => example.com/fork v1.5.0
	example.com/dir => ../dir
	example.com/abs v1.0.0 => "/tmp/my dir"
)
retract [v1.0.0, v1.1.0]
tool example.com/plain/cmd
ignore ./web
"#;
        let (mut said, reason) = read_one("gomod", "go.mod", &text.replace('\n', "\r\n"));
        let at = "dev/shop/go.mod";
        let mut expected: Vec<String> = [
            ("example.com/plain", "v1.2.3", 6),
            (
                "example.com/quoted",
                "v0.0.0-20210101000000-abcdefabcdef",
                8,
            ),
            ("example.com/Old", "v2.0.0+incompatible", 10),
            ("example.com/one/v3", "v3.0.0", 11),
            ("example.com/fork", "v1.5.0", 12),
            ("example.com/dir (path)", "v1.0.0", 13),
            ("example.com/abs (path)", "v1.0.0", 14),
        ]
        .iter()
        .flat_map(|(name, version, line)| {
            [
                format!("Go/{name}|has_version|{version}|{at}:{line}"),
                format!("Go/{name}|part_of|checkout|{at}:{line}"),
            ]
        })
        .collect();
        expected.sort();
        said.sort();
        assert_eq!((said, reason), (expected, None));
    }

    #[test]
    fn a_replacement_is_applied_once_and_may_name_another_version_of_the_same_module() {
        for (replace, built) in [
            (
                "replace example.com/m => example.com/m v1.2.0",
                "example.com/m v1.2.0",
            ),
            (
                "replace example.com/m => example.com/n v1.0.0\n\
                 replace example.com/n => example.com/o v1.0.0",
                "example.com/n v1.0.0",
            ),
        ] {
            let text = format!("module a\ngo 1.22\nrequire example.com/m v1.0.0\n{replace}\n");
            assert_eq!(
                entries("gomod-replace", &text),
                (vec![built.to_string()], "full"),
                "{replace}"
            );
        }
    }

    #[test]
    fn a_go_mod_that_says_two_things_of_one_module_fails_and_one_that_repeats_itself_does_not() {
        let head = "module a\ngo 1.22\nrequire example.com/m v1.0.0\n";
        for (more, fails) in [
            ("require example.com/m v1.0.0 // indirect", false),
            ("require (\nexample.com/m v1.2.0 // indirect\n)", true),
            ("exclude example.com/m v1.2.0", false),
            (
                "exclude example.com/m v1.2.0\nexclude example.com/m v1.2.0",
                false,
            ),
            ("exclude example.com/m v1.0.0", true),
            (
                "replace example.com/n => ./n\nreplace example.com/n => ./n",
                false,
            ),
            (
                "replace example.com/n => ./n\nreplace example.com/n => ./o",
                true,
            ),
            (
                "replace example.com/n v1.0.0 => ./n\nreplace example.com/n v1.1.0 => ./o",
                false,
            ),
            (
                "replace example.com/n => ./n\nreplace example.com/n v1.1.0 => ./o",
                false,
            ),
            (
                "replace example.com/n => example.com/o v1.0.0\n\
                 replace example.com/n => example.com/o v1.1.0",
                true,
            ),
        ] {
            let expected = match fails {
                true => (vec![], "failed"),
                false => (vec!["example.com/m v1.0.0".to_string()], "full"),
            };
            assert_eq!(
                entries("gomod-twice", &format!("{head}{more}\n")),
                expected,
                "{more}"
            );
        }
    }

    #[test]
    fn a_go_mod_that_does_not_list_all_that_is_built_is_read_in_part_with_what_it_lists() {
        for (go, how) in [
            ("", "part"),
            ("go 1.9", "part"),
            ("go 1.16.15", "part"),
            ("go 1.17beta1", "part"),
            ("go 1.17rc1", "part"),
            ("go 1.17", "full"),
            ("go 1.17.0", "full"),
            ("go 1.18rc1", "full"),
            ("go 1.100", "full"),
            ("go 2.0", "full"),
        ] {
            let text = format!("module a\n{go}\nrequire example.com/m v1.0.0\n");
            assert_eq!(
                entries("gomod-part", &text),
                (vec!["example.com/m v1.0.0".into()], how),
                "{go}"
            );
        }
    }

    #[test]
    fn a_workspace_above_a_go_mod_leaves_it_read_in_part_until_it_goes() {
        // The checkout is `dev/shop` of the home folder, two folders below it.
        let text = "module a\ngo 1.22\nrequire example.com/m v1.0.0\n";
        for work in ["go.work", "dev/go.work"] {
            let home = Dir::new("gowork", &[("dev/shop/go.mod", text), (work, "")]);
            let mut checkout = home.checkout();
            checkout.path = checkout.path.join("dev/shop");
            let read = || super::super::open(&checkout).unwrap();
            assert!(
                read().files().is_none(),
                "{work}: an unchanged go.mod is read again"
            );
            let o = read().read("checkout:machine:mac/dev/shop");
            assert_eq!(o.completeness, "partial", "{work}");
            assert_eq!(
                o.gap.lacks,
                [Lack::new(LOCKFILE_KIND, Some("go.work"))],
                "{work}"
            );
            assert!(o.statements.iter().any(|s| s.object == "v1.0.0"), "{work}");
            std::fs::remove_file(home.0.join(work)).unwrap();
            assert!(read().files().is_some(), "{work}");
            let o = read().read("checkout:machine:mac/dev/shop");
            assert_eq!(o.completeness, "full", "{work}");
        }
        // It chooses nothing for a project with no `go.mod`.
        let lock = "version = 4\n";
        let home = Dir::new(
            "gowork-rust",
            &[("dev/shop/Cargo.lock", lock), ("go.work", "")],
        );
        let mut checkout = home.checkout();
        checkout.path = checkout.path.join("dev/shop");
        assert!(super::super::open(&checkout).unwrap().files().is_some());
    }

    #[test]
    fn a_go_mod_that_cannot_be_read_whole_is_a_failed_reading_that_names_it_and_gives_no_module() {
        let good = "module a\ngo 1.22\nrequire example.com/m v1.0.0\n";
        for bad in [
            "surprise attack",
            "x y (\n\tz\n)",
            "\"require\" example.com/n v1.0.0",
            "require (\nexample.com/n v1.0.0",
            "require (\nexample.com/n v1.0.0\n) x",
            "go (\n1.22\n)",
            ")",
            "(",
            "require",
            "require example.com/n",
            "require example.com/n v1.0.0 v1.1.0",
            "require example.com/n latest",
            "require example.com/n 1.0.0",
            "require example.com/n v1.2",
            "require example.com/n v1.0.0+meta",
            "require example.com/n v2.0.0",
            "require example.com/n/v2 v3.0.0",
            "require example.com/n/v1 v1.0.0",
            "require example.com/n/v02 v2.0.0",
            "require example.com/n/v2.1 v2.1.0",
            "require gopkg.in/n v1.0.0",
            "require gopkg.in/n.v2 v3.0.0",
            // `module.CheckPathMajor`: of the other majors, `.v1` takes a `v0.0.0-` commit alone.
            "require gopkg.in/n.v1 v2.0.0",
            // `module.SplitPathVersion`: a major is digits, one at least. No version is held to it
            // here, so the path alone is what Go refuses.
            "replace gopkg.in/n.v => ./n",
            "replace example.com/n/v2.1 => ./n",
            // `parseStmt`: a bracket with more after it opens no block, it is an argument.
            "require ( example.com/n",
            "require \"example.com/n v1.0.0",
            "require `example.com/n` v1.0.0",
            "replace example.com/n => `./n`",
            "tool `example.com/n`",
            "require \"example.com/\\x6e\" v1.0.0",
            "require 'example.com/n' v1.0.0",
            "require \"example.com/n (git)\" v1.0.0",
            "require example.com/n\u{a0}v1.0.0",
            "require example.com/n v1.0.0 /* no */",
            "exclude example.com/n",
            "exclude example.com/n \"\"",
            "exclude example.com/n 1.0.0",
            "exclude example.com/n/v2 v1.2.3",
            "exclude example.com/n v2.3.4",
            "replace <-!!!",
            "replace example.com/n",
            "replace example.com/n => example.com/o",
            "replace example.com/n => example.com/o@v1.1.0",
            "replace example.com/n 1.0.0 => example.com/n 1.1.0",
            "replace example.com/n => ./o v1.0.0",
            "replace example.com/n => ./o\\n",
            "replace example.com/n => \"./o\\\\n\"",
            "replace example.com/n => o v1.0.0 v1.1.0",
            "replace example.com/n \"=>\" ./o",
            "replace => ./o",
            "go 1.22",
            "toolchain default\ntoolchain default",
            "module b",
            "godebug default",
            "godebug \"a=b\"",
            "retract v1.2.3 v1.2.4",
            "retract (v1.2.3, v1.2.4]",
            "retract v1.2.3 (\n\tkey1 value1\n)",
            "retract [v1.0.0 v1.1.0]",
            "tool",
            "ignore a b",
            // `readToken`: a bare word holds no `/*`, and no white space or control character.
            "ignore ./web/*",
            "ignore ./web\u{a0}",
            "ignore ./web\u{1}",
        ] {
            assert_eq!(
                entries("gomod-bad", &format!("{good}{bad}\n")),
                (vec![], "failed"),
                "{bad}"
            );
        }
        // Nothing is built of a file with no `module`, or with one that names none.
        for none in [
            "",
            "module \"\"\ngo 1.22\n",
            "go 1.22\n",
            "go 1.22\nrequire example.com/m v1.0.0\n",
        ] {
            assert_eq!(entries("gomod-bad", none), (vec![], "failed"), "{none}");
        }
        // The majors a path names, and gopkg.in's own.
        for fine in [
            "example.com/n/v2 v2.0.0",
            "example.com/v v1.0.0",
            "example.com/n/v2/sub v0.1.0",
            "gopkg.in/n.v0 v0.1.0",
            "gopkg.in/n.v1 v0.0.0-20210101000000-abcdefabcdef",
            "gopkg.in/n.v2-unstable v2.0.0",
        ] {
            assert_eq!(
                entries("gomod-bad", &format!("{good}require {fine}\n"))
                    .0
                    .len(),
                2,
                "{fine}"
            );
        }
    }
}
