//! `immunity verdict` as a command of the contract: the responder's verdict about a rule
//! match or a finding, read as the contract's `Verdict` message on standard input, recorded, and
//! answered with `VerdictRecorded` (`contract/immunity/v1/verdict.proto`).
//!
//! A match is named by the position `immunity matches` printed and its rule's name. The core reads
//! the one line at that position from the collector's log again and evaluates it at the one place
//! an event is evaluated (`events::at_line`), so a verdict is about what the core matched. The log
//! keeps about a day: a `suspicious` verdict about a line no longer in it is recorded all the same,
//! marked `event_gone`, so a late decision is not lost (`checked_match`).
//!
//! A verdict may carry `verdict_id`, the responder's id for it, a token (`token`), as an
//! idempotency key: a repeat with the same id gets the first answer and writes nothing, and the
//! same id on another message is refused (`by_id`). Without an id, sameness is by content
//! (`same`).
//!
//! Text from the responder is data: it read files an attacker may have written. Its reason
//! and its case are shown only in `_text` fields, escaped as all such text is, and after the
//! core's own words, never inside them. Its reason is prose: a secret in it is cut where it is
//! kept, as in every text the core keeps (`secrets::Text`), and the verdict lands. Its keys (the
//! case, the store, what it names) are never rewritten: one that holds a secret is refused.

use crate::contract::v1;
use crate::events::{self, AtLine, LineAt};
use crate::finding_answer::Prepared;
use crate::findings::{self, CONFIDENCES, Found};
use crate::known;
use crate::outcome::{self, Outcome};
use crate::secrets::{Text, holds};
use crate::sigma::Rules;
use crate::verdict::{COLUMNS, FORMAT, Kind, PREFIX, recorded, row, tag_to_meet};
use crate::{answer, command_output, store};
use prost::Message;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde_json::{Value, json};
use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;

/// The most bytes a verdict may be. More is refused, never cut.
pub const CAP: usize = 64 << 10;
/// The most Unicode scalar values `reason_text` and `case_text` may hold. Longer is refused,
/// never cut: a reason cut short can say the opposite.
pub const REASON_CHARS: usize = 1000;
pub const CASE_CHARS: usize = 200;
/// The most characters `verdict_id` may hold.
pub const ID_CHARS: usize = 200;

/// Whether an id is a token, as the IETF draft of the `Idempotency-Key` header takes one: 1 to
/// `ID_CHARS` characters of printable ASCII, `!` to `~`, with no backslash. Such an id needs no
/// escaping, so it is kept, shown and asked back exactly as it was sent.
fn token(id: &str) -> bool {
    (1..=ID_CHARS).contains(&id.len())
        && id.bytes().all(|b| (0x21..=0x7e).contains(&b) && b != b'\\')
}
/// How the run id of a verdict begins, in the journal.
const RUN_PREFIX: &str = "verdict-";
const EXAMPLE: &str = "immunity verdict --json < verdict.json";

/// `immunity verdict`.
pub struct VerdictArgs {
    pub store: PathBuf,
    /// The form it reads and answers in, `--proto` or `--json`: never text, since a message is
    /// not typed as text.
    pub form: answer::Form,
    /// The folder the collector's log is read under: `/` unless given another, as for `immunity run`.
    pub system_root: PathBuf,
}

/// Reads the arguments after `verdict`.
pub fn parse(
    it: impl Iterator<Item = String>,
    options: &mut answer::Options,
) -> Result<VerdictArgs, String> {
    let mut root = None;
    options.read(it, |arg, it| {
        match arg.as_str() {
            "--system-root" => root = Some(answer::value(it, &arg)?.into()),
            _ => return Err(format!("unexpected argument: {arg}")),
        }
        Ok(())
    })?;
    // Nothing is read or recorded without a form: standard input would be taken for one.
    let form = options.form();
    if form == answer::Form::Text {
        return Err(
            "immunity verdict reads one message and answers in the same form, which is never text: name it, --proto or --json"
                .to_string(),
        );
    }
    Ok(VerdictArgs {
        store: options.store()?,
        form,
        system_root: root.unwrap_or_else(|| PathBuf::from("/")),
    })
}

/// Why nothing was recorded, as the failure says it, and the exit code.
pub struct Refusal {
    error: Box<v1::Error>,
    exit: u8,
}

impl Refusal {
    /// A refusal with a stable code, the core's words, what was found, and the exit code.
    fn of(code: &str, message: &str, detail: impl Into<String>, exit: u8) -> Refusal {
        Refusal {
            error: Box::new(outcome::error(code, message, EXAMPLE, &detail.into())),
            exit,
        }
    }
}

fn refused(code: &'static str, message: &'static str, detail: impl Into<String>) -> Refusal {
    Refusal::of(code, message, detail, crate::outcome::EXIT_USAGE)
}

fn not_a_verdict(detail: impl Into<String>) -> Refusal {
    refused(
        "not_a_verdict",
        "standard input is not one Verdict of format 1; nothing was recorded",
        detail,
    )
}

/// A failure met on the store, by the one mapping every command tells it by (`outcome::of`).
impl From<Outcome> for Refusal {
    fn from(o: Outcome) -> Refusal {
        Refusal {
            error: Box::new(o.error("verdict", EXAMPLE)),
            exit: o.exit(),
        }
    }
}

impl From<rusqlite::Error> for Refusal {
    fn from(e: rusqlite::Error) -> Refusal {
        outcome::of(&e).into()
    }
}

/// What a verdict names, checked.
enum About {
    Finding(String),
    Match { position: String, rule: String },
}

/// A verdict as read and checked before the store is opened.
struct Sent {
    store_id: String,
    about: About,
    kind: Kind,
    reason: String,
    case: String,
    severity: Option<&'static str>,
    confidence: Option<&'static str>,
    /// The responder's id for this verdict, a token (`token`), kept as sent.
    verdict_id: Option<String>,
    /// The tag of the finding as it was read, kept only when it is the finding's still.
    shown_tag: Option<String>,
}

impl Sent {
    /// The reason and the case as the store keeps them (`secrets::Kept`), and as a retry is
    /// compared on: two reasons that differ only in a secret are the same once cut.
    fn kept(&self) -> (String, String) {
        (
            Text::source(&self.reason).store(),
            Text::source(&self.case).store(),
        )
    }

    /// What it names: a finding, or a match by its position and rule.
    fn named(&self) -> (Option<&str>, Option<&str>, Option<&str>) {
        match &self.about {
            About::Finding(id) => (Some(id.as_str()), None, None),
            About::Match { position, rule } => (None, Some(position.as_str()), Some(rule.as_str())),
        }
    }
}

/// A level as the store words it: `None` for one that is not on the core's scale.
fn level(value: i32) -> Option<&'static str> {
    match v1::Level::try_from(value).ok()? {
        v1::Level::Informational => Some("informational"),
        v1::Level::Low => Some("low"),
        v1::Level::Medium => Some("medium"),
        v1::Level::High => Some("high"),
        v1::Level::Critical => Some("critical"),
        v1::Level::Unspecified | v1::Level::NotStated => None,
    }
}

/// Text with no visible character: only spaces and characters a person cannot see.
fn blank(s: &str) -> bool {
    s.chars()
        .all(|c| c.is_whitespace() || crate::icu::hidden(c))
}

/// Reads one `Verdict`, in the form asked, and checks what can be checked without the store.
/// What this build does not read is refused in either form. Text is never shortened; a secret in
/// the reason is cut where it is kept, and a key that holds one is refused.
fn read(bytes: &[u8], json: bool) -> Result<Sent, Refusal> {
    if bytes.len() > CAP {
        return Err(refused(
            "too_large",
            "the verdict is larger than immunity verdict reads, and it is never cut; nothing was recorded",
            format!("more than {CAP} bytes"),
        ));
    }
    // The reason is prose, cut where it is kept (`Sent::kept`); the keys are checked here. What
    // a refusal repeats of what was sent is cut where the refusal is printed (`command_output::fail`).
    let sent = parsed(bytes, json)?;
    match secret_field(&sent)? {
        Some(field) => Err(holds_secret(field)),
        None => Ok(sent),
    }
}

/// One `Verdict` read in the form asked and checked, as far as it can be without the store.
fn parsed(bytes: &[u8], json: bool) -> Result<Sent, Refusal> {
    let v: v1::Verdict = if json {
        from_json(bytes)?
    } else {
        let v = v1::Verdict::decode(bytes).map_err(|e| not_a_verdict(e.to_string()))?;
        // A field this build does not know, one given twice, or both subjects decode to a
        // message that encodes otherwise.
        if v.encode_to_vec() != bytes {
            return Err(not_a_verdict(
                "it is not the encoding of one Verdict this build reads: a field it does not know, a field given twice, or both a match and a finding",
            ));
        }
        v
    };
    if v.format != FORMAT {
        return Err(not_a_verdict(format!(
            "its format is {}, and this build reads {FORMAT}",
            v.format
        )));
    }
    let about = match v.about {
        Some(v1::verdict::About::Finding(f)) => About::Finding(f.id),
        Some(v1::verdict::About::Match(m)) => About::Match {
            position: m.position,
            rule: m.rule,
        },
        None => return Err(not_a_verdict("it names neither a match nor a finding")),
    };
    let kind = match v1::VerdictKind::try_from(v.kind) {
        Ok(v1::VerdictKind::Suspicious) => Kind::Suspicious,
        Ok(v1::VerdictKind::Harmless) => Kind::Harmless,
        _ => return Err(not_a_verdict("its kind is neither suspicious nor harmless")),
    };
    let severity = v.severity.map(|s| {
        level(s).ok_or_else(|| not_a_verdict("its severity is not a level of the core's"))
    });
    let confidence = v.confidence.map(|c| {
        level(c)
            .filter(|c| CONFIDENCES.contains(c))
            .ok_or_else(|| not_a_verdict("its confidence is not low, medium or high"))
    });
    let (severity, confidence) = match (kind, severity, confidence) {
        (Kind::Suspicious, Some(s), Some(c)) => (Some(s?), Some(c?)),
        (Kind::Suspicious, ..) => {
            return Err(not_a_verdict(
                "a suspicious verdict needs both a severity and a confidence",
            ));
        }
        (Kind::Harmless, None, None) => (None, None),
        (Kind::Harmless, ..) => {
            return Err(not_a_verdict(
                "a harmless verdict carries no severity and no confidence",
            ));
        }
    };
    for (text, limit, empty, long) in [
        (
            &v.reason_text,
            REASON_CHARS,
            "empty_reason",
            "reason_too_long",
        ),
        (&v.case_text, CASE_CHARS, "empty_case", "case_too_long"),
    ] {
        if blank(text) {
            return Err(refused(
                empty,
                "a verdict needs reason_text and case_text, each with a visible character; nothing was recorded",
                "",
            ));
        }
        let n = text.chars().count();
        if n > limit {
            return Err(refused(
                long,
                "reason_text or case_text is longer than a verdict may carry, and it is never cut; nothing was recorded",
                format!("{n} characters, and at most {limit} are taken"),
            ));
        }
    }
    if v.verdict_id.as_deref().is_some_and(|id| !token(id)) {
        return Err(refused(
            "verdict_id_not_a_token",
            "verdict_id, when given, is 1 to 200 characters of printable ASCII, from ! to ~, with no backslash; nothing was recorded",
            "verdict_id",
        ));
    }
    Ok(Sent {
        store_id: v.store_id,
        about,
        kind,
        reason: v.reason_text,
        case: v.case_text,
        severity,
        confidence,
        verdict_id: v.verdict_id,
        shown_tag: v.shown_tag,
    })
}

/// A verdict whose key holds a secret the core recognises is refused before anything is read or
/// written, and the refusal names the field, never what it holds. A key is never cut instead:
/// the case is the responder's reference and what a retry is compared on, and the others
/// name what the verdict is about, so a rewritten one would mean something else. With patterns
/// that did not load, nothing can be checked and nothing is taken.
fn holds_secret(field: &str) -> Refusal {
    refused(
        "holds_secret",
        "a key of the verdict holds what Immunity Core recognises as a secret, and a key is never rewritten; nothing was recorded",
        field,
    )
}

fn unchecked(holds: Result<bool, &'static str>) -> Result<bool, Refusal> {
    holds.map_err(|_| {
        Refusal::of(
            "secrets_unchecked",
            "the patterns Immunity Core recognises secrets by did not load, so the verdict cannot be checked; nothing was recorded",
            "",
            1,
        )
    })
}

/// The first key of a verdict that holds a secret, as read, so a JSON escape hides nothing. Of
/// the message's fields, `reason_text` is prose and is cut where it is kept; `format`, `kind`,
/// `severity` and `confidence` are numbers of a closed list; every other text is a key: the
/// case, the verdict's id, the store and what the verdict names.
fn secret_field(s: &Sent) -> Result<Option<&'static str>, Refusal> {
    let (named, position, rule) = s.named();
    for (field, text) in [
        ("case_text", Some(s.case.as_str())),
        ("verdict_id", s.verdict_id.as_deref()),
        ("store_id", Some(s.store_id.as_str())),
        ("finding.id", named),
        ("match.position", position),
        ("match.rule", rule),
    ] {
        if let Some(text) = text
            && unchecked(holds(text))?
        {
            return Ok(Some(field));
        }
    }
    Ok(None)
}

/// A `Verdict` from JSON, refused whole when it is not exactly one: a key given twice anywhere,
/// or a key the message does not have, at any depth. What the message has is what the generated
/// type prints back, so no list of names is kept by hand.
fn from_json(bytes: &[u8]) -> Result<v1::Verdict, Refusal> {
    let sent: Value = serde_json::from_slice(bytes).map_err(|e| not_a_verdict(e.to_string()))?;
    if let Some(at) = crate::jsonc::twice(bytes).map_err(not_a_verdict)? {
        return Err(not_a_verdict(format!("the key {at} is given twice")));
    }
    let v: v1::Verdict =
        serde_json::from_value(sent.clone()).map_err(|e| not_a_verdict(e.to_string()))?;
    let back = serde_json::to_value(&v).map_err(|e| not_a_verdict(e.to_string()))?;
    if let Some(at) = unknown_key(&sent, &back, "") {
        return Err(not_a_verdict(format!(
            "{at} is not a field of the message, or names a second thing it is about"
        )));
    }
    Ok(v)
}

/// The first key of `sent`, as a JSON pointer, that `back` does not have at the same place.
fn unknown_key(sent: &Value, back: &Value, at: &str) -> Option<String> {
    let (Value::Object(sent), Value::Object(back)) = (sent, back) else {
        return None;
    };
    sent.iter().find_map(|(key, value)| {
        let here = format!("{at}/{key}");
        match back.get(key) {
            None => Some(here),
            Some(b) => unknown_key(value, b, &here),
        }
    })
}

/// Answers `immunity verdict` with a `VerdictRecorded` or a `Failure` in the form named.
pub fn verdict_cmd(args: &VerdictArgs) -> ExitCode {
    match take(args) {
        // The form is binary or JSON (`parse`), so there is no text to give.
        Ok(m) => command_output::print("verdict", args.form, &m, |_| String::new()),
        Err(r) => command_output::fail("verdict", args.form, *r.error, r.exit),
    }
}

/// Reads the verdict, records it in one transaction, and gives what was recorded.
fn take(args: &VerdictArgs) -> Result<v1::VerdictRecorded, Refusal> {
    if std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        return Err(refused(
            "usage",
            "standard input is a terminal; immunity verdict reads one message from a program and asks nothing",
            "",
        ));
    }
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(CAP as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| not_a_verdict(format!("standard input could not be read: {e}")))?;
    taken(args, &bytes, Rules::shipped())
}

/// The verdict in `bytes`, checked against the record of these rules' matches, recorded.
pub(crate) fn taken(
    args: &VerdictArgs,
    bytes: &[u8],
    rules: &Rules,
) -> Result<v1::VerdictRecorded, Refusal> {
    let sent = read(bytes, args.form == answer::Form::Json)?;
    if sent.shown_tag.is_some() && matches!(sent.about, About::Match { .. }) {
        return Err(not_a_verdict(
            "a verdict about a match carries no shown_tag",
        ));
    }
    if !store::exists(&args.store)? {
        return Err(store::absent(&args.store).into());
    }
    let (now, run_id) = crate::covered::stamped_run(RUN_PREFIX);
    // Checked first against the store opened for reading only, so a file that is no store, or is
    // another's, is not written to, and the log is read before the store is held. A store of a
    // published older format is migrated by that opening, as by any command's.
    let of = {
        // One transaction, so what a repeat is answered with is of one state of the store.
        let read = store::open_read_only(&args.store)?;
        let read = read.unchecked_transaction()?;
        this_store(&read, &sent)?;
        // A verdict sent again under its id gets its first answer before anything else can
        // refuse it: its line may have left the log since, or its finding been answered. Nothing
        // is written.
        if let Some(earlier) = by_id(&read, &sent)? {
            return answer(&read, earlier, true, &sent, None, now);
        }
        match &sent.about {
            // `record` refuses one the store does not hold, and then writes nothing.
            About::Finding(_) => None,
            About::Match { position, rule } => {
                let of = checked_match(&read, args, rules, position, rule, sent.kind, now)?;
                Some(of)
            }
        }
    };
    // A short write, as every command that writes a little writes.
    store::write(&args.store, store::LOCK_WAIT, store::open, |tx| {
        record(tx, &sent, of, now, &run_id)
    })
}

/// Records the verdict in `tx`, under the run lock, and gives what was recorded.
fn record(
    tx: &Transaction,
    sent: &Sent,
    of: Option<Match>,
    now: i64,
    run_id: &str,
) -> Result<v1::VerdictRecorded, Refusal> {
    if let About::Finding(id) = &sent.about
        && !tx
            .prepare("SELECT 1 FROM finding WHERE id = ?1")?
            .exists([id])?
    {
        return Err(refused(
            "unknown_finding",
            "the store has no finding with this id; nothing was recorded",
            id,
        ));
    }
    // Read under the write lock: the tag has to be of the state the verdict is written against,
    // so nothing may change the finding in between. Only a `harmless` verdict counts by its tag.
    let mut seen = match (&sent.about, sent.kind, &sent.shown_tag) {
        (About::Finding(id), Kind::Harmless, Some(_)) => {
            let found = findings::all(tx, now)?;
            let tag = Prepared::with_affecting(tx, &found, None, now)?.tag(tx, id)?;
            Some((found, tag))
        }
        _ => None,
    };
    let tag = seen.as_ref().and_then(|(_, tag)| tag.clone());
    let kept_tag = tag.filter(|now| sent.shown_tag.as_ref() == Some(now));
    // Decided again under the write lock: another process may have recorded the same verdict
    // since it was read. The unique index on the id backs this.
    let earlier = match sent.verdict_id {
        Some(_) => by_id(tx, sent)?,
        None => same(tx, sent, kept_tag.as_deref())?,
    };
    if let Some(earlier) = earlier {
        return answer(tx, earlier, true, sent, seen, now);
    }
    let (line, went, thing) = of.map_or((None, None, None), |m| (Some(m.line), m.finding, m.thing));
    let (named, position, rule) = sent.named();
    let (reason, case) = sent.kept();
    let verdict_id = sent.verdict_id.as_deref();
    let event_gone = matches!(line, Some(Line::Gone));
    tx.execute(
        "INSERT INTO journal (at, run_id, entry, kind, subject, new_value, text)
         VALUES (?1, ?2, 'verdict', ?3, ?4, ?5, ?6)",
        params![
            now,
            run_id,
            rule,
            named.or(position),
            sent.kind.word(),
            json!({
                "named": named, "position": position, "rule": rule,
                "severity": sent.severity, "confidence": sent.confidence,
                "verdict_id": verdict_id, "event_gone": event_gone,
                "shown_tag": kept_tag,
                crate::secrets::VERDICT_ENTRY_TEXT[0]: reason,
                crate::secrets::VERDICT_ENTRY_TEXT[1]: case,
            })
            .to_string()
        ],
    )?;
    let journal = tx.last_insert_rowid();
    let (finding, raised) = match sent.kind {
        Kind::Harmless => (None, false),
        Kind::Suspicious => {
            // The rule and the thing the verdict is about, in the core's terms.
            let (subject, about) = match &sent.about {
                About::Finding(id) => {
                    let (rule, about): (String, String) =
                        tx.query_row("SELECT rule, about FROM finding WHERE id = ?1", [id], |r| {
                            Ok((r.get(0)?, r.get(1)?))
                        })?;
                    let rule = rule
                        .strip_prefix(PREFIX)
                        .map_or(rule.clone(), str::to_string);
                    (rule, about)
                }
                About::Match { rule, .. } => {
                    // What the core's own finding of the match is about. A match that went to
                    // none is about what its event says, and with no event left, the Mac.
                    let about = match (&went, &thing) {
                        (Some(id), _) => {
                            tx.query_row("SELECT about FROM finding WHERE id = ?1", [id], |r| {
                                r.get(0)
                            })?
                        }
                        (None, Some(t)) => t.id(tx, &crate::this_machine_or_named(tx)?)?,
                        (None, None) => crate::this_machine_or_named(tx)?,
                    };
                    store::put_entity(tx, &about)?;
                    (rule.clone(), about)
                }
            };
            let (finding, raised) = findings::occur(
                tx,
                &format!("{PREFIX}{subject}"),
                &about,
                "new",
                run_id,
                now,
            )?;
            if raised {
                tx.execute(
                    "INSERT INTO finding_basis (finding, journal) VALUES (?1, ?2)",
                    params![finding, journal],
                )?;
            }
            // A line no longer in the log gives no event to keep.
            if let Some(Line::Read(e)) = line {
                events::keep(tx, &finding, now, *e)?;
            }
            (Some(finding), raised)
        }
    };
    tx.execute(
        &format!(
            "INSERT INTO verdict (at, journal, {}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            "kind, named, position, rule, finding, raised, severity, confidence, reason, case_ref, verdict_id, event_gone"
        ),
        params![
            now,
            journal,
            sent.kind.word(),
            named,
            position,
            rule,
            finding,
            raised,
            sent.severity,
            sent.confidence,
            reason,
            case,
            verdict_id,
            event_gone
        ],
    )?;
    // What was read before now carries this verdict, the latest that names its finding.
    if let Some((found, _)) = &mut seen
        && let Some(f) = found.iter_mut().find(|f| Some(f.id.as_str()) == named)
    {
        f.verdicts.get_or_insert_default().shown_tag = kept_tag;
    }
    answer(tx, tx.last_insert_rowid(), false, sent, seen, now)
}

/// A verdict names the store it was judged from: another store's is refused, since a finding's
/// id is unique only within one store. It writes nothing.
fn this_store(conn: &Connection, sent: &Sent) -> Result<(), Refusal> {
    let id = store::id(conn)?;
    if id != sent.store_id {
        return Err(refused(
            "another_store",
            "the verdict names another store than the one it was given to; nothing was recorded",
            format!(
                "the verdict names {}, and this store is {}",
                sent.store_id, id
            ),
        ));
    }
    Ok(())
}

/// What the log gave of the match a verdict names.
enum Line {
    /// The event on the line, read again: it matched the rule.
    Read(Box<events::Evidence>),
    /// The line is no longer in the log and the verdict is `suspicious`: it is recorded with no
    /// event, and the rule was not checked against one.
    Gone,
}

/// A match a verdict names: what the log gave of it, and the finding its row of the record went
/// to, when the row is there and its rule raises one. `thing` is what its event is about, when that
/// is not the Mac: a `suspicious` verdict about a match that went to no finding is about it.
struct Match {
    line: Line,
    finding: Option<String>,
    thing: Option<events::Thing>,
}

/// A match a verdict names, checked against the record of matches: the rule is one this build
/// ships, the position is one `immunity matches` prints, and the record holds a row of that rule
/// at that position, in the generation of its file the position names (`events::recorded`). The
/// event is read again from its line, and taken only when it is the line judged; nothing is
/// evaluated: the row is what the evaluator concluded when it read the line.
///
/// The log keeps about a day, and a decision can take longer. When the line judged is no longer
/// in the log, or the row went with its file's generation, a `suspicious` verdict is not lost: it
/// is taken with no event (`Line::Gone`), as long as the time its position's file was started is a
/// real one and not later than now, since `immunity matches` never printed any other
/// (`LineAt::start`). A `harmless` one is refused: it is a record beside a match, and there is no
/// match to keep it beside. A position in a generation the store holds with no row of the rule
/// there, or in one never given, is no match, whatever the log holds there.
fn checked_match(
    conn: &Connection,
    args: &VerdictArgs,
    rules: &Rules,
    position: &str,
    rule: &str,
    kind: Kind,
    now: i64,
) -> Result<Match, Refusal> {
    let no_match = |detail: String| {
        refused(
            "no_such_match",
            "the log holds no match of that rule at that position; nothing was recorded",
            detail,
        )
    };
    let Some(loaded) = rules.by_name(rule) else {
        return Err(no_match(format!("this build ships no rule named {rule}")));
    };
    let Some(at) = LineAt::parse(position) else {
        return Err(no_match(format!(
            "{position} is not a position immunity matches printed"
        )));
    };
    let gone = || match kind {
        Kind::Harmless => Err(refused(
            "match_gone",
            "the log holds no line at that position: the file it names is not in the log, or another file has its name now; nothing was recorded",
            position,
        )),
        _ => match at.start() {
            Some(start) if start <= now => Ok(Line::Gone),
            _ => Err(no_match(format!(
                "{position} names a log file started later than now, or at no real time"
            ))),
        },
    };
    // Every match the core made is a row of the record, so without one there is no match to
    // judge, unless the generation of the file the position names went, and the row with it. A
    // line the core has not read yet cannot be in any of this store's answers.
    let Some(row) = events::recorded(conn, &at, rule)? else {
        return match events::generation(conn, &at)? {
            events::Generation::Went => gone().map(|line| Match {
                line,
                finding: None,
                thing: None,
            }),
            _ => Err(no_match(format!(
                "the record holds no match of {rule} at {position}"
            ))),
        };
    };
    let line = match events::at_line(&args.system_root, &at, row.inode, &row.line) {
        // A start is kept with the parent the record kept with the match, its arguments read
        // again from its own line, as `immunity matches` gives them.
        Ok(AtLine::Event(mut event, _)) => {
            crate::matches::rehydrate_start(
                &args.system_root,
                &mut event,
                row.parent.as_ref(),
                row.responsible.as_ref(),
            )
            .map_err(|why| Refusal::of("log_unreadable", UNREADABLE, why, 1))?;
            Line::Read(event)
        }
        Ok(AtLine::Gone | AtLine::NoLine) => gone()?,
        Err(why) => return Err(Refusal::of("log_unreadable", UNREADABLE, why, 1)),
    };
    let thing = match (&line, &loaded.meta) {
        (Line::Read(e), Some(meta)) => e.about(meta),
        _ => None,
    };
    Ok(Match {
        line,
        finding: row.finding,
        thing,
    })
}

const UNREADABLE: &str =
    "the event log could not be read, so the match cannot be read again; nothing was recorded";

/// The verdict recorded before under the same id, when this one carries an id: the same verdict
/// sent again, whose first answer is given whatever the state of its finding. An id names one
/// verdict, so the same id on a message that differs in what it names, its kind, its reason as
/// kept, its case or a level is refused, saying which of them differ, and the earlier verdict's
/// kind and when it was recorded, in the core's own values: never what either message holds. Its
/// tag is not compared: one that was not the finding's was not kept.
fn by_id(conn: &Connection, s: &Sent) -> Result<Option<i64>, Refusal> {
    let Some(id) = s.verdict_id.as_deref() else {
        return Ok(None);
    };
    let (named, position, rule) = s.named();
    let (reason, case) = s.kept();
    let row = conn
        .query_row(
            "SELECT id, named IS ?2 AND position IS ?3 AND rule IS ?4, kind = ?5, reason = ?6,
                    case_ref = ?7, severity IS ?8, confidence IS ?9, kind, at
             FROM verdict WHERE verdict_id = ?1",
            params![
                id,
                named,
                position,
                rule,
                s.kind.word(),
                reason,
                case,
                s.severity,
                s.confidence
            ],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    [
                        r.get::<_, bool>(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ],
                    r.get::<_, String>(7)?,
                    r.get::<_, i64>(8)?,
                ))
            },
        )
        .optional()?;
    let Some((earlier, equal, kind, at)) = row else {
        return Ok(None);
    };
    let differs: Vec<&str> = [
        "what it is about",
        "kind",
        "reason_text",
        "case_text",
        "severity",
        "confidence",
    ]
    .into_iter()
    .zip(equal)
    .filter(|(_, equal)| !equal)
    .map(|(field, _)| field)
    .collect();
    if differs.is_empty() {
        return Ok(Some(earlier));
    }
    // `kind` is the store's word, one of two, and `at` a number: no text of either message.
    Err(refused(
        "verdict_id_reused",
        "a verdict with this verdict_id was recorded before and this one differs from it; an id names one verdict, so nothing was recorded. A verdict that is a new decision is sent under a new id",
        format!(
            "it differs in {}; the verdict recorded under this id is {kind}, with recorded_at {at}",
            differs.join(", ")
        ),
    ))
}

/// The verdict recorded before that is the same message, while it means the same: a `harmless`
/// one, or a `suspicious` one whose finding is still open. After the person answered that
/// finding, the same message is the responder saying it again. Only between verdicts that
/// carry no id: one with an id is told apart by it (`by_id`). `kept_tag` is what would be kept of
/// this one's tag: one judged from a later read is another verdict.
fn same(tx: &Transaction, s: &Sent, kept_tag: Option<&str>) -> rusqlite::Result<Option<i64>> {
    let (named, position, rule) = s.named();
    let (reason, case) = s.kept();
    tx.query_row(
        "SELECT v.id FROM verdict v LEFT JOIN finding f ON f.id = v.finding
         WHERE v.named IS ?1 AND v.position IS ?2 AND v.rule IS ?3 AND v.kind = ?4
           AND v.case_ref = ?5 AND v.reason = ?6 AND v.severity IS ?7 AND v.confidence IS ?8
           AND v.verdict_id IS NULL AND (v.finding IS NULL OR f.state = 'open')
           AND (SELECT json_extract(j.text, '$.shown_tag') FROM journal j
                WHERE j.seq = v.journal) IS ?9
         ORDER BY v.id LIMIT 1",
        params![
            named,
            position,
            rule,
            s.kind.word(),
            case,
            reason,
            s.severity,
            s.confidence,
            kept_tag
        ],
        |r| r.get(0),
    )
    .optional()
}

/// What was recorded, as the contract's answer: the verdict, its finding by reference, and whether
/// it makes the finding it names judged harmless. `sent` is the message answered, and
/// `seen` every finding and the tag of the one named, when read already.
fn answer(
    conn: &Connection,
    id: i64,
    already: bool,
    sent: &Sent,
    seen: Option<(Vec<Found>, Option<String>)>,
    now: i64,
) -> Result<v1::VerdictRecorded, Refusal> {
    let store_id = Some(store::id(conn)?);
    let r = conn.query_row(
        &format!("SELECT {COLUMNS} FROM verdict WHERE id = ?1"),
        [id],
        row,
    )?;
    let (found, tag) = match seen {
        Some(seen) => seen,
        None if r.finding.is_some() || r.named.is_some() => (findings::all(conn, now)?, None),
        None => (Vec::new(), None),
    };
    let of = |id: &Option<String>| found.iter().find(|f| Some(&f.id) == id.as_ref());
    let counted = match of(&r.named) {
        None => v1::Counted::NotAFinding,
        Some(_) if r.kind == Kind::Suspicious => v1::Counted::SuspiciousStands,
        Some(f) => {
            let latest: i64 = conn.query_row(
                "SELECT MAX(id) FROM verdict WHERE named = ?1",
                [&f.id],
                |r| r.get(0),
            )?;
            match tag_to_meet(f, &findings::item(f)) {
                _ if latest != id => v1::Counted::LaterVerdict,
                Err(v1::Counted::NoTag) if sent.shown_tag.is_some() => v1::Counted::NotAsRead,
                Err(why) => why,
                Ok(kept) => {
                    let tag = match tag {
                        None => {
                            Prepared::with_affecting(conn, &found, None, now)?.tag(conn, &f.id)?
                        }
                        made => made,
                    };
                    match tag.as_deref() == Some(kept) {
                        true => v1::Counted::Yes,
                        false => v1::Counted::NotAsRead,
                    }
                }
            }
        }
    };
    let finding = of(&r.finding).map(|f| known::finding_ref(&findings::item(f)));
    Ok(v1::VerdictRecorded {
        format: FORMAT,
        answered_at: now,
        store_id: store_id.clone(),
        recorded: Some(recorded(&r, store_id.as_deref(), finding)),
        already_recorded: already,
        counted: counted as i32,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_verdict_error_preserves_a_newline_and_its_literal_escape_as_different_data() {
        for (key, escaped) in [
            ("extra\n\"", r#"extra\u{a}""#),
            (r#"extra\u{a}""#, r#"extra\u{5c}u{a}""#),
        ] {
            let bytes = serde_json::to_vec(&serde_json::json!({ key: 1 })).unwrap();
            let Err(refusal) = from_json(&bytes) else {
                panic!("accepted an unknown field");
            };
            let failure = v1::Failure {
                operation: "verdict".to_string(),
                ok: false,
                errors: vec![*refusal.error],
            };
            let detail = format!(
                "/{escaped} is not a field of the message, or names a second thing it is about"
            );
            let binary = failure.encode_to_vec();
            let json = serde_json::to_vec(&failure).unwrap();
            for decoded in [
                v1::Failure::decode(binary.as_slice()).unwrap(),
                serde_json::from_slice::<v1::Failure>(&json).unwrap(),
            ] {
                let error = &decoded.errors[0];
                assert_eq!(error.code, "not_a_verdict");
                assert_eq!(error.detail_text.as_deref(), Some(detail.as_str()));
                assert!(!error.message.contains("extra"));
            }
            // For a person, the detail whole on a line of its own under its label.
            let text = crate::text::failure(&failure, &crate::screen::Screen::pipe());
            assert!(
                text.lines().any(
                    |l| l.trim_start().strip_prefix("Given").map(str::trim_start)
                        == Some(detail.as_str())
                ),
                "{text}"
            );
        }
    }

    #[test]
    fn taken_records_a_verdict_with_one_clock_reading_for_at_and_run_id() {
        let dir = crate::common::Scratch::new("verdict-taken-stamp");
        let store_path = dir.join("store.db");
        let mut conn = store::open_or_make(&store_path).unwrap();
        let store_id = store::id(&conn).unwrap();
        let finding_id = {
            let tx = conn.transaction().unwrap();
            store::put_entity(&tx, "machine:mac").unwrap();
            let (id, _) = findings::occur(
                &tx,
                "watched.shell-profile",
                "machine:mac",
                "new",
                "run-1",
                1_700_000_000,
            )
            .unwrap();
            tx.commit().unwrap();
            id
        };
        let msg = v1::Verdict {
            format: FORMAT,
            store_id,
            about: Some(v1::verdict::About::Finding(v1::AboutFinding {
                id: finding_id.clone(),
            })),
            kind: v1::VerdictKind::Harmless as i32,
            reason_text: "invented harmless reason".to_string(),
            case_text: "case-1".to_string(),
            severity: None,
            confidence: None,
            verdict_id: Some("v-1".to_string()),
            shown_tag: None,
        };
        let args = VerdictArgs {
            store: store_path.clone(),
            form: answer::Form::Proto,
            system_root: dir.join("sys"),
        };
        let res = match taken(&args, &msg.encode_to_vec(), Rules::shipped()) {
            Ok(res) => res,
            Err(r) => panic!("refused: {} {:?}", r.error.code, r.error.detail_text),
        };
        assert!(!res.already_recorded);
        assert_eq!(res.format, FORMAT);
        let rec = res.recorded.as_ref().unwrap();
        assert_eq!(
            rec.verdict.as_ref().unwrap().verdict_id.as_deref(),
            Some("v-1")
        );
        let (at, run_id): (i64, String) = conn
            .query_row(
                "SELECT at, run_id FROM journal WHERE entry = 'verdict'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(at, res.answered_at);
        let rest = run_id
            .strip_prefix(&format!("{RUN_PREFIX}{at}-"))
            .unwrap_or_else(|| panic!("run_id {run_id} did not start with {RUN_PREFIX}{at}-"));
        assert_eq!(rest.len(), 9);
        assert!(rest.bytes().all(|b| b.is_ascii_digit()), "{rest}");
    }
}
