//! What is read, on the summary and on the page of this Mac. On the summary, a row for each group
//! of kinds of place (on this Mac, in your projects, beyond this Mac): how many kinds it reads and
//! how many things, and its state, which is never calmer than any kind it sums (`Level`); under
//! them one disclosure with the table of every kind, open from the start when a kind in it has a
//! fault. The page of this Mac opens with the same table for this Mac and its projects
//! (`read_index`). Every row is drawn from the status alone.

use super::{BEYOND, NOT_READ, NOT_READ_TITLE, THIS_MAC, VULNERABILITIES, anchor, grouped};
use crate::calm::{Calm, Grounds, calm};
use crate::contract::v1;
use crate::covered::{self, Count};
use crate::escaped::esc;
use crate::figures::{capital, counted};
use crate::view::{self, Out};
use crate::view_paths::DETAILS;
use std::collections::BTreeSet;
use std::fmt::Write;

/// How far a state says a kind of place is read, worst first: a fault of the status; no reading
/// of it yet; read, short of in full and fresh, or a count that proves no more; checked, where
/// whether all of it was read is not known here; read in full and fresh, or nothing more than a
/// count beside such a state. A row that sums kinds takes the worst
/// of theirs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Level {
    Fault,
    Never,
    Short,
    Checked,
    Whole,
}

/// How a row of what is watched stands: its dot's classes, its words, which are safe HTML, and how
/// far it says the kind is read. Read, in full or as far as this version reads here, is a filled
/// dot of `--calm`; a fault a hollow one of `--look`; none here or a plain count a filled one of
/// `--quiet`; never checked a hollow one of `--quiet`. Only coverage: findings are not repeated
/// here.
#[derive(Debug, PartialEq)]
struct Standing {
    dot: &'static str,
    said: String,
    level: Level,
}

/// What a row says when the status says its kind was read in full and fresh and nothing is there.
const NONE_HERE: &str = "none here";

impl Standing {
    /// Read in full and fresh.
    fn whole(_: Calm, said: &str) -> Standing {
        Standing {
            level: Level::Whole,
            ..Standing::read(said)
        }
    }

    /// Read in full and fresh, and nothing is there.
    fn none_here(_: Calm) -> Standing {
        Standing::beside(NONE_HERE.to_string())
    }

    /// Checked by the server check, which does not say here whether all of it could be read.
    fn checked() -> Standing {
        Standing {
            level: Level::Checked,
            ..Standing::read("checked")
        }
    }

    /// Read, short of in full and fresh, or as far as this version reads here.
    fn read(said: &str) -> Standing {
        Standing {
            dot: " calm",
            said: esc(said),
            level: Level::Short,
        }
    }

    /// A count beside a state, that says nothing short of it.
    fn beside(said: String) -> Standing {
        Standing {
            dot: "",
            said,
            level: Level::Whole,
        }
    }

    /// A count or a word that is neither calm nor a gap, and says the kind is not read in full.
    fn part(said: String) -> Standing {
        Standing {
            level: Level::Short,
            ..Standing::beside(said)
        }
    }

    /// A fault.
    fn not(said: String) -> Standing {
        Standing {
            dot: " off look",
            said,
            level: Level::Fault,
        }
    }

    /// Never checked.
    fn never(said: &str) -> Standing {
        Standing {
            dot: " off",
            said: esc(said),
            level: Level::Never,
        }
    }
}

/// The groups of what is read, in their order.
const ON_THIS_MAC: &str = "On this Mac";
const IN_PROJECTS: &str = "In your projects";
const BEYOND_THIS_MAC: &str = "Beyond this Mac";
const GROUPS: [&str; 3] = [ON_THIS_MAC, IN_PROJECTS, BEYOND_THIS_MAC];

/// Where the links of a table of what is read lead from the page it is on: the summary, with its
/// section "Could not be read", and the folder of the pages of details.
struct Links {
    summary: String,
    details: String,
}

impl Links {
    /// From the summary.
    fn summary() -> Links {
        Links {
            summary: String::new(),
            details: format!("{DETAILS}/"),
        }
    }

    /// From a page of details.
    fn details() -> Links {
        Links {
            summary: format!("../{}", view::SUMMARY),
            details: String::new(),
        }
    }
}

/// One row of what is read: its group, the kind of place in words, how often it is looked at, how
/// many things and where the count leads, its states and when it was last read.
struct Row {
    group: &'static str,
    id: Option<&'static str>,
    kind: String,
    how: &'static str,
    count: Option<u64>,
    things: String,
    href: Option<String>,
    states: Vec<Standing>,
    last: Option<i64>,
    /// Where its things are read at different times, the earliest of them: the state then says
    /// the oldest visit beside `last`, so a row never hides that a reading is old.
    oldest: Option<i64>,
}

impl Row {
    /// Its oldest visit with how long ago, once it is a day old or ahead of the clock: an age in
    /// whole days has nothing to say of a visit of today.
    fn oldest_said(&self, now: i64) -> Option<String> {
        let oldest = self.oldest?;
        match crate::store::age(oldest, now).map(|age| age / 86_400) {
            Some(0) => None,
            _ => Some(format!(
                "oldest visit <span class=\"nowrap\">{}</span>",
                view::when_age(oldest, now)
            )),
        }
    }

    /// That all the row says is that there is none here, read in full and fresh: a row that says
    /// anything else, a fault, a reading short of full, no reading, is never folded.
    fn none_here(&self) -> bool {
        self.states == [Standing::beside(NONE_HERE.to_string())]
    }

    /// The worst of its states: a row with none says nothing is known of it.
    fn level(&self) -> Level {
        (self.states.iter().map(|s| s.level).min()).unwrap_or(Level::Never)
    }
}

/// A time as the page writes it (`view::when`), in an element that keeps it on one line, so a
/// date is never broken in two.
fn at(t: i64, now: i64) -> String {
    format!("<span class=\"nowrap\">{}</span>", view::when(t, now))
}

/// One row of what is read: the kind of place, how often it is looked at, how many things, its
/// state and when it was last read. The count leads, where the row has a link, to the things.
fn watched_row(out: &mut String, row: &Row, now: i64) -> Out {
    let id = row.id.map_or(String::new(), |id| format!(" id=\"{id}\""));
    let mut said: Vec<String> = (row.states.iter())
        .map(|s| format!("<span class=\"dot{}\"></span>{}", s.dot, s.said))
        .collect();
    // The oldest visit stands in the state, which wraps; the last column is one time wide.
    said.extend(row.oldest_said(now));
    writeln!(
        out,
        "<div class=\"wr\"{id}><span>{}</span><span class=\"wh2 t2\">{}</span><span class=\"wn\">{}</span><span class=\"wc\">{}</span><span class=\"wl\">{}</span></div>",
        esc(&row.kind),
        esc(row.how),
        match &row.href {
            Some(href) => format!(
                "<a href=\"{href}\" aria-label=\"{}: {}\">{}</a>",
                esc(&row.kind),
                esc(&row.things),
                esc(&row.things)
            ),
            None => esc(&row.things),
        },
        said.join(" · "),
        row.last
            .map_or("<span class=\"none\">—</span>".to_string(), |t| {
                view::when(t, now)
            })
    )?;
    Ok(())
}

/// The table of what is read, group by group: under its group's name each row that says more than
/// that there is none here, then the rows that say only that, folded into one line of their names
/// (`Row::none_here`) with their rows' last read, as the column says it: one time, or the oldest
/// to the latest, so a fold never hides that a reading is old.
fn read_table(out: &mut String, rows: &[Row], now: i64) -> Out {
    out.push_str("<div class=\"wt\">\n<div class=\"wr wh\" aria-hidden=\"true\"><span>Kind of place</span><span>How often</span><span class=\"wn\">Things</span><span>State</span><span class=\"wl\">Last read</span></div>\n");
    for group in GROUPS {
        let of: Vec<&Row> = rows.iter().filter(|r| r.group == group).collect();
        if of.is_empty() {
            continue;
        }
        writeln!(out, "<p class=\"wg\">{group}</p>")?;
        let (none, said): (Vec<&Row>, Vec<&Row>) = of.into_iter().partition(|r| r.none_here());
        for row in said {
            watched_row(out, row, now)?;
        }
        if !none.is_empty() {
            let names: Vec<String> = (none.iter()).map(|r| esc(&r.kind)).collect();
            let times: BTreeSet<i64> = none.iter().filter_map(|r| r.last).collect();
            let last = match (times.first(), times.last()) {
                (Some(a), Some(b)) if a == b => format!(", last read {}", at(*a, now)),
                (Some(a), Some(b)) => {
                    format!(", last read {} to {}", at(*a, now), at(*b, now))
                }
                _ => String::new(),
            };
            writeln!(
                out,
                "<p class=\"kn\"><span class=\"dot\"></span><strong>None here, read in full{last}:</strong> {}</p>",
                names.join(" · ")
            )?;
        }
    }
    out.push_str("</div>\n");
    Ok(())
}

/// What is read, on the summary: a row for each group, then the table of every kind in one
/// disclosure, open from the start when a kind in it has a fault, so a fault is never folded
/// away.
pub(super) fn watched_table(out: &mut String, r: &v1::Status, now: i64) -> Out {
    writeln!(
        out,
        "<section id=\"watched-here\">\n<div class=\"wsh\"><h2>{READ_TITLE}</h2><span class=\"n\">on this Mac, in your projects and beyond</span></div>"
    )?;
    let rows = rows(r, &Links::summary(), now);
    for group in GROUPS {
        let of: Vec<&Row> = rows.iter().filter(|r| r.group == group).collect();
        if !of.is_empty() {
            summed(out, group, &of, now)?;
        }
    }
    let open = match rows.iter().any(|r| r.level() == Level::Fault) {
        true => " open",
        false => "",
    };
    writeln!(
        out,
        "<details class=\"kinds\"{open}>\n<summary><span>Every kind of place, how often it is read and when it was last read</span><span class=\"n\">{}</span></summary>",
        esc(&counted(rows.len() as i64, "kind", "kinds"))
    )?;
    read_table(out, &rows, now)?;
    out.push_str("</details>\n</section>\n");
    Ok(())
}

/// The row of a group: how many kinds of place it reads and how many things, how many of the kinds
/// are not read in full, and its state, the worst of its kinds' (`Row::level`) in the words their
/// rows use: a fault leads to where it is told. A kind's oldest visit is said here too
/// (`Row::oldest_said`): the kinds are folded away when nothing is at fault, and "read in full"
/// alone would hide that a reading is old.
fn summed(out: &mut String, group: &str, of: &[&Row], now: i64) -> Out {
    let level = (of.iter().map(|r| r.level()).min()).unwrap_or(Level::Never);
    let things: u64 = of.iter().filter_map(|r| r.count).sum();
    let mut said = vec![
        counted(of.len() as i64, "kind of place", "kinds of place"),
        counted(things as i64, "thing", "things"),
    ];
    let short = of.iter().filter(|r| r.level() < Level::Checked).count();
    if short > 0 {
        said.push(format!("{} not read in full", grouped(short as i64)));
    }
    let never = of.iter().filter(|r| r.level() == Level::Never).count();
    let leave = calm(&Grounds {
        fresh: level == Level::Whole,
        whole: level == Level::Whole,
    });
    let state = match level {
        Level::Fault => {
            let words = "not all can be read now";
            Standing::not(format!(
                "<a href=\"#{NOT_READ}\" aria-label=\"{NOT_READ_TITLE}: {words}\">{words}</a>"
            ))
        }
        Level::Never if never == of.len() => Standing::never("not checked yet"),
        Level::Never => Standing::never(&format!("{} not checked yet", grouped(never as i64))),
        Level::Checked => Standing::checked(),
        Level::Short | Level::Whole => match leave {
            Some(leave) => Standing::whole(leave, "read in full"),
            None => Standing::read("read"),
        },
    };
    writeln!(
        out,
        "<div class=\"sw\"><span class=\"swl\">{}</span><span class=\"swm\">{}</span><span class=\"swr\"><span class=\"dot{}\"></span>{}</span></div>",
        esc(group),
        (said.iter().map(|s| esc(s)))
            .chain(of.iter().filter_map(|r| r.oldest_said(now)))
            .collect::<Vec<_>>()
            .join(" · "),
        state.dot,
        state.said
    )?;
    Ok(())
}

/// The heading of what is read, on the summary.
const READ_TITLE: &str = "What is read";

/// What is read, as rows by kind of place, grouped as on this Mac, in your projects and beyond
/// this Mac: how often each is looked at, how many things, its state and when it was last read,
/// from the status alone, its links leading `from` the page it is drawn on. A row's state is one
/// of three: the faults of the status that name its kind (`Uncovered.watched_kinds`), linked to
/// "Could not be read", and only they are drawn as faults; else how it was read, "read in full"
/// and "none here" only where the status says its kind was read in full and fresh
/// (`WatchedKind.coverage` and `fresh`, `IntegrityReading`) and no place of it lies in a folder macOS
/// protects (`covered::PLACES_GUARDED`), and "not checked yet" with no reading of it; else a plain
/// count. A limit is never a row's fault: it is told once, at the end.
fn rows(r: &v1::Status, from: &Links, now: i64) -> Vec<Row> {
    // Whether a thing not covered is a fault or a limit is the status's word.
    let faults: Vec<&v1::Uncovered> = r.not_covered.iter().filter(|u| u.fault).collect();
    let m = r.this_mac.clone().unwrap_or_default();
    // Whether projects were looked for everywhere, or everywhere but in the folders this version
    // does not enter, when what is said of projects is said of the projects found.
    let found = (r.vulnerabilities.as_ref()).and_then(|t| t.projects_found.as_ref());
    let not_entered =
        |f: &v1::ProjectsFound| v1::Cause::try_from(f.cause) == Ok(v1::Cause::NotGiven);
    let walked = found.is_some_and(|f| f.all || not_entered(f));
    let in_found = found.is_some_and(|f| !f.all && not_entered(f));
    // The latest full check, whose readings of installed software the status gives.
    let check = (r.last_finished_run.as_ref())
        .and_then(|f| f.check.as_ref())
        .map(|c| c.started_at);
    let mut out = Vec::new();
    for (count, what, _) in covered::watched() {
        let thing = m.watched.iter().find(|w| w.what == what);
        let how = match thing.is_some_and(|w| w.how == "live") {
            true => "within seconds",
            false => "at full checks",
        };
        let n = thing.map(|w| w.count as i64);
        let key = match count {
            Count::Files(as_) => as_,
            Count::Installed(kind) => kind,
            Count::Accounts | Count::Trust => what,
            Count::Dependencies => covered::DEPENDENCIES,
        };
        // A fault that names its kind; a fault that names none stays in its section alone. A
        // fault counts the places of its cause, of every kind, so the row gives no number.
        let mut faulted: Vec<Standing> = Vec::new();
        if faults
            .iter()
            .any(|u| u.watched_kinds.iter().any(|k| k == key))
        {
            faulted.push(told(from, "not all can be read now"));
        }
        let things = match (count, n) {
            (Count::Trust, Some(n)) => counted(n, "list", "lists"),
            _ => n.map_or("—".to_string(), grouped),
        };
        let (read, beside, last) = match count {
            Count::Dependencies => {
                let (faults, read, beside) = packages(r, &faults, from, walked, now);
                faulted.extend(faults);
                let matched = (r.vulnerabilities.as_ref()).is_some_and(|t| t.matched_this_store);
                (read, beside, check.filter(|_| matched))
            }
            _ => {
                let (read, last) = how_read(r, count, n, check, (walked, in_found));
                // The one limit a row follows: a file another account closed is on many a Mac.
                let limited = (r.not_covered.iter())
                    .filter(|u| u.id == covered::PLACES_GUARDED.id)
                    .any(|u| u.watched_kinds.iter().any(|k| k == key));
                let read = match limited && last.is_some() {
                    true => Standing::part("not read in full".to_string()),
                    false => read,
                };
                (read, Vec::new(), last)
            }
        };
        let mut states = match faulted.is_empty() {
            true => vec![read],
            false => faulted,
        };
        states.extend(beside);
        let at = format!("{}{THIS_MAC}.html#{}", from.details, anchor(what));
        let group = match covered::in_projects(count) || matches!(count, Count::Dependencies) {
            true => IN_PROJECTS,
            false => ON_THIS_MAC,
        };
        out.push(Row {
            group,
            id: matches!(count, Count::Dependencies).then_some("vulnerabilities"),
            kind: capital(what),
            how,
            count: n.map(|n| n as u64),
            things,
            href: n.is_some().then_some(at),
            states,
            last,
            oldest: None,
        });
    }
    out.extend(servers_row(r, &faults, from));
    out
}

/// A fault of a row, told in full under "Could not be read": its label names that place before
/// what the row says. `said` is plain text, escaped here.
fn told(from: &Links, said: &str) -> Standing {
    let said = esc(said);
    Standing::not(format!(
        "<a href=\"{}#{NOT_READ}\" aria-label=\"{NOT_READ_TITLE}: {said}\">{said}</a>",
        from.summary
    ))
}

/// The packages the projects use, from the totals of the comparison (`VulnerabilityTotals`) and
/// the catalogue's reading: the faults of the data, how the packages were compared, and beside it
/// how many vulnerabilities are known and whether any is known to be used in attacks.
fn packages(
    r: &v1::Status,
    faults: &[&v1::Uncovered],
    from: &Links,
    walked: bool,
    now: i64,
) -> (Vec<Standing>, Standing, Vec<Standing>) {
    // The faults of some causes, as one state of a row.
    let by = |ids: &[&str], said: &str| {
        (faults.iter())
            .any(|u| ids.contains(&u.id.as_str()))
            .then(|| told(from, said))
    };
    let data = [
        covered::VULNERABILITY_DATA_OLD.id,
        covered::VULNERABILITY_DATA_FIXABLE.id,
    ];
    let t = r.vulnerabilities.clone().unwrap_or_default();
    let (mut faulted, mut beside) = (Vec::new(), Vec::new());
    // The data's fault is the packages' own only where a project uses it: of an ecosystem
    // none uses it is told in the status alone.
    let current = crate::text::feeds_used(&t).all(|f| f.current);
    if !current {
        faulted.extend(by(&data, "vulnerability data not current"));
    }
    // At every check only where every project was compared in full, against data
    // current now, and projects were looked for everywhere; why one was not is a fault
    // above or a limit at the end.
    let all = calm(&Grounds {
        fresh: current && t.unknown_packages == 0,
        whole: crate::text::Matched::of(&t).all_compared() && walked,
    });
    let read = match (t.matched_this_store, t.projects_compared, all) {
        (false, ..) => Standing::never("not compared yet"),
        (true, 0, _) => Standing::never("no project compared"),
        (true, _, Some(leave)) => Standing::whole(leave, "compared at every check"),
        (true, _, None) => Standing::read("compared"),
    };
    let known: u64 = (t.affected_records_by_label.iter())
        .filter(|c| c.name != "malicious")
        .map(|c| c.count)
        .sum();
    if t.matched_this_store && known > 0 {
        beside.push(Standing::beside(format!(
            "<a href=\"{}{VULNERABILITIES}.html\">{}</a>",
            from.details,
            esc(&counted(
                known as i64,
                "known vulnerability",
                "known vulnerabilities"
            ))
        )));
        // "None used in attacks" rests on none being on the catalogue's list and the
        // catalogue being current, by the one rule the answers rest on; one that is used
        // is a finding, in the table of findings. Its fault is the list's download.
        if t.affected_exploited == 0 {
            let read_at = r.threats.as_ref().and_then(|c| c.read_at);
            let list = [covered::THREATS_UNREAD.id, covered::THREATS_FIXABLE.id];
            let unknown = "whether any is used in attacks is not known";
            let listed = calm(&Grounds {
                fresh: crate::vulnerabilities::catalogue_current_at(read_at, now),
                whole: true,
            });
            beside.push(match listed {
                None => by(&list, unknown).unwrap_or_else(|| Standing::part(esc(unknown))),
                Some(leave) => {
                    Standing::whole(leave, "none of these is known to be used in attacks")
                }
            });
        }
    }
    (faulted, read, beside)
}

/// How a kind of place other than the packages was read, and when last: files by the status's
/// word for their kind (`WatchedKind`), installed software, accounts and trust by the latest full
/// `check`. `n` is how many things the status counts; `walked` and `in_found` say whether projects
/// were looked for, and whether only of the projects found anything is said.
fn how_read(
    r: &v1::Status,
    count: Count,
    n: Option<i64>,
    check: Option<i64>,
    (walked, in_found): (bool, bool),
) -> (Standing, Option<i64>) {
    let kinds = r.watched.as_ref().map_or(&[][..], |w| &w.kinds[..]);
    let full = v1::Completeness::Full as i32;
    // Whole only by the status's word for its kind; a kind kept in projects also needs
    // the projects looked for.
    let (fresh, whole, at) = match count {
        Count::Files(as_) => match kinds.iter().find(|k| k.kind == as_) {
            Some(k) => (k.fresh, k.coverage == Some(full), k.read_at),
            None => (false, false, None),
        },
        Count::Installed(kind) => match installed_whole(r, kind) {
            Some(whole) => (check_fresh(r), whole, check),
            None => (false, false, None),
        },
        // Counted only from a whole reading of the latest check.
        Count::Accounts | Count::Trust => (check_fresh(r), true, check.filter(|_| n.is_some())),
        Count::Dependencies => (false, false, None),
    };
    // With no reading of it, a count proves nothing read.
    if at.is_none() {
        return (Standing::never("not checked yet"), None);
    }
    let in_projects = covered::in_projects(count);
    let leave = calm(&Grounds {
        fresh,
        whole: whole && (!in_projects || walked),
    });
    let found = in_projects && in_found;
    let read = match (n.unwrap_or(0) == 0, found, leave) {
        (true, true, Some(_)) => Standing::part("none in the projects found".to_string()),
        (true, false, Some(leave)) => Standing::none_here(leave),
        (_, true, _) => Standing::read("read in the projects found"),
        (false, false, Some(leave)) => Standing::whole(leave, "read in full"),
        (_, false, None) => Standing::read("read"),
    };
    (read, at)
}

/// The row of servers, checked only when the person runs the server check. A person with no
/// servers is not told about servers at all. Its faults are the status's: servers that could not
/// be opened, and those whose latest visit did not finish. Else "checked" rests on the status's
/// count of servers whose latest visit left a complete file, of any age, and the state says the
/// oldest of those visits once it is a day old: every run reads each server's file again, so
/// neither the count nor the latest time says that a server was read recently.
fn servers_row(r: &v1::Status, faults: &[&v1::Uncovered], from: &Links) -> Option<Row> {
    let e = r.estate.clone().unwrap_or_default();
    let server_faults = [
        (&covered::SERVERS_NOT_OPENED, "could not be opened"),
        (&covered::SERVERS_NOT_CHECKED, "not checked last time"),
    ];
    let mut states: Vec<Standing> = Vec::new();
    for (cause, words) in server_faults {
        let n: u64 = (faults.iter().filter(|u| u.id == cause.id))
            .map(|u| u.count)
            .sum();
        if n > 0 {
            states.push(told(from, &format!("{} {words}", grouped(n as i64))));
        }
    }
    if e.servers == 0 && states.is_empty() {
        return None;
    }
    if states.is_empty() {
        states.push(match e.servers_checked_in_last_check {
            0 => Standing::never("not checked yet"),
            n if n == e.servers => Standing::checked(),
            n => Standing::part(esc(&format!("{} checked", grouped(n as i64)))),
        });
    }
    let listed = format!("{}{BEYOND}.html#servers", from.details);
    Some(Row {
        group: BEYOND_THIS_MAC,
        id: None,
        kind: "Servers you log in to over SSH".to_string(),
        how: "when you run the server check",
        count: Some(e.servers),
        things: grouped(e.servers as i64),
        href: Some(listed),
        states,
        last: e.server_check_at,
        oldest: e.server_check_oldest_at,
    })
}

/// What is read on this Mac and in its projects, as an index of the page of this Mac: the rows of
/// the summary's table, every count and name leading to its kind's section here.
pub(crate) fn read_index(out: &mut String, r: &v1::Status, now: i64) -> Out {
    let rows: Vec<Row> = (rows(r, &Links::details(), now).into_iter())
        .filter(|row| row.group != BEYOND_THIS_MAC)
        .collect();
    out.push_str("<section id=\"read-here\">\n<div class=\"wsh\"><h2>What is read here</h2><span class=\"n\">each kind of place, with its section below</span></div>\n");
    read_table(out, &rows, now)?;
    out.push_str("</section>\n");
    Ok(())
}

/// Whether what the latest full check read speaks for now: the counts of accounts and trust
/// domains, which only a whole reading of it gives (`covered::this_mac`), and installed software.
pub(super) fn check_fresh(r: &v1::Status) -> bool {
    r.this_mac.as_ref().is_some_and(|m| m.fresh)
}

/// Whether the latest full check read a kind of installed software in full, by the status's
/// readings of it: `None` with no reading of it, else whether every one is full.
pub(super) fn installed_whole(r: &v1::Status, kind: &str) -> Option<bool> {
    let of: Vec<&v1::IntegrityReading> = (r.integrity.iter().flat_map(|i| &i.readings))
        .filter(|i| i.kind == kind)
        .collect();
    let full = v1::Completeness::Full as i32;
    (!of.is_empty()).then(|| of.iter().all(|i| i.completeness == full))
}

#[cfg(test)]
mod tests {
    use super::super::tests::{real_size, section_of};
    use super::*;
    use crate::covered::YOU;
    use crate::figures;

    /// The state and the last read of the row of what is read whose kind starts with `what`, as
    /// a row is drawn, folded or not.
    fn row(r: &v1::Status, what: &str, now: i64) -> (String, String) {
        let rows = rows(r, &Links::summary(), now);
        let row = (rows.iter())
            .find(|row| row.kind.starts_with(what))
            .unwrap_or_else(|| panic!("{what}"));
        let mut out = String::new();
        watched_row(&mut out, row, now).unwrap();
        let row = out.trim_end();
        let cell = &row[row.find("<span class=\"wc\">").unwrap() + 17..];
        let (state, last) = cell.split_once("</span><span class=\"wl\">").unwrap();
        (
            state.to_string(),
            last.trim_end_matches("</span></div>").to_string(),
        )
    }

    /// A status with this Mac's things counted and the status's word for each kind of files.
    fn watched_status(things: &[(&str, u64)], kinds: Vec<v1::WatchedKind>) -> v1::Status {
        v1::Status {
            this_mac: Some(v1::ThisMac {
                watched: (things.iter())
                    .map(|(what, count)| v1::WatchedThing {
                        what: what.to_string(),
                        count: *count,
                        how: "hourly".to_string(),
                    })
                    .collect(),
                ..Default::default()
            }),
            watched: Some(v1::WatchedPlaces {
                kinds,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    const CALM: &str = "<span class=\"dot calm\"></span>";
    const NEVER: &str = "<span class=\"dot off\"></span>";

    /// No false calm: a row of watched files says "read in full" and "none here" only where the
    /// status says its kind was read in full and fresh (`WatchedKind.coverage` and `fresh`),
    /// never because it counts nothing, and a kind kept in projects only where projects were
    /// looked for. A row is drawn as a fault only by a fault of the status that names its kind
    /// (`Uncovered.watched_kinds`), and then never says it was read in full; the fault is linked
    /// to where it is told, "Could not be read". A row with no reading is "not checked yet".
    #[test]
    fn the_servers_row_counts_those_checked_only_when_not_every_server_was_checked() {
        let now = 1_800_000_000;
        let checked = |n: u64| {
            let mut r = watched_status(&[], vec![]);
            r.estate = Some(v1::Estate {
                servers: 3,
                servers_checked_in_last_check: n,
                server_check_at: Some(now - 60),
                ..Default::default()
            });
            row(&r, "Servers", now).0
        };
        assert_eq!(checked(3), format!("{CALM}checked"));
        assert_eq!(checked(2), "<span class=\"dot\"></span>2 checked");
    }

    /// Every run reads each server's file again, so the servers row never gives only its latest
    /// visit: once the oldest visit of a server is a day old, its state says it with how long
    /// ago, also when it is the only visit, and the last read stays the latest visit. The line
    /// of its group says the same, since the rows are folded away when nothing is at fault.
    #[test]
    fn the_servers_row_and_its_groups_line_say_the_oldest_visit_once_it_is_a_day_old() {
        let now = 1_800_000_000;
        let servers = std::cell::Cell::new(2);
        let status = |oldest: Option<i64>, latest: i64| {
            let mut r = watched_status(&[], vec![]);
            r.estate = Some(v1::Estate {
                servers: servers.get(),
                servers_checked_in_last_check: servers.get(),
                server_check_at: Some(latest),
                server_check_oldest_at: oldest,
                ..Default::default()
            });
            r
        };
        let said = |oldest, latest| row(&status(oldest, latest), "Servers", now);
        let group = |oldest, latest| group_row(&status(oldest, latest), "Beyond this Mac", now);
        let old = |at: i64, ago: &str| {
            format!(
                "oldest visit <span class=\"nowrap\">{} · {ago}</span>",
                view::when(at, now)
            )
        };
        let weeks = now - 21 * 86_400;
        for (oldest, latest, ago) in [
            // Beside a visit of today, alone, a day old to the second, and ahead of the clock.
            (weeks, now - 30, "21 days ago"),
            (weeks, weeks, "21 days ago"),
            (now - 86_400, now - 30, "1 day ago"),
            (now + 3600, now + 3600, "ahead of this Mac's clock"),
        ] {
            let old = old(oldest, ago);
            assert_eq!(
                said(Some(oldest), latest),
                (format!("{CALM}checked · {old}"), view::when(latest, now))
            );
            let line = group(Some(oldest), latest);
            assert!(
                line.contains(&format!(
                    "<span class=\"swm\">1 kind of place · 2 things · {old}</span>"
                )),
                "{line}"
            );
        }
        // One server alone, visited three weeks ago, says it too.
        servers.set(1);
        assert_eq!(
            said(Some(weeks), weeks).0,
            format!("{CALM}checked · {}", old(weeks, "21 days ago"))
        );
        let line = group(Some(weeks), weeks);
        assert!(
            line.contains(&format!(
                "<span class=\"swm\">1 kind of place · 1 thing · {}</span>",
                old(weeks, "21 days ago")
            )),
            "{line}"
        );
        servers.set(2);
        // A visit of today has no age to say, and no oldest visit is none.
        for oldest in [Some(now - 86_399), Some(now - 30), None] {
            assert_eq!(
                said(oldest, now - 30),
                (format!("{CALM}checked"), view::when(now - 30, now))
            );
            let line = group(oldest, now - 30);
            assert!(
                line.contains("<span class=\"swm\">1 kind of place · 2 things</span>"),
                "{line}"
            );
        }
    }

    #[test]
    fn a_row_says_read_in_full_or_none_here_only_by_its_kind_and_never_beside_a_fault_of_it() {
        let now = 1_800_000_000;
        let what = "Shell startup files";
        let kind = |coverage: v1::Completeness, fresh: bool| v1::WatchedKind {
            kind: crate::watched::PROFILE.to_string(),
            coverage: Some(coverage as i32),
            fresh,
            read_at: Some(now - 40),
            ..Default::default()
        };
        let state = |count: u64, k: Option<v1::WatchedKind>| {
            let r = watched_status(&[("shell startup files", count)], k.into_iter().collect());
            row(&r, what, now)
        };
        let full = v1::Completeness::Full;
        assert_eq!(
            state(0, Some(kind(full, true))),
            (
                "<span class=\"dot\"></span>none here".to_string(),
                view::when(now - 40, now)
            )
        );
        assert_eq!(
            state(4, Some(kind(full, true))).0,
            format!("{CALM}read in full")
        );
        for not in [kind(full, false), kind(v1::Completeness::Partial, true)] {
            assert_eq!(state(0, Some(not.clone())).0, format!("{CALM}read"));
            assert_eq!(state(4, Some(not)).0, format!("{CALM}read"));
        }
        assert_eq!(
            state(0, None),
            (
                format!("{NEVER}not checked yet"),
                "<span class=\"none\">—</span>".to_string()
            )
        );
        // A fault of the status that names the kind: the row is that fault, linked to where it
        // is told; one that names another kind, or none, leaves the row as it was read.
        let fault = |who: &str, kinds: &[&str]| v1::Uncovered {
            id: "could-not-read".to_string(),
            who: who.to_string(),
            count: 2,
            fault: true,
            watched_kinds: kinds.iter().map(|k| k.to_string()).collect(),
            ..Default::default()
        };
        let with = |u: v1::Uncovered| {
            let mut r = watched_status(&[("shell startup files", 0)], vec![kind(full, true)]);
            r.not_covered = vec![u];
            row(&r, what, now).0
        };
        assert_eq!(
            with(fault("nothing", &[crate::watched::PROFILE])),
            format!(
                "<span class=\"dot off look\"></span><a href=\"#{NOT_READ}\" aria-label=\"{NOT_READ_TITLE}: not all can be read now\">not all can be read now</a>"
            )
        );
        // A cause of ten places, one of them of this kind: the row says no number of them.
        let wide = v1::Uncovered {
            count: 10,
            ..fault("nothing", &[crate::watched::PROFILE, crate::watched::SSH])
        };
        assert!(!with(wide.clone()).contains("10"), "{}", with(wide));
        assert_eq!(
            with(fault(YOU, &[crate::watched::PROFILE])),
            with(fault("nothing", &[crate::watched::PROFILE]))
        );
        assert_eq!(
            with(fault("nothing", &[crate::watched::SSH])),
            "<span class=\"dot\"></span>none here"
        );
        assert_eq!(
            with(fault("nothing", &[])),
            "<span class=\"dot\"></span>none here"
        );
        // A limit names no row.
        let limit = v1::Uncovered {
            fault: false,
            ..fault("nothing", &[crate::watched::PROFILE])
        };
        assert_eq!(with(limit), "<span class=\"dot\"></span>none here");
        // The hooks in projects, read in full and fresh, while the search for projects failed.
        let hooks = v1::WatchedKind {
            kind: crate::watched::HOOK.to_string(),
            ..kind(full, true)
        };
        let mut r = watched_status(&[("git hooks in projects", 0)], vec![hooks]);
        let found = |all, cause: v1::Cause| v1::VulnerabilityTotals {
            projects_found: Some(v1::ProjectsFound {
                all,
                cause: cause as i32,
                ..Default::default()
            }),
            ..Default::default()
        };
        r.vulnerabilities = Some(found(false, v1::Cause::Failed));
        assert_eq!(row(&r, "Git hooks", now).0, format!("{CALM}read"));
        r.vulnerabilities = Some(found(false, v1::Cause::NotGiven));
        assert_eq!(
            row(&r, "Git hooks", now).0,
            "<span class=\"dot\"></span>none in the projects found"
        );
        r.vulnerabilities = Some(found(true, v1::Cause::Unspecified));
        assert_eq!(
            row(&r, "Git hooks", now).0,
            "<span class=\"dot\"></span>none here"
        );
    }

    /// A row of installed software is read in full by the status's reading of its kind, last read
    /// when the latest full check began; and the packages are compared at every check only where
    /// every project was compared against data current now, orange only by a fault of the data,
    /// and say none of their known vulnerabilities is used in attacks only while none is on the
    /// catalogue's list and the catalogue is current by the rule the answers rest on.
    #[test]
    fn installed_software_and_the_packages_are_said_read_by_the_status_s_own_counts() {
        let now = 1_800_000_000;
        let mut r = watched_status(
            &[("Homebrew packages", 7), (covered::DEPENDENCIES, 9)],
            vec![],
        );
        r.last_finished_run = Some(v1::FinishedCheck {
            check: Some(v1::CheckMark {
                started_at: now - 60,
                ..Default::default()
            }),
            ..Default::default()
        });
        assert_eq!(
            row(&r, "Homebrew", now).0,
            format!("{NEVER}not checked yet")
        );
        let reading = |c: v1::Completeness| v1::Integrity {
            readings: vec![v1::IntegrityReading {
                kind: crate::integrity::KEGS.to_string(),
                completeness: c as i32,
                ..Default::default()
            }],
            ..Default::default()
        };
        r.integrity = Some(reading(v1::Completeness::Full));
        // Of a check too old to speak for now it is read, never in full.
        assert_eq!(row(&r, "Homebrew", now).0, format!("{CALM}read"));
        r.this_mac.as_mut().unwrap().fresh = true;
        assert_eq!(
            row(&r, "Homebrew", now),
            (format!("{CALM}read in full"), view::when(now - 60, now))
        );
        r.integrity = Some(reading(v1::Completeness::Partial));
        assert_eq!(row(&r, "Homebrew", now).0, format!("{CALM}read"));

        let packages = |r: &v1::Status| row(r, "Packages your projects", now).0;
        assert_eq!(packages(&r), format!("{NEVER}not compared yet"));
        let feed = |current, used| v1::FeedFreshness {
            matched: true,
            current,
            used_here: Some(used),
            ..Default::default()
        };
        let compared = v1::VulnerabilityTotals {
            matched_this_store: true,
            projects_compared: 2,
            projects_found: Some(v1::ProjectsFound {
                all: true,
                ..Default::default()
            }),
            feeds: vec![feed(true, true)],
            affected_records: 3,
            affected_records_by_label: vec![v1::Count {
                name: "high".to_string(),
                count: 3,
            }],
            ..Default::default()
        };
        r.vulnerabilities = Some(compared.clone());
        r.threats = Some(v1::Threats {
            read_at: Some(now - 60),
            ..Default::default()
        });
        let link = format!(
            "<span class=\"dot\"></span><a href=\"{DETAILS}/{VULNERABILITIES}.html\">3 known vulnerabilities</a>"
        );
        assert_eq!(
            packages(&r),
            format!(
                "{CALM}compared at every check · {link} · {CALM}none of these is known to be used in attacks"
            )
        );
        // With no known vulnerability, no link and nothing said of attacks.
        r.vulnerabilities = Some(v1::VulnerabilityTotals {
            affected_records_by_label: vec![],
            ..compared.clone()
        });
        assert_eq!(packages(&r), format!("{CALM}compared at every check"));
        // A package that cannot be told: compared, not at every check.
        r.vulnerabilities = Some(v1::VulnerabilityTotals {
            unknown_packages: 1,
            ..compared.clone()
        });
        assert!(
            packages(&r).starts_with(&format!("{CALM}compared · ")),
            "{}",
            packages(&r)
        );
        r.vulnerabilities = Some(compared.clone());
        // One on the catalogue's list: nothing is said of use in attacks here.
        r.vulnerabilities = Some(v1::VulnerabilityTotals {
            affected_exploited: 1,
            ..compared.clone()
        });
        assert!(!packages(&r).contains("attacks"), "{}", packages(&r));
        // A catalogue not current: not known, whatever its latest attempt said.
        r.vulnerabilities = Some(compared.clone());
        r.threats = Some(v1::Threats {
            read_at: Some(now - crate::threats::CURRENT_FOR - 1),
            outcome: v1::FeedOutcome::Unchanged as i32,
            ..Default::default()
        });
        assert!(
            packages(&r).ends_with(
                "<span class=\"dot\"></span>whether any is used in attacks is not known"
            ),
            "{}",
            packages(&r)
        );
        // Data of an ecosystem no project uses is not current: nothing is laid on the packages.
        r.not_covered = vec![v1::Uncovered {
            id: covered::VULNERABILITY_DATA_OLD.id.to_string(),
            fault: true,
            ..Default::default()
        }];
        r.vulnerabilities = Some(v1::VulnerabilityTotals {
            feeds: vec![feed(true, true), feed(false, false)],
            ..compared.clone()
        });
        assert!(
            packages(&r).starts_with(&format!("{CALM}compared at every check · ")),
            "{}",
            packages(&r)
        );
        // Orange once a project uses it, whatever the reason its package cannot be told for.
        r.vulnerabilities = Some(v1::VulnerabilityTotals {
            unknown_packages: 1,
            unknown_by_reason: vec![v1::Count {
                name: crate::vulnerabilities::INDEX_NOT_RECORDED.to_string(),
                count: 1,
            }],
            feeds: vec![feed(true, true), feed(false, true)],
            ..compared.clone()
        });
        assert!(
            packages(&r).starts_with("<span class=\"dot off look\"></span><a href="),
            "{}",
            packages(&r)
        );
        // Nor is it "at every check" for a lockfile of it with no package to be told.
        r.not_covered.clear();
        r.vulnerabilities = Some(v1::VulnerabilityTotals {
            feeds: vec![feed(true, true), feed(false, true)],
            ..compared
        });
        assert!(
            packages(&r).starts_with(&format!("{CALM}compared · ")),
            "{}",
            packages(&r)
        );
    }

    /// No false calm in the fold: a kind is folded into "None here, read in full" only where all
    /// its row says is that; a kind with a fault, a reading short of full or not fresh, no reading,
    /// or things in it keeps a row of its own.
    #[test]
    fn a_kind_is_folded_into_none_here_only_where_its_row_says_nothing_else() {
        let now = 1_800_000_000;
        let kind = |as_: &str, fresh: bool| v1::WatchedKind {
            kind: as_.to_string(),
            coverage: Some(v1::Completeness::Full as i32),
            fresh,
            read_at: Some(now - 40),
            ..Default::default()
        };
        let (profile, ssh) = ("Shell startup files", "SSH files");
        // Where each kind is drawn: folded, or in a row of its own.
        let drawn = |r: &v1::Status, what: &str| {
            let mut out = String::new();
            read_table(&mut out, &rows(r, &Links::summary(), now), now).unwrap();
            let folded = (out.lines().filter(|l| l.starts_with("<p class=\"kn\">")))
                .any(|l| l.contains(what));
            let row = (out.lines().filter(|l| l.starts_with("<div class=\"wr\">")))
                .any(|l| l.contains(&format!("<span>{what}</span>")));
            assert_ne!(folded, row, "{what}: {out}");
            folded
        };
        let things = [("shell startup files", 0), ("SSH files", 0)];
        let mut r = watched_status(
            &things,
            vec![
                kind(crate::watched::PROFILE, true),
                kind(crate::watched::SSH, false),
            ],
        );
        assert!(drawn(&r, profile));
        assert!(!drawn(&r, ssh));
        // No reading of it.
        let none = watched_status(&things, vec![kind(crate::watched::SSH, true)]);
        assert!(!drawn(&none, profile) && drawn(&none, ssh));
        // Things in it.
        let full = watched_status(
            &[("shell startup files", 2)],
            vec![kind(crate::watched::PROFILE, true)],
        );
        assert!(!drawn(&full, profile));
        // A fault that names it.
        r.not_covered = vec![v1::Uncovered {
            id: "could-not-read".to_string(),
            fault: true,
            watched_kinds: vec![crate::watched::PROFILE.to_string()],
            ..Default::default()
        }];
        assert!(!drawn(&r, profile));
    }

    /// No false calm: a kind with a place in a folder macOS protects is never said to be read in
    /// full or folded among those, and is not drawn as a fault.
    #[test]
    fn a_kind_with_a_place_in_a_folder_macos_protects_is_not_read_in_full_and_no_fault() {
        let now = 1_800_000_000;
        for count in [0, 2] {
            let mut r = all_read(now);
            let things = &mut r.this_mac.as_mut().unwrap().watched;
            (things.iter_mut().find(|t| t.what == "shell startup files"))
                .unwrap()
                .count = count;
            let profile = |r: &v1::Status| {
                let rows = rows(r, &Links::summary(), now);
                let row = rows.iter().find(|w| w.kind == "Shell startup files");
                row.map(|w| (w.level(), w.none_here())).unwrap()
            };
            assert_eq!(profile(&r), (Level::Whole, count == 0));
            r.not_covered = vec![v1::Uncovered {
                id: covered::PLACES_GUARDED.id.to_string(),
                watched_kinds: vec![crate::watched::PROFILE.to_string()],
                ..Default::default()
            }];
            assert_eq!(profile(&r), (Level::Short, false));
        }
    }

    /// A folded line carries its time: its kinds' last read, as their rows' column says it, once
    /// when it is the same and from the oldest to the latest when not, so a day-old reading never
    /// reads as one of now.
    #[test]
    fn a_folded_line_carries_when_its_kinds_were_read() {
        let now = 1_800_000_000;
        let kind = |as_: &str, at: i64| v1::WatchedKind {
            kind: as_.to_string(),
            coverage: Some(v1::Completeness::Full as i32),
            fresh: true,
            read_at: Some(at),
            ..Default::default()
        };
        let fold = |old: i64| {
            let r = watched_status(
                &[("shell startup files", 0), ("SSH files", 0)],
                vec![
                    kind(crate::watched::PROFILE, old),
                    kind(crate::watched::SSH, now - 40),
                ],
            );
            let mut out = String::new();
            read_table(&mut out, &rows(&r, &Links::summary(), now), now).unwrap();
            let line = out.lines().find(|l| l.starts_with("<p class=\"kn\">"));
            line.unwrap_or_else(|| panic!("{out}")).to_string()
        };
        let (old, new) = (view::when(now - 86_400, now), view::when(now - 40, now));
        let same = fold(now - 40);
        assert_eq!(same.matches(&new).count(), 1, "{same}");
        let apart = fold(now - 86_400);
        let at = |time: &str| apart.find(time).unwrap_or_else(|| panic!("{apart}"));
        assert!(at(&old) < at(&new), "{apart}");
    }

    /// The page of this Mac opens with what is read on it and in its projects: the summary's own
    /// rows, each leading within the page, so the two never say a kind apart; servers are on the
    /// page of what is beyond this Mac.
    #[test]
    fn the_index_of_this_mac_is_the_summary_s_rows_of_this_mac_and_its_projects() {
        let now = 1_800_000_000;
        let mut r = watched_status(
            &[("shell startup files", 3), ("git hooks in projects", 0)],
            vec![v1::WatchedKind {
                kind: crate::watched::PROFILE.to_string(),
                read_at: Some(now - 40),
                ..Default::default()
            }],
        );
        r.estate = Some(v1::Estate {
            servers: 2,
            ..Default::default()
        });
        r.not_covered = vec![v1::Uncovered {
            id: "could-not-read".to_string(),
            fault: true,
            watched_kinds: vec![crate::watched::PROFILE.to_string()],
            ..Default::default()
        }];
        let pages = crate::pages::pages(&r, &view::Answers::none(), now).unwrap();
        let page = |name: &str| &pages.iter().find(|(n, _)| n == name).unwrap().1;
        let lines = |html: &str, id: &str| -> Vec<String> {
            (section_of(html, id).lines())
                .filter(|l| l.starts_with("<div class=\"wr\""))
                .map(str::to_string)
                .collect()
        };
        let summary = lines(page(view::SUMMARY), "watched-here");
        let this_mac = page(&format!("{DETAILS}/{THIS_MAC}.html"));
        let index = lines(this_mac, "read-here");
        let from_details: Vec<String> = (summary.iter())
            .filter(|l| !l.contains("Servers you log in to"))
            .map(|l| {
                l.replace(&format!("href=\"{DETAILS}/"), "href=\"").replace(
                    &format!("href=\"#{NOT_READ}\""),
                    &format!("href=\"../{}#{NOT_READ}\"", view::SUMMARY),
                )
            })
            .collect();
        assert!(
            summary.len() > from_details.len() && !index.is_empty(),
            "{summary:?}"
        );
        assert_eq!(index, from_details);
        let at = |id: &str| this_mac.find(&format!("<section id=\"{id}\"")).unwrap();
        assert!(at("read-here") < at("no-answer"), "{this_mac}");
    }

    /// A status with every kind of place on this Mac read in full and fresh, one thing in each.
    fn all_read(now: i64) -> v1::Status {
        let mut things = Vec::new();
        let mut kinds = Vec::new();
        let mut installed = Vec::new();
        for (count, what, _) in covered::watched() {
            things.push(v1::WatchedThing {
                what: what.to_string(),
                count: 1,
                how: "hourly".to_string(),
            });
            match count {
                Count::Files(as_) => kinds.push(v1::WatchedKind {
                    kind: as_.to_string(),
                    coverage: Some(v1::Completeness::Full as i32),
                    fresh: true,
                    read_at: Some(now - 40),
                    ..Default::default()
                }),
                Count::Installed(kind) => installed.push(v1::IntegrityReading {
                    kind: kind.to_string(),
                    completeness: v1::Completeness::Full as i32,
                    ..Default::default()
                }),
                Count::Accounts | Count::Trust | Count::Dependencies => {}
            }
        }
        v1::Status {
            this_mac: Some(v1::ThisMac {
                watched: things,
                fresh: true,
                ..Default::default()
            }),
            watched: Some(v1::WatchedPlaces {
                kinds,
                ..Default::default()
            }),
            integrity: Some(v1::Integrity {
                readings: installed,
                ..Default::default()
            }),
            last_finished_run: Some(v1::FinishedCheck {
                check: Some(v1::CheckMark {
                    started_at: now - 60,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    /// The row of a group on the summary, whole, by the group's name.
    fn group_row(r: &v1::Status, group: &str, now: i64) -> String {
        let mut out = String::new();
        watched_table(&mut out, r, now).unwrap();
        let start = format!("<div class=\"sw\"><span class=\"swl\">{group}</span>");
        let line = out.lines().find(|l| l.starts_with(&start));
        line.unwrap_or_else(|| panic!("{group}: {out}")).to_string()
    }

    /// What the right of a group's row says: its dot and its words.
    fn group_state(row: &str) -> &str {
        let state = &row[row.find("<span class=\"swr\">").unwrap() + 18..];
        state.trim_end_matches("</span></div>")
    }

    /// No false calm in a sum: the row of a group says "read in full" only while every kind it
    /// sums is read in full and fresh, and else takes the worst state among them, in the words
    /// their rows use, and says how many are not read in full. Each state a kind can have, alone
    /// among kinds read in full: read but not fresh, partial, not read at all, a completeness the
    /// status gives no word for and one this build does not know, no reading, a fault of the
    /// status that names it; and the same for the one kind of servers.
    #[test]
    fn a_group_s_row_is_never_calmer_than_any_kind_it_sums() {
        let now = 1_800_000_000;
        let base = all_read(now);
        let kinds = (covered::watched().into_iter())
            .filter(|(c, ..)| !covered::in_projects(*c) && !matches!(c, Count::Dependencies))
            .count();
        let row = group_row(&base, ON_THIS_MAC, now);
        assert_eq!(group_state(&row), format!("{CALM}read in full"), "{row}");
        assert!(
            row.contains(&format!(
                "<span class=\"swm\">{kinds} kinds of place · {kinds} things</span>"
            )),
            "{row}"
        );
        let one_short = |change: &dyn Fn(&mut v1::WatchedKind)| {
            let mut r = base.clone();
            let kinds = &mut r.watched.as_mut().unwrap().kinds;
            change(
                kinds
                    .iter_mut()
                    .find(|k| k.kind == crate::watched::PROFILE)
                    .unwrap(),
            );
            group_row(&r, ON_THIS_MAC, now)
        };
        use v1::Completeness as C;
        for coverage in [C::Partial as i32, C::None as i32, C::Unspecified as i32, 99] {
            let row = one_short(&|k| k.coverage = Some(coverage));
            assert_eq!(
                group_state(&row),
                format!("{CALM}read"),
                "{coverage}: {row}"
            );
            assert!(row.contains(" · 1 not read in full</span>"), "{row}");
        }
        let row = one_short(&|k| k.fresh = false);
        assert_eq!(group_state(&row), format!("{CALM}read"), "{row}");
        // No reading of it.
        let mut r = base.clone();
        r.watched
            .as_mut()
            .unwrap()
            .kinds
            .retain(|k| k.kind != crate::watched::PROFILE);
        let row = group_row(&r, ON_THIS_MAC, now);
        assert_eq!(
            group_state(&row),
            format!("{NEVER}1 not checked yet"),
            "{row}"
        );
        assert!(row.contains(" · 1 not read in full</span>"), "{row}");
        // With no reading, the accounts and trust domains have no count.
        let mut r = base.clone();
        (r.watched, r.integrity) = (None, None);
        (r.this_mac.as_mut().unwrap().watched)
            .retain(|w| !matches!(w.what.as_str(), covered::ACCOUNTS | crate::watched::TRUST));
        let row = group_row(&r, ON_THIS_MAC, now);
        assert_eq!(
            group_state(&row),
            format!("{NEVER}not checked yet"),
            "{row}"
        );
        // A fault that names it, beside one never checked: the fault, leading to where it is told.
        r = base.clone();
        r.watched
            .as_mut()
            .unwrap()
            .kinds
            .retain(|k| k.kind != crate::watched::SSH);
        r.not_covered = vec![v1::Uncovered {
            id: "could-not-read".to_string(),
            fault: true,
            watched_kinds: vec![crate::watched::PROFILE.to_string()],
            ..Default::default()
        }];
        let row = group_row(&r, ON_THIS_MAC, now);
        assert_eq!(
            group_state(&row),
            format!(
                "<span class=\"dot off look\"></span><a href=\"#{NOT_READ}\" aria-label=\"{NOT_READ_TITLE}: not all can be read now\">not all can be read now</a>"
            ),
            "{row}"
        );
        assert!(row.contains(" · 2 not read in full</span>"), "{row}");
        // The servers, each of their states.
        let servers = |checked: u64, fault: bool| {
            let mut r = base.clone();
            r.estate = Some(v1::Estate {
                servers: 3,
                servers_checked_in_last_check: checked,
                ..Default::default()
            });
            if fault {
                r.not_covered = vec![v1::Uncovered {
                    id: covered::SERVERS_NOT_OPENED.id.to_string(),
                    fault: true,
                    count: 1,
                    ..Default::default()
                }];
            }
            group_state(&group_row(&r, BEYOND_THIS_MAC, now)).to_string()
        };
        // Checked says nothing of whether all of a server could be read, so the group does not either.
        assert_eq!(servers(3, false), format!("{CALM}checked"));
        assert_eq!(servers(2, false), format!("{CALM}read"));
        assert_eq!(servers(0, false), format!("{NEVER}not checked yet"));
        assert!(servers(3, true).starts_with("<span class=\"dot off look\">"));
        // Each cause of the servers' faults counts its own; with no servers and no fault there is
        // no row, and a fault is a row with no servers counted.
        let mut r = base.clone();
        r.not_covered = vec![v1::Uncovered {
            id: covered::SERVERS_NOT_OPENED.id.to_string(),
            fault: true,
            count: 1,
            ..Default::default()
        }];
        let state = self::row(&r, "Servers", now).0;
        assert!(state.ends_with("1 could not be opened</a>"), "{state}");
        assert!(!state.contains("not checked last time"), "{state}");
        let none = rows(&base, &Links::summary(), now);
        assert!(!none.iter().any(|r| r.group == BEYOND_THIS_MAC));
    }

    /// The table says how often a kind is read: within seconds where it is read as it changes,
    /// else at full checks.
    #[test]
    fn a_kind_read_as_it_changes_is_said_read_within_seconds() {
        let mut r = watched_status(&[("startup items", 1), ("SSH files", 1)], vec![]);
        r.this_mac.as_mut().unwrap().watched[0].how = "live".to_string();
        let rows = rows(&r, &Links::summary(), 1_800_000_000);
        let how = |what: &str| rows.iter().find(|r| r.kind.starts_with(what)).unwrap().how;
        assert_eq!(how("Startup items"), "within seconds");
        assert_eq!(how("SSH files"), "at full checks");
    }

    /// Every kind of place the table has is in it, inside the one disclosure under the groups'
    /// rows, which the page writes open while a kind in it has a fault, so a fault is never folded
    /// away; with none it starts closed, and its summary opens it without the script.
    #[test]
    fn every_kind_is_in_the_table_inside_the_disclosure_which_is_open_while_one_has_a_fault() {
        let now = 1_800_000_000;
        let drawn = |r: &v1::Status| {
            let mut out = String::new();
            watched_table(&mut out, r, now).unwrap();
            let at = out
                .find("<details class=\"kinds\"")
                .unwrap_or_else(|| panic!("{out}"));
            (out[..at].to_string(), out[at..].to_string())
        };
        let mut r = real_size(now);
        assert!(
            r.not_covered
                .iter()
                .any(|u| u.fault && !u.watched_kinds.is_empty())
        );
        let (above, inside) = drawn(&r);
        assert!(!above.contains("<div class=\"wr\""), "{above}");
        assert!(
            inside.starts_with("<details class=\"kinds\" open>\n<summary>"),
            "{inside}"
        );
        let rows = rows(&r, &Links::summary(), now);
        assert!(
            inside.contains(&format!("<span class=\"n\">{} kinds</span>", rows.len())),
            "{inside}"
        );
        for row in &rows {
            let kind = esc(&row.kind);
            let own = format!("<span>{kind}</span>");
            let folded = (inside.lines().filter(|l| l.starts_with("<p class=\"kn\">")))
                .filter(|l| l.contains(&kind))
                .count();
            let drawn = inside.matches(&own).count() + folded;
            assert_eq!(drawn, 1, "{kind} is in the table once: {inside}");
        }
        // Every fault a limit: the kinds are as drawn, the disclosure closed.
        for u in &mut r.not_covered {
            u.fault = false;
        }
        let (_, inside) = drawn(&r);
        assert!(
            inside.starts_with("<details class=\"kinds\">\n<summary>"),
            "{inside}"
        );
        // A fault of the servers alone opens it too.
        r.not_covered = vec![v1::Uncovered {
            id: covered::SERVERS_NOT_OPENED.id.to_string(),
            fault: true,
            count: 1,
            ..Default::default()
        }];
        assert!(drawn(&r).1.starts_with("<details class=\"kinds\" open>"));
    }

    #[test]
    fn each_reading_time_in_the_table_carries_its_full_datetime() {
        let now = 1_800_000_000;
        // Read the day before, so each time is a date and a time.
        let mut r = all_read(now);
        for k in &mut r.watched.as_mut().unwrap().kinds {
            k.read_at = Some(now - 86_400);
        }
        let check = r.last_finished_run.as_mut().and_then(|f| f.check.as_mut());
        check.unwrap().started_at = now - 86_400;
        r.this_mac.as_mut().unwrap().watched[0].count = 0;
        let mut out = String::new();
        watched_table(&mut out, &r, now).unwrap();
        let times: Vec<&str> = out.split("<time ").skip(1).collect();
        assert!(times.len() > 1 && out.contains("<p class=\"kn\">"), "{out}");
        let whole = format!("datetime=\"{}\"", figures::iso(now - 86_400));
        for time in times {
            assert!(time.split_once('>').unwrap().0.contains(&whole), "{time}");
        }
    }

    /// Without the script nothing under the findings is out of reach: each section is in the
    /// page as written, every disclosure in them is a `<details>` that its own `<summary>`
    /// opens, and nothing in them is hidden but the copy buttons the script shows.
    #[test]
    fn without_the_script_every_section_under_the_findings_is_there_and_every_disclosure_opens() {
        let now = 1_800_000_000;
        let r = real_size(now);
        let pages = crate::pages::pages(&r, &view::Answers::none(), now).unwrap();
        let summary = &pages.iter().find(|(n, _)| n == view::SUMMARY).unwrap().1;
        let page = summary.replace(crate::happens::SCRIPT_TAG, "");
        for id in ["watched-here", NOT_READ, crate::not_read_here::ANCHOR] {
            let section = section_of(&page, id);
            assert!(!section.is_empty(), "{id}");
            assert_eq!(
                section.contains("<details"),
                id != NOT_READ,
                "{id}: {section}"
            );
            for (at, _) in section.match_indices("<details") {
                let open = &section[at..];
                let tag = &open[..open.find('>').unwrap() + 1];
                assert!(
                    open[tag.len()..].trim_start().starts_with("<summary"),
                    "{id}: {open}"
                );
            }
            let hidden = section.matches(" hidden").count();
            assert_eq!(hidden, section.matches(super::super::COPY).count(), "{id}");
        }
    }
}
