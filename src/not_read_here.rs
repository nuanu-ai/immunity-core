//! The last section of the summary: what this version does not read here. Every limit the status
//! holds is told in it once, and nowhere else on the pages, in one section that starts
//! collapsed. A limit is a thing not covered that the status does not mark a fault
//! (`Uncovered.fault`); this file decides nothing of that, and its words are the status's. Every
//! name and what a source said goes through the printer (`pages::apart`), as on every page.

use crate::contract::v1::Uncovered;
use crate::covered::YOU;
use crate::escaped::esc;
use crate::figures::counted;
use crate::view::Out;
use std::fmt::Write;

/// The section's anchor.
pub const ANCHOR: &str = crate::view_paths::NOT_READ_HERE;

/// The groups the limits are told in, by the status's scope of each (`covered::SCOPES`). One of a
/// scope not named here is told on this Mac, so none is left out.
const GROUPS: [(&str, &str); 4] = [
    ("On this Mac", "this_mac"),
    ("In your projects", "projects"),
    ("Beyond this Mac", "servers"),
    (crate::view_paths::THREAT_DATA_TITLE, "threats"),
];

/// The section, when the status holds a limit: its title with how many, then one line for each
/// limit in the order of the status, grouped by where it holds, each group a row of the summary's
/// grid with its name on the left.
pub fn section(out: &mut String, limits: &[&Uncovered]) -> Out {
    if limits.is_empty() {
        return Ok(());
    }
    writeln!(
        out,
        "<section id=\"{ANCHOR}\">\n<details>\n<summary class=\"wsh\"><h2>What this version does not read here</h2><span class=\"n\">{}</span></summary>",
        esc(&counted(limits.len() as i64, "thing", "things"))
    )?;
    let group = |u: &Uncovered| (GROUPS.iter().position(|(_, s)| *s == u.scope)).unwrap_or(0);
    for (i, (title, _)) in GROUPS.iter().enumerate() {
        let list: Vec<&Uncovered> = (limits.iter().copied()).filter(|u| group(u) == i).collect();
        if list.is_empty() {
            continue;
        }
        writeln!(
            out,
            "<div class=\"sw\"><p class=\"swl\">{}</p>\n<ul class=\"swm limits\">",
            esc(title)
        )?;
        for u in list {
            line(out, u)?;
        }
        out.push_str("</ul></div>\n");
    }
    out.push_str("</details>\n</section>\n");
    Ok(())
}

/// One limit: its title, the things it names with what their source said, as data, and what the
/// person can do where the person can do something.
fn line(out: &mut String, u: &Uncovered) -> Out {
    write!(out, "<li id=\"{}\">{}", esc(&u.id), esc(&u.title))?;
    let apart = crate::pages::apart(u);
    if !apart.is_empty() {
        write!(out, " <span class=\"mono\">{}</span>", apart.join("; "))?;
    }
    if u.who == YOU {
        write!(out, "<span class=\"advice\">{}</span>", esc(&u.advice))?;
    }
    out.push_str("</li>\n");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A limit is told under the group of its scope, one of a scope not named on this Mac, and
    /// says what to do only where the person can do something.
    #[test]
    fn a_limit_is_told_under_its_scope_with_advice_only_where_the_person_can_act() {
        let limit = |id: &str, scope: &str, who: &str| Uncovered {
            id: id.to_string(),
            scope: scope.to_string(),
            who: who.to_string(),
            advice: format!("advice of {id}"),
            ..Default::default()
        };
        let (a, b) = (limit("a", "projects", YOU), limit("b", "elsewhere", "core"));
        let mut out = String::new();
        section(&mut out, &[&a, &b]).unwrap();
        let mac = out.find("On this Mac").unwrap();
        let projects = (out.find("In your projects")).unwrap_or_else(|| panic!("{out}"));
        let (at_a, at_b) = (out.find("id=\"a\"").unwrap(), out.find("id=\"b\"").unwrap());
        assert!(mac < at_b && at_b < projects && projects < at_a, "{out}");
        assert!(out.contains("advice of a"), "{out}");
        assert!(!out.contains("advice of b"), "{out}");
    }
}
