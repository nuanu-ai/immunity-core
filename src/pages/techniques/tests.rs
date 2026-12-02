//! The tests of "Attack techniques watched" (`src/pages/techniques.rs`) and of its readout in the
//! one script (`src/happens.js`), run in the JavaScriptCore shell macOS ships.

use super::*;
use crate::events::Level;
use crate::happens::tests::{PADDING, all_arriving, run_js};
use crate::sigma::{self, Rules};

/// The answer of `immunity rules` and what the status says the rules do now, for these rules
/// and this level, with the level's matches of the week and the core's own rules.
fn answers(rules: &Rules, l: Option<&Level>) -> (v1::Rules, v1::RulesNow) {
    let none = BTreeMap::new();
    let week = l.map_or(&none, |l| &l.matches_last_week);
    let mut m = rules.message(Some((&none, week)));
    m.catalogue = Some(crate::findings::catalogue());
    (m, crate::status::rules_now_of(rules, l))
}

/// The grid for these rules, this level and these open findings.
fn grid_of(
    rules: &Rules,
    l: Option<&Level>,
    open: &[Open],
) -> Vec<(&'static Tactic, Vec<(&'static str, State)>)> {
    let (m, r) = answers(rules, l);
    let d = drawn(&m, &r);
    let core = m.catalogue.as_ref().unwrap().rules.clone();
    grid(attack(), &known(&d, &core, open))
}

/// The states drawn for one technique, a square for each tactic it is drawn in.
fn states(grid: &[(&Tactic, Vec<(&str, State)>)], tech: &str) -> Vec<State> {
    (grid.iter().flat_map(|(_, s)| s))
        .filter(|(t, _)| *t == tech)
        .map(|(_, s)| *s)
        .collect()
}

/// How many tactics of the matrix list a technique.
fn in_tactics(tech: &str) -> usize {
    (attack().tactics.iter())
        .filter(|t| t.techniques.iter().any(|x| x == tech))
        .count()
}

/// The techniques, as parents, that the `attack.t…` tags in the text of each rule evaluated in
/// full name, counted again from the raw rule files.
fn tagged_in_full(rules: &Rules) -> BTreeSet<String> {
    let mut tagged = BTreeSet::new();
    for l in (rules.rules.iter()).filter(|l| l.placement == sigma::Placement::Evaluated) {
        let text = l.source.files.iter().find(|(f, _)| *f == l.file).unwrap().1;
        for word in text.split_whitespace() {
            // A tag in a YAML list or in a JSON one, as the translated rules write theirs.
            let word = word.trim_matches(['[', ']', '"', ',']);
            if let Some(t) = word.strip_prefix("attack.t") {
                tagged.insert(format!("T{}", t.split('.').next().unwrap()));
            }
        }
    }
    tagged
}

/// The techniques, as parents, the core's own rules name.
fn of_core() -> BTreeSet<String> {
    (crate::findings::catalogue().rules.iter())
        .filter_map(|c| c.technique.as_deref())
        .map(|t| parent(t).to_string())
        .collect()
}

#[test]
fn every_technique_of_the_matrix_has_one_square_in_each_of_its_tactics_watched_or_not() {
    // What is not watched is on the page: each tactic's row holds every technique MITRE lists
    // for it, once, whatever its state, in the matrix's order of tactics. Counted again from
    // MITRE's file as it is.
    let data: Value = serde_json::from_str(ATTACK).unwrap();
    let raw = data["tactics"].as_array().unwrap();
    for l in [None, Some(&all_arriving())] {
        let grid = grid_of(Rules::shipped(), l, &[]);
        assert_eq!(grid.len(), raw.len());
        for ((tactic, squares), raw) in grid.iter().zip(raw) {
            assert_eq!(tactic.name, raw["name"].as_str().unwrap());
            let listed: Vec<&str> = (raw["techniques"].as_array().unwrap().iter())
                .map(|t| t.as_str().unwrap())
                .collect();
            let drawn: BTreeSet<&str> = squares.iter().map(|(t, _)| *t).collect();
            assert_eq!(squares.len(), listed.len(), "{}", tactic.name);
            assert_eq!(drawn, listed.into_iter().collect(), "{}", tactic.name);
        }
    }
    // MITRE's file as made: the matrix's order, and a name for every technique drawn.
    let a = attack();
    assert_eq!(a.release, "v20.1");
    assert_eq!(a.names.len(), 154);
    assert_eq!(a.tactics.first().unwrap().name, "Initial Access");
    assert_eq!(a.tactics.last().unwrap().name, "Impact");
    assert!((a.tactics.iter().flat_map(|t| &t.techniques)).all(|t| a.names.contains_key(t)));
}

#[test]
fn a_square_is_drawn_watched_only_when_a_rule_watching_now_names_its_technique() {
    // No false calm. While the level runs, a technique is watched exactly when a published rule
    // evaluated in full or one of the core's own rules names it. While the level is off, a
    // technique only published rules name is not watched and one the core's own rules name stays
    // watched. A rule the status names among those that do not watch watches nothing.
    let published = tagged_in_full(Rules::shipped());
    let core = of_core();
    assert!(!core.is_empty() && !published.is_subset(&core));
    let watched = |grid: &[(&Tactic, Vec<(&str, State)>)]| -> BTreeSet<String> {
        (grid.iter().flat_map(|(_, s)| s))
            .filter(|(_, s)| *s == State::Watched)
            .map(|(t, _)| t.to_string())
            .collect()
    };
    let in_matrix = |set: &BTreeSet<String>| -> BTreeSet<String> {
        set.iter()
            .filter(|t| attack().names.contains_key(*t))
            .cloned()
            .collect()
    };
    let on = grid_of(Rules::shipped(), Some(&all_arriving()), &[]);
    assert_eq!(
        watched(&on),
        in_matrix(&published.union(&core).cloned().collect())
    );
    let off = grid_of(Rules::shipped(), None, &[]);
    assert_eq!(watched(&off), in_matrix(&core));
    let only_published = published
        .difference(&core)
        .find(|t| attack().names.contains_key(*t));
    let only_published = only_published.unwrap();
    assert!(
        states(&off, only_published)
            .iter()
            .all(|s| *s == State::NotWatched)
    );
    // The status names every rule among those that do not watch.
    let (m, mut r) = answers(Rules::shipped(), Some(&all_arriving()));
    r.not_watching = (m.evaluated.iter().filter_map(|s| s.rule.clone()))
        .map(|rule| v1::NotWatching {
            rule: Some(rule),
            reason: 99,
            not_arriving: Vec::new(),
        })
        .collect();
    let core_rules = m.catalogue.as_ref().unwrap().rules.clone();
    let named = grid(attack(), &known(&drawn(&m, &r), &core_rules, &[]));
    assert_eq!(watched(&named), in_matrix(&core));
    // Named alone, a rule watches nothing and every other rule still watches.
    r.not_watching.truncate(1);
    let one = r.not_watching[0].rule.as_ref().unwrap().name.clone();
    let rows = drawn(&m, &r);
    let full: Vec<&Drawn> = rows.iter().take(m.evaluated.len()).collect();
    assert!(full.iter().all(|d| d.watching == (d.rule.name != one)));
}

/// A rule for macOS program starts tagged with a technique no rule of the core's own names;
/// `also` is a second alternative of its selection.
const IN_PART: &str = "title: Checked in part
id: 11111111-1111-4111-8111-111111111111
status: test
level: medium
tags:
    - attack.t1021.004
logsource:
    category: process_creation
    product: macos
detection:
    selection:
        - Image|endswith: '/ssh'
        - User: 'root'
    condition: selection
";
const IN_FULL: &str = "title: Checked in full
id: 22222222-2222-4222-8222-222222222222
status: test
level: medium
tags:
    - attack.t1021.004
logsource:
    category: process_creation
    product: macos
detection:
    selection:
        Image|endswith: '/ssh'
    condition: selection
";

#[test]
fn a_technique_only_a_rule_checked_in_part_names_is_not_watched_and_what_it_matched_is_drawn() {
    // A rule evaluated in part never matches some of what it looks for here; drawing its
    // technique as watched would claim what the program does not do. What it matched on this
    // Mac is drawn, as a match.
    let state = |files: &[(&'static str, &'static str)], week: BTreeMap<String, i64>| {
        let mut l = all_arriving();
        l.matches_last_week = week;
        states(&grid_of(&Rules::load(files), Some(&l), &[]), "T1021")
    };
    let n = in_tactics("T1021");
    let part = state(&[("in-part.yml", IN_PART)], BTreeMap::new());
    assert_eq!(part, vec![State::NotWatched; n]);
    let week = BTreeMap::from([("11111111-1111-4111-8111-111111111111".to_string(), 1)]);
    let hit = state(&[("in-part.yml", IN_PART)], week);
    assert_eq!(hit, vec![State::Matched; n]);
    let both = [("in-part.yml", IN_PART), ("in-full.yml", IN_FULL)];
    assert_eq!(state(&both, BTreeMap::new()), vec![State::Watched; n]);
}

/// The answers with these findings listed, each id `immunity finding` answers with the
/// technique beside it, and the rules for this level.
fn with_findings<'a>(
    listed: Vec<(&str, &str, v1::FindingState, bool)>,
    techniques: BTreeMap<String, String>,
    l: Option<&Level>,
) -> Answers<'a> {
    let findings = listed
        .into_iter()
        .map(|(id, rule, state, urgent)| v1::ListedFinding {
            finding: Some(v1::FindingRef {
                id: id.to_string(),
                rule: Some(rule.to_string()),
                state: state as i32,
                urgent,
                ..Default::default()
            }),
            ..Default::default()
        })
        .collect();
    Answers {
        findings: v1::Findings {
            findings,
            ..Default::default()
        },
        finding: Box::new(move |id| {
            Ok(techniques.get(id).map(|t| v1::Finding {
                technique_text: Some(t.clone()),
                ..Default::default()
            }))
        }),
        rules: answers(Rules::shipped(), l).0,
        ..Answers::none()
    }
}

#[test]
fn a_technique_an_open_finding_names_is_never_drawn_quieter_than_that_finding_s_tier() {
    // Every square of a technique an open finding needs the person now for is drawn as needing
    // the person now, one only a finding to look at names as to look at, on every tactic of it,
    // whether the finding names it by its rule, published or the core's own, or by what
    // `immunity finding` gives, and whether a rule watches it now or not. An answered finding
    // raises nothing; a rule that only matched is drawn as a match.
    let padding = Rules::shipped().by_id(PADDING).unwrap();
    let padding = padding.meta.as_ref().unwrap().name.clone();
    let sw_vers = "5de06a6f-673a-4fc0-8d48-bcfe3837b033";
    let mut l = all_arriving();
    l.matches_last_week = BTreeMap::from([(sw_vers.to_string(), 3), (PADDING.to_string(), 1)]);
    for level in [Some(&l), None] {
        let a = with_findings(
            vec![
                ("f1", &padding, v1::FindingState::Open, true),
                ("f2", "watched.login-hook", v1::FindingState::Open, false),
                ("f3", crate::verdict::RULE, v1::FindingState::Open, false),
                (
                    "f4",
                    crate::verdict::RULE,
                    v1::FindingState::Unspecified,
                    true,
                ),
                ("f5", crate::verdict::RULE, v1::FindingState::Open, false),
                ("f6", "watched.autostart", v1::FindingState::Seen, true),
            ],
            BTreeMap::from([
                ("f3".to_string(), "T1059.004".to_string()),
                ("f4".to_string(), "T1059".to_string()),
                ("f5".to_string(), "T1110.001".to_string()),
            ]),
            level,
        );
        let open = open(&a).unwrap();
        let r = crate::status::rules_now_of(Rules::shipped(), level);
        let d = drawn(&a.rules, &r);
        let core = a.rules.catalogue.as_ref().unwrap().rules.clone();
        let g = grid(attack(), &known(&d, &core, &open));
        for (tech, state) in [
            ("T1027", State::Now),
            ("T1037", State::Look),
            ("T1059", State::Now),
            ("T1110", State::Look),
            ("T1543", State::Watched),
        ] {
            assert_eq!(states(&g, tech), vec![state; in_tactics(tech)], "{tech}");
        }
        if level.is_some() {
            assert_eq!(
                states(&g, "T1082"),
                vec![State::Matched; in_tactics("T1082")]
            );
        }
        // The most telling first within a tactic.
        for (_, squares) in &g {
            assert!(
                squares
                    .windows(2)
                    .all(|w| (w[0].1, w[0].0) <= (w[1].1, w[1].0))
            );
        }
    }
}

/// The summary's section for this level, the shipped rules and these answers, as the page
/// writes it.
fn section_for(l: Option<&Level>, a: &Answers) -> String {
    let r = v1::Status {
        rules: Some(crate::status::rules_now_of(Rules::shipped(), l)),
        event_level: l.map(|_| v1::EventLevel::default()),
        ..Default::default()
    };
    let mut out = String::new();
    section(&mut out, &r, a).unwrap();
    out
}

#[test]
fn while_no_published_rule_watches_one_line_says_so_in_the_status_s_words_above_the_grid() {
    // A square never reads as watched live while nothing reads events: with the level off,
    // a line above the grid names its state as the status words it, and with a status that says
    // the rules watch but gives no level, no published rule is drawn as watching.
    let a = with_findings(Vec::new(), BTreeMap::new(), None);
    let off = section_for(None, &a);
    let line = off.find("<p class=\"tqo\"><strong>Program starts: not looked for yet.</strong>");
    assert!(
        line.unwrap() < off.find("<div class=\"tqg\">").unwrap(),
        "{off}"
    );
    let on = section_for(
        Some(&all_arriving()),
        &with_findings(Vec::new(), BTreeMap::new(), Some(&all_arriving())),
    );
    assert!(!on.contains("class=\"tqo\""), "{on}");
    let watched = |page: &str| page.matches("<span class=\"tq watched\" role").count();
    assert!(watched(&on) > watched(&off));
    let mut r = v1::Status {
        rules: Some(crate::status::rules_now_of(
            Rules::shipped(),
            Some(&all_arriving()),
        )),
        ..Default::default()
    };
    let mut no_level = String::new();
    section(&mut no_level, &r, &a).unwrap();
    assert_eq!(watched(&no_level), watched(&off), "{no_level}");
    r.event_level = Some(v1::EventLevel {
        in_words: Some(v1::EventLevelWords {
            state: "not installed".to_string(),
            ..Default::default()
        }),
        ..Default::default()
    });
    r.rules.as_mut().unwrap().watching = Some(false);
    let mut named = String::new();
    section(&mut named, &r, &a).unwrap();
    assert!(
        named.contains("<strong>Program starts: not installed.</strong>"),
        "{named}"
    );
}

#[test]
fn the_section_counts_techniques_watched_and_never_says_coverage_covered_protected_or_a_share() {
    // Watched is what a rule watches, not what the Mac is safe from: the words a person reads
    // and every square's title say no such thing, and the counts are of techniques watched,
    // never out of the matrix.
    let l = all_arriving();
    let a = with_findings(Vec::new(), BTreeMap::new(), Some(&l));
    for page in [section_for(Some(&l), &a), section_for(None, &a)] {
        let mut said = String::new();
        let mut rest = page.as_str();
        // What is read: the text between tags, and every title, which is a square's name too.
        while let Some(i) = rest.find('<') {
            said.push_str(&rest[..i]);
            let end = rest[i..].find('>').unwrap() + i;
            if let Some(at) = rest[i..end].find(" title=\"") {
                let v = &rest[i + at + " title=\"".len()..];
                said.push_str(&v[..v.find('"').unwrap()]);
                said.push('\n');
            }
            rest = &rest[end + 1..];
        }
        let lower = said.to_lowercase();
        for word in ["coverage", "covered", "protected", "%"] {
            assert!(!lower.contains(word), "{word}: {said}");
        }
        // No count out of another: "65 of 154" or "65/154".
        let shares = (said.match_indices([' ', '/']))
            .filter(|(i, s)| *s == "/" || said[i + 1..].starts_with("of "))
            .filter(|(i, s)| {
                let after = &said[i + if *s == "/" { 1 } else { 4 }..];
                after.starts_with(|c: char| c.is_ascii_digit())
            });
        assert_eq!(shares.count(), 0, "{said}");
        let n = attack()
            .names
            .keys()
            .filter(|t| page.contains(&format!("data-t=\"{t}\" data-n")))
            .count();
        assert_eq!(n, 154);
        assert!(
            page.contains(" techniques watched, by what an attacker"),
            "{page}"
        );
    }
}

/// Every square of a section: its attributes, by name, as a browser reads them.
fn squares(page: &str) -> Vec<BTreeMap<String, String>> {
    let unescape = |v: &str| {
        (v.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\""))
        .replace("&#39;", "'")
        .replace("&amp;", "&")
    };
    let grid = &page[page.find("<div class=\"tqg\">").unwrap()..];
    let grid = &grid[..grid.find("<div class=\"tqr\"").unwrap()];
    (grid.split("<span class=\"tq ").skip(1))
        .map(|s| {
            let tag = &s[..s.find('>').unwrap()];
            let mut attrs = BTreeMap::new();
            let (class, mut rest) = tag.split_once('"').unwrap();
            attrs.insert("class".to_string(), class.to_string());
            while let Some((name, value)) = rest.split_once("=\"") {
                let (value, after) = value.split_once('"').unwrap();
                attrs.insert(name.trim().to_string(), unescape(value));
                rest = after;
            }
            attrs
        })
        .collect()
}

#[test]
fn without_the_script_every_square_has_its_name_and_state_as_its_title_and_accessible_name() {
    // The section is whole without its script: each square says its id, its name, its state
    // and whose rules watch it in its title, which a browser shows when it is pointed at and a
    // screen reader reads as the name of an image.
    let l = all_arriving();
    let a = with_findings(
        vec![("f1", "watched.login-hook", v1::FindingState::Open, true)],
        BTreeMap::new(),
        Some(&l),
    );
    let page = section_for(Some(&l), &a);
    let all = squares(&page);
    assert_eq!(all.len(), 179);
    let mut seen = BTreeSet::new();
    for s in &all {
        let (t, name) = (&s["data-t"], &attack().names[&s["data-t"]]);
        let word = State::ALL
            .into_iter()
            .find(|w| w.class() == s["class"])
            .unwrap()
            .word();
        let (said, who) = s["title"].rsplit_once(" · ").unwrap();
        assert!(said.starts_with(&format!("{t} {name}: {word}")), "{s:?}");
        let rules = [
            "published rule",
            "of Immunity Core's own",
            "no rule watching now",
        ];
        assert!(rules.iter().any(|r| who.contains(r)), "{s:?}");
        assert_eq!(s["role"], "img");
        seen.insert(word);
    }
    assert!(seen.is_superset(&BTreeSet::from(["needs you now", "watched", "not watched"])));
}

#[test]
fn the_readout_says_what_the_square_says_sets_it_as_text_and_marks_every_square_of_its_technique() {
    // The script's readout and the page's markup say the same of a square: its id and name,
    // its tactics, its state and whose rules watch it, and MITRE's first sentence, each set as
    // text, never as markup. Pointing marks every square of the technique; a click keeps the
    // readout while the pointer moves on; Escape lets it go and the readout says again what the
    // squares are.
    let k = Known {
        published: 2,
        core: 1,
        ..Default::default()
    };
    let mut page = String::from("<div class=\"tqg\">");
    square(&mut page, "T1546", State::Watched, &k).unwrap();
    square(&mut page, "T1546", State::Watched, &k).unwrap();
    square(&mut page, "T1059", State::NotWatched, &Known::default()).unwrap();
    readout(&mut page).unwrap();
    let all = squares(&page);
    let made: Vec<Value> = all.iter().map(|a| serde_json::json!(a)).collect();
    // The name of the row each square is in; markup in it is text.
    let rows = ["Persistence", "Privilege <b>Escalation</b>", "Execution"];
    let stand_in = format!(
        r#"var window = globalThis;
function el(a) {{
  var e = {{ a: a || {{}}, on: {{}}, cls: {{}}, hidden: false, textContent: "",
    getAttribute: function (n) {{ return n in this.a ? this.a[n] : null; }},
    setAttribute: function (n, v) {{ this.a[n] = String(v); }},
    removeAttribute: function (n) {{ delete this.a[n]; }},
    matches: function (sel) {{ return sel === ".tq[data-t]" && "data-t" in this.a; }},
    addEventListener: function (t, f) {{ this.on[t] = f; }} }};
  e.classList = {{ toggle: function (c, on) {{ if (on) e.cls[c] = 1; else delete e.cls[c]; }} }};
  Object.defineProperty(e, "innerHTML", {{ set: function () {{ throw "innerHTML"; }} }});
  return e;
}}
var rows = {rows};
var squares = {made}.map(function (a, i) {{
  var s = el(a), row = el(), name = el();
  name.textContent = rows[i];
  row.querySelector = function (sel) {{ return sel === ".tqn" ? name : null; }};
  s.closest = function (sel) {{ return sel === ".tqt" ? row : null; }};
  return s;
}});
var lines = [el(), el(), el()];
lines[0].textContent = "Each square";
lines[2].textContent = "";
var kept = el();
kept.hidden = true;
var grid = el(), box = el();
grid.querySelectorAll = function () {{ return squares; }};
box.querySelectorAll = function () {{ return lines; }};
box.querySelector = function () {{ return kept; }};
var sec = el();
sec.querySelector = function (s) {{ return s === ".tqg" ? grid : s === ".tqr" ? box : null; }};
var doc = el();
var document = {{
  getElementById: function (id) {{ return id === "techniques" ? sec : null; }},
  querySelectorAll: function () {{ return []; }},
  addEventListener: function (t, f) {{ doc.on[t] = f; }},
}};
function setInterval() {{}}
{SCRIPT}
function read() {{
  return {{ lines: lines.map(function (l) {{ return l.textContent; }}), kept: !kept.hidden,
    lit: squares.map(function (s) {{ return !!s.cls.lit; }}) }};
}}
var out = {{ titles: squares.map(function (s) {{ return s.getAttribute("title"); }}),
  labels: squares.map(function (s) {{ return s.getAttribute("aria-label"); }}),
  tabs: squares.map(function (s) {{ return s.tabIndex; }}) }};
grid.on.pointerover({{ target: squares[1] }});
out.pointed = read();
grid.on.click({{ target: squares[1] }});
grid.on.pointerover({{ target: squares[2] }});
grid.on.pointerleave({{}});
out.kept = read();
doc.on.keydown({{ key: "Escape" }});
out.gone = read();
grid.on.focusin({{ target: squares[2] }});
out.focused = read();
print(JSON.stringify(out));
"#,
        made = serde_json::to_string(&made).unwrap(),
        rows = serde_json::to_string(&rows).unwrap(),
        SCRIPT = crate::happens::SCRIPT,
    );
    let v = run_js(&stand_in);
    let s = &all[0];
    let (id_name, said) = s["title"].split_once(": ").unwrap();
    assert_eq!(id_name, format!("{} {}", s["data-t"], s["data-n"]));
    assert_eq!(
        said,
        "watched · 2 published rules watching now and 1 rule of Immunity Core's own"
    );
    let tactics = "Persistence, Privilege <b>Escalation</b>";
    let shown = serde_json::json!([format!("{id_name} · {tactics}"), said, s["data-d"]]);
    assert_eq!(v["pointed"]["lines"], shown, "{v}");
    assert_eq!(v["pointed"]["lit"], serde_json::json!([true, true, false]));
    assert_eq!(v["kept"]["lines"], shown, "{v}");
    assert_eq!(v["kept"]["kept"], true);
    let rest = serde_json::json!([
        "Each square",
        "Point at a square or focus it to read it here; a click or Enter keeps it.",
        ""
    ]);
    assert_eq!(v["gone"]["lines"], rest, "{v}");
    assert_eq!(v["gone"]["lit"], serde_json::json!([false, false, false]));
    assert_eq!(v["gone"]["kept"], false);
    assert_eq!(
        v["focused"]["lines"][1],
        "not watched · no rule watching now names it"
    );
    // One tab stop, the title kept as the square's name, and no second tooltip over the readout.
    let titles: Vec<&String> = all.iter().map(|s| &s["title"]).collect();
    assert_eq!(v["labels"], serde_json::json!(titles));
    assert_eq!(v["titles"], serde_json::json!([null, null, null]));
    assert_eq!(v["tabs"], serde_json::json!([0, -1, -1]));
}

#[test]
fn every_technique_has_one_sentence_of_mitres_description_with_no_markup_left() {
    // The readout says what a technique is in MITRE's words: one sentence for each technique
    // the file lists, and none of the markup of MITRE's text, a citation, a link or a tag,
    // which would read as noise. The ids, names and tactics are pinned by the test of the
    // squares drawn.
    let a = attack();
    assert!(a.about.keys().eq(a.names.keys()));
    for (id, s) in &a.about {
        let ends = s
            .char_indices()
            .filter(|(i, c)| {
                ".!?".contains(*c) && s[i + 1..].chars().next().is_none_or(char::is_whitespace)
            })
            .map(|(i, _)| i)
            .collect::<Vec<_>>();
        assert_eq!(ends, [s.len() - 1], "{id}: {s}");
        assert!(s.starts_with(char::is_uppercase), "{id}: {s}");
        assert_eq!(
            s.split_whitespace().collect::<Vec<_>>().join(" "),
            *s,
            "{id}"
        );
        for markup in ["(Citation", "](", "<", ">", "`", "http"] {
            assert!(!s.contains(markup), "{id}: {s}");
        }
    }
}

#[test]
fn whose_rules_watch_a_technique_is_counted_for_each_kind_of_rule_that_watches_it() {
    // A square says how many published rules watch its technique now and how many of the
    // core's own name it, each only when there is one, and that no rule watching now names it
    // when none does: never "0 published rules", which would read as a count that was taken.
    let of = |published, core| {
        who(&Known {
            published,
            core,
            ..Default::default()
        })
    };
    assert_eq!(of(0, 0), "no rule watching now names it");
    assert_eq!(of(1, 0), "1 published rule watching now");
    assert_eq!(of(0, 2), "2 rules of Immunity Core's own");
    assert_eq!(
        of(3, 1),
        "3 published rules watching now and 1 rule of Immunity Core's own"
    );
}

#[test]
fn a_technique_a_rule_names_and_a_square_s_data_are_printed_through_the_printer() {
    // A rule's tags are its authors' words, and a technique outside the matrix is named in
    // them: escaped in an element of its own. What a square carries is in the printer's
    // attribute form, so a hidden character or markup is seen and never read as markup.
    let r = v1::Rule {
        techniques_text: vec!["T9999<b>x</b>".to_string()],
        ..Default::default()
    };
    let d = [Drawn {
        rule: &r,
        watching: true,
        week: 0,
    }];
    let mut out = String::new();
    draw(&mut out, &known(&d, &[], &[]), None).unwrap();
    assert!(
        out.contains("not listed by ATT&amp;CK for macOS: <bdi class=\"src\">T9999&lt;b&gt;x&lt;/b&gt;</bdi>."),
        "{out}"
    );
    out.clear();
    square(&mut out, "T1<x>\u{202e}", State::Watched, &Known::default()).unwrap();
    assert!(
        out.contains("title=\"T1&lt;x&gt;\\u{202e} : watched · no rule watching now names it\" data-t=\"T1&lt;x&gt;\\u{202e}\" data-n=\"\" data-d=\"\""),
        "{out}"
    );
}
