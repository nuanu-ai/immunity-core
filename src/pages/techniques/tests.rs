//! The tests of "Attack techniques watched" (`src/pages/techniques.rs`) and of its panel
//! selection in the one script (`src/happens.js`), run in the JavaScriptCore shell macOS ships.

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

/// An empty context for direct `draw` calls in unit tests.
fn empty_ctx<'a>(findings: &'a v1::Findings, off: Option<&'a str>) -> Context<'a> {
    Context {
        sources: &[],
        rules: &[],
        core_count: 0,
        findings,
        off,
    }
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

/// Extracts the hidden panel HTML for one technique id (`<div class="tpd" data-p="T…">…`).
fn panel_of<'a>(page: &'a str, tech: &str) -> &'a str {
    let marker = format!("<div class=\"tpd\" data-p=\"{tech}\"");
    let start = page
        .find(&marker)
        .unwrap_or_else(|| panic!("no panel for {tech} in {page}"));
    let rest = &page[start..];
    // Each panel ends right before the next `.tpd` or the closing `</div>\n</div>\n` of `.tqp`.
    let end = rest[marker.len()..]
        .find("<div class=\"tpd\" data-p=\"")
        .map(|i| i + marker.len())
        .unwrap_or_else(|| rest.find("<p class=\"meta\">").unwrap_or(rest.len()));
    &rest[..end]
}

/// Extracts the default intro panel (`<div class="tpi">…`).
fn intro_of(page: &str) -> &str {
    let start = page.find("<div class=\"tpi\">").unwrap();
    let rest = &page[start..];
    let end = rest
        .find("<div class=\"tpd\"")
        .unwrap_or_else(|| rest.find("<p class=\"meta\">").unwrap_or(rest.len()));
    &rest[..end]
}

#[test]
fn only_watched_or_active_techniques_are_drawn_in_mitres_tactic_order() {
    // Only techniques watched or matched/alerting here are drawn: unwatched techniques and empty
    // tactics are omitted, and every active technique still appears in each of its MITRE tactics.
    let data: Value = serde_json::from_str(ATTACK).unwrap();
    let raw = data["tactics"].as_array().unwrap();
    let published = tagged_in_full(Rules::shipped());
    let core = of_core();
    let both: BTreeSet<String> = published.union(&core).cloned().collect();
    for (l, expected_ids) in [(None, &core), (Some(&all_arriving()), &both)] {
        let grid = grid_of(Rules::shipped(), l, &[]);
        let expected_tactics: Vec<(&str, BTreeSet<&str>)> = raw
            .iter()
            .filter_map(|t| {
                let name = t["name"].as_str().unwrap();
                let techs: BTreeSet<&str> = t["techniques"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap())
                    .filter(|id| expected_ids.contains(*id))
                    .collect();
                (!techs.is_empty()).then_some((name, techs))
            })
            .collect();
        assert_eq!(grid.len(), expected_tactics.len());
        for ((tactic, squares), (exp_name, exp_techs)) in grid.iter().zip(expected_tactics) {
            assert_eq!(tactic.name, exp_name);
            let drawn: BTreeSet<&str> = squares.iter().map(|(t, _)| *t).collect();
            assert_eq!(drawn, exp_techs, "{}", tactic.name);
        }
    }
    // An empty matrix renders an explicit empty notice instead of a legend and panel.
    let empty_findings = v1::Findings::default();
    let mut empty_page = String::new();
    draw(
        &mut empty_page,
        &BTreeMap::new(),
        &empty_ctx(&empty_findings, Some("not installed")),
    )
    .unwrap();
    assert!(
        empty_page
            .contains("No watched techniques, recent activity or open findings to show here.")
    );
    assert!(!empty_page.contains("<ul class=\"tql\">"));
    assert!(!empty_page.contains("<div class=\"tqp\""));
    assert!(empty_page.contains("Program starts: not installed."));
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
    assert!(states(&off, only_published).is_empty());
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
    assert!(part.is_empty());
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
            short_title: format!("Finding for {rule}"),
            where_text: format!("/Users/example/{id}"),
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
    // Watched is what a rule watches, not what the Mac is safe from: the core's own words and
    // every square's title say no such thing, and the counts are of techniques watched, never out
    // of the matrix. Text from MITRE and rules (`<bdi class="src">`) is external data.
    let l = all_arriving();
    let a = with_findings(Vec::new(), BTreeMap::new(), Some(&l));
    for page in [section_for(Some(&l), &a), section_for(None, &a)] {
        let mut own = page.clone();
        while let Some(start) = own.find("<bdi class=\"src\">") {
            let end = start + own[start..].find("</bdi>").unwrap() + "</bdi>".len();
            own.replace_range(start..end, "");
        }
        let mut said = String::new();
        let mut rest = own.as_str();
        // What is read: the core's text between tags, and every title, which is a square's name.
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
            .filter(|t| page.contains(&format!("data-t=\"{t}\"")))
            .count();
        assert!(
            n > 0 && n < 154,
            "expected only watched techniques, got {n}"
        );
        assert!(!page.contains("class=\"tq not\""));
        assert!(page.contains(" techniques watched</span>"), "{page}");
        assert!(
            page.contains(
                "<p class=\"tqh\">What an attacker is trying to do<span>techniques watched</span></p>"
            ),
            "{page}"
        );
    }
}

/// Every square of a section (`<span class="tq ...">` and alert `<a class="tq ...">`): its
/// attributes, by name.
fn squares(page: &str) -> Vec<BTreeMap<String, String>> {
    let unescape = |v: &str| {
        (v.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\""))
        .replace("&#39;", "'")
        .replace("&amp;", "&")
    };
    let grid = &page[page.find("<div class=\"tqg\">").unwrap()..];
    let grid = &grid[..grid.find("<div class=\"tqp\"").unwrap()];
    let mut out = Vec::new();
    let mut rest = grid;
    while let Some(pos) = rest.find("class=\"tq ") {
        let tag_start = rest[..pos].rfind('<').unwrap();
        let tag_name = rest[tag_start + 1..pos].trim();
        let after_cls = &rest[pos + "class=\"tq ".len()..];
        let tag_end = after_cls.find('>').unwrap();
        let tag = &after_cls[..tag_end];
        let mut attrs = BTreeMap::new();
        attrs.insert("tag".to_string(), tag_name.to_string());
        let (class, mut attr_rest) = tag.split_once('"').unwrap();
        attrs.insert("class".to_string(), class.to_string());
        while let Some((name, value)) = attr_rest.split_once("=\"") {
            let (value, after) = value.split_once('"').unwrap();
            attrs.insert(name.trim().to_string(), unescape(value));
            attr_rest = after;
        }
        out.push(attrs);
        rest = &after_cls[tag_end + 1..];
    }
    out
}

#[test]
fn without_the_script_every_square_has_its_name_and_state_as_its_title_and_accessible_name() {
    // The section is whole without its script: the first panel ("How to read this") is visible
    // without its script-only hint, every technique panel is hidden, alert squares render as
    // native `#open` links, and non-alert squares render as images with their title as accessible
    // name. "Seen this week, nothing open" replaces "Matched this week" everywhere.
    let sw_vers = "5de06a6f-673a-4fc0-8d48-bcfe3837b033";
    let mut l = all_arriving();
    l.matches_last_week = BTreeMap::from([(sw_vers.to_string(), 3)]);
    let a = with_findings(
        vec![("f1", "watched.login-hook", v1::FindingState::Open, true)],
        BTreeMap::new(),
        Some(&l),
    );
    let page = section_for(Some(&l), &a);
    assert!(page.contains("<li><span class=\"tq now\" aria-hidden=\"true\"></span>Needs you now</li><li><span class=\"tq look\" aria-hidden=\"true\"></span>To look at</li><li><span class=\"tq hit\" aria-hidden=\"true\"></span>Seen this week, nothing open</li><li><span class=\"tq watched\" aria-hidden=\"true\"></span>Watched</li>"));
    assert!(!page.to_lowercase().contains("matched this week"), "{page}");
    let intro = intro_of(&page);
    assert!(intro.contains("<h3>How to read this</h3>"), "{intro}");
    assert!(
        intro.contains(
            "<p class=\"hint\" hidden>Select a square to see its rules and what they matched.</p>"
        ),
        "{intro}"
    );
    // Every technique panel is hidden by default without the script.
    let hidden_panels = page.matches("<div class=\"tpd\" data-p=\"").count();
    let hidden_marked = page.matches("\" hidden>\n<div class=\"ph\">").count();
    assert!(hidden_panels > 0 && hidden_panels == hidden_marked);
    // Footer links MITRE ATT&CK <release> to the macOS matrix page.
    assert!(
        page.contains(&format!(
            "Techniques from <a class=\"ext\" href=\"{MITRE_MATRIX}\" rel=\"noreferrer noopener\" target=\"_blank\">MITRE ATT&amp;CK <bdi class=\"src\">v20.1</bdi></a>."
        )),
        "{page}"
    );
    let all = squares(&page);
    assert!(!all.is_empty() && all.len() < 179);
    let mut seen = BTreeSet::new();
    for s in &all {
        let (t, name) = (&s["data-t"], &attack().names[&s["data-t"]]);
        let word = State::SHOWN
            .into_iter()
            .find(|w| w.class() == s["class"])
            .unwrap()
            .word();
        let is_alert = matches!(s["class"].as_str(), "now" | "look");
        assert!(
            s["title"].starts_with(&format!("{t} {name}: {word}")),
            "{s:?}"
        );
        let rules = ["published rule", "of Immunity Core's own"];
        assert!(rules.iter().any(|r| s["title"].contains(r)), "{s:?}");
        if is_alert {
            assert_eq!(s["tag"], "a", "{s:?}");
            assert_eq!(s.get("href").map(String::as_str), Some("#open"), "{s:?}");
            assert!(s["title"].ends_with(" · open findings"), "{s:?}");
        } else {
            assert_eq!(s["tag"], "span", "{s:?}");
            assert_eq!(s.get("role").map(String::as_str), Some("img"), "{s:?}");
        }
        seen.insert(word);
    }
    assert!(seen.is_superset(&BTreeSet::from([
        "needs you now",
        "seen this week, nothing open",
        "watched",
    ])));
    assert!(!seen.contains("not watched"));
}

#[test]
fn selecting_a_square_shows_its_panel_rings_its_twins_and_ignores_hover_and_focus() {
    // Clicking a square, or pressing Enter or Space on it, rings it, thinly rings its squares in
    // other tactics and shows its pre-rendered panel without touching innerHTML. Clicking the
    // selected square or pressing Escape returns to the first panel. Pointing or moving focus
    // marks nothing, changes nothing in the panel, and leaves every square's title intact.
    // Clicking an alert square selects it and prevents navigating to `#open`.
    let stand_in = format!(
        r##"var window = globalThis;
function el(a) {{
  var e = {{ a: a || {{}}, on: {{}}, cls: {{}}, hidden: false, tabIndex: -1, scrollTop: 9,
    focused: false,
    getAttribute: function (n) {{ return n in this.a ? this.a[n] : null; }},
    setAttribute: function (n, v) {{ this.a[n] = String(v); }},
    removeAttribute: function (n) {{ delete this.a[n]; }},
    matches: function (sel) {{ return sel === ".tq[data-t]" && "data-t" in this.a; }},
    addEventListener: function (t, f) {{ this.on[t] = f; }},
    focus: function () {{ this.focused = true; }} }};
  e.classList = {{ toggle: function (c, on) {{ if (on) e.cls[c] = 1; else delete e.cls[c]; }} }};
  Object.defineProperty(e, "innerHTML", {{ set: function () {{ throw "innerHTML"; }} }});
  return e;
}}
var squares = [
  el({{ "data-t": "T1546", title: "T1546 Event Triggered Execution: needs you now", href: "#open" }}),
  el({{ "data-t": "T1546", title: "T1546 Event Triggered Execution: needs you now", href: "#open" }}),
  el({{ "data-t": "T1059", title: "T1059 Command and Scripting Interpreter: watched" }}),
];
var hint = el(); hint.hidden = true;
var intro = el();
intro.querySelector = function (s) {{ return s === ".hint" ? hint : null; }};
var body1 = el();
var p1 = el({{ "data-p": "T1546" }}); p1.hidden = true;
p1.querySelector = function (s) {{ return s === ".tpb" ? body1 : null; }};
var p2 = el({{ "data-p": "T1059" }}); p2.hidden = true;
p2.querySelector = function () {{ return null; }};
var grid = el(), panel = el();
grid.querySelectorAll = function (s) {{ return s === ".tq[data-t]" ? squares : []; }};
panel.querySelector = function (s) {{ return s === ".tpi" ? intro : null; }};
panel.querySelectorAll = function (s) {{ return s === ".tpd[data-p]" ? [p1, p2] : []; }};
var sec = el();
sec.querySelector = function (s) {{ return s === ".tqg" ? grid : s === ".tqp" ? panel : null; }};
var doc = el();
var document = {{
  getElementById: function (id) {{ return id === "techniques" ? sec : null; }},
  querySelector: function () {{ return null; }},
  querySelectorAll: function () {{ return []; }},
  addEventListener: function (t, f) {{ doc.on[t] = f; }},
}};
function setInterval() {{}}
{SCRIPT}
function snap() {{
  return {{
    shown: !intro.hidden ? "intro" : !p1.hidden ? "T1546" : !p2.hidden ? "T1059" : "none",
    lit: squares.map(function (s) {{ return !!s.cls.lit; }}),
    twin: squares.map(function (s) {{ return !!s.cls.twin; }}),
    tabs: squares.map(function (s) {{ return s.tabIndex; }}),
  }};
}}
var out = {{
  init: snap(),
  hintVisible: !hint.hidden,
  titles: squares.map(function (s) {{ return s.getAttribute("title"); }}),
  hasHover: !!(grid.on.pointerover || grid.on.pointerleave || grid.on.focusin || grid.on.focusout),
}};
var prevented = false;
grid.on.click({{ target: squares[0], preventDefault: function () {{ prevented = true; }} }});
out.alertPrevented = prevented;
out.clickedAlert = snap();
out.scrollReset = body1.scrollTop === 0;
// Clicking the selected square returns to the first panel.
grid.on.click({{ target: squares[0], preventDefault: function () {{}} }});
out.toggledOff = snap();
// ArrowRight moves focus and roving tabindex without selecting anything.
grid.on.keydown({{ target: squares[0], key: "ArrowRight", preventDefault: function () {{}} }});
out.arrowMoved = snap();
out.arrowFocused = squares[1].focused;
// Enter selects the focused square; its twin gets the thin ring.
grid.on.keydown({{ target: squares[1], key: "Enter", preventDefault: function () {{}} }});
out.enterSelected = snap();
// Space on another square switches to it; previous technique loses all rings.
grid.on.keydown({{ target: squares[2], key: " ", preventDefault: function () {{}} }});
out.spaceSelected = snap();
// Escape clears selection and restores the first panel.
doc.on.keydown({{ key: "Escape" }});
out.escaped = snap();
print(JSON.stringify(out));
"##,
        SCRIPT = crate::happens::SCRIPT,
    );
    let v = run_js(&stand_in);
    assert_eq!(v["hintVisible"], true, "{v}");
    assert_eq!(v["hasHover"], false, "{v}");
    assert_eq!(
        v["titles"],
        serde_json::json!([
            "T1546 Event Triggered Execution: needs you now",
            "T1546 Event Triggered Execution: needs you now",
            "T1059 Command and Scripting Interpreter: watched",
        ]),
        "{v}"
    );
    assert_eq!(v["init"]["shown"], "intro");
    assert_eq!(v["init"]["tabs"], serde_json::json!([0, -1, -1]));
    assert_eq!(v["alertPrevented"], true);
    assert_eq!(v["scrollReset"], true);
    assert_eq!(v["clickedAlert"]["shown"], "T1546");
    assert_eq!(
        v["clickedAlert"]["lit"],
        serde_json::json!([true, false, false])
    );
    assert_eq!(
        v["clickedAlert"]["twin"],
        serde_json::json!([false, true, false])
    );
    assert_eq!(v["toggledOff"]["shown"], "intro");
    assert_eq!(
        v["toggledOff"]["lit"],
        serde_json::json!([false, false, false])
    );
    assert_eq!(
        v["toggledOff"]["twin"],
        serde_json::json!([false, false, false])
    );
    assert_eq!(v["arrowMoved"]["shown"], "intro");
    assert_eq!(
        v["arrowMoved"]["lit"],
        serde_json::json!([false, false, false])
    );
    assert_eq!(v["arrowMoved"]["tabs"], serde_json::json!([-1, 0, -1]));
    assert_eq!(v["arrowFocused"], true);
    assert_eq!(v["enterSelected"]["shown"], "T1546");
    assert_eq!(
        v["enterSelected"]["lit"],
        serde_json::json!([false, true, false])
    );
    assert_eq!(
        v["enterSelected"]["twin"],
        serde_json::json!([true, false, false])
    );
    assert_eq!(v["spaceSelected"]["shown"], "T1059");
    assert_eq!(
        v["spaceSelected"]["lit"],
        serde_json::json!([false, false, true])
    );
    assert_eq!(
        v["spaceSelected"]["twin"],
        serde_json::json!([false, false, false])
    );
    assert_eq!(v["escaped"]["shown"], "intro");
    assert_eq!(
        v["escaped"]["lit"],
        serde_json::json!([false, false, false])
    );
    assert_eq!(
        v["escaped"]["twin"],
        serde_json::json!([false, false, false])
    );
}

#[test]
fn every_technique_has_one_sentence_of_mitres_description_with_no_markup_left() {
    // Each panel says what a technique is in MITRE's words: one sentence for each technique the
    // file lists, and none of the markup of MITRE's text, a citation, a link or a tag, which
    // would read as noise. The ids, names and tactics are pinned by the test of the squares drawn.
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
    let rule = v1::Rule::default();
    let d = Drawn {
        rule: &rule,
        watching: true,
        file_events: false,
        week: 0,
    };
    let c = v1::CoreRule::default();
    let of = |published, core| {
        who(&Known {
            published: vec![&d; published],
            core: vec![&c; core],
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
    // A rule's tags and title, a finding's place and MITRE's words reach the page only through
    // `secrets::Name`: markup or a hidden character is written as text and never read as markup.
    let r = v1::Rule {
        name: "sigma:x".to_string(),
        title_text: "Evil <script>alert(1)</script> Rule".to_string(),
        source: "sigma".to_string(),
        set: "SigmaHQ's rule set".to_string(),
        level: v1::Level::High as i32,
        techniques_text: vec!["T1059".to_string(), "T9999<b>x</b>".to_string()],
        ..Default::default()
    };
    let d = [Drawn {
        rule: &r,
        watching: true,
        file_events: false,
        week: 1,
    }];
    let open_finding = Open {
        id: "f1",
        urgent: false,
        title: "A finding".to_string(),
        place: "/Users/example/<b>hook</b>",
        rule: Some("sigma:x"),
        technique: Some("T1059".to_string()),
    };
    let findings = v1::Findings::default();
    let ctx = Context {
        sources: &[],
        rules: &d,
        core_count: 0,
        findings: &findings,
        off: None,
    };
    let mut out = String::new();
    draw(&mut out, &known(&d, &[], &[open_finding]), &ctx).unwrap();
    assert!(
        out.contains("not listed by ATT&amp;CK for macOS: <bdi class=\"src\">T9999&lt;b&gt;x&lt;/b&gt;</bdi>."),
        "{out}"
    );
    let p = panel_of(&out, "T1059");
    assert!(!intro_of(&out).contains("Immunity Core&#39;s own"), "{out}");
    assert!(
        !p.contains("<script>") && !p.contains("<b>hook</b>"),
        "raw markup leaked into panel: {p}"
    );
    assert!(
        p.contains("<bdi class=\"src\">Evil &lt;script&gt;alert(1)&lt;/script&gt; Rule</bdi>"),
        "{p}"
    );
    assert!(
        p.contains("<bdi class=\"src\">/Users/example/&lt;b&gt;hook&lt;/b&gt;</bdi>"),
        "{p}"
    );
    // MITRE's own text in a technique panel also goes through `secrets::Name`.
    let fake_attack = Attack {
        release: "v1".to_string(),
        tactics: vec![Tactic {
            name: "Exec <i>Tactic</i>".to_string(),
            techniques: vec!["T1059".to_string()],
        }],
        names: BTreeMap::from([("T1059".to_string(), "Name <b>MITRE</b>".to_string())]),
        about: BTreeMap::from([("T1059".to_string(), "Desc <img src=x>.".to_string())]),
    };
    let mut mitre_panel = String::new();
    technique_panel(
        &mut mitre_panel,
        &fake_attack,
        "T1059",
        State::Watched,
        &Known::default(),
        &ctx,
    )
    .unwrap();
    assert!(
        !mitre_panel.contains("<i>")
            && !mitre_panel.contains("<b>")
            && !mitre_panel.contains("<img"),
        "{mitre_panel}"
    );
    assert!(
        mitre_panel.contains("<bdi class=\"src\">Name &lt;b&gt;MITRE&lt;/b&gt;</bdi>")
            && mitre_panel.contains("<bdi class=\"src\">Exec &lt;i&gt;Tactic&lt;/i&gt;</bdi>")
            && mitre_panel.contains("<bdi class=\"src\">Desc &lt;img src=x&gt;.</bdi>"),
        "{mitre_panel}"
    );
    out.clear();
    square(&mut out, "T1<x>\u{202e}", State::Watched, &Known::default()).unwrap();
    assert!(
        out.contains("title=\"T1&lt;x&gt;\\u{202e} : watched · no rule watching now names it\" data-t=\"T1&lt;x&gt;\\u{202e}\""),
        "{out}"
    );
}

#[test]
fn a_technique_s_panel_lists_exactly_the_rules_its_counts_count_each_once_under_its_own_set() {
    // One technique with a watching rule from each published set (one tagging two sub-techniques
    // of the same parent, one reading file events, one of a set stating no level), one rule of
    // Immunity Core's own, and a rule not watching now: the panel's count equals its rows, each
    // watching rule appears once under its own set in order, the non-watching rule is omitted,
    // high and critical are drawn stronger, and `set_words` follows `states_levels`.
    let sources = vec![
        v1::RuleSet {
            name: "sigma".to_string(),
            publisher: "SigmaHQ".to_string(),
            set: "SigmaHQ's rule set".to_string(),
            states_levels: true,
            totals: Some(v1::RuleTotals {
                evaluated: 74,
                in_part: 1,
                ..Default::default()
            }),
            ..Default::default()
        },
        v1::RuleSet {
            name: "elastic".to_string(),
            publisher: "Elastic".to_string(),
            set: "Elastic's detection rules".to_string(),
            states_levels: true,
            totals: Some(v1::RuleTotals {
                evaluated: 69,
                in_part: 17,
                ..Default::default()
            }),
            ..Default::default()
        },
        v1::RuleSet {
            name: "elastic-behaviour".to_string(),
            publisher: "Elastic".to_string(),
            set: "Elastic's behaviour rules".to_string(),
            states_levels: false,
            totals: Some(v1::RuleTotals {
                evaluated: 79,
                in_part: 17,
                ..Default::default()
            }),
            ..Default::default()
        },
    ];
    let mk_rule =
        |name: &str, title: &str, src: &str, set: &str, level: v1::Level, techs: &[&str]| {
            v1::Rule {
                name: name.to_string(),
                id_text: name.to_string(),
                title_text: title.to_string(),
                source: src.to_string(),
                set: set.to_string(),
                level: level as i32,
                techniques_text: techs.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            }
        };
    let r_sigma = mk_rule(
        "sigma:1",
        "Sigma Multi Sub",
        "sigma",
        "SigmaHQ's rule set",
        v1::Level::High,
        &["T1059.002", "T1059.004"],
    );
    let r_elastic = mk_rule(
        "elastic:1",
        "Elastic File Watch",
        "elastic",
        "Elastic's detection rules",
        v1::Level::Critical,
        &["T1059.006"],
    );
    let r_behav = mk_rule(
        "elastic-behaviour:1",
        "Behaviour Watch",
        "elastic-behaviour",
        "Elastic's behaviour rules",
        v1::Level::NotStated,
        &["T1059.004"],
    );
    let r_off = mk_rule(
        "sigma:off",
        "Not Watching Rule",
        "sigma",
        "SigmaHQ's rule set",
        v1::Level::Medium,
        &["T1059"],
    );
    let drawn_rules = vec![
        Drawn {
            rule: &r_sigma,
            watching: true,
            file_events: false,
            week: 0,
        },
        Drawn {
            rule: &r_elastic,
            watching: true,
            file_events: true,
            week: 0,
        },
        Drawn {
            rule: &r_behav,
            watching: true,
            file_events: false,
            week: 0,
        },
        Drawn {
            rule: &r_off,
            watching: false,
            file_events: false,
            week: 0,
        },
    ];
    let core = vec![v1::CoreRule {
        id: "processes.detached-inline-code".to_string(),
        kind: "interpreter running code from its command line, detached".to_string(),
        technique: Some("T1059".to_string()),
        severity: v1::Level::Medium as i32,
        short_title: "Script running hidden in the background".to_string(),
        ..Default::default()
    }];
    let findings = v1::Findings::default();
    let k = known(&drawn_rules, &core, &[]);
    let ctx = Context {
        sources: &sources,
        rules: &drawn_rules,
        core_count: core.len(),
        findings: &findings,
        off: None,
    };
    let mut out = String::new();
    draw(&mut out, &k, &ctx).unwrap();

    // Verify raising levels come from the core and match the catalogue.
    assert_eq!(raising_levels(), "high or critical");
    let cat_levels = crate::findings::catalogue()
        .published_rules
        .unwrap()
        .raised_by_levels;
    assert_eq!(cat_levels.join(" or "), raising_levels());

    // First panel lists each published set in `sources` order with its count and description, then
    // Immunity Core's own.
    let intro = intro_of(&out);
    assert!(
        intro.contains("<span class=\"num\">75</span><span><strong>SigmaHQ&#39;s rule set</strong><span class=\"why\">open rules kept by the community</span></span>"),
        "{intro}"
    );
    assert!(
        intro.contains("<span class=\"num\">86</span><span><strong>Elastic&#39;s detection rules</strong><span class=\"why\">open rules published by Elastic</span></span>"),
        "{intro}"
    );
    assert!(
        intro.contains("<span class=\"num\">96</span><span><strong>Elastic&#39;s behaviour rules</strong><span class=\"why\">open rules published by Elastic; a match is counted</span></span>"),
        "{intro}"
    );
    assert!(
        intro.contains("<span class=\"num\">1</span><span><strong>Immunity Core&#39;s own</strong><span class=\"why\">for what no published rule covers, such as a program set to start by itself</span></span>"),
        "{intro}"
    );
    assert!(
        intro.contains(
            "only a rule its authors rate high or critical opens a finding. The rest are counted."
        ),
        "{intro}"
    );
    // Whether a set's matches are counted comes from `states_levels`, never from the set's name.
    let mut silent_sigma = sources[0].clone();
    silent_sigma.states_levels = false;
    assert_eq!(
        set_words(&silent_sigma),
        "open rules kept by the community; a match is counted"
    );
    let mut rated_behav = sources[2].clone();
    rated_behav.states_levels = true;
    assert_eq!(set_words(&rated_behav), "open rules published by Elastic");

    // When only SigmaHQ has a watching rule, only SigmaHQ is listed in the first panel.
    let only_sigma = vec![drawn_rules[0].clone()];
    let mut one_set_out = String::new();
    let one_set_ctx = Context {
        sources: &sources,
        rules: &only_sigma,
        core_count: 0,
        findings: &findings,
        off: None,
    };
    draw(
        &mut one_set_out,
        &known(&only_sigma, &[], &[]),
        &one_set_ctx,
    )
    .unwrap();
    let one_intro = intro_of(&one_set_out);
    assert!(
        one_intro.contains("SigmaHQ&#39;s rule set")
            && !one_intro.contains("Elastic&#39;s detection rules")
            && !one_intro.contains("Elastic&#39;s behaviour rules"),
        "{one_intro}"
    );

    // When `sources` omits a set, two watching rules of that set still share one group.
    let r_sigma2 = mk_rule(
        "sigma:2",
        "Sigma Second",
        "sigma",
        "SigmaHQ's rule set",
        v1::Level::Medium,
        &["T1059"],
    );
    let two_sigma = vec![
        Drawn {
            rule: &r_sigma,
            watching: true,
            file_events: false,
            week: 0,
        },
        Drawn {
            rule: &r_sigma2,
            watching: true,
            file_events: false,
            week: 0,
        },
    ];
    let mut no_src_out = String::new();
    let no_src_ctx = Context {
        sources: &[],
        rules: &two_sigma,
        core_count: 0,
        findings: &findings,
        off: None,
    };
    draw(&mut no_src_out, &known(&two_sigma, &[], &[]), &no_src_ctx).unwrap();
    let p_no_src = panel_of(&no_src_out, "T1059");
    assert_eq!(
        p_no_src
            .matches("SigmaHQ&#39;s rule set<span>2</span>")
            .count(),
        1,
        "{p_no_src}"
    );

    // Shipped rules via `happens::drawn` mark program-start and file-event rules distinctly.
    let l_full = all_arriving();
    let full_page = section_for(
        Some(&l_full),
        &with_findings(Vec::new(), BTreeMap::new(), Some(&l_full)),
    );
    let p_1543 = panel_of(&full_page, "T1543");
    assert!(
        p_1543.contains(
            "<span class=\"rt\"><bdi class=\"src\">Atomic MacOS Stealer - Persistence Indicators</bdi></span><span class=\"rd\">file changes</span>"
        ) && p_1543.contains(
            "<span class=\"rt\"><bdi class=\"src\">Launch Agent/Daemon Execution Via Launchctl</bdi></span><span class=\"rd\">program starts</span>"
        ),
        "{p_1543}"
    );

    // Technique panel lists 4 rows (1 core + 3 watching published), each once, in group order.
    let p = panel_of(&out, "T1059");
    assert!(
        p.contains(
            "<p class=\"lh\">Rules watching it here<span>4</span><a href=\"view/rules.html\""
        ),
        "{p}"
    );
    assert_eq!(p.matches("<div class=\"tqrr\">").count(), 4, "{p}");
    assert_eq!(p.matches("Sigma Multi Sub").count(), 1, "{p}");
    assert!(!p.contains("Not Watching Rule"), "{p}");
    // Group order: Immunity Core's own, SigmaHQ, Elastic detection, Elastic behaviour.
    let g_core = p.find("Immunity Core&#39;s own<span>1</span>").unwrap();
    let g_sigma = p.find("SigmaHQ&#39;s rule set<span>1</span>").unwrap();
    let g_elastic = p
        .find("Elastic&#39;s detection rules<span>1</span>")
        .unwrap();
    let g_behav = p
        .find("Elastic&#39;s behaviour rules<span>1</span>")
        .unwrap();
    assert!(g_core < g_sigma && g_sigma < g_elastic && g_elastic < g_behav);
    // Core rule shows short_title, kind, severity.
    assert!(
        p.contains("<div class=\"tqrr\"><span class=\"rt\">Script running hidden in the background</span><span class=\"rd\">interpreter running code from its command line, detached</span><span class=\"rl\">medium</span></div>"),
        "{p}"
    );
    // Published rules show program starts / file changes, level / no level, and strong high/critical.
    assert!(
        p.contains("<span class=\"rt\"><bdi class=\"src\">Sigma Multi Sub</bdi></span><span class=\"rd\">program starts</span><span class=\"rl hi\">high</span>"),
        "{p}"
    );
    assert!(
        p.contains("<span class=\"rt\"><bdi class=\"src\">Elastic File Watch</bdi></span><span class=\"rd\">file changes</span><span class=\"rl hi\">critical</span>"),
        "{p}"
    );
    assert!(
        p.contains("<span class=\"rt\"><bdi class=\"src\">Behaviour Watch</bdi></span><span class=\"rd\">program starts</span><span class=\"rl\">no level</span>"),
        "{p}"
    );
    // Watched state box wording.
    assert!(
        p.contains("<p class=\"pw\">Watched · no match this week, no open finding</p>"),
        "{p}"
    );
}

#[test]
fn a_technique_seen_this_week_agrees_with_as_it_happens_and_explains_counted_matches_only_when_every_row_is_counted()
 {
    // On the same answers, the technique panel says `Counted`, `Finding` or `Finding, answered`
    // identically to "As it happens", and shows the counted-matches sentence only when every row
    // is `Counted`. A technique with both an open finding and matches shows findings first.
    let sw_vers = "5de06a6f-673a-4fc0-8d48-bcfe3837b033"; // medium -> T1082
    let padding_rule = Rules::shipped().by_id(PADDING).unwrap(); // high -> T1027
    let padding_name = padding_rule.meta.as_ref().unwrap().name.clone();
    let base64 = "5f59c413-778e-482b-828a-828559563434"; // check if T1027 rule exists, else use shipped
    let low_t1027 = Rules::shipped()
        .rules
        .iter()
        .find_map(|l| {
            let m = l.meta.as_ref()?;
            (m.level == Some(sigma::Level::Low)
                && m.techniques.iter().any(|t| parent(t) == "T1027"))
            .then_some(m.id.as_str())
        })
        .unwrap_or(base64);

    let mut l = all_arriving();
    l.matches_last_week = BTreeMap::from([
        (sw_vers.to_string(), 3),
        (PADDING.to_string(), 1),
        (low_t1027.to_string(), 2),
    ]);
    let mut a = with_findings(
        vec![
            ("f-lapsed", &padding_name, v1::FindingState::Expected, true),
            ("f-old", &padding_name, v1::FindingState::Seen, true),
            ("f-ans", &padding_name, v1::FindingState::Seen, true),
            ("f-tie", &padding_name, v1::FindingState::Seen, true),
        ],
        BTreeMap::new(),
        Some(&l),
    );
    a.findings.findings[0].answer = Some(v1::Answer {
        in_force: false,
        given_at: 999,
        ..Default::default()
    });
    a.findings.findings[1].answer = Some(v1::Answer {
        in_force: true,
        given_at: 50,
        ..Default::default()
    });
    a.findings.findings[2].answer = Some(v1::Answer {
        in_force: true,
        given_at: 100,
        ..Default::default()
    });
    a.findings.findings[3].answer = Some(v1::Answer {
        in_force: true,
        given_at: 100,
        ..Default::default()
    });
    let r = v1::Status {
        rules: Some(crate::status::rules_now_of(Rules::shipped(), Some(&l))),
        event_level: Some(v1::EventLevel::default()),
        ..Default::default()
    };
    let mut tech_out = String::new();
    section(&mut tech_out, &r, &a).unwrap();
    let mut happens_out = String::new();
    crate::happens::draw(&mut happens_out, &r, &a.rules, &a.findings, 1000).unwrap();
    assert_eq!(
        happens_out.matches("data-rule=\"").count(),
        3,
        "{happens_out}"
    );

    // T1082: only medium sw_vers matched -> Counted in both, level shown, and counted sentence stands.
    let p_1082 = panel_of(&tech_out, "T1082");
    assert!(
        p_1082.contains("<p class=\"pw\">Seen this week · 3 matches, nothing open</p>"),
        "{p_1082}"
    );
    assert!(!p_1082.contains("Watched ·"), "{p_1082}");
    assert!(
        p_1082.contains("<span>medium</span><span class=\"mc\">3</span><span>Counted</span>")
            && happens_out.contains("<span class=\"rs\">Counted</span>"),
        "{p_1082}\n{happens_out}"
    );
    let counted_sentence = "A rule rated below high matches what ordinary programs do too. The match is counted and opens no finding.";
    assert!(p_1082.contains(counted_sentence), "{p_1082}");

    // T1027: high PADDING (latest in-force answered finding) + low rule (Counted) -> agrees with
    // "As it happens", and counted sentence is omitted because not every row is Counted.
    let p_1027 = panel_of(&tech_out, "T1027");
    let ans_link = "<a href=\"#answered-f-ans\">Finding, answered</a>";
    assert!(
        p_1027.contains(ans_link)
            && happens_out.contains(ans_link)
            && p_1027.contains("<span>high</span><span class=\"mc\">1</span>"),
        "{p_1027}\n{happens_out}"
    );
    assert!(p_1027.contains("<span>Counted</span>"), "{p_1027}");
    assert!(!p_1027.contains(counted_sentence), "{p_1027}");

    // High rule matching with no finding in the findings list still says `Finding` (unlinked).
    let a_no_finding = with_findings(Vec::new(), BTreeMap::new(), Some(&l));
    let mut no_finding_out = String::new();
    section(&mut no_finding_out, &r, &a_no_finding).unwrap();
    let p_unlinked = panel_of(&no_finding_out, "T1027");
    assert!(
        p_unlinked.contains("<span>high</span><span class=\"mc\">1</span><span>Finding</span>")
            && !p_unlinked.contains(counted_sentence),
        "{p_unlinked}"
    );

    // Open finding AND matches on T1027: shows findings first, then matches (without "nothing open").
    let a_open = with_findings(
        vec![("f-open", &padding_name, v1::FindingState::Open, true)],
        BTreeMap::new(),
        Some(&l),
    );
    let mut both_out = String::new();
    section(&mut both_out, &r, &a_open).unwrap();
    let p_both = panel_of(&both_out, "T1027");
    assert!(p_both.contains("<div class=\"ps now\">"), "{p_both}");
    let f_at = p_both.find("Needs you now · 1 open finding").unwrap();
    let m_at = p_both.find("Seen this week · 3 matches</p>").unwrap();
    assert!(f_at < m_at, "{p_both}");
    assert!(!p_both.contains("nothing open"), "{p_both}");
    assert!(
        p_both.contains("<a href=\"#f-open\">Finding</a>"),
        "{p_both}"
    );
    assert!(!p_both.contains(counted_sentence), "{p_both}");
}

#[test]
fn a_technique_with_open_findings_lists_each_with_its_link_and_takes_the_urgent_state_when_one_is_urgent()
 {
    // Each open finding naming a technique is listed once with its title from the findings table,
    // its `#<id>` link and its place; the panel takes `Needs you now` whenever any open finding
    // is urgent and `To look at` otherwise.
    let l = all_arriving();
    let listed_finding =
        |id: &str, urgent: bool, place: &str, change: Option<v1::Change>, short: &str| {
            v1::ListedFinding {
                finding: Some(v1::FindingRef {
                    id: id.to_string(),
                    rule: Some("watched.login-hook".to_string()),
                    state: v1::FindingState::Open as i32,
                    urgent,
                    ..Default::default()
                }),
                change: change.map(|c| c as i32),
                kind_title: "Login or logout hook".to_string(),
                short_title: short.to_string(),
                where_text: place.to_string(),
                ..Default::default()
            }
        };
    // One non-urgent finding -> To look at.
    let look_only = Answers {
        findings: v1::Findings {
            findings: vec![listed_finding(
                "f-look",
                false,
                "/Library/Preferences/com.apple.loginwindow.plist",
                None,
                "Script run at every login changed",
            )],
            ..Default::default()
        },
        finding: Box::new(|_| {
            // Also names T1037 via `technique_text` to verify deduplication.
            Ok(Some(v1::Finding {
                technique_text: Some("T1037.002".to_string()),
                ..Default::default()
            }))
        }),
        rules: answers(Rules::shipped(), Some(&l)).0,
        ..Answers::none()
    };
    let page_look = section_for(Some(&l), &look_only);
    let p_look = panel_of(&page_look, "T1037");
    assert!(p_look.contains("<div class=\"ps look\">"), "{p_look}");
    assert!(!p_look.contains("Watched ·"), "{p_look}");
    assert!(p_look.contains("To look at · 1 open finding"), "{p_look}");
    assert_eq!(p_look.matches("href=\"#f-look\"").count(), 1, "{p_look}");
    assert!(
        p_look.contains(
            "<a class=\"pf\" href=\"#f-look\">Script run at every login changed<span><bdi class=\"src\">/Library/Preferences/com.apple.loginwindow.plist</bdi></span></a>"
        ),
        "{p_look}"
    );

    // One non-urgent + one urgent finding -> Needs you now, both listed, urgent first.
    let both = Answers {
        findings: v1::Findings {
            findings: vec![
                listed_finding(
                    "f-look",
                    false,
                    "/Users/example/Library/Preferences/com.apple.loginwindow.plist",
                    None,
                    "Script run at every login changed",
                ),
                listed_finding(
                    "f-now",
                    true,
                    "/Library/Preferences/com.apple.loginwindow.plist",
                    Some(v1::Change::Changed),
                    "Script run at every login changed",
                ),
            ],
            ..Default::default()
        },
        rules: answers(Rules::shipped(), Some(&l)).0,
        ..Answers::none()
    };
    let page_now = section_for(Some(&l), &both);
    let p_now = panel_of(&page_now, "T1037");
    assert!(p_now.contains("<div class=\"ps now\">"), "{p_now}");
    assert!(p_now.contains("Needs you now · 2 open findings"), "{p_now}");
    let first = p_now
        .find("href=\"#f-now\">Login or logout hook · changed")
        .unwrap();
    let second = p_now
        .find("href=\"#f-look\">Script run at every login changed")
        .unwrap();
    assert!(first < second, "{p_now}");
}

#[test]
fn the_heading_s_note_leaves_out_any_part_whose_count_is_zero() {
    // The heading note names techniques watched, then ` · N with an open finding` and
    // ` · M seen this week` each only when above zero, counting unique matrix techniques.
    let sw_vers = "5de06a6f-673a-4fc0-8d48-bcfe3837b033";
    let heading_of = |page: &str| -> String {
        let start = page.find("<span class=\"n\">").unwrap() + "<span class=\"n\">".len();
        page[start..start + page[start..].find("</span>").unwrap()].to_string()
    };
    let l_quiet = all_arriving();
    let h_none = heading_of(&section_for(
        Some(&l_quiet),
        &with_findings(Vec::new(), BTreeMap::new(), Some(&l_quiet)),
    ));
    assert!(
        h_none.ends_with(" techniques watched")
            && !h_none.contains("with an open finding")
            && !h_none.contains("seen this week"),
        "{h_none}"
    );
    // Open finding on T1037 (appears in 2 tactics, counts as 1 technique) and none seen this week.
    let h_open = heading_of(&section_for(
        Some(&l_quiet),
        &with_findings(
            vec![("f1", "watched.login-hook", v1::FindingState::Open, true)],
            BTreeMap::new(),
            Some(&l_quiet),
        ),
    ));
    assert!(
        h_open.ends_with(" · 1 with an open finding") && !h_open.contains("seen this week"),
        "{h_open}"
    );
    // Match this week on T1082, no open finding.
    let mut l_seen = all_arriving();
    l_seen.matches_last_week = BTreeMap::from([(sw_vers.to_string(), 3)]);
    let h_seen = heading_of(&section_for(
        Some(&l_seen),
        &with_findings(Vec::new(), BTreeMap::new(), Some(&l_seen)),
    ));
    assert!(
        h_seen.ends_with(" · 1 seen this week") && !h_seen.contains("with an open finding"),
        "{h_seen}"
    );
    // Both non-zero.
    let h_both = heading_of(&section_for(
        Some(&l_seen),
        &with_findings(
            vec![("f1", "watched.login-hook", v1::FindingState::Open, false)],
            BTreeMap::new(),
            Some(&l_seen),
        ),
    ));
    assert!(
        h_both.ends_with(" · 1 with an open finding · 1 seen this week"),
        "{h_both}"
    );
}

#[test]
fn a_link_to_mitre_is_written_only_for_a_well_formed_technique_id() {
    // Only `T` followed by four ASCII digits gets an outbound link to `attack.mitre.org`.
    assert!(is_mitre_id("T1059"));
    assert!(is_mitre_id("T0000"));
    for bad in [
        "",
        "T105",
        "T10599",
        "t1059",
        "X1059",
        "T105a",
        "T1059.004",
        "T1059/x",
        "T1059<b>",
    ] {
        assert!(!is_mitre_id(bad), "{bad}");
    }
    let findings = v1::Findings::default();
    let ctx = empty_ctx(&findings, None);
    let mut valid = String::new();
    technique_panel(
        &mut valid,
        attack(),
        "T1059",
        State::Watched,
        &Known::default(),
        &ctx,
    )
    .unwrap();
    assert!(
        valid.contains(
            "<a class=\"ext\" href=\"https://attack.mitre.org/techniques/T1059/\" rel=\"noreferrer noopener\" target=\"_blank\""
        ),
        "{valid}"
    );
    let mut invalid = String::new();
    technique_panel(
        &mut invalid,
        attack(),
        "T1059.004",
        State::Watched,
        &Known::default(),
        &ctx,
    )
    .unwrap();
    assert!(
        !invalid.contains("attack.mitre.org/techniques/"),
        "{invalid}"
    );
}

#[test]
fn with_no_published_rule_watching_the_first_panel_and_technique_panels_count_and_list_only_what_watches()
 {
    // No false calm: when no published rule watches, the first panel lists only Immunity Core's
    // own rules (never published sets), each technique panel counts and lists only core rules,
    // and a technique shown only for a past match lists 0 watching rules.
    let sw_vers = "5de06a6f-673a-4fc0-8d48-bcfe3837b033";
    let mut l = all_arriving();
    l.matches_last_week = BTreeMap::from([(sw_vers.to_string(), 2)]);
    let a = with_findings(Vec::new(), BTreeMap::new(), Some(&l));
    let off = section_for(None, &a);
    let intro = intro_of(&off);
    let core_total = crate::findings::catalogue().rules.len();
    assert!(
        intro.contains(&format!(
            "<span class=\"num\">{core_total}</span><span><strong>Immunity Core&#39;s own</strong>"
        )),
        "{intro}"
    );
    assert!(!intro.contains("SigmaHQ"), "{intro}");
    assert!(!intro.contains("Elastic"), "{intro}");

    // T1059 has both core and published rules in shipped sets; while off, only core rules appear.
    let core_t1059 = crate::findings::catalogue()
        .rules
        .iter()
        .filter(|c| c.technique.as_deref().map(parent) == Some("T1059"))
        .count();
    let p_1059 = panel_of(&off, "T1059");
    assert!(
        p_1059.contains(&format!(
            "<p class=\"lh\">Rules watching it here<span>{core_t1059}</span>"
        )),
        "{p_1059}"
    );
    assert_eq!(p_1059.matches("<div class=\"tqrr\">").count(), core_t1059);
    assert!(!p_1059.contains("SigmaHQ"), "{p_1059}");
    assert!(!p_1059.contains("Elastic"), "{p_1059}");

    // T1082 has only a past match while off -> 0 watching rules.
    let p_1082 = panel_of(&off, "T1082");
    assert!(
        p_1082.contains("<p class=\"lh\">Rules watching it here<span>0</span>"),
        "{p_1082}"
    );
    assert!(
        p_1082.contains("No rule watching now names it."),
        "{p_1082}"
    );
    assert_eq!(p_1082.matches("<div class=\"tqrr\">").count(), 0);
}
