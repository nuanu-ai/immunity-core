//! The tests of "As it happens" and of the chart of program starts (`src/happens.rs`), and of
//! the one script (`src/happens.js`), run in the JavaScriptCore shell macOS ships.

use super::*;
use crate::events::{Series, Tally};

const PADDING: &str = "95361ce5-c891-4b0a-87ca-e24607884a96";
const SW_VERS: &str = "5de06a6f-673a-4fc0-8d48-bcfe3837b033";

fn counts(grid: &[(&Tactic, Vec<(&str, Square)>)], s: Square) -> usize {
    grid.iter()
        .flat_map(|(_, squares)| squares.iter())
        .filter(|(_, x)| *x == s)
        .count()
}

/// The answer of `immunity rules` and what the status says the rules do now, for these rules
/// and this level, with the level's matches of the week.
fn answers(rules: &Rules, l: Option<&Level>) -> (v1::Rules, v1::RulesNow) {
    let none = BTreeMap::new();
    let week = l.map_or(&none, |l| &l.matches_last_week);
    let m = rules.message(Some((&none, week)));
    (m, crate::status::rules_now_of(rules, l))
}

/// A level that runs, its collector recording file events and every field it may keep
/// arriving: every rule checked in full watches.
fn all_arriving() -> Level {
    let on = crate::events::Arrival::Kept(Some(1));
    Level {
        arrivals: crate::events::Arrivals::from([on; 5]),
        files: crate::events::Files {
            collected: true,
            ..Default::default()
        },
        ..level(Tally::default())
    }
}

/// The grid as the summary draws it for these rules, this level and the rules of open
/// findings, by name.
fn grid_of<'a>(
    rules: &Rules,
    l: Option<&Level>,
    raised: &BTreeSet<&str>,
) -> Vec<(&'a Tactic, Vec<(&'a str, Square)>)> {
    let (m, r) = answers(rules, l);
    grid(attack(), &drawn(&m, &r), raised)
}

#[test]
fn the_squares_drawn_are_exactly_the_techniques_a_rule_checked_in_full_covers_as_the_rules_and_mitre_say()
 {
    // A square is a claim that a rule watches the technique. It is counted here again from
    // the raw sources: the `attack.t…` tags in the text of each rule evaluated in full, and
    // MITRE's file as it is, so a technique drawn for a rule that is not checked, one
    // missing from its tactic, or a tactic drawn empty, shows.
    let data: Value = serde_json::from_str(ATTACK).unwrap();
    let rules = Rules::shipped();
    let mut tagged: BTreeSet<String> = BTreeSet::new();
    for l in rules
        .rules
        .iter()
        .filter(|l| l.placement == sigma::Placement::Evaluated)
    {
        let text = l.source.files.iter().find(|(f, _)| *f == l.file).unwrap().1;
        for word in text.split_whitespace() {
            // A tag in a YAML list or in a JSON one, as the translated rules write theirs.
            let word = word.trim_matches(['[', ']', '"', ',']);
            if let Some(t) = word.strip_prefix("attack.t") {
                tagged.insert(format!("T{}", t.split('.').next().unwrap()));
            }
        }
    }
    let a = attack();
    let grid = grid_of(rules, Some(&all_arriving()), &BTreeSet::new());
    let mut drawn = grid.iter();
    for raw in data["tactics"].as_array().unwrap() {
        let covered: BTreeSet<&str> = raw["techniques"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t.as_str().unwrap())
            .filter(|t| tagged.contains(*t))
            .collect();
        // A tactic with no technique a rule covers is not drawn at all; the rest keep the
        // matrix's order.
        if covered.is_empty() {
            assert!(
                grid.iter()
                    .all(|(t, _)| t.name != raw["name"].as_str().unwrap()),
                "{}",
                raw["name"]
            );
            continue;
        }
        let (tactic, squares) = drawn.next().unwrap();
        assert_eq!(tactic.name, raw["name"].as_str().unwrap());
        let shown: BTreeSet<&str> = squares.iter().map(|(t, _)| *t).collect();
        assert_eq!(shown, covered, "{}", tactic.name);
        assert!(squares.iter().all(|(_, s)| *s == Square::Quiet));
    }
    assert!(drawn.next().is_none());
    // MITRE's file as made: the matrix's order, and a name for every technique drawn.
    assert_eq!(a.release, "v20.1");
    assert_eq!(a.names.len(), 154);
    assert_eq!(a.tactics.first().unwrap().name, "Initial Access");
    assert_eq!(a.tactics.last().unwrap().name, "Impact");
    assert!(
        a.tactics
            .iter()
            .flat_map(|t| &t.techniques)
            .all(|t| a.names.contains_key(t))
    );
}

#[test]
fn a_square_is_drawn_as_watched_only_while_the_status_says_the_rules_watch_and_names_none_of_its_rules()
 {
    // No false calm: while program starts are not seen, a technique with a rule is drawn
    // as what would be watched, never as watched and quiet. While they are, a rule the status
    // names among those that do not watch, for any reason or one the reader does not know,
    // watches nothing.
    let none = BTreeSet::new();
    let off = grid_of(Rules::shipped(), None, &none);
    let on = grid_of(Rules::shipped(), Some(&all_arriving()), &none);
    assert_eq!(counts(&off, Square::Quiet), 0);
    assert_eq!(counts(&on, Square::Would), 0);
    assert!(counts(&on, Square::Quiet) > 0);
    assert_eq!(counts(&off, Square::Would), counts(&on, Square::Quiet));
    let (m, mut r) = answers(Rules::shipped(), Some(&all_arriving()));
    assert!(r.not_watching.is_empty());
    r.not_watching = (m.evaluated.iter().filter_map(|s| s.rule.clone()))
        .map(|rule| v1::NotWatching {
            rule: Some(rule),
            reason: 99,
            not_arriving: Vec::new(),
        })
        .collect();
    let named = grid(attack(), &drawn(&m, &r), &none);
    assert_eq!(counts(&named, Square::Quiet), 0);
    assert_eq!(counts(&named, Square::Would), counts(&on, Square::Quiet));
}

#[test]
fn a_finding_outranks_a_match_and_a_match_outranks_calm_on_every_tactic_of_its_technique() {
    // The red square is the technique of the open finding's rule, wherever ATT&CK lists
    // it; a rule that only matched is drawn as such, never as calm.
    let a = attack();
    let mut l = all_arriving();
    l.matches_last_week = BTreeMap::from([(SW_VERS.to_string(), 3), (PADDING.to_string(), 1)]);
    let padding = Rules::shipped().by_id(PADDING).unwrap();
    let raised = BTreeSet::from([padding.meta.as_ref().unwrap().name.as_str()]);
    let g = grid_of(Rules::shipped(), Some(&l), &raised);
    let state = |tech: &str| -> Vec<Square> {
        g.iter()
            .flat_map(|(_, s)| s.iter())
            .filter(|(t, _)| *t == tech)
            .map(|(_, s)| *s)
            .collect()
    };
    let in_tactics = |tech: &str| {
        a.tactics
            .iter()
            .filter(|t| t.techniques.iter().any(|x| x == tech))
            .count()
    };
    assert_eq!(state("T1027"), vec![Square::Finding; in_tactics("T1027")]);
    assert_eq!(state("T1082"), vec![Square::Matched; in_tactics("T1082")]);
    assert_eq!(counts(&g, Square::Finding), in_tactics("T1027"));
    // The most telling first within a tactic.
    for (_, squares) in &g {
        assert!(squares.windows(2).all(|w| w[0].1 <= w[1].1));
    }
}

/// A rule for macOS program starts tagged with a technique; `also` is a second alternative
/// of its selection.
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
fn a_technique_only_a_rule_checked_in_part_names_is_not_drawn() {
    // A rule evaluated in part never matches some of what it looks for here; drawing its
    // technique as watched would claim coverage the program does not have.
    let state = |files: &[(&'static str, &'static str)], week: BTreeMap<String, i64>| {
        let rules = Rules::load(files);
        let mut l = all_arriving();
        l.matches_last_week = week;
        grid_of(&rules, Some(&l), &BTreeSet::new())
            .into_iter()
            .flat_map(|(_, s)| s)
            .filter(|(t, _)| *t == "T1021")
            .map(|(_, s)| s)
            .collect::<Vec<Square>>()
    };
    let part = state(&[("in-part.yml", IN_PART)], BTreeMap::new());
    assert!(part.is_empty(), "{part:?}");
    // What it matched on this Mac is drawn, as a match.
    let matched = BTreeMap::from([("11111111-1111-4111-8111-111111111111".to_string(), 1)]);
    let hit = state(&[("in-part.yml", IN_PART)], matched);
    assert!(
        !hit.is_empty() && hit.iter().all(|s| *s == Square::Matched),
        "{hit:?}"
    );
    let full = state(
        &[("in-part.yml", IN_PART), ("in-full.yml", IN_FULL)],
        BTreeMap::new(),
    );
    assert!(
        !full.is_empty() && full.iter().all(|s| *s == Square::Quiet),
        "{full:?}"
    );
}

#[test]
fn a_match_is_tinted_in_three_steps_by_the_matches_of_the_rules_that_name_its_technique() {
    // The tint says how much matched, and the square's title says the number; each rule's
    // matches count once for a technique, whichever of its sub-techniques it names.
    assert_eq!(
        [step(1), step(2), step(9), step(10), step(5000)],
        ["s1", "s2", "s2", "s3", "s3"]
    );
    let rules = Rules::load(&[("in-part.yml", IN_PART), ("in-full.yml", IN_FULL)]);
    let mut l = all_arriving();
    l.matches_last_week = BTreeMap::from([
        ("11111111-1111-4111-8111-111111111111".to_string(), 3),
        ("22222222-2222-4222-8222-222222222222".to_string(), 8),
    ]);
    let (m, r) = answers(&rules, Some(&l));
    let rows = drawn(&m, &r);
    assert_eq!(matches_by_technique(&rows), BTreeMap::from([("T1021", 11)]));
    let (m, r) = answers(&rules, Some(&all_arriving()));
    assert!(matches_by_technique(&drawn(&m, &r)).is_empty());
}

#[test]
fn a_rule_leads_only_to_a_finding_the_table_draws_and_its_square_is_raised_only_by_an_open_one() {
    // "Finding" links to a row of the findings table, which draws a finding open or with
    // its answer in force, so nothing leads to one whose answer has lapsed. A square in a
    // finding's colour says a finding of its rule is open.
    let r = v1::Rule {
        techniques_text: vec!["T1027.001".to_string()],
        ..rule("Invented", v1::Level::Medium)
    };
    let d = [Drawn {
        rule: &r,
        full: true,
        watching: true,
        week: 2,
    }];
    let listed = |id: &str, state: v1::FindingState, in_force: Option<bool>| v1::ListedFinding {
        finding: Some(v1::FindingRef {
            id: id.to_string(),
            rule: Some(r.name.clone()),
            state: state as i32,
            ..Default::default()
        }),
        answer: in_force.map(|in_force| v1::Answer {
            in_force,
            given_at: 5,
            ..Default::default()
        }),
        ..Default::default()
    };
    let found = |f: Vec<v1::ListedFinding>| v1::Findings {
        findings: f,
        ..Default::default()
    };
    let drawn = |f: Vec<v1::ListedFinding>| {
        let (mut row, mut grid) = (String::new(), String::new());
        matched(&mut row, &d, &found(f.clone())).unwrap();
        cover(&mut grid, &d, &found(f)).unwrap();
        (row, grid)
    };
    let lapsed = || listed("lapsed", v1::FindingState::Expected, Some(false));
    let (row, grid) = drawn(vec![lapsed(), listed("open", v1::FindingState::Open, None)]);
    assert!(row.contains("<a href=\"#open\">Finding</a>"), "{row}");
    assert!(grid.contains("class=\"m look\" title="), "{grid}");
    let (row, grid) = drawn(vec![lapsed()]);
    assert!(row.contains("<span class=\"rs\">Counted</span>"), "{row}");
    assert!(!grid.contains("class=\"m look\" title="), "{grid}");
    let (row, grid) = drawn(vec![
        lapsed(),
        listed("seen", v1::FindingState::Seen, Some(true)),
    ]);
    assert!(row.contains("<a href=\"#answered-seen\">"), "{row}");
    assert!(!grid.contains("class=\"m look\" title="), "{grid}");
}

/// A rule as `immunity rules` gives one, of SigmaHQ's set or of a set that states no level.
fn rule(title: &str, level: v1::Level) -> v1::Rule {
    let set = match level {
        v1::Level::NotStated => "Elastic's behaviour rules",
        _ => "SigmaHQ's rule set",
    };
    v1::Rule {
        name: format!("x:{title}"),
        id_text: title.to_string(),
        title_text: title.to_string(),
        level: level as i32,
        set: set.to_string(),
        ..Default::default()
    }
}

#[test]
fn a_rule_title_is_data_escaped_in_an_element_of_its_own() {
    // A rule's title is its author's text. In the page it is escaped and set apart, never
    // markup and never mixed into the program's words.
    let rule = rule("<b>Padding</b> & \"co\"", v1::Level::Medium);
    let mut out = String::new();
    let row = Row {
        rule: &rule,
        count: 1_234,
        finding: None,
    };
    rule_row(&mut out, &row).unwrap();
    assert!(
        out.contains(
            "<span class=\"rt\"><bdi class=\"src\">&lt;b&gt;Padding&lt;/b&gt; &amp; &quot;co&quot;</bdi> (SigmaHQ&#39;s rule set)</span>"
        ),
        "{out}"
    );
    assert!(!out.contains("<b>"), "{out}");
    assert!(
        out.contains("<span class=\"rc\">1,234</span><span class=\"rs\">Counted</span>"),
        "{out}"
    );
}

#[test]
fn a_rule_of_a_set_that_states_no_level_is_never_ranked_or_cut_by_severity() {
    // Twelve rules with a level and twelve of a set that states none matched. The cut by
    // severity is over the rules with a level only; the others are a group of their own
    // under its heading, with its own count and its own cut, by count, never hidden as the
    // least severe.
    let rules: Vec<v1::Rule> = (0..24)
        .map(|i| {
            let level = match i {
                12.. => v1::Level::NotStated,
                _ => [v1::Level::Medium, v1::Level::Low][i % 2],
            };
            rule(&format!("Invented {i:02}"), level)
        })
        .collect();
    // The rules with no level matched most, so a cut by count over all would show them.
    let mut rows: Vec<Row> = rules
        .iter()
        .enumerate()
        .map(|(i, rule)| Row {
            rule,
            count: if i < 12 { 1 } else { 100 + i as u64 },
            finding: None,
        })
        .collect();
    let mut out = String::new();
    matched_rows(&mut out, &mut rows).unwrap();
    let heading = out
        .find("<h4>Of a set that states no level</h4><span class=\"n\">12 rules, counted and not ranked by severity</span>")
        .expect("the group's heading");
    let shown = |range: std::ops::Range<usize>| {
        range
            .map(|i| out.find(&format!("Invented {i:02}</bdi> (")))
            .collect::<Vec<_>>()
    };
    let levelled = shown(0..12);
    let unlevelled = shown(12..24);
    // Ten with a level shown, the mediums first, all before the heading.
    assert_eq!(levelled.iter().flatten().count(), 10, "{out}");
    assert!(levelled.iter().flatten().all(|at| *at < heading), "{out}");
    assert!(levelled[0].is_some() && levelled[11].is_none(), "{out}");
    // Ten of the group shown after its heading, the most counted first.
    assert_eq!(unlevelled.iter().flatten().count(), 10, "{out}");
    assert!(unlevelled.iter().flatten().all(|at| *at > heading), "{out}");
    assert!(unlevelled[11].unwrap() < unlevelled[10].unwrap(), "{out}");
    assert!(unlevelled[0].is_none() && unlevelled[1].is_none(), "{out}");
    assert_eq!(
        shown_said(&rows),
        "12 rules with a level matched this week; the 10 most severe are shown · \
         12 rules of a set that states no level matched this week; the 10 counted most are shown · "
    );
}

#[test]
fn a_rule_that_states_no_level_is_drawn_as_counted_and_says_so() {
    // A rule of a set that states no level shows that in the row, in the style of a rule
    // below high, and its matches are counted, never drawn as a finding.
    let rule = rule("Invented", v1::Level::NotStated);
    let mut out = String::new();
    let row = Row {
        rule: &rule,
        count: 3,
        finding: None,
    };
    rule_row(&mut out, &row).unwrap();
    assert!(
        out.contains("<bdi class=\"src\">Invented</bdi> (Elastic&#39;s behaviour rules)")
            && out.contains("<span class=\"rl\">no level stated</span>")
            && out.contains("<span class=\"rs\">Counted</span>"),
        "{out}"
    );
}

fn level(last_day: Tally) -> Level {
    Level {
        state: events::RUNNING.to_string(),
        read_at: 0,
        stored: (events::RUNNING.to_string(), 0),
        written: None,
        said_by: None,
        said: None,
        reason: None,
        version: None,
        since_check: Tally::default(),
        last_day,
        matches_last_day: BTreeMap::new(),
        matches_last_week: BTreeMap::new(),
        starts_by_hour: Series::default(),
        starts_by_minute: Series::default(),
        files: crate::events::Files::default(),
        arrivals: Default::default(),
        cap: None,
    }
}

#[test]
fn rules_watching_now_is_the_status_s_number_leaving_out_a_rule_that_reads_what_does_not_arrive() {
    // "Rules watching now" is calm about each rule it counts. A rule that reads a field the
    // collector here does not keep watches nothing; the status leaves it out of its count,
    // and the page says the status's number.
    use crate::events::{Arrival, Arrivals};
    use crate::sigma::ELASTIC;
    // An invented rule taken in full about files written by a program it names by its
    // signature, which an earlier collector does not keep.
    let rules = Rules::load_as(
        &ELASTIC,
        &[(
            "signed.yml",
            Box::leak(
                format!(
                    "title: Invented signed\nid: 00000000-0000-4000-8000-000000000001\nstatus: test\n\
                     level: high\nlogsource: {{\"product\": \"macos\", \"category\": \"file_event\"}}\n\
                     detection:\n  s1: {{\"process.code_signature.signing_id|cased\": [\"com.example\"]}}\n  condition: s1\n{}",
                    crate::sigma::testing::record_of(&ELASTIC, "\"high\"", "")
                )
                .into_boxed_str(),
            ),
        )],
    );
    let on = Arrival::Kept(Some(1));
    let drawn_as = |arrivals: Arrivals| -> (String, Option<u64>) {
        let l = Level {
            arrivals,
            ..all_arriving()
        };
        let r = crate::status::rules_now_of(&rules, Some(&l));
        let mut out = String::new();
        watching(&mut out, &r, &crate::events::message(&l)).unwrap();
        (out, r.watching_rules)
    };
    let number = |n: u64| format!("<span class=\"sv\" data-live=\"watching\">{n}</span>");
    let (all, counted) = drawn_as(Arrivals::from([on; 5]));
    assert_eq!(counted, Some(1));
    assert!(all.contains(&number(1)), "{all}");
    let not_kept = Arrivals::from([on, on, Arrival::NotKept, on, Arrival::NotKept]);
    let (earlier, counted) = drawn_as(not_kept);
    assert_eq!(counted, Some(0));
    assert!(earlier.contains(&number(0)), "{earlier}");
}

#[test]
fn lost_reads_zero_only_when_every_start_of_the_day_was_read() {
    // "0 lost" is calm. A restart of the collector, a line that could not be read or an
    // hour deleted before it was read lose starts nobody counted: never zero, and the line
    // that says it is shown.
    let big = |t: Tally| {
        let mut out = String::new();
        lost(&mut out, &crate::events::message(&level(t))).unwrap();
        let hidden = out.contains("<p class=\"first\" data-live=\"lostline\" hidden>");
        let tag = "<span data-live=\"lost\">";
        let at = out.find(tag).unwrap() + tag.len();
        let said = out[at..at + out[at..].find('<').unwrap()].to_string();
        assert_eq!(hidden, said == "0", "{out}");
        said
    };
    assert_eq!(big(Tally::default()), "0");
    let restart = Tally {
        unknown_gaps: 1,
        ..Tally::default()
    };
    assert_eq!(big(restart), "some");
    let deleted = Tally {
        removed_unread: 1,
        ..Tally::default()
    };
    assert_eq!(big(deleted), "some");
    let both = Tally {
        lost: 1_204,
        unknown_gaps: 1,
        ..Tally::default()
    };
    assert_eq!(big(both), "1,204+");
    // Files the cap deleted after they were read lost nothing: neither a loss nor an
    // unknown one.
    let counted = Tally {
        lost: 12,
        removed_cap: 3,
        ..Tally::default()
    };
    assert_eq!(big(counted), "12");
    let capped = Tally {
        removed_cap: 3,
        ..Tally::default()
    };
    assert_eq!(big(capped), "0");
}

#[test]
fn the_section_s_state_is_the_message_s_in_the_fixed_words_and_one_not_known_is_failed() {
    // The script reads the section's state as one of the fixed words: the message's state
    // as it is, and one this build does not know as `failed`, never as running.
    let of = |state: v1::CollectorState| {
        known_of(Some(&v1::EventLevel {
            state: state as i32,
            ..Default::default()
        }))
    };
    assert_eq!(of(v1::CollectorState::Running), events::RUNNING);
    assert_eq!(of(v1::CollectorState::NotInstalled), events::NOT_INSTALLED);
    assert_eq!(of(v1::CollectorState::Unspecified), events::FAILED);
    assert_eq!(known_of(None), "none");
}

/// A status whose rules watch, with the level running and these series and losses.
fn charted(hours: Option<Vec<u64>>, minutes: Option<Vec<u64>>, t: Tally) -> v1::Status {
    let series = |step_seconds: u64, counts: Vec<u64>| v1::Series {
        ends_at: 1_791_000_000,
        step_seconds,
        counts,
    };
    let mut l = crate::events::message(&level(t));
    l.program_starts_by_hour = hours.map(|c| series(3600, c));
    l.program_starts_by_minute = minutes.map(|c| series(60, c));
    v1::Status {
        event_level: Some(l),
        rules: Some(v1::RulesNow {
            watching: Some(true),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// The points of the line of the range with `class`, as the page writes them, or `None`
/// when it draws no line.
fn line_of(page: &str, class: &str) -> Option<Vec<(f64, f64)>> {
    let plot = &page[page.find(&format!("<div class=\"plot {class}\">"))?..];
    let plot = &plot[..plot.find("</div>").unwrap()];
    let tag = "<polyline class=\"line\" points=\"";
    let at = plot.find(tag)? + tag.len();
    let points = &plot[at..at + plot[at..].find('"').unwrap()];
    let xy = |p: &str| {
        p.split_once(',')
            .map(|(x, y)| (x.parse().unwrap(), y.parse().unwrap()))
    };
    Some(points.split(' ').map(|p| xy(p).unwrap()).collect())
}

#[test]
fn the_chart_has_one_point_for_each_count_of_the_status_at_its_own_time_and_none_between() {
    // A line drawn through values nobody counted can show a rise that did not happen. Each
    // range has exactly one point for each count the status gives, in order across the
    // width, the highest at the top of the room and none on the base; between two the line
    // is straight, so nothing is drawn above the higher of them. Each count's time is its
    // place in the series, and the series' end and step are written beside its counts.
    let mut hours = vec![0; events::HOURS];
    (hours[0], hours[12], hours[23]) = (1_500, 750, 3);
    let minutes: Vec<u64> = (0..events::MINUTES as u64).collect();
    let mut page = String::new();
    chart(
        &mut page,
        &charted(Some(hours.clone()), Some(minutes.clone()), Tally::default()),
    )
    .unwrap();
    let room = CHART_H - ROOM_TOP - ROOM_BOTTOM;
    for (class, counts, step) in [("r24", &hours, 3600), ("r60", &minutes, 60)] {
        let line = line_of(&page, class).unwrap_or_else(|| panic!("{page}"));
        assert_eq!(line.len(), counts.len(), "{page}");
        let top = *counts.iter().max().unwrap() as f64;
        for (i, ((x, y), c)) in line.iter().zip(counts.iter()).enumerate() {
            let across = i as f64 * 100.0 / (counts.len() - 1) as f64;
            assert!((x - across).abs() < 0.01, "{i}: {x}");
            let down = ROOM_TOP + (1.0 - *c as f64 / top) * room;
            assert!((y - down).abs() < 0.06, "{i}: {y} for {c}");
        }
        let joined: Vec<String> = counts.iter().map(u64::to_string).collect();
        assert!(
            page.contains(&format!(
                "data-ends=\"1791000000\" data-step=\"{step}\" data-counts=\"{}\"",
                joined.join(" ")
            )),
            "{page}"
        );
    }
    // The highest hour is at the top, an hour of none on the base, and the latest count is
    // marked where its point is.
    let day = line_of(&page, "r24").unwrap();
    assert_eq!((day[0].1, day[1].1), (ROOM_TOP, CHART_H - ROOM_BOTTOM));
    assert!(
        page.contains(&format!(
            "<span class=\"pt\" style=\"left:100.00%;top:{:.1}px\">",
            day[23].1
        )),
        "{page}"
    );
    // The fill under the line closes on the line a count of none is drawn on, never below it.
    let none = day[1].1;
    assert!(
        page.contains(&format!(
            "<line class=\"base\" x1=\"0\" y1=\"{none}\" x2=\"100\" y2=\"{none}\""
        )) && page.contains(&format!("<polygon class=\"area\" points=\"0,{none} ")),
        "{page}"
    );
    // A series of one count is that count at the series' end, on the right.
    let mut one = String::new();
    chart(
        &mut one,
        &charted(Some(vec![5]), Some(minutes), Tally::default()),
    )
    .unwrap();
    assert_eq!(line_of(&one, "r24"), Some(vec![(100.0, ROOM_TOP)]), "{one}");
    // The range's count: the status's day, and the minutes of the last hour added up.
    assert!(
        page.contains("<span class=\"n\" data-live=\"last_day\">0</span>")
            && page.contains("<span class=\"n\" data-live=\"last_hour\">1,770</span>"),
        "{page}"
    );
}

#[test]
fn a_range_with_no_counts_or_with_losses_is_said_so_and_never_drawn_as_none() {
    // No false calm: a range the status gives no counts for is said to have none, never
    // drawn as a flat line of none; a day that lost program starts dashes the line and says
    // how many under it, "0" only when nothing was lost; and while the rules do not watch,
    // no line is drawn at all.
    let drawn = |s: &v1::Status| {
        let mut page = String::new();
        chart(&mut page, s).unwrap();
        page
    };
    let hours = Some(vec![2; events::HOURS]);
    for minutes in [None, Some(vec![])] {
        let page = drawn(&charted(hours.clone(), minutes, Tally::default()));
        assert!(
            line_of(&page, "r24").is_some() && line_of(&page, "r60").is_none(),
            "{page}"
        );
        assert!(
            page.contains(
                "<p class=\"none\">No counts of program starts for the last 60 minutes.</p>"
            ),
            "{page}"
        );
    }
    let whole = drawn(&charted(hours.clone(), hours.clone(), Tally::default()));
    assert!(
        whole.contains("data-lost=\"no\"")
            && whole.contains("<span data-live=\"lost\">0</span> lost in the last day"),
        "{whole}"
    );
    let restart = Tally {
        unknown_gaps: 1,
        ..Tally::default()
    };
    let lost = drawn(&charted(hours.clone(), hours.clone(), restart));
    assert!(
        lost.contains("data-lost=\"yes\"")
            && lost.contains("<span data-live=\"lost\">some</span> lost in the last day"),
        "{lost}"
    );
    // While the rules do not watch, the chart and the section say the level's state in the
    // status's words, the section with its notes, or that it was not looked for yet.
    let mut off = charted(hours.clone(), hours, Tally::default());
    off.rules = None;
    off.event_level.as_mut().unwrap().in_words = None;
    let not_yet = drawn(&off);
    assert!(
        !not_yet.contains("<svg")
            && not_yet.contains("Program starts: not looked for yet. No rule is watching now."),
        "{not_yet}"
    );
    off.event_level.as_mut().unwrap().in_words = Some(v1::EventLevelWords {
        state: "not installed".to_string(),
        notes: vec!["The collector is not installed.".to_string()],
        ..Default::default()
    });
    let mut section = String::new();
    draw(
        &mut section,
        &off,
        &v1::Rules::default(),
        &v1::Findings::default(),
        0,
    )
    .unwrap();
    assert!(
        drawn(&off).contains("Program starts: not installed. No rule is watching now.")
            && section.contains(
                "<strong>Program starts: not installed.</strong> The collector is not installed. No rule is watching now."
            ),
        "{section}"
    );
}

/// JavaScriptCore's shell, which macOS ships.
const JSC: &str =
    "/System/Library/Frameworks/JavaScriptCore.framework/Versions/Current/Helpers/jsc";

/// Runs the section's script over a stand-in for the page made while the level was
/// `state`, with `live` as the file holds it, written `age` seconds ago, or no file. Returns
/// the text the script left in each element it names, by name, and whether it is hidden.
fn page_after(state: &str, live: Option<Value>, age: i64) -> Value {
    let stand_in = format!(
        r#"var window = globalThis;
var LIVE = {};
var made = {{}};
function el() {{
  return {{ textContent: "", hidden: false, style: {{}}, a: {{}},
    getAttribute: function (n) {{ return n in this.a ? this.a[n] : null; }},
    setAttribute: function (n, v) {{ this.a[n] = String(v); }},
    querySelector: function () {{ return null; }},
    querySelectorAll: function () {{ return []; }} }};
}}
var sec = el();
sec.a["data-state"] = "{state}";
sec.a["data-matched"] = "";
sec.querySelector = function (sel) {{
  var m = /data-live="([^"]+)"/.exec(sel);
  return m ? (made[m[1]] = made[m[1]] || el()) : null;
}};
sec.querySelectorAll = function (sel) {{
  var e = sec.querySelector(sel);
  return e ? [e] : [];
}};
var document = {{
  querySelectorAll: sec.querySelectorAll, addEventListener: function () {{}},
  getElementById: function (id) {{ return id === "as-it-happens" ? sec : null; }},
  createElement: function () {{ return {{ remove: function () {{}} }}; }},
  head: {{ appendChild: function (s) {{
    if (LIVE) {{ LIVE.written_at_seconds = Date.now() / 1000 - {age}; window.immunityLive = LIVE; }}
    LIVE ? s.onload() : s.onerror();
  }} }},
}};
function setInterval() {{}}
{SCRIPT}
var out = {{}};
for (var k in made) out[k] = {{ text: made[k].textContent, hidden: made[k].hidden }};
print(JSON.stringify(out));
"#,
        live.map_or("null".to_string(), |v| v.to_string()),
    );
    run_js(&stand_in)
}

/// Runs a script in JavaScriptCore's shell and returns the JSON it prints.
fn run_js(stand_in: &str) -> Value {
    static RUNS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "immunity-happens-{}-{}.js",
        std::process::id(),
        RUNS.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    ));
    std::fs::write(&path, stand_in).unwrap();
    let out = std::process::Command::new(JSC).arg(&path).output().unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(
        out.status.success(),
        "{}{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn running_live() -> Value {
    let mut l = level(Tally {
        starts: 154_358,
        unknown_gaps: 2,
        ..Tally::default()
    });
    l.starts_by_hour = Series {
        ends_at: 1_791_000_000,
        step: 3600,
        counts: vec![0; events::HOURS],
    };
    live(Some(&l), 0, None)
}

#[test]
fn the_page_says_how_fresh_its_numbers_are_and_that_it_is_not_updating_once_the_file_is_a_minute_old()
 {
    // A page that keeps showing numbers nobody updates would read as watched: once the
    // watcher's file is a minute old, or there is none, the page says so in its header.
    let fresh = page_after(events::RUNNING, Some(running_live()), 5);
    assert_eq!(fresh["said"]["text"], "updated 5 seconds ago", "{fresh}");
    assert_eq!(fresh["last_day"]["text"], "154,358", "{fresh}");
    assert_eq!(fresh["lost"]["text"], "some", "{fresh}");
    assert_eq!(fresh["lost-note"]["text"], "2 restarts", "{fresh}");
    // A loss that comes after the page was made shows the line that says it.
    assert_eq!(fresh["lostline"]["hidden"], false, "{fresh}");
    assert_eq!(fresh["week"]["text"], "0", "{fresh}");
    assert_eq!(fresh["moved"]["hidden"], true, "{fresh}");
    let old = page_after(events::RUNNING, Some(running_live()), 61);
    assert_eq!(old["said"]["text"], "not updating: no watcher is running");
    let within = page_after(events::RUNNING, Some(running_live()), 50);
    assert_eq!(within["said"]["text"], "updated 50 seconds ago");
    let none = page_after(events::RUNNING, None, 0);
    assert_eq!(none["said"]["text"], "not updating: no watcher is running");
    assert!(none.get("last_day").is_none(), "{none}");
}

#[test]
fn a_page_whose_numbers_are_dated_ahead_of_the_clock_says_so_and_gives_them_no_age() {
    let ahead = page_after(events::RUNNING, Some(running_live()), -301);
    assert_eq!(
        ahead["said"]["text"],
        "updated at a time ahead of this Mac's clock"
    );
    let a_little = page_after(events::RUNNING, Some(running_live()), -300);
    assert_eq!(a_little["said"]["text"], "updated 0 seconds ago");
}

#[test]
fn a_page_made_while_the_level_ran_never_shows_its_numbers_as_current_once_it_stopped() {
    // No false calm: the numbers of a running level stay on the page only beside the line
    // that says it no longer runs, and are not redrawn as if it did.
    let mut l = level(Tally::default());
    l.state = events::REFUSED.to_string();
    // Nor a count of file events checked, though the collector here records them.
    l.files.collected = true;
    l.files.last_day.files = 9;
    assert_eq!(
        live(Some(&l), 0, None)["file_events_last_day"],
        serde_json::Value::Null
    );
    let page = page_after(events::RUNNING, Some(live(Some(&l), 0, None)), 5);
    assert_eq!(
        page["moved"],
        serde_json::json!({ "text": "Program starts are refused by macOS now. The rest of this section is as the page was made; open it again from the app.", "hidden": false }),
        "{page}"
    );
    assert!(page.get("last_day").is_none(), "{page}");
}

#[test]
fn the_file_for_an_open_page_holds_numbers_ids_of_shipped_rules_and_fixed_words_only() {
    // A browser runs what the file holds: a rule id the store holds that no shipped rule
    // has, or a state the program never writes, does not reach it.
    let mut l = level(Tally {
        starts: 7,
        lost: 3,
        ..Tally::default()
    });
    l.state = "<img src=x onerror=alert(1)>".to_string();
    l.matches_last_week = BTreeMap::from([
        (PADDING.to_string(), 2),
        ("</script><script>alert(1)//".to_string(), 1),
    ]);
    let v = live(Some(&l), 1_791_000_000, None);
    assert_eq!(v["state"], events::FAILED);
    assert_eq!(v["matches_last_week"], serde_json::json!({ PADDING: 2 }));
    assert_eq!(v["written_at_seconds"], 1_791_000_000);
    l.state = events::RUNNING.to_string();
    let v = live(Some(&l), 0, None);
    assert_eq!(
        (&v["state"], &v["state_words"]),
        (&serde_json::json!("running"), &serde_json::json!("on"))
    );
    assert_eq!(
        (&v["last_day"], &v["lost"]),
        (&serde_json::json!(7), &serde_json::json!("3"))
    );
    assert_eq!(
        live(None, 5, None),
        serde_json::json!({ "written_at_seconds": 5, "state": "none", "behind": null })
    );
    assert_eq!(live(Some(&l), 0, Some(CATCHING_UP))["behind"], CATCHING_UP);
}

#[test]
fn every_technique_has_one_sentence_of_mitres_description_with_no_markup_left() {
    // The pop-up says what a technique is in MITRE's words: one sentence for each technique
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
fn a_square_carries_its_technique_and_state_as_escaped_data_and_a_description_stays_text() {
    // The pop-up reads a square's data and sets it as text. What the page carries is
    // escaped, so a description with characters that matter in HTML is never markup; the
    // title and the accessible name say the id, the name and the state without the script.
    let mut out = String::new();
    let about = "Adversaries may <script>alert(\"x\")</script> & 'run'.";
    square(
        &mut out,
        "hit s2",
        ("T1059", "Command & Scripting", about),
        "a rule for it matched this week, 3 matches",
        false,
    )
    .unwrap();
    let said = "T1059 Command &amp; Scripting: a rule for it matched this week, 3 matches";
    assert_eq!(
        out,
        format!(
            "<span class=\"m hit s2\" title=\"{said}\" role=\"img\" aria-label=\"{said}\" data-t=\"T1059\" data-n=\"Command &amp; Scripting\" data-d=\"Adversaries may &lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; &#39;run&#39;.\" data-s=\"a rule for it matched this week, 3 matches\"></span>"
        )
    );
    out.clear();
    square(&mut out, "look", ("T1", "N", "D."), "s", true).unwrap();
    assert!(out.ends_with("data-s=\"s\" data-now></span>"), "{out}");
    // MITRE's words are in the printer's form: a hidden character or a backslash is seen.
    out.clear();
    square(&mut out, "look", ("T1", "N\u{202e}", "D\\."), "s", false).unwrap();
    assert!(
        out.contains("data-n=\"N\\u{202e}\" data-d=\"D\\u{5c}.\""),
        "{out}"
    );
}

#[test]
fn the_pop_up_sets_a_squares_data_as_text_never_over_the_square_and_inside_the_page() {
    // At phone width, a square at the right edge and one at the bottom of the window: the
    // pop-up shows its three lines as text, lies below the square or above it and never
    // over it, and stays inside the page's width. The square's title is taken off so no
    // second tooltip shows; a mouse leaving hides the pop-up, a touch leaves it up.
    let stand_in = format!(
        r#"var window = globalThis;
window.innerHeight = 800; window.scrollX = 0; window.scrollY = 100;
function el() {{
  var e = {{ a: {{}}, on: {{}}, style: {{}}, kids: [], hidden: false, textContent: "",
    offsetWidth: 320, offsetHeight: 80,
    appendChild: function (c) {{ this.kids.push(c); }},
    getAttribute: function (n) {{ return n in this.a ? this.a[n] : null; }},
    setAttribute: function (n, v) {{ this.a[n] = String(v); }},
    removeAttribute: function (n) {{ delete this.a[n]; }}, remove: function () {{}},
    matches: function (sel) {{ return sel === ".m[data-t]" && "data-t" in this.a; }},
    querySelector: function () {{ return null; }},
    querySelectorAll: function () {{ return []; }},
    addEventListener: function (t, f) {{ this.on[t] = f; }} }};
  Object.defineProperty(e, "innerHTML", {{ set: function () {{ throw "innerHTML"; }} }});
  return e;
}}
function sq(left, top) {{
  var s = el();
  s.a = {{ title: "T1 N: s", "data-t": "T1059", "data-n": "Command and Scripting Interpreter",
    "data-d": "Adversaries may <b>run</b> & stop.", "data-s": "watched, quiet" }};
  s.getBoundingClientRect = function () {{
    return {{ left: left, top: top, right: left + 12, bottom: top + 12 }};
  }};
  return s;
}}
var squares = [sq(360, 200), sq(8, 760)];
var grid = el();
grid.querySelectorAll = function () {{ return squares; }};
var sec = el();
sec.querySelector = function (s) {{ return s === ".tactics" ? grid : null; }};
var document = el();
document.getElementById = function () {{ return sec; }};
document.createElement = function () {{ return el(); }};
document.body = el();
document.head = {{ appendChild: function (s) {{ s.onerror(); }} }};
document.documentElement = {{ clientWidth: 375 }};
function setInterval() {{}}
{SCRIPT}
var tip = document.body.kids[0];
var out = [];
squares.forEach(function (s) {{
  grid.on.pointerover({{ target: s, pointerType: "mouse" }});
  out.push({{ square: s.getBoundingClientRect(), left: parseFloat(tip.style.left) - window.scrollX,
    top: parseFloat(tip.style.top) - window.scrollY, hidden: tip.hidden, title: s.getAttribute("title"),
    lines: tip.kids.map(function (k) {{ return k.textContent; }}) }});
}});
grid.on.pointerout({{ target: squares[1], pointerType: "touch" }});
var touch = tip.hidden;
grid.on.pointerout({{ target: squares[1], pointerType: "mouse" }});
print(JSON.stringify({{ shown: out, touch_hidden: touch, mouse_hidden: tip.hidden }}));
"#
    );
    let v = run_js(&stand_in);
    let (w, h) = (320.0, 80.0);
    for s in v["shown"].as_array().unwrap() {
        let f = |k: &str| s[k].as_f64().unwrap();
        let sq = |k: &str| s["square"][k].as_f64().unwrap();
        assert_eq!(s["hidden"], false, "{s}");
        assert_eq!(s["title"], Value::Null, "{s}");
        assert_eq!(
            s["lines"],
            serde_json::json!([
                "T1059 Command and Scripting Interpreter",
                "Adversaries may <b>run</b> & stop.",
                "watched, quiet"
            ])
        );
        assert!(f("left") >= 0.0 && f("left") + w <= 375.0, "{s}");
        let apart = f("top") >= sq("bottom") || f("top") + h <= sq("top");
        assert!(apart, "{s}");
    }
    // The square near the window's bottom has its pop-up above it.
    assert!(v["shown"][1]["top"].as_f64().unwrap() < 760.0, "{v}");
    assert_eq!(
        (&v["touch_hidden"], &v["mouse_hidden"]),
        (&false.into(), &true.into())
    );
}

/// Runs the script over a stand-in for a page with the chart of `counts` by hour, drawn by
/// the page, then moves the pointer to `at` of its width when `at` is given, and loads `live`
/// as the file holds it. Returns the line's points, the last point, the head's readout and
/// whether the chart is read out.
fn chart_after(counts: &[u64], at: Option<f64>, live: Option<Value>) -> Value {
    let joined: Vec<String> = counts.iter().map(u64::to_string).collect();
    let stand_in = format!(
        r#"var window = globalThis;
var LIVE = {};
function el(a) {{
  return {{ a: a || {{}}, on: {{}}, style: {{}}, hidden: false, textContent: "", kids: {{}},
getAttribute: function (n) {{ return n in this.a ? this.a[n] : null; }},
setAttribute: function (n, v) {{ this.a[n] = String(v); }},
querySelector: function (s) {{ return this.kids[s] || null; }},
querySelectorAll: function () {{ return []; }},
addEventListener: function (t, f) {{ this.on[t] = f; }} }};
}}
var svg = el({{ "data-series": "by_hour", "data-ends": "1791000000", "data-step": "3600",
  "data-counts": "{counts}", "aria-label": "Program starts by hour over the last 24 hours; the most in one hour: 9" }});
svg.kids[".line"] = el(); svg.kids[".area"] = el();
var plot = el(), chart = el({{ "data-lost": "no" }}), read = el();
read.firstChild = el(); read.lastChild = el();
chart.kids[".cx"] = read;
plot.kids["svg[data-series]"] = svg; plot.kids[".scrub"] = el(); plot.kids[".pt.at"] = el();
plot.kids[".pt:not(.at)"] = el();
svg.parentNode = plot;
plot.closest = function () {{ return chart; }};
plot.getBoundingClientRect = function () {{ return {{ left: 10, width: 300 }}; }};
var sec = el({{ "data-state": "running", "data-matched": "" }});
var found = {{ "svg[data-series]": [svg], ".plot": [plot], ".chart[data-lost]": [chart] }};
var document = {{
  querySelectorAll: function (s) {{ return found[s] || []; }}, addEventListener: function () {{}},
  getElementById: function () {{ return sec; }},
  createElement: function () {{ return {{ remove: function () {{}} }}; }},
  head: {{ appendChild: function (s) {{
if (LIVE) {{ LIVE.written_at_seconds = Date.now() / 1000; window.immunityLive = LIVE; }}
LIVE ? s.onload() : s.onerror();
  }} }},
}};
function setInterval() {{}}
{SCRIPT}
var at = {};
if (at !== null) plot.on.pointermove({{ clientX: 10 + at * 300 }});
var last = plot.kids[".pt:not(.at)"].style;
print(JSON.stringify({{ points: svg.kids[".line"].a.points || null, last: [last.left, last.top],
  label: svg.a["aria-label"], lost: chart.a["data-lost"], scrub: chart.a["data-scrub"] || null,
  read: read.firstChild.textContent + read.lastChild.textContent, line: plot.kids[".scrub"].style.left || null }}));
"#,
        live.map_or("null".to_string(), |v| v.to_string()),
        at.map_or("null".to_string(), |a| a.to_string()),
        counts = joined.join(" "),
    );
    run_js(&stand_in)
}

/// The points `chart` writes for these counts.
fn written(counts: &[u64]) -> String {
    let at: Vec<String> = points(counts)
        .iter()
        .map(|(x, y)| format!("{x:.2},{y:.1}"))
        .collect();
    at.join(" ")
}

#[test]
fn the_script_draws_the_chart_from_the_watcher_s_file_through_the_same_points_the_page_draws() {
    // The page as made and the page the script redraws are one drawing: a point for each
    // count the watcher's file gives, where the page would put it, and the latest marked.
    let mut l = level(Tally {
        lost: 4,
        ..Tally::default()
    });
    let counts: Vec<i64> = (0..events::HOURS as i64)
        .map(|i| (i * 37) % 11 * 1_000)
        .collect();
    l.starts_by_hour = Series {
        ends_at: 1_791_000_000,
        step: 3600,
        counts: counts.clone(),
    };
    let v = chart_after(&[0; 24], None, Some(live(Some(&l), 0, None)));
    let counts: Vec<u64> = counts.iter().map(|c| *c as u64).collect();
    assert_eq!(v["points"], written(&counts), "{v}");
    let last = points(&counts)[23];
    assert_eq!(
        v["last"],
        serde_json::json!([format!("{:.2}%", last.0), format!("{:.1}px", last.1)])
    );
    assert_eq!(
        v["label"],
        "Program starts by hour over the last 24 hours; the most in one hour: 10,000"
    );
    // Lost program starts dash the line.
    assert_eq!(v["lost"], "yes", "{v}");
}

#[test]
fn the_pointer_reads_out_the_count_under_it_with_the_hour_it_was_counted_in() {
    // Under the pointer, the nearest count and its own hour, in UTC, never a value between
    // two counts. The series ends at 1791000000, 04:00 UTC, so its last hour is 03:00 to
    // 04:00 and its first 23 hours before that.
    let mut counts = vec![5; 24];
    (counts[0], counts[12], counts[23]) = (1, 1_234_567, 2);
    let v = chart_after(&counts, Some(0.0), None);
    assert_eq!(v["read"], "1 program start · 04:00–05:00 UTC", "{v}");
    assert_eq!((&v["scrub"], &v["line"]), (&"yes".into(), &"0.00%".into()));
    let v = chart_after(&counts, Some(0.51), None);
    assert_eq!(
        v["read"], "1,234,567 program starts · 16:00–17:00 UTC",
        "{v}"
    );
    let v = chart_after(&counts, Some(1.2), None);
    assert_eq!(v["read"], "2 program starts · 03:00–04:00 UTC", "{v}");
    assert_eq!(v["line"], "100.00%");
    // Without a file, the line is the page's own.
    assert_eq!(v["points"], Value::Null);
}

#[test]
fn the_copy_button_is_shown_and_copies_the_command_beside_it_with_or_without_a_clipboard() {
    // A page opened as a file may have no clipboard: the command is then selected and
    // copied, and when that fails too it stays selected for Cmd+C and the button never says
    // "Copied". With a clipboard, the text beside the button is what is written.
    let stand_in = format!(
        r#"var window = globalThis;
var cls = {{}};
var cmd = {{ textContent: "immunity finding f0 --json" }};
var b = {{ hidden: true, title: "", a: {{}}, previousElementSibling: cmd,
  setAttribute: function (n, v) {{ this.a[n] = v; }},
  classList: {{ add: function (c) {{ cls[c] = 1; }}, remove: function (c) {{ delete cls[c]; }} }},
  closest: function () {{ return b; }} }};
var on, selected = null, copies = 0, works = false, written = [];
var navigator = {{}};
var document = {{
  querySelectorAll: function () {{ return [b]; }},
  addEventListener: function (t, f) {{ on = f; }},
  getElementById: function () {{ return null; }},
  createRange: function () {{ return {{ selectNodeContents: function (n) {{ this.n = n; }} }}; }},
  execCommand: function () {{ copies++; return works; }} }};
window.getSelection = function () {{
  return {{ removeAllRanges: function () {{ selected = null; }}, addRange: function (r) {{ selected = r.n; }} }};
}};
function setTimeout() {{}}
{SCRIPT}
var out = {{ shown: !b.hidden }};
on({{ target: b }});
out.failed = {{ selected: selected === cmd, copies: copies, said: b.title }};
works = true;
on({{ target: b }});
out.copied = {{ selected: selected, said: b.title, label: b.a["aria-label"], done: !!cls.done }};
navigator.clipboard = {{ writeText: function (t) {{ written.push(t); return {{ then: function (ok) {{ ok(); }} }}; }} }};
on({{ target: b }});
out.written = written;
print(JSON.stringify(out));
"#
    );
    let v = run_js(&stand_in);
    assert_eq!(
        v,
        serde_json::json!({
            "shown": true,
            "failed": { "selected": true, "copies": 1, "said": "" },
            "copied": { "selected": null, "said": "Copied", "label": "Copied", "done": true },
            "written": ["immunity finding f0 --json"],
        })
    );
}
