use super::*;
use crate::figures;

#[test]
fn a_row_prints_names_and_what_a_source_said_as_text_cut_and_its_command_escaped_beside_the_copy_button()
 {
    // A file on the Mac may have been written for a person or an agent to read. Its name,
    // the thing's id and what a source said reach the page through the printer alone: a tag
    // is shown as text, a character that reorders text is written out, a secret is cut,
    // and the command an agent reads stays one escaped command with the fixed button after
    // it.
    let secret = ["invented", "-pass", "-word"].concat();
    let listed = v1::ListedFinding {
        finding: Some(v1::FindingRef {
            id: "<b>\"x".to_string(),
            rule: Some("watched.shell-profile".to_string()),
            about_text: "<i>about".to_string(),
            state: v1::FindingState::Open as i32,
            ..Default::default()
        }),
        kind_title: "Shell startup file".to_string(),
        where_text: "~/<img src=x>\u{202e}".to_string(),
        first_seen_at: 1,
        last_seen_at: 1,
        ..Default::default()
    };
    let whole = v1::Finding {
        title: "Invented title".to_string(),
        value_text: Some(format!("<script>said</script> --password={secret}")),
        ..Default::default()
    };
    let answers = Answers {
        findings: v1::Findings {
            findings: vec![listed],
            ..Default::default()
        },
        finding: Box::new(move |_| Ok(Some(whole.clone()))),
        ..Answers::none()
    };
    let mut out = String::new();
    table(&mut out, &answers, 0).unwrap();
    for raw in ["<b>", "<i>", "<img", "<script", "\u{202e}", secret.as_str()] {
        assert!(!out.contains(raw), "{raw}: {out}");
    }
    assert!(
        out.contains(
            "<span class=\"fw\"><bdi class=\"src\">~/<wbr><span class=\"sg\">&lt;img src=x&gt;\\u{202e}</span></bdi></span>"
        ),
        "{out}"
    );
    assert!(
        out.contains("<span class=\"said\"><bdi class=\"src\">&lt;script&gt;said&lt;/script&gt; --password=\\cut{"),
        "{out}"
    );
    let line = &out[out.find("<div class=\"fxb\">").unwrap()..];
    assert!(
        line.contains(&format!(
            "For your agent <span class=\"cmd\"><span class=\"mono\">immunity finding &lt;b&gt;&quot;x --json</span>{COPY}</span></span>"
        )),
        "{line}"
    );
}

#[test]
fn every_finding_is_in_one_row_whatever_its_state_or_rule_and_what_the_cut_leaves_out_is_counted_in_findings()
 {
    // No finding is folded out of sight: one in a state this build does not know is open,
    // and the responder's finding about its own finding is a row of its own. What the
    // cut leaves out is told in findings as the tabs count them, a pair two.
    let listed = |id: &str, rule: &str, about: &str, state: i32| v1::ListedFinding {
        finding: Some(v1::FindingRef {
            id: id.to_string(),
            rule: Some(rule.to_string()),
            about_text: about.to_string(),
            state,
            ..Default::default()
        }),
        ..Default::default()
    };
    let open = v1::FindingState::Open as i32;
    let mut all: Vec<v1::ListedFinding> = (0..ITEMS_SHOWN)
        .map(|n| {
            listed(
                &format!("f{n}"),
                "watched.shell-profile",
                &format!("a{n}"),
                99,
            )
        })
        .collect();
    // One of them needs the person now: drawn first, it takes one of the places of the cut.
    all[0].finding.as_mut().unwrap().urgent = true;
    all.push(listed("core", "sigma:x", "thing", open));
    all.push(listed("own", crate::verdict::RULE, "thing", open));
    all.push(listed("self", crate::verdict::RULE, "self", open));
    // Two findings in one row past the cut, each counted.
    for (id, project) in [("one", "dev/one"), ("two", "dev/two")] {
        let mut f = package(id, project);
        f.finding.as_mut().unwrap().urgent = false;
        all.push(f);
    }
    let about = |rule: &str| v1::Finding {
        evidence: Some(v1::Evidence {
            body: Some(v1::evidence::Body::VerdictGiven(v1::VerdictGiven {
                rule: rule.to_string(),
                ..Default::default()
            })),
        }),
        ..Default::default()
    };
    let answers = Answers {
        findings: v1::Findings {
            findings: all,
            ..Default::default()
        },
        finding: Box::new(move |id| {
            Ok(match id {
                "own" => Some(about("sigma:x")),
                "self" => Some(about(crate::verdict::RULE)),
                _ => None,
            })
        }),
        ..Answers::none()
    };
    let mut out = String::new();
    table(&mut out, &answers, 0).unwrap();
    let tab = format!("Open <span class=\"tn\">{}</span>", ITEMS_SHOWN + 5);
    assert!(out.contains(&tab), "{out}");
    assert!(out.contains(">5 more, the mildest;"), "{out}");
}

#[test]
fn a_row_with_an_open_finding_of_the_responder_in_it_never_says_answered() {
    // The person answered the core's finding; the responder's own finding about it came
    // later and is open. The row needs a look, so it shows no answer.
    let listed = |id: &str, rule: &str, state: v1::FindingState| v1::ListedFinding {
        finding: Some(v1::FindingRef {
            id: id.to_string(),
            rule: Some(rule.to_string()),
            about_text: "thing".to_string(),
            state: state as i32,
            ..Default::default()
        }),
        answer: (state == v1::FindingState::Seen).then(|| v1::Answer {
            given: v1::AnswerKind::Seen as i32,
            in_force: true,
            ..Default::default()
        }),
        ..Default::default()
    };
    let about = v1::Finding {
        evidence: Some(v1::Evidence {
            body: Some(v1::evidence::Body::VerdictGiven(v1::VerdictGiven {
                rule: "sigma:x".to_string(),
                ..Default::default()
            })),
        }),
        ..Default::default()
    };
    let drawn = |own: v1::FindingState| {
        let about = about.clone();
        let answers = Answers {
            findings: v1::Findings {
                findings: vec![
                    listed("core", "sigma:x", v1::FindingState::Seen),
                    listed("own", crate::verdict::RULE, own),
                ],
                ..Default::default()
            },
            finding: Box::new(move |id| Ok((id == "own").then(|| about.clone()))),
            ..Answers::none()
        };
        let mut out = String::new();
        table(&mut out, &answers, 0).unwrap();
        out
    };
    let open = drawn(v1::FindingState::Open);
    assert_eq!(open.matches("<details class=\"fr").count(), 1, "{open}");
    assert!(!open.contains("Answered: "), "{open}");
    let seen = drawn(v1::FindingState::Seen);
    assert!(
        seen.contains("<span class=\"ans\">Answered: seen "),
        "{seen}"
    );
}

#[test]
fn a_package_no_longer_found_says_why_first_and_its_kept_names_stay_escaped() {
    let f = v1::Finding {
        evidence: Some(v1::Evidence {
            body: Some(v1::evidence::Body::VulnerablePackage(
                v1::VulnerablePackage {
                    package_text: Some("<b>left-pad".to_string()),
                    no_longer_found: Some(v1::NoLongerFound::ProjectGone as i32),
                    no_longer_found_at: Some(1_800_000_000 - 3600),
                    ..Default::default()
                },
            )),
        }),
        ..Default::default()
    };
    let (mut facts, mut voices) = (Vec::new(), Vec::new());
    evidence(&f, &mut facts, &mut voices, 1_800_000_000);
    let names: Vec<&str> = facts.iter().map(|(k, _)| *k).collect();
    assert_eq!(names, ["No longer found", "Since", "Package"]);
    assert!(
        facts[0]
            .1
            .contains("the project is no longer on this Mac; what follows")
    );
    assert!(facts[2].1.contains("&lt;b&gt;left-pad") && !facts[2].1.contains("<b>"));
}

#[test]
fn a_finding_with_two_signer_entries_says_the_latest_entry_s_two_values_with_its_time_and_nothing_of_the_first()
 {
    let (now, first, latest) = (1_800_000_000, 1_800_000_000 - 7200, 1_800_000_000 - 3600);
    let signed = |at: i64, old: &str, new: &str| v1::JournalEntry {
        recorded_at: at,
        entry: "changed".to_string(),
        predicate: Some("signed_by".to_string()),
        old_value_text: Some(old.to_string()),
        new_value_text: Some(new.to_string()),
        ..Default::default()
    };
    let f = v1::Finding {
        answered_at: now,
        evidence: Some(v1::Evidence {
            body: Some(v1::evidence::Body::PlaceChanged(v1::PlaceChanged {
                change: v1::Change::Changed as i32,
                ..Default::default()
            })),
        }),
        rests_on: vec![
            signed(first, "apple", "first signer"),
            // The mark the core made where it cut a secret stays its own.
            signed(
                latest,
                "second before",
                "second after \\cut{gitleaks:github-pat 40}",
            ),
        ],
        ..Default::default()
    };
    let text = crate::finding_text::finding(&f, &crate::screen::Screen::pipe());
    for line in [
        format!(
            "    Signer       until the reading of {}: \"second before\"\n",
            figures::utc(latest)
        ),
        format!(
            "                 from the reading of {}: \"second after \\cut{{gitleaks:github-pat 40}}\"\n",
            figures::utc(latest)
        ),
    ] {
        assert!(text.contains(&line), "{line}\n{text}");
    }
    let (mut facts, mut voices) = (Vec::new(), Vec::new());
    evidence(&f, &mut facts, &mut voices, now);
    let signers: Vec<(&str, String)> = (facts.iter())
        .filter(|(k, _)| k.starts_with("Signer"))
        .map(|(k, v)| (*k, v.clone()))
        .collect();
    let at = view::when(latest, now);
    assert_eq!(
        signers,
        [
            (
                "Signer before",
                format!(
                    "<span class=\"mono\"><bdi class=\"src\">second before</bdi></span> <span class=\"w\">until the reading of</span> {at}"
                )
            ),
            (
                "Signer after",
                format!(
                    "<span class=\"mono\"><bdi class=\"src\">second after \\cut{{gitleaks:github-pat 40}}</bdi></span> <span class=\"w\">from the reading of</span> {at}"
                )
            ),
        ]
    );
    for page_or_text in [text, format!("{signers:?}")] {
        assert!(!page_or_text.contains("first signer") && !page_or_text.contains("apple"));
        assert!(!page_or_text.contains(&figures::utc(first)));
    }
}

#[test]
fn a_published_rule_s_event_that_raised_its_finding_is_named_so_only_beside_the_latest() {
    // The message holds the event that raised the finding first only when it holds more
    // than the latest: then, and only then, the page says which it is.
    let raised = |n: usize| {
        let start = v1::Event {
            body: Some(v1::event::Body::ProgramStart(v1::ProgramStart::default())),
        };
        let f = v1::Finding {
            evidence: Some(v1::Evidence {
                body: Some(v1::evidence::Body::PublishedRuleMatched(
                    v1::PublishedRuleMatched {
                        events: vec![start; n],
                        ..Default::default()
                    },
                )),
            }),
            ..Default::default()
        };
        (facts_of(&f).iter().enumerate())
            .filter(|(_, (k, _))| *k == "Raised by")
            .map(|(i, _)| i)
            .collect::<Vec<_>>()
    };
    assert_eq!(raised(crate::events::EVIDENCE), Vec::<usize>::new());
    assert_eq!(raised(crate::events::EVIDENCE + 1), [0]);
}

#[test]
fn a_finding_of_a_sequence_says_on_the_page_it_rests_on_a_sequence_and_never_on_one_event() {
    // The page's events of a sequence rule's finding are the last of each completion kept:
    // the one beside the latest is named as the last event of the sequence that raised it.
    let said = |steps: u32| {
        let start = v1::Event {
            body: Some(v1::event::Body::ProgramStart(v1::ProgramStart::default())),
        };
        let f = with_evidence(
            v1::evidence::Body::PublishedRuleMatched(v1::PublishedRuleMatched {
                rule: Some(v1::Rule {
                    steps,
                    ..Default::default()
                }),
                events: vec![start; crate::events::EVIDENCE + 1],
                ..Default::default()
            }),
            Vec::new(),
        );
        facts_under(&f, "Raised by")
    };
    assert_eq!(said(0), ["the event below"]);
    assert_eq!(
        said(2),
        ["the event below, the last of the sequence that raised it"]
    );
}

/// The facts the evidence of `f` gives its opened row.
fn facts_of(f: &v1::Finding) -> Vec<(&'static str, String)> {
    let (mut facts, mut voices) = (Vec::new(), Vec::new());
    evidence(f, &mut facts, &mut voices, 0);
    facts
}

/// The values of the facts of `f` under `term`.
fn facts_under(f: &v1::Finding, term: &str) -> Vec<String> {
    (facts_of(f).into_iter())
        .filter(|(k, _)| *k == term)
        .map(|(_, v)| v)
        .collect()
}

/// A finding whose evidence is `body`, resting on `rests_on`.
fn with_evidence(body: v1::evidence::Body, rests_on: Vec<v1::JournalEntry>) -> v1::Finding {
    v1::Finding {
        evidence: Some(v1::Evidence { body: Some(body) }),
        rests_on,
        ..Default::default()
    }
}

/// A journal entry of the reading `run`: `entry` about `predicate`, from `old` to `new`.
fn entry(run: &str, entry: &str, predicate: &str, old: &str, new: &str) -> v1::JournalEntry {
    v1::JournalEntry {
        run_id: run.to_string(),
        entry: entry.to_string(),
        predicate: Some(predicate.to_string()),
        old_value_text: Some(old.to_string()),
        new_value_text: Some(new.to_string()),
        ..Default::default()
    }
}

#[test]
fn a_place_not_read_says_why_by_the_latest_reading_s_own_entry() {
    // Why a place could not be read is what the latest reading wrote of it, never what an
    // earlier one wrote, nor another entry of the latest.
    let place = v1::evidence::Body::PlaceChanged(v1::PlaceChanged {
        change: v1::Change::NotRead as i32,
        ..Default::default()
    });
    let f = with_evidence(
        place,
        vec![
            entry("run-1", "not_read", "has_content", "", "an earlier reason"),
            entry("run-2", "not_read", "has_content", "", "the latest reason"),
            entry("run-2", "changed", "has_content", "", "a change"),
        ],
    );
    assert_eq!(facts_under(&f, "Why"), [said_data("the latest reason")]);
}

#[test]
fn a_digest_that_changed_is_read_from_the_latest_change_of_the_digest() {
    // Of the entries a change in place rests on, only a change of its digest gives the
    // digests before and after: not a change of its signer, nor another entry of the digest.
    let changed = v1::evidence::Body::ChangedInPlace(v1::ChangedInPlace::default());
    let f = with_evidence(
        changed,
        vec![
            entry("run-1", "changed", "has_digest", "aa11", "bb22"),
            entry("run-1", "changed", "signed_by", "signer one", "signer two"),
            entry("run-1", "not_read", "has_digest", "cc33", "dd44"),
        ],
    );
    assert_eq!(facts_under(&f, "Digest before"), [named("aa11")]);
    assert_eq!(facts_under(&f, "Digest after"), [named("bb22")]);
}

#[test]
fn a_record_gives_each_release_its_own_first_fix_and_the_fixes_it_names_only_when_none_is_known() {
    let package = |fixed: &[&str], own: &[(&str, Option<&str>)]| {
        let body = v1::evidence::Body::VulnerablePackage(v1::VulnerablePackage {
            records: vec![v1::PackageRecord {
                id_text: "GHSA-a".to_string(),
                fixed_text: fixed.iter().map(|s| s.to_string()).collect(),
                release_fixes: (own.iter())
                    .map(|(v, fix)| v1::ReleaseFix {
                        version_text: v.to_string(),
                        first_fixed_text: fix.map(str::to_string),
                    })
                    .collect(),
                ..Default::default()
            }],
            ..Default::default()
        });
        let f = with_evidence(body, Vec::new());
        (facts_under(&f, "Fix"), facts_under(&f, "Fixes named"))
    };
    let none = Vec::<String>::new();
    // The record names no fix and no release's first fix is known: nothing of a fix.
    assert_eq!(package(&[], &[]), (none.clone(), none.clone()));
    // No release's first fix known, as in evidence kept by a core before 1.60.0: every fix the
    // record names, and never as the fix of the release.
    let all = format!(
        "<span class=\"mono\">{}</span>",
        super::super::names(&s(&["1.0.0", "2.0.1"]))
    );
    assert_eq!(package(&["1.0.0", "2.0.1"], &[]), (none.clone(), vec![all]));
    // One fact a release, in the order the evidence gives them, in the words of the text.
    assert_eq!(
        package(&["1.0.0"], &[("0.5.0", Some("1.0.0")), ("2.1.0", None)]),
        (
            vec![
                format!("{} for {}", named("1.0.0"), named("0.5.0")),
                format!("no fix named above {}", named("2.1.0")),
            ],
            none
        )
    );
}

#[test]
fn what_is_new_since_an_answer_is_the_first_fact_of_a_package() {
    let body = v1::evidence::Body::VulnerablePackage(v1::VulnerablePackage {
        package_text: Some("lantern".to_string()),
        new_since_answer_text: s(&["CVE-2099-0002"]),
        ..Default::default()
    });
    let facts = facts_of(&with_evidence(body, Vec::new()));
    let at = |name: &str| facts.iter().position(|(_, v)| *v == named(name)).unwrap();
    assert!(at("CVE-2099-0002") < at("lantern"), "{facts:?}");
}

#[test]
fn a_lower_release_the_record_names_is_never_shown_as_the_fix_of_a_higher_one() {
    // The record names 6.0.7 and 7.1.0; the project declares 7.0.6, whose first fix is 7.1.0.
    let body = v1::evidence::Body::VulnerablePackage(v1::VulnerablePackage {
        package_text: Some("lantern".to_string()),
        releases: vec![v1::PackageRelease {
            version_text: "7.0.6".to_string(),
            ..Default::default()
        }],
        records: vec![v1::PackageRecord {
            id_text: "GHSA-a".to_string(),
            fixed_text: s(&["6.0.7", "7.1.0"]),
            release_fixes: vec![v1::ReleaseFix {
                version_text: "7.0.6".to_string(),
                first_fixed_text: Some("7.1.0".to_string()),
            }],
            ..Default::default()
        }],
        ..Default::default()
    });
    let facts = facts_of(&with_evidence(body, Vec::new()));
    assert!(facts.iter().all(|(_, v)| !v.contains("6.0.7")), "{facts:?}");
    let fixed: Vec<&String> = (facts.iter())
        .filter(|(k, _)| *k == "Fix")
        .map(|(_, v)| v)
        .collect();
    assert_eq!(
        fixed,
        [&format!("{} for {}", named("7.1.0"), named("7.0.6"))]
    );
}

/// Names as owned strings.
fn s(all: &[&str]) -> Vec<String> {
    all.iter().map(|n| n.to_string()).collect()
}

#[test]
fn a_release_is_said_declared_at_only_where_its_row_does_not_say_it_already() {
    // A release declared where the finding is, is said once, as where it is; one declared
    // elsewhere is said under its own term.
    let (cart, shop) = (
        "~/dev/cart/package-lock.json",
        "~/dev/shop/package-lock.json",
    );
    let release = |at: &str| v1::PackageRelease {
        version_text: "1.0.0".to_string(),
        at_text: at.to_string(),
    };
    let body = v1::evidence::Body::VulnerablePackage(v1::VulnerablePackage {
        package_text: Some("left-pad".to_string()),
        releases: vec![release(cart), release(shop)],
        ..Default::default()
    });
    let wholes = vec![("f1".to_string(), with_evidence(body, Vec::new()))];
    let page = drawn_with(vec![package("f1", "dev/cart")], wholes);
    assert_eq!(page.matches("<dt>Declared at</dt>").count(), 1, "{page}");
    let shop = format!("<dt>Declared at</dt><dd>{}</dd>", named(shop));
    assert!(page.contains(&shop), "{page}");
}

/// An open finding of a malicious package in a project, as the list gives it.
fn package(id: &str, project: &str) -> v1::ListedFinding {
    v1::ListedFinding {
        finding: Some(v1::FindingRef {
            id: id.to_string(),
            rule: Some("osv.malicious".to_string()),
            about_text: format!("component:machine:mac/{project}/npm/left-pad"),
            state: v1::FindingState::Open as i32,
            severity: Some(v1::Level::Critical as i32),
            confidence: Some(v1::Level::High as i32),
            urgent: true,
        }),
        short_title: "Malicious package in a project".to_string(),
        package_text: Some("left-pad".to_string()),
        releases_text: vec!["1.0.0".to_string()],
        where_text: format!("~/{project}/package-lock.json"),
        first_seen_at: 1,
        last_seen_at: 1,
        ..Default::default()
    }
}

/// The table of these findings, each read whole as `wholes` gives it by id.
fn drawn_with(all: Vec<v1::ListedFinding>, wholes: Vec<(String, v1::Finding)>) -> String {
    let answers = Answers {
        findings: v1::Findings {
            findings: all,
            ..Default::default()
        },
        finding: Box::new(move |id| {
            Ok((wholes.iter())
                .find(|(of, _)| of == id)
                .map(|(_, f)| f.clone()))
        }),
        ..Answers::none()
    };
    let mut out = String::new();
    table(&mut out, &answers, 0).unwrap();
    out
}

/// The ids in each row the page draws: the row's own, then every one inside it.
fn rows(page: &str) -> Vec<Vec<String>> {
    (page.split("<details class=\"fr").skip(1))
        .map(|r| {
            let r = &r[..r.find("</details>").unwrap()];
            (r.split(" id=\"").skip(1))
                .map(|s| {
                    let id = &s[..s.find('"').unwrap()];
                    id.strip_prefix("answered-").unwrap_or(id).to_string()
                })
                .collect()
        })
        .collect()
}

/// Two records keep their words apart: each record's summary is under its source and its id.
/// What a source said is said once: a vulnerable package's value is not drawn beside the
/// evidence only when every word of it stands there, the package, the release and each record
/// with its source, summary and fixes, one without a summary too; a value that names what the
/// evidence does not, such as a record it no longer holds, or with no record at all, stays.
#[test]
fn two_records_keep_their_words_apart_and_what_a_source_said_is_drawn_once() {
    let (a, b) = ("an invented flaw", "GitHub Advisory Database");
    let value = format!("left-pad 1.0.0; GHSA-a from {b}: {a} (fixed in 1.0.1); GHSA-b from {b}");
    let whole = |records: &[v1::PackageRecord]| v1::Finding {
        value_text: Some(value.clone()),
        evidence: Some(v1::Evidence {
            body: Some(v1::evidence::Body::VulnerablePackage(
                v1::VulnerablePackage {
                    package_text: Some("left-pad".to_string()),
                    releases: vec![v1::PackageRelease {
                        version_text: "1.0.0".to_string(),
                        ..Default::default()
                    }],
                    records: records.to_vec(),
                    ..Default::default()
                },
            )),
        }),
        ..Default::default()
    };
    let record = |id: &str, summary: Option<&str>, fixed: &[&str]| v1::PackageRecord {
        id_text: id.to_string(),
        source: b.to_string(),
        summary_text: summary.map(str::to_string),
        fixed_text: fixed.iter().map(|s| s.to_string()).collect(),
        ..Default::default()
    };
    let (first, second) = (
        record("GHSA-a", Some(a), &["1.0.1"]),
        record("GHSA-b", None, &[]),
    );
    for (records, beside) in [
        (vec![first.clone(), second.clone()], false),
        (vec![first.clone()], true),
        (vec![], true),
    ] {
        let all = vec![package("f1", "dev/cart"), package("f2", "dev/shop")];
        let wholes = vec![
            ("f1".to_string(), whole(&records)),
            ("f2".to_string(), whole(&records)),
        ];
        let page = drawn_with(all, wholes);
        assert_eq!(page.contains("<dt>Source said</dt>"), beside, "{page}");
        for r in &records {
            let heading = format!(
                "<div class=\"vn\">{b} · {}</div><div class=\"vs\">{}</div>",
                Name::given(&r.id_text).html(),
                r.summary_text.as_deref().map_or(String::new(), said_data)
            );
            assert_eq!(page.matches(&heading).count(), 1, "{heading}: {page}");
        }
        if !beside {
            assert_eq!(page.matches(a).count(), 1, "{page}");
        }
    }
}

#[test]
fn a_row_of_several_draws_every_finding_by_its_own_id_with_no_cap_and_the_tabs_count_findings() {
    // Three hundred projects with the same package and release: one row, which says in how
    // many projects it is, and holds each finding on its own line with the command that
    // answers it. The tab counts findings, never rows.
    let n = 300;
    let mut all: Vec<v1::ListedFinding> = (0..n)
        .map(|k| package(&format!("f{k}"), &format!("dev/p{k}")))
        .collect();
    all.push(package("other", "dev/p0"));
    all[n].releases_text = vec!["2.0.0".to_string()];
    let page = drawn_with(all, Vec::new());
    assert!(
        page.contains(&format!("Open <span class=\"tn\">{}</span>", n + 1)),
        "{page}"
    );
    let rows = rows(&page);
    assert_eq!(rows.len(), 2, "{rows:?}");
    let ids: Vec<String> = (0..n).map(|k| format!("f{k}")).collect();
    let mut drawn = rows[0].clone();
    drawn.sort();
    let mut all = ids.clone();
    all.sort();
    assert_eq!(drawn, all);
    assert!(
        page.contains("<span class=\"fc\">300 projects</span>"),
        "{page}"
    );
    for id in ids.iter().chain(["other".to_string()].iter()) {
        let command = format!("immunity finding {id} --json</span>");
        assert_eq!(page.matches(&command).count(), 1, "{id}");
    }
}

#[test]
fn the_lines_of_a_row_of_several_are_in_the_order_of_where_each_finding_is() {
    // A person looks for a project by its name: the lines follow the text of where each
    // finding is, whatever order the ids and the answer give them, and each keeps its id.
    let all = vec![
        package("f1", "dev/cart"),
        package("f2", "dev/shop"),
        package("f3", "dev/api"),
    ];
    let page = drawn_with(all, Vec::new());
    let places: Vec<&str> = (page.split("<span class=\"p\"><bdi class=\"src\">~/dev/"))
        .skip(1)
        .map(|l| &l[..l.find('/').unwrap()])
        .collect();
    assert_eq!(places, ["api", "cart", "shop"], "{page}");
    assert_eq!(rows(&page), [["f1", "f3", "f2"]], "{page}");
}

#[test]
fn findings_of_another_rule_thing_release_level_state_or_answer_are_never_drawn_in_one_row() {
    // Beside two findings that share every part of the key, each of the others differs from
    // them in one part alone, and so is a row of its own; one with the responder's word
    // is never joined either.
    let base = || package("a", "dev/one");
    let mut twin = package("b", "dev/two");
    (twin.first_seen_at, twin.last_seen_at) = (5, 9);
    let mut variants: Vec<v1::ListedFinding> = Vec::new();
    let mut vary = |id: &str, change: &dyn Fn(&mut v1::ListedFinding)| {
        let mut f = base();
        let r = f.finding.as_mut().unwrap();
        r.id = id.to_string();
        r.about_text = format!("component:machine:mac/dev/{id}/npm/left-pad");
        change(&mut f);
        variants.push(f);
    };
    fn r(f: &mut v1::ListedFinding) -> &mut v1::FindingRef {
        f.finding.as_mut().unwrap()
    }
    vary("rule", &|f| r(f).rule = Some("osv.exploited".to_string()));
    vary("name", &|f| {
        r(f).about_text = "component:machine:mac/dev/name/npm/left-pads".to_string()
    });
    vary("ecosystem", &|f| {
        r(f).about_text = "component:machine:mac/dev/ecosystem/PyPI/left-pad".to_string()
    });
    vary("release", &|f| f.releases_text = vec!["1.0.1".to_string()]);
    vary("severity", &|f| {
        r(f).severity = Some(v1::Level::High as i32)
    });
    vary("confidence", &|f| {
        r(f).confidence = Some(v1::Level::Medium as i32)
    });
    vary("urgent", &|f| r(f).urgent = false);
    vary("verdict", &|f| {
        f.verdicts = Some(v1::Verdicts {
            total: 1,
            ..Default::default()
        })
    });
    // Two answered alike but for one part of the answer: which, how it came, until when.
    let answered = |f: &mut v1::ListedFinding, given, via, until_at| {
        r(f).state = v1::FindingState::Expected as i32;
        f.answer = Some(v1::Answer {
            given,
            via,
            until_at,
            in_force: true,
            ..Default::default()
        });
    };
    let (expected, agent) = (v1::AnswerKind::Expected as i32, v1::Via::Agent as i32);
    vary("answered", &|f| answered(f, expected, agent, Some(5)));
    vary("given", &|f| {
        answered(f, v1::AnswerKind::Seen as i32, agent, Some(5))
    });
    vary("via", &|f| {
        answered(f, expected, v1::Via::App as i32, Some(5))
    });
    vary("until", &|f| answered(f, expected, agent, Some(6)));
    vary("state", &|f| {
        answered(f, expected, agent, Some(5));
        r(f).state = v1::FindingState::Seen as i32;
    });
    let alone: Vec<String> = variants
        .iter()
        .map(|f| f.finding.as_ref().unwrap().id.clone())
        .collect();
    let page = drawn_with([vec![base(), twin], variants].concat(), Vec::new());
    let rows = rows(&page);
    assert!(
        rows.contains(&vec!["a".to_string(), "b".to_string()]),
        "{rows:?}"
    );
    for id in alone {
        assert!(rows.contains(&vec![id.clone()]), "{id}: {rows:?}");
    }
    // The row says the latest time any finding in it was seen, and opened, the first too.
    let at = |s: i64| format!("<time datetime=\"1970-01-01T00:00:0{s}Z\"");
    assert!(
        page.contains(&format!("<span class=\"fs\">{}", at(9))),
        "{page}"
    );
    assert!(page.contains(&format!("First seen {}", at(1))), "{page}");
    assert!(page.contains(&format!(" · last seen {}", at(9))), "{page}");
}

#[test]
fn an_answer_through_an_agent_in_a_row_of_several_stands_on_its_finding_s_line_with_its_reason() {
    // Two findings answered alike through an agent, each with its own reason: the row says
    // the answer once, and each line says who gave it and why, so neither is quieted out of
    // sight. What both say alike (the package, the record) is said once for the row, and what
    // one source said of one finding only on its line.
    let answer = |reason: &str| v1::Answer {
        given: v1::AnswerKind::Expected as i32,
        via: v1::Via::Agent as i32,
        until_at: Some(86_400),
        reason_text: Some(reason.to_string()),
        in_force: true,
        ..Default::default()
    };
    let listed = |id: &str, project: &str, reason: &str| {
        let mut f = package(id, project);
        f.finding.as_mut().unwrap().state = v1::FindingState::Expected as i32;
        f.answer = Some(answer(reason));
        f
    };
    let whole = |reason: &str| v1::Finding {
        title: "Invented title".to_string(),
        value_text: Some(format!("said {reason}")),
        answer: Some(answer(reason)),
        evidence: Some(v1::Evidence {
            body: Some(v1::evidence::Body::VulnerablePackage(
                v1::VulnerablePackage {
                    package_text: Some("left-pad".to_string()),
                    ..Default::default()
                },
            )),
        }),
        ..Default::default()
    };
    let page = drawn_with(
        vec![
            listed("a", "dev/one", "invented: first"),
            listed("b", "dev/two", "invented: second"),
        ],
        vec![
            ("a".to_string(), whole("invented: first")),
            ("b".to_string(), whole("invented: second")),
        ],
    );
    assert_eq!(rows(&page), [["a", "b"]], "{page}");
    assert_eq!(
        page.matches("<span class=\"ans\">Answered: expected until ")
            .count(),
        1
    );
    let lines: Vec<&str> = page.split("<li").skip(1).collect();
    assert_eq!(lines.len(), 2, "{page}");
    for (line, reason) in lines.iter().zip(["invented: first", "invented: second"]) {
        assert!(
            line.contains("<div class=\"vn\">Your agent</div>") && line.contains(reason),
            "{line}"
        );
        assert!(
            !line.contains("<dt>Package</dt>") && !line.contains("Immunity Core"),
            "{line}"
        );
        assert!(line.contains(&format!("said {reason}")), "{line}");
    }
    let shared = &page[..page.find("<div class=\"in\">").unwrap()];
    assert_eq!(shared.matches("<dt>Package</dt>").count(), 1, "{page}");
    assert!(
        !shared.contains("Your agent") && !shared.contains("said invented"),
        "{shared}"
    );
}

/// The tiers the page draws, in order: each one's name, what its head counts, and its rows.
fn tiers(page: &str) -> Vec<(String, String, Vec<Vec<String>>)> {
    (page.split("<p class=\"fg ").skip(1))
        .map(|t| {
            let name = &t[t.find("<span>").unwrap() + 6..t.find("</span>").unwrap()];
            let held = &t[t.find("class=\"gn\">").unwrap() + 11..];
            let held = &held[..held.find("</span>").unwrap()];
            (name.to_string(), held.to_string(), rows(t))
        })
        .collect()
}

#[test]
fn every_open_finding_is_in_its_tier_whatever_its_words_or_place_and_each_head_counts_its_findings_and_rows()
 {
    // Sixty open findings of real size, some with no words of their own or no place, one row of
    // seven packages and one of a folder of ten files, and one answered: each finding is drawn
    // once, under the head of the tier it is in, which counts its findings and its rows.
    let mut all = crate::overview::tests::findings_of("<b>&\"q'").findings;
    for (n, l) in all.iter_mut().enumerate() {
        if n % 3 == 0 {
            (l.kind_title, l.short_title) = (String::new(), String::new());
        }
        if n % 5 == 0 {
            l.where_text.clear();
        }
    }
    // A finding of a group of its own, alone in its row: named by its own place, with no count.
    all[46].group = Some("g2".to_string());
    all[46].folder_text = Some("~/dev/other/.git/hooks".to_string());
    all.last_mut().unwrap().answer = Some(v1::Answer {
        given: v1::AnswerKind::Seen as i32,
        in_force: true,
        ..Default::default()
    });
    let tier = |l: &v1::ListedFinding| {
        let r = l.finding.as_ref().unwrap();
        match (is_open(r.state), r.urgent) {
            (true, true) => "Needs you now",
            (true, false) => "To look at",
            (false, _) => "Answered",
        }
    };
    let page = drawn_with(all.clone(), Vec::new());
    let drawn = tiers(&page);
    let names: Vec<&str> = drawn.iter().map(|(n, _, _)| n.as_str()).collect();
    assert_eq!(names, ["Needs you now", "To look at", "Answered"], "{page}");
    for (name, _, rows) in &drawn {
        let mut ids: Vec<&str> = rows.iter().flatten().map(String::as_str).collect();
        ids.sort_unstable();
        let mut of: Vec<&str> = (all.iter())
            .filter(|l| tier(l) == name)
            .map(|l| l.finding.as_ref().unwrap().id.as_str())
            .collect();
        of.sort_unstable();
        assert_eq!(ids, of, "{name}");
    }
    let held: Vec<&str> = drawn.iter().map(|(_, h, _)| h.as_str()).collect();
    assert_eq!(
        held,
        [
            "24 findings in 18 rows",
            "36 findings in 27 rows",
            "1 finding"
        ]
    );
    // A row of a folder's ten files is the folder and says how many; a folder's one file alone
    // is the file, and says no count.
    let thing = |place: &str| {
        format!(
            "<span class=\"fw\">{}</span>",
            Name::given(place).html_path()
        )
    };
    assert_eq!(
        page.matches(&thing("~/dev/<b>&\"q'/.git/hooks")).count(),
        1,
        "{page}"
    );
    assert!(!page.contains(&thing("~/dev/other/.git/hooks")), "{page}");
    assert_eq!(
        page.matches("<span class=\"fc\">10 files</span>").count(),
        1
    );
    assert_eq!(
        page.matches(
            "<span class=\"fl\"><span>Seen changed in the same check</span></span></span><span class=\"fc\">10 files</span>"
        )
        .count(),
        1,
        "{page}"
    );
    assert_eq!(
        page.matches("<span class=\"fl\"><span>Seen changed in the same check</span></span>")
            .count(),
        1,
        "{page}"
    );
    assert_eq!(
        page.matches("<span class=\"fc\"></span>").count(),
        44,
        "{page}"
    );
}

#[test]
fn no_row_begins_with_a_separator_whatever_words_a_finding_lacks() {
    // A place that changed whose kind has no title, a finding with neither title nor kind, and
    // one with no place, which is named by what it is about: what happened is said from what
    // there is, and no line of a row starts with a separator.
    let bare = |id: &str, change: Option<v1::Change>, kind: &str, short: &str, place: &str| {
        let mut f = package(id, "dev/x");
        (f.package_text, f.releases_text) = (None, Vec::new());
        f.change = change.map(|c| c as i32);
        (f.kind_title, f.short_title) = (kind.to_string(), short.to_string());
        f.where_text = place.to_string();
        f
    };
    let page = drawn_with(
        vec![
            bare("a", Some(v1::Change::Changed), "", "", "~/a"),
            bare("b", Some(v1::Change::New), "Git hook", "", "~/b"),
            bare("c", None, "", "", "~/c"),
            bare("d", None, "", "Short words", ""),
            bare("e", None, "Startup item", "", "~/e"),
        ],
        Vec::new(),
    );
    let lines: Vec<String> = (page.split("<span class=\"fk\">").skip(1))
        .map(|r| {
            let r = &r[..r.find("<span class=\"fc\">").unwrap()];
            let (mut text, mut tag) = (String::new(), false);
            for c in r.chars() {
                match c {
                    '<' => tag = true,
                    '>' => tag = false,
                    c if !tag => text.push(c),
                    _ => {}
                }
            }
            text.trim().to_string()
        })
        .collect();
    assert_eq!(
        lines,
        [
            "Changed ~/a",
            "Git hook · added ~/b",
            "~/c",
            "Short words component:machine:mac/dev/x/npm/left-pad",
            "Startup item ~/e"
        ],
        "{page}"
    );
}

#[test]
fn a_place_from_the_mac_is_escaped_as_before_and_breaks_only_after_a_separator() {
    // The place a row names is a name from the Mac: its markup is text, and it is cut into parts
    // only after a slash, a hash, an at sign or a colon, never inside a part, however long the
    // part is, nor inside an entity. A part a browser could break inside is kept whole, and a
    // break is offered where a browser would not make one: after a slash before a mark, and
    // after a hash, an at sign or a colon.
    let long = "a".repeat(120);
    let mut f = package("f1", "dev/x");
    f.package_text = None;
    f.where_text = format!("~/dev/<b>&\"q'/{long}#key@scope:x");
    let page = drawn_with(vec![f], Vec::new());
    let place = format!(
        "<span class=\"fw\"><bdi class=\"src\">~/dev/<wbr><span class=\"sg\">&lt;b&gt;&amp;&quot;q&#39;/</span>{long}#<wbr>key@<wbr>scope:<wbr>x</bdi></span>"
    );
    assert!(page.contains(&place), "{page}");
}

#[test]
fn without_the_script_each_tab_shows_its_findings_by_the_classes_of_its_rows_and_heads() {
    // The tabs are links within the page and the stylesheet shows what the one in the address
    // holds: Open the open rows and their heads, Answered the answered, All every row. So every
    // open row and head is marked open and every answered one answered.
    let mut answered = package("b", "dev/two");
    answered.finding.as_mut().unwrap().state = v1::FindingState::Seen as i32;
    answered.answer = Some(v1::Answer {
        given: v1::AnswerKind::Seen as i32,
        in_force: true,
        ..Default::default()
    });
    let mut look = package("c", "dev/three");
    look.finding.as_mut().unwrap().urgent = false;
    let page = drawn_with(vec![package("a", "dev/one"), look, answered], Vec::new());
    for (anchor, open) in [("a", true), ("c", true), ("answered-b", false)] {
        let at = page.find(&format!(" id=\"{anchor}\"")).unwrap();
        let row = &page[page[..at].rfind("<details").unwrap()..at];
        assert_eq!(row.contains(" open"), open, "{row}");
        assert_eq!(row.contains(" answered"), !open, "{row}");
    }
    for head in [
        "<p class=\"fg open now\"><span>Needs you now</span>",
        "<p class=\"fg open\"><span>To look at</span>",
        "<p class=\"fg answered\"><span>Answered</span>",
    ] {
        assert!(page.contains(head), "{head}: {page}");
    }
    let style = view::head("");
    for rule in [
        ":is(.fr, .empty, .more, .fg):not(.open) { display: none; }",
        ".findings:has(#answered:target) :is(.fr, .empty, .more, .fg):not(.answered) { display: none; }",
    ] {
        assert!(style.contains(rule), "{rule}");
    }
}

#[test]
fn a_row_of_a_gone_project_shows_a_deleted_tag_with_its_label_and_keeps_counts_unchanged() {
    let file_finding =
        |id: &str, project: &str, why: Option<v1::NoLongerFound>| v1::ListedFinding {
            finding: Some(v1::FindingRef {
                id: id.to_string(),
                rule: Some("autorun.package-install".to_string()),
                about_text: format!("file:machine:mac/{project}/package.json#/scripts/postinstall"),
                state: v1::FindingState::Open as i32,
                severity: Some(v1::Level::High as i32),
                urgent: false,
                ..Default::default()
            }),
            kind_title: "Package install script or hook".to_string(),
            where_text: format!("~/{project}/package.json#/scripts/postinstall"),
            project_text: Some(format!("checkout:machine:mac/{project}")),
            no_longer_found: why.map(|w| w as i32),
            first_seen_at: 1,
            last_seen_at: 1,
            ..Default::default()
        };
    let gone_file = file_finding("f-gone", "dev/old", Some(v1::NoLongerFound::ProjectGone));
    let present_file = file_finding("f-here", "dev/keep", None);
    let other_why_file = file_finding("f-other", "dev/keep", Some(v1::NoLongerFound::NotDeclared));

    // A folded git-hook group whose project is gone puts the deleted tag once after the folder
    // and keeps only "Seen changed in the same check" on the quiet line under it.
    let hook = |id: &str, name: &str| v1::ListedFinding {
        finding: Some(v1::FindingRef {
            id: id.to_string(),
            rule: Some("watched.git-hook".to_string()),
            about_text: format!("file:machine:mac/dev/old/.git/hooks/{name}"),
            state: v1::FindingState::Open as i32,
            severity: Some(v1::Level::Medium as i32),
            ..Default::default()
        }),
        kind_title: "Git hook".to_string(),
        where_text: format!("~/dev/old/.git/hooks/{name}"),
        group: Some("ggone".to_string()),
        folder_text: Some("~/dev/old".to_string()),
        project_text: Some("checkout:machine:mac/dev/old".to_string()),
        no_longer_found: Some(v1::NoLongerFound::ProjectGone as i32),
        first_seen_at: 1,
        last_seen_at: 1,
        ..Default::default()
    };

    // A folded package row with one gone project and one present project does not carry the
    // deleted tag; a folded package row where both projects are gone does.
    let mut mixed_a = package("p-mix-a", "dev/old");
    mixed_a.no_longer_found = Some(v1::NoLongerFound::ProjectGone as i32);
    let mixed_b = package("p-mix-b", "dev/keep");

    let mut both_a = package("p-both-a", "dev/old-1");
    both_a.finding.as_mut().unwrap().about_text =
        "component:machine:mac/dev/old-1/npm/other-pkg".to_string();
    both_a.package_text = Some("other-pkg".to_string());
    both_a.no_longer_found = Some(v1::NoLongerFound::ProjectGone as i32);
    let mut both_b = package("p-both-b", "dev/old-2");
    both_b.finding.as_mut().unwrap().about_text =
        "component:machine:mac/dev/old-2/npm/other-pkg".to_string();
    both_b.package_text = Some("other-pkg".to_string());
    both_b.no_longer_found = Some(v1::NoLongerFound::ProjectGone as i32);

    let page = drawn_with(
        vec![
            gone_file,
            present_file,
            other_why_file,
            hook("h1", "pre-commit"),
            hook("h2", "post-checkout"),
            mixed_a,
            mixed_b,
            both_a,
            both_b,
        ],
        Vec::new(),
    );

    let row_of = |anchor: &str| -> &str {
        let at = page
            .find(&format!(" id=\"{anchor}\""))
            .unwrap_or_else(|| panic!("no row {anchor} in {page}"));
        let start = page[..at].rfind("<details").unwrap();
        let end = page[at..].find("</details>").unwrap() + at;
        &page[start..end]
    };

    let tag = format!(
        " <span class=\"fgone\" title=\"{PROJECT_GONE_LABEL}\" aria-label=\"{PROJECT_GONE_LABEL}\">{GLYPH_FOLDER_GONE}deleted</span>"
    );
    assert!(
        !page.contains("Project no longer on this Mac"),
        "old prose left in page:\n{page}"
    );

    let gone_row = row_of("f-gone");
    assert!(
        gone_row.starts_with("<details class=\"fr open gone\""),
        "{gone_row}"
    );
    assert!(
        gone_row.contains(&format!("</span>{tag}</span><span class=\"fc\">")),
        "{gone_row}"
    );
    assert!(!gone_row.contains("<span class=\"fl\">"), "{gone_row}");

    let hook_row = row_of("h1");
    assert!(
        hook_row.starts_with("<details class=\"fr open gone\""),
        "{hook_row}"
    );
    assert_eq!(hook_row.matches(&tag).count(), 1, "{hook_row}");
    assert!(
        hook_row.contains(&format!(
            "</span>{tag}<span class=\"fl\"><span>Seen changed in the same check</span></span></span>"
        )),
        "{hook_row}"
    );

    for anchor in ["f-here", "f-other", "p-mix-a"] {
        let r = row_of(anchor);
        assert!(!r.contains(" gone\""), "{anchor}: {r}");
        assert!(!r.contains("fgone"), "{anchor}: {r}");
        assert!(!r.contains(GLYPH_FOLDER_GONE), "{anchor}: {r}");
    }

    let both_row = row_of("p-both-a");
    assert!(
        both_row.starts_with("<details class=\"fr open urgent gone\""),
        "{both_row}"
    );
    assert_eq!(both_row.matches(&tag).count(), 1, "{both_row}");
    assert!(!both_row.contains("<span class=\"fl\">"), "{both_row}");

    // All 9 open findings are still counted in the Open tab.
    assert!(page.contains("Open <span class=\"tn\">9</span>"), "{page}");
}

#[test]
fn an_item_set_to_start_by_itself_is_drawn_with_its_path_and_the_app_that_added_it_escaped() {
    let process = |path: &str| {
        Some(v1::Process {
            executable_text: path.into(),
            ..Default::default()
        })
    };
    let event = v1::Event {
        body: Some(v1::event::Body::FileEvent(v1::FileEvent {
            action: v1::FileAction::BtmLaunchItemAdd as i32,
            path_text: "/Applications/Invented<b>.app".into(),
            instigator: process("/invented/daemon"),
            launch_item: Some(v1::LaunchItem {
                r#type: v1::LaunchItemType::App as i32,
                instigator: process("/invented/service"),
                app: process("/invented/app<b>"),
                ..Default::default()
            }),
            ..Default::default()
        })),
    };
    let facts = super::event_facts(&event, 1_791_000_060);
    let drawn = |text: &str| facts.iter().any(|(_, v)| v.contains(text));
    assert!(drawn("/Applications/Invented&lt;b&gt;.app"), "{facts:?}");
    assert!(drawn("/invented/app&lt;b&gt;"), "{facts:?}");
    assert!(!drawn("/invented/daemon"), "{facts:?}");
    assert!(!drawn("/invented/service"), "{facts:?}");
}

#[test]
fn rare_file_event_actions_draw_their_own_words_and_escaped_attribute() {
    let now = 1_791_000_060;
    let del_ev = v1::Event {
        body: Some(v1::event::Body::FileEvent(v1::FileEvent {
            happened_at: Some(now - 60),
            happened_nanos: Some(0),
            action: v1::FileAction::Deleteextattr as i32,
            path_text: "/Users/example/Downloads/tool.dmg".into(),
            source_text: None,
            attribute_text: Some("com.apple.quarantine<b>".into()),
            instigator: Some(v1::Process {
                executable_text: "/usr/bin/xattr".into(),
                ..Default::default()
            }),
            ..Default::default()
        })),
    };
    let facts = super::event_facts(&del_ev, now);
    assert!(
        facts
            .iter()
            .any(|(k, v)| *k == "Done" && v == "extended attribute removed"),
        "{facts:?}"
    );
    assert!(
        facts
            .iter()
            .any(|(k, v)| *k == "Attribute" && v.contains("com.apple.quarantine&lt;b&gt;")),
        "{facts:?}"
    );

    let gk_ev = v1::Event {
        body: Some(v1::event::Body::FileEvent(v1::FileEvent {
            happened_at: Some(now - 60),
            happened_nanos: Some(0),
            action: v1::FileAction::GatekeeperUserOverride as i32,
            path_text: "/Applications/Invented.app".into(),
            source_text: None,
            attribute_text: None,
            instigator: Some(v1::Process {
                executable_text: "/usr/sbin/spctl".into(),
                ..Default::default()
            }),
            ..Default::default()
        })),
    };
    let facts = super::event_facts(&gk_ev, now);
    assert!(
        facts
            .iter()
            .any(|(k, v)| *k == "Done" && v == "Gatekeeper override"),
        "{facts:?}"
    );
    assert!(!facts.iter().any(|(k, _)| *k == "Attribute"), "{facts:?}");
}

#[test]
fn a_sign_in_over_ssh_is_drawn_with_the_account_and_the_address_escaped() {
    let event = v1::Event {
        body: Some(v1::event::Body::SshSignIn(v1::SshSignIn {
            account_text: Some("invented<b>".into()),
            source_address_text: Some("192.0.2.10".into()),
            ..Default::default()
        })),
    };
    let facts = super::event_facts(&event, 1_791_000_060);
    let drawn = |text: &str| facts.iter().any(|(_, v)| v.contains(text));
    assert!(
        drawn("invented&lt;b&gt;") && drawn("192.0.2.10"),
        "{facts:?}"
    );
}
