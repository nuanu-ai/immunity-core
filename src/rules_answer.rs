//! The answer of `immunity rules` as the message `Rules` (`contract/immunity/v1/rules.proto`),
//! with the catalogue of the core's own rules and of every cause of what is not covered. Both
//! `immunity rules` and the pages build their answer here.

use crate::{contract, events, findings, sigma, status, store};

/// The answer of `immunity rules` from the event level as a store's read left it, and whether
/// anyone reads its log (`matches::log_read`): the pages are drawn from it too.
pub fn rules_answer(
    level: Option<&events::Level>,
    log_read: bool,
    store_id: Option<String>,
    store_exists: bool,
    now: i64,
) -> contract::v1::Rules {
    let mut m =
        sigma::Rules::shipped().message(level.map(|l| (&l.matches_last_day, &l.matches_last_week)));
    m.format = 1;
    m.answered_at = now;
    m.store_id = store_id;
    m.now = Some(status::rules_now(level, log_read));
    m.matches_last_week = level.map(|l| l.matches_last_week.values().sum::<i64>().max(0) as u64);
    if level.is_none() {
        let reason = if store_exists {
            "events have not been looked for yet; the next check does"
        } else {
            store::NO_STORE_REASON
        };
        m.not_computed.push(contract::v1::NotComputed {
            section: "matches".to_string(),
            reason: reason.to_string(),
        });
    }
    // Every rule of the core's own and every cause of what is not covered, with its words, for an
    // agent to learn what each can say.
    m.catalogue = Some(catalogue());
    m
}

/// Every rule, and every cause of what is not covered, with its wording, for an agent to learn
/// what each can say: the catalogue of `immunity rules`.
pub fn catalogue() -> crate::contract::v1::Catalogue {
    use crate::contract::{v1, value_of};
    // Only a set whose rules state levels raises findings; a rule of a set that states none is
    // counted and handed over, and raises nothing by itself.
    let (sets, silent): (Vec<&crate::sigma::Source>, Vec<&crate::sigma::Source>) =
        crate::sigma::SOURCES.iter().partition(|s| s.states_levels);
    let (starts, files) = findings::published_words(sets[0]);
    let meanings = |of_files: bool| -> Vec<v1::SetMeaning> {
        sets.iter()
            .map(|s| {
                let (starts, files) = findings::published_words(s);
                let words = if of_files { files } else { starts };
                v1::SetMeaning {
                    name: s.name.to_string(),
                    meaning: words.meaning.to_string(),
                }
            })
            .collect()
    };
    let strings = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    v1::Catalogue {
        rules: findings::rules()
            .iter()
            .map(|r| v1::CoreRule {
                id: r.id.to_string(),
                kind: r.kind.to_string(),
                technique: r.technique.map(str::to_string),
                severity: value_of::<v1::Level>(r.severity),
                confidence: value_of::<v1::Level>(r.confidence),
                urgent: findings::urgent(r.severity, Some(r.confidence)),
                finds: r.finds.to_string(),
                title: r.words.title.to_string(),
                meaning: r.words.meaning.to_string(),
                advice: r.words.advice.to_string(),
                short_title: r.words.short.to_string(),
            })
            .collect(),
        // Every finding of a published rule says the same words, but one about an item set to start
        // by itself (`findings::LAUNCH_ITEM_WORDS`) or a sign-in over SSH; the rule is in its own field.
        published_rules: Some(v1::PublishedWords {
            rule: sets
                .iter()
                .map(|s| format!("{}:<the rule's id>", s.name))
                .collect::<Vec<_>>()
                .join(" or "),
            kind: findings::PUBLISHED_KIND.to_string(),
            raised_by_sets: sets.iter().map(|s| s.name.to_string()).collect(),
            raised_by_levels: strings(&["high", "critical"]),
            sets_that_raise_nothing: silent
                .iter()
                .map(|s| v1::SilentSet {
                    name: s.name.to_string(),
                    set: s.set.to_string(),
                    why: "its rules state no level, so a match is counted and handed over and raises no finding by itself".to_string(),
                })
                .collect(),
            severity: "the rule's level".to_string(),
            confidence_by_status: [
                crate::sigma::Status::Stable,
                crate::sigma::Status::Test,
                crate::sigma::Status::Experimental,
            ]
            .into_iter()
            .map(|s| v1::StatusConfidence {
                status: s.as_str().to_string(),
                confidence: value_of::<v1::Level>(s.confidence()),
            })
            .collect(),
            finds: "event".to_string(),
            title: starts.title.to_string(),
            short_title: starts.short.to_string(),
            meaning_by_set: meanings(false),
            advice: starts.advice.to_string(),
            for_file_events: Some(v1::FileEventWords {
                kind: findings::PUBLISHED_FILE_KIND.to_string(),
                title: files.title.to_string(),
                short_title: files.short.to_string(),
                meaning_by_set: meanings(true),
                advice: files.advice.to_string(),
            }),
        }),
        // A suspicious verdict of the responder raises a finding of Immunity Core's own rule; its
        // levels are the verdict's, and what it is about stands beside these words.
        verdict_rule: Some(v1::VerdictWords {
            id: crate::verdict::RULE.to_string(),
            kind: crate::verdict::KIND.to_string(),
            severity: "the highest a verdict of the occurrence gave".to_string(),
            confidence: "the highest a verdict of the occurrence gave".to_string(),
            finds: "event".to_string(),
            title: crate::verdict::WORDS.title.to_string(),
            short_title: crate::verdict::WORDS.short.to_string(),
            meaning: crate::verdict::WORDS.meaning.to_string(),
            advice: crate::verdict::WORDS.advice.to_string(),
        }),
        not_covered: crate::covered::causes(),
        severities: strings(&findings::SEVERITIES),
        confidences: strings(&findings::CONFIDENCES),
    }
}
