use super::*;
use std::collections::BTreeMap;

/// The counts of pairs not judged of an answer, by why, each reason given once.
fn undecided(a: &v1::Matches) -> BTreeMap<v1::NotJudgedReason, u64> {
    let e = a.evaluated.as_ref().unwrap();
    let by: BTreeMap<_, _> = (e.not_judged_by_reason.iter())
        .map(|n| (n.reason(), n.count))
        .collect();
    assert_eq!(by.len(), e.not_judged_by_reason.len());
    by
}

#[test]
fn pairs_not_judged_are_each_given_once_over_pages_and_a_poll_with_no_match_moves_past_them() {
    // The first page of a place carries every one after it, the next none, and what came since is
    // given by the next poll, also one with no match, and never again: the pages add up to what one
    // call from the first place gives.
    let (dir, root) = installed_root("not-judged-pages");
    let store = dir.join("store.db");
    // A start whose parent the log does not tell: a shipped rule cannot judge it.
    let orphan = |seq| dd(seq, "old");
    let quiet = |seq| git(seq, "old");
    let mut text = orphan(1) + &orphan(2) + &orphan(3);
    log_file(&root, NAME, &text, 200);
    core_reads(&store, &root);
    let first = asked(&dir, &root, None, 1, NOW);
    let of_three = undecided(&first);
    assert!(first.more && !of_three.is_empty(), "{of_three:?}");
    let mut after = first.continue_after;
    for _ in 0..2 {
        let next = asked(&dir, &root, after.as_deref(), 1, NOW);
        assert_eq!(next.matches.len(), 1);
        assert_eq!(undecided(&next), BTreeMap::new());
        after = next.continue_after;
    }
    text += &quiet(4);
    log_file(&root, NAME, &text, 100);
    core_reads(&store, &root);
    let polled = asked(&dir, &root, after.as_deref(), LIMIT, NOW);
    let since = undecided(&polled);
    assert!(
        polled.matches.is_empty() && !since.is_empty(),
        "{polled:#?}"
    );
    let again = asked(&dir, &root, polled.continue_after.as_deref(), LIMIT, NOW);
    assert_eq!(undecided(&again), BTreeMap::new());
    let mut sum = of_three;
    for (why, n) in since {
        *sum.entry(why).or_insert(0) += n;
    }
    assert_eq!(undecided(&asked(&dir, &root, None, LIMIT, NOW)), sum);
}

#[test]
fn a_store_brought_from_format_17_gives_the_pairs_it_held_and_adds_the_next_ones_to_them() {
    let (dir, root) = installed_root("not-judged-migrated");
    let store = dir.join("store.db");
    store::tests::migration::store_17_at(&store);
    let parent = v1::NotJudgedReason::ParentNotKnown;
    let first = asked(&dir, &root, None, LIMIT, NOW);
    assert_eq!(undecided(&first), [(parent, 16)].into());
    assert_eq!(first.matches.len(), 2);
    // What a store that held nothing counts of the same line.
    log_file(&root, NAME, &dd(1, "old"), 100);
    let other = dir.join("other/store.db");
    std::fs::create_dir_all(other.parent().unwrap()).unwrap();
    core_reads(&other, &root);
    let alone = undecided(&read(&args(&other, &root, None, LIMIT), NOW).ok().unwrap());
    assert!(alone[&parent] > 0);
    // The files the sample names are not in this log, so they leave with their matches, and what
    // was counted of them stays.
    core_reads(&store, &root);
    let next = asked(&dir, &root, first.continue_after.as_deref(), LIMIT, NOW);
    assert_eq!(undecided(&next), alone);
    let all = asked(&dir, &root, None, LIMIT, NOW);
    assert_eq!(undecided(&all)[&parent], 16 + alone[&parent]);
}
