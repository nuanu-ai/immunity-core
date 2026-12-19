//! The checkouts the store holds live on a machine, which the watcher watches by, a check
//! counts as looked into or not, and a reading tells a new worktree by.

use super::*;

/// One fact that `subject` is where it is, of `run`, live unless retracted.
fn placed(tx: &Transaction, subject: &str, predicate: &str, run: &str, live: bool) {
    put_entity(tx, subject).unwrap();
    put_entity(tx, "machine:mac").unwrap();
    let retracted = (!live).then_some(2);
    tx.execute(
        "INSERT INTO assertion (layer, subject, predicate, object, reader, scope, kind,
                                source_ref, basis, observed_at, run_id, retracted_at)
         VALUES (?1, ?2, ?3, 'machine:mac', ?4, 'machine:mac', ?5, 'x:1', 'observed', 1, ?6, ?7)",
        params![
            if live { "live" } else { "retracted" },
            subject,
            predicate,
            crate::checkouts::READER,
            crate::checkouts::KIND,
            run,
            retracted
        ],
    )
    .unwrap();
}

/// A machine whose id begins another's holds only its own checkouts, by every path its ids
/// spell, letters beyond ASCII and full paths included, and the checkouts of one run can be
/// left out.
#[test]
fn the_live_checkouts_of_a_machine_are_those_its_ids_name_and_no_other_machine_s() {
    let dir = crate::common::Scratch::new("store-live-checkouts");
    let mut conn = open_or_make(&dir.join("store.db")).unwrap();
    let tx = conn.transaction().unwrap();
    for (subject, predicate, run, live) in [
        ("checkout:machine:mac/dev/app", "located_on", "run-1", true),
        (
            "checkout:machine:mac/dev/café-ü/日本",
            "located_on",
            "run-1",
            true,
        ),
        (
            "checkout:machine:mac//Volumes/Work/x",
            "located_on",
            "run-2",
            true,
        ),
        (
            "checkout:machine:mac/dev/gone",
            "located_on",
            "run-1",
            false,
        ),
        ("checkout:machine:mac/dev/app", "part_of", "run-1", true),
        (
            "checkout:machine:mac2/dev/other",
            "located_on",
            "run-1",
            true,
        ),
        (
            "checkout:machine:mac0/dev/other",
            "located_on",
            "run-1",
            true,
        ),
        ("checkout:machine:ma/dev/other", "located_on", "run-1", true),
        ("checkout:machine:mac", "located_on", "run-1", true),
    ] {
        placed(&tx, subject, predicate, run, live);
    }
    let own = |not_of| -> Vec<String> {
        live_checkouts(&tx, "machine:mac", not_of)
            .unwrap()
            .into_iter()
            .collect()
    };
    assert_eq!(own(None), ["/Volumes/Work/x", "dev/app", "dev/café-ü/日本"]);
    assert_eq!(own(Some("run-2")), ["dev/app", "dev/café-ü/日本"]);
    assert_eq!(
        live_checkouts(&tx, "machine:mac2", None).unwrap(),
        BTreeSet::from(["dev/other".to_string()])
    );
    // The SQLite this build carries reads them by the range of ids, not every live fact.
    let plan: Vec<String> = tx
        .prepare(&format!("EXPLAIN QUERY PLAN {LIVE_CHECKOUTS}"))
        .unwrap()
        .query_map(params!["a/", "a0", None::<&str>], |r| r.get(3))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    let plan = plan.join("\n");
    assert!(plan.contains("assertion_subject"), "{plan}");
    assert!(!plan.contains("assertion_reading"), "{plan}");
}
