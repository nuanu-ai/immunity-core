//! Promises of the filter's line `{"let_go":true}`, which it writes when the log has fallen
//! behind and it begins letting lines go: the reader counts a loss of unknown size for program
//! starts and for file events, and still counts by kind the jumps it can see.

use super::*;

const NOW: i64 = 1_791_090_000;
const LET_GO: &str = "{\"let_go\":true}\n";
const RUN: &str = "exec-20261004T000013-20261004T000000.jsonl";

fn start(seq: u64) -> String {
    exec(seq, OBJECT) + "\n"
}

fn create(seq: u64) -> String {
    created(seq, "/Users/example/doc.txt") + "\n"
}

fn override_line(seq: u64) -> String {
    format!(
        r#"{{"schema_version":1,"seq_num":{seq},"time":"2026-10-04T00:00:05.000005Z","process":{{"executable":{{"path":"/usr/sbin/spctl"}}}},"event":{{"gatekeeper_user_override":{{"file":"/Applications/Invented.app"}}}}}}"#
    ) + "\n"
}

/// The tallies a full check counts over `files`, each written in its order.
fn counted(tag: &str, files: &[(&str, String)]) -> (Tally, FileTally) {
    let root = installed(tag);
    for (k, (name, text)) in files.iter().enumerate() {
        write_at(&root, name, text, NOW - 300 + k as i64);
    }
    let dir = crate::common::Scratch::new(&format!("{tag}-store"));
    let mut conn = crate::store::open_or_make(&dir.join("store.db")).unwrap();
    conn.execute_batch(
        "INSERT INTO meta (key, value) VALUES ('machine', 'machine:mac'), ('machine_name', 'mac')",
    )
    .unwrap();
    reading(&mut conn, &root, NOW);
    let l = level(&conn, NOW).unwrap().unwrap();
    (l.last_day, l.files.last_day)
}

#[test]
fn only_the_filter_s_let_go_line_itself_is_taken_for_it() {
    assert_eq!(line(LET_GO.trim_end().as_bytes()), Ok(Line::LetGo));
    // A line that only resembles it is a message without its fields, as one that only resembles
    // the unreadable marker is.
    for resembling in [
        br#"{"let_go":false}"#.as_slice(),
        br#"{"let_go":"true"}"#,
        br#"{"let_go":1}"#,
        br#"{"let_go":true,"note":1}"#,
        br#"{"let_go":true,"let_go":true}"#,
        br#"{"let_go":true,"event":null}"#,
    ] {
        let err = line(resembling).unwrap_err();
        assert!(err.contains("schema_version"), "{err}");
    }
    // Beside the unreadable marker's key it is that marker, and beside a message it is the
    // message.
    assert_eq!(
        line(br#"{"let_go":true,"unreadable":true}"#),
        Ok(Line::Marker)
    );
    assert!(matches!(
        line(
            format!("{{\"let_go\":true,{}", &start(3)[1..])
                .trim_end()
                .as_bytes()
        ),
        Ok(Line::Exec { seq: 3, .. })
    ));
}

#[test]
fn a_let_go_line_is_one_loss_of_unknown_size_for_each_and_the_numbers_held_still_count_the_jumps_by_kind()
 {
    // Program starts 1 and 5 and files created 1 and 4 are written around the filter's line:
    // three starts and two files lost by their numbers, and one loss of unknown size for each.
    let log = start(1) + &create(1) + LET_GO + &start(5) + &create(4);
    let (t, f) = counted("let-go-keeps", &[(RUN, log)]);
    assert_eq!(
        (t.starts, t.lost, t.unknown_gaps, t.unreadable),
        (2, 3, 1, 0)
    );
    assert_eq!(
        (f.files, f.lost, f.unknown_gaps, f.unreadable),
        (2, 2, 1, 0)
    );
}

#[test]
fn events_of_a_kind_let_go_before_the_first_of_that_kind_written_are_a_loss_of_unknown_size() {
    // An old program start begins the letting go; the overrides numbered 1 to 99 are let go and
    // the hundredth is the first of its kind written. Its number is that kind's first, so no jump
    // shows them: only the filter's line does.
    let log = start(1) + LET_GO + &override_line(100);
    let (t, f) = counted("let-go-first-of-kind", &[(RUN, log)]);
    assert_eq!((t.starts, t.lost, t.unknown_gaps), (1, 0, 1));
    assert_eq!((f.files, f.lost, f.unknown_gaps), (1, 0, 1));
}

#[test]
fn file_events_let_go_in_a_log_where_only_program_starts_are_written_are_a_loss_of_unknown_size() {
    // The filter writes only program starts, lets file events go among them, and ends its run;
    // the next run holds program starts only. No number of a file event was ever held, so the new
    // run gives file events no loss: the filter's line does.
    let next = "exec-20261004T000113-20261004T000000.jsonl";
    let (t, f) = counted(
        "let-go-starts-only",
        &[
            (RUN, start(1) + LET_GO + &start(101)),
            (next, start(1) + &start(2)),
        ],
    );
    assert_eq!((t.starts, t.lost, t.unknown_gaps), (4, 99, 2));
    assert_eq!((f.files, f.lost, f.unknown_gaps), (0, 0, 1));
}

#[test]
fn lines_let_go_after_the_last_line_a_run_wrote_are_covered_by_the_let_go_line_before_them() {
    // Nothing follows the filter's line: no later line and no later run makes a jump, and the
    // line alone stands for what was let go.
    let (t, f) = counted(
        "let-go-at-the-end",
        &[(RUN, start(1) + &start(2) + &create(1) + LET_GO)],
    );
    assert_eq!((t.starts, t.lost, t.unknown_gaps), (2, 0, 1));
    assert_eq!((f.files, f.lost, f.unknown_gaps), (1, 0, 1));
}
