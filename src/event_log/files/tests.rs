//! Promises of the walk over a log file's lines (`walk_file`) that its readers' own tests do not
//! reach: where a bound ends it and what the caller is handed when it stops it.

use super::*;
use crate::common::Scratch;
use std::ops::ControlFlow;

const F1: &str = "exec-20261004T010013-20261004T010013.jsonl";
const F2: &str = "exec-20261004T010013-20261004T020000.jsonl";

/// Writes `bytes` as the log file `name` in `dir`, last written at `at` seconds.
fn write(dir: &Path, name: &str, bytes: &[u8], at: u64) {
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(at);
    let file = std::fs::File::options().write(true).open(&path).unwrap();
    file.set_modified(t).unwrap();
}

/// The lines a walk of `log[0]` hands its caller, each its place and its bytes, and how it ended,
/// the caller stopping it at the line at `stop`.
fn walked(
    log: &[LogFile],
    upto: Option<u64>,
    stop: Option<u64>,
) -> (Vec<(u64, String)>, Ended<'_, u64>) {
    let mut seen = Vec::new();
    let len = || Ok(log[0].handle()?.metadata()?.len());
    let ended = walk_file(log, 0, 0, upto, len, |at, line| {
        let line = line.map_or("long".to_string(), |b| String::from_utf8_lossy(b).into());
        seen.push((at, line));
        match Some(at) == stop {
            true => ControlFlow::Break(at),
            false => ControlFlow::Continue(()),
        }
    })
    .unwrap();
    (seen, ended)
}

fn lines(seen: &[(u64, String)]) -> Vec<(u64, &str)> {
    seen.iter().map(|(at, l)| (*at, l.as_str())).collect()
}

#[test]
fn a_walk_with_a_bound_hands_no_line_that_reaches_past_it() {
    let dir = Scratch::new("walk-bound");
    write(&dir, F1, b"a\nbb\nccc\n", 100);
    let (log, _) = list(&dir).unwrap();
    // The bound falls within the second line, which begins at 2 and ends at 5.
    let (seen, ended) = walked(&log, Some(4), None);
    assert_eq!(lines(&seen), [(0, "a")]);
    assert!(matches!(ended, Ended::Bound(2)));
    let (seen, ended) = walked(&log, Some(5), None);
    assert_eq!(lines(&seen), [(0, "a"), (2, "bb")]);
    assert!(matches!(ended, Ended::Bound(5)));
}

#[test]
fn a_walk_its_caller_stops_hands_no_line_after_and_ends_with_what_the_caller_said() {
    let dir = Scratch::new("walk-stopped");
    write(&dir, F1, b"a\nbb\nccc\n", 100);
    let (log, _) = list(&dir).unwrap();
    let (seen, ended) = walked(&log, None, Some(2));
    assert_eq!(lines(&seen), [(0, "a"), (2, "bb")]);
    assert!(matches!(ended, Ended::Stopped(2)));
    // Stopped at the line joined across two files of a run, it ends stopped, not joined.
    write(&dir, F1, b"a\nb", 100);
    write(&dir, F2, b"b\nc\n", 200);
    let (log, _) = list(&dir).unwrap();
    let (seen, ended) = walked(&log, None, Some(2));
    assert_eq!(lines(&seen), [(0, "a"), (2, "bb")]);
    assert!(matches!(ended, Ended::Stopped(2)));
    let (_, ended) = walked(&log, None, None);
    let Ended::Joined {
        at, next, joined, ..
    } = ended
    else {
        panic!("the cut line is joined");
    };
    assert_eq!((at, next.name.as_str()), (2, F2));
    assert!(matches!(joined, Joined::Line { head: 1, tail: 2 }));
}
