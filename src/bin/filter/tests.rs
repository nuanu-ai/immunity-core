//! Promises of the connections' pipe: their order in the log, what is told of their writer and what
//! is told as lost. The lines are invented.

use super::super::tests::{BOUND, START, Shared, TIME, started, whole};
use super::super::{HOLD, run};
use super::*;
use std::io::Write;

/// `GIVE_UP` of `tests/common/mod.rs`, which the filter's own binary does not hold.
const GIVE_UP: Duration = Duration::from_secs(300);

/// A connection as its writer gives one, numbered `seq`, at `time`, with `more` in it.
fn connection(seq: u64, time: &str, more: &str) -> String {
    format!(
        r#"{{"schema_version":1,"seq_num":{seq},"time":"{time}","event":{{"connection":{{"pid":402,"pid_version":9002,"direction":"out","protocol":6,"remote_address":"198.51.100.7","remote_port":443{more}}}}}}}"#
    )
}

/// The marker without its time.
fn came(attached: bool) -> String {
    format!(r#""attached":{attached}}}}}}}"#)
}

/// A run of the filter in a thread, its sensor a pipe the test writes and its connections'
/// a FIFO in a folder of its own.
struct Running {
    dir: std::path::PathBuf,
    sensor: Option<std::io::PipeWriter>,
    output: Shared,
    connections: &'static Connections,
    run: Option<std::thread::JoinHandle<bool>>,
}

impl Running {
    fn new(name: &str, hold: Duration) -> Running {
        let dir = std::env::temp_dir().join(format!("filter-{name}-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let fifo = dir.join("connections.fifo");
        let made = std::process::Command::new("/usr/bin/mkfifo")
            .arg(&fifo)
            .status();
        assert!(made.unwrap().success());
        let connections: &'static Connections = Box::leak(Box::new(Connections::new(hold)));
        std::thread::spawn(move || connections.listen(&fifo));
        let (input, sensor) = std::io::pipe().unwrap();
        let output = Shared::default();
        let mut sink = output.clone();
        let run = std::thread::spawn(move || {
            let mut input = BufReader::new(input);
            run(&mut input, &mut sink, BOUND, || None, connections).is_ok()
        });
        Running {
            dir,
            sensor: Some(sensor),
            output,
            connections,
            run: Some(run),
        }
    }

    fn says(&mut self, line: &str) {
        writeln!(self.sensor.as_ref().unwrap(), "{line}").unwrap();
    }

    /// A writer that opens the pipe without waiting, as one has to.
    fn writer(&self) -> File {
        use std::os::unix::fs::OpenOptionsExt;
        let fifo = self.dir.join("connections.fifo");
        let begun = Instant::now();
        loop {
            let mut open = std::fs::OpenOptions::new();
            match open.write(true).custom_flags(libc::O_NONBLOCK).open(&fifo) {
                Ok(f) => return f,
                Err(e) => assert!(begun.elapsed() < GIVE_UP, "{e}"),
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Waits until `n` lines are held.
    fn holds(&self, n: usize) {
        let begun = Instant::now();
        while self.connections.held() != n {
            assert!(begun.elapsed() < GIVE_UP, "{n}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// The lines written, once there are `n`.
    fn wrote(&self, n: usize) -> Vec<String> {
        let begun = Instant::now();
        loop {
            let text = String::from_utf8(self.output.0.lock().unwrap().clone()).unwrap();
            let lines: Vec<String> = text.lines().map(str::to_string).collect();
            if lines.len() >= n {
                return lines;
            }
            assert!(begun.elapsed() < GIVE_UP, "{lines:?}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// The sensor ends, and with it the run: everything written.
    fn ended(mut self) -> Vec<String> {
        self.sensor = None;
        assert!(self.run.take().unwrap().join().unwrap());
        self.wrote(0)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn a_connection_is_written_after_the_starts_before_it_though_it_came_first() {
    // Both in one millisecond. A line of the same time does not let it go, one later does,
    // whatever that line is of, and one let go keeps the order it came in.
    let mut r = Running::new("order", HOLD);
    r.says(&started(1));
    r.wrote(1);
    let mut w = r.writer();
    let mine = connection(1, "2026-10-04T00:00:02.0005Z", "");
    let next = connection(2, "2026-10-04T00:00:02.0004Z", r#","local_port":50000"#);
    write!(w, "{mine}\n{next}\n").unwrap();
    r.holds(3);
    let at = |seq, time: &str| started(seq).replacen(TIME, time, 1);
    r.says(&at(2, "2026-10-04T00:00:02.000499Z"));
    r.says(&at(3, "2026-10-04T00:00:02.000500Z"));
    r.says(r#"{"schema_version":1,"time":"2026-10-04T00:00:02.000501Z","event":{"close":{}}}"#);
    let got = r.ended();
    assert!(got[1].ends_with(&came(true)), "{}", got[1]);
    assert!(got[2].contains(r#""seq_num":2,"global"#), "{}", got[2]);
    assert!(got[3].contains(r#""seq_num":3,"global"#), "{}", got[3]);
    assert_eq!(got[4..6], [mine, next]);
    assert!(got[6].contains("close"), "{}", got[6]);
}

#[test]
fn a_connection_at_a_whole_second_waits_for_every_start_of_that_time() {
    let connections = begun();
    let line = connection(1, "2026-10-04T00:00:10Z", "");
    connections.take(connection_line(line.as_bytes()));
    let mut out = Vec::new();
    connections.pass(instant("2026-10-04T00:00:10.000000Z").unwrap(), &mut out);
    assert!(out.is_empty());
    connections.pass(instant("2026-10-04T00:00:10.000001Z").unwrap(), &mut out);
    assert_eq!(out, (line + "\n").as_bytes());
}

#[test]
fn a_connection_held_so_long_is_written_with_the_next_line_and_never_while_the_sensor_is_silent() {
    // A sensor far behind passes its time too late. A silent one leaves the log not written
    // to, which is what tells that nothing is recorded.
    let hold = Duration::from_millis(200);
    let mut r = Running::new("hold", hold);
    r.says(&started(1));
    r.wrote(1);
    let mut w = r.writer();
    let line = connection(1, "2026-10-04T00:00:03Z", "");
    writeln!(w, "{line}").unwrap();
    r.holds(2);
    std::thread::sleep(2 * hold);
    assert_eq!(r.wrote(0).len(), 1);
    r.says(&started(2));
    let got = r.wrote(4);
    assert!(got[1].ends_with(&came(true)), "{}", got[1]);
    assert_eq!(got[2], line);
    assert!(got[3].contains(r#""seq_num":2,"global"#), "{}", got[3]);
}

#[test]
fn nothing_is_written_of_a_run_in_which_the_sensor_says_nothing() {
    // As an eslogger macOS refuses: the log not written to is what tells it.
    let r = Running::new("refused", HOLD);
    let mut w = r.writer();
    writeln!(w, "{}", connection(1, TIME, "")).unwrap();
    r.holds(2);
    assert!(r.ended().is_empty());
}

#[test]
fn that_a_writer_came_and_went_is_written_each_time_and_nothing_between_two_is_lost() {
    let mut r = Running::new("markers", HOLD);
    r.says(&started(1));
    r.wrote(1);
    for n in 0..3u64 {
        let mut w = r.writer();
        writeln!(w, "{}", connection(n, "2026-10-04T00:00:01Z", "")).unwrap();
        drop(w);
        r.holds(3);
        r.says(&started(2 + n));
        let from = 1 + 4 * n as usize;
        let got = r.wrote(from + 4);
        let got = &got[from..];
        let (at, said) = got[0].split_once(",\"attached\"").unwrap();
        let at = at.rsplit_once(':').unwrap().1.parse::<u64>().unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        assert!(now.as_secs() - at < 60, "{at}");
        assert_eq!(format!("\"attached\"{said}"), came(true));
        assert_eq!(got[1], connection(n, "2026-10-04T00:00:01Z", ""));
        assert!(got[2].ends_with(&came(false)), "{}", got[2]);
    }
}

#[test]
fn a_run_begins_with_the_writer_that_is_there_already() {
    let connections = Connections::new(HOLD);
    connections.attached(Some(7));
    let mut output = Vec::new();
    for _ in 0..2 {
        let line = format!("{START}\n");
        let mut input = BufReader::new(line.as_bytes());
        assert!(run(&mut input, &mut output, BOUND, || None, &connections).is_ok());
    }
    let text = String::from_utf8(output).unwrap();
    let there = r#"{"schema_version":1,"event":{"connections":{"at":7,"attached":true}}}"#;
    assert_eq!(text, format!("{there}\n{}\n", whole(START)).repeat(2));
}

/// A run begun by hand, its queue taken from without a pipe.
fn begun() -> Connections {
    let connections = Connections::new(HOLD);
    connections.begin();
    connections
}

/// What is held, let go by a line of the sensor's with a later time.
fn let_go(connections: &Connections) -> Vec<String> {
    let mut out = Vec::new();
    connections.pass("2026-10-04T00:00:09", &mut out);
    let text = String::from_utf8(out).unwrap();
    text.lines().map(str::to_string).collect()
}

/// What stands for connections lost here.
const LOST: &str = r#"{"schema_version":1,"event":{"connections_lost":{}}}"#;

#[test]
fn a_writer_that_comes_and_goes_without_end_holds_two_lines_and_the_next_connection_is_taken() {
    let connections = begun();
    // So often that these lines, were each still counted, would pass the bound of memory.
    for _ in 0..100_000 {
        connections.session(&b"not of the form\n"[..]).unwrap();
    }
    assert_eq!(connections.held(), 2);
    connections.attached(Some(7));
    let line = connection(1, TIME, "");
    connections.take(connection_line(line.as_bytes()));
    let there = r#"{"schema_version":1,"event":{"connections":{"at":7,"attached":true}}}"#;
    assert_eq!(let_go(&connections), [LOST, there, &line]);
}

#[test]
fn a_pipe_that_cannot_be_read_on_leaves_no_writer_told_as_there() {
    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::PermissionDenied.into())
        }
    }
    let connections = begun();
    let line = connection(1, TIME, "") + "\n";
    assert!(connections.session(line.as_bytes().chain(Broken)).is_err());
    let got = let_go(&connections);
    assert_eq!(got.len(), 3);
    assert!(got[2].ends_with(&came(false)), "{}", got[2]);
    // Nor does the next run begin with it.
    connections.end();
    connections.begin();
    assert_eq!(connections.held(), 0);
}

#[test]
fn a_connection_let_go_at_the_bound_of_memory_is_told_as_lost_though_it_was_the_last() {
    let connections = begun();
    let name = format!(r#","remote_name":"{}""#, "a".repeat(3_800));
    let line = connection(1, TIME, &name) + "\n";
    let more = line.repeat((17 << 20) / line.len());
    connections.session(more.as_bytes()).unwrap();
    let held = connections.held();
    let got = let_go(&connections);
    let bytes: usize = got.iter().map(String::len).sum();
    assert!(bytes < (16 << 20) + 8192, "{bytes}");
    assert_eq!(got.len(), held);
    assert_eq!(got[held - 2], LOST);
    assert!(got[held - 1].ends_with(&came(false)));
}

#[test]
fn the_room_of_connections_written_is_taken_again_and_no_more_than_that() {
    let connections = begun();
    let name = format!(r#","remote_name":"{}""#, "a".repeat(3_800));
    let many = |time, bytes: usize| {
        let line = connection(1, time, &name) + "\n";
        let lines = line.repeat(bytes / line.len());
        connections.lines(lines.as_bytes()).unwrap();
    };
    many("2026-10-04T00:00:01Z", 8 << 20);
    many("2026-10-04T00:00:05Z", 9 << 20);
    let mut out = Vec::new();
    connections.pass("2026-10-04T00:00:03", &mut out);
    assert!(out.len() > 7 << 20, "{}", out.len());
    many("2026-10-04T00:00:05Z", 17 << 20);
    let bytes: usize = let_go(&connections).iter().map(String::len).sum();
    let bound = 16 << 20;
    assert!((bound..bound + 8192).contains(&bytes), "{bytes}");
}

#[test]
fn what_is_held_when_the_run_ends_is_not_written() {
    // Written then, it would make the log of a sensor long silent look fresh.
    let mut r = Running::new("ends", HOLD);
    r.says(&started(1));
    r.wrote(1);
    let mut w = r.writer();
    writeln!(w, "{}", connection(1, TIME, "")).unwrap();
    r.holds(2);
    assert_eq!(r.ended().len(), 1);
}

#[test]
fn a_line_of_a_connection_too_long_or_not_of_the_form_is_told_as_lost_and_the_next_is_read() {
    let good = connection(
        9,
        "2026-10-04T00:00:01Z",
        r#","remote_name":"www.example.com""#,
    );
    let name = |n: usize| {
        let more = format!(r#","remote_name":"{}""#, "a".repeat(n));
        connection(1, TIME, &more)
    };
    let short = CONNECTION_LINE as usize - 1 - name(0).len();
    assert_eq!(
        connection_line(name(short).as_bytes()).unwrap().0.len(),
        4095
    );
    let of = |from: &str, to: &str| good.replacen(from, to, 1);
    for bad in [
        name(short + 1),
        name(20_000),
        "not json".into(),
        of(r#""schema_version":1"#, r#""schema_version":2"#),
        of(r#""seq_num":9"#, r#""seq_num":-9"#),
        of(r#""seq_num":9"#, r#""seq_num":9007199254740992"#),
        of("2026-10-04T00:00:01Z", "2026-10-04 00:00:01Z"),
        of("2026-10-04T00:00:01Z", "2026-10-04T00:00:01"),
        of("2026-10-04T00:00:01Z", "2026-10-04T00:00Z"),
        of(r#""pid":402"#, r#""pid":"402""#),
        of(r#""pid_version":9002,"#, ""),
        of("198.51.100.7", "www.example.com"),
        of(r#""remote_port":443"#, r#""remote_port":65536"#),
        of(
            r#""remote_name":"#,
            r#""local_address":"none","remote_name":"#,
        ),
        of(r#""direction":"out""#, r#""direction":"both""#),
        of(r#""event":{"#, r#""event":{"started":{},"#),
    ] {
        let mut r = Running::new("form", HOLD);
        r.says(&started(1));
        r.wrote(1);
        let mut w = r.writer();
        let (bad, good) = (format!("{bad}\n"), format!("{good}\n"));
        for part in bad.as_bytes().chunks(4096).chain([good.as_bytes()]) {
            while let Err(e) = w.write_all(part) {
                assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock);
            }
        }
        r.holds(3);
        r.says(&started(2));
        let got = r.wrote(5);
        assert_eq!(got[2..4], [LOST, good.trim_end()], "{bad}");
    }
    // What the form does not name is not written on.
    let more = of(r#""pid":402"#, r#""invented":"x","pid":402"#);
    assert_eq!(connection_line(more.as_bytes()).unwrap().0, good.as_bytes());
    let begun =
        r#"{"schema_version":1,"seq_num":0,"time":"2026-10-04T00:00:01Z","event":{"started":{}}}"#;
    assert_eq!(
        connection_line(begun.as_bytes()).unwrap().0,
        begun.as_bytes()
    );
}
