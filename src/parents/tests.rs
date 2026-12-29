//! The promises of the memory of processes, on invented lines of the collector's format: no false
//! join, the clean mark, the parent each way of starting gives, and the same parent from every
//! reader.

use super::*;
use crate::common::Scratch;
use crate::events;
use std::path::PathBuf;

mod fork;
mod order;

const T0: &str = "2026-10-04T00:00:01.000000Z";
const T1: &str = "2026-10-04T00:00:01.500000Z";
/// Two files of one run of the filter, and one of a later run.
const F1: &str = "exec-20261004T000000-20261004T000000.jsonl";
/// The file of the same run before `F1` (`Log::proven`).
const F0: &str = "exec-20261004T000000-20261003T230000.jsonl";
const F2: &str = "exec-20261004T000000-20261004T010000.jsonl";
const RUN2: &str = "exec-20261004T020000-20261004T020000.jsonl";

/// One program start as the collector's filter writes it, with who its processes are.
#[derive(Clone)]
struct S {
    seq: u64,
    pid: i64,
    version: i64,
    before: &'static str,
    before_version: i64,
    started: &'static str,
    image: &'static str,
    args: Vec<&'static str>,
    parent: Option<(i64, i64)>,
    responsible: Option<(i64, i64)>,
    ppid: i64,
}

/// Process `pid` runs `image` at pid version `version`, forked from zsh at the version before.
fn exec(seq: u64, pid: i64, version: i64, image: &'static str) -> S {
    S {
        seq,
        pid,
        version,
        before: "/bin/zsh",
        before_version: version - 1,
        started: T0,
        image,
        args: vec![image.rsplit('/').next().unwrap()],
        parent: None,
        responsible: None,
        ppid: 300,
    }
}

impl S {
    fn by(mut self, pid: i64, version: i64) -> S {
        (self.parent, self.ppid) = (Some((pid, version)), pid);
        self
    }
    fn responsible(mut self, pid: i64, version: i64) -> S {
        self.responsible = Some((pid, version));
        self
    }
    fn before(mut self, image: &'static str, version: i64) -> S {
        (self.before, self.before_version) = (image, version);
        self
    }
    fn args(mut self, args: &[&'static str]) -> S {
        self.args = args.to_vec();
        self
    }
    fn started(mut self, at: &'static str) -> S {
        self.started = at;
        self
    }
    /// The line, with no pid version of the program started.
    fn without_version(&self) -> String {
        let version = format!(r#""euid":501,"pidversion":{}}}"#, self.version);
        self.line().replace(&version, r#""euid":501}"#)
    }
    /// The line, without the key every start the filter writes holds, as an earlier filter wrote.
    fn without_key(&self) -> String {
        self.line()
            .replace(&format!(r#""global_seq_num":{},"#, self.seq), "")
    }
    fn line(&self) -> String {
        let args = serde_json::to_string(&self.args).unwrap();
        let token = |t: Option<(i64, i64)>| match t {
            Some((pid, version)) => format!(r#"{{"pid":{pid},"pidversion":{version}}}"#),
            None => "null".to_string(),
        };
        let parent = token(self.parent);
        let responsible = token(self.responsible);
        let (seq, pid, version, ppid) = (self.seq, self.pid, self.version, self.ppid);
        let (before, bv, st, image) = (self.before, self.before_version, self.started, self.image);
        format!(
            r#"{{"schema_version":1,"version":10,"seq_num":{seq},"global_seq_num":{seq},"time":"2026-10-04T00:00:02.000002Z","process":{{"executable":{{"path":"{before}"}},"audit_token":{{"pid":{pid},"pidversion":{bv},"euid":501}},"start_time":"{st}"}},"event":{{"exec":{{"args":{args},"cwd":{{"path":"/Users/example"}},"script":null,"target":{{"executable":{{"path":"{image}"}},"audit_token":{{"pid":{pid},"euid":501,"pidversion":{version}}},"start_time":"{st}","parent_audit_token":{parent},"responsible_audit_token":{responsible},"ppid":{ppid},"signing_id":"com.example.tool","team_id":null,"is_platform_binary":false,"codesigning_flags":570522304}}}}}}}}"#
        )
    }
}

/// The zsh every test's children come from: pid 401 at pid version 9401.
fn zsh(seq: u64) -> S {
    exec(seq, 401, 9401, "/bin/zsh").args(&["-zsh", "-l"])
}

/// An unrelated start at a low pid version, read before the starts a test is about. In a log that
/// is `proven`, their forks are known to lie after the oldest line kept.
fn earlier(seq: u64) -> S {
    exec(seq, 350, 9000, "/usr/bin/true")
}

/// An installed collector's log under a root of its own.
struct Log {
    _dir: Scratch,
    root: PathBuf,
}

impl Log {
    fn new(tag: &str) -> Log {
        let dir = Scratch::new(tag);
        let root = dir.join("root");
        std::fs::create_dir_all(root.join(events::LOG)).unwrap();
        let plist = root.join(events::PLIST);
        std::fs::create_dir_all(plist.parent().unwrap()).unwrap();
        std::fs::write(&plist, "<plist/>").unwrap();
        std::fs::write(
            plist.with_file_name("ai.nuanu.immunity.core.event-filter.plist"),
            "<plist/>",
        )
        .unwrap();
        Log { _dir: dir, root }
    }

    /// A log whose file before `F1` holds the image `earlier(1)` replaces, so that the two prove
    /// which versions were drawn after the oldest line kept.
    fn proven(tag: &str) -> Log {
        let log = Log::new(tag);
        log.add(F0, &lines(&[exec(0, 350, 8999, "/bin/zsh")]));
        log
    }

    fn dir(&self) -> PathBuf {
        self.root.join(events::LOG)
    }

    /// Writes `lines` at the end of `file`.
    fn add(&self, file: &str, lines: &[String]) {
        use std::io::Write;
        let mut f = (std::fs::OpenOptions::new().create(true).append(true))
            .open(self.dir().join(file))
            .unwrap();
        for l in lines {
            writeln!(f, "{l}").unwrap();
        }
    }

    /// Where the `n`th line of `file` begins.
    fn at(&self, file: &str, n: usize) -> LinePlace {
        let path = self.dir().join(file);
        let text = std::fs::read_to_string(&path).unwrap();
        let offset = text
            .split_inclusive('\n')
            .take(n)
            .map(str::len)
            .sum::<usize>();
        use std::os::unix::fs::MetadataExt;
        LinePlace {
            file: file.to_string(),
            inode: std::fs::metadata(&path).unwrap().ino(),
            offset: offset as u64,
        }
    }

    /// The parent of the start whose line begins at `at`, from a table built from nothing to the
    /// line.
    fn parent_at(&self, at: &LinePlace) -> Parent {
        read(&mut Table::default(), &self.dir(), at)
    }

    fn parent(&self, file: &str, n: usize) -> Parent {
        self.parent_at(&self.at(file, n))
    }

    fn responsible(&self, file: &str, n: usize) -> Option<Arc<str>> {
        read_resolved(&mut Table::default(), &self.dir(), &self.at(file, n)).responsible
    }

    /// Where every program start of the log begins, in the order of the log.
    fn lines(&self) -> Vec<LinePlace> {
        let (files, _) = events::list(&self.dir()).unwrap();
        let mut at = Vec::new();
        for f in files {
            let text = std::fs::read_to_string(self.dir().join(&f.name)).unwrap();
            let starts = (text.lines().enumerate()).filter(|(_, l)| keyed(l.as_bytes()));
            at.extend(starts.map(|(n, _)| self.at(&f.name, n)));
        }
        at
    }
}

/// The parent of the start whose line begins at `at`, read into `table` as the core's reading
/// reads a line (`events::read_file`, `read_from`): the table brought to the line's place, the
/// start resolved and read into it, and where the table stands then.
fn read(table: &mut Table, dir: &std::path::Path, at: &LinePlace) -> Parent {
    read_resolved(table, dir, at).parent
}

/// `read`, returning everything the table resolved for the line.
fn read_resolved(table: &mut Table, dir: &std::path::Path, at: &LinePlace) -> Resolved {
    let (files, _) = events::list(dir).unwrap();
    let k = files.iter().position(|f| f.name == at.file).unwrap();
    let mut state = crate::sequences::State::default();
    let mut walk = events::Walk::idle(&mut state);
    table.place(&files, k, at.offset, &mut walk).unwrap();
    let bytes = std::fs::read(dir.join(&at.file)).unwrap();
    let line = bytes[at.offset as usize..]
        .split(|b| *b == b'\n')
        .next()
        .unwrap();
    let Ok(events::Line::Exec { seq, start, .. }) = events::line(line) else {
        panic!("not a start: {at:?}");
    };
    let resolved = table.start(at.offset, line, seq, &start);
    table.reached(at.offset + line.len() as u64 + 1, files[k].len, None);
    resolved
}

fn lines(starts: &[S]) -> Vec<String> {
    starts.iter().map(S::line).collect()
}

fn program(p: &Parent) -> Option<&str> {
    p.program.as_deref()
}

/// Fork then exec, as a shell runs a program, and `posix_spawn`, which gives the same lines: the
/// parent's own start.
#[test]
fn a_start_forked_and_exec_d_is_given_its_parent_s_own_start() {
    let log = Log::new("parents-fork");
    let child = exec(2, 402, 9403, "/usr/bin/git").by(401, 9401);
    log.add(F1, &lines(&[zsh(1), child.before("/bin/zsh", 9402)]));
    let p = log.parent(F1, 1);
    assert_eq!(
        (p.found, program(&p), p.cause),
        (Found::OwnStart, Some("/bin/zsh"), None)
    );
}

/// An `exec` with no fork, as `env` replaces itself with the program: the parent is the
/// wrapper's parent, by its own start or, without it, by the image at fork, never the wrapper.
#[test]
fn an_exec_with_no_fork_names_the_wrapper_s_parent_and_never_the_wrapper() {
    let env = |seq| exec(seq, 402, 9403, "/usr/bin/env").by(401, 9401);
    let python = |seq| {
        exec(seq, 402, 9404, "/usr/bin/python3")
            .by(401, 9401)
            .before("/usr/bin/env", 9403)
    };
    let log = Log::new("parents-env");
    log.add(F1, &lines(&[earlier(1), zsh(2), env(3), python(4)]));
    let p = log.parent(F1, 3);
    assert_eq!((p.found, program(&p)), (Found::OwnStart, Some("/bin/zsh")));
    let without = Log::proven("parents-env-without");
    without.add(F1, &lines(&[earlier(1), env(2), python(3)]));
    let p = without.parent(F1, 2);
    assert_eq!(
        (p.found, program(&p), p.cause),
        (
            Found::ImageAtFork,
            Some("/bin/zsh"),
            Some(Cause::ParentStartNotInLog)
        )
    );
}

/// A chain of `exec`s: every link names the same parent, and without its start the image at fork
/// is carried along the chain from the first link.
#[test]
fn a_chain_of_execs_carries_the_image_at_fork_from_its_first_link() {
    let log = Log::proven("parents-chain");
    log.add(
        F1,
        &lines(&[
            earlier(1),
            exec(2, 402, 9403, "/usr/bin/env").by(401, 9401),
            exec(3, 402, 9404, "/usr/bin/nohup")
                .by(401, 9401)
                .before("/usr/bin/env", 9403),
            exec(4, 402, 9405, "/usr/bin/python3")
                .by(401, 9401)
                .before("/usr/bin/nohup", 9404),
        ]),
    );
    let p = log.parent(F1, 3);
    assert_eq!(
        (p.found, program(&p)),
        (Found::ImageAtFork, Some("/bin/zsh"))
    );
}

/// A child whose parent exited before its `exec` is given to launchd: its parent is launchd, not
/// the parent that died, whose image it still had.
#[test]
fn a_reparented_child_names_launchd_and_not_the_parent_that_died() {
    let log = Log::new("parents-orphan");
    let orphan = exec(2, 402, 9403, "/usr/bin/caffeinate").by(1, 1);
    log.add(F1, &lines(&[earlier(1), orphan.before("/bin/sh", 9402)]));
    let p = log.parent(F1, 1);
    assert_eq!(
        (p.found, program(&p), p.cause),
        (Found::Launchd, Some(LAUNCHD), Some(Cause::ParentIsLaunchd))
    );
}

/// A launch job: launchd forks, the child runs `xpcproxy`, which replaces itself with the program.
/// Both lines name launchd; `xpcproxy`, the image before the program, is not its parent.
#[test]
fn a_launch_job_through_xpcproxy_names_launchd() {
    let log = Log::new("parents-job");
    log.add(
        F1,
        &lines(&[
            earlier(1),
            exec(2, 500, 9501, "/usr/libexec/xpcproxy")
                .by(1, 1)
                .before(LAUNCHD, 9500),
            exec(3, 500, 9502, "/Users/example/bin/agent")
                .by(1, 1)
                .before("/usr/libexec/xpcproxy", 9501),
        ]),
    );
    for n in [1, 2] {
        let p = log.parent(F1, n);
        assert_eq!((p.found, program(&p)), (Found::Launchd, Some(LAUNCHD)));
    }
}

/// The same pid and version in another run of the filter, or after the numbering started again as
/// at a boot, may be another process: never joined, and the cause is the restart.
#[test]
fn the_same_token_from_another_run_or_boot_is_never_joined() {
    let child = |seq| exec(seq, 402, 9403, "/usr/bin/git").by(401, 9401);
    let run = Log::new("parents-run");
    run.add(F1, &lines(&[zsh(1)]));
    run.add(RUN2, &lines(&[child(2)]));
    let boot = Log::new("parents-boot");
    boot.add(F1, &lines(&[zsh(2), child(2)]));
    for p in [run.parent(RUN2, 0), boot.parent(F1, 1)] {
        assert_eq!(
            (p.found, p.program, p.cause),
            (Found::Nothing, None, Some(Cause::Restart))
        );
    }
}

/// An older version at the parent's pid, and a reused pid with another start time, are other
/// images: never joined.
#[test]
fn an_older_version_or_a_reused_pid_at_the_parent_s_pid_is_never_joined() {
    let child = exec(4, 402, 9430, "/usr/bin/git").by(401, 9401);
    // zsh at 9401 replaced itself with bash at 9410; the child names the old version.
    let older = Log::proven("parents-older");
    let bash = exec(3, 401, 9410, "/bin/bash").before("/bin/zsh", 9401);
    older.add(F1, &lines(&[earlier(1), zsh(2), bash, child.clone()]));
    // pid 401 ended and was given to another process, forked later.
    let reused = Log::proven("parents-reused");
    let other = exec(3, 401, 9412, "/bin/sh").started(T1);
    reused.add(F1, &lines(&[earlier(1), zsh(2), other, child]));
    for p in [older.parent(F1, 3), reused.parent(F1, 3)] {
        assert_eq!(
            (p.found, program(&p), p.cause),
            (
                Found::ImageAtFork,
                Some("/bin/zsh"),
                Some(Cause::ParentStartNotInLog)
            )
        );
    }
}

/// The image at fork belongs to one process: a pid reused by a process forked at another time
/// does not inherit the earlier process's.
#[test]
fn a_reused_pid_does_not_carry_the_image_at_fork_of_the_process_before() {
    let log = Log::proven("parents-reused-child");
    log.add(
        F1,
        &lines(&[
            earlier(1),
            exec(2, 402, 9403, "/usr/bin/env").before("/bin/zsh", 9402),
            exec(3, 402, 9420, "/usr/bin/python3")
                .by(410, 9405)
                .before("/bin/sh", 9419)
                .started(T1),
        ]),
    );
    let p = log.parent(F1, 2);
    assert_eq!(
        (p.found, program(&p)),
        (Found::ImageAtFork, Some("/bin/sh"))
    );
}

/// A line without the parent's token is never joined, whatever its parent pid.
#[test]
fn a_missing_token_is_never_joined() {
    let log = Log::new("parents-token");
    let mut child = exec(3, 402, 9403, "/usr/bin/git");
    child.ppid = 401;
    log.add(F1, &lines(&[earlier(1), zsh(2), child]));
    let p = log.parent(F1, 2);
    assert_eq!(
        (p.found, p.cause),
        (Found::Nothing, Some(Cause::CollectorDoesNotKeep))
    );
}

/// The parent is the process the token names, so launchd is decided by the token and not by
/// `ppid`: a token naming pid 1 is launchd with no `ppid` on the line, a `ppid` of 1 beside a
/// token naming another process is not launchd, and a `ppid` of 1 with no token is not found.
#[test]
fn launchd_is_the_parent_only_when_the_token_names_pid_1() {
    let log = Log::proven("parents-launchd-token");
    let orphan = exec(2, 402, 9403, "/usr/bin/caffeinate").by(1, 1);
    let named = S {
        ppid: 1,
        ..exec(3, 403, 9405, "/usr/bin/git").by(401, 9401)
    };
    let untokened = S {
        ppid: 1,
        ..exec(4, 404, 9407, "/usr/bin/git")
    };
    let orphan = orphan.line().replace(r#""ppid":1,"#, "");
    log.add(
        F1,
        &[earlier(1).line(), orphan, named.line(), untokened.line()],
    );
    let found = |n| {
        let p = log.parent(F1, n);
        (p.found, p.program.as_deref().map(str::to_string), p.cause)
    };
    let launchd = Some(LAUNCHD.to_string());
    let zsh = Some("/bin/zsh".to_string());
    assert_eq!(
        [found(1), found(2), found(3)],
        [
            (Found::Launchd, launchd, Some(Cause::ParentIsLaunchd)),
            (Found::ImageAtFork, zsh, Some(Cause::ParentStartNotInLog)),
            (Found::Nothing, None, Some(Cause::CollectorDoesNotKeep)),
        ]
    );
}

/// A line without the key the table reads by, as an earlier filter wrote, is not read into the
/// table, and its parent is not found, whatever its parent pid.
#[test]
fn a_line_an_earlier_filter_wrote_is_not_read_into_the_table() {
    let line = exec(2, 402, 9403, "/usr/bin/git").by(1, 1).without_key();
    let Ok(events::Line::Exec { seq, start, .. }) = events::line(line.as_bytes()) else {
        panic!("not a start");
    };
    let mut table = Table::default();
    let r = table.start(0, line.as_bytes(), seq, &start);
    assert_eq!(
        (r.parent.found, r.parent.cause, r.responsible),
        (Found::Nothing, Some(Cause::CollectorDoesNotKeep), None)
    );
    assert!(table == Table::default());
}

/// A parent's line read after the child's is not joined: the table holds only lines before. A
/// parent the token names at a version above the fork ran an `exec` after it, so the image at fork
/// is not its image either.
#[test]
fn a_parent_read_after_the_child_is_never_joined() {
    let log = Log::proven("parents-after");
    let child = exec(3, 402, 9406, "/usr/bin/git")
        .by(401, 9405)
        .before("/bin/zsh", 9402);
    let bash = exec(4, 401, 9405, "/bin/bash").before("/bin/zsh", 9401);
    log.add(F1, &lines(&[earlier(1), zsh(2), child, bash]));
    let p = log.parent(F1, 2);
    assert_eq!(
        (p.found, p.program, p.cause),
        (Found::Nothing, None, Some(Cause::Lost))
    );
}

/// The clean mark moves at a loss, a restart and a marker of the filter: a child forked before it
/// is given no image at fork, with the cause; forked after, it is.
#[test]
fn a_loss_a_restart_or_a_marker_after_the_fork_takes_the_image_at_fork_away() {
    // Forked at 9402; the line between is numbered so as to give each case.
    let child = |seq| {
        exec(seq, 402, 9420, "/usr/bin/git")
            .by(401, 9401)
            .before("/bin/zsh", 9402)
    };
    let case = |between: Vec<String>, child_seq| {
        let log = Log::new("parents-mark");
        let mut all = lines(&[exec(4, 350, 8999, "/bin/zsh"), earlier(5)]);
        all.extend(between);
        all.push(child(child_seq).line());
        log.add(F1, &all);
        let p = log.parent(F1, all.len() - 1);
        (p.found, p.cause)
    };
    let next = exec(6, 360, 9410, "/bin/ls").line();
    assert_eq!(
        case(vec![next], 7),
        (Found::ImageAtFork, Some(Cause::ParentStartNotInLog))
    );
    let lost = exec(7, 360, 9410, "/bin/ls").line();
    assert_eq!(case(vec![lost], 8), (Found::Nothing, Some(Cause::Lost)));
    let restart = exec(1, 360, 9410, "/bin/ls").line();
    assert_eq!(
        case(vec![restart], 2),
        (Found::Nothing, Some(Cause::Restart))
    );
    let marker = vec![
        r#"{"unreadable":true}"#.to_string(),
        exec(7, 360, 9410, "/bin/ls").line(),
    ];
    assert_eq!(case(marker, 8), (Found::Nothing, Some(Cause::Lost)));
}

/// A start that gives no pid version of its own cannot be ordered: no image at fork for the rest of
/// the segment, a later loss that is bounded again included, and the image the table held at its pid is never joined.
#[test]
fn a_start_without_its_pid_version_takes_the_image_at_fork_away() {
    let log = Log::new("parents-unversioned");
    let child = |seq, version| {
        exec(seq, 402, version, "/usr/bin/git")
            .by(401, 9401)
            .before("/bin/zsh", version - 1)
    };
    log.add(
        F1,
        &[
            earlier(1).line(),
            zsh(2).line(),
            exec(3, 401, 9405, "/bin/bash").without_version(),
            child(4, 9410).line(),
            exec(6, 360, 9412, "/bin/ls").line(),
            exec(7, 360, 9413, "/bin/cat")
                .before("/bin/ls", 9412)
                .line(),
            child(8, 9420).line(),
        ],
    );
    for n in [3, 6] {
        let p = log.parent(F1, n);
        assert_eq!(
            (p.found, p.cause),
            (Found::Nothing, Some(Cause::Lost)),
            "{n}"
        );
    }
}

/// The oldest file deleted, the oldest line kept moves: a child forked before it is given no
/// image at fork, where it was before.
#[test]
fn a_deleted_file_moves_the_clean_mark() {
    let log = Log::new("parents-deleted");
    log.add(F1, &lines(&[exec(0, 350, 8999, "/bin/zsh"), earlier(1)]));
    let child = exec(2, 402, 9403, "/usr/bin/git").by(401, 9401);
    log.add(F2, &lines(&[child.before("/bin/zsh", 9402)]));
    assert_eq!(log.parent(F2, 0).found, Found::ImageAtFork);
    std::fs::remove_file(log.dir().join(F1)).unwrap();
    let p = log.parent(F2, 0);
    assert_eq!(
        (p.found, p.cause),
        (Found::Nothing, Some(Cause::ParentStartNotInLog))
    );
}

/// The table holds no command line: an entry is a few numbers and where its line is, and a list
/// of arguments would not fit in it.
#[test]
fn a_process_table_entry_uses_no_more_than_88_bytes() {
    assert!(std::mem::size_of::<Entry>() <= 88);
}

/// A start of `dd` that "Binary Padding - MacOS" matches, so the record keeps its parent.
fn dd(seq: u64, pid: i64, version: i64) -> S {
    exec(seq, pid, version, "/bin/dd").args(&["dd", "if=/dev/zero", "bs=1", "count=1"])
}

/// A log of three files with every way a parent is found or not: joins, launchd, images at fork,
/// forks, one of them lost, a loss and a restart, file by file.
fn varied_files() -> [(&'static str, Vec<String>); 3] {
    let mut files = [
        (
            F1,
            lines(&[
                exec(0, 350, 8999, "/bin/zsh"),
                earlier(1),
                zsh(2),
                dd(3, 402, 9403).by(401, 9401),
                dd(4, 403, 9405).by(1, 1),
                exec(5, 404, 9407, "/usr/bin/env").by(401, 9401),
            ]),
        ),
        (
            F2,
            lines(&[
                dd(6, 404, 9408).by(401, 9401).before("/usr/bin/env", 9407),
                dd(7, 405, 9410).by(410, 9300),
                // Start 8 is lost.
                exec(9, 406, 9412, "/bin/bash").by(401, 9401),
                dd(10, 407, 9414).by(406, 9412),
                dd(11, 409, 9416).by(410, 9300).before("/bin/zsh", 9411),
            ]),
        ),
        (
            RUN2,
            lines(&[
                zsh(1),
                dd(2, 402, 9403).by(401, 9401),
                dd(3, 408, 9405).by(406, 9412),
            ]),
        ),
    ];
    files[0].1.extend([
        fork::fork(1, (420, 9420), (401, 9401), "/bin/zsh"),
        fork::fork(2, (421, 9421), (390, 8000), "/bin/bash"),
    ]);
    files[1].1.extend([
        dd(12, 422, 9423).by(420, 9420).line(),
        fork::fork(4, (423, 9424), (420, 9420), "/bin/zsh"),
        dd(13, 424, 9426).by(423, 9424).line(),
        dd(14, 425, 9428).by(421, 9421).line(),
        fork::fork(5, (420, 9430), (406, 9412), "/bin/bash"),
        dd(15, 426, 9432).by(420, 9430).line(),
    ]);
    files
}

fn varied(log: &Log) {
    for (file, lines) in varied_files() {
        log.add(file, &lines);
    }
}

/// The time every reading of these tests is made at.
const NOW: i64 = 1_791_090_000;
/// The bytes of whole lines the evaluator of these tests reads before it writes: less than one
/// line, so it writes a line at a time.
const BUDGET: u64 = 64;

/// A store of its own, named `name`, beside the log.
fn store_of(log: &Log, name: &str) -> PathBuf {
    let at = log.root.parent().unwrap().join(name);
    std::fs::create_dir_all(&at).unwrap();
    at.join("store.db")
}

/// What a full check does (`events::read`): a reader from the store's frontier reads the log to
/// its end and writes it with the conclusion. The memory of processes it was left with.
fn check_reads(store: &std::path::Path, root: &std::path::Path) -> Table {
    let mut conn = crate::store::open_or_make(store).unwrap();
    let tx = conn.transaction().unwrap();
    crate::store::put_entity(&tx, "machine:mac").unwrap();
    let mut r = events::Reader::load(&tx, root).unwrap();
    r.relist(NOW, u64::MAX, |_, _| {});
    r.write(&tx, "events-1", "machine:mac", NOW, true)
        .unwrap()
        .unwrap();
    tx.commit().unwrap();
    r.parents().clone()
}

/// What the watcher's evaluator does with the reader it keeps (`evaluator.rs`): it reads on in the
/// file being written, or looks at the whole log when a look is owed, lines are left, or, as at its
/// tick, reading on found nothing, `BUDGET` bytes at a time, and writes each step; when another
/// reader moved the store's frontier it takes that one and reads again. Until a look finds nothing
/// left.
fn evaluator_reads(r: &mut events::Reader, store: &std::path::Path) {
    let mut conn = crate::store::open_or_make(store).unwrap();
    let (mut look, mut looked) = (false, false);
    for _ in 0..256 {
        if look || r.more() {
            r.relist(NOW, BUDGET, |_, _| {});
            (look, looked) = (false, true);
        } else if r.read_on(NOW, BUDGET) {
            look = true;
            continue;
        }
        if !r.owed() {
            match looked {
                true => return,
                false => look = true,
            }
            continue;
        }
        let tx = conn.transaction().unwrap();
        crate::store::put_entity(&tx, "machine:mac").unwrap();
        match r
            .write(&tx, "events-1", "machine:mac", NOW, !r.more())
            .unwrap()
        {
            Some(_) => {
                tx.commit().unwrap();
                r.wrote();
            }
            None => {
                r.reload(&tx).unwrap();
                look = true;
            }
        }
    }
    panic!("the evaluator did not reach the end of the log");
}

/// What the record keeps of the parent of each match, by its line's file and offset and its rule:
/// how it was found, its program, the cause, the place of its own line, and the process the line at
/// that place must be of.
type Kept = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<i64>,
    Option<i64>,
    (Option<i64>, Option<i64>),
);

fn recorded(store: &std::path::Path) -> std::collections::BTreeMap<(String, i64, String), Kept> {
    let conn = crate::store::open_read_only(store).unwrap();
    let mut q = conn
        .prepare(
            "SELECT f.name, r.offset, r.rule, r.parent_found, r.parent_program, r.parent_cause,
                    r.parent_file, r.parent_inode, r.parent_offset,
                    r.parent_pid, r.parent_pid_version
             FROM rule_line r JOIN event_file f ON f.id = r.file",
        )
        .unwrap();
    q.query_map([], |r| {
        Ok((
            (r.get(0)?, r.get(1)?, r.get(2)?),
            (
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
                (r.get(9)?, r.get(10)?),
            ),
        ))
    })
    .unwrap()
    .map(Result::unwrap)
    .collect()
}

/// A line is given the same parent, and every rule the same answer of three, however the log was
/// read: by the evaluator's reads in steps as the log grows, by one read of the whole log, by a
/// full check's reader that starts at the frontier, by a reader that takes a frontier another
/// reader moved, and after the oldest file was deleted, when the table is built again: each leaves
/// the same matches and the same totals of starts not judged. A full
/// check with no line to read builds none.
#[test]
fn a_line_is_given_the_same_parent_and_answer_however_the_log_was_read() {
    let log = Log::new("parents-same");
    let steps = store_of(&log, "steps");
    let conn = crate::store::open_or_make(&steps).unwrap();
    let mut evaluator = events::Reader::load(&conn, &log.root).unwrap();
    drop(conn);
    for (file, lines) in varied_files() {
        for line in lines {
            log.add(file, &[line]);
            evaluator_reads(&mut evaluator, &steps);
        }
        // A line left unfinished at the end of a file, never finished once the next file is
        // written: a reading passes it, and so does a table built again past it.
        if file == F2 {
            use std::io::Write;
            let mut f = (std::fs::OpenOptions::new().append(true))
                .open(log.dir().join(F2))
                .unwrap();
            f.write_all(br#"{"schema_version":1,"version":10,"seq_num":"#)
                .unwrap();
            evaluator_reads(&mut evaluator, &steps);
        }
    }
    let once = check_reads(&store_of(&log, "once"), &log.root);
    assert!(once != Table::default());
    let forked: std::collections::BTreeSet<_> = (recorded(&steps).into_values())
        .filter(|k| k.0.as_deref() == Some("forked"))
        .map(|k| k.6)
        .collect();
    let of = |pid, version| (Some(pid), Some(version));
    assert_eq!(forked, [(None, None), of(401, 9401), of(406, 9412)].into());
    assert_eq!(recorded(&steps), recorded(&store_of(&log, "once")));
    let not_judged =
        |store: &std::path::Path| events::not_judged(&crate::store::open_read_only(store).unwrap());
    assert!(not_judged(&steps)[0] > 0);
    assert_eq!(not_judged(&steps), not_judged(&store_of(&log, "once")));
    assert!(evaluator.parents() == &once);
    assert!(check_reads(&steps, &log.root) == Table::default());
    // A full check's reader, with lines past the frontier the evaluator left.
    log.add(RUN2, &lines(&[dd(4, 410, 9407).by(401, 9401)]));
    let checked = check_reads(&steps, &log.root);
    let again = store_of(&log, "again");
    assert!(checked == check_reads(&again, &log.root));
    assert_eq!(recorded(&steps), recorded(&again));
    assert_eq!(not_judged(&steps), not_judged(&again));
    // The evaluator, behind the frontier the check moved, takes it.
    log.add(RUN2, &lines(&[dd(5, 411, 9409).by(408, 9405)]));
    evaluator_reads(&mut evaluator, &steps);
    let fresh = store_of(&log, "fresh");
    assert!(evaluator.parents() == &check_reads(&fresh, &log.root));
    assert_eq!(recorded(&steps), recorded(&fresh));
    assert_eq!(not_judged(&steps), not_judged(&fresh));
    // The oldest file deleted: from its next look, which lists the log without it, the evaluator
    // reads as a table built again.
    std::fs::remove_file(log.dir().join(F1)).unwrap();
    let before = not_judged(&steps);
    let without = store_of(&log, "without");
    drop(check_reads(&without, &log.root));
    log.add(RUN2, &lines(&[dd(6, 412, 9411).by(401, 9401)]));
    evaluator.relist(NOW, BUDGET, |_, _| {});
    evaluator_reads(&mut evaluator, &steps);
    let after = store_of(&log, "after");
    assert!(evaluator.parents() == &check_reads(&after, &log.root));
    let last = |store: &std::path::Path| {
        let mut all = recorded(store);
        all.split_off(&(
            RUN2.to_string(),
            log.at(RUN2, 5).offset as i64,
            String::new(),
        ))
    };
    assert!(!last(&steps).is_empty());
    assert_eq!(last(&steps), last(&after));
    let added = |now: [i64; 4], before: [i64; 4]| std::array::from_fn(|i| now[i] - before[i]);
    let of_the_line: [i64; 4] = added(not_judged(&after), not_judged(&without));
    assert_eq!(added(not_judged(&steps), before), of_the_line);
}

/// A reader that takes a frontier another reader moved keeps its memory of processes, which its
/// next read brings on to the new place, so the evaluator does not build it again from the oldest
/// line after each full check.
#[test]
fn a_reader_that_takes_a_moved_frontier_keeps_its_memory_of_processes() {
    let log = Log::new("parents-reload");
    varied(&log);
    let store = store_of(&log, "store");
    let conn = crate::store::open_or_make(&store).unwrap();
    let mut r = events::Reader::load(&conn, &log.root).unwrap();
    r.relist(NOW, u64::MAX, |_, _| {});
    let read = r.parents().clone();
    assert!(read != Table::default());
    check_reads(&store, &log.root);
    r.reload(&conn).unwrap();
    assert!(r.parents() == &read);
}

/// A deleted log file can leave a parent the record gave not found, never another: every match
/// read again after the oldest file went is given the program it was given before, or none; a
/// row only the later reading holds, of a rule a start with its parent not found leaves not
/// judged, gives none.
#[test]
fn a_deletion_turns_a_parent_into_not_found_and_never_into_another() {
    let log = Log::new("parents-deletion");
    varied(&log);
    let before = store_of(&log, "before");
    check_reads(&before, &log.root);
    std::fs::remove_file(log.dir().join(F1)).unwrap();
    let after = store_of(&log, "after");
    check_reads(&after, &log.root);
    let (before, after) = (recorded(&before), recorded(&after));
    let mut changed = 0;
    for (line, now) in &after {
        let Some(was) = before.get(line) else {
            assert_eq!(now.1, None, "{line:?}: {now:?}");
            changed += 1;
            continue;
        };
        assert!(
            now.1.is_none() || now.1 == was.1,
            "{line:?}: {was:?} {now:?}"
        );
        changed += usize::from(now != was);
    }
    assert!(changed > 0);
}

/// A table kept across readings, as the evaluator's reader keeps one, gives every start the
/// parent a table built from nothing to the start gives, whether it reads a file at a time or a
/// line at a time, and after a file it read was deleted.
#[test]
fn a_kept_table_gives_the_parent_a_table_built_again_gives() {
    let log = Log::new("parents-kept");
    varied(&log);
    let dir = log.dir();
    let at = log.lines();
    let mut kept = Table::default();
    for a in &at {
        assert_eq!(read(&mut kept, &dir, a), log.parent_at(a), "{a:?}");
    }
    // Read again from before where the table stands: in the file it stands in, and in an
    // earlier one at a place past where it stands in its own file.
    for a in [log.at(RUN2, 1), log.at(RUN2, 0), log.at(F2, 2)] {
        assert_eq!(read(&mut kept, &dir, &a), log.parent_at(&a), "{a:?}");
    }
    let built = |at: &LinePlace| {
        let mut t = Table::default();
        read(&mut t, &dir, at);
        t
    };
    // An earlier file written to again, as after a clock set back.
    log.add(F1, &lines(&[exec(12, 420, 9420, "/usr/bin/make")]));
    log.add(RUN2, &lines(&[dd(4, 421, 9422).by(401, 9401)]));
    let a = log.at(RUN2, 3);
    assert_eq!(read(&mut kept, &dir, &a), log.parent_at(&a));
    assert!(kept == built(&a));
    // A file replaced by one of the same name, longer.
    let replaced: Vec<_> = (1..=8).map(|n| dd(n, 430, 9430).by(1, 1)).collect();
    std::fs::remove_file(dir.join(RUN2)).unwrap();
    log.add(RUN2, &lines(&replaced));
    let a = log.at(RUN2, 7);
    assert_eq!(read(&mut kept, &dir, &a), log.parent_at(&a));
    assert!(kept == built(&a));
    // The file it stands in emptied, as `rotatelogs` empties it when a write fails, and a later
    // file read.
    std::fs::write(dir.join(RUN2), "").unwrap();
    let run3 = "exec-20261004T030000-20261004T030000.jsonl";
    log.add(run3, &lines(&[dd(1, 440, 9440).by(1, 1)]));
    let a = log.at(run3, 0);
    assert_eq!(read(&mut kept, &dir, &a), log.parent_at(&a));
    assert!(kept == built(&a));
    std::fs::remove_file(dir.join(F1)).unwrap();
    for a in log.lines() {
        assert_eq!(read(&mut kept, &dir, &a), log.parent_at(&a), "{a:?}");
    }
}

/// A kept table brought to a later place reads only the lines past where it stands: a file it
/// read whole is not read again, and the file it stands in, written to again since, is read on
/// from where it stood, so the evaluator does not read the whole log at each step. Here the
/// oldest file can no longer be opened once it was read, and every later start is given the
/// parent a table built from nothing gave while it could.
#[test]
fn a_kept_table_never_reads_again_a_file_it_read() {
    use std::os::unix::fs::PermissionsExt;
    let log = Log::new("parents-onward");
    varied(&log);
    let dir = log.dir();
    let at = log.lines();
    let later = at.iter().position(|a| a.file == RUN2).unwrap();
    let mut kept = Table::default();
    for a in &at[..later] {
        read(&mut kept, &dir, a);
    }
    log.add(F2, &lines(&[exec(12, 420, 9420, "/usr/bin/make")]));
    let given: Vec<Parent> = at[later..].iter().map(|a| log.parent_at(a)).collect();
    let mode = |m| std::fs::set_permissions(dir.join(F1), std::fs::Permissions::from_mode(m));
    mode(0o000).unwrap();
    let read_on: Vec<Parent> = at[later..]
        .iter()
        .map(|a| read(&mut kept, &dir, a))
        .collect();
    mode(0o644).unwrap();
    assert_eq!(read_on, given);
}

/// Reading on in the file the table stands in never reads its lines again, which would take the
/// numbers seen again for a restart of the collector: a start forked before the oldest line kept
/// is given that cause whether the table was kept or built again.
#[test]
fn reading_on_in_a_file_never_takes_its_lines_again_for_a_restart() {
    let log = Log::new("parents-onward-cause");
    let child = exec(2, 402, 9403, "/usr/bin/git")
        .by(401, 8000)
        .before("/bin/zsh", 8999);
    log.add(F1, &lines(&[earlier(1), child]));
    let mut kept = Table::default();
    read(&mut kept, &log.dir(), &log.at(F1, 0));
    let p = read(&mut kept, &log.dir(), &log.at(F1, 1));
    assert_eq!(
        (p.found, p.cause),
        (Found::Nothing, Some(Cause::ParentStartNotInLog))
    );
    assert_eq!(p, log.parent(F1, 1));
}

/// The child's line `child` as read, for the parent's token it names.
fn read_start(child: &S) -> ProcessStart {
    let Ok(events::Line::Exec { start, .. }) = events::line(child.line().as_bytes()) else {
        panic!("not a start");
    };
    *start
}

/// A parent's arguments read again from its own line come with the length of that line, its
/// newline counted, which an answer's budget counts as it counts the match's own line.
#[test]
fn a_parent_s_arguments_come_with_the_length_of_its_line() {
    let log = Log::new("parents-arguments");
    let child = exec(3, 402, 9403, "/usr/bin/git").by(401, 9401);
    log.add(F1, &lines(&[earlier(1), zsh(2), child.clone()]));
    let token = read_start(&child).who.parent;
    let given = own_start(&log.root, &log.at(F1, 1), &token).unwrap();
    let args = vec!["-zsh".to_string(), "-l".to_string()];
    assert_eq!(
        given.map(|(s, n)| (s.args, n)),
        Ok((args, zsh(2).line().len() + 1))
    );
}

/// A parent's line in a log file that is there and cannot be read is a failure, never a line
/// gone: a reading that failed is not said as the parent's start having left the log.
#[test]
fn a_parent_s_line_that_cannot_be_read_fails_and_is_never_gone() {
    use std::os::unix::fs::PermissionsExt;
    let log = Log::new("parents-unreadable");
    let child = exec(3, 402, 9403, "/usr/bin/git").by(401, 9401);
    log.add(F1, &lines(&[earlier(1), zsh(2), child.clone()]));
    let (at, token) = (log.at(F1, 1), read_start(&child).who.parent);
    let mode = |m| std::fs::set_permissions(log.dir().join(F1), std::fs::Permissions::from_mode(m));
    mode(0o000).unwrap();
    let given = own_start(&log.root, &at, &token);
    mode(0o644).unwrap();
    assert!(given.is_err(), "{given:?}");
}

/// The walk that builds the memory of processes reads each file the look listed through the
/// handle the listing opened: one deleted since is walked whole, as the look saw it, and the table
/// is the one built before; one there that could not be opened when it was listed fails the walk,
/// and is never taken as holding no start.
#[test]
fn the_walk_reads_a_file_deleted_since_the_listing_through_its_handle_and_an_unreadable_one_fails()
{
    use std::os::unix::fs::PermissionsExt;
    let place = |log: &Log| {
        let (files, _) = events::list(&log.dir()).unwrap();
        let k = files.iter().position(|f| f.name == F2).unwrap();
        let mut state = crate::sequences::State::default();
        let mut walk = events::Walk::idle(&mut state);
        let mut table = Table::default();
        let placed = table.place(&files, k, log.at(F2, 1).offset, &mut walk);
        (files, placed.map(|_| table))
    };
    let log = Log::new("parents-listed");
    varied(&log);
    let (files, before) = place(&log);
    std::fs::remove_file(log.dir().join(F1)).unwrap();
    let k = files.iter().position(|f| f.name == F2).unwrap();
    let mut state = crate::sequences::State::default();
    let mut walk = events::Walk::idle(&mut state);
    let mut after = Table::default();
    after
        .place(&files, k, log.at(F2, 1).offset, &mut walk)
        .unwrap();
    assert!(after == before.unwrap());
    let log = Log::new("parents-unreadable");
    varied(&log);
    let mode = |m| std::fs::set_permissions(log.dir().join(F1), std::fs::Permissions::from_mode(m));
    mode(0o000).unwrap();
    let (_, placed) = place(&log);
    mode(0o644).unwrap();
    assert!(placed.is_err());
}

#[test]
fn a_parent_is_named_by_its_start_time_only_while_the_table_holds_the_process_that_drew_its_token()
{
    // A sequence keys a parent by its pid and start time only when the token's version lies from
    // the lowest known to be that process to its latest; any other token, as after the pid was
    // taken by another process, names the parent by the token alone, never by another's start.
    let log = Log::new("parents-named");
    log.add(
        F1,
        &lines(&[
            exec(1, 500, 10, "/bin/sh").started(T0),
            exec(2, 601, 20, "/bin/a").by(500, 10),
            exec(3, 602, 22, "/bin/b").by(500, 9),
            exec(4, 603, 24, "/bin/c").by(500, 8),
            exec(5, 500, 30, "/bin/sh").started(T1),
            exec(6, 604, 32, "/bin/d").by(500, 10),
            exec(7, 605, 34, "/bin/e").by(500, 30),
        ]),
    );
    let named = |n| read_resolved(&mut Table::default(), &log.dir(), &log.at(F1, n)).named;
    let (t0, t1) = (crate::sequences::nanos(T0), crate::sequences::nanos(T1));
    assert!(t0.is_some() && t0 != t1);
    assert_eq!(named(1), t0);
    assert_eq!(named(2), t0, "the version before its exec");
    assert_eq!(named(3), None, "below any version known to be it");
    assert_eq!(named(5), None, "the pid is another process now");
    assert_eq!(named(6), t1);
}

#[test]
fn a_responsible_process_whose_own_start_is_in_the_log_is_found_with_its_program() {
    let app = "/Applications/ExampleTerm.app/Contents/MacOS/ExampleTerm";
    let log = Log::new("parents-responsible-own");
    let term = exec(1, 301, 9100, app).responsible(301, 9100);
    let shell = zsh(2).by(301, 9100).responsible(301, 9100);
    let git = exec(3, 402, 9403, "/usr/bin/git")
        .by(401, 9401)
        .responsible(301, 9100);
    log.add(F1, &lines(&[term, shell]));
    log.add(F2, &lines(&[git]));
    // Across another run of the filter, the same token may be another process: never joined.
    log.add(
        RUN2,
        &lines(&[exec(1, 403, 9405, "/usr/bin/git")
            .by(401, 9401)
            .responsible(301, 9100)]),
    );
    assert_eq!(log.responsible(F1, 1).as_deref(), Some(app));
    assert_eq!(log.responsible(F2, 0).as_deref(), Some(app));
    assert_eq!(log.responsible(RUN2, 0), None);
}

#[test]
fn a_start_responsible_for_itself_is_found_as_itself_and_one_whose_responsible_is_its_parent_gets_the_parent_found()
 {
    let app = "/Applications/Example.app/Contents/MacOS/Example";
    let log = Log::new("parents-responsible-self-parent");
    let self_start = exec(2, 500, 9500, app).responsible(500, 9500);
    // In-place exec replacing env with python3, responsible for itself under the new version.
    let env_start = exec(3, 501, 9502, "/usr/bin/env").by(401, 9401);
    let py_start = exec(4, 501, 9503, "/usr/bin/python3")
        .by(401, 9401)
        .before("/usr/bin/env", 9502)
        .responsible(501, 9503);
    // Parent not in the log, found via ImageAtFork; responsible is the same token as parent.
    let by_fork = exec(5, 502, 9505, "/usr/bin/curl")
        .by(401, 9401)
        .before("/bin/zsh", 9504)
        .responsible(401, 9401);
    // Parent is launchd; responsible is also launchd.
    let by_launchd = exec(6, 503, 9507, "/usr/bin/caffeinate")
        .by(1, 1)
        .responsible(1, 1);
    // Responsible shares parent's pid with another version, or parent's version with another pid:
    // neither matches the parent token.
    let wrong_ver = exec(7, 504, 9509, "/usr/bin/curl")
        .by(401, 9401)
        .before("/bin/zsh", 9508)
        .responsible(401, 9400);
    let wrong_pid = exec(8, 505, 9511, "/usr/bin/curl")
        .by(401, 9401)
        .before("/bin/zsh", 9510)
        .responsible(499, 9401);
    log.add(
        F1,
        &lines(&[
            earlier(1),
            self_start,
            env_start,
            py_start,
            by_fork,
            by_launchd,
            wrong_ver,
            wrong_pid,
        ]),
    );
    assert_eq!(log.responsible(F1, 1).as_deref(), Some(app));
    assert_eq!(log.responsible(F1, 3).as_deref(), Some("/usr/bin/python3"));
    assert_eq!(log.responsible(F1, 4).as_deref(), Some("/bin/zsh"));
    assert_eq!(log.responsible(F1, 5).as_deref(), Some(LAUNCHD));
    assert_eq!(log.responsible(F1, 6), None);
    assert_eq!(log.responsible(F1, 7), None);
}

#[test]
fn a_responsible_token_with_a_pid_version_other_than_the_remembered_one_is_not_found() {
    let app = "/Applications/Example.app/Contents/MacOS/Example";
    let log = Log::new("parents-responsible-version");
    let first = exec(1, 301, 9100, app);
    // Pid 301 reused by another process with a new pid version.
    let reused = exec(2, 301, 9120, "/bin/sh").started(T1);
    let child_reused = exec(3, 402, 9403, "/usr/bin/curl")
        .by(401, 9401)
        .responsible(301, 9100);
    // Pid 302 remembered at version 9200; child names version 9199.
    let other = exec(4, 302, 9200, app);
    let child_mismatch = exec(5, 403, 9405, "/usr/bin/curl")
        .by(401, 9401)
        .responsible(302, 9199);
    // Own pid with a version other than its own.
    let child_own_wrong = exec(6, 404, 9407, "/usr/bin/curl")
        .by(401, 9401)
        .responsible(404, 9406);
    // Token missing pidversion.
    let missing_ver = exec(7, 405, 9409, "/usr/bin/curl")
        .by(401, 9401)
        .responsible(302, 9200)
        .line()
        .replace(
            r#""responsible_audit_token":{"pid":302,"pidversion":9200}"#,
            r#""responsible_audit_token":{"pid":302}"#,
        );
    let mut all = lines(&[
        first,
        reused,
        child_reused,
        other,
        child_mismatch,
        child_own_wrong,
    ]);
    all.push(missing_ver);
    log.add(F1, &all);
    assert_eq!(log.responsible(F1, 2), None);
    assert_eq!(log.responsible(F1, 4), None);
    assert_eq!(log.responsible(F1, 5), None);
    assert_eq!(log.responsible(F1, 6), None);
}

#[test]
fn a_responsible_process_whose_start_is_not_in_the_log_is_not_found() {
    let app = "/Applications/Example.app/Contents/MacOS/Example";
    let log = Log::new("parents-responsible-missing");
    let term = exec(1, 301, 9100, app);
    // Start 2 is lost; child 3 names a responsible process whose start was before the log or lost.
    let before_log = exec(3, 402, 9403, "/usr/bin/curl")
        .by(401, 9401)
        .responsible(200, 8000);
    let from_f1 = exec(4, 403, 9405, "/usr/bin/curl")
        .by(401, 9401)
        .responsible(301, 9100);
    let none = exec(5, 404, 9407, "/usr/bin/curl").by(401, 9401);
    log.add(F1, &lines(&[term]));
    log.add(F2, &lines(&[before_log, from_f1, none]));
    assert_eq!(log.responsible(F2, 0), None);
    assert_eq!(log.responsible(F2, 1).as_deref(), Some(app));
    assert_eq!(log.responsible(F2, 2), None);
    // Once F1 is deleted, the responsible process's start is no longer in the log.
    std::fs::remove_file(log.dir().join(F1)).unwrap();
    assert_eq!(log.responsible(F2, 1), None);
}

#[test]
fn the_reader_and_walk_pass_the_resolved_responsible_process_to_rules_and_sequences() {
    use crate::sigma::{CATEGORY, ELASTIC, Rules};
    // A single rule excluding Terminal as effective parent, and a two-step sequence whose first
    // step excludes Terminal as effective parent: the reader's `read_from` evaluates the single
    // rule, and a fresh reader starting at the frontier walks the first step through `Walk::line`.
    let single: &'static str = Box::leak(
        format!(
            "title: Invented effective parent\n\
             id: 00000000-0000-4000-8000-000000000091\n\
             status: test\n\
             level: medium\n\
             logsource: {{\"product\": \"macos\", \"category\": \"{CATEGORY}\"}}\n\
             detection:\n  \
               s1: {{\"process.name|cased\": [\"curl\"]}}\n  \
               s2: {{\"process.Ext.effective_parent.name|cased\": [\"Terminal\"]}}\n  \
               condition: \"s1 and not s2\"\n\
             elastic:\n  \
               rule_id: \"00000000-0000-4000-8000-000000000091\"\n  \
               severity: \"medium\"\n  \
               risk_score: 47\n  \
               query_sha256: \"0000000000000000000000000000000000000000000000000000000000000000\"\n  \
               kinds: [\"exec\"]\n  \
               in_part_missing_fields: []\n  \
               also_asks_events: []\n  \
               null_sensitive: []\n  \
               folded_fields: []\n"
        )
        .into_boxed_str(),
    );
    let seq_rule: &'static str = Box::leak(
        crate::sequences::tests::rule_file("epw", &["a", "b"], &["host.id"], "9s")
            .replace(
                "  sel:\n    process.command_line|contains: ' a '\n  condition: sel",
                "  sel:\n    process.command_line|contains: ' a '\n  \
                 excl:\n    process.Ext.effective_parent.name: 'Terminal'\n  \
                 condition: sel and not excl",
            )
            .into_boxed_str(),
    );
    let rules: &'static Rules = Box::leak(Box::new(Rules::load_as(
        &ELASTIC,
        &[("single.yml", single), ("seq.yml", seq_rule)],
    )));
    let log = Log::new("parents-responsible-e2e");
    let store = store_of(&log, "store");
    let agent = "/Users/example/bin/agent";
    let term = "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal";
    log.add(
        F1,
        &lines(&[
            exec(1, 301, 9100, agent).responsible(301, 9100),
            exec(2, 302, 9102, term).responsible(302, 9102),
            exec(3, 402, 9403, "/usr/bin/curl")
                .args(&["curl", "a", "x"])
                .by(301, 9100)
                .responsible(301, 9100),
            exec(4, 403, 9405, "/usr/bin/curl")
                .args(&["curl", "x"])
                .by(302, 9102)
                .responsible(302, 9102),
        ]),
    );
    let read_now = |store: &std::path::Path| {
        let mut conn = crate::store::open_or_make(store).unwrap();
        let tx = conn.transaction().unwrap();
        crate::store::put_entity(&tx, "machine:mac").unwrap();
        let mut r = events::Reader::load(&tx, &log.root)
            .unwrap()
            .with_rules(rules);
        r.relist(NOW, u64::MAX, |_, _| {});
        r.write(&tx, "events-1", "machine:mac", NOW, true)
            .unwrap()
            .unwrap();
        tx.commit().unwrap();
    };
    read_now(&store);
    // Line 2 (curl from agent): single matched; line 3 (curl from Terminal): single is not judged.
    let rows = recorded(&store);
    let single_name = "elastic:00000000-0000-4000-8000-000000000091".to_string();
    let at = |n| {
        (
            F1.to_string(),
            log.at(F1, n).offset as i64,
            single_name.clone(),
        )
    };
    assert!(rows.contains_key(&at(2)) && !rows.contains_key(&at(3)));
    let conn = crate::store::open_read_only(&store).unwrap();
    assert_eq!(events::not_judged(&conn), [0, 1, 0, 0]);
    drop(conn);
    // Now append step 2 ("b") and let a fresh reader walk lines 0..4 through `Walk::line` before
    // judging line 4: the sequence completes only if `Walk::line` resolved line 2's responsible.
    log.add(
        F1,
        &lines(&[exec(5, 404, 9407, "/usr/bin/true").args(&["true", "b", "x"])]),
    );
    read_now(&store);
    let rows = recorded(&store);
    let seq_name = rules.rules[1].meta.as_ref().unwrap().name.clone();
    assert!(rows.contains_key(&(F1.into(), log.at(F1, 4).offset as i64, seq_name)));
}

/// When oldest log files leave the front of the log while the remaining files the table read stay
/// intact in order, the table drops those front files without re-reading the log or resetting
/// pending sequences; surviving entries shift to their new file indices and entries whose own
/// start was in a dropped file keep their program with `Cause::LineGone` for their arguments,
/// also when the expiry let go of a path and moved the others down.
#[test]
fn oldest_files_leaving_keep_the_table_and_sequence_state_without_rereading_the_log() {
    use std::os::unix::fs::PermissionsExt;
    const F3: &str = "exec-20261004T000000-20261004T020000.jsonl";
    const F4: &str = "exec-20261004T000000-20261004T030000.jsonl";

    let log = Log::new("parents-front-expiry");
    // Pid 420 runs one program in F1 and another in F2: once F1 leaves, no entry names the first,
    // and the paths read after it move down.
    let old = exec(2, 420, 9402, "/opt/example/old-tool");
    let bash = exec(3, 402, 9403, "/bin/bash").args(&["bash", "-eu"]);
    let new = exec(4, 420, 9404, "/opt/example/new-tool").before("/opt/example/old-tool", 9402);
    let sh = exec(5, 403, 9405, "/bin/sh").args(&["sh", "-x"]);
    log.add(F1, &lines(&[zsh(1), old]));
    log.add(F2, &lines(&[bash, new]));
    log.add(F3, &lines(&[sh]));

    let dir = log.dir();
    let mut kept = Table::default();
    for a in log.lines() {
        read(&mut kept, &dir, &a);
    }
    let index = |t: &Table, p: &str| t.path_of.get(p).copied();
    assert_eq!(
        (
            index(&kept, "/opt/example/old-tool"),
            index(&kept, "/bin/bash")
        ),
        (Some(1), Some(2))
    );

    // Drop the oldest file (d = 1) and make the next surviving file unreadable while reading on
    // in F3: F2 must never be opened again.
    std::fs::remove_file(dir.join(F1)).unwrap();
    let c1 = exec(6, 410, 9410, "/usr/bin/git").by(401, 9401);
    let c2 = exec(7, 411, 9412, "/usr/bin/git").by(402, 9403);
    let c3 = exec(8, 412, 9414, "/usr/bin/git").by(403, 9405);
    let c4 = exec(9, 416, 9416, "/usr/bin/git").by(420, 9404);
    log.add(F3, &lines(&[c1.clone(), c2.clone(), c3.clone(), c4]));
    let mode = |f: &str, m| {
        std::fs::set_permissions(dir.join(f), std::fs::Permissions::from_mode(m)).unwrap()
    };
    mode(F2, 0o000);
    let mut p1 = read(&mut kept, &dir, &log.at(F3, 1));
    let p2 = read(&mut kept, &dir, &log.at(F3, 2));
    let p3 = read(&mut kept, &dir, &log.at(F3, 3));
    let p4 = read(&mut kept, &dir, &log.at(F3, 4));
    mode(F2, 0o644);

    // The expiry let go of the path no entry names and moved the later ones down.
    assert_eq!(
        (
            index(&kept, "/opt/example/old-tool"),
            index(&kept, "/bin/bash")
        ),
        (None, Some(1))
    );
    assert!(!kept.paths.iter().any(|p| &**p == "/opt/example/old-tool"));
    // A parent whose start is in a kept file is given as a table built from nothing gives it.
    for (p, n) in [(&p2, 2), (&p3, 3), (&p4, 4)] {
        assert_eq!(p, &log.parent(F3, n), "line {n}");
    }
    assert_eq!(
        (program(&p4), &p4.at),
        (Some("/opt/example/new-tool"), &Some(log.at(F2, 1)))
    );

    assert_eq!(
        (p1.found, program(&p1), p1.cause, &p1.at),
        (
            Found::OwnStart,
            Some("/bin/zsh"),
            Some(Cause::LineGone),
            &None
        )
    );
    assert_eq!(
        read_args(&log.root, &mut p1, &read_start(&c1).who.parent).unwrap(),
        0
    );
    assert_eq!((p1.args, p1.cause), (None, Some(Cause::LineGone)));

    assert_eq!(
        (p2.found, program(&p2), p2.cause, &p2.at),
        (
            Found::OwnStart,
            Some("/bin/bash"),
            None,
            &Some(log.at(F2, 0))
        )
    );
    let (args2, _) = own_start(
        &log.root,
        p2.at.as_ref().unwrap(),
        &read_start(&c2).who.parent,
    )
    .unwrap()
    .unwrap();
    assert_eq!(args2.args, vec!["bash", "-eu"]);

    assert_eq!(
        (p3.found, program(&p3), p3.cause, &p3.at),
        (Found::OwnStart, Some("/bin/sh"), None, &Some(log.at(F3, 0)))
    );
    let (args3, _) = own_start(
        &log.root,
        p3.at.as_ref().unwrap(),
        &read_start(&c3).who.parent,
    )
    .unwrap()
    .unwrap();
    assert_eq!(args3.args, vec!["sh", "-x"]);

    // Advance into F4, then expire two oldest files at once (F2 and F3, d = 2).
    let dash = exec(10, 404, 9420, "/bin/dash").args(&["dash", "-v"]);
    log.add(F4, &lines(&[dash]));
    read(&mut kept, &dir, &log.at(F4, 0));

    std::fs::remove_file(dir.join(F2)).unwrap();
    std::fs::remove_file(dir.join(F3)).unwrap();
    let d1 = exec(11, 413, 9422, "/usr/bin/git").by(402, 9403);
    let d2 = exec(12, 414, 9424, "/usr/bin/git").by(403, 9405);
    let d3 = exec(13, 415, 9426, "/usr/bin/git").by(404, 9420);
    log.add(F4, &lines(&[d1, d2, d3.clone()]));
    let q1 = read(&mut kept, &dir, &log.at(F4, 1));
    let q2 = read(&mut kept, &dir, &log.at(F4, 2));
    let q3 = read(&mut kept, &dir, &log.at(F4, 3));
    assert_eq!(
        (q1.found, program(&q1), q1.cause, &q1.at),
        (
            Found::OwnStart,
            Some("/bin/bash"),
            Some(Cause::LineGone),
            &None
        )
    );
    assert_eq!(
        (q2.found, program(&q2), q2.cause, &q2.at),
        (
            Found::OwnStart,
            Some("/bin/sh"),
            Some(Cause::LineGone),
            &None
        )
    );
    assert_eq!(
        (q3.found, program(&q3), q3.cause, &q3.at),
        (
            Found::OwnStart,
            Some("/bin/dash"),
            None,
            &Some(log.at(F4, 0))
        )
    );
    let (args4, _) = own_start(
        &log.root,
        q3.at.as_ref().unwrap(),
        &read_start(&d3).who.parent,
    )
    .unwrap()
    .unwrap();
    assert_eq!(args4.args, vec!["dash", "-v"]);

    // A pending two-step sequence in F2 survives an older front file F1 (> `rules.window()`
    // earlier) leaving the log, evicts any unswept pending entry started in F1, and completes on
    // step 2 in F2 without resetting `walk.state`. Meanwhile, dropping a front file whose events
    // are still within `rules.window()` (or lack a clock) in the same collector run resets
    // `walk.state`, while dropping one from an earlier run never does.
    let seq_rule: &'static str = Box::leak(
        crate::sequences::tests::rule_file("rot", &["a", "b"], &["process.pid"], "9s")
            .into_boxed_str(),
    );
    let rules: &'static crate::sigma::Rules = Box::leak(Box::new(crate::sigma::Rules::load_as(
        &crate::sigma::ELASTIC,
        &[("rot.yml", seq_rule)],
    )));
    let window = rules.window().unwrap();
    let at_time = |s: S, ts: &str| s.line().replace("2026-10-04T00:00:02.000002Z", ts);
    let seq_log = Log::new("parents-front-expiry-seq");
    let store = store_of(&seq_log, "store");
    // Step 1 in F1 at t = 2 s, and step 1 for another pid in F2 at t = 15 s (between `window` =
    // 10 s and `2 * window` = 20 s, so F1's pending entry is not yet swept before F1 leaves).
    seq_log.add(
        F1,
        &[at_time(
            exec(1, 501, 9501, "/usr/bin/true").args(&["true", "a", "x"]),
            "2026-10-04T00:00:02.000000Z",
        )],
    );
    seq_log.add(
        F2,
        &[at_time(
            exec(2, 502, 9503, "/usr/bin/true").args(&["true", "a", "x"]),
            "2026-10-04T00:00:15.000000Z",
        )],
    );
    let conn = crate::store::open_or_make(&store).unwrap();
    let mut reader = events::Reader::load(&conn, &seq_log.root)
        .unwrap()
        .with_rules(rules);
    drop(conn);
    evaluator_reads(&mut reader, &store);

    // Check exact `window` boundary on `holds` right after F1 leaves: <= `window` or `None` clock
    // in the same run resets (`None`), > `window` keeps continuity (`Some(1)`).
    std::fs::remove_file(seq_log.dir().join(F1)).unwrap();
    let f1_clock = reader.parents().files[0].clock.unwrap();
    let (listed, _) = events::list(&seq_log.dir()).unwrap();
    let f2_end =
        seq_log.at(F2, 0).offset + std::fs::read(seq_log.dir().join(F2)).unwrap().len() as u64;
    assert_eq!(
        reader
            .parents()
            .holds(&listed, 0, f2_end, Some(window), None),
        None
    );
    assert_eq!(
        reader
            .parents()
            .holds(&listed, 0, f2_end, Some(window), Some(f1_clock + window)),
        None
    );
    assert_eq!(
        reader.parents().holds(
            &listed,
            0,
            f2_end,
            Some(window),
            Some(f1_clock + window + 1)
        ),
        Some(1)
    );

    seq_log.add(
        F2,
        &[at_time(
            exec(3, 502, 9505, "/usr/bin/true").args(&["true", "b", "x"]),
            "2026-10-04T00:00:17.000000Z",
        )],
    );
    reader.relist(NOW, u64::MAX, |_, _| {});
    evaluator_reads(&mut reader, &store);
    let seq_name = rules.rules[0].meta.as_ref().unwrap().name.clone();
    assert!(
        recorded(&store).contains_key(&(F2.into(), seq_log.at(F2, 1).offset as i64, seq_name)),
        "pending sequence in F2 must survive old F1 expiring from the front"
    );

    // Also verify `place` directly evicts an unswept expired pending sequence in `[window, 2*window]`
    // when F1 expires: t=0 sets `swept=0`, pid 701 at t=9s stays unswept (`f1_clock=9s`), t=11s
    // sweeps with cutoff 1s (keeping 9s and setting `swept=11s`), and pid 702 at t=19.5s leaves
    // both pending (`19.5s - 11s <= 10s`) while `19.5s - 9s > 10s`.
    let evict_log = Log::new("parents-front-expiry-evict");
    evict_log.add(
        F1,
        &[
            at_time(
                exec(1, 700, 9700, "/usr/bin/true"),
                "2026-10-04T00:00:00.000000Z",
            ),
            at_time(
                exec(2, 701, 9701, "/usr/bin/true").args(&["true", "a", "x"]),
                "2026-10-04T00:00:09.000000Z",
            ),
        ],
    );
    evict_log.add(
        F2,
        &[
            at_time(
                exec(3, 700, 9702, "/usr/bin/true"),
                "2026-10-04T00:00:11.000000Z",
            ),
            at_time(
                exec(4, 702, 9703, "/usr/bin/true").args(&["true", "a", "x"]),
                "2026-10-04T00:00:19.500000Z",
            ),
        ],
    );
    let mut evict_state = crate::sequences::State::default();
    let mut evict_table = Table::default();
    let (evict_files, _) = events::list(&evict_log.dir()).unwrap();
    let f2_len = evict_files[1].len;
    let mut walk = events::Walk::for_test(&mut evict_state, rules, &evict_log.root);
    evict_table
        .place(&evict_files, 1, f2_len, &mut walk)
        .unwrap();
    assert_eq!(
        evict_state.held().0,
        2,
        "both pids pending before F1 expires"
    );
    std::fs::remove_file(evict_log.dir().join(F1)).unwrap();
    let (evict_files, _) = events::list(&evict_log.dir()).unwrap();
    let mut walk = events::Walk::for_test(&mut evict_state, rules, &evict_log.root);
    evict_table
        .place(&evict_files, 0, f2_len, &mut walk)
        .unwrap();
    assert_eq!(
        evict_state.held().0,
        1,
        "F1's expired pending entry must be evicted while F2's stays"
    );

    // Across a collector run boundary (F2 in run 1, RUN2 in run 2), expiring F2 keeps continuity
    // even when the sequence clock has not moved past `window`.
    seq_log.add(
        RUN2,
        &[at_time(
            exec(1, 601, 9601, "/usr/bin/true"),
            "2026-10-04T00:00:17.000000Z",
        )],
    );
    evaluator_reads(&mut reader, &store);
    std::fs::remove_file(seq_log.dir().join(F2)).unwrap();
    let f2_clock = reader.parents().files[0].clock.unwrap();
    let (listed, _) = events::list(&seq_log.dir()).unwrap();
    let run2_len = std::fs::metadata(seq_log.dir().join(RUN2)).unwrap().len();
    assert_eq!(
        reader
            .parents()
            .holds(&listed, 0, run2_len, Some(window), Some(f2_clock)),
        Some(1)
    );
}

/// Three processes in the first of two files of one run, every path under `/opt/example/`; in the
/// second file two of them run other programs, and the third still holds the image it was forked
/// from, which no entry runs. Read whole, then the first file gone and the table brought to the
/// end of the second, so the first file expires.
fn kept_across_expiry(tag: &str) -> (Log, Table) {
    let log = Log::new(tag);
    log.add(
        F1,
        &lines(&[
            exec(0, 360, 9009, "/opt/example/shell").before("/opt/example/shell", 9008),
            exec(1, 360, 9010, "/opt/example/gone").before("/opt/example/shell", 9009),
            exec(2, 370, 9020, "/opt/example/stage1").before("/opt/example/forker", 9019),
            exec(3, 380, 9030, "/opt/example/build").before("/opt/example/shell", 9029),
        ]),
    );
    log.add(
        F2,
        &lines(&[
            exec(4, 360, 9040, "/opt/example/after").before("/opt/example/gone", 9010),
            exec(5, 380, 9050, "/opt/example/link").before("/opt/example/build", 9030),
        ]),
    );
    let mut table = Table::default();
    for a in log.lines() {
        read(&mut table, &log.dir(), &a);
    }
    std::fs::remove_file(log.dir().join(F1)).unwrap();
    let (files, _) = events::list(&log.dir()).unwrap();
    let mut state = crate::sequences::State::default();
    let mut walk = events::Walk::idle(&mut state);
    table.place(&files, 0, files[0].len, &mut walk).unwrap();
    assert_eq!(table.files.len(), 1, "the first file expired");
    (log, table)
}

/// A table kept across the expiry of its oldest file holds every path an entry names, as its
/// program or its image at fork, once, and no other.
#[test]
fn a_table_kept_across_an_expiry_holds_no_path_none_of_its_entries_names() {
    let (_log, t) = kept_across_expiry("parents-expiry-paths");
    let held: Vec<&str> = t.paths.iter().map(|p| &**p).collect();
    assert_eq!(
        held,
        [
            "/opt/example/shell",
            "/opt/example/stage1",
            "/opt/example/forker",
            "/opt/example/after",
            "/opt/example/link",
        ]
    );
    let named: std::collections::BTreeSet<&str> = (t.entries.values())
        .flat_map(|e| std::iter::once(e.program).chain(e.fork.map(|(image, _)| image)))
        .map(|i| &*t.paths[i as usize])
        .collect();
    assert_eq!(named, held.iter().copied().collect());
    assert_eq!(t.path_of.len(), t.paths.len());
    assert!((t.path_of.iter()).all(|(p, i)| t.paths[*i as usize] == *p));
}

/// An entry's image at fork that no other entry names is still given after an expiry let go of
/// other paths: its next `exec`, whose parent's start is not in the log, gets that image.
#[test]
fn an_image_at_fork_no_other_entry_names_is_still_given_after_an_expiry() {
    let (log, mut t) = kept_across_expiry("parents-expiry-fork");
    let next = exec(6, 370, 9060, "/opt/example/stage2")
        .before("/opt/example/stage1", 9020)
        .by(390, 9015);
    log.add(F2, &lines(&[next]));
    let p = read(&mut t, &log.dir(), &log.at(F2, 2));
    assert_eq!(
        (p.found, program(&p)),
        (Found::ImageAtFork, Some("/opt/example/forker"))
    );
}

/// Any change other than oldest files leaving the front — middle deletion, insertion, inode
/// replacement, growth or truncation of a surviving file, going backwards, or losing every file
/// the table read — still resets both the table and `walk.state`.
#[test]
fn non_front_log_changes_still_reset_the_table_and_sequences() {
    const F3: &str = "exec-20261004T000000-20261004T020000.jsonl";
    const F4: &str = "exec-20261004T000000-20261004T030000.jsonl";

    let setup = |tag: &str| {
        let log = Log::new(tag);
        log.add(F1, &lines(&[zsh(1)]));
        log.add(F2, &lines(&[exec(2, 402, 9403, "/bin/bash")]));
        log.add(F3, &lines(&[exec(3, 403, 9405, "/bin/sh")]));
        let mut table = Table::default();
        for a in log.lines() {
            read(&mut table, &log.dir(), &a);
        }
        (log, table)
    };

    let check_resets = |table: &mut Table, dir: &std::path::Path, file: &str, from: u64| {
        let (files, _) = events::list(dir).unwrap();
        let k = files.iter().position(|f| f.name == file).unwrap();
        assert_eq!(table.holds(&files, k, from, None, None), None);
        let mut state = crate::sequences::State::default();
        let sample = zsh(1).line();
        state.begin(
            crate::sigma::Rules::shipped(),
            1,
            &crate::sequences::facts(sample.as_bytes()),
        );
        assert!(state.clock().is_some());
        let mut walk = events::Walk::idle(&mut state);
        table.place(&files, k, from, &mut walk).unwrap();
        assert_eq!(walk.state.clock(), None, "walk.state must be reset");
    };

    // Middle file deleted.
    let (log, mut table) = setup("parents-reset-middle");
    std::fs::remove_file(log.dir().join(F2)).unwrap();
    log.add(F3, &lines(&[exec(4, 404, 9407, "/usr/bin/true")]));
    check_resets(&mut table, &log.dir(), F3, log.at(F3, 1).offset);

    // File inserted between F1 and F3.
    let log = Log::new("parents-reset-insert");
    log.add(F1, &lines(&[zsh(1)]));
    log.add(F3, &lines(&[exec(2, 403, 9405, "/bin/sh")]));
    let mut table = Table::default();
    for a in log.lines() {
        read(&mut table, &log.dir(), &a);
    }
    log.add(F2, &lines(&[exec(3, 402, 9403, "/bin/bash")]));
    log.add(F3, &lines(&[exec(4, 404, 9407, "/usr/bin/true")]));
    check_resets(&mut table, &log.dir(), F3, log.at(F3, 1).offset);

    // Front file expired, surviving front file replaced with a new inode of the same length.
    let (log, mut table) = setup("parents-reset-inode");
    std::fs::remove_file(log.dir().join(F1)).unwrap();
    let f2_bytes = std::fs::read(log.dir().join(F2)).unwrap();
    let tmp = log.dir().join("tmp-replace");
    std::fs::write(&tmp, &f2_bytes).unwrap();
    std::fs::rename(&tmp, log.dir().join(F2)).unwrap();
    log.add(F3, &lines(&[exec(4, 404, 9407, "/usr/bin/true")]));
    check_resets(&mut table, &log.dir(), F3, log.at(F3, 1).offset);

    // Front file expired, surviving earlier file grown.
    let (log, mut table) = setup("parents-reset-grow");
    std::fs::remove_file(log.dir().join(F1)).unwrap();
    log.add(F2, &lines(&[exec(4, 404, 9407, "/usr/bin/true")]));
    log.add(F3, &lines(&[exec(5, 405, 9409, "/usr/bin/true")]));
    check_resets(&mut table, &log.dir(), F3, log.at(F3, 1).offset);

    // Front file expired, standing file truncated while advancing to F4.
    let (log, mut table) = setup("parents-reset-trunc");
    std::fs::remove_file(log.dir().join(F1)).unwrap();
    std::fs::write(log.dir().join(F3), "").unwrap();
    log.add(F4, &lines(&[exec(4, 404, 9407, "/usr/bin/true")]));
    check_resets(&mut table, &log.dir(), F4, 0);

    // Front file expired, place moved backwards in surviving files.
    let (log, mut table) = setup("parents-reset-back");
    std::fs::remove_file(log.dir().join(F1)).unwrap();
    check_resets(&mut table, &log.dir(), F3, 0);

    // Every file the table read is gone (no anchor remains).
    let (log, mut table) = setup("parents-reset-all");
    for f in [F1, F2, F3] {
        std::fs::remove_file(log.dir().join(f)).unwrap();
    }
    log.add(F4, &lines(&[exec(4, 404, 9407, "/usr/bin/true")]));
    check_resets(&mut table, &log.dir(), F4, 0);
}

/// A segment cut — either a new run of the collector or sequence numbering starting over — clears
/// interned program paths alongside process entries so paths never leak across restarts.
#[test]
fn a_segment_cut_clears_interned_paths_alongside_entries() {
    let log = Log::new("parents-cut-paths");
    let old_prog = "/opt/old/only-in-segment-1";
    let mid_prog = "/opt/mid/only-in-segment-2";
    let new_prog = "/opt/new/only-in-segment-3";
    log.add(
        F1,
        &lines(&[exec(1, 401, 9401, old_prog), exec(2, 402, 9403, "/bin/zsh")]),
    );
    log.add(
        RUN2,
        &lines(&[
            exec(1, 501, 9501, "/bin/zsh"),
            exec(2, 502, 9503, mid_prog).by(501, 9501),
            // Sequence number drops back to 1 within the same run: another segment cut.
            exec(1, 601, 9601, "/bin/zsh"),
            exec(2, 602, 9603, new_prog).by(601, 9601),
        ]),
    );

    let dir = log.dir();
    let mut table = Table::default();
    read(&mut table, &dir, &log.at(F1, 0));
    read(&mut table, &dir, &log.at(F1, 1));
    assert!(table.path_of.contains_key(old_prog));

    // Cut by new collector run (RUN2).
    read(&mut table, &dir, &log.at(RUN2, 0));
    let p = read(&mut table, &dir, &log.at(RUN2, 1));
    assert_eq!((p.found, program(&p)), (Found::OwnStart, Some("/bin/zsh")));
    assert!(!table.path_of.contains_key(old_prog));
    assert!(!table.paths.iter().any(|p| p.as_ref() == old_prog));
    assert_eq!(table.paths.len(), table.path_of.len());

    // Cut by sequence numbering restarting within RUN2.
    read(&mut table, &dir, &log.at(RUN2, 2));
    let p = read(&mut table, &dir, &log.at(RUN2, 3));
    assert_eq!((p.found, program(&p)), (Found::OwnStart, Some("/bin/zsh")));
    assert!(!table.path_of.contains_key(mid_prog));
    assert!(!table.paths.iter().any(|p| p.as_ref() == mid_prog));
    assert!(table.path_of.contains_key(new_prog));
    assert_eq!(table.paths.len(), table.path_of.len());
}
