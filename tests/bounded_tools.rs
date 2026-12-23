//! End-to-end CLI promises for bounded external tools: hung tools fail within their limit and
//! are stopped, flooding tools stop at their cap, a wrapper that prints a prefix and leaves a
//! writer holding output open fails instead of returning a partial reading, a stopped background
//! check leaves no tool behind, and normal tools give the same reading as before.

mod common;

use serde_json::Value;
use std::ffi::CString;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// Generous upper bound for every subprocess wait in this test file so no regression can hang.
const TEST_WAIT: Duration = Duration::from_secs(30);

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "immunity-bounded-tools-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn tool(&self, name: &str, body: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Observes a grandchild's liveness through a FIFO it holds open, without signalling any PID.
struct PipeWatch {
    path: PathBuf,
    reader: std::fs::File,
    keep_open: Option<std::fs::File>,
}

impl PipeWatch {
    fn new(path: PathBuf) -> Self {
        let cpath = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: valid NUL-terminated path for mkfifo.
        assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);
        let reader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path)
            .unwrap();
        let keep_open = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path)
            .unwrap();
        Self {
            path,
            reader,
            keep_open: Some(keep_open),
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn expect_byte(&mut self, expected: u8, limit: Duration) {
        let end = Instant::now() + limit;
        let mut b = [0u8; 1];
        loop {
            match self.reader.read(&mut b) {
                Ok(1) => {
                    assert_eq!(b[0], expected, "unexpected byte on test pipe");
                    self.keep_open = None;
                    return;
                }
                Ok(0) => panic!("test pipe reached EOF before byte {expected:?}"),
                Ok(_) => unreachable!(),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < end,
                        "timed out waiting for byte {expected:?}"
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => panic!("test pipe read failed: {e}"),
            }
        }
    }

    fn expect_eof(&mut self, limit: Duration) {
        if self.keep_open.is_some() {
            self.expect_byte(b'R', limit);
        }
        let end = Instant::now() + limit;
        let mut buf = [0u8; 16];
        loop {
            match self.reader.read(&mut buf) {
                Ok(0) => return,
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < end, "child holding test pipe did not exit");
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => panic!("test pipe read failed: {e}"),
            }
        }
    }
}

fn set_nonblocking(fd: std::os::fd::RawFd) {
    // SAFETY: fcntl on an open pipe descriptor owned by this test process.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    assert!(flags >= 0);
    assert!(unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } >= 0);
}

/// Bound on reaping a killed test subprocess in `OwnedChild::drop`.
const DROP_WAIT: Duration = Duration::from_secs(2);

/// Owns a spawned test child leading its own process group (`process_group(0)`) and kills+reaps
/// it within `DROP_WAIT` on drop if not yet reaped.
struct OwnedChild {
    child: std::process::Child,
    pgid: libc::pid_t,
    reaped: bool,
}

impl OwnedChild {
    fn wrap(child: std::process::Child) -> Self {
        let pgid = child.id() as libc::pid_t;
        Self {
            child,
            pgid,
            reaped: false,
        }
    }

    fn spawn(cmd: &mut Command) -> Self {
        let child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .unwrap();
        Self::wrap(child)
    }

    fn try_wait(&mut self) -> Option<std::process::ExitStatus> {
        let st = self.child.try_wait().unwrap();
        if st.is_some() {
            self.reaped = true;
        }
        st
    }
}

impl Drop for OwnedChild {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.child.kill();
            // SAFETY: `child` is an unreaped direct child leading its own process group.
            unsafe { libc::kill(-self.pgid, libc::SIGKILL) };
            let end = Instant::now() + DROP_WAIT;
            while matches!(self.child.try_wait(), Ok(None)) && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(5));
            }
            self.reaped = true;
        }
    }
}

/// Runs `cmd` in its own process group with a strict `limit`, reading stdout and stderr without
/// blocking. If `limit` expires, `OwnedChild::drop` kills the child and its group and waits
/// within `DROP_WAIT` while the assertion panics, so no test can hang or leak a subprocess.
fn run_bounded(cmd: &mut Command, limit: Duration) -> Output {
    let deadline = Instant::now() + limit;
    let mut owned = OwnedChild::spawn(cmd);
    let mut out_pipe = owned.child.stdout.take();
    let mut err_pipe = owned.child.stderr.take();
    if let Some(p) = &out_pipe {
        set_nonblocking(p.as_raw_fd());
    }
    if let Some(p) = &err_pipe {
        set_nonblocking(p.as_raw_fd());
    }
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();

    loop {
        if out_pipe.is_none()
            && err_pipe.is_none()
            && let Some(st) = owned.try_wait()
        {
            return Output {
                status: st,
                stdout,
                stderr,
            };
        }
        let now = Instant::now();
        assert!(now < deadline, "test subprocess exceeded {limit:?}");
        let slice = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(20));
        let mut fds = [libc::pollfd {
            fd: 0,
            events: 0,
            revents: 0,
        }; 2];
        let mut nfds = 0usize;
        let (mut out_idx, mut err_idx) = (None, None);
        if let Some(p) = &out_pipe {
            out_idx = Some(nfds);
            fds[nfds] = libc::pollfd {
                fd: p.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            nfds += 1;
        }
        if let Some(p) = &err_pipe {
            err_idx = Some(nfds);
            fds[nfds] = libc::pollfd {
                fd: p.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            nfds += 1;
        }
        if nfds == 0 {
            std::thread::sleep(slice.min(Duration::from_millis(5)));
            continue;
        }
        let ms = slice.as_millis().clamp(1, i32::MAX as u128) as i32;
        // SAFETY: `fds[..nfds]` is initialized for the duration of poll.
        let _ = unsafe { libc::poll(fds.as_mut_ptr(), nfds as libc::nfds_t, ms) };

        let mut tmp = [0u8; 8192];
        if let Some(i) = out_idx
            && fds[i].revents != 0
            && let Some(p) = out_pipe.as_mut()
        {
            match p.read(&mut tmp) {
                Ok(0) => out_pipe = None,
                Ok(n) => stdout.extend_from_slice(&tmp[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => panic!("stdout read failed: {e}"),
            }
        }
        if let Some(i) = err_idx
            && fds[i].revents != 0
            && let Some(p) = err_pipe.as_mut()
        {
            match p.read(&mut tmp) {
                Ok(0) => err_pipe = None,
                Ok(n) => stderr.extend_from_slice(&tmp[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => panic!("stderr read failed: {e}"),
            }
        }
    }
}

fn immunity_cmd(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_immunity"));
    cmd.env_clear()
        .env("HOME", home)
        .env("PATH", "/usr/bin:/bin")
        .current_dir(home);
    cmd
}

/// Runs `immunity run` with invented home, store and inputs, `--curl /usr/bin/false`, and the
/// given `--brew` and `--tailscale` stand-in paths, bounded by `TEST_WAIT`.
fn run_with_tools(dir: &Scratch, brew: &Path, tailscale: &Path) -> Output {
    let store = dir.join("store.db");
    let mut cmd = immunity_cmd(&dir.0);
    cmd.args([
        "run",
        "--dscl",
        common::DSCL,
        "--crontab",
        common::CRONTAB,
        "--security",
        common::SECURITY,
        "--machine-name",
        "invented-mac",
        "--store",
    ])
    .arg(&store)
    .args(["--curl", "/usr/bin/false"])
    .arg("--brew")
    .arg(brew)
    .arg("--tailscale")
    .arg(tailscale)
    .arg("--servers-input")
    .arg(dir.join("no-servers"))
    .arg("--checkouts-root")
    .arg(dir.join("no-checkouts"))
    .arg("--threats-input")
    .arg(dir.join("no-threats"))
    .arg("--osv-crates-input")
    .arg(dir.join("no-crates.zip"))
    .arg("--osv-npm-input")
    .arg(dir.join("no-npm.zip"))
    .arg("--osv-pypi-input")
    .arg(dir.join("no-pypi.zip"))
    .arg("--osv-go-input")
    .arg(dir.join("no-go.zip"))
    .arg("--system-root")
    .arg(dir.join("no-system"));
    let out = run_bounded(&mut cmd, TEST_WAIT);
    assert!(
        out.status.success(),
        "immunity run failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn status_json(dir: &Scratch) -> Value {
    let mut cmd = immunity_cmd(&dir.0);
    cmd.args(["status", "--json", "--system-root"])
        .arg(dir.join("no-system"))
        .arg("--store")
        .arg(dir.join("store.db"));
    let out = run_bounded(&mut cmd, TEST_WAIT);
    assert!(
        out.status.success(),
        "immunity status failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn coverage_problem<'a>(status: &'a Value, reader: &str) -> Option<&'a Value> {
    status["coverage"]["problems"]
        .as_array()
        .expect("coverage.problems array")
        .iter()
        .find(|row| row["reader"] == reader)
}

fn machine_json(dir: &Scratch) -> Value {
    let mut cmd = immunity_cmd(&dir.0);
    cmd.args(["machine", "machine:invented-mac", "--json", "--store"])
        .arg(dir.join("store.db"));
    let out = run_bounded(&mut cmd, TEST_WAIT);
    assert!(
        out.status.success(),
        "immunity machine failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

const VALID_BREW: &str = r#"{"formulae":[{"full_name":"example-tool","tap":"homebrew/core","installed":[{"version":"1.2.3"}]}],"casks":[]}"#;
const VALID_TAILSCALE: &str = r#"{"BackendState":"Running","Peer":{"nodekey:invented":{"HostName":"example-box","DNSName":"example-box.example-tail.ts.net.","TailscaleIPs":["100.64.0.9"],"OS":"linux"}}}"#;

#[test]
fn a_hung_tool_fails_the_reading_within_its_limit_and_leaves_no_process() {
    let dir = Scratch::new("hung");
    let mut tool_pipe = PipeWatch::new(dir.join("tool.fifo"));
    let brew = dir.tool("brew", &format!("printf '%s\\n' '{VALID_BREW}'"));
    let tailscale = dir.tool(
        "tailscale",
        &format!(
            "case \"$1\" in --socket=*) exit 1 ;; esac\n\
             exec 3>'{}'; printf 'R' >&3; exec /bin/sleep 20",
            tool_pipe.path().display(),
        ),
    );

    let start = Instant::now();
    run_with_tools(&dir, &brew, &tailscale);
    let elapsed = start.elapsed();

    // tailnet's limit is 10 s; the whole run finishes within 10 s plus a small margin.
    assert!(
        elapsed >= Duration::from_secs(10),
        "returned before tailnet's 10 s limit: {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(18),
        "run took too long past tailnet's 10 s limit: {elapsed:?}"
    );
    tool_pipe.expect_eof(Duration::from_secs(3));

    let status = status_json(&dir);
    assert!(
        status["coverage"]["failed"].as_u64().unwrap_or(0) >= 1,
        "{status}"
    );
    let row = coverage_problem(&status, "tailnet")
        .unwrap_or_else(|| panic!("no tailnet problem in status: {status}"));
    assert_eq!(row["class"], "failed");
    let reason = row["reason_text"].as_str().unwrap_or("");
    assert!(
        reason.contains("no answer in 10 seconds"),
        "unexpected tailnet reason: {reason}"
    );
    let failed_item = status["not_covered"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["class"] == "failed" && c["fault"] == true);
    assert!(
        failed_item,
        "status not_covered missed failed reading: {status}"
    );
    assert_eq!(status["this_mac"]["state"], "watched_in_part");
}

#[test]
fn a_tool_that_floods_output_fails_the_reading_in_bounded_time() {
    let dir = Scratch::new("flood");
    let mut brew_pipe = PipeWatch::new(dir.join("brew.fifo"));
    // 33 MiB exceeds brew's 32 MiB stdout cap; stops immediately without reading all of /dev/zero.
    let brew = dir.tool(
        "brew",
        &format!(
            "exec 3>'{}'; printf 'R' >&3\n\
             /usr/bin/head -c 35000000 /dev/zero; exec /bin/sleep 20",
            brew_pipe.path().display(),
        ),
    );
    // 256 KiB on stderr exceeds tailscale's 64 KiB stderr cap.
    let tailscale = dir.tool(
        "tailscale",
        "/usr/bin/head -c 262144 /dev/zero >&2; exec /bin/sleep 10",
    );

    let start = Instant::now();
    run_with_tools(&dir, &brew, &tailscale);
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(15),
        "flooding tools held up the run: {elapsed:?}"
    );
    brew_pipe.expect_eof(Duration::from_secs(3));

    let status = status_json(&dir);
    let brew_row = coverage_problem(&status, "brew")
        .unwrap_or_else(|| panic!("no brew problem in status: {status}"));
    assert_eq!(brew_row["class"], "failed");
    assert!(
        brew_row["reason_text"]
            .as_str()
            .unwrap_or("")
            .contains("exceeded the cap"),
        "{brew_row}"
    );

    let ts_row = coverage_problem(&status, "tailnet")
        .unwrap_or_else(|| panic!("no tailnet problem in status: {status}"));
    assert_eq!(ts_row["class"], "failed");
    assert!(
        ts_row["reason_text"]
            .as_str()
            .unwrap_or("")
            .contains("exceeded the cap"),
        "{ts_row}"
    );
}

#[test]
fn a_wrapper_that_prints_a_prefix_leaves_a_writer_and_exits_zero_fails_the_reading() {
    let dir = Scratch::new("held-open");
    let mut writer_pipe = PipeWatch::new(dir.join("writer.fifo"));
    let ready = dir.join("ready");
    let brew = dir.tool("brew", &format!("printf '%s\\n' '{VALID_BREW}'"));
    // tailscale prints a valid JSON prefix, leaves a short-lived child holding stdout open past
    // the 10 s limit (self-ending after 12 s), and exits 0. The reading must fail with "still
    // held open" instead of accepting the prefix.
    let tailscale = dir.tool(
        "tailscale",
        &format!(
            "case \"$1\" in --socket=*) exit 1 ;; esac\n\
             (exec 3>'{}'; printf 'R' >&3; : > '{}'; exec /bin/sleep 12) &\n\
             while [ ! -f '{}' ]; do /bin/sleep 0.01; done\n\
             printf '%s\\n' '{VALID_TAILSCALE}'; exit 0",
            writer_pipe.path().display(),
            ready.display(),
            ready.display(),
        ),
    );

    let start = Instant::now();
    run_with_tools(&dir, &brew, &tailscale);
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_secs(10) && elapsed < Duration::from_secs(18),
        "unexpected duration for held-open output: {elapsed:?}"
    );
    writer_pipe.expect_eof(Duration::from_secs(5));

    let status = status_json(&dir);
    let row = coverage_problem(&status, "tailnet")
        .unwrap_or_else(|| panic!("expected tailnet failure when output was held open: {status}"));
    assert_eq!(row["class"], "failed");
    let reason = row["reason_text"].as_str().unwrap_or("");
    assert!(
        reason.contains("output was still held open"),
        "unexpected tailnet reason: {reason}"
    );
}

#[test]
fn a_stopped_background_check_leaves_no_tool_behind() {
    let dir = Scratch::new("bg-check-stops-tools");
    let mut tool_pipe = PipeWatch::new(dir.join("curl.fifo"));
    let curl = dir.tool(
        "curl",
        &format!(
            "(exec 3>'{}'; printf 'R' >&3; exec /bin/sleep 20) & wait",
            tool_pipe.path().display()
        ),
    );
    let parent = std::process::id().to_string();
    let mut check = OwnedChild::wrap(
        immunity_cmd(&dir.0)
            .args([
                "--background-check",
                &parent,
                "run",
                "--dscl",
                common::DSCL,
                "--crontab",
                common::CRONTAB,
                "--security",
                common::SECURITY,
                "--machine-name",
                "invented-mac",
                "--store",
            ])
            .arg(dir.join("store.db"))
            .arg("--curl")
            .arg(&curl)
            .arg("--brew")
            .arg(dir.join("no-brew"))
            .arg("--tailscale")
            .arg(dir.join("no-tailscale"))
            .arg("--servers-input")
            .arg(dir.join("no-servers"))
            .arg("--checkouts-root")
            .arg(dir.join("no-checkouts"))
            .arg("--system-root")
            .arg(dir.join("no-system"))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .unwrap(),
    );
    let lifetime = check.child.stdin.take().unwrap();
    // Wait until the background check has started our stand-in curl.
    tool_pipe.expect_byte(b'R', Duration::from_secs(10));
    // Close the lifetime pipe as a dying watcher does: background::supervise ends the check's
    // process group, which stops curl and its child because Run keeps tools in the caller's group.
    drop(lifetime);
    tool_pipe.expect_eof(Duration::from_secs(5));
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        if check.try_wait().is_some() {
            break;
        }
        assert!(Instant::now() < end, "background check did not exit");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn tools_that_answer_in_time_produce_the_same_reading_as_before() {
    let dir = Scratch::new("normal");
    let brew = dir.tool("brew", &format!("printf '%s\\n' '{VALID_BREW}'"));
    let tailscale = dir.tool("tailscale", &format!("printf '%s\\n' '{VALID_TAILSCALE}'"));

    run_with_tools(&dir, &brew, &tailscale);

    let status = status_json(&dir);
    assert!(coverage_problem(&status, "brew").is_none(), "{status}");
    assert!(coverage_problem(&status, "tailnet").is_none(), "{status}");
    let machine = machine_json(&dir);
    assert!(
        machine.to_string().contains("example-tool"),
        "brew package missing: {machine}"
    );
    // Both tools' facts reached the store.
    let mut owner_cmd = immunity_cmd(&dir.0);
    owner_cmd
        .args(["owner", "--json", "--store"])
        .arg(dir.join("store.db"));
    let owner_out = run_bounded(&mut owner_cmd, TEST_WAIT);
    assert!(owner_out.status.success());
    let owner: Value = serde_json::from_slice(&owner_out.stdout).unwrap();
    assert!(
        owner["machines"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["machine_text"] == "example-box"),
        "{owner}"
    );
}
