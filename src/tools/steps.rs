//! The steps of one turn of `Run::output_with_stdin`: waiting on the pipes still open, and moving
//! bytes through one that is ready. The tool and its pipes stay the caller's, which closes a pipe
//! that is done with and stops the tool when a step fails.

use super::*;
use std::process::{ChildStderr, ChildStdin, ChildStdout};

/// Waits up to `slice` on the pipes still open: which of standard input, standard output and
/// standard error `poll(2)` reported on, in this order. `None`, with no wait, when none is open.
pub(super) fn poll_open(
    stdin: &Option<ChildStdin>,
    stdout: &Option<ChildStdout>,
    stderr: &Option<ChildStderr>,
    slice: Duration,
) -> io::Result<Option<[bool; 3]>> {
    let mut fds = [libc::pollfd {
        fd: 0,
        events: 0,
        revents: 0,
    }; 3];
    let mut nfds = 0usize;
    let (mut in_idx, mut out_idx, mut err_idx) = (None, None, None);
    if let Some(p) = stdin {
        in_idx = Some(nfds);
        fds[nfds] = libc::pollfd {
            fd: p.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        nfds += 1;
    }
    if let Some(p) = stdout {
        out_idx = Some(nfds);
        fds[nfds] = libc::pollfd {
            fd: p.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        nfds += 1;
    }
    if let Some(p) = stderr {
        err_idx = Some(nfds);
        fds[nfds] = libc::pollfd {
            fd: p.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        nfds += 1;
    }

    if nfds == 0 {
        return Ok(None);
    }
    poll_fds(&mut fds[..nfds], slice)?;
    let ready = |idx: Option<usize>| idx.is_some_and(|idx| fds[idx].revents != 0);
    Ok(Some([ready(in_idx), ready(out_idx), ready(err_idx)]))
}

/// Writes once to `pipe` from `bytes` at `pos`, which it moves on; `written` is set with the last
/// byte. Whether the pipe is done with: every byte is written, or the tool closed its end.
pub(super) fn feed(
    pipe: &mut ChildStdin,
    bytes: &[u8],
    pos: &mut usize,
    written: &mut bool,
) -> Result<bool, Failed> {
    match write_once(pipe, &bytes[*pos..]) {
        WriteOutcome::Wrote(n) => {
            *pos += n;
            *written = *pos == bytes.len();
            Ok(*written)
        }
        WriteOutcome::Again => Ok(false),
        WriteOutcome::Closed => Ok(true),
        WriteOutcome::Err(e) => Err(Failed::Io(e)),
    }
}

/// Reads once from `pipe`, the tool's `stream`, into `buf`, which may hold `cap` bytes. Whether the
/// pipe is done with: it is at its end.
pub(super) fn take_in(
    pipe: &mut impl Read,
    buf: &mut Vec<u8>,
    cap: Option<u64>,
    stream: Stream,
) -> Result<bool, Failed> {
    let cap = cap.unwrap_or(0);
    match read_once(pipe, buf, cap) {
        ReadOutcome::Read | ReadOutcome::WouldBlock => Ok(false),
        ReadOutcome::Eof => Ok(true),
        ReadOutcome::Over => Err(Failed::Over { stream, cap }),
        ReadOutcome::Err(e) => Err(Failed::Io(e)),
    }
}
