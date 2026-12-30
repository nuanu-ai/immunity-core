# The event level

Without the optional collector, Immunity Core sees files, installed software and 30-second samples of running programs. The collector adds program starts with command lines, files created and renamed, extended attributes removed, Gatekeeper user overrides, items added to what starts by itself and sign-ins over SSH (where macOS gives them), letting published SigmaHQ and Elastic rules for macOS evaluate on this Mac.

The collector requires macOS 15 or later, as the core does, and runs under `ai.nuanu.immunity.core`.

## Install and remove

`scripts/collector/install` replaces the four jobs described below with Immunity Events. It keeps the log and, unless you give `--log-gib`, its cap. Recording stops during installation. To resume, give Immunity Events Full Disk Access in System Settings. The install ends once macOS has refused the collector or its first line is in the log, and says which. If recording was off or paused, it stays that way. While Immunity Events is installed, `scripts/event-level/install` and `scripts/event-level/uninstall` refuse to run.

A person's pause stops the recording and keeps the log until the same person lifts it: `immunity on`, an install over the installed collector and a restart of the Mac leave it. The first command sets it. The second turns the recording on: it lifts the pause, also one carried over from the earlier jobs, and a stop by `immunity off`. With no collector running both still save the state, which the collector reads when it starts.

```sh
sudo /bin/sh "/Library/Application Support/ai.nuanu.immunity.core/pause"
sudo /bin/sh "/Library/Application Support/ai.nuanu.immunity.core/pause" --lift
```

To remove Immunity Events and its log, run `sudo /bin/sh "/Library/Application Support/ai.nuanu.immunity.core/uninstall"`. The removal leaves the watcher of your account, which `immunity off` stops, and the entry of Immunity Events under Full Disk Access, which macOS keeps for a removed app.

To install the four jobs from a checkout you trust, build the filter first.

```sh
cargo build --release
sudo /bin/sh scripts/event-level/install      # optional: --log-gib <n>, --filter <path>
```

The collector's filter is a program of the core, `immunity-filter`, and `install` copies it into the root-only folder. Without `--filter` it takes `target/release/immunity-filter` of the checkout `install` lies in; `--filter <path>` names a built one elsewhere, as a package does. When neither is a regular executable file, `install` stops before it changes anything and says to run `cargo build --release` or to give `--filter`.

A package installer running as root can pass `--reader <uid>` (`500` to `2147483647`) to pick the reading account; otherwise `install` uses the account that ran `sudo`. Re-running `install` updates the collector while keeping logs and any installed cap (unless `--log-gib` is given). For transitions from older builds or packages, see [updating and removing](reference.md#updating-and-removing).

Removal without arguments needs no checkout because `install` copies the removal script into the installed folder:

```sh
sudo /bin/sh "/Library/Application Support/ai.nuanu.immunity.core/event-level/uninstall"
```

To stop the collector from recording while keeping its log, run `scripts/event-level/uninstall --keep-log` of this version. A copy installed or shipped before this version ignores `--keep-log` and removes the log.

```sh
sudo /bin/sh scripts/event-level/uninstall --keep-log
```

- With `--keep-log`: stops and unloads `ai.nuanu.immunity.core.event-filter` and `ai.nuanu.immunity.core.eslogger`, deletes their property lists from `/Library/LaunchDaemons`, and empties `event-level/off/` (so a later `immunity on` does not restart a recording the person paused), leaving `ai.nuanu.immunity.core.event-tidy` and `ai.nuanu.immunity.core.event-switch` loaded with their property lists and cap and leaving `/Library/Application Support/ai.nuanu.immunity.core/event-level/` whole (the log, notes and scripts). Immunity Core tells a paused collector from a removed one by the cleanup job's property list (`/Library/LaunchDaemons/ai.nuanu.immunity.core.event-tidy.plist`): while `ai.nuanu.immunity.core.eslogger.plist` is absent and `ai.nuanu.immunity.core.event-tidy.plist` is present, `immunity status` and `immunity matches` report `paused`, any whole lines still unread in the kept log are read to the end, `immunity matches` keeps returning matches with their events under the same numbers without counting the stop as a loss, and `ai.nuanu.immunity.core.event-tidy` keeps enforcing retention by age and cap (deleting files untouched for 24 hours with their matches, as while running). Re-running `install` without `--log-gib` keeps the cap from the tidy job's property list and records again into the same log folder; retention by age and cap applies as always. The new run of the collector after the pause is counted as a restart, as any new run is ([Losses](#losses)). `--keep-log` refuses a collector whose cleanup job's property list is missing or not a file, as after a removal cut short: it stops nothing, says so on stderr and exits 1, because without either property list Immunity Core takes the collector as removed and lets the log's matches go. Run `install` to make it whole first.
- Without arguments: stops and unloads all four launch daemons (including the recording switch), deletes their property lists, and deletes `/Library/Application Support/ai.nuanu.immunity.core/event-level/` (including all scripts, notes, logs, `off/` and `switch/`) and its parent folder if empty. Once both `ai.nuanu.immunity.core.eslogger.plist` and `ai.nuanu.immunity.core.event-tidy.plist` are gone, the next reading lets the held log and its recorded matches go uncharged.
- Stopping and starting without a password: `immunity off` asks `ai.nuanu.immunity.core.event-switch` over its local Unix socket to move the two recording property lists into `event-level/off/` and unload the filter and `eslogger` while leaving the cleanup job running. `immunity on` asks the same switch to move those property lists back and load them again. A recording paused with `uninstall --keep-log` has no property lists in `event-level/off/`, so `immunity on` leaves it paused. A collector installed before this change has no switch socket; reinstall to add it.

Grant Full Disk Access to `/usr/bin/eslogger` in System Settings, Privacy & Security, Full Disk Access; without it, `eslogger` exits at once and records nothing. If `eslogger` is not listed there after refusal, click `+`, press Cmd-Shift-G, and enter `/usr/bin/eslogger`.

`install` waits up to 10 seconds and prints one result line:

| Result | Meaning | Next step |
|---|---|---|
| `RESULT: RUNNING` | Starts and file events are recording | Check `immunity status` |
| `RESULT: RUNNING IN PART` | Starts recorded; no file event in 10 s | Run `immunity run`, then `immunity status` |
| `RESULT: INSTALLED, ONE STEP LEFT` | Full Disk Access refused | Enable `/usr/bin/eslogger` in Full Disk Access |
| `RESULT: INSTALLED, NOT RECORDING YET` | Nothing written in 10 s, no refusal | Run `immunity run`, then `immunity status` |

## What runs as root

`scripts/collector/install` installs Immunity Events as one root daemon, `ai.nuanu.immunity.core.collector`. It starts `eslogger`, filters events, rotates and trims the same log and answers the same switch socket. Its `--log-gib` argument sets the cap in GiB. In `event-level/`, `recording` holds `off` or `paused` when stopped and is absent when recording.

The install stops and removes an earlier collector before it loads this one. While an earlier recording or cleanup property list remains, the core reads the earlier jobs.

The earlier four launch daemons run as root under `/Library/LaunchDaemons`, invoking macOS binaries and the core's own filter, `immunity-filter`, by absolute path. `immunity` never runs as root; it reads the log and talks to the switch socket as the unprivileged user. `immunity-filter` is a separate program of the same crate: it shares no module with `immunity`, parses with `serde` and `serde_json`, reads standard input and the pipe of [connections](#connections), writes standard output, and asks macOS how much memory `eslogger` holds, one call through `libc`. It opens nothing else.

| Label | Program | Role |
|---|---|---|
| `ai.nuanu.immunity.core.eslogger` | `/usr/bin/eslogger exec create rename` (plus `deleteextattr` and `gatekeeper_user_override` when listed by `eslogger --list-events`; never `btm_launch_item_add`, `openssh_login` or `fork`, which only Immunity Events asks for) | Streams Endpoint Security JSON into the FIFO; started by the filter, which asks `launchd` to stop it on exit |
| `ai.nuanu.immunity.core.event-filter` | `immunity-event-filter collect.sh` | Starts `eslogger` on the FIFO, filters fields with `immunity-filter`, rotates logs with `/usr/sbin/rotatelogs`, and asks `launchd` to stop `eslogger` on exit |
| `ai.nuanu.immunity.core.event-tidy` | `immunity-log-cleanup tidy-job.sh` (every minute) | Asks `launchd` to stop `eslogger` when it finds it running with the filter gone (skipping the check if the shared switch lock is held), then runs `tidy.sh` to delete logs by age and byte cap and trim error logs |
| `ai.nuanu.immunity.core.event-switch` | `immunity-event-switch switch.zsh` (socket-activated) | Activated by `launchd` on connections to `switch/sock`; reads one byte (`0` stop, `1` start) and runs `recording.sh` under `run/switch.lock` so `immunity off` and `immunity on` stop and start recording without a password |

`ai.nuanu.immunity.core.eslogger` has neither `RunAtLoad` nor `KeepAlive`. Because `launchd` creates a regular file when `StandardOutPath` is missing (`launchd.plist(5)`), starting `eslogger` only from `collect.sh` prevents uncapped raw output (including process environments) from reaching disk. An `eslogger` with no reader was seen to keep its output in memory without bound, so whenever the filter ends `collect.sh` asks `launchd` to stop `ai.nuanu.immunity.core.eslogger` with `launchctl kill SIGTERM`, asks again with `launchctl kill SIGKILL` and writes one line on `scripts.err` if `eslogger` still runs after five seconds, and then waits for the pipeline to end on EOF. Every minute `tidy-job.sh` checks whether `eslogger` is known to run while `ai.nuanu.immunity.core.event-filter` is known not to, asks `launchd` to stop `eslogger` with `launchctl kill SIGTERM`, and notes that on stderr (`scripts.err`); if the filter's state cannot be read, it leaves `eslogger` alone and notes that on stderr. A stop request can fail, and if the filter is killed without running its shell (such as `SIGKILL`) while `ai.nuanu.immunity.core.event-tidy` is switched off too, nothing asks `launchd` to stop `eslogger`. `immunity-event-filter` and `immunity-log-cleanup` wrap `/bin/sh` so Login Items & Extensions shows those names instead of `sh`; `eslogger` runs directly so its Full Disk Access applies.

Scripts under `scripts/event-level/` are their own description:

- `install`: checks root-only ownership on `/`, `/Library`, `/Library/Application Support`, `/Library/LaunchDaemons`, and its parent folder; installs scripts, plists and `immunity-filter` (owned by root, mode `755`), and removes the `filter.jq` an earlier collector ran; sets ACLs on `log/` and `switch/`; asks Time Machine to exclude the log folder; empties `off/`; writes `collects`; stops old jobs (filter before `eslogger`) and loads all four daemons under `run/switch.lock`.
- `uninstall`: under `run/switch.lock`, unloads all four daemons and deletes their plists and `event-level/` (or with `--keep-log`, unloads `event-filter` then `eslogger`, deletes their two plists, empties `off/`, and leaves `event-tidy`, `event-switch` and `event-level/` in place).
- `recording.sh`: shared stopping (`event-filter`, wait, `eslogger`, wait) and loading (`eslogger`, then `event-filter`) used by `install`, `uninstall`, and `switch.zsh`, plus moving the two recording property lists between `/Library/LaunchDaemons` and `off/` with `mv` so modification times stay intact.
- `switch.zsh`: `/bin/zsh -f` socket handler using `zsh/system` `sysread` with a byte and time bound; refuses anything other than a single `0` or `1` before taking `run/switch.lock`, runs `recording.sh` cut off from the connection with output sent to `scripts.err`, and replies with one short status word after releasing the lock.
- `collect.sh`: makes the FIFO, and the one for [connections](#connections), if absent, kickstarts `eslogger`, pipes `immunity-filter` into `rotatelogs`, and asks `launchd` to stop `eslogger` and waits for the pipeline to drain whenever the filter ends.
- `immunity-filter` (built from `src/bin/immunity-filter.rs`, not kept in this folder): allowlist filter keeping only fields Immunity Core reads, which ends its run when `eslogger` holds more than 1 GiB ([When the collector falls behind](#when-the-collector-falls-behind)).
- `rotated.sh`: rotation hook reading the cap from the tidy plist and calling `tidy.sh`.
- `tidy-job.sh`: tries `run/switch.lock` without waiting and, when free, checks whether `eslogger` runs while the filter is known not to, asks `launchd` to stop it and writes one line to `scripts.err` if so (or notes an unreadable filter state without stopping `eslogger`), releases the lock, and runs `tidy.sh`.
- `tidy.sh`: enforces 24-hour age and cap retention under `tidy.lock`, and trims error logs.
- `immunity-event-filter`, `immunity-log-cleanup`, `immunity-event-switch`: `/bin/sh` wrappers giving readable Login Items names.

Installed locations: `/Library/Application Support/ai.nuanu.immunity.core/event-level/` (root-writable only; scripts, `collects`, `uninstall`, `run/events.fifo` mode `600`, `run/switch.lock`, `off/` mode `700`, `switch/sock` inside mode `700` `switch/` with a search ACL for the reader, `log/`) and `/Library/LaunchDaemons/ai.nuanu.immunity.core.{eslogger,event-filter,event-tidy,event-switch}.plist`. Once installed, nothing running as root executes from a user-writable path, and the collector acts only on its FIFO, its own recording property lists and its own jobs.

## What is recorded, and what never is

`immunity-filter` keeps an explicit allowlist of fields, so fields Apple adds are not written. Every value passes a shape check (string, whole number written as one, digits only, from `0` to `2^53 - 1`, boolean, or string list; anything else becomes `null`, including a number with a fraction, an exponent or a minus sign whatever its value, such as `1.0` or `1e3`, which `jq` took as whole), and `audit_token` is accepted as an object or 8-element `audit_token_t` array. See `src/bin/immunity-filter.rs` and `contract/immunity/v1/event.proto` (`Process`, `Identity`, `ProgramStart`, `FileEvent`) for exact field definitions.

- Program starts (`exec`): `schema_version`, `version`, `seq_num`, `global_seq_num`, `time`; target executable, `args`, `cwd`, `script.path` (when an interpreter runs a script); target `audit_token` (`pid`, `pidversion`, `euid`, `egid`, `ruid`, `rgid`), `start_time`, `ppid`, `parent_audit_token`, `responsible_audit_token`, `group_id`; target signer (`signing_id`, `team_id`, `is_platform_binary`, `codesigning_flags`); and the pre-`exec` process (`process.executable.path`, the instigator) with its identity, `start_time`, and signer.
- File events (`create`, `rename`, plus `deleteextattr`, `gatekeeper_user_override`, `btm_launch_item_add` and `openssh_login` where supported and requested): `schema_version`, `seq_num`, `time`; acting process path, identity, `start_time`, and signer; `destination` (plus `source` for `rename`), `target` and `extattr` for `deleteextattr`, or `file` (path string or object with `path`) and optional `sha256` for `gatekeeper_user_override`; for `btm_launch_item_add`, macOS's word that an app, an agent or a daemon was added to what starts by itself, `item` (`item_type`, `legacy`, `managed`, `uid`, `item_url`, `app_url`), `executable_path`, and the path, `signing_id` and `team_id` of `instigator` (who asked) and of `app` (the app that registered it). The acting process of that kind is macOS's own background task daemon. For `openssh_login`, a sign-in to this Mac over SSH that macOS's SSH server accepted or refused: `success`, `result_type`, `username`, `uid`, `source_address` and `source_address_type`; the acting process is macOS's SSH session program.
- Forks (`fork`, where supported and requested): `schema_version`, `seq_num`, `time`; the child's `pid` and `pidversion`, `start_time` and program; and the `pid` and `pidversion` of the process that forked. They feed [the parent of a program start](#the-parent-of-a-program-start) and no rule. About 280 bytes a fork, and never let go when the collector falls behind.

The path of a `btm_launch_item_add` is its `item_url`, or, where that is relative, the file it names inside the app of `app_url`; CoreFoundation reads both. An item that gives no path this way, or no `legacy`, counts as an unreadable file event. An `openssh_login` names no file and has no path; one without `success`, or accepted with no `username`, counts as unreadable too.

A `pid` with its `pidversion` names one execution within a boot (`start_time` marks fork time; `fork` and `exec` draw a new `pidversion`).

Never written: process environments, file descriptors, and file contents. Not collected: files modified in place, closed, or deleted; `exit`; and network connections, which `eslogger` does not give and another writer can ([Connections](#connections)).

Malformed or `path_truncated` file events become empty event objects with sequence numbers kept so the reader counts them as unreadable file events. Non-JSON lines (such as raw control characters), non-objects, lines without an event, a lone UTF-16 surrogate in a kept value, a kept field or the event's kind given twice, a number JSON does not allow or that is past what a double holds (such as `01` or `1e400`), and a line that begins with a byte-order mark become `{"unreadable":true}` and count once as unreadable. A lone surrogate in a value the filter skips, such as the environment, changes nothing. The filter never stops on a line it cannot read.

## When the collector falls behind

`eslogger` never waits for its reader and drops nothing itself: whatever has not been taken from it yet, it keeps in its own memory, with no limit. On an overloaded Mac it was seen holding 6 GB while the log was 21 minutes behind.

The filter therefore bounds what `eslogger` holds, with one number in `collect.sh`: 1 GiB (`HELD_MIB`). `collect.sh` gives the filter the pid `launchd` names for `eslogger`'s job, and the filter runs once over the whole stream:

- At every fiftieth line (the first line among them), which it reads and writes whole, the filter asks macOS for the physical footprint of `eslogger` (`proc_pid_rusage`, the figure Activity Monitor shows as Memory).
- While the footprint is over half the bound (512 MiB), the filter lets `create` and `rename` lines go: it reads each line and writes only its kind with nothing in it, its `schema_version`, `seq_num` and `time`, as it writes a file event whose shape it does not know. Each such line is counted (`unreadable_file_events`) and marks this Mac watched in part. Program starts and the other file events are still written whole. A look at or under half the bound ends this.
- At a look that finds the footprint over the bound, the filter writes the line it read, then `{"schema_version":1,"event":{"ended_at_bound":{}}}`, and ends in silence. The reader counts that line in `ended_at_bound` and takes nothing else from it. The filter writes nothing on `scripts.err`: such an end is the bound at work, and the level is not shown as `failing` for it, unless `eslogger` does not stop within five seconds of being asked, which `collect.sh` says there as at any other end. `collect.sh` then asks `launchd` to stop `eslogger`, and what `eslogger` held goes with it. `launchd` starts the filter again (`KeepAlive`, no sooner than ten seconds after its last start), and the filter starts a new `eslogger`, which holds nothing yet. `collect.sh` itself exits with `rotatelogs`'s status, 0, as when the filter fails.
- A footprint that cannot be read changes nothing. A job for which `launchd` names no pid counts as not running, and the collector fails as it does when `eslogger` does not start.

What `eslogger` held when it was stopped and what happened before the new `eslogger` started are not seen. The reader counts the new run as one loss of unknown size for program starts and one for file events (`unknown_losses`), whichever of them the run before it wrote. Rules never see those events, and coverage is partial for the next 24 hours.

How far the log is behind the events is not bounded: a Mac whose `eslogger` is slow but holds little goes on recording, late. `immunity status` (`event_level`) and `immunity matches` (`collector`) say how late: `sensor_delay_seconds` is the time from the newest event with a time in the log to the log's last write, and `sensor_delay_at` is that write. Both are absent when the delay is not known. No state, finding or headline depends on them, and an evaluator that is `current` has read the log, however late the log is. Under one loop that creates, renames and removes a file about 7,000 times a second, on a virtual machine with 4 processors and 8 GB, `eslogger` took a whole processor, the filter about a sixth of one, and `eslogger` held about 4 MB more for each second of the flood: 515 MB and 22 seconds behind after two minutes, level again half a minute after the flood. A flood that fills the bound still loses events, counted as above.

## Who can read the log

The log folder is owned by `root:wheel` (mode `700`) and files have mode `600`. An access-control entry grants read access to one account: the `--reader` uid, or the account that ran `sudo`. No other unprivileged account can read it, and without `--reader` the installer refuses a root shell.

The log holds full command-line arguments of every program started on the Mac, by every account including root, for up to a day, unredacted; secret matching does not run as root on untrusted text. Any process running as the reading account can read the log, gaining short-lived starts and up to a day of history beyond `/bin/ps`. On a shared Mac it holds other users' command lines too. `immunity matches` prints matching command lines with recognised secrets cut out ([reference.md](reference.md#secrets-in-what-immunity-core-keeps-and-prints)).

## The log's life and size

- Rotation (`scripts/event-level/collect.sh`): `rotatelogs` starts a new file hourly and at 128 MiB (`SEGMENT_MIB`), naming files `exec-<run>-<start>.jsonl` in UTC without closing the FIFO, keeping `eslogger`'s sequence numbering continuous. Because `<run>` comes first, a restarted filter never reopens an older run's file. Legacy `exec-YYYYMMDDTHH.jsonl` files are read first and cleaned up the same way.
- Retention (`scripts/event-level/tidy.sh`): `rotated.sh` runs `tidy.sh` on each rotation and `ai.nuanu.immunity.core.event-tidy` runs it every minute under `tidy.lock` (stale after 10 minutes). `tidy.sh` deletes files untouched for 24 hours, then the oldest files until total size is under the cap, never deleting the most recently written file. While stopped with `uninstall --keep-log`, `ai.nuanu.immunity.core.event-tidy` stays loaded, so retention continues as always until `uninstall` without arguments removes it.
- Cap: defaults to 2 GiB (`2,147,483,648` bytes), configurable via `--log-gib <n>` (`1` to `1,048,576`). Reinstalling without `--log-gib` keeps an existing valid cap (`>= 1 GiB`). The cap lives only in root-owned `ai.nuanu.immunity.core.event-tidy.plist` so unprivileged processes cannot shrink it. `immunity status --json` reports `event_level.log_cap_bytes` (or `event_level.log_cap_reason_text` on error).
- Disk bound and logs: total log size is at most the cap, plus the active file (128 MiB unless more arrives in one second), plus writes during a `tidy.sh` pass. Deletions append `timestamp`, name, size, and `age` or `cap` to `removed`. `eslogger.err`, `scripts.err`, and `removed` are trimmed to their last 16 KiB above 64 KiB.

The installer estimates about 1,000 bytes per start and 600 bytes per file event: roughly 1.2 GB/day on a quiet Mac (2 starts and 20 file events/s) and 790 MB/hour on a Mac building software (100 starts and 200 file events/s). Under the 2 GiB default, a quiet Mac keeps a full day and a building Mac keeps roughly 2.5 to 2.9 hours, using at most about 2.3 GB of disk. While `immunity watch` runs, the evaluator reads lines as they arrive.

## How Immunity Core reads it

Immunity Core reads the log on every `immunity run` and continuously during `immunity watch` on a dedicated evaluator thread woken by `kqueue` and a 1-second timer (see [how-it-works.md](how-it-works.md#when-things-run) and `src/evaluator.rs`). Each whole line is parsed once and evaluated against every rule of its kind by the same code a full check uses.

A line is never skipped and never evaluated twice, whether the watcher or a full check reads it first. Every 10 seconds (`--events-every`) the watcher updates the collector's state and coverage.

What the reader takes and refuses:

- Only the collector's own file names are read. Any other file in the folder is counted in `collector.foreign_files`.
- A file that was replaced or cut short is read again from its start.
- A line cut in two by a rotation is joined within one run of the filter. A fragment with no other half, a line over 8 MiB, a line that is not JSON and the filter's `{"unreadable":true}` marker each count as unreadable.
- An unknown `schema_version` (only `1` is known) or a line without a field the reader needs fails the reading at that file. Earlier files stay read, and the reader does not move past the line.

The store keeps no copy of the log. It keeps counts, the place reached in each file, and for each match where its line is. Only a finding's evidence stores arguments from the log (the first match and up to five latest), with recognised secrets cut out before storage and again on output ([reference.md](reference.md#secrets-in-what-immunity-core-keeps-and-prints)). Rules are evaluated on the lines as written, in memory.

## Connections

`eslogger` gives no connections. A program outside this repository, such as a content filter, can write them as events, and the collector puts them into its log. This section is the format such a writer has to produce.

The way in is a named pipe, `/Library/Application Support/ai.nuanu.immunity.core/event-level/run/connections.fifo`. The collector makes it, for root alone (mode `600`), and records without connections when anything but a pipe is there. One writer at a time opens it for writing without waiting (`O_NONBLOCK`), which fails with `ENXIO` while nobody reads, and keeps it open for as long as it gives connections. It writes whole lines in the order of time, each ended by a newline and at most 4 KiB long.

The pipe holds about 8 KiB. The writer keeps what the pipe does not take and writes it in order when it can, up to a bound of its own. What it drops past that still raises its `seq_num`. The system may take a part of a line longer than 512 bytes; the writer then writes the rest of it first.

Each line is one JSON object with `schema_version` (`1`), `seq_num`, `time` (UTC, as `2026-10-04T00:00:02.000002Z`) and `event`, an object with exactly one key:

```json
{"schema_version":1,"seq_num":0,"time":"2026-10-04T00:00:01.000000Z","event":{"started":{}}}
{"schema_version":1,"seq_num":1,"time":"2026-10-04T00:00:02.000002Z","event":{"connection":{"pid":402,"pid_version":9002,"direction":"out","protocol":6,"remote_address":"203.0.113.5","remote_port":443,"local_address":"192.0.2.10","local_port":50000,"remote_name":"www.example.com"}}}
```

- `started` is the first line of every run of the writer. The numbering begins again after it: the next line's `seq_num` is one more than this line's.
- `connection` is one connection. `seq_num` rises by one for each connection the writer saw, whether or not it could write it, so a gap is what was lost.

| Field of `connection` | What it holds |
|---|---|
| `pid`, `pid_version` | The process, from its audit token |
| `direction` | `out` when this Mac opened it, `in` when the other side did |
| `protocol` | The IP protocol number: 6 for TCP, 17 for UDP |
| `remote_address`, `remote_port` | The other side; the address as text, IPv4 or IPv6 |
| `local_address`, `local_port` | This Mac's side; optional |
| `remote_name` | The name the connection was asked for by; optional |

A writer leaves out what the system did not give it, and never writes a stand-in such as a zero address: what is left out is not known, and a zero address would be taken for one. A line without a required field, with an address that is none, with another `schema_version` or with another event is not taken, nor is one that is too long.

`immunity-filter` holds each connection in memory until `eslogger` gave a later time, so the start of its process stands before it in the log. One held for three minutes is written as it is, since `eslogger` is then far behind. Connections are written in the order they came and only together with a line of `eslogger`: while `eslogger` is silent the log is not written to, which is how Immunity Core knows that nothing is recorded. Past 16 MiB held, what comes is let go. What comes while nothing is recorded is not taken, and what is held when a run ends is not written.

In the place of lines let go or not taken the filter writes `{"schema_version":1,"event":{"connections_lost":{}}}`, one for as many as follow each other: connections were lost here, how many is not known. The filter's line `ended_at_bound` has the same form and says nothing of connections ([When the collector falls behind](#when-the-collector-falls-behind)).

The filter also writes a line when a writer opens the pipe and when it goes, and at the start of a run with a writer there: `{"schema_version":1,"event":{"connections":{"at":1759536000,"attached":true}}}`, where `at` is the Unix time that writer came. It takes its place among the connections, so it too waits for a line of `eslogger`. Of several with no connection between them only the latest is written.

A writer that went is an interruption: it counts as a loss of a size not known, and this Mac is watched in part until the next full check. After that check connections are simply not collected. A Mac that never had a writer counts nothing. `event_level.connections` says whether connections are collected: the event level is `running`, and the latest such line of this run of the collector says a writer is there. Until then no rule about connections counts as watching, each is named with that reason (`not_watching` for those evaluated in full, `in_part_not_watching` for those in part), no step of a sequence with a connection is evaluated, on a program start either, and no answer rests on there having been none.

Each connection is joined to the program start in the log with its `pid` and `pid_version`, which gives the process, its arguments, account, signer and parent. Of a connection that matched no rule only its count is kept, and one more for each rule that could not judge it, in the total of its reason: `connection_not_known` where the rule reads something of the connection that is not known, `signer_not_known` where it reads whether the process is signed or trusted. `immunity history` lists the connections of a process tree, matched or not.

## The parent of a program start

The parent of a program start is the process named by `event.exec.target.parent_audit_token` (Elastic's `process.parent`). The pre-`exec` image (`process.executable.path`, Elastic's `process.previous`) is the instigator, not the parent. Rules read the parent (`ParentImage`, `process.parent.*`).

The reader resolves each start's parent in order:

1. `own_start`: the parent's `exec` line in the same segment, matched by `(pid, pidversion)` before the child. It supplies the parent's arguments and signer, re-read on demand while that line still holds the parent's `(pid, pidversion)`.
2. `launchd`: `parent_audit_token` names pid `1` (`/sbin/launchd`), ignoring `ppid` (macOS gives orphans to `launchd` and starts launch jobs via `xpcproxy`).
3. `image_at_fork`: the child's pre-`exec` image inherited at fork, used only when `pidversion` order shows that the parent ran no `exec` since the fork and that no earlier `exec` of the child was missed. Starts that ran side by side and were written out of `pidversion` order are not a loss while the numbering is unbroken. After a loss, a filter restart, or at the oldest line kept, nothing is found this way until a process whose start was read after it runs another `exec`: a version drawn from then on is above every missed one.
4. `forked`: the parent only forked and ran no `exec` since, as a subshell. Its `fork` line, matched by `(pid, pidversion)` in the same segment, names the process it was forked from, and what is known of that process's start (program, arguments, signer) is given for it, through any number of forks in a row. The arguments are re-read while the line of that start still holds the `(pid, pidversion)` the record keeps for it. When that start is not in the log, the program the `fork` line gives and no arguments.
5. `not_found`: recorded with a `ParentCause`.

A `fork` line is taken only after the segment's first start and in the same filter run. Once a `fork` number falls, no fork is taken until the next segment. A lost fork gives nothing, and the parent is then looked for as if no fork were recorded.

A segment is one filter run with unbroken `exec` numbering; a filter restart, non-increasing sequence number, or oldest retained file starts a new segment because `(pid, pidversion)` is unique only within a boot.

The memory of processes lives only in the reader's memory: no command lines, and nothing of it in the store. When an old log file is deleted, a parent can become less detailed or `not_found`. It never becomes a different process.

The same table resolves `responsible_audit_token` within the segment, and macOS names the program when the table does not hold it, as for an app open since before the collector started: `proc_pidpath_audittoken` answers only while that pid still has that pid version. It is a stand-in for Elastic's `process.Ext.effective_parent`, used only where a wrong value cannot silence a rule ([When a field is not known](#when-a-field-is-not-known)). Schema definitions are in `contract/immunity/v1/event.proto` (`ParentSeen`, `ParentFound`, `ParentCause`) and `contract/immunity/v1/matches.proto` (`parents_seen`).

### Ancestors of a detached process

`immunity finding <id>` gives a finding of `processes.detached-inline-code` with the detached process's ancestor chain, read from the event log at the time of that answer, after the store is let go. No other command reads it, and nothing of it is stored: a later answer may hold less, and once the log has rotated past the process's start the cause says so. `--system-root <dir>` names where the event level's launch daemon and log are, `/` by default.

The sampled process is found by its `pid` and a `start_time` equal to the sample's `start_micros` at six fractional digits, within one segment: one run of the collector's filter with no fall of the program starts' sequence number, as the evaluator's memory of processes takes it ([The parent of a program start](#the-parent-of-a-program-start)), and no start line that cannot be decoded. A line of that `pid` whose start has fewer than six digits, or cannot be read, leaves the process ambiguous, as do lines that fit it in two segments or that do not link as one process. The legacy log of run 0, which names no run, is not read.

The images of one process are linked exactly, not by start time. A start line names the image it replaced (`process.audit_token`, the instigator, with its `pidversion`) and the image it starts (`event.exec.target.audit_token`, with the new `pidversion`), so the previous image of a process is the line whose target is exactly that `(pid, pidversion)`, and its first image is the one with no such line before it in the segment.

A start line names its parent by the parent's audit token at that moment. That `(pid, pidversion)` resolves to the one line of the segment with that target and a version below the line that names it; none or two such lines and the chain ends. Each entry of the chain is that line: the image that the earliest known image of the process below it names as its parent. The process below may be shown with a later program than the one that was started by it, and an ancestor may have ended before a later entry's program began. The walk then goes back through the ancestor's earlier images to its first, whose parent is next; an entry already read stays in the chain if reading an earlier image fails. A parent's `pidversion` is below its child's, as macOS draws both from one counter, so every chain ends.

Secrets are cut from ancestor arguments as in a published rule's evidence. The chain is at most the bound one program start's text has (`secrets::LINE_CAP`, 64 KiB), counted on the programs, folders and arguments as the log gives them, since whoever starts the processes can make a chain as deep as they like; the nearest ancestors are kept. Every chain ends with an `AncestorsCause` (`contract/immunity/v1/findings.proto`):

- `reached_launchd`: the parent token names pid `1`. This does not prove the chain is whole, because macOS gives an orphan to `launchd` and its start line then names pid `1` like a job `launchd` started.
- `parent_not_found`: no start line can be taken as the parent's: none in the segment, more than one, or one that does not come before the child.
- `process_not_in_log`: no start line is the process itself.
- `process_ambiguous`: more than one start in the log could be the process.
- `no_event_log`: the event level is not installed, or its log folder is not there. A paused collector's kept log is read like any other.
- `event_log_unreadable`: the log could not be read; ancestors read before the failure are kept.
- `chain_too_long`: the next ancestor would take the chain past the bound.
- `event_log_not_read_in_time`: the log was not read in the time the answer gives it. The chain is not known, and the rest of the answer is whole.

## Losses

Every loss is counted, and a loss of unknown size is never counted as zero.

- Kernel drops: gaps in per-kind `seq_num` count events Endpoint Security dropped, tracked separately for starts, each file event kind and forks.
- Restarts: a `seq_num` at or below the previous one, or a new run of the filter, means `eslogger` started again (crash, reboot, a filter restart, or the filter ending its run past its bound in [When the collector falls behind](#when-the-collector-falls-behind), which `ended_at_bound` counts too), counted as one unknown-size loss (`restarts` / `unknown_losses`). A new run counts one for program starts and one for file events whenever anything was read before, whichever of them the run before it wrote.
- Forks: a gap in their numbering, or a fork that does not say who forked whom, is a lost fork (`forks_lost`) and counts as a lost start does. A number that falls within a run counts as one lost fork, its size not known; the restart itself is counted with the program starts, and so is a new run.
- Unread deletions: a file deleted, replaced, or truncated before read to end counts in `files_removed_unread` (`deleted_unread`), reconciled against `removed` (by note hash). Cap deletions after full reading count in `files_removed_by_cap` (`deleted_early`) and are not a detection loss; they only shorten re-reads for `immunity matches` and verdicts.
- Unreadable lines and events: `{"unreadable":true}` markers absorb into a later sequence gap so they count once as unreadable (one count may shift between kinds while the total stays exact). A marker is absorbed only by a gap it could belong to, one that ends in the first line of its kind read after the marker. Oversized or non-JSON lines and file events that were malformed, truncated, or let go when the collector fell behind are also counted.
- Connections: a gap in the writer's numbering, a `started` line after others were read, a writer that went and connections the filter lost count with the file events and hold `this_mac.state` as they do.

Coverage is judged over 24 hours; any loss, unreadable line, or unread deletion marks it partial (`not_given`). A loss keeps `this_mac.state` at `watched_in_part` only while read since the latest finished full check (by journal sequence, not wall clock). A subsequent finished full check clears `watched_in_part`, while `last_day` counts and caveats keep the loss for 24 hours.

Loss counters and spans are defined in `contract/immunity/v1/status.proto` (`EventLevel`, `FileEvents`, `Span`) and `contract/immunity/v1/matches.proto` (`Evaluated`).

## The states it reports

`immunity status --json` reports collector state in `event_level.state`:

| State | Meaning | What it asks of you |
|---|---|---|
| `not_installed` | Launch daemon absent from `/Library/LaunchDaemons` (a limit, not a failure) | Optional: run `scripts/event-level/install` |
| `paused` | Stopped with `immunity off`, `pause` or the earlier `uninstall --keep-log`: the collector keeps the log and the core still reads it. `immunity status` says it from its own look at the collector right after `immunity off`, before the next reading | Optional: run `immunity on` (if stopped by `immunity off`) or lift a personal pause with `pause --lift` for Immunity Events or by reinstalling the earlier jobs |
| `running` | Log is being written and read | Nothing |
| `refused` | macOS denies access (`said_text` holds the error) | Enable Full Disk Access for Immunity Events or, with the earlier jobs, `/usr/bin/eslogger` |
| `failing` | No write for as long as makes `silent`, and the sensor, daemon or scripts printed something after the last write (`said_text` holds the last line, `said_by` who printed it); or nothing was written yet and they printed something. A line printed while the log is still written to is no sign that the recording stopped, and the state stays `running` | Inspect `said_text`; reinstall if needed |
| `silent` | No write for longer than `silent_after_seconds` of awake time. Immunity Events starts a program every minute and allows three minutes for a line to reach the log. The earlier jobs allow three cleanup intervals, at most 15 minutes | Check daemons or reinstall |
| `failed` | Immunity Core could not read the collector or its log, including an unreadable or unknown `recording` value (`reason_text` says why). This includes a collector with one of its two recording property lists (`ai.nuanu.immunity.core.eslogger.plist`, `ai.nuanu.immunity.core.event-filter.plist`) in `/Library/LaunchDaemons` and not the other: the recording is partway between on and off, as after a switch cut short by a restart, or while `install` or `uninstall` runs | Fix the error or update Immunity Core; for a recording partway, run `immunity on` or `immunity off`, which finishes the switch |

When either collector is `silent` or `failing` and the log volume has less than 64 KiB free for a buffered write, `log_free_bytes` gives the space left.

A kind counts only when both the latest stored reading and the current inspection confirm it. A status request saves nothing. A change in the kinds collected leaves losses already measured in the log in the counts and in the judgment of the last day. If a reading found a kind missing, a new reading must confirm it before its rules watch again. Each file event kind (`create`, `rename`, `deleteextattr`, `gatekeeper_user_override`, `btm_launch_item_add`, `openssh_login`) counts as collected only when `collects` names it and is not older than the active recording daemon's property list. Missing `create` or `rename` sets `file_events.collected` to false, and a rule that looks for a missing kind does not watch. Any other kind missing is a non-fault limit (`file-event-kinds-not-seen`, listed under "Limits of this version here" in `immunity status --coverage`, omitted from short `immunity status`); installing Immunity Events adds the kinds this macOS gives. A collector that does not record `fork` is a limit of the same kind, `forks-not-seen`, and every rule still watches.

Optional field groups (`identity`, `script`, `signature`) are inferred solely from the active log file via one marker per kind (`event.exec.target.start_time`, `event.exec.script`, `event.exec.target.codesigning_flags` on `exec`; `process.start_time`, `process.signing_id` on file events). One null line moves `identity` or `signature` to `no_longer_arriving`; 1,000 consecutive starts without a script move `script` to `no_longer_arriving`. Rules needing a non-arriving group report as not watching instead of silent.

All status, evaluator, series, caveat, and field-group fields are defined in `contract/immunity/v1/status.proto` (`EventLevel`, `FileEvents`, `RulesNow`, `NotWatching`) and `contract/immunity/v1/matches.proto` (`Collector`, `Evaluated`, `Unevaluated`).

## The rules

Immunity Core compiles three published Sigma rule sets and its own rules into the binary and evaluates them in memory with `sigma-rust` (nothing is fetched at runtime):

| Set | Source and licence | Shipped | Full | In part | Not taken | Events and levels |
|---|---|---:|---:|---:|---:|---|
| SigmaHQ (`rules/sigma/`) | `SigmaHQ/sigma` `7e5653f`, DRL 1.1 | 75 | 74 | 1 | 0 | 70 process, 5 file (13 high, 41 medium, 14 low, 7 informational) |
| Elastic detection (`rules/elastic/`) | `elastic/detection-rules` `ac02ecf`, one rule from `032ac5e` (`rules/elastic/kept.tsv`), Elastic 2.0 (from EQL and KQL) | 110 of 196 | 91 | 19 | 86 | 80 process, 13 file, 2 connection, 15 sequences (1 critical, 32 high, 68 medium, 9 low) |
| Elastic behaviour (`rules/elastic-behaviour/`) | `elastic/protections-artifacts` `d9ef7f6`, Elastic 2.0 (from EQL) | 130 of 278 | 113 | 17 | 148 | 89 process, 6 file, 35 sequences (no level; kill actions ignored) |
| Immunity Core's own (`rules/immunity/`) | This repository | 3 | 3 | 0 | 0 | 3 file (high) |

With every kind collected, connections included, 281 rules evaluate in full, 37 in part, and 234 are not taken (`rules/elastic/not-taken.tsv`, `rules/elastic-behaviour/not-taken.tsv`). Run `immunity rules --all` or `immunity rules --json` for every rule ID, title, status, and reason.

Rules are named `sigma:<id>`, `elastic:<id>`, `elastic-behaviour:<id>`, or `immunity:<id>`. Eleven titles overlap across sets among evaluated rules (14 across all listed); matches count in each set and listings name the set. Process rules run on `exec`; file rules run on their declared `kinds` (`create` and `rename` for SigmaHQ; a rule of Immunity Core's own may name one in its `service`, see [rules.md](rules.md#where-it-goes)). A literal prefilter skips rules that cannot match.

SigmaHQ rules receive four fields, with `/private/etc`, `/private/tmp`, and `/private/var` also offered without `/private`:

| Sigma field | From `eslogger` | ECS equivalent |
|---|---|---|
| `Image` | Target executable, or acting program on a file event | `process.executable` |
| `CommandLine` | `event.exec.args` joined by spaces (empty arguments skipped) | `process.args` |
| `ParentImage` | Resolved parent executable ([The parent of a program start](#the-parent-of-a-program-start)) | `process.parent.executable` |
| `TargetFilename` | Created file or rename destination | `file.path` |

On `btm_launch_item_add` a rule of Immunity Core's own receives `TargetFilename` and `Image` as above, and `item.legacy`, true for a property list in a launch folder. The one shipped rule on it, `launch_item_registered.yml`, fires where it is false: an app opened at login, or a helper an app registered from its own bundle. A list in a launch folder is told by the watched places, with its content.

On `openssh_login` it receives `Image` and `success`, and no `TargetFilename`. Two shipped rules read it: `ssh_sign_in_accepted.yml` where `success` is true and `ssh_sign_in_refused.yml` where it is false.

Translated Elastic rules receive ECS fields (no `/private` aliasing; case-folded `immunity.folded.<field>` copies for case-insensitive regexes):

| Elastic field | From `eslogger` |
|---|---|
| `process.executable`, `process.name` | Target (or acting) executable and basename; absent on `gatekeeper_user_override` |
| `process.args`, `process.args_count`, `process.command_line` | NUL-delimited arguments (absent if empty), count, space-joined line |
| `process.parent.executable`, `process.parent.name` | Resolved parent executable and basename |
| `process.parent.args`, `process.parent.args_count`, `process.parent.command_line` | Parent arguments re-read from `own_start` line |
| `process.Ext.effective_parent.executable`, `process.Ext.effective_parent.name` | Responsible process executable and basename (stand-in) |
| `process.working_directory` | `event.exec.cwd.path` |
| `user.id`, `user.name` | Effective uid as text; `pw_name` via `getpwuid_r(3)` at read time |
| `event.type`, `event.action` | `start`/`exec` on `exec`; `creation`/`creation` on `create`; `change`/`rename` on `rename`; `change`/`extended_attributes_delete` on `deleteextattr`; no `event.type` and `gatekeeper_override` on `gatekeeper_user_override` |
| `event.outcome` | `success` on `create`, `rename` and `deleteextattr`; absent on `gatekeeper_user_override` |
| `file.path`, `file.name`, `file.extension` | Target path, basename, and extension |
| `process.code_signature.team_id`, `process.code_signature.signing_id` | The identifiers as recorded, regardless of validity, for the program started or the acting process on `create`, `rename` and `deleteextattr`. Absent on `gatekeeper_user_override` |
| `process.parent.code_signature.team_id`, `process.parent.code_signature.signing_id`, `process.parent.code_signature.exists`, `process.parent.code_signature.trusted` | On starts, the same identifiers and booleans as for the program started, from the parent's own start line |
| `process.code_signature.exists`, `process.code_signature.trusted` | Booleans from the signer's `codesigning_flags`, `signing_id`, `team_id` and `is_platform_binary` (requires `signature`): of the program started, and on `create`, `rename` and `deleteextattr` of the acting process; absent on `gatekeeper_user_override`. Not signed (`CS_SIGNED` off): `false`, `false`. Ad hoc or linker-signed (`CS_ADHOC`), no team, not a platform binary: `true`, `false`. A platform binary the kernel holds valid (`CS_PLATFORM_BINARY`, `CS_VALID`), no team, not ad hoc: `true`, `true`. A team's signature, a certificate with no team, a platform binary not valid, or values that contradict each other: `trusted` not known, and `exists` too where `CS_SIGNED` is off. Flags not given: both not known ([When a field is not known](#when-a-field-is-not-known)) |

A rule about a [connection](#connections) receives these, and of the table above the fields of the process its connection joined, with its parent's program and without its parent's arguments and signer:

| Elastic field | From a connection |
|---|---|
| `event.type`, `event.action` | `start`; `connection_attempted` for one that went out, `connection_accepted` for one that came in |
| `network.direction`, `network.transport` | `egress` or `ingress`; `tcp` or `udp`, not known for another protocol |
| `source.ip`, `source.port` | The side that opened it: this Mac's for one that went out |
| `destination.ip`, `destination.address`, `destination.port` | The side it was opened to: this Mac's for one that came in |
| `destination.domain` | The name of the other side of one that went out. A rule that reads it by value is evaluated in part, and one that asks whether it is there is not evaluated |

Why 37 rules evaluate in part: 1 SigmaHQ rule reads Windows-only `OriginalFileName` in an OR branch; 18 Elastic detection and 14 Elastic behaviour rules omit branches for fields left out of the translation (`process.Ext.effective_parent.*`, `process.pe.original_file_name`, `file.Ext.header_bytes`, `dns.question.name`, and `process.parent.code_signature.*` in a sequence's step), events no rule is asked about here (file modify/open/overwrite, `fork`), wildcard backslashes, EQL regexes, or `descendant of` (7 of them sequences); 4 more, all sequences, read only the name of a connection's other side, which a connection may come without.

What a match does:

- Every match counts hourly for a week and enters the queue for `immunity matches`.
- `high` and `critical` rules raise one finding per rule (`sigma:<id>` or `elastic:<id>`), and for a rule over program starts one per responsible program and project ([how-it-works.md](how-it-works.md#findings)); repeats add count and evidence. A rule over `btm_launch_item_add` raises one per item, by its path, so an answer covers that item and no other. The rule over accepted SSH sign-ins raises one per pair of account and source address, the one over refused ones a single finding about this Mac. Confidence is `medium` for `stable` and `low` otherwise (no shipped rule is `stable`, so none is urgent).
- Lower-severity rules and Elastic behaviour rules (`LEVEL_NOT_STATED`, `raised: level_not_stated`, sorted after leveled rules) raise no finding by themselves.
- Title, authors, ATT&CK techniques, source URL, and licence travel with findings and matches.

`immunity rules --over-log` evaluates this build's rules over the log on disk without the store. See `immunity help rules`, `immunity help matches`, and [reference.md](reference.md#immunity-matches).

The "As it happens" section of `immunity view` shows watching rules, weekly matches, and daily losses:

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="img/rules-dark.png">
    <img src="img/rules-light.png" width="700" alt="As it happens section of immunity view showing watching rules and matched rules">
  </picture>
</p>

### When a field is not known

Parent executables are unknown when not found; parent arguments are known only when the parent's `own_start` line is in the log and re-read on demand (24 shipped rules read them: 14 Elastic detection, 10 behaviour, five via sequence steps).

A missing parent line leaves the parent's signer unknown for the same reason as its arguments (`parent_not_known`). A line from a collector that did not keep `signature` leaves its signer unknown (`signer_not_known`). On a line that keeps it, a missing team or signing ID is absent.

Rules reading unknown fields evaluate under three-valued Kleene logic (matching Elasticsearch for missing fields): match only if true for every value, no match only if false for every value, and `not_judged` otherwise. Immunity Core keeps `sigma-rust` unchanged by building a lower-bound rule (pruning branches with unknown fields) and an upper-bound rule (dropping unknown-field constraints), swapped under `not`.

`process.Ext.effective_parent.executable` and `.name` use macOS's responsible process as a one-sided stand-in: the lower rule reads it while the upper rule treats it as unknown, so an excluded or missing stand-in yields `not_judged` instead of "no match". Shipped rules read effective parent only in exclusions (10 detection, 27 behaviour, 7 of them sequences).

`process.code_signature.trusted` and `process.parent.code_signature.trusted` use Elastic's verified signing chain, which `eslogger` does not give. It is taken only from the kernel's flags, true only for Apple's platform code, and not known for a team's signature, so a rule that reads it and is not settled by the rest yields `not_judged` for such a process, on a start or a file event. `exists` and `trusted` are both not known on a line that keeps `signature` without flags. 15 shipped rules read them for the process itself: 7 Elastic detection rules, one of them over connections, and 8 behaviour rules. 29 read the parent's signer, none of them a sequence: 11 Elastic detection rules and 18 behaviour rules. The sequence matcher holds no step that is not judged, so a step is given neither, on a start or a connection: a sequence a step of which reads the process's own signer is not taken (`signer_not_judged` in the detail of `rules/elastic-behaviour/not-taken.tsv`), and for a step the parent's signer stays a field the log does not give (`needs_fields`), which leaves the sequence in part where the step has another way to match and not taken where it has none.

Unjudged events raise no finding and never count as matches. Each rule that could not judge an event adds one to the store's total of its reason: `parent_not_known`, `effective_parent_not_known`, `signer_not_known` or `connection_not_known`. The totals only grow, and `immunity matches` gives what was added after the caller's place. Which event it was is not kept; `immunity rules --over-log` counts them by rule over the log still there. See `contract/immunity/v1/matches.proto` (`NotJudgedCount`, `NotJudgedReason`) and `contract/immunity/v1/rules.proto` (`reads_parent_args`, `reads_effective_parent`).

### Sequences

A sequence rule matches ordered events for one key within `maxspan` (`first A, then B`), following Elasticsearch's EQL `sequence`. 50 ship (15 Elastic detection, 35 behaviour; 39 full, 11 in part), 23 of them with a step over a connection, as multi-document YAML under Sigma correlation 2.1.0 (`temporal_ordered`).

- Keys: a process is its pid and start time, in place of Elastic's `process.entity_id`. A key the event does not have never joins, a parent that is not known is refused as a key, and nothing joins across a restart of the collector or a boot.
- Order: events are ordered by their place in the log. The span is compared on timestamps cut to milliseconds, `maxspan` included.
- A step over a connection whose process is not known, or that reads a name the connection came without, is not judged. That opens the same uncertainty as a loss, below.
- After a loss: for the longest `maxspan` and one second after any loss, unreadable line, restart or start of the log, a sequence may have missed a step. The events read in that time are counted in `evaluated.sequence_shadowed`, and sequence rules are quiet only when it is `0`.

A completed sequence is one match, at its last event, with its earlier steps. A sequence, evaluated in full or in part, stops watching when a step needs a kind of file event this collector does not record, connections nobody gives, or a field group that is not arriving. See `contract/immunity/v1/matches.proto` (`Step`) and `contract/immunity/v1/findings.proto` (`PublishedRuleMatched`, `Occurrence`).

## What published rules need that the level does not give

Main gaps across SigmaHQ (`7e5653f`), Elastic detection (`ac02ecf`), and Elastic behaviour (`d9ef7f6`) for macOS:

- Network connections, unless another program writes them ([Connections](#connections)); DNS lookups; whether a connection has no name, apart from its name not being known; and which process is the parent of a connection's process, as a sequence key.
- Matchable `process.entity_id` (`(pid, start_time)` is used only for sequence keys).
- Certificate trust for a team's signature (`code_signature.trusted`; `eslogger` gives signing IDs and `CS_*` flags, not chain trust).
- Unrecorded events: library loads, and files modified, opened, closed, or deleted.
- ES|QL, KQL rules of the types `new_terms` and `threshold`, KQL values that Elastic's KQL library converts otherwise than it evaluates them, KQL rules that match when a field they negate is absent and the log does not always give that field, EQL regexes, cross-field/cross-step comparisons, `descendant of`, and wildcard backslashes.

Upstream Elastic rules not taken (`rules/elastic/not-taken.tsv`, `rules/elastic-behaviour/not-taken.tsv`, `immunity rules --json`):

| Reason | Elastic detection (86) | Elastic behaviour (148) |
|---|---:|---:|
| `sequence` | 15 | 74 |
| `needs_events` | 16 | 41 |
| `needs_fields` | 3 | 19 |
| `not_eql` (ES\|QL, or KQL of the type `new_terms` or `threshold`) | 39 | 0 |
| `backslash_in_wildcard` | 5 | 0 |
| `never_true` | 0 | 4 |
| `unsupported` (EQL function, type mismatch, `descendant of`, a KQL value read otherwise, `kql_departs`, a KQL negation of a field that may be absent, `kql_absent`, asking whether a connection has a name, `absence_not_told`) | 4 | 4 |
| `regex` | 2 | 4 |
| `spans_kinds` | 2 | 1 |
| `function` | 0 | 1 |

The 3 `needs_fields` detection rules list `process.Ext.effective_parent.executable` outside exclusions (1), `process.env_vars` (1) and `process.code_signature.subject_name` (1).

Assumptions the 240 translated Elastic rules rely on beyond verified translation:

- Elastic Defend's macOS formatting for `process.name`, `process.command_line`, `process.parent.*`, and `user.name` is undocumented; Immunity Core derives them as in [The rules](#the-rules).
- Rules omitting `event.action == "exec"` (12 detection, 18 behaviour) are asked about `exec` alone, not `fork`; 5 of the 6 behaviour file rules see only the kinds the log holds, not files modified or opened.
- Negated nullable fields (36 detection rules and 5 sequences; 38 behaviour rules and 13 sequences) require presence, matching Elasticsearch's null semantics.
- `effective_parent` exclusions use macOS's responsible process as a one-sided stand-in.
- Behaviour rules carry no severity and their process-kill actions are ignored.

### Parent arguments and signer

`process.parent.args`, `process.parent.args_count`, `process.parent.command_line` and `process.parent.code_signature.*` come from the parent's `own_start` line via `event.exec.target.parent_audit_token` `(pid, pidversion)` within one collector run, not from `process.executable.path` (which holds the wrapper after an in-place `exec`). See Apple's [es_event_exec_t](https://developer.apple.com/documentation/endpointsecurity/es_event_exec_t) and [parent_audit_token](https://developer.apple.com/documentation/endpointsecurity/es_process_t/parent_audit_token).

They are populated only while the parent's `exec` line, or for a parent that only forked the line of the start it was forked from, remains in the same run's log; parents started before collection, rotated out, forked where the fork was not recorded, or separated by a restart or boot leave them unknown, evaluated under three-valued logic ([When a field is not known](#when-a-field-is-not-known)). Exclusions evaluate unredacted arguments in memory while evidence and printed matches are redacted. Elastic Defend's macOS filtering is undocumented ([Elastic Common Schema process fields](https://www.elastic.co/docs/reference/ecs/ecs-process)). For a saved-log measurement, see [Attack simulations](atomic.md#parent-arguments-in-the-saved-log).

## Limits

- Sign-ins over SSH: only macOS's own SSH server tells of them, so one through another server is not told. An attempt that offers no key and no password leaves no event. An address handed out anew reads as a computer not seen before, and a computer that takes over a known address reads as the known one. A link-local address is told apart by the interface of this Mac it came by, so the same computer by another interface reads as another. A sign-in with no address given is known by its account alone.
- Connections: not seen are those of the kernel, those made before their writer started, and the names of connections not made through the system's own networking interfaces. A connection whose program start has left the log, or came before the log began, joins no process. No rule that needs its process matches it, and it is counted. A writer that hangs with the pipe open still counts as there.
- Full Disk Access auto-listing: Apple does not document adding `/usr/bin/eslogger` to System Settings automatically on first refusal.
- Backups and secrets: installing the event level with this version or later asks Time Machine (`/usr/bin/tmutil addexclusion`) to skip `/Library/Application Support/ai.nuanu.immunity.core/event-level/log` in backups made from then on. When Time Machine does not confirm it, the installer says so in one line and goes on. Earlier backups, local APFS snapshots, other backup tools, and disk clones may still hold unredacted command lines; a log folder made anew, as after a removal, is asked for again by its install; and an install made by an earlier version has not asked, until the event level is installed again ([Who can read the log](#who-can-read-the-log); output redaction limits live in [reference.md](reference.md#secrets-in-what-immunity-core-keeps-and-prints)).
- Install and uninstall races: concurrent `install` and `uninstall` can break installation. Both scripts treat a job `launchctl print` cannot query as not loaded, so an uninstall unable to query `launchd` deletes files and reports success while a job may stay loaded.
- Error-log trimming: replacing `eslogger.err` or `scripts.err` above 64 KiB leaves running processes writing to the unlinked descriptor until `launchd` restarts them, hiding new errors from Immunity Core.
- Full disk, bursts, and line cap: when a write to the log fails (as on a full disk), `rotatelogs` empties the active file and continues, so lost lines look like kernel drops and its error line counts as unreadable. A burst above 128 MiB within one second appends to the same second's file, exceeding 128 MiB. Lines over 8 MiB are skipped as unreadable.
- Clock changes: setting the clock backward can make the active file look older than an earlier one (letting `tidy.sh` delete it under the cap), make a first reading pick an inactive file for field-group status, break filename order, or drop pending sequences (shifts over 1 s).
- `silent` detection: awake time is tracked per boot between readings, so more than the limit of awake time split around sleep between two readings can report `silent` once if a line arrived early. Future-dated files or plists are ignored.
- Field-group arrival: an unsigned Intel binary under Rosetta lacks `signing_id`, marking `signature` on file events `no_longer_arriving` until the next signed file event. 1,000 program starts without a script mark `script` `no_longer_arriving` until the next script start (crossing a rotation counts only the newer file).
- Parent and responsible-process assumptions: parent resolution assumes macOS draws fork and `exec` `pidversion` from one counter (`bsd/kern/kern_fork.c`, `bsd/kern/kern_exec.c`), reparents orphans only to `launchd`, gives launch jobs parent pid `1`, and numbers a start before the started program runs. It also assumes that a forked process has its parent's program and arguments until its own `exec`, and that the forking process's `pidversion` in a `fork` line is the one it had at the fork. `eslogger` does not say how `fork` lines are ordered against `exec` lines: a fork read after a start at the same pid changes nothing, and one read after the start it explains leaves that start without it. Effective-parent substitution assumes `responsible_audit_token` names the responsible process within a boot; whether it equals Elastic's effective parent is undocumented. Restarts cannot be told from boots, resetting process memory and sequence state.
- Sequence order and rule updates: sequences use log position, not timestamps, so out-of-order timestamps can diverge from Elasticsearch. Rules added in an update judge only lines read after the update (`immunity matches` does not flag older lines; use `immunity rules --over-log`).
- The bound is looked at only when the filter reads a line and can write it: while `rotatelogs` cannot write, as on a disk that does not answer, the filter waits and `eslogger` grows unbounded.
- Not yet observed in practice: the bound of 1 GiB at work with `eslogger` itself (the figures above are from the bound of 30 seconds of delay it replaced); a 24-hour run with `rotatelogs` rotating by time and size; a real Full Disk Access refusal after install; a split line across rotation; `eslogger` output on macOS 15; differing source/target `start_time` on one `exec`; a macOS update dropping a kept field; non-UTF-8 or lone-surrogate escapes from `eslogger`; a genuinely full disk; why a macOS update can remove the FIFO; `collect.sh` under `launchd` across multiple Macs; whether `launchd` can report `state = running` before opening `StandardOutPath`; and what `eslogger` itself holds when the filter falls behind and restarts it, which was measured only with a stand-in for it (the stand's `sensor_under_load`).

### `eslogger` is not a promised interface

Apple's `eslogger(1)` manual page states it "is NOT API in any sense". `eslogger` emits `audit_token` as an object in some macOS versions and as an 8-element array in others while keeping `schema_version` at `1` (Immunity Core accepts both). A future macOS update may change the format again; when that happens, reading fails with the reason, `event_level.state` reports `failed`, and rules stop watching until updated. Building a dedicated Endpoint Security collector requires an Apple entitlement that Immunity Core does not hold.
