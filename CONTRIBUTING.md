# Contributing to Immunity Core

Immunity Core is built and tested only on Apple Silicon with macOS 15 or later. You need Apple's Command Line Tools (`xcode-select --install`) and Rust 1.89 or later.

The rules a change must follow are in [AGENTS.md](AGENTS.md). Read it before you change code; your coding agent reads it too. How the program is built is in [docs/how-it-works.md](docs/how-it-works.md).

## Build and check

```sh
./check            # formatting, linter and tests
core=$(./build)     # build the release core and print its absolute path
```

Every pull request has to pass `./check`, which runs:

- `cargo fmt --check`
- `cargo clippy --workspace --all-targets -- -D warnings` (the core, and the contract's crate with its example)
- `scripts/lint.sh` (the rules of `AGENTS.md` a grep can check)
- `cargo test`

A part can be run by name: `./check lint`, `./check tests`, or one half of the test binaries with `./check tests 1/2` or `./check tests 2/2`. The check on GitHub runs `lint` and the two halves side by side. The test binaries are dealt to the halves by the seconds recorded in `scripts/test-times.txt`.

To try a debug build of the program on its own, run `cargo build` and call `./target/debug/immunity` with `--store <path>`, so that it does not touch the installed core's store. Tests run the real binary over a temporary home folder and a temporary system root (`--system-root`), so nothing real is read; `tests/event_level.rs` is a good example to start from.

## Reviewing tests

Use `cargo test -- --list` for the inventory. The test of the CI shares compares their contents with Cargo's own target list. Review one behaviour at a time across unit and command tests. Run a case with `cargo test --bin immunity <name>` or `cargo test --test <target> <name>` and check how many tests matched. A command test can catch a wiring error even when a unit test covers the same rule.

- For each assertion, name a plausible fault and the place where a user or caller would notice it. Keep a second check when it catches a distinct failure. A count of tests or caught mutations cannot establish that a check is useful.
- Try a harmless change as well as a fault. For a heading, change the caption and spacing, then remove the requested name or substitute the wrong time. Only the latter changes should fail. Splitting a sentence into words can still freeze its wording.
- If two outputs share a formatter, comparing them checks delivery. Check the underlying decision independently, especially where a warning could turn into a claim of full coverage.
- For human-readable output, check the decision the reader can make. A refusal of a newer store must offer a safe next step. Fixed spelling matters for command names, machine-readable fields and values, and text that must be escaped.
- Drop assertions about a retired name or a particular CSS declaration when they have no current contract. Keep negative cases for writes after refusal, secrets in output and findings on a quiet baseline.
- Make a negative result observable. An empty list after a successful reading and a missing reading are different outcomes. Let errors in the fixture or its queries fail the test.
- Before combining cases, check their starting states, entry points and assertions. Try a targeted mutation against the retained test and confirm that it fails for the intended reason. Count removed scenarios separately from repeated setup or assertions.

## Hard-conditions stand

`tests/hard.rs` measures the release binary from outside (`proc_pid_rusage` on the process and its descendants) under heavy invented workloads: killed mid-check (`SIGKILL`), high-rate event streams, unread log backlogs, and a repeat check against an aged store under utility QoS and busy cores. Its tests are `#[ignore]`, so `./check` compiles them without running them.

`sensor_under_load` measures the collector's filter instead of the core: `collect.sh`, `immunity-filter` and Apple's `rotatelogs`, fed through a FIFO by a stand-in for eslogger that never waits for its reader and holds what the pipe has not taken. The stand also plays `launchd`: when `collect.sh` asks for eslogger's stop, the stand-in drops what it holds, and when `collect.sh` has ended, the stand starts it again no sooner than the filter job's `ThrottleInterval` after its last start, with the stand-in numbering its lines from 1 again. It runs a calm phase, a load phase with ten busy processes for each core, and a relief phase that lasts until the log is level again (its last line at most two seconds old, and the stand-in holding at most one second of lines) or 120 seconds pass. It runs `collect.sh` with the bound on what the sensor holds that it ships with (`HELD_MIB`), measured on the stand's own process, where the stand-in's lines wait. The bound is taken as the seconds of lines at the rate asked that fill it, and at the default rate the load phase is shorter than that, so no run ends by the bound unless the rate is raised. It asserts what the bound promises: every run that ended, ended with status 0 and nothing said and its last line more than half those seconds behind when written; the stand-in never held more than the rate times those seconds plus 15 seconds of slack (`SLACK_SECS`), and the log was never further behind than that; the log was level again after the load; and every line made is accounted for, as written, after the last written line of a run that ended, made while no sensor ran, or still held when the stand stopped the last run, with the core's reader (`immunity run` and `immunity status --json`) counting the lines written as program starts and the restarts as losses of unknown size for program starts and for file events both. Its environment variables are `IMMUNITY_STAND_SENSOR_RATE` (lines a second, 1250), `IMMUNITY_STAND_SENSOR_CALM_SECS` (20), `IMMUNITY_STAND_SENSOR_LOAD_SECS` (180), `IMMUNITY_STAND_SENSOR_RELIEF_SECS` (120), `IMMUNITY_STAND_SENSOR_BUSY_PER_CORE` (10), `IMMUNITY_STAND_SENSOR_QUEUE_MIB` (the stand-in's safety limit, 2048) and `IMMUNITY_STAND_SENSOR_CLASS=utility`, which runs the filter under `taskpolicy -c utility` and writes `sensor_under_load_utility.jsonl`.

Further cases measure full checks under heavy project layouts and session histories: `large_mac` times first and repeat checks across many checkouts with deep built trees on quiet and busy disks, `evaluator_under_check` checks that the event-level evaluator, `immunity status` and finding answers keep up within two seconds while a full check runs, and `first_check_with_sessions` measures a first check on a new store and the check after it with thousands of large agent session files. `status_on_a_large_store` times `immunity status --json`, cold and warm, on a store grown to 1 GiB of invented history, with the latest check finished and stopped; given another build in `IMMUNITY_STAND_STATUS_BEFORE`, it times that build too and asserts both print the same bytes. `many_applications` runs three checks on a Mac of invented application bundles signed ad hoc, Homebrew kegs and global npm packages (the first check, one with nothing changed, and one after an application was updated and another removed) and gives the time of the software stage and the longest hold of the store; `IMMUNITY_STAND_APPS`, `IMMUNITY_STAND_APPS_LARGE`, `IMMUNITY_STAND_APPS_FILES`, `IMMUNITY_STAND_APPS_KEGS` and `IMMUNITY_STAND_APPS_NPM` set its sizes. The stand is run by hand and is no part of `./check`. In full mode, `large_mac` is expected to fail its limits until the open work it measures is done: the full reading of very large projects.

```sh
IMMUNITY_STAND=small scripts/stand.sh   # small sizes, finishes in seconds
scripts/stand.sh                        # full sizes, one case at a time
```

Each case writes JSON lines under `target/stand/` and `scripts/stand.sh` prints them as one table, leaving out the per-second lines of `sensor_under_load`. When a case fails, the table is still printed, the failed cases are named after it, and the script exits with the test binary's status. Pass a test name to run one case alone, such as `scripts/stand.sh event_storm`. The table uses only figures from this run. A filter that matches no case exits with an error.

## Rules and data

The Sigma rules in `rules/sigma/` are SigmaHQ's rules for macOS, copied byte for byte from one commit, with the source and licence in `rules/sigma/NOTICE`. They are not edited here: a change to a rule belongs upstream at https://github.com/SigmaHQ/sigma. Elastic's rules in `rules/elastic/` and `rules/elastic-behaviour/` are translated into Sigma by a program and shipped as it wrote them, with the source and licence in each folder's `NOTICE`. ATT&CK data in `rules/attack/` is made from MITRE's published release, as `rules/attack/NOTICE` describes.

## Proposing a change

Open an issue first for a new reader, a new collector or a new dependency, so it can be weighed against the rules in AGENTS.md before code is written. A change of the store's shape raises the format and adds its step in `src/store/migrate.rs`, tested on the release's store in `tests/stores/`. Commit messages follow [Conventional Commits](https://www.conventionalcommits.org) and are in English.

A change arrives as a pull request, and `./check` runs on it on a macOS runner. The runner starts from a cache of cargo's downloads and the compiled dependencies that only a run on `main` saves; a pull request's run never writes it. A pull request that changes `check` or anything under `.github/` is read by a maintainer before its result counts: a passing check on a change to the check itself shows nothing.

Contributions are under the [MIT licence](LICENSE) of the repository.

To report a vulnerability, see [SECURITY.md](SECURITY.md).
