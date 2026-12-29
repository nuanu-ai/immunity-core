# Reference

Commands, the contract for programs and agents, secret redaction, files kept on disk, updating and removing, and what this version does not see. For the design and terms used here, see [how-it-works.md](how-it-works.md); for readers and watched places, see [readers.md](readers.md).

## Events, matches and findings

An event is a program start, a file created or renamed, an extended attribute removed, a Gatekeeper override, an item added to what starts by itself or a sign-in over SSH, as the collector's log records it. The store keeps no event.

A match is one published rule matching one event. [`immunity matches`](#immunity-matches) returns the matches of rules of every level, and only a match of a rule marked high or critical raises a finding.

A finding is what Immunity Core decides a person should look at, listed by [`immunity findings`](#immunity-findings-and-immunity-finding-id). It is raised by a match of a high or critical rule, by a `suspicious` verdict, or by a check that is not an event, such as a changed file or a lockfile. It stays open until answered. A finding about a state clears when a check proves the state ended; a finding of a malicious package never clears by itself.

## What is watched

Immunity Core watches persistence places, the programs startup items run, installed software for in-place changes, files that make developer tools run code by themselves, project lockfiles against OSV and CISA KEV, this user's running programs and internet connections, user-supplied indicators, and, with the optional collector, program starts and file events against 290 published macOS rules and three of its own (263 evaluated in full, 30 in part). See [readers.md](readers.md) for what each reader inspects, when it runs, what it records, and what it leaves out.

## Commands

Run `immunity --help` for the grouped summary and `immunity help <command>` (or `immunity <command> --help`) for every form and flag of one command (`src/usage.rs`). Every command except `immunity servers`, `immunity view`, and `immunity watch` returns one contract message or `Failure` (see [The contract](#the-contract)). Commands accepting `--store <path>` can target another store.

| Command | Purpose | Changes on disk |
|---|---|---|
| `immunity status` | Latest findings, coverage, and watcher state | None |
| `immunity findings` | Open findings, or all findings with `--all` | None |
| `immunity finding <id>` | One finding whole, with evidence and answer | None |
| `immunity finding <id> expected\|seen\|reopen` | Answer a finding or take an answer back | Updates store |
| `immunity project <path or id>` | Store facts, coverage, and findings for one project | None |
| `immunity program <path, name or id>` | Store facts, coverage, and findings for one installed program | None |
| `immunity machine [<name or id>]` | Store facts, coverage, and findings for one machine | None |
| `immunity rules` | Shipped published rules, match counts, and rule catalogue | None |
| `immunity rules --over-log` | Evaluate shipped rules over the collector log on disk | None |
| `immunity vulnerabilities` | Known vulnerabilities affecting declared project packages | None |
| `immunity vulnerability <id>` | One record ID or CVE ID across read projects | None |
| `immunity servers` | List known servers and write `sweep/sweep.sh` | Writes `sweep/sweep.sh` |
| `immunity owner` | List machine statements and known remote machines | None |
| `immunity owner <name> retired\|not-mine\|withdraw` | Set a machine aside or withdraw a statement | Updates store; updates `sweep/sweep.sh` |
| `immunity matches` | Queue of published rule matches with their events | None |
| `immunity history` | Ancestors, descendant starts, file events and connections for one process, or the file events about one path | None |
| `immunity verdict` | Record a `Verdict` read from standard input | Updates store |
| `immunity watch` | Watch live and print one JSON line per event | Creates/updates store and lock |
| `immunity on` | Register and start `ai.nuanu.immunity.core.watch`; resume recording if `immunity off` stopped it | Writes plist and copy if needed; asks recording switch |
| `immunity off` | Stop and remove the login job and stop recording, keeping store and log | Removes plist/copy; asks recording switch; logs `turned_off` |
| `immunity run` | Run one full check now and print `Status` | Creates/updates store, raw copies, feeds |
| `immunity sample` | Sample this user's processes and connections once | Creates/updates store |
| `immunity view` | Write HTML report pages and open the summary | Writes `view.html` and `view/` |
| `immunity reset` | Move a refused store aside and make a new empty store | Renames refused files; creates store |
| `immunity --help`, `immunity help <command>` | Command index or full usage of one command | None |

Details that `immunity help <command>` does not print:

- `immunity run`: waits up to 60 seconds for the run lock before skipping (exit 4). On a color terminal, prints a running line on standard error and clears it on exit. Passing `--checkouts-root` outside the home folder runs a narrowed check: it writes `run_narrowed`, leaves `checked_at` and `fresh` on the prior full check, and prints a notice in text form.
- `immunity status`: `--coverage` affects text output only (ignored with `--json` or `--proto`), printing counts, faults, limits of this version here, unreached machines, non-full readings, recent watched-place changes, and reset history. Short text omits limits of this version, marking standing conditions with `!` and passing conditions with `…`.
- `immunity findings`: in text form, open findings in one group with equal urgency fold into one line with a ready-to-paste `seen --with` command. `--id <id>` prints every named finding regardless of state and fails the whole command with `unknown_finding` (exit 2) if any ID is missing.
- `immunity finding <id>`: `--days` on `expected` accepts 1 to 3650 (default 30). `seen` takes no `--days`; `reopen` takes neither `--reason` nor `--days`. `--via agent` requires a non-blank `--reason` on `expected` and `seen`. Journal entries (`rests_on`) appear in `--json` and `--proto` only.
- `immunity vulnerabilities`: accepts `--all` to return every affected package, unknown package, and unread place. Without `--all`, JSON and protobuf cap each list at 200 items (with exact totals) and text output shows at most 10 unknown packages and 10 unread places.
- `immunity machine`: accepts `--files-anywhere` to include watched files inside checkouts among the machine's parts (used by `immunity view` for the page of this Mac).
- `immunity project`, `immunity program`, and `immunity machine`: paths and `file:` or `checkout:` IDs are normalized textually (`..`, `.`, repeated and trailing slashes) without following symbolic links, keeping a slash after `~/` inside the home folder. An argument whose prefix before the first colon is a known entity type (`checkout`, `file`, `component`, `machine`) is treated as an ID; any other word, including `x:y`, is a path. Lookups match exact text first, then case- and Unicode-folded keys (adding a rule-generated coverage note on folded-only match). `immunity project` follows symbolic links only outside macOS-protected folders and never lists inside the project directory; `immunity program` never touches disk. Ambiguous names fail with `several_programs` or `several_machines` (exit 2) and list every matching ID in `ids_text`.
- `immunity owner`: `retired` and `not-mine` require a non-blank `--reason`; `withdraw` takes no reason. For `sweep/sweep.sh` locking behavior, see [readers.md](readers.md#readers-about-servers).
- `immunity view`: builds all pages in one read transaction from contract answers (`status`, `findings`, `finding`, `rules`, `machine`, `vulnerabilities`, `owner`). Writes each HTML page, `view/happens.js`, and `view/made.json` (last) to temporary files in the same folder and renames them into place, preserving replaced permissions and removing stray temporary files on the next run. After a full write, removes any `view/<name>.html` listed in the previous `view/made.json` that this write omitted (plain file names only, never following links). Prints written paths before calling `open`, so paths still print if `open` fails. `--if-stale` also rewrites when the underlying full check is stale.
- `immunity on` and `immunity off`: refuse `--store`. A `Service` answer exits 0 whatever its `recording` holds, so a caller reads `recording` (`busy`, `failed` and `not_known` mean the recording is not as asked or not known). For Login Items (`AssociatedBundleIdentifiers`), `immunity on` takes `CFBundleIdentifier` from the outermost enclosing `.app` if it is 1 to 155 ASCII letters, digits, dots, or hyphens, falling back to `ai.nuanu.immunity.core`. See [core-service.md](core-service.md).
- `immunity reset`: takes a store refused as `not_a_store`, `older_format`, `newer_format`, `unknown_format` or `damaged`, when `--refused` names that outcome. A store that opens is refused as `store_readable`; for `--refused damaged` it is first read whole with SQLite's `integrity_check`, since a damaged page is met only by whoever reads it. It moves the store file first, then `-wal`, `-shm`, and `-journal` if present, by hard-linking each to `<name>.aside-<YYYYMMDDTHHMMSSZ>` in the same folder and unlinking the old name. Refuses if any target name exists, never moves a directory, and handles orphan `-wal`, `-shm`, or `-journal` files when no store file is present.

### Store locking and exit codes

Read-only commands open the store read-only and read their entire answer in one read transaction. They read the last committed state immediately without waiting for a check or watcher, never block writers, and ignore uncommitted writes from killed processes. Read-only access works on an unwritable directory as long as `store.db-wal` and `store.db-shm` sit beside `store.db`. A reader waits only while SQLite rebuilds the WAL index after an unclean exit (up to 5 seconds, then `store_busy`, exit 4).

Short write commands (finding answers, `verdict`, `owner` statements, `off`'s journal entry, `sample`, and the start of `run`) validate the store read-only first so refusals report immediately even during a check. They then wait for the run lock (up to 2 seconds, or 60 seconds for `immunity run`) and commit in one transaction (5-second SQLite busy timeout). On timeout, nothing is written and the command exits 4 (`run_in_progress`, outcome `run_lock_held` or `store_busy`); `immunity off` still succeeds and records the reason in `not_recorded`. A background watcher's skipped full check retries within 5 minutes.

| Exit | Meaning |
|---|---|
| 0 | Answered |
| 1 | Event log unreadable (`matches`, `history`, `rules --over-log`, `verdict`); `on` or `off` refused or incomplete; store work failed (`command_failed`); `run` committed its check but could not read its answer back (`answer_unreadable`) |
| 2 | Command-line misuse, unknown ID, ambiguous query, or refused answer, verdict, or reset |
| 3 | Unreadable or refused store, or a store's folder that cannot be made (`store_unreadable`), or full disk during `run`, `sample`, `view`, or `servers` |
| 4 | Another check or writer holds the store or run lock (`run_in_progress`); retry |
| 5 | Another watcher holds the store (`watch_in_progress`, `immunity watch` only) |

Store failures populate `Error.outcome`, `Error.cause`, and `Error.recovery` in `Failure` (every word is defined in `contract/immunity/v1/common.proto`). Command-specific codes: `immunity owner` uses `no_store` when absent; `immunity sample` and `immunity run` use `sample_failed` and `run_failed` for work failures; a full disk (`SQLITE_FULL`, `ENOSPC`, `EDQUOT`) during `run`, `sample`, `view`, or `servers` exits 3 with `code = store_unreadable`, `outcome = disk_full`, and `recovery = free_space`.

### Terminal text and error formatting

`immunity status`, `immunity findings`, `immunity finding <id>`, and finding answers adapt to standard output:

- Terminal: wraps to terminal width (default 80 columns), truncates cuttable table columns with `…` (paths keep start and end, sentences keep start), wraps long labeled values without cutting, formats timestamps relatively ("3 min ago" up to 1 hour, "2 h ago" up to 1 day, then local "16 Nov 05:44"), and colors levels, failures, and commands. Non-empty `NO_COLOR` or `TERM=dumb` disables color while keeping wrapping and relative times.
- Pipe or file: truncates nothing, emits no escape sequences, and prints timestamps as `2026-11-16 05:44 UTC`.
- Source text is escaped before measuring, wrapping, or coloring and never starts at column 0.

Other commands print identical text to terminals and pipes.

In text mode, errors print to standard error with nothing on standard output: `error:` and the cause on line 1, indented corrective lines (for misuse, the typed command rewritten in canonical order with values kept and missing parts as placeholders), then labeled indented quoted detail. No command or an unknown command also prints the one-line command list. With `--json` or `--proto`, failures print `Failure` on standard output and nothing on standard error.

### Flags for tests

`--brew`, `--checkouts-root`, `--tailscale`, `--dscl`, and `--indicators` are documented with their readers in [readers.md](readers.md). `--threats-input`, `--osv-crates-input`, `--osv-npm-input`, `--osv-pypi-input`, `--osv-go-input`, and `--curl` are in [threats.md](threats.md). `--launchctl` and `--home` (for `on` and `off`, required together) are in [core-service.md](core-service.md).

`--brew-input`, `--servers-input`, `--sessions-root`, `--system-root`, `--tailscale`, and feed inputs replace their source whole and count as a full check. Use them only with a dedicated `--store`; an empty stand-in against a real store retracts real facts as gone.

- `--machine-name <name>` (`immunity run`): machine name in place of local or short hostname; an existing store keeps its machine ID and stores the new name beside it.
- `--brew-input <file>` (`immunity run`): saved `brew info --json=v2 --installed` JSON read instead of running `brew`.
- `--servers-input <dir>` (`immunity run`): server sweep directory in place of `sweep/` next to the store.
- `--sessions-root <dir>` (`immunity run`): Claude Code sessions directory in place of `~/.claude/projects`.
- `--system-root <dir>` (`immunity run`, `immunity status`, `immunity matches`, `immunity history`, `immunity rules`, `immunity view`, `immunity verdict`, `immunity watch`): system root and collector log base in place of `/`. `status`, `matches`, `rules` and `view` look at the collector there to serve the event level; they never take the root from a running watcher. Ask a store made under another root with that root again, or its collector is judged against `/`.
- `--sample-input <file>` (`immunity sample`, `immunity watch`): saved JSON snapshot of processes and connections in place of live sampling.

## The contract

Programs and agents integrate with Immunity Core through its CLI contract. The protobuf schema in `contract/immunity/v1/` (package `immunity.v1`) is the source of truth: every message, field, enum value, and unknown-value fallback is documented there. The committed Rust crate `immunity-contract` in `contract/` (version `1.91.0`, matching `format` 1) holds the generated types and serde JSON implementation, depends only on `prost` and `serde` (re-exporting `prost`), and is consumed by git revision. See [contract/README.md](../contract/README.md) for setup, the client loop, example code, and golden samples.

Every contract command answers with one message in one of three forms: binary protobuf (`--proto`), one line of Immunity Core's serde JSON (`--json`), or human text rendered from that message alone (neither flag). Programs should always pass `--proto` or `--json`; passing both fails with JSON `Failure`, and `immunity verdict` refuses calls without either.

Check the exit code before decoding. On failure, commands print `Failure` (`common.proto`), which omits `format` and numbers fields from 1000 so decoding it as an answer reads `format == 0`. For JSON conventions, `_text` escaping, `store_id` (16 random bytes from `getentropy`, 32 lowercase hex chars, kept in `meta`), and unknown-enum defaults, see `contract/immunity/v1/common.proto`.

| Commands | Message | Schema file |
|---|---|---|
| `status`, `run` | `Status` | `contract/immunity/v1/status.proto` |
| `sample`, `reset` | `Sample`, `Reset` | `contract/immunity/v1/status.proto` |
| `on`, `off` | `Service` | `contract/immunity/v1/service.proto` |
| `project`, `program`, `machine` | `Known` | `contract/immunity/v1/known.proto` |
| `findings`, `finding` | `Findings`, `Finding` | `contract/immunity/v1/findings.proto` |
| `matches` | `Matches` | `contract/immunity/v1/matches.proto` |
| `history` | `History` | `contract/immunity/v1/history.proto` |
| `verdict` | `Verdict` (in), `VerdictRecorded` (out) | `contract/immunity/v1/verdict.proto` |
| `rules`, `rules --over-log` | `Rules`, `Replay` | `contract/immunity/v1/rules.proto` |
| `vulnerabilities`, `vulnerability` | `Vulnerabilities`, `Vulnerability` | `contract/immunity/v1/vulnerabilities.proto` |
| `owner` | `Statements`, `StatementMade` | `contract/immunity/v1/owner.proto` |
| Shared types, `Failure`, events | `Failure`, `FindingRef`, `Event` | `common.proto`, `event.proto` |

### `immunity status`

Every field of `Status`, `Headline`, and `Condition` is documented in `contract/immunity/v1/status.proto`. Cross-field rules for callers:

- Derive overall state from `headline` and `conditions`, showing calm only for `calm`, and prompt the user only for open findings or standing `conditions` that carry a `recovery` word (`check_now`, `turn_on`, `grant_access`, `turn_on_events`, `follow_advice`).
- Take freshness from `this_mac.fresh` of a `Status` asked now. A cached `Status` is never calm once `fresh_for_seconds` (7200) have elapsed since `this_mac.checked_at`, and it can stop being fresh earlier by the length of its check, because a check is aged from its start: ask again before showing calm from a cached answer.
- `check_stage` and `last_run.stopped_in` read `feeds/check-<run id>.lock`; `stopped_in` is checked only after seeing that lock free and re-reading the store, and reflects the last noted stage (a check waiting for the store after downloads still shows `downloading`).
- `watched.kinds[].fresh` includes runs narrowed with `--checkouts-root`; treat a kind as empty only when `coverage` is `full` and `fresh` is true.
- A failed download of CISA KEV or OSV data raises no `not_covered` cause while prior data stays current (2 hours for crates.io and CISA KEV, 26 hours for npm, PyPI and Go); `threats` and `vulnerability_data` still report the failure.
- `needs_a_look.judged_harmless_total` counts, within `total`, the findings with `judged_harmless`: open, not urgent, and judged `harmless` by the responder as they are now (the exact conditions are at `ListedFinding.judged_harmless` in `findings.proto`). No other count, nor the headline, goes down by it, and verdicts are not signed: a client that shows `total` less this number is showing the responder's word, and should say so.

### `immunity project`, `immunity program` and `immunity machine`

Every field of `Known` and its four rule-generated readings is documented in `contract/immunity/v1/known.proto`. Cross-field rules:

- Each command answers only its own entity type (`checkout`, `component` or keg `file`, or `machine`); an ID of another type fails with `not_a_project`, `not_a_program`, or `not_a_machine` (exit 2). No command answers for a standalone watched file (`file:` IDs resolve to their enclosing project or program).
- `same_as` ties run one hop from a program to its parts (Homebrew formula to kegs; app bundle to its Application Support code folder), so two apps matching one folder remain separate programs and both stay `held` while the folder holds code.
- `presence` compares IDs byte-for-byte, so querying another case spelling or an old path now traversing a symlink into a protected folder can return `gone` while the thing stays `held` under its canonical ID.

### `immunity findings` and `immunity finding <id>`

Every field of `Findings`, `Finding`, `Answer`, and the seven `Evidence` variants is documented in `contract/immunity/v1/findings.proto`. Cross-field rules:

- Multi-finding answers use `--with <id>` repeated once per additional finding in one atomic transaction, recording an ordinary answer on each named finding under one run ID. Unnamed findings are never changed. Because `Status` caps its list at 50 per source, read `immunity findings` to obtain every member of a `watched.git-hook` group.
- `seen` and `reopen` accept any named findings with `--with`; `expected` accepts only a pair (core finding plus `verdict.suspicious` finding of the same rule and thing, checked regardless of occurrence) or findings sharing one `group`.
- Pass `--journal-seq <n>` from the message shown to the user (smallest `journal_seq` across multiple reads). Required for `seen` and `expected` with `--with`, `--via agent`, or `--via app`; optional from the command line and on `reopen`.

Refusal codes for finding answers (nothing is recorded on refusal; `detail_text` quotes any offending `--with` ID):

| Code | Exit | When |
|---|---|---|
| `not_the_pair` | 2 | `expected` with one `--with` naming neither the pair nor a group member |
| `named_twice` | 2 | Any finding ID named more than once |
| `not_one_group` | 2 | `expected` with several `--with` mixing pairs, ungrouped findings, or groups |
| `unknown_finding` | 2 | Named ID absent from store |
| `finding_closed` | 2 | `seen` or `expected` on a finding neither `open` nor `expected` |
| `thing_not_known` | 2 | `expected` on a published rule's finding whose program or folder is not known |
| `finding_not_answered` | 2 | `reopen` on an unanswered finding |
| `changed_since_read` | 2 | Named finding or linked `verdict.suspicious` finding changed after `--journal-seq` (a match of the finding's own rule does not refuse `expected`) |
| `journal_seq_ahead` | 2 | `--journal-seq` exceeds the store's latest journal sequence |
| `usage` | 2 | Missing required `--journal-seq`, duplicate `--journal-seq`, or invalid flags |
| `store_unreadable` | 3 | Missing or unreadable store |

### `immunity matches`

Every field of `Matches`, `Evaluated`, `Collector`, and `Unevaluated` is documented in `contract/immunity/v1/matches.proto`, and event fields in `contract/immunity/v1/event.proto`. Cross-field rules:

- Pass `continue_after` back whole as `--after`; tokens from another store, ahead of the store, or from an incompatible format fail with exit 2 (restart without `--after`).
- Each call stops at `--limit` matches (default 1,000) or 4 MiB of matched log lines, whichever comes first; keep polling while `more` is true.
- An empty page is quiet only when every quiet condition in `matches.proto` holds; without a watcher, `evaluated.state` is `behind` (`no_watcher`) and never quiet.
- To fold many matches: every match of one event has the same `position`, so rows of one `position` are one event. Group program starts by `rule.name`, `responsible_program_text` and `working_directory_checkout_id_text`, or `working_directory_text` where there is no checkout; a field that is absent is a group of its own. In a group keep each distinct `args_text` once, with its count and its first and last `happened_at`, and cut long text only in what you show. Never fold a match with `raised: finding`.
- `evaluated.not_judged_by_reason` counts, by reason, how many times a rule could not judge an event read after the place passed. Successive pages add up: the first page of a place carries all of it. While it is not empty the page is not quiet.
- Exits 0 with `collector.state == not_installed` when no collector is installed, or `paused` when it was stopped with `uninstall --keep-log`, 3 (`store_unreadable`) without a store, and 1 (`log_unreadable`) if the log cannot be read.

### `immunity history`

Every field of `History`, `HistoryGap`, `HistoryNotRecorded`, `HistoryCut`, and `HistoryEmpty` is documented in `contract/immunity/v1/history.proto`, and event fields in `contract/immunity/v1/event.proto`. Cross-field rules:

- Name the process by `--instance <word>` (`Process.instance` from an event) or by `--pid <n> --started <microseconds>` (`DetachedProcess.pid` and `DetachedProcess.start_micros` of `immunity finding <id>`). Never opens the store and refuses `--store`.
- For a finding that names a path and no process, `--path <path>` lists the file events about that path or beneath it, each with the process that did it, whose tree `--instance` then gives. The path is absolute and compared as text with the log's, with `/etc`, `/tmp` and `/var` taken as the same as `/private/etc`, `/private/tmp` and `/private/var`; other links are not followed, and `~` is not expanded. A path is taken as the core prints it, with a backslash or a hidden character written `\u{…}`. It reads the whole log across collector restarts, newest file first, so a cut answer keeps the latest events. The rules below about passes, segments and descendants are for a process.
- Two passes over the collector's segment from the process's first recorded image: the first reads program starts only to settle tree membership (including the pre-`exec` instigator of each member joined by its parent); the second reads every line to where the first ended and lists descendant starts, in-tree file events and [connections](event-level.md#connections) in log order.
- Stops at the end of the segment, at 1,000 events, at 4 MiB of raw log lines (checked before the next event or later image, matching `immunity matches`), or at 10 seconds from the start (checked between lines and files while the log is read), setting `cut` (`limit` or `time_limit`). To read further into a large tree, ask for the history of a listed descendant by its `Process.instance`.
- Records never cross a collector restart (`collector_restarted`). `gaps` names reasons something inside what the second pass read is known to be lost or could not be placed; an empty list does not mean the answer is all the tree did (a process that only forked is not listed).
- `not_recorded` names the kinds nothing recorded in what was read, so that an empty list does not read as nothing having happened: reads of files, writes into a file already there and deletions, always; and, for a process, connections, or that the log does not tell whether they were recorded.
- Exits 0 with `empty_reason` (`no_event_log`, `log_begins_after`, `process_not_in_log`, `process_ambiguous`, `not_read_in_time`, or for `--path` `path_not_in_log`) when the process or an event about the path could not be read, 2 (`usage`) on bad flags, and 1 (`log_unreadable`) if the log cannot be read.

### `immunity verdict`

Every field and rule of `Verdict` and `VerdictRecorded` is documented in `contract/immunity/v1/verdict.proto`. Cross-field rules:

- Pipe one `Verdict` on standard input with `--proto` or `--json`. Terminal stdin, inputs over 65,536 bytes, unknown or duplicate fields, setting both `match` and `finding`, and non-canonical protobuf encodings are refused.
- Include `store_id` from the judged message and a unique unguessable `verdict_id` (such as a UUID) for safe retries (`already_recorded`).
- In a verdict about a finding, include the `shown_tag` of the `immunity finding` answer it was judged from. `counted` in the answer says whether the finding is now `judged_harmless`, and if not, why. On `not_as_read`, read the finding again and send a new verdict with a new `verdict_id`. The tag is not compared when a verdict is repeated under its `verdict_id`.

Refusal codes (nothing is recorded on refusal):

| Code | Exit | When |
|---|---|---|
| `usage` | 2 | Missing `--json`/`--proto`, terminal stdin, or invalid arguments |
| `too_large` | 2 | Input over 65,536 bytes |
| `not_a_verdict` | 2 | Unreadable, unknown or duplicate field, invalid target, invalid kind, bad levels, or a `shown_tag` with a match |
| `empty_reason`, `empty_case` | 2 | `reason_text` or `case_text` has no visible character |
| `reason_too_long`, `case_too_long` | 2 | `reason_text` over 1,000 or `case_text` over 200 Unicode scalar values |
| `verdict_id_not_a_token` | 2 | `verdict_id` is not 1 to 200 printable ASCII characters (`!` to `~`) without `\` |
| `holds_secret` | 2 | A key (`case_text`, `verdict_id`, `store_id`, or target) holds a recognized secret (`reason_text` is redacted, never refused) |
| `secrets_unchecked` | 1 | Secret patterns failed to load |
| `another_store` | 2 | `store_id` does not match this store |
| `verdict_id_reused` | 2 | `verdict_id` reused with different content (`detail_text` names differing fields, prior kind, and timestamp, never text) |
| `unknown_finding` | 2 | Named finding ID absent from store |
| `match_gone` | 2 | `harmless` verdict whose event line has left the log |
| `no_such_match` | 2 | Invalid position, unshipped rule, unknown file generation, missing match in retained generation, or invalid/future file timestamp |
| `log_unreadable` | 1 | Event log unreadable |
| `store_unreadable` | 3 | Missing, incompatible, or unreadable/unwritable store |
| `run_in_progress` | 4 | Store or run lock held; safe to retry |

## Secrets in what Immunity Core keeps and prints

Command lines and reasons can hold credentials, and Immunity Core output reaches the user's AI agent. Recognized secrets are redacted from program-start arguments before storing finding evidence and again every time an event is printed, in every command and format. Published rules evaluate on the raw arguments in memory first, so redaction never changes rule matches.

Redaction also runs on prose fields without refusing them: collector output (`said_text`), reasons on `finding`, `owner`, `verdict`, and `reset` (listing cuts in `reason_cuts`), quoted failure details (`detail_text`), echoed query strings (`asked_text`, `id_text`), and source-supplied reasons (each redacted on its own before joining with core prose). Keys (`case_text`, `verdict_id`, `store_id`, verdict targets) are never rewritten and fail with `holds_secret`. Paths, file names, server names, working directories, and script paths are not searched; source backslashes print as `\u{5c}` so no path can forge a cut mark.

Patterns live as data in `rules/secrets/`. Immunity Core recognizes:

- Gitleaks (`config/gitleaks.toml` at commit `5f6ec56cfa6f`, in `rules/secrets/gitleaks/` with `NOTICE`): 217 rules not bound to a file path, using their keywords, secret group, entropy threshold, and allowlists (omitting three example allowlist strings named in `NOTICE`, `gitleaks:allow`, decoding passes, and path allowlists).
- Secret-named flags and keys: Datadog's list (`*password*`, `*passwd*`, `*mysql_pwd*`, `*access_token*`, `*auth_token*`, `*api_key*`, `*apikey*`, `*secret*`, `*credentials*`, `stripetoken`) plus `token`, `pass`, and `passphrase`, regardless of length or entropy. Matching ignores case, equates `-`, `_`, and `.`, matches bare words as whole name or final segment, triggers at word start and after `=`, `:`, `&`, or `?`, and takes the value after `=`/`:` or as the next non-`-` argument.
- URL passwords via `detect-secrets`'s `BasicAuthDetector`, including empty usernames (`redis://:<password>@host`), up to the last `@` before the host.
- Unquoted `Authorization` and `Proxy-Authorization` headers, and MySQL or MariaDB passwords attached to `-p`.

For Immunity Core's own forms (flag values, `Authorization`, `-p`), when a name begins an argument (such as `--password=<value>` or `DB_PASSWORD=<value>`), the value runs to the end of that argument including spaces. Inside a longer text (such as `sh -c`), the value is one shell word following quotes and escapes; after an unclosed quote, unusual backslash escape, or shell expansion (backtick, `$(`, `${`, `$[`, `$'`, `<(`, `>(`), every later value runs to the end of the argument.

Only the secret value is replaced, preserving program, flag, key, delimiter, and argument count. Each cut becomes `\cut{<kind> <length>}` (Unicode scalar values), with `<kind>` one of `gitleaks:<rule id>`, `immunity:flag-value`, `detect-secrets:basic-auth`, `immunity:authorization`, `immunity:mysql-password`, `immunity:too-long`, or `immunity:no-patterns`. Machine callers should read `cuts` or `reason_cuts` instead of parsing marks.

When quoting Immunity Core output in a reason, recognized marks (bare or JSON-escaped) stay intact while surrounding text is scanned both with and without a space at the mark. Quote text output directly or leave a space after each mark; a mark glued to following characters (such as compact JSON `"--token \cut{immunity:flag-value 11}"],"cuts":`) causes the rest of that shell word to be cut.

Caps and fail-closed rules:

- Inputs over 64 KiB are withheld whole as `immunity:too-long`.
- Failed SSH visit output is read whole up to 4,352 bytes; for longer files, only the first line within 4,352 bytes and the last line within the final 4 KiB (skipping up to 1 MiB trailing whitespace) are read, capping server reasons at 4 KiB.
- Fields capped at 256 characters (such as `detail_text`) are truncated after redaction, keeping any mark whole or dropping it.
- If pattern files fail `rules/secrets/SHA256SUMS`, contain unknown keys, miss the load-time self-test secret, or fail to compile on first keyword hit, affected text is withheld whole as `immunity:no-patterns` and verdicts fail with `secrets_unchecked`.

Stored text is re-redacted on read so newer patterns apply to older rows. For unrecognized secret forms, see [What this version does not see](#what-this-version-does-not-see). The collector's root log is uncut ([event-level.md](event-level.md#who-can-read-the-log)).

## Files Immunity Core keeps

Per-user files live under `~/Library/Application Support/ai.nuanu.immunity.core/` unless `--store` points elsewhere:

| Path | Contents |
|---|---|
| `store.db`, `store.db-wal`, `store.db-shm` | SQLite store in WAL mode and its log/index; move, copy, or delete together |
| `raw/<run>/` | Raw reader inputs, copied only when changed |
| `feeds/` | OSV downloads that were cut or could not be read, and lock files of checks (`fetch.lock`, `check-<run id>.lock`) |
| `indicators.json` | User-supplied indicator list, when present |
| `sweep/` | `sweep.sh`, `probe.sh`, `skip.txt`, and server sweep files |
| `view.html`, `view/` | HTML report pages, `happens.js`, and `made.json` |
| `bin/immunity` | Managed binary copy run by the login job when the source binary is not root-only |

The optional event collector keeps its files under `/Library/Application Support/ai.nuanu.immunity.core/event-level`.

The store uses format 19 (`src/store.rs`). Only `immunity run`, `immunity sample`, and a newly starting `immunity watch` create a store when none exists (`immunity on` starts the watcher). `status`, `vulnerabilities`, `vulnerability`, `rules`, `rules --over-log`, `history`, `servers`, and `off` answer without creating a store. All other commands (including finding answers, `owner`, `verdict`, and an already-running watcher) refuse a missing store.

Creation builds `.store.db.making-…` beside the path in WAL mode with its schema, format, and `store_id` in one transaction, links it into place with `link(2)`, and opens it once to create `-wal` and `-shm`. When the last writer closes with no readers open, SQLite checkpoints the WAL and keeps empty `-wal` and `-shm` files so read-only callers can open the store in an unwritable folder. Orphan `-wal` or `-shm` files with no `store.db` fail with `not_a_store` (exit 3); a `store.db-journal` rollback file fails with `unknown_format` (exit 3).

Every open validates format `19`, WAL mode, `store_id` (32 lowercase hex chars), and exact `sqlite_master` objects (tables, indexes, views, triggers, and normalized SQL text). Only a published older format or registered pre-release draft is migrated; any other mismatch, empty file, or non-SQLite file is refused unchanged.

The store keeps every reading of the last 20 runs in the journal and of the latest finished run, folding the other unchanged readings to their first and last entries ([how-it-works.md](how-it-works.md#coverage)). Watcher partial readings keep `watched-places-touched.txt` separately from full-place readings.

## Updating and removing

Stores of published older formats (format 11, format 12, the pre-release draft of format 12, format 13, format 14, format 15, format 16, format 17, and format 18) migrate automatically in place to format 19 on the first command that opens them, including read-only commands such as `immunity status` and watcher startup. Migration runs in one transaction under the run lock, commits only when the schema matches format 19 with no broken foreign keys, writes `migrated` to the journal, and keeps all findings, answers, owner statements, verdicts, and history. Failures roll back untouched; lacking write permission fails with `not_writable`. Stores of a newer format fail with `newer_format`: a build of that format reads them. Without one, `immunity reset --refused newer_format` sets the store aside, where that build still reads it, and starts a new store with no history.

Stores of format 10 or earlier fail with `older_format`. Run `immunity reset --refused older_format` to set the old files aside and start a fresh store. Starting fresh leaves prior answers, owner statements, verdicts, and journal history in the set-aside file:

- Run one check with the older build before updating if you want to catch changes since its last check, because the new store's first full check establishes a new baseline silently.
- The first check re-downloads vulnerability archives (npm about 220 MB, PyPI about 38 MB) and reads the collector log from its start, which can re-raise previously answered published-rule findings.

To update a source build, run `git pull` and `./build`; if using the login job, run the new binary's `immunity on` ([core-service.md](core-service.md#update)).

To remove Immunity Core:

1. Run `immunity off` to stop and remove the login job and stop event recording without a password ([core-service.md](core-service.md#turn-off)).
2. Delete the checkout and, to remove recorded data, `~/Library/Application Support/ai.nuanu.immunity.core`.
3. [Remove the installed collector and its log](event-level.md#install-and-remove) with the command for Immunity Events or for the four jobs.

## What this version does not see

`immunity status --coverage` lists active gaps and limits on this Mac, and `immunity view` collects them in its final section:

- Blocking or stopping anything: Immunity Core reports only and never blocks, suspends, or kills a process.
- Connections at connection time and hostnames: sockets are sampled every 30 seconds and record IP addresses only, unless another program writes connections as events ([event-level.md](event-level.md#connections)).
- Files modified in place, opened, closed, or removed: the collector records `create` and `rename`, plus `deleteextattr`, `gatekeeper_user_override`, `btm_launch_item_add` and `openssh_login` where macOS gives them.
- What already starts by itself outside the launch folders: an app opened at login or a helper an app registered from its own bundle is told when it is added while the collector records, never listed, and its removal is not told.
- `exit` events, which the collector does not record, and `fork` events, which it records only to find the parent of a program start: rules that upstream evaluates on `fork` run here on `exec` alone.
- Partial and excluded published rules: of 290 shipped published rules, 30 evaluate in part (1 SigmaHQ, 17 Elastic detection, 12 Elastic behaviour), while 96 Elastic detection rules and 163 Elastic behaviour rules are not evaluated at all. Run `immunity rules` or see [event-level.md](event-level.md#what-published-rules-need-that-the-level-does-not-give).
- Program starts and file creators without the collector: command lines at start, parent processes, file creators, and all published rules require the collector.
- Parent start times and deleted log-file line counts: `eslogger` omits parent start time in `exec`, and `evaluated.gone` in `immunity matches` reports only that lines were lost.
- Which process modified a watched file in place.
- Unreadable interpreter command lines: counted in `arguments_unreadable` while keeping the sample reading full unless this build cannot parse the system argument layout at all (`arguments_layout_unknown`).
- Vulnerability and indicator limits: vulnerabilities match only npm, crates.io, PyPI and Go lockfiles (never installed apps, Homebrew, servers, or other ecosystems); indicators match only projects the checkout search found. See [threats.md](threats.md#limits).
- Mac reader, watched-place, autorun, and server limits: see [readers.md](readers.md#limits).
- Background service limits: see [core-service.md](core-service.md#limits).
- Secret forms Immunity Core cannot recognize (and therefore may print):
  - secrets in paths or working directories;
  - program-dependent short flags (`sshpass -p x`, `docker login -p x`, `security add-generic-password -w x`) and uppercase program names before `-p` (`MySQL -px`);
  - standalone arguments with no matching pattern (such as `ngrok config add-authtoken x` or bare AWS secret keys);
  - values starting with `-` (such as `--password -x`);
  - headers other than `Authorization` or `Proxy-Authorization` without a keyword name, and bearer tokens outside headers;
  - secret names joined to non-delimiter characters (`//registry/:_authToken=x`, `/token=x`);
  - secret names with non-ASCII characters (such as a non-breaking hyphen) or values after a non-breaking space;
  - secrets inside JSON bodies (`-d '{"password":"x"}'`);
  - secrets inside encoded values;
  - the collector's root-owned event log, which stores raw command lines ([event-level.md](event-level.md#who-can-read-the-log)).
