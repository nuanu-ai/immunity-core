# How Immunity Core works

Immunity Core is one Rust binary, `immunity`, with SQLite compiled in, and an optional root collector that filters events from Apple's `eslogger`. A separate menu-bar app shows what the binary returns. This document explains how the parts, data model, findings and trust boundaries fit together, and which parts come from industry practice. Details live in [reference.md](reference.md), [readers.md](readers.md), [threats.md](threats.md), [event-level.md](event-level.md), [core-service.md](core-service.md), `src/usage.rs` and `contract/immunity/v1/*.proto`.

## The parts

- Readers each inspect one source (launch agents, shell profiles, lockfiles, installed software, SSH config, the event log) and write assertions and coverage rows.
- The store is one SQLite database in write-ahead mode (`store.db`, `store.db-wal`, `store.db-shm`) under `~/Library/Application Support/ai.nuanu.immunity.core/` by default, beside raw inputs, unfinished downloads and HTML pages.
- Rules and matchers read the store and write findings back. Built-in rules are Rust code (plus optional Sigma files in `rules/immunity/`); published rules run in `sigma-rust` (SigmaHQ unchanged; Elastic detection and behaviour rules translated to Sigma); matchers compare facts against OSV, CISA KEV and indicators.
- Commands read the store and return one contract message as protobuf (`--proto`), JSON (`--json`), or text rendered from that message alone. Only `immunity servers`, `immunity view` and `immunity watch` print other forms.

The store is the sole seam between parts, so any part can be replaced by another writing the same facts.

Inside the binary the modules under `src/` are named in seven layers, lowest first: helpers, the store, readers, rules, answers, text and commands (`scripts/layers.txt`). A module uses its own layer and the layers below. These layers rank the modules and set which way uses go; they add no interface and are unrelated to the external responder. `scripts/lint.sh` refuses a new use of a layer above and a module in no layer. The uses of a layer above that exist today are listed in that file, each with the number of places it stands at, and the list and its numbers only shrink.

The optional menu-bar app and the HTML pages written by `immunity view` draw solely from the contract messages and add no knowledge (`scripts/lint.sh` forbids store or internal status imports in page code). What a finding rests on is turned into labelled rows in one place (`src/finding_evidence.rs`), and the text and the page each print those rows. A test comparing the two was turned down: it finds a gap only after it is made. The app polls status and findings, notifies only on urgent findings, shows non-app answers with Take back, and opens the report ([reference.md](reference.md#commands)).

```mermaid
flowchart TD
    collector["Collector, optional, as root<br/>Immunity Events or four jobs"] --> log[("Event log<br/>1 day, 2 GiB cap, 128 MiB files")]
    mac["Files and tools on this Mac<br/>launchd, shells, SSH, git, apps, lockfiles"] --> readers
    feeds["Public data over HTTPS<br/>CISA KEV, OSV"] --> readers
    log --> readers["Readers<br/>facts with source and coverage"]
    readers --> store[("Store, SQLite<br/>facts, coverage, journal")]
    store --> rules["Rules and matchers<br/>Immunity Core's own, SigmaHQ, Elastic, OSV"]
    rules --> findings["Findings<br/>severity, confidence, ATT&CK, evidence"]
    findings --> store
    store --> commands["immunity commands<br/>protobuf, JSON, text"]
    commands --> app["Menu-bar app"]
    commands --> agent["Your AI agent"]
    commands --> page["HTML pages"]
```

## When things run

`immunity run` runs every reader once and evaluates every rule. A full check downloads public feeds, prepares downloaded OSV updates, reads Homebrew's packages, local accounts, this account's cron table and the admin and user certificate trust settings, reads agents' sessions, walks projects for lockfiles and reads installed software (application bundles and their signers, Homebrew kegs, global npm packages and applications' code under Application Support) before taking the run lock and opening its write transaction, then holds the store for the remaining readers, rule evaluation, commit and housekeeping. The walk for checkouts, other autorun points, servers' files and local traces stay under the lock by design, and so do the comparison of each installed package's files with the list kept before and the look in the event log for who changed them. Installed software is read before the store over a read-only connection, for the seals and folders of code the store held; a store that cannot be read then is read under the lock. Each gathered reading is applied as it was observed, with the time its gather began. The walk is dated by the time the gather began, and a lockfile created after the walk has passed its folder is read by the next check. The check compares each supported lockfile's metadata at discovery with what it opens. It marks a file that changed in that interval unread and keeps the dependencies read from it before. Agents' sessions are read before the store from the cursors the store holds, which also gives the walk its candidates; the reader under the lock goes over them again from the cursors that reading made and decides: a file not written since is not read again, and one written since is checked up to its cursor and read on from there. A project the gather did not walk (one that appeared since, one whose earlier lockfile the walk does not list, or one past the 2,000,000 entries the gather keeps) is walked under the lock. For a downloaded OSV feed that the store already holds, the check reads the feed's stored ids in one short read-only transaction, unpacks and compares the archive outside the lock, and keeps the new and changed records and the gone ids, up to 32 MiB of their text, to apply under the lock. A first import, a supplied archive, a retry of a failed archive after a `304`, a preparation that fails or exceeds the 32 MiB bound, or a feed whose latest successful reading moved on before apply is imported under the lock instead. Passing `--checkouts-root` outside the home folder narrows the checkout walk and does not count as a full check: freshness stays tied to the latest full check and event losses remain counted.

Below about 2 Mbit/s, npm's 220 MB archive takes more than 15 minutes to download. A limit on stalling alone would hold a check for an hour at 0.5 Mbit/s. Instead the next check asks for the remaining HTTP range. The server ignores `If-Range`, so Immunity Core pins the generation in the address and checks it in the reply. This lets curl append in place even if the check is interrupted. The server can still serve a replaced generation, so the first request sets the reading's date and how long the part is worth continuing.

The [background service](core-service.md) runs `immunity watch --background`, scheduling full checks at startup, hourly, and brought forward after a loss of events while the collector runs (at most once in 15 minutes), beside three faster loops:

- The watcher re-reads persistence and autorun places within about two seconds of a change. Cron tables, certificate trust settings and startup programs wait for a full check. FSEvents watches a few existing root folders whole (the home folder, each system place's folder from the table, any checkout outside the home folder and any external link target's folder, dropping any root under another) with folder-level events and a 1-second latency. An in-process table maps each watched folder (its nearest existing ancestor when missing, and its subtree for entry-watched folders) to its readings. For exact-matched folders, each watched name keeps its in-memory `lstat` signature (absent, or device, inode, ctime with nanoseconds, size and mode), so an event marks only the readings of names whose signature changed and drops writes to other files in the same folder. The FSEvents callback only looks folders up; the watcher's own thread takes the signatures. A signature taken less than a second after its ctime is not trusted as equal and is taken again at the next comparison, as git treats a "racily clean" index entry. Streams restart only when roots change. The table is rebuilt in the process at every minute look, which takes every watched name's signature and every entry-watched folder's listing (its own signature and each direct entry's) again and reads at once the readings of each that differs from the one kept, whatever FSEvents reported. Pending notifications stay in a bounded set of touched readings (or a full-rescan mark after dropped, coalesced or unnamed events), with a full scan after partial readings at the next minute look and at startup after subscribing ([readers.md](readers.md#watched-places)).
- User processes and connections sample every 30 seconds (`--sample-every`).
- When the collector is installed, an evaluator thread tails the event log on its own connection. Matches write within milliseconds, event-level coverage concludes every 10 seconds (`--events-every`), and store errors back off exponentially from 1 s to 60 s ([event-level.md](event-level.md#how-immunity-core-reads-it)).

`immunity watch` prints one JSON line per event, and one watcher holds a store. Full checks wait up to 60 seconds for the run lock before exiting 4 (`run_lock_held`) without committing; the background service retries within five minutes. A background check tracks its own progress because the watcher sees only its exit and output. Like the watcher, it uses a monotonic clock and marks work inside long steps, including SQLite statements. A fixed deadline would interrupt a slow check even while it advanced. Waiting 30 awake minutes for the run lock marks `waiting` in the watcher's lock file and reports a `read` failure. An incomplete subscription records a `places` failure naming the count and first three refused paths. Closing a client window never stops the core; a client that quits may turn the core off with `immunity off`, as a person can.

## Levels of access

| | Without administrator rights | With Apple's `eslogger` as administrator |
|---|---|---|
| Status | Default | Optional (`scripts/event-level/install` or `scripts/collector/install`) |
| Collects | Files, installed software, lockfiles, config, FSEvents in watched places, user process and connection samples | Same, plus program starts with arguments, file creates and renames, removed extended attributes, Gatekeeper overrides, items added to what starts by itself and sign-ins over SSH, with acting pid, pid version and start time |
| Detects | Built-in state rules, indicator and vulnerability matches | Same, plus SigmaHQ macOS rules and Elastic's translated detection and behaviour rules |

Immunity Events runs one root daemon that starts `eslogger`, filters its JSON and rotates the log. While an earlier recording or cleanup property list remains, the core reads the earlier jobs; the install removes them before it loads Immunity Events. Turned down on 21 December 2026, after it was built: a new collector that waited beside the earlier one and took over once it had access. It ran once on a Mac, had a root daemon run a script, and saved only the recording of a person who gave the password and not the access; that person is told that events are not seen, as anyone without the access is. Also turned down, measured the same day: a recorder of its own for program starts beside the one for file events. Through two recorders a file made and started at once arrived as started and then made in 1,371 of 2,000 pairs on an idle Mac, and sequence rules read the log in its order; the one recorder kept 12 of 12 marked starts inside 243,272 file operations. They use the same filter as a separate program, `immunity-filter`, with `rotatelogs` writing the same log ([event-level.md](event-level.md#what-runs-as-root)). The filter used to be Apple's `jq` with a filter script. On an overloaded Mac it got a few percent of a processor while `eslogger` held gigabytes of what it had not yet taken, so the filter became a program of the core. On the same invented messages it takes less than a tenth of `jq`'s processor time (0.94 s of user time against 12.71 s for 200,000 messages). It is a separate program of the crate and shares no module with `immunity`. It parses with `serde_json`, which the allowlist already holds; what it keeps, its shape checks and its bound on what `eslogger` holds are its own. For that bound it asks macOS for `eslogger`'s memory through `libc`, which the allowlist holds too. It reads standard input and writes standard output, and opens nothing else.

## Entities

An entity is something the user has or a check that ran. Its id combines type and natural key so independent readers name the same thing identically. Types live in a closed table (`entity_type`).

| Type | Natural key | Example id |
|---|---|---|
| `machine` | Mac's reported name, or tool alias for a server | `machine:<name>` |
| `container` | Machine and container name | `container:machine:<name>/<name>` |
| `checkout` | Machine and repo path (home-relative inside home, else full) | `checkout:machine:<name>/<path>`, `checkout:machine:<name>//<full path>` |
| `component` | Scope, ecosystem and package name | `component:machine:<name>/brew/git`, `component:<checkout id>/npm/<name>` |
| `file` | Machine and path of a file or folder unit | `file:machine:<name>/.zshrc`, `file:machine:<name>//etc/zshrc` |
| `trust` | Machine and certificate trust domain | `trust:machine:<name>/admin`, `trust:machine:<name>/user` |
| `program` | A program in a place, whose starts published rules matched: the id of the project or of the folder (the machine's with `/?` when not known), then the program's full path (empty when not known) | `program:checkout:machine:<name>/<path>//usr/bin/tar`, `program:file:machine:<name>/<path>//usr/bin/tar` |
| `check` | Machine and run id of a full check | `check:machine:<name>/<run id>` |

Ecosystem names match OSV, plus `brew`, `brew-cask` and `macos-app` (by bundle id). Lockfiles use real package names, never aliases. Bare names mean the public registry; git, path or alternate-registry entries carry a bracketed source such as `(git)` and never match public registry packages. Entries omitting their index carry `(unrecorded index)` and match under their plain name.

## Facts and their basis

Readers write assertions (one statement from one source), never bare facts.

| Field | Meaning |
|---|---|
| `subject`, `predicate`, `object` | Entity id, closed predicate ([readers.md](readers.md#vocabulary)), entity id or literal |
| `reader`, `source_ref` | Reader name and exact location read |
| `basis` | Evidence grade fixed per reader in code |
| `scope`, `kind` | Reading pair matching coverage |
| `observed_at`, `run_id` | UTC time and run that first wrote the statement |

A fact is the group of assertions sharing `subject`, `predicate` and `object`. Basis values run strongest first:

| Basis | Source | Example |
|---|---|---|
| `observed` | The thing itself | Installed app, server package list |
| `declared` | Tool-enforced config | Lockfile, SSH config |
| `mentioned` | Unenforced text | Agent session, README |

Because an attacker can write text, facts backed only by `mentioned` assertions never support "does not affect me". The kind keeps a text reader from passing as stronger evidence.

## Coverage

Coverage describes a reading, not the world. Every reader writes one row per `scope` and `kind` on every run (`reader`, `run_id`, `observed_at`, `scope`, `kind`, `completeness` in `full`/`partial`/`none`, `reason`).

Beside each non-full reading, `coverage_unread` holds one row per unread item: unit path and part (or none for whole-reading errors), cause, seeded `unread_how` word, optional `errno` and redacted source text. Full readings have no rows; a non-full reading takes its worst row's cause. Core logic reads `coverage_unread` and never parses prose `reason`.

Readers check source existence first, keeping four states apart:

- Absent source (such as missing Homebrew): `full` with a not-applicable note.
- Present, disconnected source (such as Tailscale off): `none` with `not_given` from a fixed table, preserving prior facts.
- Present, unreadable source (or unknown state): `none` with a failure cause.
- Unsupported source (`Gemfile.lock`, MacPorts, Nix): named as having no reader.

Two invariants are pinned by tests:

- "Does not affect me, known for certain" requires `full` and fresh coverage of that scope and kind.
- A missing reading is never evidence of absence and retracts nothing.

A calm statement (the green mark of the text, a row of the pages read in full) is printed only with leave from `src/calm.rs`, whose grounds are that what it speaks of was looked at lately and whole. A list, as `immunity findings` is, gives none: whether this Mac is well is said by `Status.headline` alone.

Freshness is judged per reader, scope and kind. Any timestamp more than five minutes ahead of the Mac's clock has no age and is never fresh. The store retains every reading of the last 20 runs, the latest finished run and everything written after them. Each full run folds older unchanged streaks to their first and last rows (keeping every latest reading) and reclaims space once free pages reach a quarter of the file; housekeeping failures never fail the run.

`immunity status` groups gaps by cause in `not_covered`, never counting them as findings. A fault is something this Mac is expected to have now and does not: the core's own work (checks, the watcher, an installed collector, current feeds), or something that was read here before (`read-before-not-read-now`). Failed downloads become faults only once cached data expires or is absent. Another account's closed file (`EACCES`, never `EPERM`) or a file behind another account's unsearchable folder is `not_given` while nothing there was ever read here and lookup crossed nothing this account owns; one function decides this ([readers.md](readers.md#readers-on-this-mac)). A watched regular file closed by itself in this way is read by its attributes instead ([readers.md](readers.md#watched-places)).

Everything that keeps this Mac from being watched whole, apart from the limits of this version, is in `Status.conditions`. A condition is `passing` when the core's own work ends it and the status bounds that work, and `standing` otherwise. A condition carries `recovery` only when a person's step can end it or end a passing one sooner, and clients prompt only for open findings or standing conditions with a `recovery` (`contract/immunity/v1/status.proto`, [reference.md](reference.md#immunity-status)).

## Lifecycle

Assertions move through `draft`, `live` and `retracted`:

- Runs write into `draft`. At commit, `full` scopes diff `draft` against `live`, promoting new rows, retracting absent ones (kept for investigation) and logging one `added`, `changed` or `removed` entry per subject and predicate.
- Under `partial`, new rows promote and nothing retracts, except where the reader says which things it did read: installed software read in a partial reading is compared as in a full one, and so are a project's packages of an ecosystem whose lockfiles were all read, and Homebrew's packages but those that may be one it names no tap for, and the aliases of the SSH configuration but those a `Match` it does not evaluate may apply to, when that is its only gap, and what each command of the server probe that succeeded lists; under `none`, nothing changes, except that a server whose probe found no `dpkg-query` has no `dpkg` packages.
- The server probe says what each of its commands returned, and a command that failed is a reading that failed: what it told before stays. A result for each source is adopted from collectors that report one beside their rows (node_exporter, Ansible). Turned down: stopping the probe at the first failure, guessing a failure from the size of an answer, and carrying the error stream, which is text from the server.
- When a checkout or container disappears (decided once after the last reader), its contents retract as one `removed` event. Open findings in a deleted checkout stay open unchanged, tagged with when it was found gone. Startup targets read after other watched places so another kind reading the same path owns it.
- When a version drops a kind or autorun point, the next full reading closes its facts as `retired` (never removed) and reports it once on the next run.
- Entity presence (`known::presence`) is `gone` only when every latest reading that held it was `full` and its latest retraction was not `retired`.

Full checks skip re-parsing unchanged project lockfiles. Each full reading stores every opened file's path, byte SHA-256 and the running binary's SHA-256 in `coverage_file`; when the next full walk opens identical files under the same binary hash, it carries coverage forward without re-parsing while still running vulnerability matching. Records leave with a project's facts.

Readers track coverage per unit (file, selected key or folder listing, keeping physical path and part separate). Reading a part clears its mark and ends a whole-file failure while sibling marks stay. One module (`src/look.rs`) tracks read, absent and unread units across autorun, watched-place, checkout, session, integrity, lockfile and indicator readers, deriving completeness, cause and reason from those lists; the deepest unit governs retraction.

Every newly seen item falls into one of three baseline cases:

- Change: proven absent before (unit previously read, or parent folder listed in full without it, including new clones and hooks). Raises its rule's finding.
- Silent baseline: the first reading of that reader and kind, for unseen units and folders. In checkouts only before the store's first full check; in this Mac's own places also after it, as for a newly added reader, since every reading of every place by a build that knows a kind writes its coverage.
- First read: anything entering reach after the first check (narrowed walk, agent-session project, newly readable folder or file). Sets its baseline and raises one informational `watched.first-read` finding.

Unreadable items and protected-folder links follow the same three cases: losing sight of a read unit is a change and keeps prior facts so edits made while unread surface once readable again. Checkouts count as absent only when their path or `.git` is gone or an ancestor ceases to be a folder or link ([readers.md](readers.md#readers-on-this-mac)); git hooks follow `core.hooksPath` and deduplicate identical shared hooks ([readers.md](readers.md#watched-places)).

New linked git worktrees compare against existing checkouts of the same repository: matching unchanged files log `same_as_sibling` without raising a finding. Because `.git` files are forgeable text, the relation is verified both ways (worktree `.git` -> `<git>/worktrees/<name>`, `gitdir` back to the worktree, `commondir` to a known checkout's git folder), excluding clones, copies, symlinks and submodules.

Readers copy changed raw inputs beside the store, stripping secrets such as SSH keys and reducing Homebrew's output to a summary. OSV archives are not kept once read. Stores carry a format version in `meta`. On open, published older formats (from format 11) and registered pre-release drafts migrate in place inside one transaction under the run lock, committing only when foreign keys pass and the schema matches `store::schema` exactly. Unknown, newer or damaged stores are refused unchanged ([reference.md](reference.md#updating-and-removing)).

## The journal

The journal is an append-only log of what Immunity Core did, observed and decided, enforced by SQLite `BEFORE UPDATE` and `BEFORE DELETE` triggers (`src/store.rs`). Raw collector events never enter it. Each row receives a monotonic `seq` cited by findings (`rests_on`) and conditional answers (`--journal-seq`).

Entry kinds come from the seeded `journal_entry` table, so unlisted kinds cannot be written and adding one needs no format bump. Crashed or lock-skipped runs leave `run_started` without `run_finished`. See `JOURNAL_ENTRIES` in `src/store.rs`.

## Findings

A finding is one issue a rule or matcher found about one entity, with evidence and journal references. `severity` and `confidence` are separate OCSF levels (`informational`, `low`, `medium`, `high`, `critical`). A finding is urgent only when `severity` is `high` or `critical` and `confidence` is `medium` or `high`; only urgent findings trigger app notifications.

Findings remain in the store if a later version drops their rule, listed and answerable as `finding of a rule not in this version` with absent levels, not urgent, ordered most severe after urgent findings.

Immunity Core takes rules from published sets (SigmaHQ and Elastic) and writes its own only where published rules do not exist (persistence baselines, autorun files, software changed in place, lockfile threats, detached inline interpreters, `verdict.suspicious`). A published rule stays as published. One that its publisher rewrote in a language the core does not evaluate is kept as last published in a language it does, named in `kept.tsv` of its set with that commit and the reason, since its publisher still stands by the detection and dropping it would end it here; a rule its publisher deprecated goes. Built-in rules are Rust code with an id, optional ATT&CK technique, fixed levels, event-or-state kind, fixed prose (`title`, `meaning`, `advice`) free of source text, and positive and negative test samples. Custom event-log rules can also be Sigma files in `rules/immunity/` under the same two-sample rule ([rules.md](rules.md)). Run `immunity rules` for the full list (`contract/immunity/v1/rules.proto`).

Watched-place and autorun rules also fire when a read file becomes unreadable. For `watched.startup-target`, executable changes stay journal-only when both readings verified, the resolved path stayed identical, and both share the same code identifier and Apple-vouched publisher (Apple, App Store team or Developer ID team); ad hoc, unsigned or teamless signatures never pass. For `watched.autostart`, adding or changing a collector launch daemon in `/Library/LaunchDaemons` stays journal-only when the regular file matches what this build's corresponding installer writes. Security tools skip alerts on their own components by verifying content or signatures, never by name. Immunity Core compares the parsed property list against its template, allowing only the event kinds, log cap and optional bundle identifier the installer accepts. Removing an earlier job stays journal-only if the same reading verifies the Immunity Events property list and finds all four earlier lists gone. Other removals and changes still raise `watched.autostart`. `integrity.package-files` and `integrity.app-code-outside` attach a diff of files and optional single-pass event-log writer evidence ([reference.md](reference.md#immunity-findings-and-immunity-finding-id)).

Findings have four states (`open`, `expected`, `seen`, `cleared`):

- Event findings stay open until answered; repeat matches update the open finding. A published rule over a program start has one for each program in each project: the program macOS holds responsible, by its path, and the checkout that held the working folder when the match was recorded, or that exact folder when none did; a checkout already gone holds nothing. A program or folder not known is apart from every known one. Any other published rule (file events, connections, sequences) has one for this Mac.
- State findings (lockfile rules) clear when a full ecosystem lockfile reading on current data shows the state ended, or when the checkout is gone; inconclusive checks leave them unchanged.
- Malicious-package findings (`lockfiles.malicious-package`, `lockfiles.malicious-name-removed`) never auto-clear because code may have run at install time; once absent from lockfiles, they stay open as `gone` with last-matched evidence snapshotted in the journal until answered.

## Answers

Findings stay open until answered via `immunity finding <id>`:

- `expected --reason <text>` hides a finding, and later matches of its rule about the same thing and no other, for 30 days (or `--days` 1 to 3650) and reopens it on expiry if a later occurrence was written after the answer (by write order, never timestamps). It is refused with `thing_not_known` for a published rule's finding whose program or folder is not known.
- `seen` closes it; a later detection opens a new finding. For a package a project depends on, `seen` is about what the finding named: another exploited CVE or another malicious release of it opens a new one.
- `reopen` withdraws an answer.

`--with <id>` answers multiple findings atomically, keeping an ordinary answer on each. `seen` and `reopen` accept any findings; `expected` accepts only a core/`verdict.suspicious` pair or one `watched.git-hook` group changed in the same check.

`--journal-seq <n>` works like HTTP `If-Match`: it refuses with `changed_since_read` if a match, reading, verdict, answer or state change joined any target finding (or its paired `verdict.suspicious` finding) after that sequence (own-rule matches do not refuse `expected`, and a reading of the vulnerability data or of CISA's list that changed nothing a package's finding was found for refuses nothing). `--journal-seq` is required on `seen` and `expected` with `--with`, `--via agent` or `--via app`.

Answers record `--via app`, `--via agent` or command line; non-app answers in force appear in `answered_outside_app` so the app shows Take back. Agents answer findings or make machine statements only after user agreement in conversation, passing `--via agent` and the agreed reason. Machine statements (`immunity owner`) follow the same audit rules (`statements_outside_app`), excluding retired or not-mine servers from sweeps while resurfacing any machine seen alive afterward (`src/usage.rs`, `contract/immunity/v1/owner.proto`).

## Verdicts

An external responder sends `suspicious` or `harmless` verdicts via `immunity verdict` with `store_id`, a reason, a case reference and (for `suspicious`) severity and confidence.

A verdict never mutates a core finding (state, occurrences, evidence, times, levels or urgency). Core findings behave identically whether verdicts arrive or not.

A `suspicious` verdict triggers `verdict.suspicious` for that rule and entity, creating or updating an event finding whose levels only rise and that only the person closes. A `harmless` verdict records an opinion beside its target without changing state.

The status counts, beside what needs a look, the findings that are not urgent and were judged `harmless` as they are now. `immunity finding` gives a tag of what it shows (`shown_tag`), as HTTP gives an `ETag`; a verdict gives it back, as `If-Match` does, and counts only if it is the finding's tag when the verdict comes and as long as it stays so. The tag is a hash of the whole answer but for its times, its verdicts, the core's own sentences for the finding and the mere fact that vulnerability data was read anew (`finding_answer::tag`), so whatever fact is newly shown of a finding is in it, and it takes in the person's latest answer, so one taken back starts anew. The count takes no finding out and the headline stays, because the responder is a model that may have read an attacker's files and its verdicts are not signed: what a person is shown from the two numbers is the client's choice.

An optional `verdict_id` makes retries idempotent and refuses reuse on different content; without one, identical messages deduplicate while open (`contract/immunity/v1/verdict.proto`, [reference.md](reference.md#immunity-verdict)).

## Trust boundaries

Files on the Mac, threat feeds, indicator lists and the responder's text may be attacker-controlled, including prompt injections aimed at an agent.

- Untrusted input is data. Files read from the Mac open through `src/open.rs` (`lstat` first, regular files only, resolved path opened with `O_NOFOLLOW_ANY`, `O_NONBLOCK` and `O_NOCTTY`, re-checked after open, refused past size cap). Nothing from a feed or indicator list is visited, downloaded or run. Source text appears only in `_text` fields, escaped everywhere (indented in terminal text, HTML-escaped in pages with one fixed script). Command-line secrets and prose reasons are redacted before storage and output while rules evaluate raw arguments in memory ([reference.md](reference.md#secrets-in-what-immunity-core-keeps-and-prints)).
- No model runs in collection, detection, stop paths or the app, keeping detection deterministic. Model-driven triage lives in the external responder, whose verdicts cannot quiet core findings.
- Nothing about the Mac leaves it. The core takes no command from the network and never connects to servers (server data comes only from user-run sweep files, [readers.md](readers.md#readers-about-servers)); the collector's root job takes two requests, stop and start the recording, on a local socket only the reader's account can reach. Outbound requests fetch only public threat feeds identical for every user ([threats.md](threats.md#what-is-asked-of-the-network)).
- Answers and verdicts are not signed, and a verdict never writes into a finding the core raised. The promise is that nothing is quieted silently through Immunity Core. A program running as the same user can still edit the store directly.

## What comes from the industry and what is Immunity Core's own

Where proven names, formats or rule sets exist, Immunity Core adopts them and writes its own logic only for gaps.

| Part | Taken from | Immunity Core's own |
|---|---|---|
| Event field names | Elastic Common Schema | None |
| SigmaHQ rules | SigmaHQ macOS rules; Sigma format | None |
| Elastic rules | Elastic `detection-rules` and `protections-artifacts`, ECS fields | Mechanical Sigma translation; behaviour rules carry no level or action |
| Attack techniques | MITRE ATT&CK Enterprise v20.1 | None |
| Watched-techniques view | Elastic Security coverage, ATT&CK Navigator | Watched only, no matrix share, matches apart from findings |
| Store migrations | Transactional steps, FK/schema checks, frozen steps (`SQLiteOpenHelper`, Room, GRDB); `meta` version (Chromium) | Pre-migration release-shape check; carried-data rules |
| Layers of modules | Layer rules checked at every build (ArchUnit, import-linter, Bazel visibility); the breaks that exist frozen in a list that only shrinks (ArchUnit `FreezingArchRule`), each with its count (PHPStan baseline) | The seven layers and each module's place; uses read by `awk` from `crate::` and `super::` paths |
| Severity and confidence | OCSF finding fields and levels | None |
| Vulnerability answers | OpenVEX statuses | "No signs" apart from "known for certain" |
| Vulnerability data | OSV schema, ecosystems, `IsVulnerable`; CISA KEV | None |
| Fix of an affected release | One fix per affected range, as GitHub's advisories (first patched version), Dependabot and Grype name it | The fix is checked against the whole record before it is named |
| Indicators | STIX 2.1 object paths | None |
| Fact basis | None | `observed`, `declared`, `mentioned` tiers; `mentioned` never proves absence |
| Coverage-gated answers | None | Full, fresh coverage for "known for certain"; missing readings retract nothing |
| Expiring alert suppression | Alert-exception practice | Single-owner answers; agent consent and `--via agent` |
| Conditional answers | HTTP `If-Match` (RFC 9110), optimistic concurrency | Journal sequence checked per finding |
| Concurrent readers/writer | SQLite WAL (Core Data), persistent `-wal`/`-shm` (Apple SQLite), and a checkpoint that waits for the drive: macOS's own SQLite has `checkpoint_fullfsync` on by default | No daemon socket; direct open/close per command. The SQLite compiled into the binary has that pragma off, so each connection sets it: without it a guest stopped hard a third of a second after a full check came up with the store file at its earlier size and the log already cut, a store SQLite calls malformed. A commit is synced the ordinary way, so a power cut can still lose the last commits, whole |
| Store outcomes (`outcome`) | SQLite primary/extended codes (`LOCKED` as failure); skips apart (systemd `ExecCondition=`) | Four kinds (skip, refusal, store failure, work failure), one exit code each |
| Status conditions | Reason/time (Kubernetes); passing/standing (OpenShift, systemd); recovery (Azure Resource Health) | Reason vocabulary; `passing` limited to bounded core work |
| Checksum baselines | FIM (Tripwire, OSSEC), hash allow-lists (Santa, AppLocker), first-seen state | Per-unit baseline: change, silent first reading of a kind, `watched.first-read`. Turned down: telling a place an update adds as read for the first time, since the person can do nothing with it and an install takes the same places on trust without a word |
| Files closed to the reader | FIM attribute checks beside the checksum (AIDE, Wazuh syscheck, osquery file events: size, owner, mode, times) | A watched regular file another account closed is compared by size, mode, owner, group and modification time alone (`attributes: ...` in `has_content`), its first such reading of an entry already held tells nothing, and the status's fields, its limits and a finding given whole say its content is not read. Turned down: the change time and the inode, which extended attributes and macOS updates move with nothing in the file changed |
| Executable Git hooks | Git ignores a hook that is not executable (githooks(5)); FIM compares the mode beside the checksum (AIDE, osquery's `file` table) | Only whether this account may execute it, only for Git hooks, and only becoming executable is a change. Turned down: the other bits of the mode and the owner, which do not decide whether Git runs the hook, and keeping the fact in the reading of the file's content, which an older build beside this one makes without it and so retracts it |
| Local accounts | The directory service read as osquery's `users` and `user_groups` tables read it (`dscl -plist .`); ATT&CK T1136.001, T1564.002, T1078.001, T1078.003 and T1531 | Seven rules on what changed since the latest whole reading (`accounts.*`), the first whole reading a silent baseline on any store, an account keyed by its name. A missing name can mean a rename. Names beginning with `_` are skipped for arrivals and departures but checked for root's number. Turned down: telling the first reading on a store checked before, which told a person nothing they could act on, and keying an account by its number, which a second account with root's number would share |
| Remote access switches | osquery's `sharing_preferences` table (`SMJobIsEnabled` for three labels, a file for Remote Management); ATT&CK T1021.004 and T1021.005 | The same labels read from launchd's `disabled.plist`, which every account can read; `watched.remote-access` when one turns on. Turned down: `SMJobIsEnabled`, a private call; and telling every change of the list, since macOS writes `true` for a switch that was off already and a switch turned off leaves nothing to do |
| Items that start by themselves outside the launch folders | Endpoint Security's `btm_launch_item_add`, the moment macOS shows "Background Items Added"; ATT&CK T1547.015, T1543.001, T1543.004 | A rule of Immunity Core's own on the event, since no published set taken here reads it. It fires on an app opened at login and on a helper registered from an app's bundle, and its finding is about the item: one for each path, since an answer to one app must not quiet another. Turned down: keeping the items as facts of a watched place, since the whole list needs root and a fact could never be checked again or let go; and telling the lists of the launch folders by this event too, which would be a second finding for a file the watched places already tell with its content |
| What a published rule's finding is about | Elastic groups a rule's alerts by chosen fields of the event and narrows a rule by exceptions on fields; Sigma has filter documents | Grouping, adopted for program starts: the rule, the responsible program and the project (outside any, the exact folder), so an answer of `expected` for one program in one project quiets no other. The rule's text stays as published. A new version of a program kept in a folder of its own, and each linked worktree, is a new group. Turned down: exceptions written as conditions, which the person would have to write and keep; a group by the executable alone, since published rules for macOS mostly match a system tool by its arguments; and a group by the working folder itself inside a project, since one project's work runs in many |
| Sign-ins to this Mac over SSH | Endpoint Security's `openssh_login`; ATT&CK T1021.004, T1078, T1110 | Two rules of Immunity Core's own on the event, since no published set taken here reads it. An accepted sign-in has a finding for each pair of account and source address; refused ones share one about this Mac, which counts them. Turned down: one finding for all accepted sign-ins or one for each account, since a person who signs in daily would mark it expected and somebody else's computer would then be quiet; a finding for each refused name or address, since a Mac whose SSH is open to the internet would get one for every scanner; and a count of refusals before a finding, since a number of our own would have no reason |
| Proxies | Elastic's rule on `networksetup` setting a web proxy; ATT&CK T1557 | The state: the file where macOS keeps each network service's proxies, which every account can read, so a change is told whatever made it; `watched.proxy`, one finding for each service, kind and value. Turned down: `scutil --proxy`, which tells only the service in use, needs a command with a time limit at every check and gives the watcher no file to see change; and a rule of our own on the start of `networksetup`, since the published one exists and a proxy set another way would stay unseen |
| Change file writers | Kernel-event FIM join (Wazuh who-data, osquery `process_file_events`) | Single event-log pass at diff time; non-decisive evidence |
| Persistence and autorun table | KnockKnock categories, ATT&CK macOS persistence | `POINTS` table of dialog-free active macOS places with sources/versions; Mac/project/server inventory |
| Startup executables | Autoruns, KnockKnock, BTM, osquery `launchd`, designated requirements | `watched.startup-target`, quiet only on verified same-id/publisher updates |
| Own collector daemons | Self-exclusion by content or signature, never by name | Parsed property-list equality with what this build's `install` writes (event kinds, cap and bundle identifier bounded) |
| Software changed in place | The checksum of file integrity monitors, with owner and mode apart from it (AIDE, Wazuh syscheck, osquery) | Content, seal or signer changed at unchanged version (`integrity.*`). For a keg and a global npm package a file changed when its change time moved and its checksum, link text or set-user-ID and set-group-ID state differ, or one of the two is not known; a file is read only when its change time moved or no checksum of it is kept. Turned down: telling a change of owner or mode alone by an equal size and modification time, since a process sets a modification time back and a file rewritten at its size would be told as untouched; reading content at every check, since a file whose change time did not move was not written; and reading code under Application Support, whose rule is not urgent, before a trial on a Mac shows that opening another application's files raises no privacy dialog |
| Linked worktree sharing | Git worktree links (`gitdir`, `commondir`) | Shared checksums require two-way verified linked worktrees |
| Unchanged lockfile skip | Bazel action cache, Cargo fingerprints | `coverage_file` beside coverage, dropped with facts |
| Lockfile discovery | OSV-Scanner list, `pyvenv.cfg`, `conda-meta`, `CACHEDIR.TAG`, `.git` | Unopened lockfiles named, making project reading partial |
| Lockfile parsers | `serde_json`, `serde_norway`, `jsonc-parser`, `toml` | Yarn 1 port (`src/yarn1.rs`) refusing repairs, guesses and YAML fallback; a strict `go.mod` parser (`src/lockfiles/gomod.rs`) tested on Go's own samples |
| Go projects | `go.mod` as the list of what is built from `go 1.17` on, with `replace` applied (OSV-Scanner, Trivy) | Below 1.17, or with a `go.work` in it or above it, the project is read in part; records of one vulnerability are compared by what all of them name; Go itself is not judged, as Node.js and CPython are not. Turned down: Go itself as a dependency with no version, since every Go project would then hold answers nobody can settle; `go.sum` as the list, since it holds modules that are not built; the standard library by the `go` line, which names the least version and not the Go installed; running `go list`, which runs a tool of the project's and may ask the network |
| Same-filesystem walk | `find -xdev` | None |
| Safe file opening | `open(2)` (`O_NOFOLLOW_ANY`, `O_NONBLOCK`, `O_NOCTTY`), post-open check, cap (osquery `--read_max`) | Hand-resolved path (`src/open.rs`) avoiding protected-folder dialogs |
| External tools | Go `os/exec` (`Cmd.Cancel`, `Cmd.WaitDelay`) | Caller process group, timeout/byte caps (`src/tools.rs`), wait for exit and EOF |
| Event collector | Apple `eslogger` and `rotatelogs`; an allowlist of fields kept from each message, read by a published JSON parser (`serde_json`) | `immunity-filter`: which fields are kept, their shape checks and the marker for a line it cannot read; it took the place of Apple's `jq` for processor time |
| Connections as events | Apple's content filter, the interface network monitors for macOS use, as the source, outside the core; Sigma's category `network_connection` and the Elastic Common Schema's names, as Elastic's rules read them | A named pipe that takes JSON lines of a described format ([event-level.md](event-level.md#connections)), put by the filter in their place in the one log and joined to program starts by audit token. Turned down: a folder of files beside the log, since two logs have two orders, two positions and two accounts of what was lost; denser samples of open sockets, since a sample is no event and a short connection falls between two of them; and a private interface of the kernel read by the core, since its format is nobody's to rely on |
| Reads of credential files | Auditing of opens on chosen paths: Linux audit watches, Endpoint Security's `open` with the paths chosen in the client | Not recorded, and `History.not_recorded` says so in every answer. Turned down on 24 December 2026, after a trial on a guest of 4 processors and 8 GB: a second `eslogger open` with a filter by path after it. `eslogger` cannot choose by path, so every open on the Mac crosses it (4,479,630 lines for 2,266 kept). It took 4.6% of a core at rest, and under builds beside checkouts it lost 862 of 1,200 marked reads, less than half of them in stretches it could have named as not recorded |
| Recording switch | launchd socket activation (`Sockets`, `SockPathName`, `SockPathMode`, `inetdCompatibility` with `Wait` false, as macOS starts `sshd`); `lockf(1)` for serialization | Two one-byte requests (stop and start recording); moving the two recording property lists between `/Library/LaunchDaemons` and the root-only `off/` folder so a person's `uninstall --keep-log` pause stays separate from `immunity off` |
| What a verdict was judged from | The validator of a representation: HTTP's `ETag` and `If-Match` (RFC 9110) | The tag is compared when the verdict is written and again at each read, and the answer to the verdict says whether it counts and why not. Turned down: a version number, the journal's sequence at the read, since a finding also shows what was last read of its thing (an account's membership of the administrators, the items that run a program, a package's releases), which changes with no journal entry joining the finding, and a verdict would outlive what was judged |
| An answer asked every half minute | An index on the part of a table that the answer asks about (partial indexes in SQLite and PostgreSQL); a counter kept by a trigger where a count would need every row | `immunity status` reads the changes of watched places and counts components through two partial indexes, so what it reads grows with the changes of watched places and with what is held, and not with the rest of the journal. Turned down: a count kept when facts are written, since five places write them and a count that went stale would be a false statement to a person; and a summary stored after each check, since a person's answer and the watcher change the status between checks |
| Collector falling behind | A bounded queue that drops and says so: Endpoint Security's `seq_num` gaps for a slow client, Falco's `n_drops`, auditd's `backlog_limit` and `lost` | The bound is on the memory `eslogger` holds, sits in the filter, and drops by starting the sensor anew, since `eslogger` has no bound of its own. When a look (every fiftieth line) finds `eslogger` holding more than 1 GiB, the filter ends its run in silence, so `eslogger` is stopped with what it holds and started anew, and the reader counts one loss of unknown size for program starts and one for file events. Turned down: a bound on the log's delay, which 0.4.7 had at 30 seconds. A slow Mac met it within a minute while little memory was held and lost events for nothing, and a fast flood could hold any amount inside it |
| Background service | Per-user launchd agent, `KeepAlive`, `AssociatedBundleIdentifiers` | Root-only in-place vs copy test, outermost app lookup, inode heartbeat, `immunity on` wait, lifetime pipe and awake cap |
| Process identity | Apple audit token (pid, pid version), `eslogger` start time | None |
| Process instance (`instance`) | ECS `process.entity_id` / `process.parent.entity_id` | Scoped to one filter run |
| Parent of a program start | Elastic `process.parent`, `process.previous`, audit token | `image_at_fork` via pid-version order, `launchd` for pid 1, pure function of log. A parent that only forked is given the start it was forked from, by its `fork` line, as Elastic's sensor reports a fork with the image and arguments of the process that forked. Turned down: arguments kept with each fork or in the memory of processes, since the line of that start already holds them and a command line would then be kept twice |
| Detached-process ancestors | EDR alert ancestry (the process tree shown with an alert, matched by audit token) | Read from the event log only when `immunity finding <id>` gives one finding whole, with the store let go, and never stored ([event-level.md](event-level.md#ancestors-of-a-detached-process)); found by exact `(pid, pidversion)` within one segment, images of one process linked by the image each start replaced; bounded by `secrets::LINE_CAP` |
| Process tree (`immunity history`) | Endpoint tools show a process tree beside an alert for one case. Immunity Core adopts building that tree from recorded starts by parent. | Read from the event log on request without opening the store and kept nowhere. Two passes from the process's first recorded image settle tree membership (including a forked child's pre-`exec` instigator) and list the process's images, ancestors, descendant starts, file events and connections in log order, reporting in `gaps` (with no counts) what is known to be lost or unplaced inside what was read, and in `not_recorded` what nothing recorded. `--path` goes from a file to the processes that created or renamed it, as endpoint consoles do, over the same log. Turned down: reading the traffic of a process, because it takes a root certificate and a proxy, the two things Immunity Core warns a person about, and leaves a store of decrypted traffic worth more to steal than what it protects. The core answers with where a tree connected and which files it created and renamed. |
| Fields not known (parent, signer, connection's process) | Elasticsearch Kleene logic via unchanged `sigma-rust` bounds; a rule run that could not read what it needs is told by rule and run, never by event (Elastic's `Warning` status) | An event not judged is never a no-match or a finding. A total by reason that only grows, given in `immunity matches` after the caller's place, since a reader of the queue has to know how many judgements could not be made and why. Turned down: counts by log file, rule and reason in the store, since nobody acts on them by rule and a file that leaves would take its counts along; counts for connections with rows for program starts, two mechanisms for one thing; a row for each write, still thousands an hour; rows kept and left out of the pages, which the store and the reader pay for and nobody reads |
| Event sequences | Elasticsearch EQL `sequence` (25 cases); Sigma correlation 2.1.0 `temporal_ordered` | Own matcher (`src/sequences.rs`), log order, stateless rebuild (maxspan + 1 s), loss shadow |
| Resuming log reads | journald cursors, log-broker offsets | None |
| Fault vs limit | FIM baselines (Tripwire, AIDE) | One rule separating faults (expected met now or read before) from limits |
| Folding coverage streaks | Nagios, Icinga (`last_check`, `last_state_change`) | First and last row kept after latest 20 runs |
| Incremental FSEvents | Watching a few roots whole with an in-process filter (Watchman, editors' watchers, osquery's file events on macOS); FSEvents `MustScanSubDirs`/dropped; Watchman startup crawl | Folder-to-readings table built from the watched places (in-memory `lstat` signatures per watched name in exact-matched folders, subtrees for entry-watched folders, link targets) evaluated directly in the callback into a bounded touched-reading set; once a minute every signature and every entry-watched folder's listing is taken again and compared with the one kept, and every place is read after partial readings |
| Growing-file offset trust | Git index ("racily clean" stat check, else hash) | None |
| Verdicts and triage | OCSF verdict, VirusTotal (`suspicious`, `harmless`), SIEM triage | Never mutates core findings; `suspicious` raises `verdict.suspicious`, person-closed |
| Bulk finding answers | Elastic, Splunk, Sentinel alert grouping | Caller names every finding; refused if any changed since `--journal-seq` |
| Verdict idempotency | `Idempotency-Key` (Stripe, IETF draft, 1 to 200 printable ASCII) | None |
| Secret redaction | Raw detect, redact on store/output (Datadog, Tetragon, OTel, Elastic); gitleaks, Datadog words, detect-secrets `BasicAuthDetector`; `<NAME>` masks and counts | Shell-word bounds, unquoted `Authorization`, MySQL `-p`, `\cut{<kind> <length>}` with quoted-mark exemption, prose cut and keys refused, source reasons cut separately |
| Report pages and grouping | GitHub security overview, Elastic alert table, `npm audit` | Row key separates levels, states and answers; each finding keeps its line and id |
| Terminal output | Mature CLIs (clig.dev, `gh`, `cargo`, `uv`, Homebrew, `git`, `docker`, `osv-scanner`, Trivy, `npm audit`, `NO_COLOR`) | Eight basic ANSI colours plus bold/dim, 44-char short titles, indented escaped source text |
| Refused-store reset | Atomic set-aside and rebuild (browsers, osquery) | Person-only (`immunity reset --refused <outcome>`); new store records when, how and why |

Event-to-field mapping and Elastic translation counts live in [event-level.md](event-level.md#the-rules), `rules/elastic/NOTICE` and `rules/elastic-behaviour/NOTICE`.

## Limits

- Collection and detection scope (without admin rights, missing network events, unsupported ecosystems and persistence places): [reference.md](reference.md#what-this-version-does-not-see).
- `eslogger` is not a promised Apple interface, and not all Elastic rules translate or evaluate in full: [event-level.md](event-level.md#eslogger-is-not-a-promised-interface), [event-level.md](event-level.md#what-published-rules-need-that-the-level-does-not-give).
- Background service and launchd limits: [core-service.md](core-service.md#limits).
- Secret-redaction gaps: [reference.md](reference.md#secrets-in-what-immunity-core-keeps-and-prints).
- Operating assumptions: answers hold only when one Mac writes the store, the clock moves forward, only the collector writes logs, only the core writes the store folder, and system developer tools are intact. Planted links or mounts, hand-edited lockfiles or logs, shared or symlinked store folders, listable-but-unsearchable folders, volume-folded names or `/` in a machine name can produce undetected wrong answers.
- Answers and verdicts are unsigned; any user-level process can edit the store or run `immunity verdict`.
- Collector files in `src/event_log/files.rs` bypass `src/open.rs`, and a folder swapped for a symlink during path resolution is not prevented.
- The watcher matches FSEvents' folder paths as spelled. A change whose event names another spelling (case, Unicode normalization), a change through a hard link under another name, or a change below a renamed folder brings no reading of its own; the look every minute takes the `lstat` signature of every watched name and the listing of every folder watched by its entries again and reads each that differs from the one kept, so such a change waits about a minute. A change below the direct entries of a folder watched by its entries, whose event names another spelling, waits for the next reading of every place. A watched place blocked by a file or dangling link waits for the next periodic look or full check.
- A change that leaves a watched file's device, inode, change time, size and mode as they were is not seen by the watcher's signatures: it waits for a change that moves them, or for the full check.
- A Git configuration file that another includes is not a watched name: a change in it is seen when the names of the hooks it configures change, at the watcher's next look, or at the full check.
- Baseline marks (`read-before-not-read-now`) compare paths as written: renamed files or new symlink names start unbaselined, and a nested checkout whose `core.hooksPath` points into an outer checkout (or uses `..`) belongs to the outer checkout, so its mark can clear while unread.
- A startup executable inside the home folder named by its full path is recorded under both its full path and its home-relative id.
- Lockfile entries omitting their release cannot be judged ("don't know"), no reader writes `mentioned` assertions, and no command rebuilds the store from raw inputs.
- For `integrity.app-code-outside`, a file counts as changed when its `ctime` moved, with its content the same or not. For `integrity.package-files`, so does a file whose checksum is not known at both readings; a change of owner, mode or extended attributes alone is not told. The diffs of both have a 64 KiB cap; the writer pass skips changes over 64 MiB and has the create/rename and 16-rename limits in `contract/immunity/v1/findings.proto` and [reference.md](reference.md#immunity-findings-and-immunity-finding-id).
- A `suspicious` verdict whose match line left the ~1-day event log opens a finding without re-reading or re-checking the event (`event_gone`); a `harmless` verdict for a gone line is refused.
