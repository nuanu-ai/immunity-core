# Attack simulations

Measure the action a check performs, the evidence Immunity Core recorded and what reached the person separately. The lab uses selected macOS variants of [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) and Immunity Core controls. Run simulations only in a disposable, isolated VM with invented data. Keep all commands, logs, screenshots, review files and guest identifiers private.

## Preparing a run

1. Pin the catalogue commit, GUIDs, variants, expected effects and independent checks of those effects before looking at Core results. Record substitutions such as a marker file or simulated service. Give controls an empty GUID. Keep a normal-workload control for noise.
2. Record the guest image and macOS build, resources, SIP, Gatekeeper, permissions, load, core commit, binary hashes, installed rules and whether the app and responder are running. Repeat the same plan under the same conditions for a build comparison. Show changed conditions and newly executable checks separately.
3. Start each stage with a fresh store. Record the baseline, watcher, collector and evaluator status. Use a new stage for a retry and keep every attempt. Decide the retry policy before seeing the matches. The last listed attempt counts once.
4. Bracket each trial with recorded `/bin/echo` starts whose first argument is `IMMUNE_VM_BEGIN=<key>` and `IMMUNE_VM_END=<key>`. Save the expected object, action and verification evidence separately from setup and cleanup. Keep a state change in place until the watcher has completed a reading of that object. Save the reading and the findings before cleanup. Measure short-lived changes in separate trials.
5. After the last end marker, wait for the evaluator to catch up. Save the complete queue, findings, status, watcher log and original event files before rotation. For restarts keep the boot records, raw logs on both sides and loss counters. Record cleanup. Hash the evidence and verify the manifest before review.

## Reviewing a live run

The [offline report tool](../examples/art_report/main.rs) reads files only. It never runs a simulation. Make a private `plan.json` with one row per planned check. Use the exact names in the trial logs. An empty stage list retains a check with no usable window, including a restart with missing logs.

```json
[
  {"check":"T0000#1","atomic_guid":"00000000-0000-4000-8000-000000000001","stages":["first","retry"]},
  {"check":"control","atomic_guid":"","stages":["first"]}
]
```

Under `evidence/stages/<stage>/` keep these files. Pass `--store "$store"` to each Core command with the same private stage store.

| File | Contents |
|---|---|
| `trials.tsv` | Literal tab-separated header `test`, `variant`, `exit`, `path` in that order. One line per attempt in execution order. Use the check name in `test` and a unique marker key in `path`. |
| `log/exec-*.jsonl` | Unedited collector files. The final marker pairs must correspond to this stage's rows in order. |
| `matches.json` | One complete `immunity matches --limit 10000 --json` answer from the stage store. Size stages to fit one page and preserve any incomplete attempt separately. |
| `findings.json` | Final `immunity findings --all --json` from the same store. |
| `trials/<key>/before.json` and `at-effect.json` | The same findings command just before the action and after the state reading while the effect persists. |

From the checkout, with `lab` set to the private run directory, generate a draft. Review a copy, then rebuild the report against the same evidence.

```sh
cargo run --locked --example art_report -- "$lab/evidence" "$lab/plan.json" > "$lab/draft.json"
cp -n "$lab/draft.json" "$lab/review.json"
# Review the copy before this step.
cargo run --locked --example art_report -- "$lab/evidence" "$lab/plan.json" "$lab/review.json" > "$lab/report.json"
```

Edit only the following fields in the copy.

- `effect` is `confirmed` for a retained, independently checked effect, `reported` for success known only from the harness or an incomplete archive, otherwise `blocked`, `unavailable` or `failed`. Cite the artifact and the reason for attribution in `evidence_text`. A zero exit alone supports at most `reported`.
- Set `state_read` to true only with both snapshots and evidence of a completed reading of the affected object. Check the finding ID, object and timing. A fixed sleep cannot establish a reading.
- Set each candidate's `role` to `action`, `helper` (setup, verification, marker or cleanup), `background` or `unclear`. Inspect the exact position in the queue and raw log, including every step of a sequence. Check process identity, arguments, file source and destination. A shared time window, working directory, PID or ATT&CK tag alone cannot establish attribution.

## Reporting a run

Report the planned, confirmed, reported-only and unconfirmed counts separately for Atomic and controls. Within confirmed Atomic checks, give the counts of direct findings, direct matches without a direct finding, helper-only, unresolved, no signal observed and missing windows. Report urgent direct findings as a subset. A helper finding can coexist with a direct match. Without a direct signal, an unclear candidate or an unjudged action makes the result unresolved. Count a check once even when several rules match it. A rule that could not judge the action contributes no match, and its reason stays visible even when another rule matched. Only a stage saved from a build of contract 1.88 or earlier names that rule and event. A later build counts them by reason (`evaluated.not_judged_by_reason`) and names none: the report tool reads its stage when it counts none and refuses it otherwise, since the count cannot be attributed to an action.

Include stage coverage and loss counters. Cumulative snapshots overlap. Compare the same verified checks by GUID and variant, showing attribution changes. Measure notification delivery separately with the app running. Publish only sanitized results under [atomic/](atomic/), with the source and licence in [NOTICE](atomic/NOTICE).

## Reading the November table

One row is one check. `status` is what happened to the test: `executed` when its effect was confirmed, `failed`, `blocked` or `unavailable` when macOS or the image did not let it happen. `outcome` is what Immunity Core made of it:

| Outcome | Meaning |
|---|---|
| `finding` | Core raised a finding in the trial window. `finding` names its rule |
| `below_high` | A published rule matched, at a level below high. The match is counted and no finding is raised |
| `not_matched` | The event is in the collector's log and no rule matched it |
| `not_in_log` | The event did not reach the log |
| `not_confirmed` | The test's own effect did not happen, so nothing is measured |

`matched_on` says whether the matches were on the technique's own step, on a `helper` step around it, or `unclear`. `published_matches` lists every published rule that matched with its level. For a check that raised no finding on the technique, `cause` says what stood in the way:

| Cause | Meaning |
|---|---|
| `no_high_rule` | Neither shipped set has a rule marked high for it |
| `high_rule_not_taken` | Elastic has a high rule for it, not taken because the collector lacks a field it reads |
| `high_rule_shipped_since`, `rule_shipped_since` | A rule for it is shipped now and was not in the build that ran |
| `rule_not_taken` | Elastic has a rule for it that was not taken, see `rules/elastic/not-taken.tsv` |
| `rule_too_narrow` | A shipped rule describes the behaviour and names fewer tools or forms than were used |
| `no_rule` | Neither set has a rule for it |
| `collector_down` | The collector was not running |

## Runs

| Run | Build | macOS | Checks | Effect confirmed | Finding | Below high | Not matched | Not in log |
|---|---|---|---:|---:|---:|---:|---:|---:|
| [12 November 2026](atomic/2026-11-12.tsv) | `1f60bf9`, SigmaHQ's 75 rules | 15.7.7 | 74 (70 of Atomic Red Team, 4 controls) | 59 | 9 | 34 | 13 | 3 |

## What the first run showed

- Of the 9 findings, 7 came from Immunity Core's own readers: a launch agent or daemon three times, a shell profile, the ssh access file, a signed app changed in place and an editor task set to run when a folder is opened. Two came from published rules marked high, and one of those matched a helper of the test bench and not the technique.
- 27 confirmed checks were matched on the technique's own step and only below high: the 26 marked `technique` among `below_high`, and the one whose finding came from a helper. For 20 of them neither set has a rule marked high, so more rules would not turn them into findings. For 5 Elastic has a high rule that was not taken, because the collector lacks a field it reads.
- The build held SigmaHQ's rules alone. Elastic's 66 were shipped after it and were not evaluated during the run. Going by the rule files, the remaining 2 of the 27 have a high rule among them.
- The three checks that restarted or shut the machine down are not in the log: the collector went down with it. Immunity Core reported the gap.
- Places where a test left persistence and Immunity Core raised nothing in that build: StartupItems, the login window's preferences and the sudoers file were not watched places, and a launchd job with no file on disk is not read. Login and logout hooks in the login window's preferences are watched now.
- Not recorded by the collector, and behind most of the checks that matched nothing: connections, a file opened, changes of a file's mode, owner or times, account and group changes, and logins ([what is recorded](event-level.md#what-is-recorded-and-what-never-is)).

Test names and identifiers in the tables are Atomic Red Team's; see [`docs/atomic/NOTICE`](atomic/NOTICE).

## Replay of the 12 November logs

The [replay table](atomic/2026-11-12-replay.tsv) uses Immunity Core at `8aa8387`, with 75 SigmaHQ rules, 66 Elastic detection rules and 57 Elastic behaviour rules. The lab confirmed the effects of 55 Atomic Red Team checks. Of those, 52 had a saved event window. Published rules matched in 38 of the 52 windows, Elastic rules matched in 6, and a high or critical rule matched in 2. The 3 restart and shutdown checks had no window because the collector went down.

A window can include preparation, cleanup and unrelated activity. To attribute the following matches, each saved event in those windows was replayed on its own.

| Check | Match on the saved event |
|---|---|
| `T1548.003#3`, `T1548.003#5` | Elastic's medium Sudoers File Activity rule matched a creation and a rename of related files in each case. |
| `T1037.002#1`, `T1547.007#2` | Elastic's medium Persistence via Login or Logout Hook rule matched the step that set the login hook in each case. |
| `T1555.001#1` | Elastic's high Keychain dump rule and SigmaHQ's medium Keychain rule matched the same program start. |
| `T1078.003#4` | The high SigmaHQ match came from a test helper. Elastic and SigmaHQ both matched the root account step at medium. |
| `T1115#3` | SigmaHQ matched clipboard access at medium. The Elastic high rule had no match in this window. |

The four controls are outside the Atomic Red Team totals. The exact-name Axios control had one high match. Both Axios windows had a medium match. The editor and app integrity controls had state findings in the original run and empty match counts in the replay.

The table also gives windows for the 15 checks whose effects were unconfirmed. `window_matches` lists space-separated `set:rule-id/level/count` entries. `none` means the window had zero matches. The `collector_down` rows have blank counts and `not_replayed` in `window_matches`.

### Parent arguments in the saved log

Elastic's SUID/SGID Bit Set rule excludes events by the parent's executable and its arguments, and it was not evaluated then; it is evaluated in part since the parent's arguments are given ([the collector's page](event-level.md#parent-arguments)). In the VM archive of that day, the final runs for `T1548.001` tests 1, 3 and 5 each contain one candidate between their begin and end byte offsets. All three meet the rule's positive conditions for the started program through a symbolic mode argument. For each, the only earlier `exec` in the saved log with the candidate's `ppid` is within that window. Its target executable path matches the candidate's image before `exec`. The four snapshots are cumulative, and the last holds 5,003 `exec` records. None has inline parent arguments, a parent audit token or a pid version for the target. The PID and path guesses leave all three joins unverified.

### Replaying the lab archive

1. For each check with a saved window, use the final `stage` in the archived `vm-results.tsv`. In `vm-inbox/<stage>/analysis.json`, find the matching `test` under `results` and take the `begin` and `end` entries in `markers`. The two offsets are byte positions in that stage's `log/exec-20261112T17.jsonl`. Check that both offsets fall on line boundaries, then copy the bytes strictly between the marker lines. The slice starts after the newline of `begin` and ends at the byte offset of `end`.
2. In a temporary system root, copy both `scripts/event-level/ai.nuanu.immunity.core.eslogger.plist` and `scripts/event-level/ai.nuanu.immunity.core.event-filter.plist` to `Library/LaunchDaemons/`. Under `Library/Application Support/ai.nuanu.immunity.core/event-level/`, write the eslogger plist's `ProgramArguments` as a JSON array in `collects`, then place the slice in `log/exec-20261112T17.jsonl`. Keep just that window in the log. The files are read as data without loading the daemon.
3. Run `immunity rules --over-log --system-root "$replay_root" --json` for each window. The `Replay` message gives event and loss counts and the published rule IDs, levels and counts. [Command reference](reference.md#commands)

## Limits

- Reviewers judge the effect and attribution. A match on a program start can cover only part of a technique. A selected sample cannot measure detection across the catalogue or normal-use false positives.
- The tool accepts a single complete, current queue and windows contained in one log file each. Missing evidence, losses, shadowed sequences, unavailable fields and unevaluated rules limit any negative result. A missing window cannot establish that the collector missed an action.
- The November live table inferred `matched_on` from rule conditions. Replay measures saved events only. It cannot recover lost events, state readings, live process lookups or notifications. Replaying a slice can also lose earlier steps and parent context.
