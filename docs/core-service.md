# Background service

The core runs as a launch agent in your macOS login session. Closing a menu-bar app window leaves the core running; quitting the app may turn the core off with `immunity off`, as a person can.

## Turn on

```sh
core=$(./build)
"$core" on
"$core" status
```

Run `immunity on` as the user being watched, without `sudo`. It registers `ai.nuanu.immunity.core.watch` at `~/Library/LaunchAgents/ai.nuanu.immunity.core.watch.plist` to run `immunity watch --background`. The home folder comes from the user database, not `$HOME`, because launchd loads `LaunchAgents` from that home at login. Registering the launch agent can appear as a new watched item in a store that already has a baseline of LaunchAgents.

Which binary the job runs depends on who can replace the binary `immunity on` ran from. It resolves symbolic links on that path and checks the owner, mode, and sticky bit of the file and every folder above it up to `/`, regardless of which account runs it:

- Only root can replace it (every part owned by root and not writable by group or others, sticky folders excepted, as for a signed package in `/usr/local/bin`): the job runs the binary where it is, nothing is copied, and any earlier copy is removed after the old job stops. This avoids a user-writable copy and lets package updates reach the job.
- Anyone else can replace it (a checkout build, a folder owned by another account, or `/Applications`, which the admin group can write): `immunity on` copies the binary to `~/Library/Application Support/ai.nuanu.immunity.core/bin/immunity`, and the job runs the copy. Rebuilding, switching branches, deleting the checkout, or changes by another account leave the running core unchanged.

The answer's `in_place` field reports which mode was used.

Only one `immunity on` or `immunity off` runs at a time; a second fails with `busy` and changes nothing. Before changing anything, `immunity on` refuses when:

- it runs as root;
- the account has no home folder with an absolute path;
- launchd has no login session for the user;
- a symbolic link stands at the property list, at `bin`, or at `bin/immunity`;
- the property list already there belongs to another job.

`immunity on` writes the new copy in `bin` and the new property list in the store's folder under temporary names, then renames them into place, copy first, while the old job keeps running. Staging the property list outside `LaunchAgents` keeps the watcher from seeing a temporary startup item. The installed binary is never overwritten in place: the running process keeps its opened binary and launchd keeps its loaded configuration, while later full checks and restarts use the new copy.

Next, `immunity on` stops the old job, waits until launchd unloads it, asks the event collector's root recording switch to resume recording if `immunity off` stopped it, leaving a recording paused by `uninstall --keep-log` paused, and loads the new job. It reports the job as loaded only after `launchctl print` finds it. The switch comes first because `immunity off` moves the two recording jobs' property lists out of `/Library/LaunchDaemons`, and a watcher that read that folder before they were back would raise their removal. If the login job cannot be loaded, `immunity on` asks the switch to stop the recording it started, and the failure says what became of it. The store is kept on every failure, and each failure reports what was touched, what is known of the recording, and what launchd answered:

| Failure | State left behind | What to do |
|---|---|---|
| Copy cannot be put in place | Installed core, property list, and loaded job untouched | |
| Property list cannot be put in place | Property list and loaded job untouched; new core in place unless `immunity on` ran from the installed copy | Run `immunity on` again |
| launchd still has the old job after waiting (30 s if stop accepted, 2 s if refused) | Core and property list in place | Run `immunity on` again |
| Loading the new job fails | Job may be stopped; new core and property list in place | Run `immunity on` again |
| `launchctl` cannot run or times out (`launchd_no_answer`; 15 s limit, 30 s for `bootout`) | Nothing removed, nothing reported stopped; over an installed core, new copy and property list are in place | Run `immunity on` again |

After loading the job, `immunity on` waits up to 5 seconds and reports one of four outcomes:

| Outcome | Meaning | First line of text |
|---|---|---|
| Watching | A watcher watches the store live, by the same check `immunity status` uses | Carries `✓` |
| Started | The watcher holds the store with a fresh heartbeat, its first check is running, and watching follows (`immunity status` reports when) | Plain success |
| Not started | launchd loaded the job and no watcher took the store; includes status and job inspection details | Red |
| Cannot tell | `immunity on` could not determine the watcher's state | No `✓` |

`immunity on` and `immunity off` return the contract's `Service` message (see [the contract](reference.md#the-contract)), including `recording`, which reports what the event collector's recording switch answered (`stopped`, `started`, `left_paused`, `nothing_recording`, `already_recording`, `no_collector`, `older_collector`, `not_permitted`, `busy`, `failed`, or `not_known`). `stopped` and `started` say what launchd confirmed of the two recording jobs, not that events arrive, which `immunity status` says. The answer exits 0 whatever `recording` holds, so a caller reads the field. Pass `--json` or `--proto` for an agent or a program. In text form, `immunity on` prints the outcome first, then each step with its path or label, the recording outcome on its own line, whether an earlier job was replaced, and the command to run next.

While running, the login job:

- Starts watching at login and schedules a full check at startup, every hour, once for an overdue check after sleep, and brought forward after a loss of events while the collector runs (at most once in 15 minutes).
- Runs at most one full check per store at a time. A check blocked by another full check, or by a reading or command holding the store past a 1-minute wait, retries within 5 minutes.
- Stops a background full check after 30 awake minutes without progress. A check can take longer while it advances. After 30 awake minutes waiting for the run lock, the watcher reports the delay and stops claiming live coverage. Status withholds restart advice while a check is running.
- Reports a failed full check as `full_check` in `watching.failed` of `immunity status`, with how it ended and any `Failure`'s `code` and `detail_text`. A check that committed but could not read its answer back (`answer_unreadable`) finished and is not a failure.
- Exits if it makes no progress for 3 minutes so launchd restarts it. `immunity status` drops live coverage when the last heartbeat is too old.
- Checks its binary path by device and inode on every heartbeat. When an update replaces the file, the watcher exits between readings, logs the reason to stderr and its lock file, and launchd restarts it on the new file. For up to 2 minutes until the new watcher holds the store, `immunity status` reports `watcher_restarting_since_at`.

Check `immunity status --json` for `watching`, `last_finished_run`, and coverage; when no watcher runs, `immunity status` reports why in `login_job_installed`, `watcher_restarting_since_at`, and `turned_on_latest` (see [`immunity status`](reference.md#immunity-status)). If the job fails to start, `launchctl print "gui/$(id -u)/ai.nuanu.immunity.core.watch"` shows its state and last exit status.

## Update

Build the new core and run its `on` command to update a login job registered as `ai.nuanu.immunity.core.watch`:

```sh
core=$(./build)
"$core" on
```

The new copy replaces the old one by rename, and launchd restarts the job on it. Running `immunity on` from the installed copy re-registers the job and leaves the copy unchanged. A core running in place is updated by whatever installed it, such as a new package; the watcher sees its file replaced and launchd starts the new binary without running `immunity on`.

## Turn off

```sh
"$HOME/Library/Application Support/ai.nuanu.immunity.core/bin/immunity" off
```

Run `immunity off` from an Immunity Core build or from the installed copy. It stops `ai.nuanu.immunity.core.watch`, removes its property list, asks the event collector's root recording switch to stop recording without a password, writes `turned_off` to the store's journal, then removes the installed copy and the empty `bin` folder. If the journal write and removal both fail, the error detail includes the journal failure. A retry removes the copy without dating the stop a second time. The store, event log, and cleanup job are kept, so old log files keep expiring by age and cap while off. The text output lists what was removed, reports the recording's outcome on its own line (a warning without a green tick, and why, when the recording was not stopped, may still be running, or is not known to have stopped), and confirms the store was kept. Right after `immunity off`, `immunity status` says the event level is paused from its own look at the collector, without waiting for a reading.

If only root can replace the binary running `immunity off` (checked on the running executable and its parent directories, as for `immunity on`), the answer reports that path in `program_path_text` and sets `in_place` to true. `immunity off` never reads the property list for a path, because any program of the account can write it, and prints no command to remove a file.

`immunity on` enables the job in launchd, and `immunity off` leaves it enabled. If stopping the job fails, the property list and copy are kept. If `launchctl` cannot run or times out (15 s, or 30 s for `bootout`), `immunity off` stops with `launchd_no_answer`, removes nothing, and reports nothing as stopped. When Immunity Core is already off, `immunity off` says so.

To check the Mac once without the service, run `immunity run` from a build. To restore continuous coverage, run `immunity on` again.

## Limits

- The check that the core runs in place inspects Unix ownership, modes, and sticky bits only. It does not see access control lists.
- `immunity on` resolves symbolic links once, when it runs, and records the resolved path in the job. If a package later points a symbolic link at a new version of the core, the job keeps running the old binary until you run `immunity on` again.
- If `immunity on` is killed partway through, the temporary files it prepared remain on disk and nothing removes them later.
- Only a watcher run with `--background`, as the login job runs it, exits to restart when its binary is replaced. A watcher run without `--background`, by hand or by the app, keeps running on the binary it opened. Removing a binary with nothing in its place leaves the watcher running.
- A watcher that exits after 3 minutes with no progress is restarted only if the login job started it. Otherwise nothing restarts it and `immunity status` reports no watcher running.
- `immunity off` checks whether the job is loaded with `launchctl print` and treats a failed `launchctl print` as "not loaded".
- Logging out stops the login job until your next login.
