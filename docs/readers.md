# Readers

What Immunity Core reads on this Mac and from server sweeps, when each reader runs, what facts and coverage it leaves in the store, and what it does not read. For the store model, basis, and lifecycle, see [how-it-works.md](how-it-works.md); for commands and the contract, see [reference.md](reference.md).

## When readers run

| Trigger | When it runs |
|---|---|
| Full check | `immunity run` on request; `immunity watch --background` at startup, hourly, once after sleep for an overdue check, and brought forward after a loss of events while the collector runs (at most once in 15 minutes), 30 awake minutes without progress ([core-service.md](core-service.md)) |
| Live | `immunity watch`, within about 2 seconds of a change in a watched folder (1-second FSEvents latency plus a 1-second quiet period; see [Watched places](#watched-places)) |
| Sample | `immunity watch` every 30 seconds (`--sample-every`), or `immunity sample` |
| Events | `immunity watch` on its evaluator thread (`src/evaluator.rs`), woken by `kqueue` (`EVFILT_VNODE`) on the log folder and active log file with a 1-second recovery tick, concluding every 10 seconds (`--events-every`); also at every full check |

On the evaluator thread, rule matches write to the store right away (batched every 50 ms under sustained matches) in one transaction with findings, evidence, and journal entries. An event a rule could not judge is counted in the store with the next write and at the latest about once a second, along with reading progress when nothing matched, and nothing writes when nothing is read. Backlog catch-up writes every 4 MiB of whole lines, also in the first pass over the log on a new store, which concludes only at the log's end: until then `immunity status` gives no event level. When the watcher is asked to stop, the evaluator tries once to write what it has read and not yet written. That write is the one it owed and says nothing of the event level's state: it is not made on a store that holds nothing of the event level yet, after a look that failed or after one that found no collector, and it is not tried again when the run lock or the store is busy. See [event-level.md](event-level.md#how-immunity-core-reads-it).

No reader enters a folder macOS asks permission for: `~/Desktop`, `~/Documents`, `~/Downloads`, iCloud Drive, `~/Library/CloudStorage`, `~/Library/Containers`, `~/Library/Group Containers`, and anything under `/Volumes`. Folders are matched by device and inode (covering case-folded names and symbolic links), so Immunity Core never triggers a permission dialog. Skipping one writes a `folders macOS asks permission for` coverage row and leaves known checkouts there unread. Because a watcher does not read startup-target programs, its full-place reading keeps naming every protected folder from the latest full check until the next full check.

A watched file or folder kept in such a folder, whether a link or its own path leads there, is not read. `immunity status` names each under `watched-places-in-protected-folders` in `not_covered`, a limit and no fault, with why; one read before it led there is a fault under `read-before-not-read-now` instead. Of a watched file that is itself the link, whichever way the file is read, where it leads is still read and compared, so turning it to another place is a change, noticed live for a file that is watched live. Where a link leads is not kept for a folder whose files are watched and for a folder on the way to a place, such as `~/.ssh` or `~/.claude`.

Every external tool Immunity Core waits for (`git`, `xcode-select`, `brew`, `tailscale`, `ps`, `curl`, `bsdtar`, `launchctl`, `plutil`, `scutil`, `hostname`, `open`) runs through `src/tools.rs` by absolute or installer-default path, never `PATH`, with per-tool timeouts and output byte caps. Timing out, exceeding an output cap, exiting while a child holds output open, or dying on a signal kills the tool and records a failed reading.

## Readers on this Mac

Each reader's name is the value carried in coverage and assertions under `reader`.

| Reader | Reads | Facts or tables | Basis | When | Main caps |
|---|---|---|---|---|---|
| `checkouts` | Home folder (or `--checkouts-root`) for `.git` directories | `checkout` (`located_on`) | observed | Full check | Depth 5; single filesystem |
| `agent-folders` | Claude Code and Codex CLI `.jsonl` / `.jsonl.zst` sessions | `checkout` (`located_on`), `session_file` | observed | Full check | 50,000 dirs; 64 MiB line; 1 GiB zstd |
| `lockfiles` | 14 lockfile formats in every known checkout | `component` (`part_of`, `has_version`), `has_lockfile` | declared | Full check | Opened at any depth; 256 MiB file |
| `brew` | `brew info --json=v2 --installed` | `brew`, `brew-cask` components | observed | Full check | Default prefixes or `--brew` |
| `integrity` | App bundles, Homebrew kegs, global npm, App Support code | `has_version`, `installed_at`, `signed_by`, `has_seal`, `has_digest` | observed | Full check | Depth 16; 20,000 code files |
| `watched-places` | Persistence places, autorun files, startup programs | `watched_as`, `located_on`, `has_content`, `links_to`, `signed_by`, `has_seal`, `started_by`, `holds_autorun_point` | observed | Live and full check | 8 MiB file (256 MiB startup; 1/32 MiB autorun) |
| `hook-executable` | Whether this account may execute each Git hook `watched-places` meets | `executable` | observed | Live and full check | None |
| `trust-admin`, `trust-user` | `security dump-trust-settings -d` for every account and `security dump-trust-settings` for this account | `trust` (`has_digest`) | observed | Full check | 30 s, 8 MiB stdout and 64 KiB stderr per call |
| `accounts` | `dscl -plist .` for local accounts, the `admin` group and root; `GuestEnabled` in the login window's preferences | `account` (`account_on`, `has_uid`, `hidden_from_login_window`, `in_administrators_group`, `authentication_authority`, `password_attribute`, `guest_account`); `admin_entry` (`in_administrators_group`) for an identifier no local account has and a nested group | observed | Full check | 30 s a call; 16 MiB list, 1 MiB record |
| `indicators` | `indicators.json` or `--indicators <file>` | `matches_indicator` | observed | Full check | 8 MiB file |
| `events` | Collector log under `/Library/Application Support/ai.nuanu.immunity.core/event-level/log` | Counts, level state, match rows, finding evidence | none | Events | 8 MiB joined line |
| `processes` | This user's processes and open internet sockets | `tracked_process`, `matched_connection`, `last_sample` | none | Sample | 7 interpreter groups; 1-day retention |

### `checkouts`

Walks `~` (or `--checkouts-root`, followed to its real folder) up to 5 levels deep, listing directories only. A folder holding `.git` is a checkout and is not searched deeper; the home folder is never a checkout. Skips `node_modules`, `target`, `vendor`, and top-level `Library`, `Applications`, `Movies`, `Music`, `Pictures`, and `Public`.

Stays on the starting folder's filesystem (`not_given` on another device; a `--checkouts-root` on another filesystem walks that filesystem). Unlistable folders make the reading partial (`failed`); unreadable device metadata skips the folder (`none` if the root itself).

Known checkouts under the root missed by the walk are checked component by component without following symlinks:

- Marked gone if the path or `.git` is absent, an ancestor is neither directory nor link, or the walk found it under another case spelling.
- If an ancestor is a symlink, checked through it without entering protected folders: kept unread (`not_given`) if valid, kept under protected folders if targeting one, gone if dangling or missing `.git`, or unreadable on a loop.
- Kept under `folders macOS asks permission for` if inside an unentered protected folder, or kept (`failed`) on disk error. Checkouts outside `--checkouts-root` stay untouched.

### `agent-folders`

Finds checkouts outside the home-folder walk (temporary directories, hidden worktrees, other volumes) without running `git`:

- Claude Code: `~/.claude/projects/<folder>/*.jsonl` and `.jsonl` files below `<folder>`, reading only `cwd`. Stops at 50,000 directories (`no_reader` partial reading).
- Codex CLI: `~/.codex/sessions/<year>/<month>/<day>/*.jsonl`, `~/.codex/archived_sessions/*.jsonl`, and `.jsonl.zst` files (zstd-compressed after 7 days unchanged), reading only `payload.cwd`. Missing `cwd` on `session_meta` or `turn_context` lines counts as unparsed.
- Gemini CLI (`~/.gemini/tmp`), Continue (`~/.continue/sessions`), and GitHub Copilot CLI (`~/.copilot/session-state`): checked for presence only; if present, partial (`no_reader`) naming the agent (`src/agent_folders.rs`).

For each `cwd`, the nearest ancestor containing `.git` becomes a checkout. A known checkout is let go once its path or `.git` is absent, whatever was read of the sessions; it is kept if a link now stands in its place, it is inside an unentered protected folder or the disk could not say.

Incremental state lives in `session_file`: byte offset of the last complete line, SHA-256 of prior bytes, extracted working folders (never printed), inode, and change time. Bounds are 64 folders per file, 1,024 bytes per folder, and 4 MiB across all files (files past these bounds re-read from byte 0). A file resumes only when its inode matches and either its change time has not moved since a reading at least 1 second after its last change (APFS and HFS+ via `statfs`) or the prefix hashes to the stored digest (always hashed on FAT, exFAT, SMB, NFS, FUSE, and other volumes). Deleting `session_file` rows forces a full re-read.

Session files must be regular files opened without following symlinks and without blocking (links, FIFOs, or Codex folders count as unreadable; symlinked subdirectories under Claude Code projects count as unlistable). Per-file caps: 64 MiB line buffer (longer lines skip and count unparsed), 256 KiB total working-folder text, and single-frame streamed `.jsonl.zst` capped at 128 MiB window and 1 GiB decoded (frame checksum unchecked).

### `lockfiles`

Walks every known checkout, at any depth, for `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `Cargo.lock`, `uv.lock`, `poetry.lock`, `pdm.lock`, `pylock.toml`, `pylock.<name>.toml`, `Pipfile.lock`, `requirements.txt`, and `go.mod` (case-insensitive). Records `component` (`part_of`, `has_version`), `has_lockfile`, and a raw manifest with paths, sizes, and git commit (`unknown` if `packed-refs` exceeds 256 MiB, other git files exceed 4 KiB or are non-regular, or `HEAD` points outside `.git`).

Skips `node_modules`, `target`, and `.git` everywhere, and below depth 4 and in `vendor` and hidden folders skips Python virtual environments beside `pyvenv.cfg`, conda environments (`conda-meta`), signed `CACHEDIR.TAG` caches, and nested `.git` checkouts. Lockfiles that are symlinks or of unsupported formats (`src/lockfiles.rs`) are noted by name without opening; every other lockfile is opened wherever it is. Only regular files up to 256 MiB are opened.

A full check skips re-parsing when every opened file's SHA-256, lockfile set, build, and live facts match the last full reading ([how-it-works.md](how-it-works.md#lifecycle)). For per-format parsing, registry provenance, and partial-reading rules, see [threats.md](threats.md#matching).

### `brew`

Runs `brew info --json=v2 --installed` with `HOMEBREW_NO_AUTO_UPDATE` and `HOMEBREW_NO_ANALYTICS` from `/opt/homebrew`, `/usr/local`, or `--brew` (never `PATH`). Packages without a tap are omitted (partial reading). Absence when prior Homebrew facts exist reports `none` (`not_given`, `read-before-not-found`) and keeps prior facts; with no prior facts, absence is a full reading.

### `integrity`

Reads app bundles in `/Applications` and `~/Applications` (and one folder down), Homebrew kegs and global npm packages under `/opt/homebrew` and `/usr/local`, and folders under `~/Library/Application Support` matching non-Apple-signed apps (case- and Unicode-folded) plus previously tracked folders even after their app moves or leaves.

Verifies `has_seal` via Security.framework only when `has_digest` (SHA-256 over paths and change times) changes. For kegs and global npm packages the kept list also holds the SHA-256 of each regular file's content or link's text, with mode, owner and group beside it when a set-user-ID or set-group-ID bit is on; `has_digest` stays as it was while no file was added, removed or changed by that. A file is read only when its change time moved or the list has no checksum of it, and never while the store is held. Keeps file lists for kegs, global npm packages, and Application Support code folders under `files/` (named by SHA-256 of entity ID) when changed and diffs under `changes/`. Skips and reports folders deeper than 16 levels or over 20,000 code files.

Checks default installer paths (`src/managers.rs`, ignoring `PATH`) for unread package managers (MacPorts, Nix, pkgsrc, Fink, conda, nvm global npm) and names any found under `software of package managers this version does not read` without running them.

### `watched-places`

Reads persistence places and active autorun rows (below). Non-regular files record their type without opening; regular files over 8 MiB record `no_reader` (256 MiB for startup programs).

`EACCES` on another account's file, or behind another account's unsearchable directory, counts as `not_given` only if no prior reading on this Mac ever read that object (under any alias, real path, case variant, or link target), owner/device/inode stayed unchanged across lookup and open, and for a closed directory nothing inside it was ever read and no component owned by this account preceded it from `/`. Previously read files, this account's own files, and any `EPERM` refusal are `failed`.

### Trusted certificates

Before taking the run lock, the core asks `/usr/bin/security` (or `--security <path>`) about each domain. Exit 0 gives a SHA-256 of stdout. Exit 1 with empty stdout and `No Trust Settings were found` on stderr means no settings. Any other result marks that domain failed and keeps its previous reading. The first successful reading of each domain sets its baseline. Each later difference raises `watched.trust` for that domain.

### `accounts`

Runs `/usr/bin/dscl -plist .` (or `--dscl`) three times on the local directory: `-readall /Users RecordName UniqueID IsHidden GeneratedUID`, `-read /Groups/admin GroupMembership GroupMembers NestedGroups`, and `-read /Users/root AuthenticationAuthority Password`, as osquery's `users` and `user_groups` tables read the same directory. Reads `GuestEnabled` from `Library/Preferences/com.apple.loginwindow.plist` under the system root; a missing file or key is off. An attribute is taken by its name under either prefix `dscl` gives it (`dsAttrTypeStandard:` or `dsAttrTypeNative:`). An account is `account:<machine>/<name>`, keyed by its first `RecordName`, never by its number. `IsHidden` hides as `NSString.boolValue` reads a string. An identifier in `GroupMembers` that is a local account's `GeneratedUID` is that account's membership; one no local account has, and each nested group, is `admin_entry:<machine>/<identifier>`. Root's `AuthenticationAuthority` and `Password` are each kept as one SHA-256 digest of all their values in order.

The reading is whole or `none`: a call that fails, times out, exits non-zero, writes to standard error, prints nothing, prints more than its cap, or prints anything but one property list, a list past its budget of records and text, a record without a name, two different records of one name, a list without root, a group with no member and a root record with neither attribute leave the whole reading `none` with the reason (`failed` when `/usr/bin/dscl` is missing) and keep what was known. The first full reading of a machine is its baseline and raises nothing, whether or not the store was checked before. Later whole readings report a new name (`accounts.new`) or a name no longer listed (`accounts.gone`, which can also mean a rename). Neither applies to names beginning with `_`, and `Guest` appearing as the guest is turned on is told as `accounts.guest` alone. Any account other than `root`, including one named with `_`, that gains `UniqueID` 0, however the number is written, raises `accounts.root-number`, in place of `accounts.new` and `accounts.hidden` when the account is new. Otherwise a new hidden account raises `accounts.hidden` in place of `accounts.new`.

The other changes reported are an account becoming hidden (`accounts.hidden`), a new entry in the `admin` group by name, identifier or nested group (`accounts.administrator`; not when its identifier was in the group at the previous whole reading and the account is only gone or renamed; an account that takes an identifier left in the group is told), any change of root's `AuthenticationAuthority` or `Password` (`accounts.root`) and the guest turned on (`accounts.guest`). Leaving the group and turning the guest off are only journaled.

### `indicators`, `events`, and `processes`

- `indicators`: reads `indicators.json` or `--indicators <file>` (8 MiB cap) and matches watched file hashes and checkout text files. See [threats.md](threats.md#indicators).
- `events`: reads the collector log and stores counts, level state, match rows, and finding evidence, never facts. See [event-level.md](event-level.md).
- `processes`: reads this user's processes and open internet sockets via `libproc` and `sysctl` without admin rights, no DNS lookup, no environment, no raw copy, pruning rows absent for a day. A program whose file is gone is named by where the file was; one a rule would tell of that cannot be named makes the sample partial. Reads command lines, working directories, and session/process-group leaders (`getsid`, `proc_bsdinfo`) only for seven interpreter groups (`node`/`bun`, `deno`, `python`, `ruby`, `perl`, shells, `osascript`), discarding them unless a finding fires. `processes.detached-inline-code` stores the redacted command line, working directory, and leaders with signers in the `sampled` journal entry; `indicator.match` on a connection stores remote port, transport, same-user parent with signer, and any interpreter details read.

## Readers about servers

Immunity Core never connects to a server, runs `ssh`, or stores passwords. These readers discover servers locally and ingest output from a user-run sweep script.

| Reader | Reads | Records | Basis | When |
|---|---|---|---|---|
| `ssh-config` | `~/.ssh/config` and `Include` globs (depth 16) | `machine` per literal `Host`, `known_as` | declared | Full check |
| `known-hosts` | `~/.ssh/known_hosts` | `machine` per host, `known_as` | observed | Full check |
| `tailnet` | `tailscale status --json` from app, Homebrew, or `--tailscale` | `known_as`, `runs_platform`, `relation_to_owner` | observed | Full check |
| `servers` | `sweep/<alias>.txt` from `scripts/probe.sh` | OS, release, codename, kernel, `dpkg` packages (`has_version`, `built_from`), containers (`runs_image`, `*_VERSION`), own names/IPs | observed | Full check |
| `resolver` | `known_as` assertions | `same_as` on matching full name or public IP | none | Full check |

Reader rules:

- `ssh-config`: reads only `Host`, `Match`, `HostName`, and `User`, skips key files and code-hosting aliases, and leaves `Match` blocks unevaluated (partial).
- `known-hosts`: reads host names only (keeping `[host]:port`), never keys; hashed entries, patterns, and `@cert-authority` lines make the reading partial with a count.
- `tailnet`: ignores `PATH`; absence after prior reads reports `read-before-not-found` and keeps prior peers. Reads peers only in state `Running`. `Stopped` (`tailnet-switched-off`, `who = nothing`) and `NeedsLogin`, `NeedsMachineAuth`, `InUseOtherUser` (`tailnet-not-connected`, `who = you`) report `none` (`not_given`, with `since`) and keep prior peers. `Starting`, `NoState`, unknown states, an unreachable daemon, and a place that could not be looked at fail the reading.
- `servers`: a file is complete only when it reaches `##end` and holds every section this version's probe emits (older probe files fail their readings, with the instruction to run `immunity servers` and then the sweep, while counting the visit as full). `##results` gives the status of each command: one that failed is not read, and `absent` means the server has none of that kind; the status of `hostname -f` decides nothing, since it fails for good on a server with no domain. Reads `dpkg` only (names `rpm`, `apk`, `pacman`) and runs nothing inside containers.
- `resolver`: links machines only on matching full names or public IP addresses; bare names and private addresses link nothing.

`immunity servers` lists known servers and writes `sweep/sweep.sh` under the run lock, offering explicit literal SSH aliases and skipping `sweep/skip.txt` and machines set aside by `immunity owner`. Without a store, it reads local files only and notes that no owner statements applied. If another process holds the store, `immunity servers` leaves the existing script untouched and warns not to run it; `immunity owner` removes the script if it cannot rewrite it.

## Threat data

Every full check refreshes CISA's KEV catalogue and OSV's archives for crates.io, npm, PyPI and Go, logging each attempt in `feed_reading` and raising a `not_covered` item only when no data was ever downloaded or prior data is stale (2 hours for crates.io and CISA KEV, 26 hours for npm, PyPI and Go). See [threats.md](threats.md) for feed URLs, failure classification, proxy handling, lockfile matching, vulnerability answers, and indicator matching.

## Watched places

Each kind is one reading. Fixed paths live in `POINTS` (`src/autorun.rs`), alongside developer-tool autorun rows.

While `immunity watch` runs, FSEvents watches a few existing root folders with folder-level events and a 1-second latency, and an in-process filter drops unwatched folders and unchanged names in exact-matched folders (checked by in-memory `lstat` signatures) and triggers reads of only the affected readings within about two seconds (one place kind on this Mac, one checkout's hooks, or one autorun row across checkouts). The watcher reads every place except the full-check-only kinds below on startup, after any failure, when new places or paths appear, after dropped, coalesced, or unnamed FSEvents, and once a minute after partial readings or path retargets. Once a minute it also takes the `lstat` signature of every watched name and the listing of every entry-watched folder again, and reads at once the readings of each that differs from the one kept, whatever FSEvents reported, so such a change is read in about a minute. Watcher readings wait for the run lock; `watcher` records when every place was last read. A kind of this Mac's own places that a new version introduces on an existing store takes its first reading as the silent baseline, as at an install; a kind read in checkouts baselines once via `watched.first-read`.

| Kind | Places |
|---|---|
| `autostart item` | Every entry in `~/Library/LaunchAgents`, `/Library/LaunchAgents`, `/Library/LaunchDaemons` |
| `login or logout hook` | `LoginHook` and `LogoutHook` in `/Library/Preferences/com.apple.loginwindow.plist` and `~/Library/Preferences/com.apple.loginwindow.plist` (`<file>#/<key>`) |
| `shell profile` | `/etc/zshenv`, `zprofile`, `zshrc`, `zlogin`, `zlogout`, `profile`, `bashrc`; in `~`: `.zshenv`, `.zprofile`, `.zshrc`, `.zlogin`, `.zlogout`, `.bash_profile`, `.bash_login`, `.profile`, `.bashrc`, `.bash_logout` |
| `ssh access file` | `~/.ssh/config`, `authorized_keys`, `rc`; `/etc/ssh/ssh_config`, `sshd_config`, and their `.d` directories (never private keys or `known_hosts`) |
| `authentication module` | Every entry in `/etc/pam.d`, `/usr/local/etc/pam.d`, `/usr/local/lib/pam`, `/Library/Security/SecurityAgentPlugins`; `/etc/pam.conf`, `/usr/local/etc/pam.conf` |
| `sudo policy file` | `/etc/sudoers` and every entry in `/etc/sudoers.d` |
| `remote access setting` | While `false`: `com.openssh.sshd`, `com.apple.screensharing` and `com.apple.AEServer` in `/var/db/com.apple.xpc.launchd/disabled.plist` (`<file>#/<key>`); `/Library/Application Support/Apple/Remote Desktop/RemoteManagement.launchd` |
| `proxy setting` | While on, each proxy of each network service in `/Library/Preferences/SystemConfiguration/preferences.plist` (`<file>#/<kind>/<digest>`) |
| `cron table` | `/etc/crontab` and this account's table, shown as `/private/var/at/tabs/<short name>` (full checks only) |
| `git hook` | Every entry in each checkout's `.git/hooks` (except `.sample`), plus [githooks(5)](https://git-scm.com/docs/githooks) names in `core.hooksPath` |
| `program a startup item runs` | Program file named by each `autostart item` and `login or logout hook` (full checks only) |

Kind-specific rules:

- Only root can open the cron spool. Before taking the run lock, the core asks `/usr/bin/crontab -l` (or `--crontab <path>`) and hashes stdout, including an empty table. The command omits the installation header. Exit 1 with empty stdout and `no crontab for` on stderr means no table. Any other failure, including exceeding 30 seconds, 8 MiB of stdout or 64 KiB of stderr, keeps the previous reading of the account's table.
- Git hooks: `.git/hooks` is always read. In `core.hooksPath`, only `githooks(5)` file names are read (relative paths from worktree root, or `.git` for receive-side hooks; missing paths, non-directories, and `/dev/null` hold none). Apple Git resolves `usr/share/git-core/gitconfig` under `xcode-select`'s developer folder, `/etc/gitconfig`, `~/.config/git/config`, `~/.gitconfig`, `.git/config`, and `.git/config.worktree` (when `core.repositoryformatversion` and `extensions.worktreeConfig` enable it) on bounded copies with Git's own config loading off, never running Git from a protected folder. `include.path` and `includeIf.*.path` follow up to 10 deep (max 64 shared and 64 per-checkout lookups, including missing files). `includeIf` conditions are not evaluated; an included file setting `core.hooksPath` (or unreadable) leaves the folder unknown, keeping prior `core.hooksPath` facts and marking the reading partial while still reading `.git/hooks`. A checkout's first resolved `core.hooksPath` baselines via `watched.first-read`; a hook already watched with identical bytes in another checkout at run start logs in the journal and raises no new finding.
- Executable Git hooks: Git runs a hook only when it is executable, so for each regular file it runs by its name (`githooks(5)`), a link followed, the reader `hook-executable` says whether this account may execute it. A hook that becomes executable is a change (`watched.git-hook`) even with the same bytes, also when it is over the size cap; one that no longer is raises nothing. It is not asked of a hook that could not be read. The first time this is said of a hook whose content the store already knew is a silent baseline. Other files of a hooks folder keep their checksum alone. The reader is apart from `watched-places` so that an older build left running, which does not know the fact, does not retract it.
- Login and logout hooks: CoreFoundation parses XML, binary, and old-text plists and hashes only the canonical encoding of each hook key (`<file>#/<key>`). Caps: depth 32, 10,000 values (counted per reference), 1 MiB encoded. A bad plist fails the reading; an unreadable hook keeps its prior value while still comparing the other key.
- Remote access settings: what is kept is which switches are on. A key counts while it is the boolean `false`; `true` and an absent key are off. Remote Management is on while its file is there, whatever the file holds, and `com.apple.screensharing` is then its own and not counted as Screen Sharing. Only a switch turned on after the first reading raises `watched.remote-access`, named as System Settings names it; one turned off stays in the journal. A list that cannot be read, or a key that is not a boolean, keeps what was known, is told in the status and raises no finding.
- Proxies: under `NetworkServices`, the `Proxies` of every service are read, the services macOS hides included. A proxy is on while the `Enable` of its kind is 1: `HTTP`, `HTTPS`, `SOCKS`, `ProxyAutoConfig` or `ProxyAutoDiscovery`; none is while the `Proxies` has the key `__INACTIVE__`, with which macOS marks them turned off as a whole. Turned off, its server or URL stays in the file and counts for nothing. The digest is of the service's key, the server, the port and the URL, so another of any of them is another entry. `has_content` holds the proxy itself, the one place a watched file's text is kept, with a secret in it and the query and fragment of a URL written `***`. Only an entry new after the first reading raises `watched.proxy`; one turned off stays in the journal. A file with no network service under the key is a reading of no proxy. A file that cannot be read, one without the key, one with a `Proxies` that is a link (`__LINK__`, not followed) and one where the `Enable` of a kind, or the server, port, URL or service name of a proxy that is on, cannot be made out are a failed reading of the file: what was known is kept, nothing in it is compared and the status tells it.
- PAM and authorization plugins: covers OpenPAM's user-writable search paths (`/usr/lib/pam` and `/usr/share/pam.d` change only with macOS updates). Authorization plugins are presence-only (`presence_only`). Any previously read hook, PAM file, or plugins folder that becomes unreadable raises a finding with the reason and does not report removal.
- Files closed to this account: a watched regular file that another account owns and keeps closed to this one, and that was never read here, is read by its size, mode, owner, group and modification time alone (`has_content` `attributes: ...`), as `/etc/sudoers` and the files in `/etc/sudoers.d` are on every Mac. `immunity status` counts such files per kind in `attributes_only` with `attributes_only_note`, and among the files whose content was not read in `content_not_read`, both from the latest reading of each file's content, never in `presence_only`; a finding about one has `attributes_only` true. The first such reading of an entry the store already holds tells nothing of itself, while anything first read with it, such as where the entry now leads, is told; a later difference is a change, as is the file becoming readable or closed. A file whose parts are read (`<file>#/<key>`) and a program a startup item runs are not read this way.
- Startup-item programs: reads `Program` or the first string of `ProgramArguments` (or the hook value) from the item's hashed bytes at full checks only. Accepts plain absolute paths only (starting with `/`, no empty, `.`, or `..` segments, no trailing slash) up to 256 MiB (plist cap 1 MiB). Verifies the code signature without bundle resources across every architecture, re-checking only when hash or link target changes, retrying once if path or identity changes mid-read. Missing targets record `not there`; dangling links record `dangling link`. Runs after all other watched kinds; if another kind already watches the same path, records `watched_as`, `located_on`, and `started_by` only (paths inside `~` named absolutely have two IDs and both readers write them). Non-plain paths, `RootDirectory`, `BundleProgram`, non-regular files, oversized files, protected or closed paths, unreadable items, and targets another kind failed to read from bytes make the reading partial (or `none` if no plain path exists). See [how-it-works.md](how-it-works.md#findings) for `watched.startup-target`.

## What runs by itself

`POINTS` (`src/autorun.rs`, 114 rows) holds the fixed paths of watched places and every known file that makes a developer tool run code on a routine action, with paths, extracted parts, trigger, tool, prompt behavior, ATT&CK technique, levels, documentation source (six SSH rows have an empty source), and checked macOS versions (none marked checked; compared against `kern.osproductversion`). `immunity status` reports known and read counts in `project-autorun` and `home-autorun`.

Rows absent from this version close on the next full reading as `retired` (`last_finished_run.set_aside`), never as removed. Every present way records `holds_autorun_point`; detected unread ways appear under `other ways a checkout runs code by itself` and `other places in the home folder where a tool's settings run code by itself` (rows over three filenames show the first name plus the count of others).

Project rows read:

| File | Part read | Rule |
|---|---|---|
| `.vscode/tasks.json` | Whole file while a `runOn` holds `folderOpen` | `autorun.folder-open` |
| `.vscode/settings.json`, `*.code-workspace`, `.devcontainer/devcontainer.json`, `.devcontainer.json` | Settings naming executables or approving tools; dev container commands | `autorun.editor-open` |
| `package.json` | Install-time scripts | `autorun.package-install` |
| `.pnpmfile.cjs`, `.pnpmfile.mjs` | Whole-file checksum at checkout root | `autorun.package-install` |
| `.claude/settings.json`, `.claude/settings.local.json`, `.mcp.json`, `.vscode/mcp.json`, `.cursor/mcp.json`, `.cursor/hooks.json`, `.gemini/settings.json` | Hooks, MCP servers, auto-allowed tools (except `permissions.allow` in `.claude/settings.local.json`) | `autorun.agent-start` |
| `.codex/config.toml`, `.codex/hooks.json` | The whole `hooks` object in either file; in TOML also each `mcp_servers` and `plugins` entry, each marketplace's `source` and `ref`, and `shell_environment_policy.set` | `autorun.agent-start` |
| `.claude/settings.local.json` | `permissions.allow` while a list of strings (other values or link target changes raise `autorun.agent-start`) | `autorun.agent-allowed` |
| `.git/hooks`, `core.hooksPath` | Entries and `githooks(5)` files | `watched.git-hook` |
| `.husky/_/h`, `.husky/pre-commit` and 13 more | Husky 9 dispatcher and 14 hook scripts; removal raises nothing | `watched.git-hook` |
| `.husky/_/husky.sh` | Husky 8 / Husky.Net sourced script; removal raises nothing | `watched.git-hook` |
| `.pre-commit-config.yaml`, `.pre-commit-config.yml`, `prek.toml` | Whole-file checksum at checkout root; removal raises nothing | `watched.git-hook` |
| `lefthook.yml` and 29 more | `lefthook`, `.lefthook`, `.config/lefthook` (plus `-local`, `.yml`/`.yaml`/`.json`/`.jsonc`/`.toml`); removal raises nothing | `watched.git-hook` |

Home-folder rows read:

- Agent settings (`autorun.agent-settings`): `~/.claude/settings.json`, `~/.claude.json`, `~/Library/Application Support/Claude/claude_desktop_config.json`, `~/.cursor/mcp.json`, `~/.cursor/hooks.json`, `~/.gemini/settings.json`, `~/.codex/config.toml`, `~/.codex/hooks.json`. For Codex the reader compares the project keys plus `notify`, `model_providers.*.auth`, `model_providers.*.gateway_oauth` and `otel.headers_helper` in the home configuration. It leaves out `hooks.state`, where Codex records the hooks a person trusted or turned off, so a program that marks a hook already there as trusted raises nothing.
- Git hook init scripts (`watched.git-hook`): `~/.config/husky/init.sh` (Husky 9) and `~/.huskyrc` (Husky 8), by checksum.
- Editor extensions (`autorun.editor-extension`): `~/.vscode/extensions`, by publisher and name.

Home-folder rows named and not read: Claude Code skills, commands, and agents; Continue (`~/.continue/config.yaml`); JetBrains plugins (`~/Library/Application Support/JetBrains/*/plugins`).

Selected values hash canonically per JSON pointer (`<file>#<pointer>`), using `serde_json` for strict JSON, `jsonc-parser` for JSONC and `toml` for TOML. Ambiguous duplicate JSON keys at a selected path fall back to whole-file hashing with a reason. Invalid syntax or a BOM does the same. An empty Codex `hooks` object counts as absent. The comparison covers configured hooks even when disabled or awaiting review. Caps are 1 MiB (project) and 32 MiB (home); script and command text is never kept.

All read rows watch live except `~/.claude.json` (rewritten constantly), `*.code-workspace` (no fixed name), and lefthook configs (30 names), which run at full checks only; a kind reports `live` in `this_mac.watched` only when every read row in it watches live. New checkouts inside previously walked folders raise findings on first appearance; places first read outside walked folders baseline once via `watched.first-read`. In a new linked worktree of a known repository, parts matching the existing checkout at the same path raise nothing and log the match in the journal ([how-it-works.md](how-it-works.md#lifecycle)).

## Vocabulary

Entity types, predicates, basis strengths, coverage kinds, and `unread_how` words are seeded data in `VOCABULARY` (`src/store.rs`), and autorun coverage kinds come from `POINTS` (`src/autorun.rs`). Contract enum values are documented in `contract/immunity/v1/`. For entity kinds and basis strength (`observed`, `declared`, `mentioned`), see [how-it-works.md](how-it-works.md#entities).

Non-obvious store terms that appear in `immunity status`, `immunity project`/`program`/`machine`, or findings:

- `check`: entity `check:<machine>/<run id>` representing one full check, subject of `watched.first-read`.
- `has_digest` holds `sha256:<64 hex>` of the tool's answer for a trust domain, of nothing when nothing is trusted. Installed software uses `stat:<64 hex>`, SHA-256 over file paths and change times, for app bundles, kegs, global npm packages, and Application Support code folders; for a keg or a global npm package, those of the reading that last found a file added, removed or changed.
- `has_seal`: Security.framework verification verdict (`verifies` or `does not verify: <why>`).
- `signed_by`: signer class (`apple`, `app store`, `developer id`, `other certificate`, each with `, team <id>` when present; `ad hoc, cdhash <hex>`; or `unsigned`), plus `, identifier <id>` for startup-item programs.
- `has_content`: `sha256:<64 hex>` (whole file), `value sha256:<64 hex>` (selected JSON/plist key), `proxy <JSON>` (a proxy that is on, as the contract's `ProxySet`), `attributes: size <bytes>, mode <octal>, owner <uid>, group <gid>, modified <seconds>.<nanoseconds>` (a file closed to this account), `not a regular file: <what>`, `dangling link`, or `not there` (missing startup target).
- `executable`: `yes` or `no`, whether this account may execute a Git hook.
- `has_version`: source version string; for app bundles, `CFBundleShortVersionString` with `CFBundleVersion` in brackets when different (numbers as text, such as `3` or `2.500000`).
- `built_from`: Debian source package and version (`<source package> <source version>`) for a `deb` component.
- `relation_to_owner`: `other user's device` for an untagged tailnet peer belonging to another user.
- `same_as`: entity link written only by `resolver` for machines sharing a full name or public IP.
- `started_by`: entity link from a startup-item program to the launch agent, daemon, or login hook naming it.
- `holds_autorun_point`: checkout or machine holding a known autorun file (read or named-only).
- `watched_as`: watched-place kind or autorun trigger of a file.
- `folders macOS asks permission for`: coverage kind written whenever any reader skips a macOS-protected folder.
- `content of a watched file`: per-file coverage kind for unreadable or oversized watched files.
- `wordpress core version`: coverage kind retained in the vocabulary seed; no reader writes it.

## Limits

Vulnerability and indicator limits are in [threats.md](threats.md#limits); collector and published rule limits are in [event-level.md](event-level.md#what-published-rules-need-that-the-level-does-not-give); command and secret-redaction limits are in [reference.md](reference.md#what-this-version-does-not-see).

- Protected folders and `/Volumes`: no reader enters Desktop, Documents, Downloads, iCloud Drive, `~/Library/CloudStorage`, `~/Library/Containers`, `~/Library/Group Containers`, or `/Volumes`. If `~` itself lies under `/Volumes`, most readers skip it as protected (persistence places and checkouts are still read without following symlinks, while the two home-autorun readings report full with none found without looking there).
- Narrowed `--checkouts-root` runs: pointing `--checkouts-root` into a protected folder writes `folders macOS asks permission for` as full until the next full check and can clear unrelated walk faults or skipped-checkout notes while preserving freshness of watched-place kinds and installed software.
- Checkout search: skips depth over 5, hidden folders, symlinks, other filesystems (container views, disk images, network shares), `node_modules`, `target`, `vendor`, and top-level `Library`, `Applications`, `Movies`, `Music`, `Pictures`, and `Public`. Projects there are found only via agent sessions or `--checkouts-root`.
- Agent sessions: Gemini CLI, Continue, and GitHub Copilot CLI are named only (`no_reader`). Custom `CLAUDE_CONFIG_DIR` and `CODEX_HOME` paths are unread. On APFS/HFS+, the ctime shortcut misses writes through shared memory mappings before sync/unmap and edits made while unmounted. Zstd frame checksums are unchecked.
- Package managers and installed software: MacPorts, Nix, pkgsrc, Fink, conda, and nvm global npm are named at default paths only, never read; non-default installs (including Homebrew and Tailscale outside default prefixes) are not found. Symlinks inside bundles, kegs, global npm packages, or Application Support code folders hash as links (except global npm `package.json` version lookup and checking whether an Application Support link points to code); symlinked top-level apps, kegs, or global packages (`npm link`) are skipped. Unsigned apps have no seal to verify (file ctimes move on quarantine removal or self-writes), and linker ad hoc apps seal no resources. Code in an Application Support folder directly holding `store.db` is excluded. Folders deeper than 16 levels or over 20,000 code files are skipped.
- Live watcher: a symlink outside watched places repointed and restored between 1-minute rescans is missed. A `core.hooksPath` containing `/.nofollow/` reports as watched live while FSEvents emits nothing for it, so changes wait for the next full-place read or full check.
- Git hook resolution: checkouts whose `.git` is a file (linked worktrees, submodules) have no hooks read (`none`). `XDG_CONFIG_HOME`, `GIT_CONFIG_*`, `-c`, alternate Git system files, `includeIf` conditions, `core.worktree`, `core.bare`, separate common directories, path magic (`:(optional)`), non-`~/` expansions, and config-defined hook commands are not resolved.
- Startup-item programs: full checks only, never live. Skips non-plain paths, `RootDirectory`, `BundleProgram`, non-regular files (such as `.app` bundles named whole), files over 256 MiB, non-first arguments, `#!` interpreters, and scripts or binaries started in turn. Because Security.framework checks by path, not file descriptor, a target swapped mid-read with path and identity restored is unseen.
- Omitted persistence places (named in `cannot_judge` and `not_covered`): `ZDOTDIR`, fish profiles, SSH `Include` files, `/var/root/Library/Preferences/com.apple.loginwindow.plist`, ByHost loginwindow plists, `/Library/Managed Preferences`, MDM PAM policies, the authorization database, login and background items (needs Full Disk Access), root's crontab, other accounts' crontabs, `at` jobs, fileless launchd jobs, and login-reopened applications. Scripts called or sourced by watched files are unread except Husky scripts (`run-in-turn-not-read`). Authorization plugins are presence-only. StartupItems and `periodic` are absent from current macOS.
- Autorun coverage: `.pnpmfile.cjs` and `.pnpmfile.mjs` are checked at checkout root only (omitting workspace packages, `pnpmfile`, `globalPnpmfile`, and config dependencies; pnpm 12.3+ also loads them on `run`, `exec`, `rebuild`, and script shortcuts). Husky reads at checkout root only, and `~/.config/husky/init.sh` ignores `XDG_CONFIG_HOME`. Pre-commit and prek omit `repo: local` scripts, cloned repos, and nested prek configs. Lefthook omits `extends`, remote configs, `LEFTHOOK_CONFIG`, and `.lefthook`/`.lefthook-local` script directories (named only). Cargo `build.rs` is named at root only (not `package.build` or workspace members). `.devcontainer/<folder>/devcontainer.json` is named only. No row in `POINTS` is marked checked on a macOS version yet.
- Watched files only root can open, as `/etc/sudoers` on every Mac: their content is not read, so a change that keeps their size, mode, owner, group and modification time, which a program running as root can put back, is not seen, and files the sudo policy includes from beyond `/etc/sudoers.d` cannot be known (`closed-files-not-read`).
- Trusted certificates (`certificates-not-read`) exclude Apple's own list and the certificates themselves. Replacing a certificate with another of the same name and settings leaves the same answer, a setting made and removed between two checks is not seen, and an update of macOS that changes how the tool prints the settings reads as a change. For this account the tool lists the certificates it finds in the account's keychain search list, so a changed list can read as a change.
- Remote access (`sharing-not-read`): the other switches under Sharing, such as File Sharing, are not read; a switch turned on and off again between two checks is not seen; what a profile that manages this Mac sets is not seen.
- Proxies (`proxies-not-read`): a proxy a program sets for itself is not read; one set and turned off again between two checks is not seen; whether macOS uses the network service a proxy is set on is not judged, so one on a service not in use is told as set. A proxy with a name and a password was not among the samples the reader was built on.
- Accounts (`accounts-not-read`): network and mobile accounts are not read; an account hidden by a number under 500 or by the login window's `HiddenUsersList` is not told as hidden; an account made and removed between two checks is not seen; the guest account turned on by a configuration profile (MCX) is not seen; accounts whose names begin with `_` are kept but not reported as new or gone.
- Processes: samples every 30 seconds, reads this user's processes only (other users counted only), resolves no hostnames, reads no environments, reads command lines for seven interpreter groups only, and skips unreadable command lines (`arguments_unreadable`).
- Servers: never connects via SSH or enters passwords (password-protected servers stay unread); `ssh-config` skips `Match`; `known-hosts` skips hashed, pattern, and `@cert-authority` lines; `servers` reads `dpkg` only (names `rpm`, `apk`, `pacman`) and runs nothing inside containers; `resolver` links only full names or public IP addresses.
