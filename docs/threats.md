# Threats

A threat is outside knowledge: a vulnerability record or an indicator from an incident report. Immunity Core fetches CISA's Known Exploited Vulnerabilities (KEV) catalogue and OSV vulnerability data for npm, crates.io, PyPI and Go, matches them against project lockfiles with four answers, and matches a user-supplied indicator list against watched files, opened checkout texts and sampled connections.

## Where rules and data come from

| Source | What Immunity Core takes | Licence | How it arrives |
|---|---|---|---|
| [SigmaHQ](https://github.com/SigmaHQ/sigma) | All 75 macOS rules (70 process starts, 5 file events), byte for byte as published at commit `7e5653f` | Detection Rule License 1.1; see [`rules/sigma/NOTICE`](../rules/sigma/NOTICE) | Compiled into the program |
| [Elastic detection rules](https://github.com/elastic/detection-rules) | 110 of 196 macOS detection rules (80 process starts, 13 file events, 2 connections, 15 event sequences) at commit `ac02ecf`, one of them kept from `032ac5e`, translated into Sigma by a program without hand edits and checked against Elasticsearch's documented meaning on invented events; the other 86 are listed with the reason | Elastic License 2.0; see [`rules/elastic/NOTICE`](../rules/elastic/NOTICE) | Compiled into the program |
| [Elastic protections artifacts](https://github.com/elastic/protections-artifacts) | 130 of 278 macOS behaviour rules (89 process starts, 6 file events, 35 event sequences) at commit `d9ef7f6`, translated and checked the same way; they state no level, and their upstream process-stopping action is not taken; the other 148 are listed with the reason | Elastic License 2.0; see [`rules/elastic-behaviour/NOTICE`](../rules/elastic-behaviour/NOTICE) | Compiled into the program |
| [MITRE ATT&CK](https://attack.mitre.org) | macOS techniques and the 13 tactics of Enterprise ATT&CK, release 20.1 | MITRE's ATT&CK licence; see [`rules/attack/NOTICE`](../rules/attack/NOTICE) | Compiled into the program |
| [OSV](https://osv.dev) | Vulnerability and malicious package records for npm, crates.io, PyPI and Go, from sources including the GitHub Advisory Database, RustSec, the Python Packaging Advisory Database, the Go Vulnerability Database and OpenSSF Malicious Packages | Each record keeps its source's licence; the source is named beside every record shown | Downloaded: crates.io at every check, npm, PyPI and Go once a day |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | The catalogue of vulnerabilities known to be exploited | CC0 | Downloaded at every check |

Test data copied from another project carries a `NOTICE` in its folder under `tests/`, such as `tests/osv/NOTICE`, `tests/semver/NOTICE` and `tests/pep440/NOTICE`.

## What is asked of the network

These five requests are the only network requests Immunity Core makes. Each is built from the feed's address and from what was downloaded from that feed before (its ETag, and for a download that was cut its generation and the bytes held), never from what is on the Mac, so nothing about the Mac leaves it. Matching runs locally.

| Source | Address | When | Current for | Size cap | Time limit |
|---|---|---|---|---|---|
| CISA KEV | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | Every check | 2 hours | 8 MiB | 300 s |
| OSV, crates.io | `https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip` | Every check | 2 hours | 64 MiB | 120 s |
| OSV, npm | `https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip` | Last good reading over 24 hours old | 26 hours | 512 MiB | 900 s |
| OSV, PyPI | `https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip` | Last good reading over 24 hours old | 26 hours | 128 MiB | 180 s |
| OSV, Go | `https://osv-vulnerabilities.storage.googleapis.com/Go/all.zip` | Last good reading over 24 hours old | 26 hours | 64 MiB | 120 s |

A download starts with the last ETag when one is stored. The command below asks for an OSV archive.

```
/usr/bin/curl --disable --silent --show-error --fail --proto =https --compressed
  --max-filesize <cap> --connect-timeout 30 --max-time <limit> --output <file>
  --write-out '%{stderr}\n%{http_code} %header{etag} %header{x-goog-generation}\n'
  [--header 'If-None-Match: <etag>'] <address>
```

For CISA KEV, curl writes the body to stdout and reports only the status and ETag.

If curl reports a `200` with a numeric generation but fails after writing some bytes of an OSV archive, the reading fails and the bytes stay in `feeds/<feed>.<generation>.<begun>.zip.part`. `begun` is the start of the check that began the download, in Unix seconds. When the feed is next due, a part older than the feed's freshness limit is discarded and the download starts over.

Otherwise curl appends to the part with `?generation=<number>` after the address and `--continue-at <bytes already held>` in place of the ETag header. The size cap for the rest is the feed's cap less the bytes already held.

Only a `206` for that generation with curl exit 0 completes the archive. If that transfer fails or no answer arrives, the part stays. A `404` starts the download over in the same check. Any other reply discards the part and fails the reading, including a `416` even when curl exits with 0.

- `--disable` keeps `~/.curlrc` out, redirects are not followed, and "Not modified" is trusted only in answer to Immunity Core's own ETag.
- The size cap applies after decompression. npm's archive is about 220 MB, 93% of it malicious package reports.
- Feeds are fetched under their own lock before the store is locked for the check, so downloads block neither watchers nor `immunity status`. A second check stops at that lock and writes nothing.
- Time limits apply per request. A hung curl is stopped 15 s past `--max-time`, and stderr is capped at 64 KiB.
- A [background check](core-service.md) can keep reading after the downloads for as long as it makes progress.
- For tests and offline use, `--threats-input <file>`, `--osv-crates-input <file>`, `--osv-npm-input <file>`, `--osv-pypi-input <file>` and `--osv-go-input <file>` read saved copies, and `--curl <path>` runs another curl.

An ecosystem is matched when the build has both a feed and a lockfile reader for it; every feed's ecosystem meets this condition. Only matched ecosystems have places, answers and counts, and appear in `immunity status` and `immunity view`. An unmatched feed is still downloaded, read, counted and listed with `matched: false` in `vulnerability_data.feeds` and `vulnerability_data.matched: false` (`true` only when every feed is matched); stale data for it is not a status item, and a failed download appears on the downloads line.

## Feed content is untrusted

CISA KEV is parsed with `serde_json` under its 8 MiB cap. Any input outside its shape fails the whole reading so dropped entries are never marked gone. CVE ids must match `CVE-<digits>-<digits>`. ETags are sent back only if they are plain visible ASCII of at most 256 characters.

OSV archives are unpacked by `/usr/bin/bsdtar` (macOS) with an empty environment, empty stdin and stdout-only output, so archive content never becomes a path or a command:

- Listing: 64 MiB cap, stopped when it gives nothing for 120 s.
- Records: 1 GiB total, 4 MiB per record, 120 s per wait.
- Stderr: 64 KiB cap.
- Entries: every entry must be top-level `<id>.json` matching the listing one for one. A record outside its fixed shape fails the whole reading; unknown fields are ignored.

A failed reading changes nothing. Previous data stays in force with its age and the failure reason is recorded, never treated as "nothing new". Status reports a failure once data is not current or was never read, as one item with the age of the data and a plain reason from curl's exit code (`curl(1)`, EXIT CODES), the HTTP status or an unexpected body.

The user is told the problem is theirs to fix only when certain: a full disk, an untrusted certificate on this Mac, or a proxy requiring a password or failing its handshake. Connection refusals, timeouts, unresolved host names and invalid bodies are reported as what they are without blaming the user.

No path or command comes from a feed. Feed text is escaped wherever shown and returned only in `_text` fields.

## The catalogue

CISA KEV is one CC0 JSON file of about 1.8 MB, needing no account. Entries carry `cveID`, `vendorProject`, `product`, `vulnerabilityName`, `dateAdded` and other fields, with no versions.

- The first reading writes one baseline journal entry, `threats_first_read`, with the count.
- Later readings record `threat_added` for any id absent from the current list (including one that left and returned) and `threat_gone` for any entry that left, keeping when it left.
- `threats` in `immunity status --json` gives the count of exploited vulnerabilities, how many came and went since the last reading, and the reason of a failed download. `immunity view` pages list entries newest first.
- Status reports a failed download only after the two-hour freshness window (same as crates.io) or when the catalogue was never read. A record is answered as off the list only while the catalogue is current at answer time; a record on the list stays exploited regardless of catalogue age.
- Catalogue entries match the Mac through lockfile dependencies: an OSV record linked to a catalogue CVE that affects a lockfile entry raises a finding.

What is kept of a download, next to the store:

- CISA KEV is kept raw and updated only when its content changes.
- An OSV archive is removed once it is read whole. Its SHA-256 stays in `feed_reading`.
- A failed OSV archive is kept as `feeds/<feed>.failed.zip` until a reading succeeds.
- SHA-256 hashes let anyone check a raw copy with `shasum -a 256`; the core does not trust a file because of its hash.

## Tables

| Table | One row is |
|---|---|
| `threat` | One catalogue entry: source, CVE id, vendor, product, name and date added as given, when first seen and when it left |
| `feed_reading` | One attempt to read a source: time, outcome (`read`, `unchanged`, or `failed` with a reason), ETag, SHA-256 of what was read, place of the copy where one is kept, entry count |
| `advisory` | One OSV record: feed, id, `modified` and `withdrawn` as given, kind (malicious, informational or vulnerability), summary, GitHub's label, CVSS vectors, aliases and CWE ids, when first seen and when it left |
| `advisory_affects` | One package a record affects in its feed's ecosystem: name as given and as compared, ranges and versions as given |
| `vulnerability_answer` | One answer per record, checkout and package, with its reason, what it rests on and since when it holds |
| `vulnerability_answer_past` | An "affects me" answer that changed or ended, with when it stopped holding |
| `vulnerability_place` | One checkout and matched ecosystem: whether its lockfiles were read in full in the latest check, and whether the feed data is current |
| `vulnerability_linked` | A record linked to a catalogue CVE through its aliases, or through the aliases of a record it names |

A checkout gets a `vulnerability_place` row for an ecosystem only when lockfile reading found a lockfile of that ecosystem there (`has_lockfile`), read or not, or left something unread in a way that could hide one (such as an unlistable folder or a reading not of the latest check). A project with only a `package-lock.json` has no crates.io place, so no crates.io record is answered for it and it is never counted as compared through crates.io data.

## Matching

Matching works by mechanism on a kind of identifier (an ecosystem's lockfile), never by product name. A hand-made mapping from a product named in words to a place is data, stays small, and never supports "does not affect me, known for certain".

### Lockfiles read

Every package declared by lockfiles read in the latest check is matched by its real name against its ecosystem's data:

- npm: `package-lock.json` and `npm-shrinkwrap.json` (versions 2 and 3; both are read when a folder holds both), `pnpm-lock.yaml` (versions 5.0 to 5.4, 6.0 and 9.0, every document in the file), `yarn.lock` (Yarn 1, and Yarn 2 and later with `__metadata.version` 4, 5, 6 and 8 to 10), `bun.lock` (versions 0 to 3).
- crates.io: `Cargo.lock`, parsed whole as TOML with the `toml` crate as cargo reads it.
- PyPI: `uv.lock` (version 1), `poetry.lock` (versions 2.0 and 2.1), `pdm.lock` (versions 4.0 to 4.5), `pylock.toml` and `pylock.<name>.toml` (version 1.0), `Pipfile.lock` (spec 6), `requirements.txt`.
- Go: `go.mod`, each `require` with the file's `replace` applied.

### Registry and name rules

- crates.io names are compared as Cargo compares them, and npm and Go names exactly. PyPI names are kept as given and compared in PEP 503 normalised form: lower case, with each run of `-`, `_` and `.` collapsed to one `-`.
- Public registry entries are compared. Entries from git, a path or another registry receive "don't know".
- Entries with a name and version but no recorded index are also compared: `pdm.lock` by default, and any non-link entry without `resolved` in `package-lock.json` or `npm-shrinkwrap.json` (including bundled dependencies and lockfiles written with `omit-lockfile-registry-resolved`). Matching releases receive `affected`; non-matching releases receive "don't know" with `index_not_recorded`, because a private index can serve its own build under the same name and version.
- A Go module replaced by another module is compared as that module at its version; one replaced by a folder is from a path.
- On npm's public registry, an address counts as the registry's only when it is `<name>/-/<name without its scope>-<version>.tgz` for that entry's name and version. Any other address leaves the package not established.
- In `pnpm-lock.yaml`, an entry with only an integrity hash is treated as npm's public registry, and a host in a key of versions 5 and 6 means another registry. In `bun.lock`, a row with an empty address is treated as npm's public registry. In Yarn 2 and later, an entry resolved as `npm:<version>` is treated as npm's public registry.

### Partial lockfile readings

A project's lockfile reading is partial when:

- a package's name or version cannot be established, including every bundled dependency in `pnpm-lock.yaml` (which writes no version for one);
- a lockfile has an unsupported version (treated as a kind with no reader and named as such);
- a `go.mod` has no `go` line or one below 1.17, so it does not list every module that is built (the modules it lists are still compared), or the project holds a `go.work`;
- a `go.mod` holds a line Go would refuse, has no `module`, or says two things of one module: two versions required, a version required and excluded, or two replacements (no module from it is reported);
- a `Cargo.lock` is not valid TOML, or holds a crate whose name or version is missing or not a string (no crate from it is reported);
- a lockfile is found and not opened: a symbolic link, or a lockfile kind with no reader (from a list taken from OSV-Scanner). A regular file of a kind with a reader is opened at any depth, in `vendor` and in hidden folders too, as OSV-Scanner and Trivy do.

Each unopened lockfile writes a `coverage_lack` row naming its kind, so the affected ecosystem is decided from that row and never from reason text. It leaves only its own ecosystem unknown; a kind with no OSV ecosystem, such as `flake.lock`, leaves none. A lockfile whose filename is on no list is not found.

The store keeps only the ecosystem of each record's own feed. A project with a lockfile of another OSV ecosystem without a reader, such as `Gemfile.lock`, therefore receives `unknown` for every record, because the record may also name that ecosystem.

### Version comparison and stored answers

- Versions are evaluated with the OSV schema's `IsVulnerable` algorithm in each ecosystem's version order, parsed strictly with no coercion.
- npm, crates.io and Go use SemVer precedence via the `semver` crate and compare `SEMVER` and `ECOSYSTEM` ranges. A Go version is read without its leading `v`; `+incompatible` is build metadata and a pseudo-version a prerelease.
- PyPI uses PEP 440 ("Version specifiers") via the `pep440_rs` crate, including PEP 440 normalisation (`1.0` equals `1.0.0`, `1.0-1` is a post release). Only `ECOSYSTEM` ranges are compared for PyPI; a `SEMVER` range there is an unknown range kind.
- `introduced: "0"` sorts below every release.
- A record's fixes are every `fixed` event of every range, kept as `fixed_text`. They can include a release below a declared one, so none of them is by itself the release to move to. Each release the record affects also gets its own first fix (`first_fixed_text`, `release_fixes`): the lowest of those fixes that is above the release in its scheme's order and that the record itself does not affect, each candidate judged as a declared release is. A candidate another interval affects, or that cannot be told, is skipped. A release has none when no fix the record names is above it, or when every one above it is skipped: the stored entry keeps `first_fixed` as null, `first_fixed_known` is true without `first_fixed_text`, and its entry in `release_fixes` has no fix. For a release the record does not affect, and in an answer kept by a build before contract 1.60.0, the first fix is not known: the stored entry has no `first_fixed` key, `first_fixed_known` is false, and `release_fixes` has no entry for the release. The text for a person lists every fix the record names only where no release's first fix is known. The first fix is read after the answer and does not change it.
- In Go's data one vulnerability has a `GO-` and a `GHSA-` record, which may name the module differently (a package inside it, a fork, another case). Its records that share a name, an id or an alias such as a CVE, directly or through one another, are each compared by what all of them name, so none says "does not affect" where another says "affected" or cannot tell.
- A range with no `introduced` event, and a record that names no package of the ecosystem, cannot be read: `unknown` with `version_cannot_be_compared`.
- Withdrawn records, records gone from the feed, and RustSec informational advisories are not answered.
- Every check computes an answer per record, checkout and package, storing its basis: the lockfile lines with versions, the record's `modified`, the feed reading and when it was made. An "affects me" answer that changes or ends moves to `vulnerability_answer_past`; any other is written over.

### Findings

Only malicious packages and exploited vulnerabilities raise findings. Every other match appears as an "affects me" answer in the vulnerabilities list and raises no finding. A package matching both raises only the malicious finding.

| Rule | Technique | Severity | Confidence | When raised |
|---|---|---|---|---|
| `lockfiles.malicious-package` | T1195.001 | critical | high | A malicious record (`MAL-` id or CWE-506) names the package |
| `lockfiles.malicious-name-removed` | T1195.001 | high | low | Every malicious record for the npm package names only npm's placeholder version `0.0.1-security` |
| `lockfiles.exploited-vulnerability` | none | critical | medium | A matching record, or another feed's copy of it under the same id, is linked to the CISA KEV catalogue |

- `lockfiles.exploited-vulnerability` tracks state: it stays open while the dependency matches, and clears only when a check proves the state ended (checkout gone, ecosystem lockfiles read in full without the package, or package present with current data and no `unknown` answer).
- When a check cannot decide (partial lockfile reading, stale or failed feed data, or an `unknown` answer), the finding and the user's answer stay as they were.
- Neither malicious rule clears automatically, because the package's code may have run at install time. When the checkout is gone, its lockfiles do not declare the release, or the feed does not name it, the finding's change becomes `gone`; only the user's answer ends it.
- A finding marked seen clears under the same rules, and a package that returns after being seen is a new occurrence.
- An answer of seen covers what the finding named by then, kept in the `finding_raised` journal entries written before the answer: the exploited CVEs, or the malicious releases. While the package still matches, a name outside them is a new occurrence, and `new_since_answer_text` gives it. No finding opens for another record of a seen CVE, for another release still open to it, or for a seen CVE that leaves the list and returns while another still matches. For an answer an earlier version took without keeping what the finding named, what was seen is not known: the first check that still finds the package affected opens the finding once more, also for a single name, with nothing said to be new. Answered again, it stays closed until another name. A name removed as malicious has the one name and does not open again.
- Every cleared finding and every malicious finding marked `gone` keeps the reason along with the records and releases it last matched; `immunity finding <id>` shows them.

### Commands, status and sources

- `immunity vulnerabilities [--json]` lists "affects me" answers, malicious and exploited first, then by the source's label, up to 200 with the total, or every answer with `--all`.
- `immunity vulnerability <id> [--json]` gives the answer for one record id or CVE id across every checkout whose lockfiles were read. An id absent from the data is unknown, never "not affected".
- `immunity status --json` includes a `vulnerabilities` section beside what needs a look, never counted in it, with distinct record counts: `affected_records`, `affected_packages`, `affected_projects`, `affected_records_by_label`. The app's panel leaves them out; they appear in the report.
- Wherever a record's text is shown, its source is named beside the record's id: the GitHub Advisory Database, RustSec, OpenSSF's Malicious Packages, the Python Packaging Advisory Database, or the Go Vulnerability Database.

## Four answers

An answer is per vulnerability and place, where a place is a scope and a kind.

| Answer | JSON in `immunity vulnerability` | When it is given |
|---|---|---|
| Affects me | `affected` | An exact match on an observed or declared fact. Wins over every reason below. |
| Don't know | `unknown`, with `reason` | Coverage, feed freshness, registry provenance or version comparison is incomplete. Lockfiles pick the first applicable reason in order: `not_from_registry`, `version_cannot_be_compared`, `data_does_not_cover_this_version`, `index_not_recorded`, `place_not_read`, `feed_not_read`, `no_matcher`. |
| Does not affect me, known for certain | `not_affected`, `certainty: known`, with OpenVEX `fixed` or `vulnerable_code_not_present` (store reason `fixed` or `not_in_range`) | Full and fresh coverage of the place, successful current feed readings, data covering the release, and no fact resting only on `mentioned`. For lockfiles: ecosystem lockfiles read in full in the latest check, within 2 hours of the answer; feed read within 2 hours for crates.io or 26 hours for npm, PyPI and Go, with its newest record changed within 7 days; every entry from the public registry with its index recorded and a version parsed strictly by its ecosystem's scheme. |
| Does not affect me, no signs | `not_affected`, `certainty: no_signs` | Everything else. For lockfiles, a catalogue CVE that no record in the data names. |

`index_not_recorded` is the last per-entry reason because it is assigned only after the release is compared. Feed freshness is re-evaluated at query time: `immunity vulnerability <id>`, the totals and `immunity view` pages return `unknown` with `feed_not_read` once the underlying feed is not current, whatever the check that wrote the answer found. The age of the lockfile reading is judged the same way: once a project's latest reading of lockfiles is more than 2 hours old or dated ahead of the clock (`store::age`), its answers that were `not_affected` are `unknown`, with `place_not_read` unless the feed is not current too, and it is counted and listed as a project not read. An `affected` answer stays.

### Rules for `exploited` and `in_catalogue`

- In `immunity vulnerabilities --json` and a finding's `vulnerable_package`, `exploited` is `true` for a record on the CISA KEV list regardless of the list's age.
- `exploited` is `false` only while the list is current at `answered_at`.
- `exploited` is `null` when the list was never downloaded or is not current, because a record absent from a stale or missing list is not known to be off it.
- `in_catalogue` in `immunity vulnerability` follows the same rule, and the summary page says none is known to be used in attacks only while the list is current.

### Rules for `unknown`, `unread` and `said`

| Place or state | Ecosystem | Meaning |
|---|---|---|
| `unread` | ecosystem | Project lockfiles of one ecosystem were not all read (for example, a project with only a `bun.lockb`), whether or not a package was read there |
| `no_reader` | unmatched ecosystem | Project holds lockfiles with no reader in an ecosystem with no matched data (such as `Gemfile.lock`), naming the kinds |
| `not_read` | `any` | Lockfile reader did not open the project in the latest check |
| `none_found` | `any` | Project opened with no lockfile found; counted once in `totals.projects_without_lockfile`, never as a row per record |
| partial reading with none of the above | `none` | Partial lockfile reading in the latest check leaving no ecosystem place (for example, a lockfile of no ecosystem a record names); projects are not all compared, so no answer says none is known, and no record's answer changes |

- For a catalogue CVE that no record names, `said` (the sentence above the answers) counts projects for which it cannot be told first, each once with its reasons, then names those it does not affect. With no project whose lockfiles were compared, `said` says it cannot be told.
- A record that no project could be compared with is not `answered`, and its `said` says so.
- `unknown` names each package of a project that cannot be told, with its first reason.
- Because the store does not keep every ecosystem a record names, a project with any unread or partial place is `unknown` with `place_not_read` for every record and every catalogue CVE, never `not_affected`, and is excluded from `totals.not_affected_known`.
- `immunity status` and the known vulnerabilities page report the vulnerability count with projects compared in full, then projects with unread lockfiles (stating that whether a known vulnerability affects what was not read cannot be told) and projects with no lockfile. With no project compared, they give no count and say no project's packages could be compared in full (or, with no project in the store, that no projects were found to compare). `immunity vulnerabilities` text prints both counts on its second line, alongside projects compared and packages that cannot be told.

### Rules for `projects_found`

- `"No known vulnerability affects your projects"` opens output only when at least one project was compared (`totals.projects_compared`), nothing could not be told, and every place searched for projects was searched in full (`totals.projects_found`).
- `totals.projects_found` holds when every project-finding reading (the home folder walk and Claude Code and Codex CLI sessions) completed in full at the latest check without omitting a macOS-protected folder. Folders skipped by design, such as hidden folders, do not affect `totals.projects_found`.
- When `totals.projects_found` does not hold, the list, single-id answer, `immunity status`, page and unknown-package count speak of the projects found, with one line naming the folders not looked into or why.
- A macOS-protected folder, a walk limited to a given folder, or sessions of an unread agent keep the mark for the projects found: `"No known vulnerability affects the 1 project found"`.
- A failed reading drops the mark: `"No known vulnerability affects the projects that were looked at"`.

## Indicators

An incident report publishes indicators: file hashes, domains, IP addresses and URLs. Immunity Core reads an indicator list from a file supplied by the user or their agent. Text in the list is untrusted like any feed: nothing in it is visited, downloaded, run or printed raw.

The list lives at `indicators.json` next to the store, or at the path given with `immunity run --indicators <file>`. A given path with no file is a misuse (exit 2). With none given and no `indicators.json`, a list is not applicable, and any check, one narrowed with `--checkouts-root` too, lets go of the one read before, one given by path included: nothing goes on being matched against it and no reading of it stands. It must be a JSON array of `{"kind", "value", "note_text"}` objects with no other fields, under 8 MiB. Each `kind` is a STIX 2.1 object path: `file:hashes.'SHA-256'`, `domain-name:value`, `ipv4-addr:value` or `url:value`. A list outside this shape fails as a whole, and the previously read list stays in force.

### What is matched

| Indicator kind | Matched against | Rule |
|---|---|---|
| `file:hashes.'SHA-256'` | Stored checksums of watched files | Exact match |
| `domain-name:value` | Files opened as text in checkouts (read lockfiles and the editor's task file) | Whole string, case-insensitive |
| `ipv4-addr:value` | Files opened as text in checkouts; sampled connections | Whole string in files; connections use the list from the last check |
| `url:value` | Files opened as text in checkouts | Whole string |

Unsupported kinds of that STIX shape, IPv4 blocks, and missing places for matched kinds are kept and listed as readings with no reader, never as "no match".

### Matches, findings and lifecycle

- A file match is stored as a `matches_indicator` fact written as a STIX comparison. Any new match raises an `indicator.match` finding, including on the first reading.
- Removing an indicator from the list retracts its match and leaves the finding as it is.
- Each check decides every match from its own file. Hash matches follow the checksums currently in the store. A text file read in the check decides its own matches, whichever checkout led to it.
- A connection match raises a finding about the program once per process and indicator, resting on a journal entry; it is not stored as a fact.
- A text file not read in the current check keeps its matches where the check did not look:
  - a file that could not be read or looked at, or lies in an unlistable folder (under any case spelling on a case-insensitive volume);
  - a lockfile found and not opened;
  - a project whose lockfile search stopped at its limit;
  - a folder the lockfile search skips by design (`node_modules`, `target`, `.git`, a Python or conda environment, a tagged cache, another project);
  - a file whose deepest known project was not looked into during the check;
  - a file the project's reading does not look for at that path.
- Otherwise, when a checked project listed the file's folder or a parent folder in full and found no text there, the match is removed.
- If no checked project holds the file (for example, a project in a folder the walk does not enter lost its `.git`), the match is closed as `retired`, not counted as removed, and `last_finished_run.set_aside` in `immunity status --json` counts it among what was set aside. Its finding stays as it is; a later check that reads the file and finds the indicator creates a new match. Nothing on disk is checked for this.

### Partial indicator readings

The reading `indicators matched against watched files and texts read in checkouts` is partial whenever it could not read all it looks for, with its cause set to the worst of what failed:

- each file and folder that could not be read, with what the system said;
- lockfiles found and not opened, counted per project;
- a project whose lockfile search stopped at its limit;
- known checkouts the project search could not look at, counted as `"1 known checkout could not be looked at"` with cause `failed`;
- known checkouts not looked into, counted as `"2 known checkouts were not looked into"`;
- a failed walk for checkouts.

Folders skipped by design during the lockfile search do not make this reading partial.

## Limits

- Vulnerability matching covers only npm, crates.io, PyPI and Go lockfiles. Installed software, Homebrew, servers' packages (including distribution packages and containers) and other ecosystems are not matched against OSV or CISA KEV. Status states that no vulnerability is matched against those places, so whether one affects them is unknown, and lists this among the limits of this version.
- A Go project is compared by what its `go.mod` lists. Go's own version is not read, so a vulnerability of Go itself (its standard library, its toolchain) is not judged: what a record says of `stdlib` or `toolchain` is not taken from the archive, and a record that names nothing else is not held. A `go.work`, in the project or in a folder above it up to the home folder, chooses versions this version does not work out, so with one the project is read in part, as it is with no `go` line or one below 1.17. A `vendor` folder is not checked against `go.mod`. OSV names a Go entry by its module's path. A record that names something else, such as a package inside the module, is matched only through another record of the same vulnerability that names the module.
- Lockfile answers speak only for what lockfiles declare, not for what is installed in `node_modules` or deployed.
- `pnpm-lock.yaml`, `bun.lock` and Yarn 2 and later do not record which registry a package came from, so a project whose private registry serves its own build under a public name and version can be answered as not affected.
- A PyPI release with a PEP 440 local version label (such as `1.2+x`) receives `not_from_registry` because PyPI accepts no local version, and an advisory version with a local label cannot be compared.
- The `no_matcher` reason is in the closed list of reasons but is never returned, because a lockfile reader is not shipped without vulnerability data for its ecosystem (a test holds this).
- The server can still supply a generation it has replaced. A reading from a resumed archive is dated by when its download began, so it may already be due for another check when it finishes.
- Downloads use a proxy only when the environment names one and do not read macOS proxy settings.
- A good CISA KEV reading that grows older than two hours with no download attempt after it (for example, when no check has run since) is not listed under `not_covered` until two hours have passed since the latest full check finished. Before then, only the answers and `immunity view` pages show whether a record is used in attacks as unknown.
- The CISA KEV catalogue's own count and version fields are not checked against its entry list. A catalogue that shrinks sharply is taken as it is, recording each missing entry as `threat_gone`.
- CISA's catalogue server can answer a conditional request with the full file instead of "not modified". The reading stays correct and the raw copy is not duplicated.
- Indicator matching does not produce the four vulnerability answers. It does not match SHA-256 hashes against checkout files or installed software other than watched files, does not match watched files without a stored checksum (such as files over 8 MiB or unreadable by this account, which does not make the indicator reading partial), and does not match domains or URLs against connections (a sample sees IP addresses only and resolves no names). File names and paths, markers in code and IPv4 blocks are not matched.
- Indicator matching stores folder names as UTF-8 with any invalid byte replaced. On a volume other than APFS, two folders whose names differ only in invalid UTF-8 bytes map to one place, so a match in one is kept or dropped based on what the other holds.
