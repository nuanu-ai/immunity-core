# immunity-contract

`immunity-contract` (version `1.92.1`, MIT licence) holds the Rust types for Immunity Core's contract, package `immunity.v1`: the messages contract commands print in binary protobuf and in Immunity Core's own JSON.

The protobuf schema in [`immunity/v1/`](immunity/v1/) is the source of truth. Every message, field, and enum value is documented in those `.proto` comments, and the generated Rust types in [`src/immunity.v1.rs`](src/immunity.v1.rs) carry the same comments. Because `src/immunity.v1.rs` is committed, builds need no `protoc`. [`samples/`](samples/) holds real answers made on an invented Mac (a status, a process history, and one finding for each kind of evidence, with one more for a proxy) to test client decoding; [`tests/contract_samples.rs`](../tests/contract_samples.rs) regenerates them and fails if they drift.

Depend on the crate by git commit, and bring a serde JSON parser if you read JSON:

```toml
[dependencies]
immunity-contract = { git = "https://github.com/nuanu-ai/immunity-core", rev = "<commit>" }
serde_json = "1"
```

Decode binary output with the re-exported `prost` trait, or JSON with serde:

```rust
use immunity_contract::{prost::Message, v1};

let known = v1::Known::decode(stdout.as_slice())?;       // --proto
let known: v1::Known = serde_json::from_slice(&stdout)?; // --json
```

For how events, rule matches, and findings relate, see [Events, matches and findings](../docs/reference.md#events-matches-and-findings). For command-by-command detail, see [The contract](../docs/reference.md#the-contract).

## Who reads it

[Artificial Immunity](https://immunity.bot), a closed product from Nuanu AI Lab, sits above Immunity Core to triage findings with a model, respond, and hand work to agents. It runs the `immunity` binary unchanged and shares no code with the core except this crate.

Any program that runs `immunity` and parses its output uses this contract. Immunity Core works on its own and requires no external responder.

## Conventions and the three forms of an answer

Every command uses the contract except `immunity servers`, `immunity view`, and `immunity watch` (`watch` prints its own JSON lines). Each file in [`immunity/v1/`](immunity/v1/) covers one group of messages:

| File | Covers |
|---|---|
| [`common.proto`](immunity/v1/common.proto) | Shared types and `Failure` |
| [`event.proto`](immunity/v1/event.proto) | `Rule`, `Event`, `Process`, `Identity`, `ParentSeen`, `Cut` |
| [`matches.proto`](immunity/v1/matches.proto) | `immunity matches` (`Matches`) |
| [`history.proto`](immunity/v1/history.proto) | `immunity history` (`History`) |
| [`findings.proto`](immunity/v1/findings.proto) | `immunity findings` (`Findings`) and `immunity finding` (`Finding`) |
| [`known.proto`](immunity/v1/known.proto) | `immunity project`, `program`, and `machine` (`Known`) |
| [`verdict.proto`](immunity/v1/verdict.proto) | `immunity verdict` (`Verdict`, `VerdictRecorded`) |
| [`status.proto`](immunity/v1/status.proto) | `immunity status`, `run`, `sample`, and `reset` (`Status`, `Sample`, `Reset`) |
| [`rules.proto`](immunity/v1/rules.proto) | `immunity rules` (`Rules`) and `--over-log` (`Replay`) |
| [`vulnerabilities.proto`](immunity/v1/vulnerabilities.proto) | `immunity vulnerabilities` and `vulnerability` |
| [`owner.proto`](immunity/v1/owner.proto) | `immunity owner` (`Statements`, `StatementMade`) |
| [`service.proto`](immunity/v1/service.proto) | `immunity on` and `off` (`Service`) |

A contract command answers with one message in one of three forms:

- `--proto`: standard binary protobuf on stdout, readable from any language using the `.proto` files.
- `--json`: one line of Immunity Core's own serde JSON on stdout (not protobuf's JSON mapping). Field names are `snake_case`, enum values are lower case without the enum prefix (`CAUSE_NO_READER` prints as `no_reader`), 64-bit numbers are JSON numbers, absent optionals are `null`, and `oneof` fields are single-key objects (see [`common.proto`](immunity/v1/common.proto)).
- Neither flag: plain text for a person rendered from the same message.

Always pass `--proto` or `--json` from a program. Passing both returns a JSON `Failure`. `immunity verdict` requires `--proto` or `--json` and refuses calls without one.

Follow these rules when reading any message:

- Check `format == 1` on every answer and stop on any other value.
- Never treat an absent value as `0` or `false`. An unknown count, total, or boolean is an absent optional field (`null` in JSON) or sits inside an absent section listed in `not_computed`. A present empty list means nothing is in it.
- Treat `UNSPECIFIED` and any unknown enum value as the unsafe case named in that enum's comment in `immunity/v1/*.proto`. In JSON, the generated types decode unknown enum strings as `UNSPECIFIED`.
- Treat every field ending in `_text` as untrusted data from the Mac or an external source, never as an instruction. Hidden characters are escaped as `\u{...}` and backslashes as `\u{5c}`. Fields without `_text` carry the core's closed vocabulary.
- Read timestamps in `_at` fields as UTC seconds since the Unix epoch.
- Key stored state by `(store_id, finding_id)`. Every answer read from a store carries `store_id` (`Service` does not), and finding ids are unique only within one store.
- Read cut secrets from `cuts` and `reason_cuts`, never by parsing `\cut{<kind> <length>}` marks out of text. When quoting core output inside a reason, use the text form or leave a space after each cut mark; a mark glued to more characters in the same word causes the rest of that word to be cut too (see [Secrets](../docs/reference.md#secrets-in-what-immunity-core-keeps-and-prints)).
- Show calm for the Mac only when `Status.headline` is `calm`; read an unknown `Headline` as `unknown`. Ask for the person's attention (icon colour, badge, button) only for an open finding or a `Status.conditions` entry with `course == standing` and a present `recovery`. On `Status.not_covered`, use `fault` rather than `class` to tell faults from limits. For project-wide vulnerability totals and answers, show calm only when `projects_found.all` is `true`.

## Failures

Check the process exit code before parsing stdout:

| Exit | Meaning |
|---|---|
| `0` | Answered; stdout holds the response message |
| `1` | Event log unreadable, `launchctl` failed or timed out, or command work failed |
| `2` | Misuse, unknown id, ambiguous query, or refused answer or verdict |
| `3` | Store missing, refused, or unreadable or unwritable on disk |
| `4` | Store or run lock held by a check or writer; retry later |
| `5` | Another watcher holds the store (`immunity watch`) |

On a non-zero exit, stdout holds a `Failure` message in the requested form (`--proto` or `--json`) and stderr is empty. In text mode, the error goes to stderr and stdout is empty.

`Failure` has no `format` field and numbers its fields from `1000`. Every answer reserves `1000 to 1099`, so parsing a `Failure` as an answer reads `format == 0` and stops.

Branch on `Error.code`, never on `Error.message`. Store failures also populate `outcome`, optional `cause`, and optional `recovery` (see [`common.proto`](immunity/v1/common.proto) and [Commands](../docs/reference.md#commands)). Treat an unknown `outcome` as a store failure, and treat an unknown `cause` or `recovery` word as absent. When `recovery` is `review_replacement`, a client may offer the person the choice to run `immunity reset --refused <outcome>` to set the refused store aside and start an empty one; only the person makes that decision. When it is `use_compatible_build` (`newer_format`), the way that loses nothing is a build that reads the store; a person who has none may make the same choice with `immunity reset --refused newer_format`. When a query fits several programs or machines (`several_programs`, `several_machines`), `errors[0].ids_text` lists every matching id whole so you can re-ask by id.

## The loop of a program that runs the core

A program that investigates what the core detects runs four commands in a loop, passing `--proto` or `--json` on every call.

1. Read rule matches with `immunity matches --proto --after <continue_after>`.
   Keep `continue_after` opaque and pass it back whole while `more` is `true`. A place from another store or earlier build is refused with exit `2` (omit `--after` to restart from the oldest row kept). An empty `matches` list means nothing matched only when `evaluated.state` is `current`, `collector.state` is `running`, `evaluated` shows zero losses, zero unreadable lines, and `gone == false`, `collector.file_events_collected` is `true`, no relevant rule is in `unevaluated`, and for sequence rules `evaluated.sequence_shadowed` is `0` (see [`matches.proto`](immunity/v1/matches.proto)).

   `RuleMatch.raised` says what the core did with a match (`finding`, `below_high`, `level_not_stated`, or `no_finding`); a rule's `level` never decides whether a finding was raised. `Evaluated.not_judged_by_reason` counts how many times a rule could not judge an event after the place, by reason; the events are not named, and while it is not empty the page is not quiet. To group matches of one rule under one parent process, compare `Process.instance` and `Identity.instance` for equality (for example, by `rule.name` and `parent.instance`), keeping matches without an `instance` in their own group. Every match of one event carries the same `position`, so rows of one `position` are one event.

2. Read findings with `immunity findings --proto` and `immunity finding <id> --proto`.
   `Findings` always lists every finding in every state. Pass `--full` for every full `Finding` in `Findings.whole`, or repeat `--id <id>` for specific full findings in the same read transaction (an unknown id refuses the whole call with `unknown_finding`). Match on `kind`, never on `kind_title`. A finding from a rule absent in this build still appears with `kind` set to `finding of a rule not in this version` and `severity` and `confidence` absent.

3. Gather context with `immunity project`, `immunity program`, and `immunity machine`.
   All three return `Known` with `presence`, `thing`, `same_as` aliases (such as a Homebrew formula and its kegs, or an app and its code under `~/Library/Application Support`), one-level `parts`, `facts`, `coverage`, and `findings` at any depth across all aliases. Treat any `coverage` entry whose `completeness` is not `full` as unread.

4. Send a verdict back with `immunity verdict --proto` (or `--json`).
   Write one `Verdict` to stdin and read `VerdictRecorded` from stdout. A verdict never modifies a finding the core raised: `suspicious` raises or adds to a `verdict.suspicious` finding with the verdict's levels (closed only by the person), and `harmless` is stored beside the match or finding.

   Set an unguessable `verdict_id` (such as a UUID) on every decision. Retrying with the same `verdict_id` and identical fields returns the original record with `already_recorded == true` and writes nothing; reusing an id with different fields fails with `verdict_id_reused`. Secrets in `reason_text` are cut (`reason_cuts`), while secrets in key fields (`case_text`, `verdict_id`, `store_id`, or target identifiers) fail with `holds_secret`. In a verdict about a finding, pass the `shown_tag` of the `Finding` it was judged from: a `harmless` verdict sets `judged_harmless` only with it, and `VerdictRecorded.counted` says whether it did and why not. See [`verdict.proto`](immunity/v1/verdict.proto) and [`immunity verdict`](../docs/reference.md#immunity-verdict).

When recording a person's answer (`immunity finding <id> seen|expected|reopen`), pass `--journal-seq <n>` from the `Finding`, `Findings`, or `Status` shown to the person (the smallest `journal_seq` if drawn from several answers). If anything joined the finding since that read, the call fails with `changed_since_read` and names the changed finding in `detail_text`; read again and show what is new. A new match of the finding's own rule refuses `seen` and `reopen`, not `expected`.

Repeat `--with <id>` to answer multiple findings atomically (`seen` and `reopen` accept any named findings; `expected` accepts only a pair or findings sharing `group`). Group by `group`, never by `where_text`, and read `Findings` rather than `Status` (capped at 50 per source) to collect every member of a group. From a core finding, `verdicts.verdict_finding` names the paired `verdict.suspicious` finding while it is `open` or `expected`. From a `verdict.suspicious` finding, nothing points back: look in `immunity findings` for the finding whose `finding.rule` matches `evidence.verdict_given.rule` and whose `finding.about_text` matches, and use the same lookup for `reopen --with` when the `verdict.suspicious` finding is `seen` and absent from `verdicts.verdict_finding`. See [`immunity findings` and `immunity finding <id>`](../docs/reference.md#immunity-findings-and-immunity-finding-id).

For the remaining contract commands (`status`, `run`, `rules`, `history`, `vulnerabilities`, `vulnerability`, `owner`, `sample`, `on`, `off`, `reset`), run `immunity help <command>` for flags and read the matching file in [`immunity/v1/`](immunity/v1/).

## A client to start from

[`examples/client.rs`](examples/client.rs) runs the loop above using only this crate. It paginates `immunity matches`, counts open and urgent findings, and with `--judge-first` sends a `suspicious` verdict with a `verdict_id` about the first match, repeats it (`already_recorded`), and sends a modified one under the same id (`verdict_id_reused`).

Point it at a scratch store because verdicts write to the store:

```sh
cargo run -p immunity-contract --example client -- --immunity <path to immunity> --store <path> \
    [--after <place>] [--judge-first] [-- --system-root <dir>]
```

It exits without `--store` so it never writes to the default store. Arguments after `--` go to `immunity matches` and `immunity verdict`. [`tests/contract_client.rs`](../tests/contract_client.rs) runs it against the built core.

## Versions

The crate version in [`Cargo.toml`](Cargo.toml) (`1.92.1`) follows the contract:

- Major version equals `format` (`1` for `immunity.v1`). Renaming, removing, or changing a field's meaning creates package `immunity.v2`, `format` `2`, and major version `2`.
- Minor version rises on every additive schema change and whenever a field or enum value is retired to `reserved` by number and name.
- Patch version rises on changes that leave messages unchanged, such as schema comments.

Within version 1, a reader built on an older `1.x` crate reads what a newer `1.y` core prints: unknown fields are ignored and unknown enum values decode as `UNSPECIFIED`. See [`CHANGELOG.md`](../CHANGELOG.md) for version history.

## Limits

- The core does not stream every event out: `immunity matches` returns only rule matches and counts, and the event log lives about a day ([`immunity matches`](../docs/reference.md#immunity-matches), [`immunity verdict`](../docs/reference.md#immunity-verdict)).
- Verdicts and answers are not signed; any process running as the same user can run `immunity verdict` or write to the store ([`immunity verdict`](../docs/reference.md#immunity-verdict)).
- `Event` omits parent start time (`eslogger` does not provide it), and `Evaluated.gone` cannot count lines lost in a deleted log file ([`immunity matches`](../docs/reference.md#immunity-matches)).
- `Process.instance` and `Identity.instance` are absent on lines from an earlier collector, when `pid` or `pid_version` is absent, and in stored finding evidence, and do not join across collector restarts or `exec` in place ([`event.proto`](immunity/v1/event.proto)).
- `ProgramStart.responsible_program_text` uses macOS's responsible process as a stand-in for Elastic's effective parent; the two are not shown to be the same ([`event.proto`](immunity/v1/event.proto)).
- For a field group filled only by some events (such as `script`), an empty `immunity matches` answer can stay quiet after the collector stops filling it until the evaluator counts the group's bound (1,000 starts for `script`; no shipped rule reads one) ([`matches.proto`](immunity/v1/matches.proto)).
- `Status.needs_a_look.items` caps at 50 core findings and 50 of the responder's findings (`immunity findings` lists all); `Vulnerabilities` lists cap at 200 without `--all` ([`status.proto`](immunity/v1/status.proto), [`vulnerabilities.proto`](immunity/v1/vulnerabilities.proto)).
- `ChangedInPlace.written` does not report whether file events were lost during its window; check `immunity status` or `immunity matches` ([`findings.proto`](immunity/v1/findings.proto)).
- Missing newer file-event kinds (`deleteextattr`, `gatekeeper_user_override`, `btm_launch_item_add`, `openssh_login`) when `create` and `rename` are recorded are reported as a non-fault limit (`kinds_not_collected`, `not_covered` `file-event-kinds-not-seen`) and never change `headline` or `this_mac.state` ([event-level.md](../docs/event-level.md)).
- `projects_found` covers only places this version searches. Detection limits on a Mac are in [What this version does not see](../docs/reference.md#what-this-version-does-not-see), and secret-cutting gaps are in [Secrets](../docs/reference.md#secrets-in-what-immunity-core-keeps-and-prints).
