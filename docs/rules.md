# Writing a rule of Immunity Core's own

Immunity Core evaluates published Sigma rules over the program starts and file events its collector records: SigmaHQ's rules for macOS, and Elastic's rules translated into Sigma. A rule of Immunity Core's own is a Sigma file in this repository, read by the same loader and evaluated by the same evaluator. Write one only where no published rule covers the behaviour; check SigmaHQ's and Elastic's rules first.

Immunity Core's own rules are compiled into the binary and arrive with a new version of the program. Nothing updates them from outside.

## Where it goes

Put the rule in `rules/immunity/` as `<name>.yml` and list its path in `IMMUNITY_SHIPPED` in `src/sigma.rs`. The folder is flat, and a test fails while the folder and the list differ.

A rule is named `immunity:<id>` in `immunity rules`, `immunity matches` and every finding, as a published rule is named by its set and its id. Follow SigmaHQ's conventions and include:

- `id`
- `status`
- `level`
- `logsource` with `product: macos` and category `process_creation` or `file_event`

A `file_event` rule reads files created and renamed. To read another kind instead, name it in the logsource's `service`, as `eslogger` names it: `service: btm_launch_item_add` or `service: openssh_login`. A rule names one kind this way, and a name the collector does not record fails the test. While the collector on a Mac does not record that kind, the rule does not watch there.

A rule about [connections](event-level.md#connections) has the category `network_connection`. It is evaluated in a set translated from Elastic's rules, under the Elastic Common Schema's names. Sigma's own names for a connection are not given, so such a rule here is not evaluated. An address field takes the modifier `cidr`, as in `destination.ip|cidr: 203.0.113.0/24`.

The level decides what a match does, as for a published rule. A match of a `high` or `critical` rule raises a finding; a match below that is counted and handed over in `immunity matches`. The finding's confidence follows `status`: medium for `stable`, low otherwise.

## The two samples

Beside each rule go two sample files, each containing one or more lines as the collector writes them to its log:

- `<name>.fires.jsonl`: the rule must match every line.
- `<name>.silent.jsonl`: the rule must match none, and every line must be an event of the rule's kind.

Samples are invented, or lines of `tests/answers/eslogger/` as the filter writes them. Use invented names such as `/Users/example/...` and `tool-x`, never a path, host, or command line from a real Mac. Never run a command a rule describes to make a sample. `tests/immunity-rules/` holds an invented rule with its two samples showing the line format; it is never shipped.

## Running the test

```sh
cargo test --bin immunity a_rule_of_immunity_s_own
```

The test reads every rule in `rules/immunity/` through the shared loader and fails if:

- either sample file is missing;
- a sample line matches or misses against its name;
- a line is not one the collector writes;
- the rule is not evaluated in full on the supported fields (such a rule would ship as "not evaluated" and judge nothing).

`./check` runs it with every other test.

## Fields

Rules read events under SigmaHQ's taxonomy. A rule that names any other field is not evaluated in full and fails the test. See [the rules](event-level.md#the-rules) for how the collector fills each field, and [the parent of a program start](event-level.md#the-parent-of-a-program-start) for `ParentImage`.

| Category | Field | What it holds |
|---|---|---|
| `process_creation` | `Image` | the path of the program started |
| `process_creation` | `CommandLine` | its arguments joined by single spaces, the first included, with no quoting; an argument with no characters adds nothing |
| `process_creation` | `ParentImage` | the parent's program, as the reader found it from the parent audit token |
| `file_event` | `TargetFilename` | the path of the file created, or where a renamed file went; under `/private/etc`, `/private/tmp` and `/private/var` the event is also given with the short path through the link |
| `file_event` | `Image` | the path of the program that created or renamed it |
| `file_event`, `service: btm_launch_item_add` | `TargetFilename` | the path of the item added to what starts by itself: an app, or the property list of an agent or a daemon |
| `file_event`, `service: btm_launch_item_add` | `item.legacy` | `true` for a property list in a launch folder, `false` for an app opened at login or a helper an app registered from its own bundle; on no other kind |
| `file_event`, `service: openssh_login` | `success` | `true` for a sign-in to this Mac over SSH that was accepted, `false` for one refused; on no other kind. This kind has no `TargetFilename` |
