# Immunity Core

The rules for anyone who changes this code, a person or an AI coding agent. Read this before a change. [docs/how-it-works.md](docs/how-it-works.md) explains the design these rules protect, and [CONTRIBUTING.md](CONTRIBUTING.md) says how to build, test and propose a change.

## Language

- The project is in English: code, comments, documents, commit messages and pull request descriptions.
- An agent talks to the person it works with in the language they write in.
- Prose for a reader is plain: no sales words, no dramatic closers, sentence-case headings. Every fact, number and name stays exact. Code, commands, paths and field names are written as they are.
- Keep documents short. Add a file only when there is something to put in it.
- The README holds what Immunity Core is, the idea, the first run, what it does not judge and where to read on. Detail lives in `docs/` and is not repeated in the README.

## How we build

- Stack: Rust, standalone binaries, SQLite compiled into the binary.
- Target: macOS on Apple Silicon. No other platform is built or tested.
- Dependencies are a short allowlist, the one in `Cargo.toml`. A security tool is itself a target, so each dependency is attack surface. A new one comes in its own commit, with its reason in the commit message and in a comment beside it.
- Where our own code ends. Our own code is for our own logic: facts, coverage, lifecycle, findings and answers. Anything with a reference implementation where a mistake would be silent (cryptography, transport, parsing a format someone else defines, ordering versions) uses a tested implementation. Look in this order: what macOS ships, a system library or tool; then what the allowlist already holds; then a new crate that is widely used, maintained and brings few dependencies of its own. When none exists, our own code is allowed, with the reason stated in the file and tests on the reference's own samples. Cryptographic primitives are never written here, whatever the reason.
- The same holds for approaches: how detection is built, what things are called, where rules come from. Take what the industry has proven and design something new only where it has nothing. Before a new part is designed, compare it with industry practice and say in `docs/how-it-works.md` what is adopted and what is Immunity Core's own.
- First a working whole in rough form, then refinement. Fixing a mistake is usually cheaper than guarding against it in advance. Two exceptions, where a mistake is silent or cannot be undone, need their invariants and tests from the first version:
  - false calm: a "does not affect me" answer without full and fresh coverage;
  - anything that acts: stopping a process, access to servers.
- Nothing is tailored to one machine. No personal paths, host names or folder layouts go into code or defaults; locations that hold on every Mac are fine. A reader first finds out whether its source exists. Not present is "not applicable", which is not a failure. Present and unreadable is a failed reading with its reason.
- Nothing is tailored to one stack. People run Immunity Core on stacks unlike any one developer's: other distributions, other languages, no servers at all. A reader or a matcher is a general mechanism for a kind of identifier (a distribution's packages, an ecosystem's lockfile), never a rule for one product. A hand-made mapping for a product is data, stays small, and never supports "does not affect me, known for certain". Where Immunity Core has no reader or matcher for a kind of place, the status says so by name: in its message, under `not_covered`, and in the text of `immunity status --coverage`, under "Limits of this version here". The short text of `immunity status` and `immunity run` leaves limits out. What it cannot judge on this stack is part of every answer about coverage. The pages `immunity view` writes list what is read, any reading that failed, and once, at their end, what this version does not read here.
- A build reads only what a build of its own format wrote, and brings a store of a published format to its own. A store has one format, kept in its `meta` table. A store of an older format on the list `store::migrate::PUBLISHED`, which holds every format `main` carried since the first one a release did, is migrated in place by the first command that opens it: the steps from that format run in one transaction under the run lock and are committed only when the store is then exactly this format's schema, and anything else rolls back and leaves the file as it was. A step reads only the published shape it was written for and never changes once its format is released. What a person said and what the core concluded is carried whole, what was read is carried exactly or let go with the record of its reading, and a new column means not known. A store of an older format that is not on the list, or of a newer one, is refused with what to do and left unchanged. A file from an earlier probe and a place an earlier build printed are refused the same way. When a change alters the shape of what the store holds, the format goes up in that change and its step and its sample store come with it: one number is one schema on `main`, which a test holds, so a store that any build from `main` made is one a later build knows. Changes of shape are gathered into few changes. A new store's schema is made from one place in the code (`store::schema`), and after that only a migration step changes a table. Every open checks the store against its format's schema, before a migration as after it, so a damaged store is refused as it is and never repaired. The vocabulary the store is seeded with and the retirement of kinds and rows are the store's own data and stay.
- One seam. The parts talk only through the store: facts, coverage, events and the journal. Do not add other layers or interfaces in advance.
- No model on the collection path, the detection path or a stop path.

## What the core is

This repository is the detection core: collection, the store, rules from published sources, findings with their confidence and coverage, the user's answers and the commands. The core sends nothing about the Mac out, takes no command from the network, listens on no socket and holds no model. Its only network requests are the public threat data described in `docs/threats.md`, and they never depend on what is on the Mac.

What is done about a finding (triage by a model, response, handing work to an agent) belongs to a separate layer outside this repository. That layer runs the core's binary unchanged and talks to it only by running its commands. It shares no code with the core except the types generated from the schema, the crate `immunity-contract` in `contract/`.

What that layer reads and writes is defined by a protobuf schema in this repository, with its version, in `contract/immunity/v1/`. The core is a detector and not a sensor: it hands over what it concluded and is not sure of (rule matches with the event each matched, and what was lost), answers to questions about the Mac and its surroundings, and takes a verdict back. It does not stream every event out. Built so far are the answers to what the store knows of a project, a program and a machine (`immunity project`, `immunity program`, `immunity machine`), the queue of rule matches with the tally of what was read and lost (`immunity matches`), the core's own findings, listed and one whole with its evidence and the person's answer (`immunity findings`, `immunity finding <id>`), the status, the rules, the vulnerabilities, the statements about machines, a sample and the login job (`immunity status` and `immunity run`, `immunity rules`, `immunity vulnerabilities` and `immunity vulnerability`, `immunity owner`, `immunity sample`, `immunity on` and `immunity off`, `immunity start-over`), and the verdict that comes back (`immunity verdict`), which closes version 1. The schema is the source: the core's types for its messages are generated from it, a command of the contract answers with one message, as binary protobuf with `--proto`, the same message as JSON with `--json`, and without either as text for a person rendered from that message alone, and that JSON is never written by hand beside the schema. A failure is the message `Failure`, in the same form. Every command but `servers`, `view` and `watch` is a command of the contract; `watch` prints its own JSON lines. A verdict says that a match or a finding is `suspicious` or `harmless`. A verdict never writes into a finding the core raised. A `suspicious` one is an event of a rule of Immunity Core's own, `verdict.suspicious`, whose finding has the verdict's levels and only the person closes. The core records every verdict beside what it is about and shows it; it never closes a finding, takes it out of what needs a look or lowers its urgency, and the finding stays open until the person answers it.

## What enters the core

One question decides: does it widen what published detection rules can be evaluated on. Rules are taken from published sets, not invented here; Immunity Core writes its own rule only where no published one exists, as for software changed in place. Data the response layer needs for its own classification is given when the core already receives it and it costs little. A new reader that no published rule would use is discussed in an issue and agreed by the maintainers before any code is written.

## Agent first

- The first user of the program is the user's AI agent, and the commands are its interface, so they are a product. Every command has a machine-readable form with stable names. An answer carries what it rests on and its coverage. Nothing asks an interactive question.
- Text taken from a source is returned as data in a field whose name ends in `_text`, and never mixed into prose an agent could read as an instruction. A file on the Mac may have been written by an attacker for an agent to read.
- A client for a person calls the same operations as the commands, so nothing a person can do lives outside the commands. The core owns findings, matches, severity, confidence, coverage and periodic checks. Closing a client never stops the core.
- An agent may read, and may add to what is watched. It may answer a finding or make a statement about a server (retired, not the user's) only after the person has agreed in the conversation, having been told what it is and what the options are. Such an answer records that it came through an agent and why, and a client shows it, so the person can take it back. An agent may run `immunity start-over` only after the person has agreed in the conversation, having been told what is set aside and that the new store starts with no history; the new store records that it came through an agent and why, and `immunity status` shows it. Anything that acts on a server stays a request that the person turns into a decision.
- Answers are not signed. A program that targets Immunity Core directly can rewrite the store without tricking an agent, and guarding against that is not built. The promise is that nothing is quieted silently, not that it cannot be done.

## Tests

- A test pins a promise to someone: an invariant, or behaviour a user or an agent relies on. The test's name says what the promise is. A test that pins no promise is not needed.
- Changed code is checked with mutation testing before it is merged. A test that kills no mutant is deleted. A surviving mutant means either a test is missing or the code is not needed, and code that is not needed is deleted. A full mutation run happens now and then and blocks nothing.
- Readers are tested on samples of the real formats they read. Content in tests and fixtures is invented. Data copied from another project is copied unchanged and carries a NOTICE beside it with its source and licence.
- A migration step is tested on a store of the format it starts from, kept as SQLite's text dump in `tests/stores/`, made once by a test of the build at that format's commit, with invented content, and never edited.
- Each of Immunity Core's own rules has two samples: one it must fire on and one it must stay silent on.
- Every commit runs formatting, the linter and the tests. That takes seconds.

## Discipline

- One command runs all checks: `./check`.
- Commit messages follow Conventional Commits and are written in English.
- `Cargo.lock` is committed.
- A new file is at most 2,000 lines, the most one read of a file shows an agent. A file on the list in `scripts/lint.sh` is longer already and is split when it is next reworked; the list only shrinks.
- A change that a person, their agent or a program built on the commands would notice gets a line in `CHANGELOG.md` under Unreleased, in the pull request that makes it.
- Never put anything real from your own Mac into the repository: paths, host names, addresses, command lines. Examples and fixtures are invented.
