# Immunity Core, the detection core of Artificial Immunity

**Immunity Core** is an open-source detection core for one Mac. It watches the Mac for signs of attack, keeps what it found and what it could not see, and answers when it is asked. It notifies no one by itself. You, your AI coding agent or another program ask it with a command, and an app or a layer that responds to a finding is built on those commands. It is for a person who builds software with AI agents on their own Mac and has no security team behind them.

**Immunity Core is an alarm, not an antivirus.**

It removes nothing, blocks nothing and repairs nothing, and it cannot tell whether this Mac was already compromised before its first check: what it finds then becomes the starting point. From there it tells you what changes, such as a new program that starts by itself, a new login key or a tool added to your coding agent, and what published data names as bad. What to do about it stays with you and your agent.

Immunity Core is the detection core of [Artificial Immunity](https://immunity.bot), a project of [Nuanu AI Lab](https://nuanu.ai). This repository holds the core and its commands. A menu-bar app for a person is built outside it, on the same commands.

Apple Silicon, macOS 15 or later · Rust · MIT licence · answers in JSON or protobuf for AI coding agents · no model inside, nothing about the Mac is sent anywhere

[First run](#first-run) · [What it does not judge](#what-it-does-not-judge) · [With an AI agent](#running-it-from-your-ai-coding-agent) · [Docs](docs/README.md) · [Website](https://immunity.bot)

<p align="center">
  <img src="docs/img/page-dark.png" width="760" alt="The top of the page immunity view writes: the headline says 4 need you now and 4 to look at (9 findings in all) on a Mac watched live, beside a chart of 57,984 events in the last day. Under it, Attack techniques watched shows 69 techniques watched, 3 with an open finding and 4 seen this week, in one column of tactics beside a panel that says how to read it, then the first rows of the findings that need the person now and of those to look at.">
</p>

The picture is the top of the page `immunity view` writes, here for an invented Mac: the headline with the chart of events, the watched attack techniques by what an attacker is trying to do, and the first findings.

Immunity Core reads the settings, hooks and MCP server lists of coding agents such as Claude Code and Cursor, because those can make a tool run code by itself, and the sessions of Claude Code and Codex CLI, to find your projects. It finds what you have on the Mac: projects and their dependencies, installed apps and packages, the places where persistence lives, the servers your SSH configuration knows. It matches dependencies against published vulnerability data from OSV and CISA, and checks program starts and new files against published rules for macOS from SigmaHQ and Elastic. Each finding says how bad it would be and how sure Immunity Core is, as two separate values, and every answer says what Immunity Core could not see. There is no model inside, and nothing about your Mac is sent anywhere.

## What you can ask it

| You want to know | Command |
|---|---|
| Is anything wrong on this Mac, and what was not covered | `immunity status` |
| Every finding, and one finding in full | `immunity findings`, `immunity finding <id>` |
| Which known vulnerabilities affect the packages in your lockfiles | `immunity vulnerabilities`, `immunity vulnerability <id>` |
| Which published rules watch, and how often each matched | `immunity rules` |
| What a project, a program or this Mac looks like to the core | `immunity project`, `immunity program`, `immunity machine` |
| A page to look at, instead of text | `immunity view` |
| A full check right now | `immunity run` |

Every command is in [the reference](docs/reference.md#commands). Your AI coding agent can run them too: see [Running it from your AI coding agent](#running-it-from-your-ai-coding-agent).

## Events, matches and findings

- An event is something that happened on the Mac and that the optional collector recorded: a program started, or a file was created or renamed.
- A match is one rule that matched one event. On its own it claims nothing. There are many, and the app does not list them; a program that judges them reads them with `immunity matches`.
- A finding is what Immunity Core decided a person should look at. There are few, and each stays open until the person answers it. The one exception is a finding about a state, such as a vulnerability attackers use in a lockfile, which Immunity Core clears when the state goes. A malicious package stays a finding until the person answers it, whatever the lockfile or the data say later, since its code may have run when it was installed.

A match of a rule marked high or critical also raises a finding, and many findings rest on no event at all. [The reference](docs/reference.md#events-matches-and-findings) has the exact rules.

## First run

The core has no download of its own. The Immunity app carries a build of it, and the app's signed and notarized package is published at [nuanu-ai/immunity-releases](https://github.com/nuanu-ai/immunity-releases/releases/latest). The app is outside this repository. The rest of this section builds the core from source.

To build the core, you need an Apple Silicon Mac with macOS 15 or later, Apple's Command Line Tools (`xcode-select --install`) and Rust 1.89 or later. An Apple developer account is unnecessary.

```sh
git clone https://github.com/nuanu-ai/immunity-core
cd immunity-core
core=$(./build)
"$core" run
"$core" status
```

`./build` prints the core binary's absolute path and gives installation instructions for any missing prerequisites. The first build takes a minute or two. Run `"$core" run` whenever you want a full check by hand.

For continuous watching and automatic full checks while you are logged in, turn on the optional user service.

```sh
"$core" on
```

This copies the core to `~/Library/Application Support/ai.nuanu.immunity.core/bin/immunity` and runs that copy as a login job, so you can rebuild or remove the checkout without touching the running core. The core starts a full check when it starts and every hour after that. [Background service](docs/core-service.md) explains updates and removal.

An optional collector lets published rules judge every program start and every file created or renamed. It runs programs that ship with macOS. Install it as an administrator.

```sh
sudo /bin/sh scripts/event-level/install
```

Then allow `/usr/bin/eslogger` in System Settings, Privacy & Security, Full Disk Access. [The collector's page](docs/event-level.md) explains the line the script ends with, what it records, its log of one day within 2 GiB, and how to remove it. Updating and removing Immunity Core are described in [the reference](docs/reference.md#updating-and-removing).

## What it does not judge

Every answer names what Immunity Core did not cover, and a missing reading is never taken as proof that nothing is there. `immunity status` lists what is not covered, one item per cause, and says who can act on each: `you`, or `nothing` for a limit of this version. The largest limits:

- Immunity Core does not know whether this Mac was already compromised before its first check. What it finds then is taken as the starting point without a word, and findings are about what changes afterwards. The exceptions are what published data names whenever it is read: a malicious package or a vulnerability attackers use in a lockfile, and a sign of attack from a list you gave.
- Immunity Core stops nothing and repairs nothing. It reports, and never blocks, suspends or kills a program, removes a file or undoes a change.
- Without the collector no published rule watches, since Immunity Core cannot see the moment a program starts, its command line or which program created a file.
- Vulnerabilities are matched only for dependencies in crates.io, npm, PyPI and Go lockfiles, not for installed apps, Homebrew, servers or other languages.

The reference has [the full list](docs/reference.md#what-this-version-does-not-see).

## Running it from your AI coding agent

Immunity Core is made to be asked by your AI coding agent, such as Claude Code, Cursor or Codex, as well as by you. The agent runs the same commands you do, with `--json` or `--proto` for machine-readable output and no interactive prompts. Text taken from the Mac or from a feed comes only in fields whose names end in `_text`. An agent should treat it as data, since a file on the Mac may have been written by an attacker for an agent to read. [The contract](docs/reference.md#the-contract) gives the schema, the failure message and the exceptions.

Your agent needs the path of the binary: `~/Library/Application Support/ai.nuanu.immunity.core/bin/immunity` once `on` has installed the service, or `target/release/immunity` before that.

The repository has a skill for agents, [`skill/immunity-core/SKILL.md`](skill/immunity-core/SKILL.md). It tells an agent how to look into a finding without changing anything, and to answer a finding for you only after you have agreed. For Claude Code, copy the folder `skill/immunity-core` to `~/.claude/skills/`. Every command is in [the reference](docs/reference.md#commands).

## Where rules and data come from

Detection rules come from SigmaHQ and from Elastic's detection and behaviour rules translated into Sigma, with techniques from MITRE ATT&CK, all compiled into the program. Vulnerability data from OSV and CISA KEV is the only thing Immunity Core downloads, with the same requests for every user. [Threats](docs/threats.md#where-rules-and-data-come-from) gives each source's commit and licence.

## Status

Immunity Core is in beta. It runs every day on the Macs of the team that builds it, on Apple Silicon with macOS, the only platform it is built and tested on.

## Read on

- [How it works](docs/how-it-works.md): the parts, facts and coverage, findings, answers and verdicts, and what is taken from the industry.
- [Reference](docs/reference.md): every command and the contract, the files Immunity Core keeps, updating and removing, the limits of this version.
- [Readers and watched places](docs/readers.md): what on the Mac is read and watched, when, and what is left out.
- [Threats](docs/threats.md): vulnerability data and indicators, how they are matched and answered, the network requests, and where rules and data come from.
- [The collector](docs/event-level.md): installing it, what it records, its log, and the published rules it lets Immunity Core evaluate.
- [Writing a rule](docs/rules.md): when Immunity Core has a Sigma rule of its own, where it goes, its two samples and the fields it can read.
- [Attack simulations](docs/atomic.md): how much of Atomic Red Team's tests for macOS Immunity Core notices, run by run.
- [Changelog](CHANGELOG.md): what changed, by the day it reached `main`.
- [The contract](contract/README.md): the Rust types a program that runs Immunity Core reads and writes.

## Contributing, security and licence

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to build, test and propose a change. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in a public issue.

Questions about installing or using Immunity, and reports of noisy or false alerts, go to the [Nuanu AI Lab community on Discord](https://discord.gg/rg8PnmVbba).

Immunity Core is under the [MIT licence](LICENSE), copyright Nuanu AI Lab. Rules and data taken from others keep their own licences, given in the NOTICE file beside them.
