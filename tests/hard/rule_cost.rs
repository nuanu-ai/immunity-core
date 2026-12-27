//! Case `rule_cost` of the hard-conditions stand, built only with the feature `rule-profile`
//! (`sigma::profile`).
//!
//! Question: what does judging a program start cost, rule by rule: which rules are asked, how
//! often, for how long, and how much of the time goes to choosing them?
//!
//! A log of invented program starts is written first: the commands of `STARTS` in turn, and one
//! start in `MATCH_EVERY` that the shipped rule "Binary Padding - MacOS" matches. A watcher
//! started with `IMMUNITY_RULE_PROFILE` naming a file then reads the log to its end, and the
//! profile it wrote is the result: a row for each rule or step that was asked, and one for the
//! whole. Nothing is read from this Mac.
//!
//! Judged: the watcher reads the log to its end and the profile counts every line of it. The
//! times are a measure and are held to no limit. The profile's own clock reads are in them, so
//! they compare rules with each other; how fast a watcher reads is `event_storm`'s figure, taken
//! without a profile. The starts are few invented commands, so which rules are asked here says
//! little about a Mac in use, except for a rule marked `always`: nothing in an event can leave
//! it out, and it is asked of every event of its kind anywhere.

use crate::env::{FeedInputs, StandMac, StandWatcher, exec_line, matching_exec_line, now_secs};
use crate::measure::{Figures, mode_name, param};
use crate::{common, read_to};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::time::{Duration, Instant};

const PROFILE: &str = "IMMUNITY_RULE_PROFILE";

/// One start in this many is the one a shipped rule matches.
const MATCH_EVERY: u64 = 200;

/// Invented program starts of a developer's day: the parent, the program and its arguments.
const STARTS: [(&str, &str, &str); 16] = [
    ("/bin/zsh", "/usr/bin/git", r#""git","status","--short""#),
    ("/bin/zsh", "/bin/ls", r#""ls","-la""#),
    ("/bin/zsh", "/usr/bin/grep", r#""grep","-rn","todo","src""#),
    (
        "/usr/bin/make",
        "/usr/bin/cc",
        r#""cc","-O2","-c","main.c""#,
    ),
    (
        "/bin/zsh",
        "/usr/bin/python3",
        r#""python3","-m","pytest","-q""#,
    ),
    (
        "/bin/zsh",
        "/usr/bin/curl",
        r#""curl","-fsSL","https://example.com/health""#,
    ),
    ("/bin/sh", "/usr/sbin/sysctl", r#""sysctl","-n","hw.ncpu""#),
    (
        "/bin/sh",
        "/usr/bin/sw_vers",
        r#""sw_vers","-productVersion""#,
    ),
    ("/bin/zsh", "/usr/bin/find", r#""find",".","-name","*.rs""#),
    (
        "/bin/zsh",
        "/usr/bin/ssh",
        r#""ssh","build.example.com","uptime""#,
    ),
    (
        "/bin/bash",
        "/usr/bin/osascript",
        r#""osascript","-e","return 1""#,
    ),
    (
        "/bin/zsh",
        "/opt/homebrew/bin/node",
        r#""node","server.js""#,
    ),
    ("/bin/zsh", "/usr/bin/tmutil", r#""tmutil","listbackups""#),
    (
        "/bin/zsh",
        "/usr/bin/dscl",
        r#""dscl",".","-list","/Users""#,
    ),
    (
        "/bin/zsh",
        "/usr/bin/security",
        r#""security","find-certificate","-a""#,
    ),
    (
        "/usr/sbin/cron",
        "/bin/sh",
        r#""sh","-c","/usr/local/bin/backup.sh""#,
    ),
];

fn line(seq: u64, time_iso: &str) -> String {
    let pid = 5000 + seq % 1000;
    if seq.is_multiple_of(MATCH_EVERY) {
        return matching_exec_line(seq, time_iso, pid, 1, 1);
    }
    let (parent, program, arguments) = STARTS[(seq % STARTS.len() as u64) as usize];
    exec_line(seq, time_iso, pid, (1, 1), parent, program, arguments)
}

#[test]
#[ignore]
fn rule_cost() {
    let lines = param("IMMUNITY_STAND_RULE_COST_LINES", 200_000, 5_000);
    let case_t0 = Instant::now();
    let mac = StandMac::new("stand-rule-cost");
    mac.install_event_level();
    let log_path = mac.log_dir().join("exec-20261207T00.jsonl");
    File::create(&log_path).unwrap();
    mac.run_ok(&FeedInputs::default());

    let time_iso = common::utc_iso(now_secs());
    let mut log = BufWriter::new(fs::OpenOptions::new().append(true).open(&log_path).unwrap());
    let mut bytes = 0u64;
    for seq in 1..=lines {
        let text = line(seq, &time_iso);
        log.write_all(text.as_bytes()).unwrap();
        bytes += text.len() as u64;
    }
    log.flush().unwrap();

    let profile = mac.scratch.join("rule-profile.json");
    let mut cmd = mac.watch_cmd(&mac.store(), &mac.sys(), 1, false);
    cmd.env(PROFILE, &profile);
    let read_t0 = Instant::now();
    let mut watcher = StandWatcher::start(cmd);
    watcher.wait_ready(&mac.store_dir(), Duration::from_secs(120));
    let read = read_to(&mac.store(), bytes);
    let read_ms = read_t0.elapsed().as_millis() as u64;
    // The profile is written when an event is judged a second or more after it was last
    // written: one more start, after that second, makes it hold every line before it.
    std::thread::sleep(Duration::from_millis(1200));
    let last = line(lines + 1, &time_iso);
    log.write_all(last.as_bytes()).unwrap();
    log.flush().unwrap();
    let read_last = read_to(&mac.store(), bytes + last.len() as u64);
    let _ = watcher.stop(Duration::from_secs(15));

    let told: Value = fs::read(&profile)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(Value::Null);
    let passes = told["passes"].as_u64().unwrap_or(0);
    let mut rules: Vec<&Value> = told["rules"].as_array().into_iter().flatten().collect();
    rules.sort_by_key(|r| std::cmp::Reverse(r["ns"].as_u64().unwrap_or(0)));
    let count = |key: &str| {
        rules
            .iter()
            .map(|r| r[key].as_u64().unwrap_or(0))
            .sum::<u64>()
    };
    let (asked, matched, answer_ns) = (count("asked"), count("matched"), count("ns"));

    let mut figs = Figures::create("rule_cost");
    for r in &rules {
        let (n, ns) = (
            r["asked"].as_u64().unwrap_or(0),
            r["ns"].as_u64().unwrap_or(0),
        );
        figs.write(&json!({
            "case": "rule_cost",
            "kind": "rule",
            "item": r["rule"].as_str().or(r["file"].as_str()),
            "mode": mode_name(),
            "rule": r["rule"],
            "file": r["file"],
            "step": r["step"],
            "always": r["always"],
            "asked": n,
            "matched": r["matched"],
            "ns": ns,
            "ns_each": ns.checked_div(n),
        }));
    }
    let always = rules.iter().filter(|r| r["always"] == true).count();
    figs.write(&json!({
        "case": "rule_cost",
        "kind": "summary",
        "item": "every rule asked",
        "mode": mode_name(),
        "wall_ms": case_t0.elapsed().as_millis() as u64,
        "read_ms": read_ms,
        "lines": lines,
        "distinct_starts": STARTS.len() + 1,
        "passes": passes,
        "rules_asked": rules.len(),
        "rules_always_asked": always,
        "asked": asked,
        "matched": matched,
        "choose_ns": told["choose_ns"],
        "build_ns": told["build_ns"],
        "answer_ns": answer_ns,
        "note": format!(
            "{} rules asked, {always} of every start; {} answers per start",
            rules.len(),
            asked.checked_div(passes).unwrap_or(0)
        ),
    }));

    assert!(
        read && read_last,
        "the watcher did not read the log to its end"
    );
    assert!(
        passes >= lines,
        "the profile counts {passes} of {lines} lines"
    );
    assert!(
        matched >= lines / MATCH_EVERY,
        "of {} matching starts written, the profile counts {matched} matches",
        lines / MATCH_EVERY
    );
}
