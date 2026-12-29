//! Tests for recognising the collector's own launch daemons and for what `immunity status`
//! reports when one, two or all three of them are removed.

use super::*;
use crate::contract::v1::{CollectorState, Course, Headline, NotWatchingReason, ThisMacState};
use crate::unit::Unit;
use crate::watched::{Content, Entry};
use std::path::PathBuf;
use std::sync::Arc;

fn entry(path: &str, bytes: &[u8]) -> Entry {
    Entry {
        unit: Unit::whole(path),
        watched_as: crate::watched::AUTOSTART,
        content: Content::Hash(format!("sha256:{}", crate::sha256::hex(bytes))),
        link: None,
        executable: None,
        bytes: Some(Arc::from(bytes)),
    }
}

fn daemon_path(rel: &str) -> String {
    format!("/{rel}")
}

fn replace_args(template: &[u8], args_xml: &str) -> Vec<u8> {
    let text = std::str::from_utf8(template).unwrap();
    let start = text.find("<array>").unwrap();
    let end = text.find("</array>").unwrap() + "</array>".len();
    format!("{}{args_xml}{}", &text[..start], &text[end..]).into_bytes()
}

fn string_array(items: &[&str]) -> String {
    let inner: String = items
        .iter()
        .map(|s| format!("<string>{s}</string>"))
        .collect();
    format!("<array>{inner}</array>")
}

#[test]
fn own_collector_daemons_match_exact_installed_content_for_all_three_files_and_valid_variations() {
    // event-filter: shipped XML, reordered keys with comments, and binary form.
    let filter_path = daemon_path(FILTER_PLIST);
    assert!(own_collector_daemon(&entry(&filter_path, FILTER_TEMPLATE)));
    let filter_bin = crate::plist::binary_of(FILTER_TEMPLATE);
    assert!(own_collector_daemon(&entry(&filter_path, &filter_bin)));
    let filter_reordered = std::str::from_utf8(FILTER_TEMPLATE)
        .unwrap()
        .replace(
            "<key>ThrottleInterval</key>\n\t<integer>10</integer>\n\t<key>Umask</key>\n\t<integer>63</integer>",
            "<key>Umask</key><integer>63</integer><key>ThrottleInterval</key><integer>10</integer>",
        );
    assert!(own_collector_daemon(&entry(
        &filter_path,
        filter_reordered.as_bytes()
    )));

    // eslogger: shipped copy, binary form, and all four subsets choose_events can write.
    let eslogger_path = daemon_path(PLIST);
    assert!(own_collector_daemon(&entry(
        &eslogger_path,
        ESLOGGER_TEMPLATE
    )));
    assert!(own_collector_daemon(&entry(
        &eslogger_path,
        &crate::plist::binary_of(ESLOGGER_TEMPLATE)
    )));
    for args in [
        &["/usr/bin/eslogger", "exec", "create", "rename"][..],
        &[
            "/usr/bin/eslogger",
            "exec",
            "create",
            "rename",
            "deleteextattr",
        ][..],
        &[
            "/usr/bin/eslogger",
            "exec",
            "create",
            "rename",
            "gatekeeper_user_override",
        ][..],
        &[
            "/usr/bin/eslogger",
            "exec",
            "create",
            "rename",
            "deleteextattr",
            "gatekeeper_user_override",
        ][..],
    ] {
        let xml = replace_args(ESLOGGER_TEMPLATE, &string_array(args));
        assert!(
            own_collector_daemon(&entry(&eslogger_path, &xml)),
            "{args:?}"
        );
        let bin = crate::plist::binary_of(&xml);
        assert!(
            own_collector_daemon(&entry(&eslogger_path, &bin)),
            "{args:?}"
        );
    }

    // event-tidy: shipped copy, binary form, 1 GiB minimum, kept non-whole GiB, and exact ceiling.
    let tidy_path = daemon_path(TIDY_PLIST);
    assert!(own_collector_daemon(&entry(&tidy_path, TIDY_TEMPLATE)));
    assert!(own_collector_daemon(&entry(
        &tidy_path,
        &crate::plist::binary_of(TIDY_TEMPLATE)
    )));
    let shipped = program_arguments(TIDY_TEMPLATE).unwrap();
    for cap in ["1073741824", "1500000000", "3221225472", "1125899906842624"] {
        let xml = replace_args(
            TIDY_TEMPLATE,
            &string_array(&[&shipped[0], &shipped[1], &shipped[2], cap]),
        );
        assert!(own_collector_daemon(&entry(&tidy_path, &xml)), "{cap}");
        let bin = crate::plist::binary_of(&xml);
        assert!(own_collector_daemon(&entry(&tidy_path, &bin)), "{cap}");
    }

    // event-switch: shipped XML, binary form, and reordered keys.
    let switch_path = daemon_path(SWITCH_PLIST);
    assert!(own_collector_daemon(&entry(&switch_path, SWITCH_TEMPLATE)));
    assert!(own_collector_daemon(&entry(
        &switch_path,
        &crate::plist::binary_of(SWITCH_TEMPLATE)
    )));
    let switch_reordered = std::str::from_utf8(SWITCH_TEMPLATE)
        .unwrap()
        .replace(
            "<key>StandardErrorPath</key>\n\t<string>/Library/Application Support/ai.nuanu.immunity.core/event-level/log/scripts.err</string>\n\t<key>Umask</key>\n\t<integer>63</integer>",
            "<key>Umask</key><integer>63</integer><key>StandardErrorPath</key><string>/Library/Application Support/ai.nuanu.immunity.core/event-level/log/scripts.err</string>",
        );
    assert!(own_collector_daemon(&entry(
        &switch_path,
        switch_reordered.as_bytes()
    )));
}

#[test]
fn own_collector_daemons_reject_any_single_defect_across_all_three_files() {
    let filter_path = daemon_path(FILTER_PLIST);
    let filter_text = std::str::from_utf8(FILTER_TEMPLATE).unwrap();
    for bad in [
        // Extra key.
        filter_text
            .replace("</dict>", "<key>WatchPaths</key><array/></dict>")
            .into_bytes(),
        // Missing key.
        filter_text
            .replace("<key>Umask</key>\n\t<integer>63</integer>", "")
            .into_bytes(),
        // Changed program.
        filter_text
            .replace("immunity-event-filter", "other-program")
            .into_bytes(),
        // Extra argument.
        filter_text
            .replace("</array>", "<string>--extra</string></array>")
            .into_bytes(),
        // Different value type (integer instead of bool).
        filter_text
            .replace("<true/>", "<integer>1</integer>")
            .into_bytes(),
        // Unparsable bytes and non-dictionary root.
        b"not a plist".to_vec(),
        b"<plist version=\"1.0\"><array/></plist>".to_vec(),
    ] {
        assert!(!own_collector_daemon(&entry(&filter_path, &bad)));
    }

    let eslogger_path = daemon_path(PLIST);
    let eslogger_text = std::str::from_utf8(ESLOGGER_TEMPLATE).unwrap();
    let eslogger_cases: Vec<Vec<u8>> = vec![
        // Extra key.
        eslogger_text
            .replace("</dict>", "<key>RunAtLoad</key><true/></dict>")
            .into_bytes(),
        // Missing key.
        eslogger_text
            .replace("<key>Umask</key>\n\t<integer>63</integer>", "")
            .into_bytes(),
        // Missing ProgramArguments.
        replace_args(ESLOGGER_TEMPLATE, "")
            .into_iter()
            .collect::<Vec<u8>>(),
        // ProgramArguments not an array.
        replace_args(ESLOGGER_TEMPLATE, "<string>/usr/bin/eslogger</string>"),
        // Non-string element in ProgramArguments.
        replace_args(
            ESLOGGER_TEMPLATE,
            "<array><string>/usr/bin/eslogger</string><string>exec</string><string>create</string><string>rename</string><integer>1</integer></array>",
        ),
        // Changed program.
        replace_args(
            ESLOGGER_TEMPLATE,
            &string_array(&["/tmp/eslogger", "exec", "create", "rename"]),
        ),
        // Missing required kind.
        replace_args(
            ESLOGGER_TEMPLATE,
            &string_array(&["/usr/bin/eslogger", "exec", "create"]),
        ),
        // Required kinds out of order.
        replace_args(
            ESLOGGER_TEMPLATE,
            &string_array(&["/usr/bin/eslogger", "create", "exec", "rename"]),
        ),
        // Kind not on the script's list.
        replace_args(
            ESLOGGER_TEMPLATE,
            &string_array(&["/usr/bin/eslogger", "exec", "create", "rename", "unlink"]),
        ),
        // Extra non-kind argument.
        replace_args(
            ESLOGGER_TEMPLATE,
            &string_array(&["/usr/bin/eslogger", "exec", "create", "rename", "--format"]),
        ),
        // Duplicate optional kind.
        replace_args(
            ESLOGGER_TEMPLATE,
            &string_array(&[
                "/usr/bin/eslogger",
                "exec",
                "create",
                "rename",
                "deleteextattr",
                "deleteextattr",
            ]),
        ),
        // Optional kinds out of order.
        replace_args(
            ESLOGGER_TEMPLATE,
            &string_array(&[
                "/usr/bin/eslogger",
                "exec",
                "create",
                "rename",
                "gatekeeper_user_override",
                "deleteextattr",
            ]),
        ),
        // Unparsable bytes.
        b"not a plist".to_vec(),
    ];
    for bad in eslogger_cases {
        assert!(!own_collector_daemon(&entry(&eslogger_path, &bad)));
    }
    // Explicitly remove ProgramArguments key + array cleanly.
    let no_args = {
        let start = eslogger_text.find("<key>ProgramArguments</key>").unwrap();
        let end = eslogger_text.find("</array>").unwrap() + "</array>".len();
        format!("{}{}", &eslogger_text[..start], &eslogger_text[end..])
    };
    assert!(!own_collector_daemon(&entry(
        &eslogger_path,
        no_args.as_bytes()
    )));

    let tidy_path = daemon_path(TIDY_PLIST);
    let tidy_text = std::str::from_utf8(TIDY_TEMPLATE).unwrap();
    let shipped = program_arguments(TIDY_TEMPLATE).unwrap();
    let tidy_cases: Vec<Vec<u8>> = vec![
        // Extra key.
        tidy_text
            .replace("</dict>", "<key>KeepAlive</key><true/></dict>")
            .into_bytes(),
        // Missing key.
        tidy_text
            .replace("<key>StartInterval</key>\n\t<integer>60</integer>", "")
            .into_bytes(),
        // Changed program (arg 0).
        replace_args(
            TIDY_TEMPLATE,
            &string_array(&["/bin/sh", &shipped[1], &shipped[2], &shipped[3]]),
        ),
        // Changed script (arg 1).
        replace_args(
            TIDY_TEMPLATE,
            &string_array(&[&shipped[0], "/tmp/evil.sh", &shipped[2], &shipped[3]]),
        ),
        // Changed log folder (arg 2).
        replace_args(
            TIDY_TEMPLATE,
            &string_array(&[&shipped[0], &shipped[1], "/tmp/log", &shipped[3]]),
        ),
        // Extra 5th argument.
        replace_args(
            TIDY_TEMPLATE,
            &string_array(&[&shipped[0], &shipped[1], &shipped[2], &shipped[3], "extra"]),
        ),
        // Missing 4th argument.
        replace_args(
            TIDY_TEMPLATE,
            &string_array(&[&shipped[0], &shipped[1], &shipped[2]]),
        ),
        // Integer cap instead of string cap.
        replace_args(
            TIDY_TEMPLATE,
            &format!(
                "<array><string>{}</string><string>{}</string><string>{}</string><integer>2147483648</integer></array>",
                shipped[0], shipped[1], shipped[2]
            ),
        ),
        // Cap below 1 GiB.
        replace_args(
            TIDY_TEMPLATE,
            &string_array(&[&shipped[0], &shipped[1], &shipped[2], "1073741823"]),
        ),
        // Cap above install's ceiling (CEILING_GIB * GIB + 1).
        replace_args(
            TIDY_TEMPLATE,
            &string_array(&[&shipped[0], &shipped[1], &shipped[2], "1125899906842625"]),
        ),
        // Leading zero cap.
        replace_args(
            TIDY_TEMPLATE,
            &string_array(&[&shipped[0], &shipped[1], &shipped[2], "02147483648"]),
        ),
        // Signed cap.
        replace_args(
            TIDY_TEMPLATE,
            &string_array(&[&shipped[0], &shipped[1], &shipped[2], "+2147483648"]),
        ),
        // Unparsable bytes.
        b"not a plist".to_vec(),
    ];
    for bad in tidy_cases {
        assert!(!own_collector_daemon(&entry(&tidy_path, &bad)));
    }

    let switch_path = daemon_path(SWITCH_PLIST);
    let switch_text = std::str::from_utf8(SWITCH_TEMPLATE).unwrap();
    for bad in [
        // Extra key.
        switch_text
            .replace(
                "</dict>\n</plist>",
                "<key>RunAtLoad</key><true/></dict>\n</plist>",
            )
            .into_bytes(),
        // Missing key.
        switch_text
            .replace("<key>Umask</key>\n\t<integer>63</integer>", "")
            .into_bytes(),
        // Changed SockPathMode.
        switch_text
            .replace("<integer>438</integer>", "<integer>384</integer>")
            .into_bytes(),
        // Changed SockPathName.
        switch_text
            .replace("switch/sock", "switch/other")
            .into_bytes(),
        // Changed inetdCompatibility Wait to true.
        switch_text.replace("<false/>", "<true/>").into_bytes(),
        // Changed program.
        switch_text
            .replace("immunity-event-switch", "other-switch")
            .into_bytes(),
        // Unparsable bytes.
        b"not a plist".to_vec(),
    ] {
        assert!(!own_collector_daemon(&entry(&switch_path, &bad)));
    }
}

#[test]
fn own_collector_daemons_reject_other_paths_links_parts_and_non_regular_files() {
    // Same names in ~/Library/LaunchAgents and /Library/LaunchAgents are never quieted.
    for (name, bytes) in [
        ("ai.nuanu.immunity.core.eslogger.plist", ESLOGGER_TEMPLATE),
        ("ai.nuanu.immunity.core.event-filter.plist", FILTER_TEMPLATE),
        ("ai.nuanu.immunity.core.event-tidy.plist", TIDY_TEMPLATE),
        ("ai.nuanu.immunity.core.event-switch.plist", SWITCH_TEMPLATE),
    ] {
        assert!(!own_collector_daemon(&entry(
            &format!("Library/LaunchAgents/{name}"),
            bytes
        )));
        assert!(!own_collector_daemon(&entry(
            &format!("/Library/LaunchAgents/{name}"),
            bytes
        )));
    }
    // Another daemon in /Library/LaunchDaemons with valid plist content is never quieted.
    assert!(!own_collector_daemon(&entry(
        "/Library/LaunchDaemons/org.example.other.plist",
        FILTER_TEMPLATE
    )));

    let filter_path = daemon_path(FILTER_PLIST);
    // Symbolic link, even pointing to exact content.
    let mut linked = entry(&filter_path, FILTER_TEMPLATE);
    linked.link = Some("/tmp/copy.plist".to_string());
    assert!(!own_collector_daemon(&linked));

    // Not a regular file's hash (e.g. Value or Special).
    let mut non_hash = entry(&filter_path, FILTER_TEMPLATE);
    non_hash.content = Content::Special("fifo");
    assert!(!own_collector_daemon(&non_hash));

    // Missing kept bytes (e.g. file over targets::KEPT or unreadable).
    let mut no_bytes = entry(&filter_path, FILTER_TEMPLATE);
    no_bytes.bytes = None;
    assert!(!own_collector_daemon(&no_bytes));

    // Part unit rather than whole file.
    let mut part = entry(&filter_path, FILTER_TEMPLATE);
    part.unit = Unit::part(&filter_path, "/Label");
    assert!(!own_collector_daemon(&part));
}

/// The three launch daemons of the collector, with bytes as installed.
const DAEMONS: [(&str, &[u8]); 3] = [
    (PLIST, ESLOGGER_TEMPLATE),
    (FILTER_PLIST, FILTER_TEMPLATE),
    (TIDY_PLIST, TIDY_TEMPLATE),
];

/// A Mac with a fresh full check, a live watcher and a running collector with all three launch
/// daemons, read once: its status is calm with the level running.
struct Mac {
    dir: crate::common::Scratch,
    root: PathBuf,
    conn: Connection,
    watcher: Option<std::fs::File>,
    now: i64,
}

impl Mac {
    fn running(tag: &str) -> Mac {
        let mac = MAC;
        let now = crate::figures::now_secs();
        let dir = crate::common::Scratch::new(tag);
        let root = dir.join("sys");
        let log = root.join(LOG);
        let daemons = root.join("Library/LaunchDaemons");
        std::fs::create_dir_all(&log).unwrap();
        std::fs::create_dir_all(&daemons).unwrap();
        for (rel, bytes) in DAEMONS {
            std::fs::write(root.join(rel), bytes).unwrap();
        }
        std::fs::write(
            root.join(COLLECTS),
            br#"["/usr/bin/eslogger","exec","create","rename","deleteextattr","gatekeeper_user_override","btm_launch_item_add","openssh_login"]"#,
        )
        .unwrap();
        // A recent exec event so the collector reads as running.
        let line = r#"{"schema_version":1,"version":10,"seq_num":1,"time":"2026-10-04T00:00:01Z","event":{"exec":{"target":{"executable":{"path":"/usr/bin/true"},"audit_token":{"pid":100,"pidversion":1,"euid":501,"ruid":501,"egid":20,"rgid":20},"start_time":"2026-10-04T00:00:01Z","ppid":1,"codesigning_flags":0,"signing_id":"com.apple.true","is_platform_binary":true},"args":["/usr/bin/true"],"script":null}}}"#;
        std::fs::write(
            log.join("exec-20261004T000000-20261004T000000.jsonl"),
            format!("{line}\n"),
        )
        .unwrap();

        let store_path = dir.join("store.db");
        let mut conn = crate::store::open_or_make(&store_path).unwrap();
        {
            let tx = conn.transaction().unwrap();
            crate::store::put_entity(&tx, mac).unwrap();
            crate::store::journal_note(&tx, now - 10, "run-1", "run_started", "").unwrap();
            // Fresh full coverage of watched places and a finished full check.
            crate::store::put_coverage(
                &tx,
                &crate::store::Reading {
                    reader: crate::watched::READER,
                    scope: mac,
                    kind: crate::watched::AUTOSTART_KIND,
                    run_id: "run-1",
                    at: now - 5,
                    observed_at: now - 5,
                },
                "full",
                None,
                &crate::store::Gap::default(),
            )
            .unwrap();
            // Fresh vulnerability feeds so only the event level affects status conditions.
            let iso = crate::figures::iso(now - 5);
            for feed in crate::vulnerabilities::matched_feeds() {
                tx.execute(
                    "INSERT INTO feed_reading (source, at, outcome, run_id)
                     VALUES (?1, ?2, 'read', 'run-1')",
                    params![feed.source, now - 5],
                )
                .unwrap();
                tx.execute(
                    "INSERT INTO advisory (source, id, modified, kind, cvss, aliases, cwe_ids,
                                           first_run, first_seen_at, written_run, written_at)
                     VALUES (?1, 'INVENTED-0001', ?2, 'vulnerability', '[]', '[]', '[]',
                             'run-1', ?3, 'run-1', ?3)",
                    params![feed.source, iso, now - 5],
                )
                .unwrap();
            }
            read(&tx, "run-1", mac, &root, now - 5, tidy_job(&root), None).unwrap();
            // Mark the evaluator current so the live watcher's evaluator is not behind.
            tx.execute(
                "UPDATE event_level SET evaluator = 1, evaluator_at_end = 1, evaluator_at = ?1",
                [now - 5],
            )
            .unwrap();
            crate::store::journal_note(&tx, now - 5, "run-1", "run_finished", "").unwrap();
            tx.commit().unwrap();
        }

        // A live watcher heartbeat so watcher_off is not a condition.
        use std::os::unix::fs::FileExt;
        let lock = crate::store::lock_watch(&dir).unwrap().unwrap();
        let lock_body = format!("{}\nheartbeat 1 {}\nready\n", now - 5, root.display());
        lock.write_all_at(lock_body.as_bytes(), 0).unwrap();
        let m = Mac {
            dir,
            root,
            conn,
            watcher: Some(lock),
            now,
        };
        let before = m.status();
        assert_eq!(
            before.event_level.as_ref().unwrap().state,
            CollectorState::Running as i32
        );
        assert!(before.conditions.is_empty(), "{:?}", before.conditions);
        assert_eq!(before.headline, Headline::Calm as i32);
        m
    }

    /// Removes the daemons in `mask`: bit 0 eslogger's, bit 1 the filter's, bit 2 the cleanup
    /// job's.
    fn remove(&self, mask: u8) {
        for (bit, (rel, _)) in DAEMONS.iter().enumerate() {
            if mask & (1 << bit) != 0 {
                std::fs::remove_file(self.root.join(rel)).unwrap();
            }
        }
    }

    /// The watcher's next reading of the level.
    fn read(&mut self) {
        let tx = self.conn.transaction().unwrap();
        read(
            &tx,
            "run-2",
            MAC,
            &self.root,
            self.now,
            tidy_job(&self.root),
            None,
        )
        .unwrap();
        tx.commit().unwrap();
    }

    /// The status, as `immunity status` gives it over this Mac's root.
    fn status(&self) -> crate::contract::v1::Status {
        let st = crate::status::state(&self.conn, &self.dir, &self.root, self.now).unwrap();
        let store = self.dir.join("store.db");
        crate::status::message(Some(&self.conn), Some(&st), false, &store, self.now).unwrap()
    }
}

const MAC: &str = "machine:example-mac";

#[test]
fn collector_status_when_its_daemons_are_removed_follows_both_recording_lists() {
    // With the next reading: while both recording lists remain, the level runs, with no cap
    // known once the cleanup job's list is gone. One recording list without the other is a
    // failed reading that says the recording is partway, never running or paused. Both gone is
    // paused while the cleanup job's list stays and not installed once it goes too: a limit,
    // not a fault, and calm.
    for (mask, state) in [
        (0b100, CollectorState::Running),
        (0b001, CollectorState::Failed),
        (0b010, CollectorState::Failed),
        (0b011, CollectorState::Paused),
        (0b111, CollectorState::NotInstalled),
    ] {
        let mut mac = Mac::running(&format!("own-daemons-rm-{mask}"));
        mac.remove(mask);
        mac.read();
        let msg = mac.status();
        let level = msg.event_level.as_ref().unwrap();
        assert_eq!(level.state, state as i32, "mask {mask}");
        match state {
            CollectorState::Failed => {
                assert_eq!(
                    level.reason_text.as_deref(),
                    Some(crate::event_log::files::PARTWAY),
                    "mask {mask}"
                );
                continue;
            }
            CollectorState::Running => {
                assert_eq!(level.log_cap_bytes, None, "mask {mask}");
                assert_eq!(level.log_cap_reason_text.as_deref(), Some(NO_TIDY));
            }
            _ => assert!(
                msg.not_covered
                    .iter()
                    .any(|u| u.id == crate::covered::EVENTS_OFF.id && !u.fault),
                "mask {mask}: {:?}",
                msg.not_covered
            ),
        }
        assert!(
            msg.conditions.is_empty(),
            "mask {mask}: {:?}",
            msg.conditions
        );
        assert_eq!(msg.headline, Headline::Calm as i32, "mask {mask}");
    }
}

#[test]
fn a_status_after_off_with_no_watcher_and_no_reading_says_paused() {
    // `immunity off` stops the watcher, then takes both recording lists away. The status that
    // follows, with no watcher and no reading since, says paused from its own look at the
    // collector's files, as a reading that concluded it would have said it.
    let mut mac = Mac::running("own-daemons-off");
    drop(mac.watcher.take());
    mac.remove(0b011);
    let looked = mac.status();
    mac.read();
    let read = mac.status();
    let level = |m: &crate::contract::v1::Status| {
        let mut l = m.event_level.clone().unwrap();
        l.read_at = 0;
        l
    };
    assert_eq!(
        looked.event_level.as_ref().unwrap().state,
        CollectorState::Paused as i32
    );
    assert_eq!(level(&looked), level(&read));
}

#[test]
fn a_level_stored_paused_over_a_collector_installed_again_is_served_as_not_yet_read() {
    // The store holds a reading of the paused collector; its lists are back, as after
    // `immunity on`, and no reading of the collector installed again exists yet.
    let mut mac = Mac::running("own-daemons-on");
    mac.remove(0b011);
    mac.read();
    for (rel, bytes) in &DAEMONS[..2] {
        std::fs::write(mac.root.join(rel), bytes).unwrap();
    }
    assert_eq!(mac.status().event_level, None);

    let said = mac.root.join(LOG).join(ESLOGGER_SAID);
    std::fs::write(&said, crate::events::NOT_PERMITTED).unwrap();
    let event = mac
        .root
        .join(LOG)
        .join("exec-20261004T000000-20261004T000000.jsonl");
    at(&event, mac.now - 1);
    at(&said, mac.now);
    let msg = mac.status();
    assert_eq!(
        msg.event_level.as_ref().unwrap().state(),
        CollectorState::Refused
    );
    assert_eq!(
        msg.this_mac.as_ref().unwrap().state(),
        ThisMacState::WatchedInPart
    );
    assert_ne!(msg.headline(), Headline::Calm);
}

#[test]
fn a_look_that_failed_serves_failed_and_this_mac_watched_in_part() {
    // The store's latest reading says the collector runs; one recording list is gone since, with
    // no reading after it and no watcher to record one. The look that cannot read the collector
    // serves the level failed with its reason, never the stored running.
    let mut mac = Mac::running("own-daemons-look-failed");
    drop(mac.watcher.take());
    mac.remove(0b001);
    let msg = mac.status();
    let level = msg.event_level.as_ref().unwrap();
    assert_eq!(level.state, CollectorState::Failed as i32);
    assert_eq!(
        level.reason_text.as_deref(),
        Some(crate::event_log::files::PARTWAY)
    );
    assert_eq!(
        msg.this_mac.unwrap().state,
        ThisMacState::WatchedInPart as i32
    );
    assert!(
        msg.not_covered
            .iter()
            .any(|item| item.id == crate::covered::READING_FAILED.id && item.fault)
    );
}

#[test]
fn a_look_that_loses_the_record_of_file_events_withdraws_their_rules_and_calm() {
    use crate::covered::FILES_NOT_COLLECTED;
    use crate::event_log::files::{NOT_A_LIST, UNREAD_RECORD, missing_kind_why};

    let mut mac = Mac::running("own-daemons-collects-lost");
    let before = mac.status();
    let read_at = before.event_level.unwrap().read_at;
    assert!(before.rules.unwrap().watching_file_rules.unwrap() > 0);
    mac.now += 1;
    let collects = mac.root.join(COLLECTS);
    let check = |reason| {
        let msg = mac.status();
        let level = msg.event_level.unwrap();
        assert_eq!(level.state, CollectorState::Running as i32);
        assert_eq!(level.read_at, read_at);
        let files = level.file_events.unwrap();
        assert!(!files.collected, "{reason}");
        assert_eq!(files.not_collected_reason.as_deref(), Some(reason));
        assert!(files.kinds.is_empty());
        assert_eq!(files.kinds_not_collected.len(), CONNECTION_AT);
        assert_eq!(files.kinds_not_collected[0].reason, reason);
        let rules = msg.rules.unwrap();
        assert_eq!(rules.watching_file_rules, Some(0));
        assert_eq!(rules.file_events_collected, Some(false));
        assert!(
            rules
                .not_watching
                .iter()
                .any(|rule| { rule.reason == NotWatchingReason::FileEventsNotCollected as i32 })
        );
        assert_eq!(msg.headline, Headline::InPart as i32);
        assert!(msg.not_covered.iter().any(|item| {
            item.id == FILES_NOT_COLLECTED.id && item.fault && item.since_at == Some(mac.now)
        }));
    };
    at(&collects, mac.now - 60);
    check(crate::event_log::files::REPLACED);
    std::fs::remove_file(&collects).unwrap();
    check(missing_kind_why(0));
    std::fs::write(&collects, "{}").unwrap();
    check(NOT_A_LIST);
    std::fs::remove_file(&collects).unwrap();
    std::fs::create_dir(&collects).unwrap();
    check(UNREAD_RECORD);
}

#[test]
fn a_look_can_withdraw_a_file_event_kind_and_a_reading_can_restore_it() {
    use crate::covered::FILE_KINDS_NOT_COLLECTED;
    use crate::event_log::files::KIND_NOT_COLLECTED;

    let mut mac = Mac::running("own-daemons-collects-kind");
    let collects = mac.root.join(COLLECTS);
    let full = std::fs::read(&collects).unwrap();
    let before = mac.status();
    std::fs::write(
        &collects,
        br#"["exec","create","rename","deleteextattr","btm_launch_item_add","openssh_login"]"#,
    )
    .unwrap();
    let msg = mac.status();
    let files = msg.event_level.unwrap().file_events.unwrap();
    assert!(files.collected);
    assert_eq!(
        files.kinds,
        [
            "create",
            "rename",
            "deleteextattr",
            "btm_launch_item_add",
            "openssh_login"
        ]
    );
    assert_eq!(files.kinds_not_collected.len(), 1);
    assert_eq!(
        files.kinds_not_collected[0].kind,
        "gatekeeper_user_override"
    );
    assert_eq!(files.kinds_not_collected[0].reason, KIND_NOT_COLLECTED);
    assert!(msg.rules.unwrap().watching_file_rules < before.rules.unwrap().watching_file_rules);
    assert_eq!(msg.headline, Headline::Calm as i32);
    assert!(
        msg.not_covered
            .iter()
            .any(|item| item.id == FILE_KINDS_NOT_COLLECTED.id && !item.fault)
    );

    // A status request never changes the stored reading.
    std::fs::write(&collects, &full).unwrap();
    assert_eq!(
        mac.status().event_level.unwrap().file_events.unwrap().kinds,
        FILE_KINDS[..CONNECTION_AT]
    );
    std::fs::write(
        &collects,
        br#"["exec","create","rename","deleteextattr","btm_launch_item_add","openssh_login"]"#,
    )
    .unwrap();
    mac.read();
    std::fs::write(&collects, full).unwrap();
    assert_eq!(
        mac.status().event_level.unwrap().file_events.unwrap().kinds,
        [
            "create",
            "rename",
            "deleteextattr",
            "btm_launch_item_add",
            "openssh_login"
        ]
    );
    mac.read();
    assert_eq!(
        mac.status().event_level.unwrap().file_events.unwrap().kinds,
        FILE_KINDS[..CONNECTION_AT]
    );
}

#[test]
fn a_look_that_withdraws_collection_keeps_the_file_losses_already_read() {
    use crate::contract::v1::Judged;
    use std::io::Write;

    let mut mac = Mac::running("own-daemons-file-loss");
    let log = mac
        .root
        .join(LOG)
        .join("exec-20261004T000000-20261004T000000.jsonl");
    let mut log = std::fs::OpenOptions::new().append(true).open(log).unwrap();
    writeln!(log, "{}", created(1, "/tmp/example-a")).unwrap();
    writeln!(log, "{}", created(3, "/tmp/example-b")).unwrap();
    mac.read();
    let before = mac.status();
    assert_eq!(before.rules.unwrap().judged, Judged::Part as i32);

    std::fs::remove_file(mac.root.join(COLLECTS)).unwrap();
    for stored in [false, true] {
        if stored {
            mac.read();
        }
        let after = mac.status();
        let files = after.event_level.unwrap().file_events.unwrap();
        assert!(!files.collected);
        assert_eq!(files.lost.unwrap().since_check, 1);
        assert_eq!(after.rules.unwrap().judged, Judged::Part as i32);
        assert_eq!(
            after.this_mac.unwrap().state,
            ThisMacState::WatchedInPart as i32
        );
    }
}

#[test]
fn a_look_that_found_the_collector_refused_serves_refused_over_a_stored_running() {
    // The store's latest reading says the collector runs; since, eslogger printed that it is
    // not permitted, after the log was last written. The look serves the level refused.
    let mut mac = Mac::running("own-daemons-look-refused");
    drop(mac.watcher.take());
    let said = mac.root.join(LOG).join(ESLOGGER_SAID);
    std::fs::write(&said, format!("{}\n", crate::events::NOT_PERMITTED)).unwrap();
    let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
    std::fs::File::options()
        .write(true)
        .open(&said)
        .unwrap()
        .set_modified(later)
        .unwrap();
    let msg = mac.status();
    let level = msg.event_level.as_ref().unwrap();
    assert_eq!(level.state, CollectorState::Refused as i32);
    assert_eq!(level.said_by.as_deref(), Some("eslogger"));
}

#[test]
fn a_look_that_found_the_collector_refused_serves_refused_though_the_latest_reading_failed() {
    // The latest reading of the log failed; since, eslogger printed that it is not permitted.
    // The recorder's own fault is told, with its way out, and not hidden by the reading.
    let mut mac = Mac::running("own-daemons-look-refused-over-failed");
    drop(mac.watcher.take());
    mac.conn
        .execute(
            "UPDATE event_level SET state = ?1, reason = 'the log could not be read'",
            [crate::events::FAILED],
        )
        .unwrap();
    let said = mac.root.join(LOG).join(ESLOGGER_SAID);
    std::fs::write(&said, format!("{}\n", crate::events::NOT_PERMITTED)).unwrap();
    let later = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
    std::fs::File::options()
        .write(true)
        .open(&said)
        .unwrap()
        .set_modified(later)
        .unwrap();
    let level = mac.status().event_level.unwrap();
    assert_eq!(level.state, CollectorState::Refused as i32);
}

#[test]
fn a_look_that_finds_the_collector_running_leaves_the_level_as_old_as_its_reading() {
    // A look can take a claim away and never gives one: a minute after the latest reading the
    // collector's files still say it records, and the level served is still that reading's,
    // no newer.
    let mut mac = Mac::running("own-daemons-look-running");
    drop(mac.watcher.take());
    let before = mac.status().event_level.unwrap();
    mac.now += 60;
    let after = mac.status().event_level.unwrap();
    assert_eq!(after.state, CollectorState::Running as i32);
    assert_eq!(after.read_at, before.read_at);
}

fn at(path: &std::path::Path, second: i64) {
    use std::time::{Duration, UNIX_EPOCH};
    std::fs::File::open(path)
        .unwrap()
        .set_modified(UNIX_EPOCH + Duration::from_secs(second as u64))
        .unwrap();
}

#[test]
fn an_empty_rotation_cannot_end_silence_or_advance_the_last_write() {
    let mut mac = Mac::running("empty-rotation");
    let log = mac.root.join(LOG);
    let old = mac.now - 3600;
    at(&log.join("exec-20261004T000000-20261004T000000.jsonl"), old);
    // Count from the last write as on the first reading after a boot.
    mac.conn
        .execute("DELETE FROM meta WHERE key = 'event_level_awake'", [])
        .unwrap();
    std::fs::write(log.join("exec-20261004T000000-20261004T010000.jsonl"), []).unwrap();
    let future = log.join("exec-20261004T000000-20261004T020000.jsonl");
    std::fs::write(&future, format!("{}\n", created(1, "/tmp/example"))).unwrap();
    at(&future, mac.now + 7200);
    let said = log.join(ESLOGGER_SAID);
    std::fs::write(&said, "diagnostic\n").unwrap();
    at(&said, old);
    for stored in [false, true] {
        if stored {
            mac.read();
        }
        let msg = mac.status();
        let level = msg.event_level.unwrap();
        assert_eq!(level.state(), CollectorState::Silent);
        assert_eq!(level.written_at, Some(old));
        assert_ne!(msg.headline, Headline::Calm as i32);
    }

    // The empty rotation must not hide an error after the last actual write.
    at(&said, old + 1);
    mac.read();
    let level = mac.status().event_level.unwrap();
    assert_eq!(level.state(), CollectorState::Failing);
    assert_eq!(level.said_by.as_deref(), Some("eslogger"));
    assert_eq!(level.written_at, Some(old));
}

fn collector(cap: &str) -> String {
    COLLECTOR_TEMPLATE
        .replace("@NAME@", "Immunity Events")
        .replace("@GIB@", cap)
}

impl Mac {
    fn single(tag: &str) -> Self {
        let mac = Self::running(tag);
        mac.remove(0b111);
        std::fs::write(mac.root.join(COLLECTOR_PLIST), collector("7")).unwrap();
        at(&mac.root.join(COLLECTOR_PLIST), mac.now - 1);
        mac
    }
}

#[test]
fn the_earlier_collector_answers_as_before_with_the_new_property_list_beside_it() {
    let mut mac = Mac::running("collector-alongside");
    std::fs::write(mac.root.join(RECORDING), "unknown").unwrap();
    std::fs::write(mac.root.join(SWITCH_PLIST), SWITCH_TEMPLATE).unwrap();
    for remove in [0, 1, 2] {
        mac.remove(remove);
        let before = mac.status();
        let path = mac.root.join(COLLECTOR_PLIST);
        std::fs::write(&path, collector("7")).unwrap();
        assert_eq!(mac.status(), before);
        if remove == 0 {
            mac.read();
            assert_eq!(
                mac.status().event_level.unwrap().log_cap_bytes,
                Some(2 << 30)
            );
        }
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn a_leftover_switch_preserves_a_pause_and_does_not_hide_recording() {
    let mac = Mac::running("collector-switch-left");
    mac.remove(0b011);
    std::fs::write(mac.root.join(SWITCH_PLIST), SWITCH_TEMPLATE).unwrap();
    std::fs::write(mac.root.join(COLLECTOR_PLIST), collector("7")).unwrap();
    std::fs::write(mac.root.join(RECORDING), "paused").unwrap();
    assert_eq!(
        mac.status().event_level.unwrap().state(),
        CollectorState::Paused
    );
    mac.remove(0b100);
    let level = mac.status().event_level.unwrap();
    assert_eq!(level.state(), CollectorState::Paused);
    std::fs::remove_file(mac.root.join(RECORDING)).unwrap();
    let level = mac.status().event_level.unwrap();
    assert_eq!(level.state(), CollectorState::Running);
    assert_eq!(level.log_cap_bytes, Some(7 << 30));
}

#[test]
fn the_single_daemon_reads_a_pause_or_off_and_fails_closed_on_an_unknown_or_unreadable_word() {
    let mut mac = Mac::single("collector-state");
    assert_eq!(
        mac.status().event_level.unwrap().log_cap_bytes,
        Some(7 << 30)
    );
    mac.read();
    let level = mac.status().event_level.unwrap();
    assert_eq!(level.state(), CollectorState::Running);
    assert!(level.file_events.unwrap().collected);
    let path = mac.root.join(RECORDING);
    for (word, state) in [
        ("off\n", CollectorState::Paused),
        ("paused", CollectorState::Paused),
        ("on", CollectorState::Failed),
        ("", CollectorState::Failed),
    ] {
        std::fs::write(&path, word).unwrap();
        for stored in [false, true] {
            if stored {
                mac.read();
            }
            let level = mac.status().event_level.unwrap();
            assert_eq!(level.state(), state);
            assert_eq!(level.silent_after_seconds, 180);
            assert_eq!(level.log_cap_bytes, Some(7 << 30));
            assert_eq!(level.reason_text.is_some(), state == CollectorState::Failed);
        }
    }
    // There and closed to the reader is not absent: never recording.
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let closed = mac.status().event_level.unwrap();
        assert_eq!(closed.state(), CollectorState::Failed);
    }
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(path).unwrap();
    let failed = mac.status().event_level.unwrap();
    assert_eq!(failed.state(), CollectorState::Failed);
    assert!(failed.reason_text.is_some());
}

#[test]
fn file_rules_and_writer_evidence_require_a_current_record_from_the_single_daemon() {
    let mac = Mac::single("collector-files");
    assert!(
        mac.status()
            .event_level
            .unwrap()
            .file_events
            .unwrap()
            .collected
    );
    assert_eq!(file_log(&mac.root).unwrap().len(), 1);
    at(&mac.root.join(COLLECTS), mac.now - 2);
    let level = mac.status().event_level.unwrap();
    assert!(!level.file_events.unwrap().collected);
    assert!(file_log(&mac.root).is_none());
}

#[test]
fn the_single_daemon_cap_is_whole_gib_or_an_error_even_when_the_plist_is_unreadable() {
    let mut mac = Mac::single("collector-cap");
    let path = mac.root.join(COLLECTOR_PLIST);
    for (xml, cap) in [
        (collector("1"), Some(1_u64 << 30)),
        (collector("1048576"), Some(1 << 50)),
        (collector("1048577"), None),
        (collector("0"), None),
        (collector("+1"), None),
        (collector("02"), None),
        (collector("2").replace("--log-gib", "--bound"), None),
        (
            collector("2").replace("<string>2</string>", "<integer>2</integer>"),
            None,
        ),
        (
            collector("2").replace("</array>", "<string>3</string></array>"),
            None,
        ),
        ("invalid".into(), None),
    ] {
        std::fs::write(&path, xml).unwrap();
        mac.read();
        let saved = level(&mac.conn, mac.now).unwrap().unwrap();
        assert_eq!(message(&saved).log_cap_bytes, cap);
        let level = mac.status().event_level.unwrap();
        assert_eq!(level.log_cap_bytes, cap);
        assert_eq!(level.log_cap_reason_text.is_some(), cap.is_none());
        assert_eq!(level.silent_after_seconds, 180);
    }
}

#[test]
fn silence_before_the_first_write_counts_three_minutes_from_the_single_daemons_install() {
    let mac = Mac::single("collector-silent");
    std::fs::remove_file(
        mac.root
            .join(LOG)
            .join("exec-20261004T000000-20261004T000000.jsonl"),
    )
    .unwrap();
    mac.conn
        .execute("DELETE FROM meta WHERE key = 'event_level_awake'", [])
        .unwrap();
    for (age, state) in [
        (180, CollectorState::Running),
        (181, CollectorState::Silent),
    ] {
        at(&mac.root.join(COLLECTOR_PLIST), mac.now - age);
        let level = mac.status().event_level.unwrap();
        assert_eq!(level.state(), state);
        assert_eq!(level.silent_after_seconds, 180);
    }
}

#[test]
fn the_first_reading_keeps_the_sensor_refusal_ahead_of_the_daemons_error() {
    let mut mac = Mac::single("collector-refusal");
    let log = mac.root.join(LOG);
    std::fs::remove_file(log.join("exec-20261004T000000-20261004T000000.jsonl")).unwrap();
    let refusal = "ERROR: es_new_client: ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED";
    let error = "immunity-collector: No space left on device (os error 28)";
    std::fs::write(log.join(SCRIPTS_SAID), error).unwrap();
    std::fs::write(log.join(ESLOGGER_SAID), refusal).unwrap();
    for (state, by, said) in [
        (CollectorState::Refused, "eslogger", refusal),
        (CollectorState::Failing, "scripts", error),
    ] {
        mac.read();
        let level = mac.status().event_level.unwrap();
        assert_eq!(level.state(), state);
        assert_eq!(level.said_by.as_deref(), Some(by));
        assert_eq!(level.said_text.as_deref(), Some(said));
        std::fs::write(log.join(ESLOGGER_SAID), []).unwrap();
    }
}

#[test]
fn a_full_log_volume_is_named_only_for_silence_or_failure_and_never_answered_with_an_install() {
    for mac in [Mac::single("collector-full"), Mac::running("earlier-full")] {
        // The volume the tests run on has room for more than one write.
        assert!(log_free_bytes(&mac.root).is_some_and(|free| free > 64 << 10));
        let whole = |space| {
            crate::status_read(
                &mac.conn,
                &mac.dir.join("store.db"),
                &mac.root,
                mac.now,
                space,
            )
            .unwrap()
            .1
        };
        let status = |space| whole(space).event_level.unwrap();
        // The condition of the recorder: its course and its step, and the advice of its cause.
        let recorder = |space| {
            let because = crate::contract::v1::HeadlineBecause::EventLevel;
            let found = whole(space).conditions.into_iter();
            let mut found = found.filter(|c| c.because() == because);
            let c = found.next().unwrap();
            assert!(found.next().is_none());
            let mut causes = whole(space).not_covered.into_iter();
            let cause = causes.find(|u| Some(&u.id) == c.not_covered_id.as_ref());
            (c.course(), c.recovery, cause.unwrap().advice)
        };
        assert!(status(Some(0)).log_free_bytes.is_none());
        let log = mac.root.join(LOG);
        mac.conn
            .execute("DELETE FROM meta WHERE key = 'event_level_awake'", [])
            .unwrap();
        at(
            &log.join("exec-20261004T000000-20261004T000000.jsonl"),
            mac.now - 300,
        );
        for state in [CollectorState::Silent, CollectorState::Failing] {
            let level = status(Some(65535));
            assert_eq!(level.state(), state);
            assert_eq!(level.log_free_bytes, Some(65535));
            assert_eq!(status(Some(0)).log_free_bytes, Some(0));
            assert!(level.reason_text.is_none());
            assert_eq!(level.said_text.is_some(), state == CollectorState::Failing);
            assert!(status(Some(65536)).log_free_bytes.is_none());
            assert!(status(None).log_free_bytes.is_none());
            let full = crate::covered::LOG_VOLUME_FULL.to_string();
            assert_eq!(recorder(Some(65535)), (Course::Standing, None, full));
            let cause = match state {
                CollectorState::Silent => &crate::covered::EVENTS_SILENT,
                _ => &crate::covered::EVENTS_FAILING,
            };
            let step = Some("turn_on_events".to_string());
            assert_eq!(
                recorder(Some(65536)),
                (Course::Standing, step, cause.advice.to_string())
            );
            std::fs::write(log.join(SCRIPTS_SAID), "immunity-collector: write error").unwrap();
        }
    }
}

#[test]
fn only_the_installed_collector_and_one_optional_bundle_identifier_are_own() {
    let path = daemon_path(COLLECTOR_PLIST);
    let own = |s: &str| own_collector_daemon(&entry(&path, s.as_bytes()));
    let xml = collector("1048576");
    let associated = |items: &[&str]| {
        xml.replace(
            "</dict>",
            &format!(
                "<key>AssociatedBundleIdentifiers</key>{}</dict>",
                string_array(items)
            ),
        )
    };
    assert!(own(&xml));
    assert!(own(&associated(&[&"a".repeat(155)])));
    assert!(own_collector_daemon(&entry(
        &path,
        &crate::plist::binary_of(associated(&["org.example.App-1"]).as_bytes())
    )));
    for bad in [
        collector("1048577"),
        collector("01"),
        associated(&[]),
        associated(&["a", "b"]),
        associated(&[""]),
        associated(&["a_b"]),
        associated(&[&"a".repeat(156)]),
        xml.replace("Immunity Events", "Other"),
        xml.replace("</dict>", "<key>Extra</key><true/></dict>"),
    ] {
        assert!(!own(&bad));
    }
}
